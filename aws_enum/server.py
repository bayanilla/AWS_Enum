"""The local web server behind the UI.

It listens on this computer only. Every request needs the key from the address printed at start-up, because
other people or web pages on the same computer could otherwise start scans or read results.
"""

from __future__ import annotations

import hmac
import secrets
import threading

import boto3
from flask import Flask, Response, abort, jsonify, redirect, request, send_from_directory

from . import __version__, scanner
from .branding import MAX_REQUEST_BYTES, BrandingFile
from .credentials import Credentials
from .permissions import iam_policy
from .store import Store, to_csv

LOCAL_HOSTS = {"127.0.0.1", "localhost"}
COOKIE = "aws_enum_key"


def create_app(
    store: Store | None = None,
    key: str | None = None,
    demo: bool = False,
    branding: BrandingFile | None = None,
) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["KEY"] = key or secrets.token_urlsafe(24)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    store = store or Store()
    branding = branding or BrandingFile()
    credentials = Credentials()
    running: dict[str, scanner.Scan] = {}
    start_lock = threading.Lock()

    @app.before_request
    def authorize():
        if request.host.rsplit(":", 1)[0] not in LOCAL_HOSTS:
            abort(403)  # a web page that points its own name at this computer
        # Browsers send a cookie to every port, so each running copy needs its own name for it.
        cookie = f"{COOKIE}_{request.host.rpartition(':')[2]}"
        given = request.args.get("key", "") if request.path == "/" else ""
        if given and hmac.compare_digest(given.encode(), app.config["KEY"].encode()):
            response = redirect("/")
            response.set_cookie(cookie, app.config["KEY"], httponly=True, samesite="Strict")
            return response
        if not hmac.compare_digest(request.cookies.get(cookie, "").encode(), app.config["KEY"].encode()):
            return Response(
                "Open the full address that aws-enum printed when it started.", 403, mimetype="text/plain"
            )

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(scanner.ScanError)
    def scan_error(error):
        return jsonify(error=str(error)), 400

    @app.get("/")
    def index():
        return send_from_directory(f"{app.root_path}/static", "index.html")

    @app.get("/static/<path:name>")
    def static_file(name):
        return send_from_directory(f"{app.root_path}/static", name)

    @app.get("/api/setup")
    def setup():
        regions = boto3.Session().get_available_regions("ec2")
        return jsonify(
            regions=regions,
            demo=demo,
            policy=iam_policy(),
            version=__version__,
            folder=str(store.folder),
        )

    @app.get("/api/branding")
    def show_branding():
        return jsonify(branding.load().describe())

    @app.post("/api/branding")
    def change_branding():
        request.max_content_length = MAX_REQUEST_BYTES  # only this request can carry a picture
        return jsonify(branding.update(request.get_json()).describe())

    @app.post("/api/branding/reset")
    def reset_branding():
        request.get_json()  # a page on another port can send a form here, but not JSON
        return jsonify(branding.reset().describe())

    @app.get("/api/branding/logo")
    def logo():
        saved = branding.load()
        return Response(saved.logo, mimetype=saved.logo_type) if saved.logo else abort(404)

    def describe_identity(session) -> dict:
        found = scanner.identify(session)
        warnings = [] if demo else scanner.credential_warnings(session, found["Arn"])
        return {"account": found["Account"], "arn": found["Arn"], "warnings": warnings}

    @app.get("/api/identity")
    def identity():
        try:
            return jsonify(describe_identity(credentials.session()))
        except scanner.NotConnected:
            return jsonify(account="")

    @app.get("/api/credentials")
    def show_credentials():
        return jsonify(credentials.describe())

    @app.post("/api/credentials")
    def choose_credentials():
        body = request.get_json()
        if not isinstance(body, dict):
            raise scanner.ScanError("Choose a profile or paste credentials.")
        if body.get("pasted"):
            credentials.paste(str(body["pasted"]), describe_identity)
        else:
            credentials.use_profile(str(body.get("profile") or ""))
        return jsonify(credentials.describe())

    @app.post("/api/credentials/forget")
    def forget_credentials():
        credentials.forget()
        return jsonify(credentials.describe())

    @app.get("/api/login")
    def login_status():
        return jsonify(credentials.login_status())

    @app.post("/api/login")
    def login():
        return jsonify(credentials.login()), 202

    @app.get("/api/scans")
    def scans():
        listed = [s.progress() for s in running.values() if s.status == "running"]
        for scan_id in store.ids()[:50]:
            saved = store.load(scan_id)
            if saved:
                listed.append(
                    {k: saved[k] for k in ("id", "status", "message", "started", "accounts", "counts")}
                )
        return jsonify(listed)

    @app.post("/api/scans")
    def start():
        options = _options(request.get_json())
        options.profile = credentials.label
        scan = scanner.new_scan(options)
        session = credentials.session()
        scanner.identify(session)  # fail now, with a message they can act on
        with start_lock:
            if any(s.status == "running" for s in running.values()):
                raise scanner.ScanError("A scan is already running. Wait for it, or stop it first.")
            running.clear()  # finished scans are on disk
            running[scan.id] = scan

        def work():
            scanner.run(scan, options, session)
            store.save(scan.to_dict())

        threading.Thread(target=work, daemon=True, name="scan").start()
        return jsonify(scan.progress()), 202

    @app.get("/api/scans/<scan_id>/progress")
    def progress(scan_id):
        scan = running.get(scan_id)
        return jsonify(scan.progress()) if scan else abort(404)

    @app.post("/api/scans/<scan_id>/stop")
    def stop(scan_id):
        scan = running.get(scan_id) or abort(404)
        scan.cancelled.set()
        return jsonify(scan.progress())

    def result(scan_id: str) -> dict:
        scan = running.get(scan_id)
        if scan and scan.status != "running":
            return scan.to_dict()
        return store.load(scan_id) or abort(404)

    @app.get("/api/scans/<scan_id>")
    def one(scan_id):
        return jsonify(result(scan_id))

    @app.get("/api/scans/<scan_id>/<kind>.csv")
    def export(scan_id, kind):
        if kind not in ("assets", "findings", "checks", "gaps"):
            abort(404)
        body = to_csv(result(scan_id)[kind])
        name = f"attachment; filename=aws-enum-{scan_id}-{kind}.csv"
        return Response(body, mimetype="text/csv", headers={"Content-Disposition": name})

    return app


def _options(body) -> scanner.Options:
    body = body if isinstance(body, dict) else {}
    regions = body.get("regions") or []
    if not isinstance(regions, list) or not all(isinstance(r, str) for r in regions):
        raise scanner.ScanError("Regions must be a list of region names.")
    return scanner.Options(
        organization=bool(body.get("organization")),
        role=str(body.get("role") or "").strip(),
        external_id=str(body.get("external_id") or "").strip(),
        regions=regions,
    )
