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
from .store import KINDS, Store, csv_lines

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

    def listed(described: dict) -> dict:
        keep = ("id", "status", "message", "started", "accounts", "counts", "integrity")
        return {**{k: described[k] for k in keep}, "resumable": scanner.resumable(described)}

    @app.get("/api/scans")
    def scans():
        live = {s.id: s.progress() for s in running.values() if s.status == "running"}
        found = [listed(p) for p in live.values()]
        for scan_id in store.ids():
            if scan_id not in live and len(found) < 50:
                found.append(listed(store.describe(scan_id)))
        return jsonify(found)

    def launch(scan, work) -> None:
        with start_lock:
            if any(s.status == "running" for s in running.values()):
                raise scanner.ScanError("A scan is already running. Wait for it, or stop it first.")
            running.clear()  # finished scans are in the store
            scan.status = "running"
            running[scan.id] = scan
        threading.Thread(target=work, daemon=True, name="scan").start()

    @app.post("/api/scans")
    def start():
        options = _options(request.get_json())
        options.profile = credentials.label
        scan = scanner.new_scan(options)
        session = credentials.session()
        scanner.identify(session)  # fail now, with a message they can act on
        launch(scan, lambda: scanner.run(scan, options, session, store))
        return jsonify(scan.progress()), 202

    @app.post("/api/scans/<scan_id>/resume")
    def resume(scan_id):
        body = request.get_json()
        described = store.describe(scan_id) or abort(404)
        if not scanner.resumable(described):
            raise scanner.ScanError(
                "Every account in this scan is finished, so there is nothing to carry on."
            )
        external_id = str((body if isinstance(body, dict) else {}).get("external_id") or "").strip()
        if described["options"].get("external_id") and not external_id:
            raise scanner.ScanError(
                "This scan used an external ID, which is not saved. Enter it again to carry on."
            )
        options = scanner.resume_options(described, external_id)
        options.profile = credentials.label
        session = credentials.session()
        scanner.identify(session)
        scan = store.open_scan(scan_id)
        launch(scan, lambda: scanner.resume(scan, options, session, store))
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

    @app.get("/api/scans/<scan_id>")
    def one(scan_id):
        return jsonify(store.load(scan_id) or abort(404))

    @app.get("/api/scans/<scan_id>/<kind>.csv")
    def export(scan_id, kind):
        if kind not in KINDS or not store.describe(scan_id):
            abort(404)
        name = f"attachment; filename=aws-enum-{scan_id}-{kind}.csv"
        return Response(
            csv_lines(store.rows(scan_id, kind)), mimetype="text/csv", headers={"Content-Disposition": name}
        )

    return app


def _options(body) -> scanner.Options:
    body = body if isinstance(body, dict) else {}
    regions = body.get("regions") or []
    if not isinstance(regions, list) or not all(isinstance(r, str) for r in regions):
        raise scanner.ScanError("Regions must be a list of region names.")
    try:
        at_once = {
            name: int(body[name])
            for name in ("accounts_at_once", "calls_at_once")
            if body.get(name) not in (None, "")
        }
    except (TypeError, ValueError) as error:
        raise scanner.ScanError("Accounts at once and calls at once must be whole numbers.") from error
    return scanner.Options(
        organization=bool(body.get("organization")),
        role=str(body.get("role") or "").strip(),
        external_id=str(body.get("external_id") or "").strip(),
        regions=regions,
        **at_once,
    )
