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
from .assistant import Assistant, AssistantError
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
    assistant: Assistant | None = None,
) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["KEY"] = key or secrets.token_urlsafe(24)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    store = store or Store()
    branding = branding or BrandingFile()
    assistant = assistant or Assistant()
    credentials = Credentials()
    running: dict[str, scanner.Scan] = {}
    app.config["RUNNING"] = running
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
    @app.errorhandler(AssistantError)
    def refused(error):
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
            accounts_at_once=scanner.ACCOUNTS_AT_ONCE,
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

    def listed(described: dict, live: bool = False) -> dict:
        """One line of the list of scans. `live` means that this copy of AWS Enum is running it now."""
        keep = ("id", "status", "message", "started", "accounts", "counts", "integrity")
        return {**{k: described[k] for k in keep}, "resumable": scanner.resumable(described), "live": live}

    @app.get("/api/scans")
    def scans():
        live = {s.id: s.progress() for s in running.values() if s.status == "running"}
        found = [listed(p, live=True) for p in live.values()]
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
        body = body if isinstance(body, dict) else {}
        described = store.describe(scan_id) or abort(404)
        results = body.get("results") or []
        if not isinstance(results, list) or not all(r in scanner.AGAIN for r in results):
            raise scanner.ScanError("Those accounts cannot be scanned again.")
        if described["status"] == "running":
            raise scanner.ScanError(
                "This scan is still running, here or in another AWS Enum window or terminal."
            )
        if not scanner.resumable(described, tuple(results)):
            raise scanner.ScanError(
                "No account in this scan has that result."
                if results
                else "Every account in this scan is finished, so there is nothing to carry on."
            )
        external_id = str(body.get("external_id") or "").strip()
        if described["options"].get("external_id") and not external_id:
            raise scanner.ScanError(
                "This scan used an external ID, which is not saved. Enter it again to carry on."
            )
        options = scanner.resume_options(described, external_id)
        options.profile = credentials.label
        session = credentials.session()
        scanner.identify(session)
        scan = store.open_scan(scan_id)
        launch(scan, lambda: scanner.resume(scan, options, session, store, tuple(results)))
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

    # The page never loads a whole scan. It asks for the scan's state, a summary, or one page of rows.

    def found(scan_id: str) -> dict:
        return store.describe(scan_id) or abort(404)

    def wanted() -> dict:
        names = (
            "text",
            "account",
            "region",
            "type",
            "category",
            "public",
            "gone",
            "severity",
            "title",
            "source",
        )
        return {
            **{name: request.args.get(name, "") for name in names},
            "areas": [a for a in request.args.get("areas", "").split(",") if a],
        }

    def window() -> tuple[int, int]:
        try:
            offset, limit = int(request.args.get("offset", 0)), int(request.args.get("limit", 200))
        except ValueError:
            abort(400)
        return max(0, offset), max(1, min(limit, 500))

    @app.get("/api/scans/<scan_id>")
    def one(scan_id):
        store.ids()  # picks up scans that earlier versions saved as files
        described = found(scan_id)
        live = scan_id in running and running[scan_id].status == "running"
        return jsonify({**listed(described, live), **described, **store.facets(scan_id)})

    @app.get("/api/scans/<scan_id>/export.json")
    def export_json(scan_id):
        described = found(scan_id)
        del described["version"]
        name = f"attachment; filename=aws-enum-{scan_id}.json"
        return Response(
            store.json_pieces(scan_id, described),
            mimetype="application/json",
            headers={"Content-Disposition": name},
        )

    @app.get("/api/scans/<scan_id>/summary")
    def summary(scan_id):
        found(scan_id)
        return jsonify(store.summary(scan_id, request.args.get("account", "")))

    @app.get("/api/scans/<scan_id>/assets")
    def assets(scan_id):
        found(scan_id)
        return jsonify(store.assets(scan_id, wanted(), *window()))

    @app.get("/api/scans/<scan_id>/asset")
    def asset(scan_id):
        found(scan_id)
        return jsonify(store.asset(scan_id, request.args.get("key", "")) or abort(404))

    @app.get("/api/scans/<scan_id>/finding-groups")
    def finding_groups(scan_id):
        found(scan_id)
        return jsonify(store.finding_groups(scan_id, wanted()))

    @app.get("/api/scans/<scan_id>/findings")
    def findings(scan_id):
        found(scan_id)
        return jsonify(store.findings(scan_id, wanted(), *window()))

    @app.get("/api/scans/<scan_id>/places")
    def places(scan_id):
        found(scan_id)
        return jsonify(store.places(scan_id, wanted(), *window()))

    @app.get("/api/scans/<scan_id>/gaps")
    def gaps(scan_id):
        found(scan_id)
        return jsonify(store.gaps(scan_id, wanted(), *window()))

    @app.get("/api/scans/<scan_id>/evidence")
    def evidence(scan_id):
        found(scan_id)
        args = request.args
        return jsonify(
            store.evidence(scan_id, args.get("source", ""), args.get("account", ""), args.get("region", ""))
        )

    @app.get("/api/scans/<scan_id>/<kind>.csv")
    def export(scan_id, kind):
        if kind not in (*KINDS, "accounts") or not store.describe(scan_id):
            abort(404)
        rows = store.account_rows(scan_id) if kind == "accounts" else store.rows(scan_id, kind)
        name = f"attachment; filename=aws-enum-{scan_id}-{kind}.csv"
        return Response(csv_lines(rows), mimetype="text/csv", headers={"Content-Disposition": name})

    def describe_assistant():
        return jsonify({**assistant.settings.describe(), "docs": assistant.docs_info()})

    @app.get("/api/assistant")
    def show_assistant():
        return describe_assistant()

    @app.post("/api/assistant")
    def change_assistant():
        body = request.get_json()
        assistant.settings.update(body if isinstance(body, dict) else {})
        assistant.save()
        return describe_assistant()

    @app.post("/api/assistant/switch")
    def switch_assistant():
        body = request.get_json()
        assistant.switch(isinstance(body, dict) and body.get("on") is True)
        return describe_assistant()

    @app.post("/api/assistant/test")
    def test_assistant():
        request.get_json()  # a page on another port can send a form here, but not JSON
        return jsonify(reply=assistant.test())

    @app.post("/api/scans/<scan_id>/ask")
    def ask(scan_id):
        found(scan_id)
        body = request.get_json()
        body = body if isinstance(body, dict) else {}
        history = body.get("history") if isinstance(body.get("history"), list) else []
        question = str(body.get("question") or "")
        return jsonify(assistant.ask(store, scan_id, question, body.get("finding"), history))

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
