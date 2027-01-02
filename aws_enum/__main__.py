"""Command line: open the UI, run a scan without it, or print the IAM policy the tool needs."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tempfile
import threading
import webbrowser
from pathlib import Path

from . import __version__, scanner
from .permissions import iam_policy
from .server import create_app
from .store import Store

DEFAULT_PORT = 8750


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aws-enum", description="Read-only AWS inventory and exposure.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command")

    ui = commands.add_parser("ui", help="open the web UI (default)")
    ui.add_argument("--port", type=int, help=f"default is {DEFAULT_PORT}, or the next free port")
    ui.add_argument("--no-browser", action="store_true", help="print the address and do not open it")
    ui.add_argument("--demo", action="store_true", help="use a simulated organization, with no AWS account")

    scan = commands.add_parser("scan", help="run a scan and write the result as JSON")
    scan.add_argument("--profile", default="")
    scan.add_argument("--organization", action="store_true", help="scan every account in the organization")
    scan.add_argument("--role", default="", help="role name to assume in each member account")
    scan.add_argument("--external-id", default="")
    scan.add_argument("--region", action="append", default=[], help="repeat for more; default is all enabled")
    scan.add_argument(
        "--out", type=Path, help="where to write; default is ~/.aws-enum/scans, where the UI finds it"
    )

    commands.add_parser("policy", help="print the least-privilege IAM policy for this tool")

    args = parser.parse_args(argv if argv is not None else sys.argv[1:] or ["ui"])
    if args.command == "policy":
        print(json.dumps(iam_policy(), indent=2))
        return 0
    return _scan(args) if args.command == "scan" else _ui(args)


def _scan(args) -> int:
    options = scanner.Options(args.profile, args.organization, args.role, args.external_id, args.region)
    try:
        scan = scanner.new_scan(options)
    except scanner.ScanError as error:
        print(error, file=sys.stderr)
        return 2
    print("Scanning. This can take a few minutes for each account.", file=sys.stderr)
    scanner.run(scan, options)
    result = scan.to_dict()
    if scan.status == "failed":
        print(scan.message, file=sys.stderr)
        return 1
    if args.out:
        store = Store(args.out.parent)
        path = store.save(result).replace(args.out)
    else:
        path = Store().save(result)
    counts = result["counts"]
    print(f"{counts['assets']} assets, {counts['findings']} findings, {counts['gaps']} gaps", file=sys.stderr)
    print(path)
    return 0


def _in_use(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _ui(args) -> int:
    port = args.port or DEFAULT_PORT
    if _in_use(port):
        if args.port:
            print(
                f"Port {port} is in use. Choose another, or leave out --port to have one found.",
                file=sys.stderr,
            )
            return 1
        port = next((p for p in range(DEFAULT_PORT + 1, DEFAULT_PORT + 20) if not _in_use(p)), None)
        if port is None:
            print(
                f"Ports {DEFAULT_PORT} to {DEFAULT_PORT + 19} are all in use. Stop a copy of AWS Enum with Ctrl+C "
                "in its terminal, or choose a port with --port.",
                file=sys.stderr,
            )
            return 1
        print(
            f"Port {DEFAULT_PORT} is in use, so this copy uses port {port}. AWS Enum may still be running in "
            "another terminal. If you don't need that copy, press Ctrl+C there.",
            file=sys.stderr,
        )
    store = None
    if args.demo:
        try:
            from .demo import start
        except ImportError:
            print("The demo needs one more package: pip install 'aws-enum[demo]'", file=sys.stderr)
            return 2
        start()
        store = Store(Path(tempfile.mkdtemp(prefix="aws-enum-demo-")))
    app = create_app(store, demo=args.demo)
    url = f"http://127.0.0.1:{port}/?key={app.config['KEY']}"
    print(f"Open {url}\nPress Ctrl+C to stop.")
    if not args.no_browser and (sys.platform != "linux" or os.environ.get("DISPLAY")):
        threading.Timer(0.8, webbrowser.open, [url]).start()
    from werkzeug.serving import WSGIRequestHandler, make_server

    WSGIRequestHandler.log_request = lambda *_: None  # the first request carries the key
    try:
        make_server("127.0.0.1", port, app, threaded=True).serve_forever()
    except OSError as error:
        print(f"Could not listen on port {port}: {error.strerror}. Try --port.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
