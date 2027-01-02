"""Command line: open the UI, run a scan without it, or print the IAM policy the tool needs."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import tempfile
import threading
import webbrowser
from contextlib import contextmanager
from pathlib import Path

from . import __version__, docs, scanner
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

    scan = commands.add_parser("scan", help="run a scan without the web UI")
    scan.add_argument("--profile", default="")
    scan.add_argument("--organization", action="store_true", help="scan every account in the organization")
    scan.add_argument("--role", default="", help="role name to assume in each member account")
    scan.add_argument("--external-id", default="")
    scan.add_argument("--region", action="append", default=[], help="repeat for more; default is all enabled")
    scan.add_argument(
        "--accounts-at-once",
        type=int,
        default=scanner.ACCOUNTS_AT_ONCE,
        help=f"how many accounts of an organization to scan at the same time; default {scanner.ACCOUNTS_AT_ONCE}",
    )
    scan.add_argument(
        "--calls-at-once",
        type=int,
        default=scanner.CALLS_AT_ONCE,
        help=f"the most services to read at the same time, across every account; default {scanner.CALLS_AT_ONCE}",
    )
    scan.add_argument(
        "--out", type=Path, help="also write the result as a JSON file; it is always saved for the UI"
    )

    again = commands.add_parser(
        "resume", help="carry on a scan that was interrupted or that ran out of sign-in"
    )
    again.add_argument(
        "scan", nargs="?", default="", help="the scan's ID; default is the latest unfinished one"
    )
    again.add_argument("--profile", default="", help="default is the profile the scan started with")
    again.add_argument("--external-id", default="")
    again.add_argument(
        "--again",
        action="append",
        default=[],
        choices=scanner.AGAIN,
        help="scan the accounts that have this result again, such as partial; repeat for more",
    )
    again.add_argument("--out", type=Path, help="also write the result as a JSON file")

    commands.add_parser("list", help="list saved scans")
    remove = commands.add_parser("delete", help="delete a saved scan and everything it found")
    remove.add_argument("scan", help="the scan's ID, as `aws-enum list` shows it")

    commands.add_parser("policy", help="print the least-privilege IAM policy for this tool")

    index = commands.add_parser("docs", help="the AWS documentation index that the assistant answers from")
    docs_commands = index.add_subparsers(dest="docs_command", required=True)
    build = docs_commands.add_parser("build", help="download AWS documentation and build an index from it")
    build.add_argument("--full", action="store_true", help="add every AWS guide after the core ones")
    build.add_argument("--out", type=Path, help="where to write; default is where AWS Enum looks for it")
    build.add_argument("--workers", type=int, default=4, help="pages read at once")
    install = docs_commands.add_parser("install", help="use an index file (.sqlite or .sqlite.gz)")
    install.add_argument("file", type=Path)
    search = docs_commands.add_parser("search", help="search the index, without a model")
    search.add_argument("query", nargs="+")
    docs_commands.add_parser("info", help="show which index is in use")

    args = parser.parse_args(argv if argv is not None else sys.argv[1:] or ["ui"])
    if args.command == "policy":
        print(json.dumps(iam_policy(), indent=2))
        return 0
    if args.command == "docs":
        return _docs(args)
    if args.command == "resume":
        return _resume(args)
    if args.command in ("list", "delete"):
        return _saved(args)
    return _scan(args) if args.command == "scan" else _ui(args)


def _docs(args) -> int:
    try:
        if args.docs_command == "build":
            out = args.out or docs.default_path()
            built = docs.build(
                out, full=args.full, workers=args.workers, log=lambda line: print(line, file=sys.stderr)
            )
            print(f"{built['pages']} pages, {built['passages']} passages, {built['skipped']} skipped")
            print(out)
        elif args.docs_command == "install":
            print(docs.install(args.file))
        elif args.docs_command == "info":
            info = docs.Index().info()
            print(f"{docs.default_path()}\n{info['pack']} pack, built {info['built']}, {info['pages']} pages")
            print(info["license"])
        else:
            for found in docs.Index().search(" ".join(args.query)):
                print(f"{found.title} ({found.guide}, {found.section})\n{found.url}\n{found.text[:400]}\n")
    except docs.DocsError as error:
        print(error, file=sys.stderr)
        return 2
    return 0


def _install_docs() -> None:
    """Unpack the AWS documentation index that came with this copy, the first time and after an update."""
    try:
        if docs.install_shipped():
            print("Unpacked the AWS documentation that the assistant answers from.")
    except (docs.DocsError, OSError) as error:
        print(f"The AWS documentation for the assistant could not be unpacked: {error}", file=sys.stderr)


def _scan(args) -> int:
    options = scanner.Options(
        args.profile,
        args.organization,
        args.role,
        args.external_id,
        args.region,
        args.accounts_at_once,
        args.calls_at_once,
    )
    try:
        scan = scanner.new_scan(options)
    except scanner.ScanError as error:
        print(error, file=sys.stderr)
        return 2
    print("Scanning. This can take a few minutes for each account.", file=sys.stderr)
    store = Store()
    with _stops_at_once(scan.id):
        scanner.run(scan, options, store=store)
    return _report(scan, store, args.out)


@contextmanager
def _stops_at_once(scan_id: str):
    """While a scan runs from the command line, Ctrl+C ends it at once.

    Every finished account is already on disk, so nothing is lost, and the collectors are in the middle of
    requests that are not worth waiting for.
    """

    def stop(*_):
        print(
            f"\nStopped. Every finished account was kept. To carry on: aws-enum resume {scan_id}",
            file=sys.stderr,
            flush=True,
        )
        os._exit(130)

    try:
        before = signal.signal(signal.SIGINT, stop)
    except ValueError:  # not the main thread, where Ctrl+C does not arrive anyway
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def _resume(args) -> int:
    store = Store()
    results = tuple(args.again)
    scan_id = args.scan or next((i for i in store.ids() if scanner.resumable(store.describe(i), results)), "")
    described = store.describe(scan_id) if scan_id else None
    if not described or not scanner.resumable(described, results):
        print(
            f"{args.scan} has no accounts to scan." if args.scan else "There is no scan to carry on.",
            file=sys.stderr,
        )
        return 2
    options = scanner.resume_options(described, args.external_id)
    if args.profile:
        options.profile = args.profile
    left = sum(scanner._left(a, results) for a in described["accounts"])
    print(
        f"Carrying on scan {scan_id}: {left} of {len(described['accounts'])} accounts to scan.",
        file=sys.stderr,
    )
    scan = store.open_scan(scan_id)
    with _stops_at_once(scan.id):
        scanner.resume(scan, options, store=store, results=results)
    return _report(scan, store, args.out)


def _saved(args) -> int:
    store = Store()
    if args.command == "delete":
        found = store.describe(args.scan)
        if not found:
            print(f"There is no saved scan called {args.scan}.", file=sys.stderr)
            return 2
        if found["status"] == "running":
            print(f"{args.scan} is still running. Stop it first, then delete it.", file=sys.stderr)
            return 2
        store.delete(args.scan)
        print(f"Deleted {args.scan}.")
        return 0
    for scan_id in store.ids():
        found = store.describe(scan_id)
        whole = found["integrity"]
        print(
            f"{scan_id}  {found['status']:<11}  {whole['complete']} of {whole['active']} accounts fully scanned, "
            f"{found['counts']['assets']} assets" + ("  (can be resumed)" if scanner.resumable(found) else "")
        )
    return 0


def _report(scan, store: Store, out: Path | None) -> int:
    if scan.outcome == "failed":
        print(scan.note, file=sys.stderr)
        return 1
    described = store.describe(scan.id)
    counts, whole = described["counts"], described["integrity"]
    print(f"{counts['assets']} assets, {counts['findings']} findings, {counts['gaps']} gaps", file=sys.stderr)
    print(
        f"{whole['complete']} of {whole['active']} accounts fully scanned ({whole['percent']}%). "
        f"The scan is {whole['status']}.",
        file=sys.stderr,
    )
    if scan.outcome == "paused":
        carry_on = f" To carry on: aws-enum resume {scan.id}" if scan.status == "paused" else ""
        print(f"{scan.note}{carry_on}", file=sys.stderr)
    if out:
        store.export_file(scan.id, out)
        print(out)
    else:
        print(f"Saved as {scan.id} in {store.folder}. Open the UI to read it, or add --out for a JSON file.")
    return 3 if scan.outcome == "paused" else 0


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
    _install_docs()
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
        if any(scan.status == "running" for scan in app.config["RUNNING"].values()):
            print(
                "\nA scan was running. Every finished account was kept. Start AWS Enum again and choose Resume "
                "to carry on.",
                flush=True,
            )
            os._exit(0)  # the scan is in the middle of requests, and waiting for them helps nobody
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
