"""Open the page on a simulated organization of any size, to see how a large scan looks and behaves.

    python benchmarks/ui.py --accounts 100 --denied 3 --closed 1

Nothing is sent to AWS, and results go to a temporary folder. In the page, choose New scan, then Every account
in the organization. The role name is filled in.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import boto3  # noqa: E402
import simulate  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from aws_enum import demo  # noqa: E402
from aws_enum.server import create_app  # noqa: E402
from aws_enum.store import Store  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--accounts", type=int, default=50)
    parser.add_argument("--denied", type=int, default=0, help="accounts where the role cannot be used")
    parser.add_argument("--closed", type=int, default=0, help="accounts that are closed")
    parser.add_argument("--delay", type=float, default=0.05, help="seconds each AWS call takes")
    parser.add_argument("--port", type=int, default=8760)
    parser.add_argument("--key", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    demo.start_empty()
    members = [a for a, kind in simulate.build(args.accounts).items() if kind != "management"]
    for account in members[: args.closed]:
        boto3.client("organizations").close_account(AccountId=account)
    simulate.refuse(set(members[args.closed : args.closed + args.denied]))
    simulate.slow_down(args.delay)
    app = create_app(Store(Path(tempfile.mkdtemp(prefix="aws-enum-simulated-"))), key=args.key, demo=True)
    print(f"Open http://127.0.0.1:{args.port}/?key={app.config['KEY']}\nPress Ctrl+C to stop.")
    try:
        make_server("127.0.0.1", args.port, app, threaded=True).serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
