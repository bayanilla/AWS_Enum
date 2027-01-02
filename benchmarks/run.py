"""Measure a scan of a simulated organization: time, memory and whether every account got the right findings.

    python benchmarks/run.py --accounts 25

The AWS side is moto, which answers from memory in this process. The times show the tool's own work and how it
grows with the number of accounts. They do not show AWS response times or throttling.
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import simulate  # noqa: E402

from aws_enum import demo, scanner  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--accounts", type=int, default=25, help="member accounts, besides the management account"
    )
    parser.add_argument("--at-once", type=int, default=None, help="accounts scanned at the same time")
    parser.add_argument(
        "--delay", type=float, default=0, help="seconds each AWS call takes, to stand for the network"
    )
    args = parser.parse_args()

    demo.start_empty()
    began = time.perf_counter()
    kinds = simulate.build(args.accounts)
    built = time.perf_counter() - began

    options = scanner.Options(organization=True, role=demo.ROLE, regions=simulate.REGIONS)
    if args.at_once is not None:
        options.accounts_at_once = args.at_once
    if args.delay:
        simulate.slow_down(args.delay)
    began = time.perf_counter()
    scan = scanner.run(scanner.new_scan(options), options)
    scanned = time.perf_counter() - began
    result = scan.to_dict()
    wrong = simulate.wrong_accounts(result, kinds)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1024 if sys.platform != "darwin" else 1024 * 1024
    )
    print(
        json.dumps(
            {
                "accounts": len(kinds),
                "accounts_at_once": options.accounts_at_once,
                "seconds_each_call_waits": args.delay,
                "status": result["status"],
                "accounts_done": sum(a["status"] == "done" for a in result["accounts"]),
                "assets": len(result["assets"]),
                "findings": len(result["findings"]),
                "accounts_with_wrong_findings": len(wrong),
                "seconds_to_build_simulation": round(built, 1),
                "seconds_to_scan": round(scanned, 1),
                "seconds_per_account": round(scanned / len(kinds), 2),
                "peak_memory_mb": round(peak),
            },
            indent=2,
        )
    )
    return 1 if wrong or result["status"] != "done" else 0


if __name__ == "__main__":
    sys.exit(main())
