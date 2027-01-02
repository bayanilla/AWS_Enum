# Development

[Back to the README](README.md)

```sh
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

To add a service, write a collector in `aws_enum/collect_regional.py` or `collect_global.py`, and add its API calls to `aws_enum/permissions.py`.

## The assistant

`aws_enum/assistant.py` chooses the scan records for a question, and `aws_enum/docs.py` builds and searches the AWS documentation index. Like the page, the assistant asks the store small questions (`Store.summary`, `Store.asset`, `Store.named`) and must never need a whole scan. The model gets no tools. Anything that goes to a cloud model passes through `Redactor` first.

The assistant is off by default (`Settings.on`). In the page, anything with the class `assistant-only` shows only while it is on. It gives no advice on fixes: `aws_enum/fixes.py` holds the AWS page for each finding and takes advice out of a model's answer. A new finding needs a page there, and a test fails without one. Add wording that gets past the check to `tests/test_fixes.py` first.

The index in `docs-index/` is a data file under CC BY-SA 4.0. [Its README](docs-index/README.md) says how to build it again. `container/Dockerfile` and `compose.yaml` hold the local model. Its name is `DEFAULT_LOCAL_MODEL` in `aws_enum/assistant.py`. To change the default, change it there, in those two files and in `docs/ASSISTANT.md`: a test fails until all four agree.

## Large organizations

`benchmarks/` scans a simulated organization of any size, in which every account's right findings are known beforehand. Run these after a change to the scanner or the store:

```sh
python benchmarks/acceptance.py scale --accounts 100      # time, memory, and that every account is right
python benchmarks/acceptance.py recovery --accounts 100   # kill it, stop it, kill it again, carry on each time, compare
python benchmarks/acceptance.py expiry --accounts 100     # the sign-in runs out twice, sign in again each time, compare
python benchmarks/acceptance.py same --accounts 25        # one at a time and five at once give the same results
python benchmarks/acceptance.py large --hosts 1600        # one account with many resources
python benchmarks/run.py --accounts 12 --delay 0.2        # with a wait on each call, to stand for the network
python benchmarks/ui.py --accounts 30 --denied 2 --closed 1   # the page on a simulated organization
cfn-lint deploy/aws-enum-readonly-role.yaml               # pip install cfn-lint
```

The simulator answers from memory in the same process, so it shares the processor with the scan. Times from it leave out AWS response times and throttling. Its own lists slow down as one account grows, so `large` reports the time for analysis and for saving apart.

Each account is collected and analyzed in a `Scan` of its own (`Scan.part`), then written by `Store.save_account` in one transaction. Nothing outside that transaction may add results for an account, or a resumed scan could save them twice. The one exception is the log sources that a scan notes as unknown for accounts it did not scan, and `save_account` removes those in the same transaction. Only a finished scan of an account replaces finished results. The page reads through `Store.summary` and the paged readers, and must never need a whole scan.

The screenshots in `docs/LARGE_ORGANIZATIONS.md` come from `benchmarks/ui.py` with the options above. The ones in the README come from `./start.sh --demo`.
