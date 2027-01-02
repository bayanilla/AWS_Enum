# Development

[Back to the README](README.md)

```sh
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

To add a service, write a collector in `aws_enum/collect_regional.py` or `collect_global.py`, and add its API calls to `aws_enum/permissions.py`.
