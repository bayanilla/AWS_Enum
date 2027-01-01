#!/bin/sh
# Sets up AWS Enum the first time, then opens it. Run it again any time to start the tool.
#
#   ./start.sh           open the tool
#   ./start.sh --demo    open it with a simulated organization, no AWS account needed
#
# Anything else you add is passed to `aws-enum ui`, for example --port 8800.
# Everything is installed in .venv inside this folder. Nothing else on the computer changes.
set -eu
cd "$(dirname "$0")"

venv=.venv
# A copy of pyproject.toml from the last full install. If it differs, install again.
stamp=$venv/.aws-enum-installed

new_enough() {
    "$1" -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1
}

if ! new_enough "$venv/bin/python" || ! "$venv/bin/python" -m pip --version >/dev/null 2>&1; then
    # The python3 that comes with macOS is often too old, so look for newer ones by name too.
    python=
    for name in python3 python3.14 python3.13 python3.12 python3.11 python3.10 \
        /opt/homebrew/bin/python3 /usr/local/bin/python3; do
        if new_enough "$name"; then
            python=$name
            break
        fi
    done
    if [ -z "$python" ]; then
        echo "AWS Enum needs Python 3.10 or later. This computer has: $(python3 --version 2>&1 || true)" >&2
        echo "Install it from https://www.python.org/downloads/ and run this script again." >&2
        exit 1
    fi
    echo "Setting up for the first time, with $("$python" --version)."
    rm -f "$stamp"
    "$python" -m venv --clear "$venv"
fi

if ! cmp -s pyproject.toml "$stamp"; then
    echo "Installing what the tool needs. This can take a few minutes."
    if ! "$venv/bin/python" -m pip install -qq --disable-pip-version-check -e '.[demo]'; then
        echo "The install did not finish. Check your internet connection and run this script again." >&2
        exit 1
    fi
    cp pyproject.toml "$stamp"
fi

exec "$venv/bin/python" -m aws_enum ui "$@"
