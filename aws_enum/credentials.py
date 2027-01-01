"""Which AWS credentials the page uses: a local profile, or temporary ones pasted in.

Pasted credentials live in this object and nowhere else. They are never written to disk, sent to the browser
or added to a scan, and they are gone when aws-enum stops.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading

import boto3

from .permissions import guard
from .scanner import ScanError, open_session

_FIELDS = {
    "accesskeyid": "key",
    "secretaccesskey": "secret",
    "sessiontoken": "token",
}
# Matches `export AWS_X="..."`, `SET AWS_X=...`, `$Env:AWS_X="..."` and `aws_x = ...`.
_ASSIGNMENT = re.compile(r"(?:\b|_|:)(?:aws_)?(\w+)\s*=\s*[\"']?([^\"'\s;]+)", re.IGNORECASE)
_LOGIN_SECONDS = 600


def parse(pasted: str) -> dict[str, str]:
    """Read the formats that AWS hands out: the access portal's three options, and export-credentials JSON."""
    try:
        document = json.loads(pasted)
        pairs = list((document.get("Credentials") or document).items())
    except (ValueError, AttributeError):
        pairs = _ASSIGNMENT.findall(pasted)
    found = {}
    for name, value in pairs:
        field = _FIELDS.get(re.sub(r"^aws|_", "", str(name).lower()))
        if field and isinstance(value, str):
            found[field] = value
    if "key" not in found or "secret" not in found:
        raise ScanError(
            "No AWS credentials were found in that text. Paste the whole block. Help shows where to get it."
        )
    if "token" not in found or found["key"].startswith("AKIA"):
        raise ScanError(
            "These are long-lived keys, or the session token is missing. Only temporary credentials can be pasted "
            "here. They come with a session token."
        )
    return found


def _profile_settings() -> dict[str, dict]:
    return boto3.Session()._session.full_config.get("profiles", {})


def sso_profile(name: str, settings: dict[str, dict]) -> str:
    """The single sign-on profile behind a profile, following source_profile, or "" if there is none."""
    for _ in range(5):
        found = settings.get(name or "default", {})
        if "sso_session" in found or "sso_start_url" in found:
            return name or "default"
        following = found.get("source_profile")
        if not following or following == name:
            return ""
        name = following
    return ""


class Credentials:
    def __init__(self):
        self._lock = threading.Lock()
        self._profile = ""
        self._pasted: dict[str, str] | None = None
        self._login = {"status": "idle", "output": ""}

    @property
    def label(self) -> str:
        """How a scan names the credentials it used."""
        return "pasted credentials" if self._pasted else self._profile

    def describe(self) -> dict:
        """What the page may know. Never includes a credential."""
        settings = _profile_settings()
        return {
            "profiles": [{"name": name, "sso": bool(sso_profile(name, settings))} for name in settings],
            "default_sso": bool(sso_profile("", settings)),
            "profile": self._profile,
            "pasted": self._pasted is not None,
        }

    def use_profile(self, name: str) -> None:
        open_session(name)  # an unknown name is refused before anything changes
        with self._lock:
            self._profile, self._pasted = name, None

    def paste(self, text: str, check) -> dict:
        """Keep pasted credentials only if AWS accepts them. `check` takes a session and returns the identity."""
        found = parse(text)
        identity = check(self._build(found))
        with self._lock:
            self._pasted = found
        return identity

    def forget(self) -> None:
        with self._lock:
            self._pasted = None

    def session(self):
        with self._lock:
            pasted, profile = self._pasted, self._profile
        if pasted:
            return self._build(pasted)
        session = open_session(profile)
        if session._session.get_scoped_config().get("mfa_serial"):
            # botocore would ask for the code in the terminal, where nobody using the browser would see it.
            raise ScanError(
                "This profile asks for an MFA code, which the page cannot pass on. Use single sign-on, or run "
                "`aws configure export-credentials` for this profile and paste the result under Credentials."
            )
        return session

    @staticmethod
    def _build(found: dict[str, str]):
        session = boto3.Session(found["key"], found["secret"], found["token"])
        guard(session)
        return session

    # Single sign-on is left to the AWS CLI, so the password and MFA stay between the browser and AWS.

    def login(self) -> dict:
        profile = sso_profile(self._profile, _profile_settings())
        if not profile:
            raise ScanError("This profile does not use single sign-on.")
        program = shutil.which("aws")
        if not program:
            raise ScanError(
                f"The AWS CLI is not installed here. Install it, then run `aws sso login --profile {profile}`."
            )
        with self._lock:
            if self._login["status"] == "running":
                return dict(self._login)
            self._login = {"status": "running", "output": ""}
        process = subprocess.Popen(
            [program, "sso", "login", f"--profile={profile}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        threading.Thread(target=self._follow, args=(process,), daemon=True).start()
        return self.login_status()

    def _follow(self, process: subprocess.Popen) -> None:
        timer = threading.Timer(_LOGIN_SECONDS, process.kill)
        timer.start()
        for line in process.stdout:
            with self._lock:
                self._login["output"] = (self._login["output"] + line)[-2000:]
        code = process.wait()
        timer.cancel()
        with self._lock:
            self._login["status"] = "failed" if code else "done"

    def login_status(self) -> dict:
        with self._lock:
            return dict(self._login)
