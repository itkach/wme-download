#!/usr/bin/env python3
"""Downloads Wikimedia Enterprise snapshots, resuming where a download stopped.

    wme_download.py login
    wme_download.py chunks enwiki_namespace_0 --out DIR
    wme_download.py snapshot itwiki_namespace_0 --out DIR

Needs curl, which does the transfers. login asks for the username, kept in
CONFIG_FILE, and the password, kept in the system keyring if the keyring
package is installed and the system has one; WME_USERNAME and WME_PASSWORD
take their place. The tokens logging in gets are kept for the next run, as
https://enterprise.wikimedia.com/docs/authentication/#token-lifecycle asks:
in the system keyring too, or else in a file only the user can read.
"""

from __future__ import annotations

import argparse
import getpass
import glob
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Optional

AUTH_URL = "https://auth.enterprise.wikimedia.com/v1/"
API_URL = "https://api.enterprise.wikimedia.com/v2/"

# The keyring's entries of passwords and of tokens, by username
PASSWORD_SERVICE = "wme-download"
TOKENS_SERVICE = "wme-download-tokens"
CONFIG_FILE = (
    Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "wme-download" / "config.json"
)
TOKEN_FILE = CONFIG_FILE.with_name("tokens.json")

# A refresh token lasts 90 days or 90 refreshes, an access token 24 hours
REFRESH_TOKEN_LIFETIME = 90 * 24 * 3600
REFRESH_TOKEN_USES = 90
# How long before a token expires to stop using it
EXPIRY_MARGIN = 3600

# Attempts in a row that don't get a file any further, and the waits
# between them, doubling
ATTEMPTS = 10
FIRST_WAIT = 5
LONGEST_WAIT = 300
# The least to wait after a 429: the free account's 10 requests a second,
# or a monthly limit, which waiting won't help
WAIT_AFTER_429 = 60

# The snapshot a download directory holds files of
SNAPSHOT_INFO = "_snapshot_info.json"


class Failure(Exception):
    """A request that failed: status is its HTTP status, None if it got none."""

    def __init__(self, status: Optional[int], message: str):
        super().__init__(message)
        self.status = status


def keyring_module():
    """The keyring package, if it's installed and the system has a keyring."""
    try:
        import keyring
        from keyring.errors import KeyringError
    except ImportError:
        return None
    try:
        keyring.get_password(TOKENS_SERVICE, "")
    except KeyringError:
        return None
    return keyring


class TokenStore:
    """Tokens by username, in the system keyring or in TOKEN_FILE."""

    def __init__(self):
        self.keyring = keyring_module()

    def where(self) -> str:
        return "the system keyring" if self.keyring else str(TOKEN_FILE)

    def load(self, username: str) -> Optional[dict]:
        if self.keyring:
            stored = self.keyring.get_password(TOKENS_SERVICE, username)
            return json.loads(stored) if stored else None
        return self._read_file().get(username)

    def save(self, username: str, tokens: dict):
        if self.keyring:
            self.keyring.set_password(TOKENS_SERVICE, username, json.dumps(tokens))
            return
        everyone = self._read_file()
        everyone[username] = tokens
        TOKEN_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        new = TOKEN_FILE.with_name(TOKEN_FILE.name + ".new")
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(everyone, f)
        os.replace(new, TOKEN_FILE)

    def _read_file(self) -> dict:
        try:
            return json.loads(TOKEN_FILE.read_text())
        except FileNotFoundError:
            return {}


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Makes a redirect an error: urllib would send the Authorization header
    on to wherever it leads."""

    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirects)


def request(method: str, url: str, token: Optional[str] = None, body: Optional[dict] = None):
    """The response headers, and the JSON body, if any."""
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with OPENER.open(urllib.request.Request(url, data, headers, method=method), timeout=60) as r:
            content = r.read()
            return r.headers, json.loads(content) if content else None
    except urllib.error.HTTPError as e:
        raise Failure(e.code, f"{method} {url}: {e.code} {e.reason}") from e
    except (urllib.error.URLError, OSError) as e:
        raise Failure(None, f"{method} {url}: {e}") from e


def password_source(username: str, store: TokenStore) -> Callable[[], str]:
    """Gets username's password from WME_PASSWORD or the keyring."""

    def password() -> str:
        found = os.environ.get("WME_PASSWORD")
        if not found and store.keyring:
            found = store.keyring.get_password(PASSWORD_SERVICE, username)
        if not found:
            command = os.path.basename(sys.argv[0])
            sys.exit(f"Logging in needs the password of {username}: run {command} login")
        return found

    return password


class Session:
    """Access tokens for username, reusing and refreshing stored ones, and
    logging in with password() when they can't be."""

    def __init__(self, username: str, password: Callable[[], str], store: TokenStore):
        self.username = username
        self.password = password
        self.store = store

    def token(self, renew: bool = False) -> str:
        """An access token: the stored one, unless renew, or a new one."""
        tokens = self.store.load(self.username)
        now = time.time()
        if tokens and not renew and tokens["access_expires"] - now > EXPIRY_MARGIN:
            return tokens["access_token"]
        if (
            tokens
            and tokens["refresh_expires"] - now > EXPIRY_MARGIN
            and tokens["refreshes"] < REFRESH_TOKEN_USES
        ):
            try:
                _, r = request(
                    "POST",
                    AUTH_URL + "token-refresh",
                    body={"username": self.username, "refresh_token": tokens["refresh_token"]},
                )
            except Failure as e:
                # Not a refresh token the server takes: log in for a new one
                if e.status not in (400, 401, 403, 429):
                    raise
            else:
                tokens.update(
                    access_token=r["access_token"],
                    access_expires=now + r["expires_in"],
                    refreshes=tokens["refreshes"] + 1,
                )
                self.store.save(self.username, tokens)
                return tokens["access_token"]
        return self.login()

    def login(self) -> str:
        """A new access token, from logging in."""
        now = time.time()
        _, r = request(
            "POST", AUTH_URL + "login", body={"username": self.username, "password": self.password()}
        )
        tokens = {
            "access_token": r["access_token"],
            "access_expires": now + r["expires_in"],
            "refresh_token": r["refresh_token"],
            "refresh_expires": now + REFRESH_TOKEN_LIFETIME,
            "refreshes": 0,
        }
        self.store.save(self.username, tokens)
        return tokens["access_token"]


def with_retries(label: str, attempt: Callable[[bool], object], progress: Callable[[], int] = lambda: 0):
    """attempt(renew) until it succeeds, renew being whether to renew the
    access token, after a 401. Gives up after ATTEMPTS in a row that fail
    without progress growing, on a 401 with a renewed token, and on other
    errors retrying can't fix."""
    failures = 0
    wait = FIRST_WAIT
    renew = False
    while True:
        before = progress()
        try:
            return attempt(renew)
        except Failure as e:
            if e.status == 401:
                if renew:
                    raise
                renew = True
                continue
            renew = False
            if e.status is not None and 400 <= e.status < 500 and e.status not in (401, 408, 429):
                raise
            if progress() > before:
                failures = 0
                wait = FIRST_WAIT
            failures += 1
            if failures == ATTEMPTS:
                raise
            pause = max(wait, WAIT_AFTER_429) if e.status == 429 else wait
            print(f"{label}: {e}; trying again in {pause} s", file=sys.stderr)
            time.sleep(pause)
            wait = min(wait * 2, LONGEST_WAIT)


def curl(token: str, url: str, output: Path):
    """Downloads url into output, continuing from output's size. curl gets
    the token through its standard input, not its command line, and drops
    it when the API redirects to the file's storage."""
    command = [
        "curl",
        "--fail",
        "--location",
        "--continue-at", "-",
        "--output", str(output),
        "--config", "-",
        "--write-out", "%{http_code}",
        "--progress-bar",
        "--connect-timeout", "60",
        # A connection that stalls is given up on, to try again
        "--speed-limit", "1024",
        "--speed-time", "120",
        url,
    ]
    config = f'header = "Authorization: Bearer {token}"\n'
    result = subprocess.run(command, input=config, stdout=subprocess.PIPE, text=True)
    if result.returncode == 0:
        return
    status = int(result.stdout) if result.stdout.strip().isdigit() else 0
    # Nothing left to download: the size check that follows decides
    if status == 416:
        return
    raise Failure(status or None, f"curl exited with {result.returncode}, HTTP status {status or 'none'}")


def part_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def download(session: Session, path: str, dest: Path, label: str):
    """Downloads the API path's file to dest, through dest.ETAG.part, which
    a download of the same file, unchanged, resumes."""
    if dest.exists():
        print(f"{label}: already downloaded")
        return
    parts = []

    def attempt(renew: bool):
        token = session.token(renew)
        headers, _ = request("HEAD", API_URL + path, token)
        length = int(headers["Content-Length"])
        etag = headers["ETag"].strip('"')
        part = dest.with_name(f"{dest.name}.{etag}.part")
        parts[:] = [part]
        for other in dest.parent.glob(glob.escape(dest.name) + ".*.part"):
            if other != part:
                print(f"{label}: the file changed since {other.name}, deleting it")
                other.unlink()
        if part_size(part) > length:
            part.unlink()
        if part_size(part) < length:
            if part_size(part):
                print(f"{label}: resuming at {part_size(part):,} of {length:,} bytes")
            else:
                print(f"{label}: downloading {length:,} bytes")
            curl(token, API_URL + path, part)
        size = part_size(part)
        if size != length:
            raise Failure(None, f"got {size:,} of {length:,} bytes")
        part.rename(dest)
        print(f"{label}: done, {length:,} bytes")

    with_retries(label, attempt, lambda: part_size(parts[0]) if parts else 0)


def snapshot_info(session: Session, identifier: str) -> dict:
    return with_retries(
        identifier, lambda renew: request("GET", API_URL + f"snapshots/{identifier}", session.token(renew))[1]
    )


def claim(out: Path, info: dict):
    """Records in out the snapshot it holds files of, refusing a different
    version of it, so files of two versions don't end up together."""
    out.mkdir(parents=True, exist_ok=True)
    recorded_path = out / SNAPSHOT_INFO
    if recorded_path.exists():
        recorded = json.loads(recorded_path.read_text())
        if recorded.get("version") != info["version"] and any(out.glob("*.tar.gz")):
            sys.exit(
                f"{out} has files of version {recorded.get('version')} of {info['identifier']}, "
                f"which is now at version {info['version']}: download it into another directory"
            )
    recorded_path.write_text(
        json.dumps(
            {
                "identifier": info["identifier"],
                "version": info["version"],
                "date_modified": info.get("date_modified"),
            },
            indent=2,
        )
    )


def describe(info: dict) -> str:
    size = info.get("size") or {}
    return f"{info['identifier']} of {info.get('date_modified')}, {size.get('value')} {size.get('unit_text')}"


def saved_username() -> Optional[str]:
    try:
        return json.loads(CONFIG_FILE.read_text()).get("username")
    except FileNotFoundError:
        return None


def username() -> Optional[str]:
    return os.environ.get("WME_USERNAME") or saved_username()


def login(store: TokenStore):
    """Asks for the username and password, logs in, and keeps them."""
    known = username()
    entered = input(f"Username [{known}]: " if known else "Username: ").strip() or known
    if not entered:
        sys.exit("No username")
    password = getpass.getpass()
    Session(entered, lambda: password, store).login()
    if entered != saved_username():
        CONFIG_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        CONFIG_FILE.write_text(json.dumps({"username": entered}, indent=2))
    print(f"Logged in. The username is kept in {CONFIG_FILE}, the tokens in {store.where()}.")
    if store.keyring:
        store.keyring.set_password(PASSWORD_SERVICE, entered, password)
        print("The password is kept in the system keyring.")
    else:
        print(
            "The password isn't kept, with no system keyring: "
            "log in again when the tokens run out, in 90 days."
        )


def download_chunks(session: Session, identifier: str, out: Path):
    info = snapshot_info(session, identifier)
    chunks = info.get("chunks")
    if not chunks:
        sys.exit(f"{identifier} has no chunks: download it with the snapshot command")
    claim(out, info)
    print(f"{describe(info)}, in {len(chunks)} chunks, into {out}")
    for i, chunk in enumerate(chunks, 1):
        download(
            session,
            f"snapshots/{identifier}/chunks/{chunk}/download",
            out / f"{chunk}.tar.gz",
            f"[{i}/{len(chunks)}] {chunk}",
        )


def download_snapshot(session: Session, identifier: str, out: Path):
    info = snapshot_info(session, identifier)
    claim(out, info)
    print(f"{describe(info)}, into {out}")
    download(session, f"snapshots/{identifier}/download", out / f"{identifier}.tar.gz", identifier)


def main():
    parser = argparse.ArgumentParser(
        description="Download Wikimedia Enterprise snapshots, resuming where a download stopped."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "login",
        help="log in, keeping the username and password",
        description="Log in, keeping the username and password for logging in again.",
    )
    for name, function, help in (
        ("chunks", download_chunks, "download a snapshot's chunks, each a file"),
        ("snapshot", download_snapshot, "download a snapshot as one file"),
    ):
        command = commands.add_parser(name, help=help, description=help, allow_abbrev=False)
        command.set_defaults(function=function)
        command.add_argument("identifier", help="the snapshot's identifier, such as enwiki_namespace_0")
        command.add_argument(
            "--out", type=Path, help="the directory to download into (default: ./IDENTIFIER)"
        )
    args = parser.parse_args()

    store = TokenStore()
    try:
        if args.command == "login":
            login(store)
            return
        user = username()
        if not user:
            sys.exit(f"Run {os.path.basename(sys.argv[0])} login first")
        if not shutil.which("curl"):
            sys.exit("curl is needed to download")
        print(f"Tokens are kept in {store.where()}")
        session = Session(user, password_source(user, store), store)
        args.function(session, args.identifier, args.out or Path(args.identifier))
    except Failure as e:
        sys.exit(str(e))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
