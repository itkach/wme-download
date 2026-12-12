"""Tests of wme_download.py against a fake of the Wikimedia Enterprise API,
made after https://enterprise.wikimedia.com/docs/snapshot/#resumable-downloads:
downloads redirect to storage on another host, which takes Range requests
and rejects the API's bearer token. curl does the downloads, as for real."""

import http.server
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import wme_download

USERNAME = "user"
PASSWORD = "secret"
SNAPSHOT = "xxwiki_namespace_0"
CHUNKS = {f"{SNAPSHOT}_chunk_{i}": os.urandom(100_000 + i) for i in range(2)}
WHOLE = os.urandom(150_000)


class Fake:
    """What the fake API serves, and what it was asked."""

    def __init__(self):
        self.files = {**CHUNKS, SNAPSHOT: WHOLE}
        self.etags = {name: f"etag-{name}" for name in self.files}
        self.version = "v1"
        self.access_tokens = set()
        self.refresh_tokens = set()
        self.issued = 0
        self.logins = 0
        self.refreshes = 0
        self.requests = []  # (method, path, Range header)
        self.tokens_at_storage = 0
        # Bytes of a file to send on its next request before closing the
        # connection, by name
        self.cut = {}

    def issue(self):
        self.issued += 1
        token = f"access-{self.issued}"
        self.access_tokens.add(token)
        return token

    def info(self):
        return {
            "identifier": SNAPSHOT,
            "version": self.version,
            "date_modified": "2026-12-01T00:00:00Z",
            "size": {"value": 0.35, "unit_text": "MB"},
            "chunks": list(CHUNKS),
        }


def handler(fake: Fake):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body=b"", headers=()):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def send_json(self, value):
            self.send(200, json.dumps(value).encode(), [("Content-Type", "application/json")])

        def authorized(self):
            header = self.headers.get("Authorization", "")
            if header.removeprefix("Bearer ") in fake.access_tokens:
                return True
            self.send(401)
            return False

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            fake.requests.append(("POST", self.path, None))
            if self.path == "/v1/login":
                if body != {"username": USERNAME, "password": PASSWORD}:
                    return self.send(401)
                fake.logins += 1
                refresh = f"refresh-{fake.logins}"
                fake.refresh_tokens.add(refresh)
                return self.send_json(
                    {"access_token": fake.issue(), "refresh_token": refresh, "expires_in": 86400}
                )
            if self.path == "/v1/token-refresh":
                if body.get("refresh_token") not in fake.refresh_tokens:
                    return self.send(401)
                fake.refreshes += 1
                return self.send_json({"access_token": fake.issue(), "expires_in": 86400})
            self.send(404)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            fake.requests.append((self.command, self.path, self.headers.get("Range")))
            if self.path.startswith("/storage/"):
                return self.storage(self.path.removeprefix("/storage/"))
            if self.path == f"/v2/snapshots/{SNAPSHOT}":
                return self.authorized() and self.send_json(fake.info())
            match = re.fullmatch(rf"/v2/snapshots/{SNAPSHOT}(?:/chunks/(\w+))?/download", self.path)
            if not match:
                return self.send(404)
            if not self.authorized():
                return
            name = match.group(1) or SNAPSHOT
            etag = ("ETag", f'"{fake.etags[name]}"')
            if self.command == "HEAD":
                self.send_response(200)
                self.send_header("Content-Length", str(len(fake.files[name])))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header(*etag)
                self.end_headers()
                return
            port = self.server.server_address[1]
            self.send(307, headers=[("Location", f"http://localhost:{port}/storage/{name}"), etag])

        def storage(self, name):
            if "Authorization" in self.headers:
                fake.tokens_at_storage += 1
                return self.send(400)
            content = fake.files[name]
            start = 0
            if self.headers.get("Range"):
                start = int(re.fullmatch(r"bytes=(\d+)-", self.headers["Range"]).group(1))
                if start >= len(content):
                    return self.send(416, headers=[("Content-Range", f"bytes */{len(content)}")])
            body = content[start:]
            self.send_response(206 if start else 200)
            if start:
                self.send_header("Content-Range", f"bytes {start}-{len(content) - 1}/{len(content)}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if name in fake.cut:
                self.wfile.write(body[: fake.cut.pop(name)])
                self.close_connection = True
                return
            self.wfile.write(body)

    return Handler


def enter(test, context):
    """context entered for the rest of test"""
    value = context.__enter__()
    test.addCleanup(context.__exit__, None, None, None)
    return value


class DownloadTest(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        base = f"http://127.0.0.1:{self.server.server_address[1]}"
        tmp = Path(enter(self, tempfile.TemporaryDirectory()))
        self.out = tmp / "out"
        self.config_file = tmp / "config" / "wme-download" / "config.json"
        self.token_file = self.config_file.with_name("tokens.json")
        for name, value in {
            "API_URL": f"{base}/v2/",
            "AUTH_URL": f"{base}/v1/",
            "TOKEN_FILE": self.token_file,
            "CONFIG_FILE": self.config_file,
            "FIRST_WAIT": 0,
            "WAIT_AFTER_429": 0,
            "keyring_module": lambda: None,
        }.items():
            enter(self, mock.patch.object(wme_download, name, value))
        # Output, curl's progress bars included
        devnull = enter(self, open(os.devnull, "w"))
        enter(self, mock.patch("sys.stdout", new=devnull))
        enter(self, mock.patch("sys.stderr", new=devnull))
        run = subprocess.run
        enter(self, mock.patch("subprocess.run", lambda *a, **kw: run(*a, stderr=devnull, **kw)))
        enter(self, mock.patch.dict(os.environ))
        for name in ("WME_USERNAME", "WME_PASSWORD"):
            os.environ.pop(name, None)

    def session(self):
        return wme_download.Session(USERNAME, lambda: PASSWORD, wme_download.TokenStore())

    def chunks(self):
        wme_download.download_chunks(self.session(), SNAPSHOT, self.out)

    def requests(self, method, prefix):
        return [r for r in self.fake.requests if r[0] == method and r[1].startswith(prefix)]

    def assert_chunks(self):
        for name, content in CHUNKS.items():
            self.assertEqual((self.out / f"{name}.tar.gz").read_bytes(), content)
        self.assertEqual(list(self.out.glob("*.part")), [])
        self.assertEqual(self.fake.tokens_at_storage, 0)

    def test_chunks(self):
        self.chunks()
        self.assert_chunks()
        info = json.loads((self.out / wme_download.SNAPSHOT_INFO).read_text())
        self.assertEqual((info["identifier"], info["version"]), (SNAPSHOT, "v1"))
        self.assertEqual(self.fake.logins, 1)

    def test_snapshot(self):
        wme_download.download_snapshot(self.session(), SNAPSHOT, self.out)
        self.assertEqual((self.out / f"{SNAPSHOT}.tar.gz").read_bytes(), WHOLE)
        self.assertEqual(self.fake.tokens_at_storage, 0)

    def test_downloaded_files_not_requested(self):
        self.chunks()
        self.fake.requests.clear()
        self.chunks()
        self.assertEqual(self.requests("HEAD", "/v2/"), [])
        self.assertEqual(self.requests("GET", "/storage/"), [])
        self.assertEqual(self.fake.logins, 1)

    def test_resume(self):
        name = next(iter(CHUNKS))
        self.fake.cut[name] = 30_000
        self.chunks()
        self.assert_chunks()
        self.assertEqual(
            [r[2] for r in self.requests("GET", f"/storage/{name}")], [None, "bytes=30000-"]
        )

    def test_resume_on_next_run(self):
        name = next(iter(CHUNKS))
        self.out.mkdir()
        (self.out / f"{name}.tar.gz.etag-{name}.part").write_bytes(CHUNKS[name][:40_000])
        self.chunks()
        self.assert_chunks()
        self.assertEqual([r[2] for r in self.requests("GET", f"/storage/{name}")], ["bytes=40000-"])

    def test_complete_part(self):
        name = next(iter(CHUNKS))
        self.out.mkdir()
        (self.out / f"{name}.tar.gz.etag-{name}.part").write_bytes(CHUNKS[name])
        self.chunks()
        self.assert_chunks()
        self.assertEqual(self.requests("GET", f"/storage/{name}"), [])

    def test_changed_file(self):
        name = next(iter(CHUNKS))
        self.out.mkdir()
        stale = self.out / f"{name}.tar.gz.etag-earlier.part"
        stale.write_bytes(os.urandom(40_000))
        self.chunks()
        self.assert_chunks()
        self.assertFalse(stale.exists())
        self.assertEqual([r[2] for r in self.requests("GET", f"/storage/{name}")], [None])

    def test_other_version_refused(self):
        self.chunks()
        self.fake.version = "v2"
        with self.assertRaises(SystemExit):
            self.chunks()

    def test_unknown_snapshot_not_retried(self):
        with self.assertRaises(wme_download.Failure) as failure:
            wme_download.download_chunks(self.session(), "nowiki_namespace_0", self.out)
        self.assertEqual(failure.exception.status, 404)
        self.assertEqual(len(self.requests("GET", "/v2/")), 1)

    def test_tokens_kept(self):
        self.chunks()
        self.assertEqual(stat.S_IMODE(self.token_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.token_file.parent.stat().st_mode), 0o700)
        self.chunks()
        self.assertEqual((self.fake.logins, self.fake.refreshes), (1, 0))

    def test_password_needed_only_to_log_in(self):
        self.store_tokens(access_expires=0)

        def password():
            raise AssertionError("password asked for")

        wme_download.download_chunks(
            wme_download.Session(USERNAME, password, wme_download.TokenStore()), SNAPSHOT, self.out
        )
        self.assert_chunks()

    def store_tokens(self, **changes):
        self.session().token()
        store = wme_download.TokenStore()
        tokens = store.load(USERNAME)
        tokens.update(changes)
        store.save(USERNAME, tokens)

    def test_expiring_token_refreshed(self):
        self.store_tokens(access_expires=time.time() + 60)
        self.chunks()
        self.assertEqual((self.fake.logins, self.fake.refreshes), (1, 1))
        self.assertEqual(wme_download.TokenStore().load(USERNAME)["refreshes"], 1)

    def test_used_up_refresh_token(self):
        self.store_tokens(access_expires=0, refreshes=wme_download.REFRESH_TOKEN_USES)
        self.chunks()
        self.assertEqual((self.fake.logins, self.fake.refreshes), (2, 0))

    def test_rejected_refresh_token(self):
        self.store_tokens(access_expires=0)
        self.fake.refresh_tokens.clear()
        self.chunks()
        self.assertEqual((self.fake.logins, self.fake.refreshes), (2, 0))

    def test_rejected_access_token(self):
        self.store_tokens()
        self.fake.access_tokens.clear()
        self.chunks()
        self.assert_chunks()
        self.assertEqual((self.fake.logins, self.fake.refreshes), (1, 1))

    def login(self, username=USERNAME, password=PASSWORD):
        with mock.patch("builtins.input", lambda prompt: username), mock.patch(
            "getpass.getpass", lambda: password
        ):
            wme_download.login(wme_download.TokenStore())

    def test_login_with_keyring(self):
        passwords = {}
        keyring = types.SimpleNamespace(
            get_password=lambda service, username: passwords.get((service, username)),
            set_password=lambda service, username, password: passwords.update(
                {(service, username): password}
            ),
        )
        enter(self, mock.patch.object(wme_download, "keyring_module", lambda: keyring))
        self.login()
        self.assertEqual(wme_download.username(), USERNAME)
        self.assertEqual(passwords[(wme_download.PASSWORD_SERVICE, USERNAME)], PASSWORD)
        self.assertNotIn(PASSWORD, self.config_file.read_text())
        # Logging in again, when the tokens run out, takes the kept password
        self.fake.refresh_tokens.clear()
        self.fake.access_tokens.clear()
        store = wme_download.TokenStore()
        session = wme_download.Session(USERNAME, wme_download.password_source(USERNAME, store), store)
        wme_download.download_chunks(session, SNAPSHOT, self.out)
        self.assert_chunks()
        self.assertEqual(self.fake.logins, 2)

    def test_login_without_keyring(self):
        self.login()
        self.assertEqual(wme_download.username(), USERNAME)
        self.assertNotIn(PASSWORD, self.config_file.read_text())
        self.assertNotIn(PASSWORD, self.token_file.read_text())
        self.chunks()
        self.assertEqual(self.fake.logins, 1)

    def test_wrong_password(self):
        with self.assertRaises(wme_download.Failure):
            self.login(password="wrong")
        self.assertFalse(self.config_file.exists())

    def test_username(self):
        self.login()
        self.login(username="")
        self.assertEqual(self.fake.logins, 2)
        os.environ["WME_USERNAME"] = "other"
        self.assertEqual(wme_download.username(), "other")


class KeyringTest(unittest.TestCase):
    def keyring(self, fails=False):
        errors = types.ModuleType("keyring.errors")
        errors.KeyringError = type("KeyringError", (Exception,), {})
        keyring = types.ModuleType("keyring")
        keyring.errors = errors
        keyring.passwords = {}

        def get_password(service, username):
            if fails:
                raise errors.KeyringError("no keyring")
            return keyring.passwords.get((service, username))

        keyring.get_password = get_password
        keyring.set_password = lambda service, username, password: keyring.passwords.update(
            {(service, username): password}
        )
        enter(self, mock.patch.dict(sys.modules, {"keyring": keyring, "keyring.errors": errors}))
        return keyring

    def test_keyring(self):
        keyring = self.keyring()
        store = wme_download.TokenStore()
        store.save(USERNAME, {"access_token": "a"})
        self.assertEqual(store.load(USERNAME), {"access_token": "a"})
        self.assertIn((wme_download.TOKENS_SERVICE, USERNAME), keyring.passwords)

    def test_password_from_keyring(self):
        keyring = self.keyring()
        keyring.passwords[(wme_download.PASSWORD_SERVICE, USERNAME)] = PASSWORD
        enter(self, mock.patch.dict(os.environ, {"WME_PASSWORD": ""}))
        password = wme_download.password_source(USERNAME, wme_download.TokenStore())
        self.assertEqual(password(), PASSWORD)

    def test_password_from_environment(self):
        self.keyring()
        enter(self, mock.patch.dict(os.environ, {"WME_PASSWORD": "from environment"}))
        password = wme_download.password_source(USERNAME, wme_download.TokenStore())
        self.assertEqual(password(), "from environment")

    def test_no_password(self):
        self.keyring()
        enter(self, mock.patch.dict(os.environ, {"WME_PASSWORD": ""}))
        password = wme_download.password_source(USERNAME, wme_download.TokenStore())
        with self.assertRaises(SystemExit):
            password()

    def test_no_keyring_backend(self):
        self.keyring(fails=True)
        self.assertIsNone(wme_download.TokenStore().keyring)

    def test_no_keyring_package(self):
        enter(self, mock.patch.dict(sys.modules, {"keyring": None}))
        self.assertIsNone(wme_download.TokenStore().keyring)


if __name__ == "__main__":
    unittest.main()
