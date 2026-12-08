# Test cases for python.yml (semgrep --test). Not real code.
import hmac
import os
import subprocess

CONFIG = {}


class Web:
    def do_POST(self):
        # ruleid: py-write-route-before-auth
        if self.path == "/settings":
            save(self.rfile.read())
            return self.send(200, "saved")
        if not self.authed():
            return

    def do_PUT(self):
        # ok: py-write-route-before-auth
        if self.path == "/settings":
            if not self.ui_ok():
                return
            save(self.rfile.read())

    def do_DELETE(self):
        # ok: py-write-route-before-auth
        if self.path == "/item":
            if not check_login(self, "x"):
                return
            delete()

    def do_PATCH(self):
        if not self.authed():
            return
        # ok: py-write-route-before-auth
        if self.path == "/api/claim":
            claim()

    def same_origin(self):
        src = self.headers.get("Origin") or ""
        # ok: py-token-compare-not-constant-time
        return src == self.headers.get("Host", "")

    def do_GET(self):
        # ok: py-write-route-before-auth
        if self.path == "/":
            return self.send(200, "page")

    def authed(self):
        tok = CONFIG["worker_token"]
        # ruleid: py-token-compare-not-constant-time
        if not tok or self.headers.get("X-Token") != tok:
            return False
        # ok: py-token-compare-not-constant-time
        return hmac.compare_digest(self.headers.get("X-Token", "").encode(), tok.encode())


def page(server):
    # ruleid: py-secret-in-fstring
    cmd = f"install -Server '{server}' -Token '{CONFIG['worker_token']}'"
    # ok: py-secret-in-fstring
    note = f"port {CONFIG['port']}"
    # ruleid: py-secret-in-fstring
    line = f"key={os.environ.get('API_KEY', '')}"
    return cmd + note + line


def match(hosts, rules):
    # ruleid: py-host-suffix-match
    a = any(h.endswith(rh) for h in hosts for rh in rules)
    # ok: py-host-suffix-match
    b = any(h == rh or h.endswith("." + rh) for h in hosts for rh in rules)
    # ok: py-host-suffix-match
    c = "file.mkv".endswith(".mkv")
    return a, b, c


def run(name):
    # ruleid: py-subprocess-shell-true
    subprocess.run(f"echo {name}", shell=True)
    # ok: py-subprocess-shell-true
    subprocess.run(["echo", name])
