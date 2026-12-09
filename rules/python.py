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
    # ruleid: py-subprocess-shell-true, py-subprocess-full-env
    subprocess.run(f"echo {name}", shell=True)
    # ok: py-subprocess-shell-true
    subprocess.run(["echo", name], env=child_env())


# ---- 2026-12 weekly AI audit rules
def probe(path):
    # ruleid: py-subprocess-full-env
    subprocess.run(["ffprobe", path], capture_output=True)
    # ruleid: py-subprocess-full-env
    p = subprocess.Popen(["ffmpeg", "-i", path])
    # ok: py-subprocess-full-env
    subprocess.run(["ffprobe", path], capture_output=True, env=child_env())
    return p


def tracker_ok(h, sources):
    # ruleid: py-host-substring-match
    a = any(s in h for s in sources)
    # ok: py-host-substring-match
    b = any(h == s or h.endswith("." + s) for s in sources)
    # ok: py-host-substring-match
    c = any(s in names for s in sources)
    return a, b, c


class Web:
    def scheme_bad(self):
        # ruleid: py-forwarded-header-untrusted
        return self.headers.get("X-Forwarded-Proto", "http")

    def scheme_good(self):
        if self.client_address[0] in TRUSTED_PROXIES:
            # ok: py-forwarded-header-untrusted
            return self.headers.get("X-Forwarded-Proto", "http")
        return "http"

    def scheme_good_after(self):
        # ok: py-forwarded-header-untrusted
        proto = self.headers.get("X-Forwarded-Proto", "")
        if proto == "https" and peer_trusted(self.client_address[0]):
            return proto
        return "http"


def scheme_asgi(request):
    # ok: py-forwarded-header-untrusted
    proto = request.headers.get("x-forwarded-proto", "")
    peer = request.client.host if request.client else ""
    return proto if peer_trusted(peer) else "http"


class Handler:
    def body(self):
        # ok: py-body-limit-content-length-only
        return int(self.headers.get("Content-Length") or 0)


def x265_bad(text):
    # ruleid: py-split-every-second-word
    return any(k.startswith(FILE_KEYS) for k in re.split(r"[:=]", text)[::2])


def x265_good(text):
    # ok: py-split-every-second-word
    return any(i.split("=", 1)[0].startswith(FILE_KEYS) for i in text.split(":"))


async def guard_bad(request, limit):
    # ruleid: py-body-limit-content-length-only
    too_big = int(request.headers.get("content-length") or 0) > limit
    return too_big


async def guard_good(request, limit):
    if "transfer-encoding" in request.headers:
        return 411
    # ok: py-body-limit-content-length-only
    too_big = int(request.headers.get("content-length") or 0) > limit
    return too_big
