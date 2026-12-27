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


# ---- 2026-12-27: safe patterns seen in our own apps, each with a near miss that must stay flagged
def known_tools(svc, path, name):
    # ok: py-subprocess-full-env
    subprocess.run(["nvidia-smi", "--query-gpu=memory.used"], capture_output=True)
    # ok: py-subprocess-full-env
    subprocess.Popen(["/usr/sbin/sshd", "-D"])
    # ok: py-subprocess-full-env
    subprocess.run(["ssh-keygen", "-q", "-f", path], check=True)
    # ok: py-subprocess-full-env
    subprocess.run(["openssl", "x509", "-in", path, "-noout"], capture_output=True)
    # ruleid: py-subprocess-full-env
    subprocess.run(["openssl", "cms", "-verify", "-in", path])
    # ruleid: py-subprocess-full-env
    subprocess.run(["/tmp/ssh", path])
    # ruleid: py-subprocess-full-env
    subprocess.run(["ssh-wrapper", path])
    # ruleid: py-subprocess-full-env
    subprocess.run(["ffmpeg", "-i", path, "ssh"])
    # ruleid: py-subprocess-full-env
    subprocess.run([name, "ssh"])


def ssh_list(svc):
    cmd = ["ssh", "-i", svc["key"], svc["host"]]
    try:
        # ok: py-subprocess-full-env
        return subprocess.run(cmd, capture_output=True, timeout=9)
    except subprocess.TimeoutExpired:
        return None


def ssh_list_replaced(svc, path):
    cmd = ["ssh", svc["host"]]
    cmd = ["ffmpeg", "-i", path]
    # ruleid: py-subprocess-full-env
    return subprocess.run(cmd, capture_output=True)


def ssh_other_list(svc, path):
    cmd = ["ssh", svc["host"]]
    other = ["ffmpeg", "-i", path]
    # ruleid: py-subprocess-full-env
    return subprocess.run(other), cmd


class FlagFromPeer:
    def _secure(self):
        # ok: py-forwarded-header-untrusted
        return self.via_proxy and (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _gate(self):
        try:
            peer = norm_ip(self.client_address[0])
        except ValueError:
            return False
        self.via_proxy = in_nets(peer, TRUSTED)
        return True


class FlagFromAnything:
    def _secure(self):
        # ruleid: py-forwarded-header-untrusted
        return self.via_proxy and self.headers.get("X-Forwarded-Proto") == "https"

    def _gate(self):
        self.via_proxy = bool(self.headers.get("X-Forwarded-For-Us"))


class FlagFromAnyCall:
    def _secure(self):
        # ruleid: py-forwarded-header-untrusted
        return self.via_proxy and self.headers.get("X-Forwarded-Proto") == "https"

    def _gate(self):
        peer = self.client_address[0]
        self.via_proxy = log_peer(peer)


class OtherFlag:
    def _secure(self):
        # ruleid: py-forwarded-header-untrusted
        return self.enabled and self.headers.get("X-Forwarded-Proto") == "https"

    def _gate(self):
        peer = self.client_address[0]
        self.via_proxy = in_nets(peer, TRUSTED)


class OriginOnly:
    def _same_site(self):
        o = self.headers.get("Origin")
        if not o:
            return True
        # ok: py-forwarded-header-untrusted
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0]
        # ruleid: py-forwarded-header-untrusted
        self.who = self.headers.get("X-Forwarded-For")
        try:
            u = urllib.parse.urlsplit(o)
        except ValueError:
            return False
        return (u.scheme.lower(), u.netloc.lower()) == (proto.lower(), self.headers.get("Host"))

    def _cookie_flag(self):
        o = self.headers.get("Origin")
        # ruleid: py-forwarded-header-untrusted
        proto = self.headers.get("X-Forwarded-Proto") or "http"
        return "; Secure" if o and proto == "https" else ""


async def before_any_guard(request, limit):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@logging_app.middleware("http")
async def only_logs(request, call_next):
    if "transfer-encoding" in request.headers:
        log("chunked")
    return await call_next(request)


async def after_a_guard_that_only_logs(request, limit):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@passing_app.middleware("http")
async def lets_chunked_through(request: Request, call_next):
    if "transfer-encoding" in request.headers:
        return await call_next(request)
    return await call_next(request)


async def after_a_guard_that_lets_it_through(request, limit):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@passing_helper_app.middleware("http")
async def outer_passing(request: Request, call_next):
    return headers(await helper_passing(request, call_next))


async def helper_passing(request: Request, call_next):
    if "transfer-encoding" in request.headers:
        return await call_next(request)
    return JSONResponse({}, status_code=411)


async def after_a_helper_that_lets_it_through(request, limit):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@unused_helper_app.middleware("http")
async def passes_on(request: Request, call_next):
    return headers(await other(request, call_next))


async def not_called(request: Request, call_next):
    if "transfer-encoding" in request.headers:
        return JSONResponse({}, status_code=411)
    return await call_next(request)


async def after_a_helper_nobody_calls(request, limit):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@helper_app.middleware("http")
async def outer(request: Request, call_next):
    return headers(await checked(request, call_next))


async def checked(request: Request, call_next):
    """The check sits in a helper."""
    if request.url.path.startswith("/x"):
        return JSONResponse({}, status_code=403)
    if "transfer-encoding" in request.headers:
        return JSONResponse({}, status_code=411)
    return await call_next(request)


async def after_the_helper(request, limit):
    # ok: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


@app.middleware("http")
async def guard(request, call_next):
    if "transfer-encoding" in request.headers:
        return JSONResponse({}, status_code=411)
    return await call_next(request)


@app.post("/api/upload")
async def after_the_guard(request):
    # ok: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0)


@typed_app.middleware("http")
async def typed_guard(request: Request, call_next):
    """Same guard with a type on the request, as our apps write it."""
    path = request.url.path
    if "transfer-encoding" in request.headers:
        return JSONResponse({}, status_code=411)
    return await call_next(request)


async def after_the_typed_guard(request, limit):
    # ok: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0) > limit


public_app = FastAPI()
admin_app = FastAPI()


@admin_app.middleware("http")
async def admin_guard(request: Request, call_next):
    if "transfer-encoding" in request.headers:
        return JSONResponse({}, status_code=411)
    return await call_next(request)


@public_app.post("/upload")
async def on_the_app_without_a_guard(request):
    # ruleid: py-body-limit-content-length-only
    return int(request.headers.get("content-length") or 0)
