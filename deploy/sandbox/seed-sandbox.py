#!/usr/bin/env python3
"""Idempotent seed of the control-plane sandbox through the public API."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path

API = os.environ.get("IPSO_SANDBOX_API", "http://127.0.0.1:8080")
DEX = os.environ.get("IPSO_SANDBOX_DEX", "https://localhost:5556")
PASSWORD = os.environ.get("IPSO_SANDBOX_PASSWORD", "sandbox-dev-only")
ORG = "sandbox"
REPO = "sandbox/control-plane"
APPROVED_TITLE = "Keep sandbox buckets private"
PENDING_TITLE = "Require TLS on sandbox ingress"
PIN_NAME = "sandbox-agent"
PIN_REPO = "sandbox/control-plane"
PIN_ENV = "prod"


def die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def load_env(root: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    path = root / ".env"
    if not path.exists():
        path = root / ".env.example"
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value
    values.update({k: v for k, v in os.environ.items() if k.startswith("IPSO_")})
    return values


def ssl_context(ca_pem: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_pem))
    return ctx


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class DexHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, ctx: ssl.SSLContext) -> None:
        super().__init__(context=ctx)
        self._ctx = ctx

    def https_open(self, req):  # type: ignore[no-untyped-def]
        return self.do_open(self._connection, req)

    def _connection(self, host, **kwargs):  # type: ignore[no-untyped-def]
        import http.client

        hostname = host.split(":")[0]
        port = int(host.split(":")[1]) if ":" in host else 443
        if hostname == "dex":
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=self._ctx, timeout=15)
            conn._http_vsn_str = "HTTP/1.1"
            original = conn.connect

            def connect() -> None:
                original()
                sock = conn.sock
                conn.sock = self._ctx.wrap_socket(sock, server_hostname="dex")

            # HTTPSConnection already wraps with the URL host. Dial loopback and check the name dex.
            def connect_loopback() -> None:
                import socket

                sock = socket.create_connection(("127.0.0.1", port), 15)
                conn.sock = self._ctx.wrap_socket(sock, server_hostname="dex")

            conn.connect = connect_loopback  # type: ignore[method-assign]
            return conn
        return http.client.HTTPSConnection(host, context=self._ctx, timeout=15)


def request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    ctx: ssl.SSLContext | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    follow: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        if opener is not None:
            resp = opener.open(req, timeout=20)
        elif ctx is not None:
            resp = urllib.request.urlopen(req, context=ctx, timeout=20)
        else:
            resp = urllib.request.urlopen(req, timeout=20)
        with resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def wait_health() -> None:
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            status, _, _ = request("GET", API + "/healthz")
            if status in {200, 204}:
                return
        except OSError:
            pass
        time.sleep(2)
    die("the API did not become healthy")


def token(ctx: ssl.SSLContext, env: dict[str, str], username: str) -> str:
    form = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "scope": "openid",
            "username": username,
            "password": PASSWORD,
            "client_id": "ipso-api",
            "client_secret": env["IPSO_API_CLIENT_SECRET"],
        }
    ).encode()
    status, _, body = request(
        "POST",
        DEX + "/dex/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=form,
        ctx=ctx,
    )
    if status != 200:
        die(f"token for {username}: {status} {body.decode()}")
    access = json.loads(body).get("access_token")
    if not access:
        die(f"token for {username} held no access_token")
    return access


def api(
    method: str,
    path: str,
    bearer: str,
    payload: object | None = None,
) -> tuple[int, object]:
    headers = {"Authorization": "Bearer " + bearer}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    status, _, raw = request(method, API + path, headers=headers, body=body)
    if not raw:
        return status, None
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, raw.decode()


def bound(bearer: str) -> bool:
    status, _ = api("GET", "/v1/scopes", bearer)
    return status == 200


def cookie_header(headers: dict[str, str], previous: str) -> str:
    raw = headers.get("set-cookie", "")
    jar: dict[str, str] = {}
    if previous:
        for part in previous.split(";"):
            part = part.strip()
            if "=" in part:
                name, value = part.split("=", 1)
                jar[name] = value
    # urllib folds repeated Set-Cookie into one header joined by comma, which breaks cookie dates.
    # Read the first name=value of each cookie instead.
    if raw:
        for chunk in raw.split(","):
            first = chunk.split(";", 1)[0].strip()
            if "=" in first and not first.lower().startswith(("expires=", "max-age=", "path=", "samesite=")):
                name, value = first.split("=", 1)
                if name.lower() not in {"expires", "max-age", "path", "domain", "samesite"}:
                    jar[name] = value
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def follow_dex(opener: urllib.request.OpenerDirector, start: str, username: str) -> str:
    next_url = start
    login = ""
    page = b""
    for _ in range(8):
        status, headers, body = request("GET", next_url, opener=opener, follow=False)
        if status in {301, 302, 303, 307, 308}:
            location = headers.get("location", "")
            next_url = urllib.parse.urljoin(next_url, location)
            continue
        if status != 200:
            die(f"Dex answered {status} at {next_url}: {body.decode(errors='replace')}")
        login = next_url
        page = body
        break
    if not login:
        die("Dex did not show its login form")
    action = login
    marker = 'action="'
    html = page.decode(errors="replace")
    if marker in html:
        action = urllib.parse.urljoin(login, html.split(marker, 1)[1].split('"', 1)[0].replace("&amp;", "&"))
    form = urllib.parse.urlencode({"login": username, "password": PASSWORD}).encode()
    status, headers, body = request(
        "POST",
        action,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=form,
        opener=opener,
    )
    callback = ""
    posted_url = action
    for _ in range(6):
        if status not in {301, 302, 303, 307, 308}:
            die(f"Dex answered {status} to the login: {body.decode(errors='replace')[:400]}")
        location = urllib.parse.urljoin(posted_url, headers.get("location", ""))
        parsed = urllib.parse.urlparse(location)
        if parsed.hostname != "dex":
            callback = parsed.path + (("?" + parsed.query) if parsed.query else "")
            break
        posted_url = location
        status, headers, body = request("GET", location, opener=opener)
    if not callback.startswith("/auth/callback/dex?"):
        die(f"Dex sent the browser to {callback!r}")
    return callback


def accept_invitation(
    opener: urllib.request.OpenerDirector,
    token_value: str,
    username: str,
) -> None:
    status, headers, raw = request(
        "POST",
        API + "/auth/invitation/dex",
        headers={
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
        },
        body=json.dumps({"token": token_value}).encode(),
    )
    if status != 200:
        die(f"invitation start: {status} {raw.decode()}")
    location = json.loads(raw)["location"]
    cookie = cookie_header(headers, "")
    callback = follow_dex(opener, location, username)
    status, headers, raw = request(
        "GET",
        API + callback,
        headers={"Cookie": cookie} if cookie else None,
    )
    if status not in {200, 303}:
        die(f"invitation callback: {status} {raw.decode()}")


def ensure_person(
    admin: str,
    ctx: ssl.SSLContext,
    opener: urllib.request.OpenerDirector,
    env: dict[str, str],
    email: str,
    name: str,
    role: str,
) -> str:
    bearer = token(ctx, env, email)
    if bound(bearer):
        return bearer
    status, page = api("GET", "/v1/invitations", admin)
    if status != 200 or not isinstance(page, dict):
        die(f"list invitations: {status} {page}")
    for item in page.get("invitations", []):
        if item.get("name") == name:
            api("DELETE", "/v1/invitations/" + item["id"], admin)
    status, created = api("POST", "/v1/invitations", admin, {"name": name, "role": role})
    if status != 201 or not isinstance(created, dict):
        die(f"invite {name}: {status} {created}")
    accept_invitation(opener, created["token"], email)
    bearer = token(ctx, env, email)
    if not bound(bearer):
        die(f"{email} signed in but is still unbound")
    return bearer


def ensure_scope(admin: str) -> str:
    status, page = api("GET", "/v1/scopes?limit=100", admin)
    if status != 200 or not isinstance(page, dict):
        die(f"list scopes: {status} {page}")
    for scope in page.get("scopes", []):
        if scope.get("kind") == "org" and scope.get("selector") == ORG:
            return scope["id"]
    status, created = api("POST", "/v1/scopes", admin, {"kind": "org", "selector": ORG})
    if status != 201 or not isinstance(created, dict):
        die(f"create scope: {status} {created}")
    return created["id"]


def decision_by_slug(bearer: str, slug: str) -> dict | None:
    status, page = api("GET", "/v1/decisions/" + slug, bearer)
    if status != 200 or not isinstance(page, dict):
        die(f"get decision {slug}: {status} {page}")
    decisions = page.get("decisions") or []
    return decisions[0] if decisions else None


def pending_by_title(bearer: str, title: str) -> dict | None:
    status, page = api("GET", "/v1/human-proposals?limit=100", bearer)
    if status != 200 or not isinstance(page, dict):
        die(f"list proposals: {status} {page}")
    for item in page.get("human_proposals", []):
        payload = item.get("payload") or {}
        if payload.get("title") == title:
            return item
    return None


def ensure_approved(owner: str, scope_id: str) -> dict:
    slug = "keep-sandbox-buckets-private"
    found = decision_by_slug(owner, slug)
    if found:
        return found
    status, created = api(
        "POST",
        "/v1/human-proposals",
        owner,
        {
            "title": APPROVED_TITLE,
            "statement": "Sandbox buckets stay private.",
            "scope_refs": [ORG],
            "criticality": "blocking",
            "approve_now": True,
        },
    )
    if status != 201 or not isinstance(created, dict):
        die(f"approve decision: {status} {created}")
    found = decision_by_slug(owner, created.get("slug") or slug)
    if not found:
        die("approved decision is missing")
    _ = scope_id
    return found


def ensure_pending(owner: str) -> None:
    if pending_by_title(owner, PENDING_TITLE):
        return
    status, created = api(
        "POST",
        "/v1/human-proposals",
        owner,
        {
            "title": PENDING_TITLE,
            "statement": "Sandbox ingress requires TLS.",
            "scope_refs": [ORG],
            "criticality": "blocking",
        },
    )
    if status != 201:
        die(f"pending proposal: {status} {created}")


def ensure_waiver(owner: str, decision_id: str, scope_id: str) -> None:
    valid = (datetime.now(timezone.utc) + timedelta(seconds=2)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    status, page = api("GET", "/v1/waivers?limit=100&valid=" + urllib.parse.quote(valid), owner)
    if status != 200 or not isinstance(page, dict):
        die(f"list waivers: {status} {page}")
    for item in page.get("waivers", []):
        if item.get("decision_id") == decision_id:
            return
    # The decision starts at approval time. A waiver truncated to the same second can start before that
    # instant, and the registry answers 409. Start the waiver one second later.
    now = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=1)
    status, created = api(
        "POST",
        "/v1/waivers",
        owner,
        {
            "decision_id": decision_id,
            "scope_id": scope_id,
            "reason": "sandbox migration window",
            "ticket_ref": "SANDBOX-1",
            "valid_from": now.isoformat().replace("+00:00", "Z"),
            "expires_at": (now + timedelta(days=14)).isoformat().replace("+00:00", "Z"),
        },
    )
    if status != 201:
        die(f"waiver: {status} {created}")


def openssl(*args: str, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(["openssl", *args], input=input_bytes, capture_output=True, check=False)
    if result.returncode != 0:
        die(result.stderr.decode() or "openssl failed")
    return result.stdout


def ensure_verdict(admin: str, decision: dict) -> None:
    status, page = api("GET", "/v1/verdicts?repo=" + urllib.parse.quote(PIN_REPO) + "&limit=10", admin)
    if status != 200 or not isinstance(page, dict):
        die(f"list verdicts: {status} {page}")
    if page.get("verdicts"):
        return
    status, pins = api("GET", "/v1/agent-pins", admin)
    if status != 200 or not isinstance(pins, dict):
        die(f"list pins: {status} {pins}")
    for pin in pins.get("agent_pins", []):
        if pin.get("name") == PIN_NAME:
            api("DELETE", "/v1/agent-pins/" + pin["id"], admin)
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "agent.pem"
        pub = Path(tmp) / "agent.pub"
        openssl("genpkey", "-algorithm", "ED25519", "-out", str(key))
        openssl("pkey", "-in", str(key), "-pubout", "-out", str(pub))
        status, created = api(
            "POST",
            "/v1/agent-pins",
            admin,
            {"name": PIN_NAME, "repo": PIN_REPO, "env": PIN_ENV, "public_key": pub.read_text()},
        )
        if status != 201 or not isinstance(created, dict):
            die(f"register pin: {status} {created}")
        body = decision.get("body") or {}
        edr_id = body.get("id")
        slug = body.get("slug")
        if not edr_id or not slug:
            die("approved decision body has no EDR id or slug")
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        report = {
            "check": "plan",
            "report": {
                "report_version": 1,
                "ipso_version": "0.7.0",
                "evaluated_at": now,
                "env": PIN_ENV,
                "live": True,
                "build_sha256": "11" * 32,
                "plan_sha256": "22" * 32,
                "verdicts": [
                    {
                        "decision_id": edr_id,
                        "slug": slug,
                        "check_index": 0,
                        "mode": "block",
                        "result": "pass",
                        "violations": 0,
                    }
                ],
            },
        }
        payload = json.dumps(report, separators=(",", ":")).encode()
        digest = hashlib.sha256(payload).hexdigest()
        message = f"ipso-live-verdict-v1\n{now}\n{digest}".encode()
        msg_path = Path(tmp) / "msg.bin"
        msg_path.write_bytes(message)
        signature = base64.b64encode(
            openssl("pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg_path))
        ).decode()
        pin_hex = created.get("pin_sha256")
        if not pin_hex:
            die("pin answer held no pin_sha256")
        status, _, raw = request(
            "POST",
            API + "/v1/verdicts/live",
            headers={
                "Content-Type": "application/json",
                "X-Ipso-Agent-Pin": pin_hex,
                "X-Ipso-Timestamp": now,
                "X-Ipso-Signature": signature,
            },
            body=payload,
        )
        if status != 201:
            die(f"live verdict: {status} {raw.decode()}")


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    env = load_env(root)
    ca = Path(os.environ.get("IPSO_SANDBOX_CA", root / "ca.pem"))
    if not ca.exists():
        die(f"copy the stack CA to {ca} first")
    ctx = ssl_context(ca)
    opener = urllib.request.build_opener(DexHTTPS(ctx), urllib.request.HTTPCookieProcessor(CookieJar()), NoRedirect())
    wait_health()
    admin = token(ctx, env, "admin@sandbox.local")
    if not bound(admin):
        die("the seeded admin cannot read scopes; check IPSO_SANDBOX_ADMIN_SUBJECT")
    owner = ensure_person(admin, ctx, opener, env, "owner@sandbox.local", "Sandbox owner", "decision-owner")
    auditor = ensure_person(admin, ctx, opener, env, "auditor@sandbox.local", "Sandbox auditor", "auditor")
    if not bound(auditor):
        die("auditor is unbound")
    scope_id = ensure_scope(admin)
    decision = ensure_approved(owner, scope_id)
    ensure_pending(owner)
    ensure_waiver(owner, decision["id"], scope_id)
    ensure_verdict(admin, decision)
    print("sandbox seed is in place")


if __name__ == "__main__":
    main()
