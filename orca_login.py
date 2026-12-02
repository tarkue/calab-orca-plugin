"""Open a Calab OAuth session inside the current Orca browser worktree."""
import base64
import hashlib
import json
import secrets
import ssl
from pathlib import Path
import shutil
import subprocess
import time
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

MCP = "https://app.calab.io/api/mcp"
OAUTH = MCP + "/oauth/"
ORCA = "/Applications/Orca.app/Contents/Resources/bin/orca"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def post(url, fields, *, form=False, token=None, protocol=None):
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if protocol:
        headers["MCP-Protocol-Version"] = protocol
    if token:
        headers["Authorization"] = "Bearer " + token
    body = urlencode(fields) if form else json.dumps(fields)
    tls = ssl.create_default_context()
    if Path("/etc/ssl/cert.pem").is_file():
        tls.load_verify_locations("/etc/ssl/cert.pem")
    with build_opener(NoRedirect, HTTPSHandler(context=tls)).open(Request(url, body.encode(), headers), timeout=15) as response:
        raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("Oversized response")
        return json.loads(raw) if raw else {}


class Login:
    def __init__(self, client, redirect):
        self.client = client
        self.redirect = redirect
        self.state = secrets.token_urlsafe(32)
        self.verifier = secrets.token_urlsafe(48)

    def authorize(self):
        digest = hashlib.sha256(self.verifier.encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        return OAUTH + "authorize?" + urlencode(dict(client_id=self.client, redirect_uri=self.redirect,
            response_type="code", scope="mcp", state=self.state, code_challenge_method="S256",
            code_challenge=challenge, resource=MCP))

    def exchange_params(self, state, code):
        if not self.state or not code or not secrets.compare_digest(state.encode(), self.state.encode()):
            raise ValueError("Invalid authorization response")
        self.state = None
        return dict(client_id=self.client, redirect_uri=self.redirect, code=code,
                    grant_type="authorization_code", code_verifier=self.verifier, resource=MCP)


def tasks(token):
    def rpc(method, params, request_id, protocol=None):
        reply = post(MCP, dict(jsonrpc="2.0", id=request_id, method=method, params=params), token=token, protocol=protocol)
        return reply["result"]
    init = rpc("initialize", dict(protocolVersion="2025-06-18", capabilities={},
        clientInfo=dict(name="orca-calab", version="0.2.0")), 1)
    version = init["protocolVersion"]
    post(MCP, dict(jsonrpc="2.0", method="notifications/initialized"), token=token, protocol=version)
    result = rpc("tools/call", dict(name="list_tasks", arguments=dict(mine=True, limit=30)), 2, version)
    if result.get("isError"):
        raise ValueError("Calab rejected list_tasks")
    return json.loads(result["content"][0]["text"]).get("tasks", [])


class Page(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *args):
        pass  # Callback parameters must stay out of terminal logs.

    def reply(self, status, html="", location=None, script_nonce=None):
        body = ('<!doctype html><html lang="ru"><meta charset="utf-8"><title>Calab для Orca</title>'
                '<style>body{font:18px/1.5 system-ui;max-width:42em;margin:3em auto;padding:1em}li{margin:.6em 0}</style>'
                '<h1>Calab для Orca</h1>' + html).encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        scripts = "script-src 'nonce-" + script_nonce + "'; " if script_nonce else ""
        self.send_header("Content-Security-Policy", scripts + "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        app = self.server
        if self.headers.get("Host") != app.host:
            return self.reply(403)
        path = urlsplit(self.path)
        try:
            if path.path == "/callback":
                query = parse_qs(path.query)
                if "error" in query:
                    return self.reply(400, "Вход отменён. Запустите подключение ещё раз.")
                if query.get("iss", ["https://app.calab.io"]) != ["https://app.calab.io"]:
                    return self.reply(400)
                fields = app.flow.exchange_params(query.get("state", [""])[0], query.get("code", [""])[0])
                app.token = post(OAUTH + "token", fields, form=True)["access_token"]
                app.deadline = time.monotonic() + 3600
                return self.reply(303, location="/session#" + app.session)
            if path.path != "/session":
                return self.reply(404)
            nonce = secrets.token_urlsafe(24)
            return self.reply(200, """
                <form method="post" action="/tasks"><input type="hidden" name="session">
                <button>Показать мои задачи</button></form>
                <script nonce="%s">
                const session = location.hash.slice(1)
                history.replaceState(null, '', '/session')
                document.querySelector('input').value = session
                if (session) document.forms[0].submit()
                </script>""" % nonce, script_nonce=nonce)
        except (HTTPError, URLError, OSError, ValueError, KeyError):
            self.reply(400, "Не удалось завершить вход. Запустите подключение заново.")

    def do_POST(self):
        app = self.server
        if self.headers.get("Host") != app.host or self.path != "/tasks":
            return self.reply(403)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length < 256:
                return self.reply(400)
            session = parse_qs(self.rfile.read(length)).get(b"session", [b""])[0]
            if not app.token or not secrets.compare_digest(session, app.session.encode()):
                return self.reply(403)
            rows = tasks(app.token)
            items = "".join("<li>" + escape(str(row.get("key", "")) + " " + str(row.get("title", ""))) + "</li>" for row in rows)
            self.reply(200, "<h2>Мои открытые задачи</h2>" + ("<ul>" + items + "</ul>" if items else "<p>Открытых задач нет.</p>") +
                       '<form method="post" action="/tasks"><input type="hidden" name="session" value="' +
                       app.session + '"><button>Обновить</button></form><p>Чтобы завершить локальную сессию, нажмите Ctrl+C в терминале Orca.</p>')
        except (HTTPError, URLError, OSError, ValueError, KeyError, TypeError, IndexError):
            self.reply(400, "Calab не подтвердил запрос. Проверьте доступ или запустите подключение заново.")


def main():
    with HTTPServer(("127.0.0.1", 0), Page) as server:
        server.host = "127.0.0.1:" + str(server.server_port)
        redirect = "http://" + server.host + "/callback"
        client = post(OAUTH + "register", dict(client_name="Calab для Orca", redirect_uris=[redirect],
            grant_types=["authorization_code", "refresh_token"], response_types=["code"], token_endpoint_auth_method="none"))
        server.flow = Login(client["client_id"], redirect)
        server.session = secrets.token_urlsafe(32)
        server.token = None
        server.deadline = time.monotonic() + 600
        server.timeout = 1
        subprocess.run([shutil.which("orca") or ORCA, "tab", "create", "--url", server.flow.authorize()],
                       check=True, stdout=subprocess.DEVNULL)
        print("Подтвердите вход во вкладке Calab в Orca. Ctrl+C завершает локальную сессию.", flush=True)
        while time.monotonic() < server.deadline:
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (HTTPError, URLError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        raise SystemExit("Не удалось открыть вход Calab. Проверьте сеть и запустите команду из worktree Orca.")
