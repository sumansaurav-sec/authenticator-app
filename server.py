"""A tiny login server for the demo. Run with: python3 server.py
To use another port: python3 server.py 8001

It listens on this machine only and keeps everything in memory.
Restarting it forgets every user and every log line.
"""

import base64
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

from totp import STEP_SECONDS, time_step
from verifier import Verifier

HOST = "127.0.0.1"
PORT = 8000
ISSUER = "TOTP Lab"
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
# Only plain file names straight inside web/, so no path can climb out.
FILE_PATTERN = re.compile(r"^/([a-z0-9-]+\.(html|js))$")
CONTENT_TYPES = {"html": "text/html; charset=utf-8",
                 "js": "text/javascript; charset=utf-8"}
MAX_BODY = 4096
MAX_LOG = 200
USER_PATTERN = re.compile(r"^[a-z0-9_.-]{1,32}$")
CODE_PATTERN = re.compile(r"^[0-9]{1,10}$")
SOURCES = {"login page", "fake page relay"}

verifier = Verifier()
log = []
lock = threading.Lock()  # one request at a time touches verifier and log


class BadRequest(Exception):
    pass


def enrol(body):
    user = body.get("user")
    if not isinstance(user, str) or not USER_PATTERN.match(user):
        raise BadRequest("user must be 1-32 of a-z 0-9 _ . -")

    with lock:
        secret = verifier.secrets.get(user)
        # "fresh": false hands back the secret this user already has, so
        # several open pages can play the same phone. Demo only: a real
        # server shows the secret once, at setup, and never again.
        if secret is None or body.get("fresh", True):
            # 20 random bytes: the size RFC 4226 recommends for SHA-1.
            secret = secrets.token_bytes(20)
            verifier.enrol(user, secret)
    encoded = base64.b32encode(secret).decode()

    # The same text a QR code would carry. This is the one moment the
    # secret travels; after this, phone and server never talk again.
    uri = (f"otpauth://totp/{quote(ISSUER)}:{quote(user)}?secret={encoded}"
           f"&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6"
           f"&period={STEP_SECONDS}")
    return {"user": user, "secret": encoded, "uri": uri}


def verify(body):
    user, code = body.get("user"), body.get("code")
    source = body.get("source", "login page")
    if not isinstance(user, str) or not USER_PATTERN.match(user):
        raise BadRequest("bad user")
    if not isinstance(code, str) or not CODE_PATTERN.match(code):
        raise BadRequest("code must be digits")
    if source not in SOURCES:
        raise BadRequest("bad source")

    now = time.time()
    with lock:
        accepted, reason, step = verifier.verify(user, code, now)
        entry = {
            "time": now,
            "user": user,
            "source": source,
            "code": code,
            "accepted": accepted,
            "reason": reason,
            "step": step,
            "server_step": time_step(now),
        }
        log.append(entry)
        del log[:-MAX_LOG]
    return entry


def settings(body):
    with lock:
        if "replay_protection" in body:
            if not isinstance(body["replay_protection"], bool):
                raise BadRequest("replay_protection must be true or false")
            verifier.replay_protection = body["replay_protection"]
        if "drift_steps" in body:
            if type(body["drift_steps"]) is not int or \
                    body["drift_steps"] not in (0, 1, 2):
                raise BadRequest("drift_steps must be 0, 1 or 2")
            verifier.drift_steps = body["drift_steps"]
    return state()


def reset(_body):
    """Forget what was accepted and clear the log. Users stay enrolled."""
    with lock:
        verifier.last_accepted_step.clear()
        verifier.failures.clear()
        verifier.locked_until.clear()
        log.clear()
    return state()


def state():
    now = time.time()
    with lock:
        users = {
            user: {
                "last_accepted_step": verifier.last_accepted_step.get(user),
                "failures": verifier.failures.get(user, 0),
                "locked_for": max(
                    0, round(verifier.locked_until.get(user, 0) - now)),
            }
            for user in verifier.secrets  # names only, never the secrets
        }
        return {
            "time": now,
            "step": time_step(now),
            "step_seconds": STEP_SECONDS,
            "replay_protection": verifier.replay_protection,
            "drift_steps": verifier.drift_steps,
            "max_failures": verifier.max_failures,
            "users": users,
            "log": list(log),
        }


POST_ROUTES = {
    "/api/enrol": enrol,
    "/api/verify": verify,
    "/api/settings": settings,
    "/api/reset": reset,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "TotpLab"

    def allowed_host(self):
        # Refuse requests that reached us under another name. Stops a web
        # page elsewhere from pointing its own domain at this server.
        host = self.headers.get("Host", "")
        return host in (f"{HOST}:{PORT}", f"localhost:{PORT}")

    def send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.allowed_host():
            return self.send_json(403, {"error": "bad host"})
        if self.path == "/api/state":
            return self.send_json(200, state())
        match = FILE_PATTERN.match("/index.html" if self.path == "/"
                                   else self.path)
        if match:
            try:
                with open(os.path.join(WEB, match.group(1)), "rb") as handle:
                    data = handle.read()
            except OSError:
                return self.send_json(404, {"error": "not found"})
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPES[match.group(2)])
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if not self.allowed_host():
            return self.send_json(403, {"error": "bad host"})
        route = POST_ROUTES.get(self.path)
        if route is None:
            return self.send_json(404, {"error": "not found"})
        # Only JSON is accepted, which a cross-site form cannot send.
        if self.headers.get("Content-Type", "").split(";")[0] != \
                "application/json":
            return self.send_json(415, {"error": "send application/json"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self.send_json(413, {"error": "body too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise BadRequest("send a JSON object")
            self.send_json(200, route(body))
        except (ValueError, BadRequest) as error:
            self.send_json(400, {"error": str(error)})

    def log_message(self, fmt, *args):
        if "/api/state" not in (args[0] if args else ""):  # polled; noisy
            sys.stderr.write("%s  %s\n" % (time.strftime("%H:%M:%S"),
                                           fmt % args))


def main():
    global PORT
    if len(sys.argv) > 1:
        PORT = int(sys.argv[1])
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"TOTP lab running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
