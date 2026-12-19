"""Local Quantum room with post-quantum encrypted direct messages."""

from __future__ import annotations

import datetime
import base64
import json
import os
import re
import threading
import uuid
from dataclasses import dataclass
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from quantum_messenger import Envelope, Heisenberg, generate_schrodinger_signing_keypair, send_message
import quantum_messenger as protocol

ROOT = Path(__file__).resolve().parent
HTML_PATH = ROOT / "quantum_chat.html"
NAME_PATTERN = re.compile(r"^[\w -]{2,24}$", re.UNICODE)


@dataclass
class Account:
    username: str
    signing_private: object
    signing_public: object
    receiver: Heisenberg


@dataclass
class ChatMessage:
    id: str
    sender: str
    recipient: str
    envelope: str
    timestamp: str
    sender_envelope: str | None = None


ACCOUNTS: dict[str, Account] = {}
SESSIONS: dict[str, str] = {}
MESSAGES: list[ChatMessage] = []
ROOM_HISTORY_PATH = ROOT / "room_history.json"
ROOM_MESSAGES: list[dict[str, str]] = []
LOCK = threading.RLock()

try:
    loaded_history = json.loads(ROOM_HISTORY_PATH.read_text(encoding="utf-8"))
    if isinstance(loaded_history, list):
        ROOM_MESSAGES = [item for item in loaded_history if isinstance(item, dict)]
except (OSError, json.JSONDecodeError):
    ROOM_MESSAGES = []


def _save_room_history() -> None:
    temp_path = ROOM_HISTORY_PATH.with_suffix(".tmp")
    temp_path.write_text(json.dumps(ROOM_MESSAGES, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, ROOM_HISTORY_PATH)


def _online_users() -> set[str]:
    return set(SESSIONS.values())


class ChatHandler(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: object, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("request body must be an object")
        return data

    def _user(self) -> str | None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get("session")
        return SESSIONS.get(morsel.value) if morsel else None

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/me":
            self._json(200, {"user": self._user()})
            return
        if path == "/api/room":
            with LOCK:
                self._json(200, {"users": [{"username": name, "online": name in _online_users()} for name in sorted(ACCOUNTS, key=str.casefold)]})
            return
        if path == "/api/room/messages":
            if not self._user():
                self._json(401, {"error": "Join the room to read its message history."})
                return
            verified_messages = []
            with LOCK:
                for item in ROOM_MESSAGES:
                    unsigned = {key: item[key] for key in ("id", "sender", "text", "timestamp", "room")}
                    try:
                        public_key = protocol.MLDSA65PublicKey.from_public_bytes(base64.b64decode(item["public_key"], validate=True))
                        public_key.verify(base64.b64decode(item["signature"], validate=True), protocol.canonical_json(unsigned), protocol.SIGNING_CONTEXT)
                        verified = True
                    except Exception:
                        verified = False
                    verified_messages.append({**unsigned, "verified": verified})
            self._json(200, {"messages": verified_messages})
            return
        if path == "/api/messages":
            user = self._user()
            peer = parse_qs(urlparse(self.path).query).get("with", [None])[0]
            if not user:
                self._json(401, {"error": "Join the room first."})
                return
            peer_account = ACCOUNTS.get(peer.casefold()) if isinstance(peer, str) else None
            if not peer_account:
                self._json(400, {"error": "Choose a room member to message."})
                return
            peer = peer_account.username
            result = []
            with LOCK:
                for message in MESSAGES:
                    if {message.sender, message.recipient} != {user, peer}:
                        continue
                    try:
                        sender_account = ACCOUNTS[message.sender.casefold()]
                        if message.recipient == user:
                            stored_envelope = message.envelope
                        else:
                            stored_envelope = message.sender_envelope or message.envelope
                        receiver = Heisenberg(ACCOUNTS[user.casefold()].receiver.kem_private_key, sender_account.signing_public, name=user, trusted_sender_name=message.sender)
                        plaintext, _ = receiver.receive(Envelope.from_json(stored_envelope))
                        result.append({"id": message.id, "sender": message.sender, "recipient": message.recipient, "text": plaintext.decode("utf-8"), "verified": True, "timestamp": message.timestamp})
                    except (ValueError, UnicodeDecodeError):
                        result.append({"id": message.id, "sender": message.sender, "recipient": message.recipient, "text": "Authentication or decryption failed.", "verified": False, "timestamp": message.timestamp})
            self._json(200, {"messages": result})
            return
        if path == "/api/incoming":
            user = self._user()
            if not user:
                self._json(401, {"error": "Join the room first."})
                return
            with LOCK:
                incoming = [
                    {"sender": message.sender, "timestamp": message.timestamp}
                    for message in MESSAGES
                    if message.recipient == user
                ]
            incoming.sort(key=lambda item: item["timestamp"], reverse=True)
            self._json(200, {"messages": incoming})
            return
        if path not in ("/", "/index.html"):
            self.send_error(404)
            return
        body = HTML_PATH.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            data = self._body()
            if path == "/api/join":
                username = data.get("username")
                if not isinstance(username, str) or not NAME_PATTERN.fullmatch(username.strip()):
                    self._json(400, {"error": "Use a 2–24 character username (letters, numbers, spaces, _ or -)."})
                    return
                username = username.strip()
                with LOCK:
                    existing = ACCOUNTS.get(username.casefold())
                    if existing is None:
                        signing_private, signing_public = generate_schrodinger_signing_keypair()
                        account = Account(username, signing_private, signing_public, Heisenberg.create(signing_public, name=username, trusted_sender_name=username))
                        ACCOUNTS[username.casefold()] = account
                    else:
                        account = existing
                    token = uuid.uuid4().hex
                    SESSIONS[token] = account.username
                self._json(200, {"user": account.username}, {"Set-Cookie": f"session={token}; HttpOnly; SameSite=Strict; Path=/"})
                return
            if path == "/api/leave":
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
                morsel = cookie.get("session")
                if morsel:
                    with LOCK:
                        SESSIONS.pop(morsel.value, None)
                self._json(200, {"ok": True}, {"Set-Cookie": "session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
                return
            if path == "/api/reset":
                if not self._user():
                    self._json(401, {"error": "Join the room before resetting chat history."})
                    return
                with LOCK:
                    MESSAGES.clear()
                    ROOM_MESSAGES.clear()
                    _save_room_history()
                self._json(200, {"ok": True})
                return
            if path == "/api/messages":
                sender = self._user()
                recipient = data.get("recipient")
                text = data.get("text")
                with LOCK:
                    sender_account = ACCOUNTS.get(sender.casefold()) if sender else None
                    recipient_account = ACCOUNTS.get(recipient.casefold()) if isinstance(recipient, str) else None
                if not sender_account:
                    self._json(401, {"error": "Join the room before sending a message."})
                    return
                if not recipient_account:
                    self._json(400, {"error": "Select a room member."})
                    return
                if not isinstance(text, str) or not text.strip() or len(text) > 4000:
                    self._json(400, {"error": "Messages must contain 1–4000 characters."})
                    return
                envelope, _ = send_message(text.encode("utf-8"), recipient_account.receiver.kem_public_key, sender_account.signing_private, sender=sender, recipient=recipient_account.username)
                sender_envelope = None
                if sender_account.username != recipient_account.username:
                    sender_envelope, _ = send_message(text.encode("utf-8"), sender_account.receiver.kem_public_key, sender_account.signing_private, sender=sender, recipient=sender_account.username)
                message = ChatMessage(uuid.uuid4().hex, sender, recipient_account.username, envelope.to_json(), datetime.datetime.now(datetime.timezone.utc).isoformat(), sender_envelope.to_json() if sender_envelope else None)
                with LOCK:
                    MESSAGES.append(message)
                self._json(201, {"ok": True, "id": message.id})
                return
            if path == "/api/room/messages":
                sender = self._user()
                text = data.get("text")
                if not sender:
                    self._json(401, {"error": "Join the room before speaking."})
                    return
                if not isinstance(text, str) or not text.strip() or len(text) > 4000:
                    self._json(400, {"error": "Room messages must contain 1–4000 characters."})
                    return
                account = ACCOUNTS[sender.casefold()]
                item = {"id": uuid.uuid4().hex, "sender": sender, "text": text.strip(), "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "room": "quantum-room/v1"}
                signed = protocol.canonical_json(item)
                item["signature"] = base64.b64encode(account.signing_private.sign(signed, protocol.SIGNING_CONTEXT)).decode("ascii")
                item["public_key"] = base64.b64encode(protocol.raw_public_key(account.signing_public)).decode("ascii")
                with LOCK:
                    ROOM_MESSAGES.append(item)
                    _save_room_history()
                self._json(201, {"ok": True, "id": item["id"]})
                return
            self.send_error(404)
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8766), ChatHandler)
    print("Quantum Room: http://127.0.0.1:8766")
    print("Join with a username. Users, keys, and messages reset when the server stops.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Quantum Room.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
