"""Live workflow viewer for the existing Schrödinger–Heisenberg protocol."""

from __future__ import annotations

import hashlib
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import quantum_messenger as protocol
from quantum_messenger import Heisenberg, generate_schrodinger_signing_keypair, send_message

ROOT = Path(__file__).resolve().parent
HTML_PATH = ROOT / "secure_lab.html"

EVENT_INFO = {
    "kem_encapsulate": ("ML-KEM-768 encapsulation", "sender", "Heisenberg’s public KEM key produces a KEM ciphertext and shared secret."),
    "sender_hkdf": ("HKDF-SHA-256 key derivation", "sender", "Derive the 256-bit AES key from the shared secret, fresh salt, and protocol context."),
    "aes_gcm_encrypt": ("AES-256-GCM encryption", "sender", "Encrypt the plaintext; AES-GCM also produces its 128-bit authentication tag."),
    "mldsa_sign": ("ML-DSA-65 signature generation", "sender", "Sign the canonical unsigned envelope. ML-DSA authenticates; it does not encrypt."),
    "envelope_construct": ("Message envelope construction", "sender", "Assemble identities, KEM ciphertext, salt, nonce, AES ciphertext, tag, and signature."),
    "signature_verify": ("ML-DSA-65 signature verification", "receiver", "Verify the sender’s signature before any decapsulation or decryption."),
    "kem_decapsulate": ("ML-KEM-768 decapsulation", "receiver", "Use Heisenberg’s private KEM key to recover the sender’s shared secret."),
    "receiver_hkdf": ("HKDF-SHA-256 key derivation", "receiver", "Derive the AES key independently from the recovered shared secret and transmitted salt."),
    "gcm_authenticate_decrypt": ("AES-256-GCM authentication + decryption", "receiver", "AESGCM.decrypt verifies the authentication tag and returns plaintext in one atomic API call."),
}


def _fingerprint(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()[:20]


def _artifact(label: str, value: bytes, kind: str, *, preview: bool = False) -> dict[str, object]:
    artifact: dict[str, object] = {
        "label": label,
        "kind": kind,
        "bytes": len(value),
        "fingerprint": _fingerprint(value),
    }
    if preview:
        artifact["preview"] = value.decode("utf-8", errors="replace")
    return artifact


def run_protocol_trace(message: str) -> dict[str, object]:
    """Execute the original crypto API with per-operation timing callbacks."""
    plaintext = message.encode("utf-8")
    signing_private, signing_public = generate_schrodinger_signing_keypair()
    heisenberg = Heisenberg.create(signing_public)
    artifacts: dict[str, dict[str, object]] = {
        "sender_public": _artifact("Schrödinger ML-DSA public key", protocol.raw_public_key(signing_public), "public-key"),
        "receiver_public": _artifact("Heisenberg ML-KEM public key", protocol.raw_public_key(heisenberg.kem_public_key), "public-key"),
        "plaintext": _artifact("Plaintext · UTF-8", plaintext, "plaintext", preview=True),
    }
    events: list[dict[str, object]] = []

    def record(operation: str, duration_ms: float) -> None:
        title, actor, description = EVENT_INFO[operation]
        events.append({"operation": operation, "title": title, "actor": actor, "description": description, "duration_ms": round(duration_ms, 3)})

    envelope, sender_secret = send_message(
        plaintext,
        heisenberg.kem_public_key,
        signing_private,
        observer=record,
    )
    artifacts.update({
        "kem_ciphertext": _artifact("ML-KEM ciphertext · not message ciphertext", protocol._unb64(envelope.kem_ciphertext, "kem_ciphertext"), "kem-ciphertext"),
        "shared_sender": _artifact("Sender shared secret · hidden", sender_secret, "shared-secret"),
        "salt": _artifact("HKDF salt", protocol._unb64(envelope.hkdf_salt, "hkdf_salt"), "salt"),
        "aes_key_sender": _artifact("Sender AES-256 key · hidden", protocol._derive_key(sender_secret, protocol._unb64(envelope.hkdf_salt, "hkdf_salt")), "derived-key"),
        "aes_ciphertext": _artifact("AES-GCM message ciphertext", protocol._unb64(envelope.ciphertext, "ciphertext"), "aes-ciphertext"),
        "nonce": _artifact("AES-GCM nonce", protocol._unb64(envelope.nonce, "nonce"), "nonce"),
        "tag": _artifact("AES-GCM authentication tag · 128-bit", protocol._unb64(envelope.tag, "tag"), "auth-tag"),
        "signature": _artifact("ML-DSA-65 digital signature", protocol._unb64(envelope.signature, "signature"), "signature"),
    })
    events.insert(1, {
        "operation": "shared_secret_checkpoint",
        "title": "Shared secret generated",
        "actor": "sender",
        "description": "Output of ML-KEM encapsulation; only its fingerprint is shown. The secret itself is never returned to the browser.",
        "duration_ms": 0,
    })

    started = time.perf_counter_ns()
    envelope_json = envelope.to_json()
    receiver_envelope = protocol.Envelope.from_json(envelope_json)
    transmit_ms = (time.perf_counter_ns() - started) / 1_000_000
    artifacts["envelope"] = {
        "label": "Signed envelope · canonical JSON",
        "kind": "envelope",
        "bytes": len(envelope_json.encode("utf-8")),
        "fingerprint": _fingerprint(envelope_json.encode("utf-8")),
    }
    events.append({
        "operation": "transmit",
        "title": "Serialize + hand off envelope",
        "actor": "channel",
        "description": "Canonical JSON is serialized and parsed into a receiver envelope. This is an in-process handoff; this demo has no network transport. The two ciphertexts remain separate fields.",
        "duration_ms": round(transmit_ms, 3),
    })

    recovered, receiver_secret = heisenberg.receive(receiver_envelope, observer=record)
    receiver_key = protocol._derive_key(receiver_secret, protocol._unb64(envelope.hkdf_salt, "hkdf_salt"))
    artifacts.update({
        "shared_receiver": _artifact("Receiver shared secret · hidden", receiver_secret, "shared-secret"),
        "aes_key_receiver": _artifact("Receiver AES-256 key · hidden", receiver_key, "derived-key"),
        "recovered": _artifact("Recovered plaintext", recovered, "plaintext", preview=True),
    })
    events.append({
        "operation": "plaintext_recovered",
        "title": "Plaintext recovered",
        "actor": "receiver",
        "description": "Heisenberg receives the plaintext returned by the authenticated AES-GCM decrypt operation.",
        "duration_ms": 0,
    })

    # Attach only the safe artifact identifiers relevant to each event.
    event_artifacts = {
        "kem_encapsulate": ["receiver_public", "kem_ciphertext", "shared_sender"],
        "shared_secret_checkpoint": ["shared_sender"],
        "sender_hkdf": ["salt", "aes_key_sender"],
        "aes_gcm_encrypt": ["plaintext", "aes_ciphertext", "nonce", "tag"],
        "mldsa_sign": ["sender_public", "signature"],
        "envelope_construct": ["kem_ciphertext", "aes_ciphertext", "tag", "signature"],
        "transmit": ["envelope"],
        "signature_verify": ["sender_public", "signature"],
        "kem_decapsulate": ["receiver_public", "kem_ciphertext", "shared_receiver"],
        "receiver_hkdf": ["salt", "aes_key_receiver"],
        "gcm_authenticate_decrypt": ["aes_ciphertext", "nonce", "tag"],
        "plaintext_recovered": ["recovered"],
    }
    for event in events:
        event["artifacts"] = event_artifacts[event["operation"]]

    return {
        "ok": recovered == plaintext,
        "events": events,
        "artifacts": artifacts,
        "checks": {
            "signature_verified": True,
            "shared_secret_match": sender_secret == receiver_secret,
            "derived_key_match": protocol._derive_key(sender_secret, protocol._unb64(envelope.hkdf_salt, "hkdf_salt")) == receiver_key,
            "plaintext_match": recovered == plaintext,
        },
    }


class LabHandler(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/run":
            self._json(200, run_protocol_trace("The cat is in the box. Tell no one."))
            return
        if path not in {"/", "/secure_lab.html"}:
            self.send_error(404)
            return
        body = HTML_PATH.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/api/run":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(length) or b"{}")
            message = request.get("message", "")
            if not isinstance(message, str) or not message.strip():
                raise ValueError("message must be non-empty text")
            self._json(200, run_protocol_trace(message))
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8765), LabHandler)
    print("Cryptographic workflow: http://127.0.0.1:8765")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping workflow viewer.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
