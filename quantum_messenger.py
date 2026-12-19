"""Small, educational ML-KEM + ML-DSA + AES-256-GCM messaging demo."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL = "schrodinger-heisenberg/v1"
SIGNING_CONTEXT = b"schrodinger-heisenberg/envelope/v1"
HKDF_INFO = b"schrodinger-heisenberg/aes-256-gcm/v1"
TAG_SIZE = 16


class ProtocolError(ValueError):
    """Raised when an envelope is malformed, unauthentic, or undecryptable."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise ProtocolError(f"{field} must be base64 text")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ProtocolError(f"{field} is not valid base64") from exc


def canonical_json(value: Any) -> bytes:
    """Stable JSON encoding used for both signatures and AEAD associated data."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class Envelope:
    protocol: str
    sender: str
    recipient: str
    kem_ciphertext: str
    hkdf_salt: str
    nonce: str
    ciphertext: str
    tag: str
    signature: str

    def unsigned_fields(self) -> dict[str, str]:
        return {
            "protocol": self.protocol,
            "sender": self.sender,
            "recipient": self.recipient,
            "kem_ciphertext": self.kem_ciphertext,
            "hkdf_salt": self.hkdf_salt,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
        }

    def to_dict(self) -> dict[str, str]:
        return {**self.unsigned_fields(), "signature": self.signature}

    def to_json(self) -> str:
        return canonical_json(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, data: Any) -> "Envelope":
        expected = {
            "protocol", "sender", "recipient", "kem_ciphertext", "hkdf_salt",
            "nonce", "ciphertext", "tag", "signature",
        }
        if not isinstance(data, dict) or set(data) != expected:
            raise ProtocolError("envelope fields do not match protocol v1")
        if any(not isinstance(data[key], str) for key in expected):
            raise ProtocolError("all envelope fields must be strings")
        return cls(**data)

    @classmethod
    def from_json(cls, value: str) -> "Envelope":
        try:
            return cls.from_dict(json.loads(value))
        except (json.JSONDecodeError, TypeError) as exc:
            raise ProtocolError("envelope is not valid JSON") from exc


@dataclass
class Heisenberg:
    kem_private_key: MLKEM768PrivateKey
    signing_public_key: MLDSA65PublicKey
    name: str = "Heisenberg"
    trusted_sender_name: str = "Schrodinger"

    @classmethod
    def create(
        cls,
        signing_public_key: MLDSA65PublicKey,
        *,
        name: str = "Heisenberg",
        trusted_sender_name: str = "Schrodinger",
    ) -> "Heisenberg":
        return cls(MLKEM768PrivateKey.generate(), signing_public_key, name, trusted_sender_name)

    @property
    def kem_public_key(self) -> MLKEM768PublicKey:
        return self.kem_private_key.public_key()

    def receive(
        self,
        envelope: Envelope,
        *,
        observer: Callable[[str, float], None] | None = None,
    ) -> tuple[bytes, bytes]:
        """Verify first; only then decapsulate, derive, and decrypt. Returns plaintext and secret."""
        started = time.perf_counter_ns()
        try:
            self.signing_public_key.verify(
                _unb64(envelope.signature, "signature"),
                canonical_json(envelope.unsigned_fields()),
                SIGNING_CONTEXT,
            )
        except Exception as exc:
            # Keep authentication failures uniform; never proceed to decapsulation.
            raise ProtocolError("signature verification failed") from exc
        if observer:
            observer("signature_verify", (time.perf_counter_ns() - started) / 1_000_000)
        if envelope.protocol != PROTOCOL or envelope.sender != self.trusted_sender_name or envelope.recipient != self.name:
            raise ProtocolError("unsupported protocol or unexpected sender/recipient")

        kem_ciphertext = _unb64(envelope.kem_ciphertext, "kem_ciphertext")
        salt = _unb64(envelope.hkdf_salt, "hkdf_salt")
        nonce = _unb64(envelope.nonce, "nonce")
        ciphertext = _unb64(envelope.ciphertext, "ciphertext")
        tag = _unb64(envelope.tag, "tag")
        if len(nonce) != 12 or len(tag) != TAG_SIZE or len(salt) != 32:
            raise ProtocolError("invalid nonce, tag, or HKDF salt length")

        started = time.perf_counter_ns()
        try:
            shared_secret = self.kem_private_key.decapsulate(kem_ciphertext)
        except ValueError as exc:
            raise ProtocolError("invalid ML-KEM ciphertext") from exc
        if observer:
            observer("kem_decapsulate", (time.perf_counter_ns() - started) / 1_000_000)
        started = time.perf_counter_ns()
        key = _derive_key(shared_secret, salt)
        if observer:
            observer("receiver_hkdf", (time.perf_counter_ns() - started) / 1_000_000)
        aad = _aad(envelope.sender, envelope.recipient, envelope.protocol)
        started = time.perf_counter_ns()
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
        except InvalidTag as exc:
            raise ProtocolError("AES-GCM authentication failed") from exc
        if observer:
            # The supported AESGCM API authenticates the tag and decrypts in one
            # indivisible call; report that actual combined operation honestly.
            observer("gcm_authenticate_decrypt", (time.perf_counter_ns() - started) / 1_000_000)
        return plaintext, shared_secret


def _aad(sender: str, recipient: str, protocol: str) -> bytes:
    return canonical_json({"protocol": protocol, "sender": sender, "recipient": recipient})


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=HKDF_INFO).derive(shared_secret)


def send_message(
    plaintext: bytes,
    recipient_kem_public_key: MLKEM768PublicKey,
    sender_signing_private_key: MLDSA65PrivateKey,
    *,
    sender: str = "Schrodinger",
    recipient: str = "Heisenberg",
    observer: Callable[[str, float], None] | None = None,
) -> tuple[Envelope, bytes]:
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    started = time.perf_counter_ns()
    shared_secret, kem_ciphertext = recipient_kem_public_key.encapsulate()
    if observer:
        observer("kem_encapsulate", (time.perf_counter_ns() - started) / 1_000_000)
    # Fresh salt and nonce are generated by AESGCM for every message.
    import os

    salt = os.urandom(32)
    nonce = os.urandom(12)
    started = time.perf_counter_ns()
    key = _derive_key(shared_secret, salt)
    if observer:
        observer("sender_hkdf", (time.perf_counter_ns() - started) / 1_000_000)
    aad = _aad(sender, recipient, PROTOCOL)
    started = time.perf_counter_ns()
    combined = AESGCM(key).encrypt(nonce, plaintext, aad)
    if observer:
        observer("aes_gcm_encrypt", (time.perf_counter_ns() - started) / 1_000_000)
    unsigned = {
        "protocol": PROTOCOL,
        "sender": sender,
        "recipient": recipient,
        "kem_ciphertext": _b64(kem_ciphertext),
        "hkdf_salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(combined[:-TAG_SIZE]),
        "tag": _b64(combined[-TAG_SIZE:]),
    }
    started = time.perf_counter_ns()
    signature = sender_signing_private_key.sign(canonical_json(unsigned), SIGNING_CONTEXT)
    if observer:
        observer("mldsa_sign", (time.perf_counter_ns() - started) / 1_000_000)
    started = time.perf_counter_ns()
    envelope = Envelope(**unsigned, signature=_b64(signature))
    if observer:
        observer("envelope_construct", (time.perf_counter_ns() - started) / 1_000_000)
    return envelope, shared_secret


def generate_schrodinger_signing_keypair() -> tuple[MLDSA65PrivateKey, MLDSA65PublicKey]:
    private_key = MLDSA65PrivateKey.generate()
    return private_key, private_key.public_key()


def raw_public_key(key: MLKEM768PublicKey | MLDSA65PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)
