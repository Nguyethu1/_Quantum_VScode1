# Quantum Message Demo

A local Schrödinger → Heisenberg demonstration using **ML-KEM-768** (FIPS 203),
**ML-DSA-65** (FIPS 204), HKDF-SHA-256, and AES-256-GCM.

> Educational hackathon prototype, not a production messaging system. The demo
> assumes authenticated public-key exchange and does not implement a network,
> durable identity/key management, replay prevention, or key rotation.

## Requirements

- Python 3.10 or newer
- A platform/backend supported by the installed `cryptography` package for ML-KEM and ML-DSA

## Setup (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The implementation uses the `cryptography` package's standardized ML-KEM and
ML-DSA APIs. If the selected backend reports `UnsupportedAlgorithm`, use a
supported Python/cryptography build rather than substituting a nonstandard or
handwritten primitive.

## Run the demonstration

```powershell
python demo.py
```

Heisenberg creates ML-KEM-768 keys and Schrödinger's ML-DSA-65 public key is
treated as already trusted. Schrödinger encapsulates, derives a 32-byte AES key
with HKDF-SHA-256, encrypts with AES-256-GCM, and signs the canonical envelope.
Heisenberg verifies the signature before decapsulation, derives the same key,
and decrypts. The demo confirms both secret equality and plaintext equality.

## Run Quantum Room

```powershell
python demo3.py
```

Open `http://127.0.0.1:8766` and join with a username. The public room keeps a
timestamped, ML-DSA-65-signed history in `room_history.json`, so later visitors
can read earlier room posts. Public room posts are visible to everyone and are
signed rather than encrypted. Click a member (including your own name) for a
private thread. Direct messages use ML-KEM-768, HKDF-SHA-256, AES-256-GCM, and
ML-DSA-65; the server stores encrypted envelopes, including a sender-readable
encrypted copy, not message plaintext. Direct-message history and user keys are
currently in memory and reset when the server stops.

This remains a local educational prototype: usernames are not password
authenticated, identities and direct-message history are not durable, and the
development HTTP server is bound to localhost. Do not use it for sensitive or
production communication.

## Run workflow and tamper tests

```powershell
python -m pytest -q
```

Tests cover successful signature verification/shared-secret agreement/decryption,
tampering of signed envelope fields, an untrusted sender key, and malformed input.

## Envelope and cryptographic binding

The versioned JSON envelope includes protocol, sender, recipient, ML-KEM
ciphertext, HKDF salt, GCM nonce, ciphertext, tag, and ML-DSA signature. JSON is
canonicalized using sorted keys and compact separators for signing. AES-GCM
associated data binds protocol and identities; the signature binds every
unsigned envelope field. HKDF uses a fresh 32-byte salt and a protocol-specific
context. AES-GCM uses a fresh 12-byte nonce and a 16-byte tag.

The sample generates ephemeral keys per run. Never export or print private keys
or shared secrets in a real deployment. Public keys must be authenticated using
a trusted channel or a verified fingerprint before use.
