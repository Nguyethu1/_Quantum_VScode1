import pytest

from quantum_messenger import (
    Envelope,
    Heisenberg,
    ProtocolError,
    generate_schrodinger_signing_keypair,
    send_message,
)


@pytest.fixture
def parties():
    signing_private, signing_public = generate_schrodinger_signing_keypair()
    recipient = Heisenberg.create(signing_public)
    return signing_private, recipient


def test_end_to_end_signature_shared_secret_and_decryption(parties):
    signing_private, heisenberg = parties
    message = "Schrödinger to Heisenberg: hello, quantum world!".encode()
    envelope, sender_secret = send_message(message, heisenberg.kem_public_key, signing_private)

    recovered, receiver_secret = heisenberg.receive(Envelope.from_json(envelope.to_json()))

    assert recovered == message
    assert sender_secret == receiver_secret


@pytest.mark.parametrize("field", [
    "kem_ciphertext", "hkdf_salt", "nonce", "ciphertext", "tag", "sender", "recipient", "protocol",
])
def test_tampered_signed_field_is_rejected_before_decryption(parties, field):
    signing_private, heisenberg = parties
    envelope, _ = send_message(b"untampered", heisenberg.kem_public_key, signing_private)
    data = envelope.to_dict()
    data[field] = ("X" if data[field][0] != "X" else "Y") + data[field][1:]

    with pytest.raises(ProtocolError, match="signature verification failed"):
        heisenberg.receive(Envelope.from_dict(data))


def test_wrong_trusted_sender_key_fails_verification(parties):
    signing_private, heisenberg = parties
    envelope, _ = send_message(b"hello", heisenberg.kem_public_key, signing_private)
    _, untrusted_public = generate_schrodinger_signing_keypair()
    impostor_view = Heisenberg(heisenberg.kem_private_key, untrusted_public)

    with pytest.raises(ProtocolError, match="signature verification failed"):
        impostor_view.receive(envelope)


def test_malformed_envelope_is_rejected():
    with pytest.raises(ProtocolError, match="fields"):
        Envelope.from_dict({"protocol": "v1"})

    with pytest.raises(ProtocolError, match="JSON"):
        Envelope.from_json("not-json")
