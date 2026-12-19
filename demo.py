"""Run a complete local Schrödinger-to-Heisenberg messaging demonstration."""

from quantum_messenger import Heisenberg, generate_schrodinger_signing_keypair, send_message


def main() -> None:
    # In a real deployment, Heisenberg's KEM key and Schrödinger's signing key
    # must be exchanged/authenticated out of band, and private keys persisted securely.
    schrodinger_signing_private, schrodinger_signing_public = generate_schrodinger_signing_keypair()
    heisenberg = Heisenberg.create(schrodinger_signing_public)
    plaintext = "The cat is in the box. Tell no one.".encode("utf-8")

    envelope, sender_secret = send_message(
        plaintext,
        heisenberg.kem_public_key,
        schrodinger_signing_private,
    )
    print("1. Heisenberg's ML-KEM-768 public key is ready (authenticated exchange assumed).")
    print("2. Schrödinger encapsulated a shared secret and encrypted the message.")
    print(f"3. Signed envelope created ({len(envelope.to_json())} JSON characters).")

    recovered_plaintext, receiver_secret = heisenberg.receive(envelope)
    assert receiver_secret == sender_secret
    assert recovered_plaintext == plaintext
    print("4. Heisenberg verified Schrodinger's ML-DSA-65 signature.")
    print("5. Shared secrets match:", receiver_secret == sender_secret)
    print("6. Decrypted message:", recovered_plaintext.decode("utf-8"))


if __name__ == "__main__":
    main()
