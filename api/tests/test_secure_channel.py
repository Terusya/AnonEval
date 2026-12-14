import base64
import hashlib
import hmac

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.secure_channel import (
    PROTOCOL_LABEL,
    RECORD_LABEL,
    SecureChannelError,
    SecureChannelServer,
)


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _derive_client(server: SecureChannelServer, signing_key: ec.EllipticCurvePrivateKey):
    client_ephemeral = ec.generate_private_key(ec.SECP256R1())
    client_public = client_ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    client_nonce = b"c" * 32
    hello = server.start_handshake(_b64(client_public), _b64(client_nonce))
    server_nonce = base64.b64decode(hello["server_nonce"])
    server_public = base64.b64decode(hello["server_public_key"])
    signature = base64.b64decode(hello["signature"])
    transcript = (
        PROTOCOL_LABEL
        + len(client_public).to_bytes(2, "big")
        + client_public
        + client_nonce
        + server_nonce
        + server_public
    )
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    signing_key.public_key().verify(
        utils.encode_dss_signature(r, s),
        transcript,
        ec.ECDSA(hashes.SHA256()),
    )
    server_ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), server_public
    )
    shared = client_ephemeral.exchange(ec.ECDH(), server_ephemeral)
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=152,
        salt=client_nonce + server_nonce,
        info=PROTOCOL_LABEL + hashlib.sha256(transcript).digest(),
    ).derive(shared)
    handshake_transcript = transcript + signature
    expected_server_finished = hmac.digest(
        material[120:152],
        handshake_transcript + b"\x00server finished",
        "sha256",
    )
    assert hmac.compare_digest(expected_server_finished, base64.b64decode(hello["finished"]))
    client_finished = hmac.digest(
        material[88:120],
        handshake_transcript + b"\x00client finished",
        "sha256",
    )
    server.finish_handshake(hello["session_id"], _b64(client_finished))
    return hello["session_id"], material


def _record(key: bytes, iv: bytes, direction: bytes, sequence: int, plaintext: bytes) -> bytes:
    sequence_bytes = sequence.to_bytes(12, "big")
    nonce = bytes(left ^ right for left, right in zip(iv, sequence_bytes, strict=True))
    aad = RECORD_LABEL + direction + b"\x00" + sequence.to_bytes(8, "big")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def test_handshake_derives_fresh_keys_and_verifies_both_finished_messages() -> None:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(signing_key)

    first_session, first_material = _derive_client(server, signing_key)
    second_session, second_material = _derive_client(server, signing_key)

    assert first_session != second_session
    assert first_material[:88] != second_material[:88]


def test_handshake_rejects_an_untrusted_server_signing_key() -> None:
    trusted_key = ec.generate_private_key(ec.SECP256R1())
    malicious_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(malicious_key)
    client_ephemeral = ec.generate_private_key(ec.SECP256R1())
    client_public = client_ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    hello = server.start_handshake(_b64(client_public), _b64(b"n" * 32))
    signature = base64.b64decode(hello["signature"])
    signature_der = utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"),
        int.from_bytes(signature[32:], "big"),
    )
    server_nonce = base64.b64decode(hello["server_nonce"])
    server_public = base64.b64decode(hello["server_public_key"])
    transcript = (
        PROTOCOL_LABEL
        + len(client_public).to_bytes(2, "big")
        + client_public
        + b"n" * 32
        + server_nonce
        + server_public
    )

    with pytest.raises(InvalidSignature):
        trusted_key.public_key().verify(
            signature_der,
            transcript,
            ec.ECDSA(hashes.SHA256()),
        )


def test_replacing_the_pinned_key_accepts_a_malicious_server() -> None:
    attacker_key = ec.generate_private_key(ec.SECP256R1())
    attacker_server = SecureChannelServer(attacker_key)

    session_id, material = _derive_client(attacker_server, attacker_key)

    assert attacker_server.get_session(session_id).established
    assert len(material) == 152


def test_handshake_rejects_an_invalid_client_finished_message() -> None:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(signing_key)
    client_ephemeral = ec.generate_private_key(ec.SECP256R1())
    client_public = client_ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    hello = server.start_handshake(_b64(client_public), _b64(b"f" * 32))

    with pytest.raises(SecureChannelError, match="Client Finished verification failed"):
        server.finish_handshake(hello["session_id"], _b64(b"x" * 32))
    with pytest.raises(SecureChannelError, match="Unknown or expired"):
        server.get_session(hello["session_id"])


def test_tampered_ciphertext_fails_authentication_without_plaintext() -> None:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(signing_key)
    session_id, material = _derive_client(server, signing_key)
    session = server.get_session(session_id)
    ciphertext = bytearray(
        _record(material[:32], material[64:76], b"client-to-server", 0, b"secret request")
    )
    ciphertext[-1] ^= 1

    with pytest.raises(SecureChannelError, match="authentication failed"):
        server.decrypt_client_record(session, 0, bytes(ciphertext))

    assert session.client_sequence == 0


def test_out_of_order_and_replayed_records_are_rejected() -> None:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(signing_key)
    session_id, material = _derive_client(server, signing_key)
    session = server.get_session(session_id)
    second_record = _record(
        material[:32], material[64:76], b"client-to-server", 1, b"second"
    )
    first_record = _record(
        material[:32], material[64:76], b"client-to-server", 0, b"first"
    )

    with pytest.raises(SecureChannelError, match="Out-of-order or replayed"):
        server.decrypt_client_record(session, 1, second_record)
    assert server.decrypt_client_record(session, 0, first_record) == b"first"
    with pytest.raises(SecureChannelError, match="Out-of-order or replayed"):
        server.decrypt_client_record(session, 0, first_record)


def test_server_response_is_authenticated_with_independent_sequence() -> None:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    server = SecureChannelServer(signing_key)
    session_id, material = _derive_client(server, signing_key)
    session = server.get_session(session_id)
    sequence, ciphertext = server.encrypt_server_record(session, b"response")

    assert sequence == 0
    sequence_bytes = sequence.to_bytes(12, "big")
    nonce = bytes(left ^ right for left, right in zip(material[76:88], sequence_bytes, strict=True))
    aad = RECORD_LABEL + b"server-to-client\x00" + sequence.to_bytes(8, "big")
    assert AESGCM(material[32:64]).decrypt(nonce, ciphertext, aad) == b"response"
