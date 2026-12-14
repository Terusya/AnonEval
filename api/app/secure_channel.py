import asyncio
import base64
import hashlib
import hmac
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import AsyncIterator

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PROTOCOL_LABEL = b"AnonEval Secure Channel v1\x00"
RECORD_LABEL = b"AnonEval record v1\x00"
SESSION_TTL_SECONDS = 1800
MAX_SESSIONS = 4096
MAX_SEQUENCE = (1 << 64) - 1


class SecureChannelError(ValueError):
    pass


def decode_base64(value: str, expected_length: int | None = None) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise SecureChannelError("Invalid base64 value") from error
    if expected_length is not None and len(decoded) != expected_length:
        raise SecureChannelError("Invalid value length")
    return decoded


def encode_base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _raw_public_key(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def _signature_to_raw(signature: bytes) -> bytes:
    r, s = utils.decode_dss_signature(signature)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _nonce(base_iv: bytes, sequence: int) -> bytes:
    if sequence < 0 or sequence > MAX_SEQUENCE:
        raise SecureChannelError("Sequence number exhausted")
    sequence_bytes = sequence.to_bytes(12, "big")
    return bytes(left ^ right for left, right in zip(base_iv, sequence_bytes, strict=True))


def _aad(direction: bytes, sequence: int) -> bytes:
    if sequence < 0 or sequence > MAX_SEQUENCE:
        raise SecureChannelError("Sequence number exhausted")
    return RECORD_LABEL + direction + b"\x00" + sequence.to_bytes(8, "big")


@dataclass
class ChannelSession:
    session_id: str
    client_to_server_key: bytes
    server_to_client_key: bytes
    client_to_server_iv: bytes
    server_to_client_iv: bytes
    client_finished_key: bytes
    server_finished_key: bytes
    handshake_transcript: bytes
    expires_at: float
    established: bool = False
    client_sequence: int = 0
    server_sequence: int = 0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class SecureChannelServer:
    def __init__(self, signing_private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(signing_private_key.curve, ec.SECP256R1):
            raise ValueError("The channel signing key must use P-256")
        self._signing_key = signing_private_key
        self._sessions: dict[str, ChannelSession] = {}

    @classmethod
    def from_private_key_der(cls, private_key_der: bytes) -> "SecureChannelServer":
        key = serialization.load_der_private_key(private_key_der, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("The channel signing key must be an ECDSA private key")
        return cls(key)

    def start_handshake(self, client_public_value: str, client_nonce_value: str) -> dict[str, str]:
        self._expire_sessions()
        if len(self._sessions) >= MAX_SESSIONS:
            raise SecureChannelError("Too many active secure-channel sessions")

        client_public_bytes = decode_base64(client_public_value, 65)
        client_nonce = decode_base64(client_nonce_value, 32)
        try:
            client_public = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), client_public_bytes
            )
        except ValueError as error:
            raise SecureChannelError("Invalid client ECDH public key") from error

        ephemeral_key = ec.generate_private_key(ec.SECP256R1())
        server_public_bytes = _raw_public_key(ephemeral_key.public_key())
        server_nonce = secrets.token_bytes(32)
        client_hello = (
            PROTOCOL_LABEL
            + len(client_public_bytes).to_bytes(2, "big")
            + client_public_bytes
            + client_nonce
        )
        server_hello = server_nonce + server_public_bytes
        transcript = client_hello + server_hello
        signature_der = self._signing_key.sign(transcript, ec.ECDSA(hashes.SHA256()))
        signature = _signature_to_raw(signature_der)
        shared_secret = ephemeral_key.exchange(ec.ECDH(), client_public)
        key_material = HKDF(
            algorithm=hashes.SHA256(),
            length=152,
            salt=client_nonce + server_nonce,
            info=PROTOCOL_LABEL + hashlib.sha256(transcript).digest(),
        ).derive(shared_secret)
        handshake_transcript = transcript + signature
        session_id = secrets.token_urlsafe(32)
        session = ChannelSession(
            session_id=session_id,
            client_to_server_key=key_material[0:32],
            server_to_client_key=key_material[32:64],
            client_to_server_iv=key_material[64:76],
            server_to_client_iv=key_material[76:88],
            client_finished_key=key_material[88:120],
            server_finished_key=key_material[120:152],
            handshake_transcript=handshake_transcript,
            expires_at=time.monotonic() + SESSION_TTL_SECONDS,
        )
        self._sessions[session_id] = session
        server_finished = hmac.digest(
            session.server_finished_key,
            handshake_transcript + b"\x00server finished",
            "sha256",
        )
        return {
            "session_id": session_id,
            "server_nonce": encode_base64(server_nonce),
            "server_public_key": encode_base64(server_public_bytes),
            "signature": encode_base64(signature),
            "finished": encode_base64(server_finished),
        }

    def finish_handshake(self, session_id: str, client_finished_value: str) -> None:
        session = self._sessions.get(session_id)
        if session is None or session.expires_at <= time.monotonic():
            self._sessions.pop(session_id, None)
            raise SecureChannelError("Unknown or expired handshake")
        client_finished = decode_base64(client_finished_value, 32)
        expected = hmac.digest(
            session.client_finished_key,
            session.handshake_transcript + b"\x00client finished",
            "sha256",
        )
        if not hmac.compare_digest(client_finished, expected):
            self._sessions.pop(session_id, None)
            raise SecureChannelError("Client Finished verification failed")
        session.established = True
        session.expires_at = time.monotonic() + SESSION_TTL_SECONDS

    def get_session(self, session_id: str) -> ChannelSession:
        session = self._sessions.get(session_id)
        if (
            session is None
            or not session.established
            or session.expires_at <= time.monotonic()
        ):
            self._sessions.pop(session_id, None)
            raise SecureChannelError("Unknown or expired secure-channel session")
        session.expires_at = time.monotonic() + SESSION_TTL_SECONDS
        return session

    def decrypt_client_record(
        self, session: ChannelSession, sequence: int, ciphertext: bytes
    ) -> bytes:
        if sequence != session.client_sequence:
            raise SecureChannelError("Out-of-order or replayed client record")
        try:
            plaintext = AESGCM(session.client_to_server_key).decrypt(
                _nonce(session.client_to_server_iv, sequence),
                ciphertext,
                _aad(b"client-to-server", sequence),
            )
        except InvalidTag as error:
            raise SecureChannelError("Client record authentication failed") from error
        session.client_sequence += 1
        return plaintext

    def encrypt_server_record(self, session: ChannelSession, plaintext: bytes) -> tuple[int, bytes]:
        sequence = session.server_sequence
        ciphertext = AESGCM(session.server_to_client_key).encrypt(
            _nonce(session.server_to_client_iv, sequence),
            plaintext,
            _aad(b"server-to-client", sequence),
        )
        session.server_sequence += 1
        return sequence, ciphertext

    def discard_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    @asynccontextmanager
    async def locked_session(self, session_id: str) -> AsyncIterator[ChannelSession]:
        session = self.get_session(session_id)
        async with session.lock:
            if session.expires_at <= time.monotonic():
                self.discard_session(session_id)
                raise SecureChannelError("Expired secure-channel session")
            yield session

    def _expire_sessions(self) -> None:
        now = time.monotonic()
        expired = [
            session_id
            for session_id, session in self._sessions.items()
            if session.expires_at <= now
        ]
        for session_id in expired:
            self._sessions.pop(session_id, None)
