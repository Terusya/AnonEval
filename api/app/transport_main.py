import json
import logging
import os
from contextlib import asynccontextmanager
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from app.config import get_settings
from app.secure_channel import (
    MAX_SEQUENCE,
    SecureChannelError,
    SecureChannelServer,
    decode_base64,
    encode_base64,
)


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("survey.transport")
settings = get_settings()
MAX_RECORD_BYTES = 1024 * 1024
ALLOWED_METHODS = {"GET", "POST", "PATCH", "DELETE"}
PUBLIC_AUTH_PATHS = {
    "/api/v1/auth/login",
    "/api/v1/auth/password-reset/request",
    "/api/v1/auth/password-reset/confirm",
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HandshakeRequest(StrictModel):
    client_public_key: str = Field(min_length=80, max_length=100)
    client_nonce: str = Field(min_length=40, max_length=50)


class FinishedRequest(StrictModel):
    session_id: str = Field(min_length=40, max_length=50)
    finished: str = Field(min_length=40, max_length=50)


class EncryptedRecord(StrictModel):
    session_id: str = Field(min_length=40, max_length=50)
    sequence: str = Field(pattern=r"^(0|[1-9][0-9]{0,19})$")
    ciphertext: str = Field(min_length=24, max_length=2 * (MAX_RECORD_BYTES + 16))


class ApiRequest(StrictModel):
    method: Literal["GET", "POST", "PATCH", "DELETE"]
    path: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", max_length=2 * MAX_RECORD_BYTES)
    cookie: str | None = Field(default=None, max_length=256)


@asynccontextmanager
async def lifespan(application: FastAPI):
    encoded_private_key = os.environ.get("CHANNEL_SIGNING_PRIVATE_KEY", "")
    try:
        private_key_der = decode_base64(encoded_private_key)
        application.state.channel = SecureChannelServer.from_private_key_der(private_key_der)
    except (SecureChannelError, ValueError) as error:
        raise RuntimeError("CHANNEL_SIGNING_PRIVATE_KEY must be a base64-encoded P-256 PKCS#8 key") from error
    yield


app = FastAPI(title="Anonymous Survey Secure Transport", lifespan=lifespan)


@app.post("/secure/handshake")
async def start_handshake(payload: HandshakeRequest, request: Request) -> dict[str, str]:
    try:
        return request.app.state.channel.start_handshake(
            payload.client_public_key, payload.client_nonce
        )
    except SecureChannelError as error:
        raise HTTPException(status_code=400, detail="Invalid secure-channel handshake") from error


@app.post("/secure/finish", status_code=204)
async def finish_handshake(payload: FinishedRequest, request: Request) -> Response:
    try:
        request.app.state.channel.finish_handshake(payload.session_id, payload.finished)
    except SecureChannelError as error:
        raise HTTPException(status_code=400, detail="Secure-channel handshake rejected") from error
    return Response(status_code=204)


@app.post("/secure/message")
async def secure_message(payload: EncryptedRecord, request: Request) -> Response:
    channel: SecureChannelServer = request.app.state.channel
    try:
        sequence = int(payload.sequence)
        if sequence > MAX_SEQUENCE:
            raise SecureChannelError("Sequence number exhausted")
        ciphertext = decode_base64(payload.ciphertext)
        if len(ciphertext) > MAX_RECORD_BYTES + 16:
            raise SecureChannelError("Record is too large")
        async with channel.locked_session(payload.session_id) as session:
            try:
                plaintext = channel.decrypt_client_record(session, sequence, ciphertext)
            except SecureChannelError:
                channel.discard_session(payload.session_id)
                raise
            result = await dispatch_request(request, plaintext)
            result_bytes = json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if len(result_bytes) > MAX_RECORD_BYTES:
                result_bytes = json.dumps(
                    {"status": 502, "headers": {}, "set_cookie": None, "body": ""},
                    separators=(",", ":"),
                ).encode("utf-8")
            response_sequence, encrypted = channel.encrypt_server_record(session, result_bytes)
            return JSONResponse(
                {
                    "sequence": str(response_sequence),
                    "ciphertext": encode_base64(encrypted),
                },
                headers={"Cache-Control": "no-store"},
            )
    except SecureChannelError as error:
        raise HTTPException(status_code=400, detail="Secure-channel record rejected") from error


async def dispatch_request(request: Request, plaintext: bytes) -> dict[str, object]:
    try:
        api_request = ApiRequest.model_validate_json(plaintext)
    except (ValueError, UnicodeDecodeError):
        return _encrypted_api_response(400, b'{"detail":"Invalid request"}')

    parsed_path = urlsplit(api_request.path)
    if (
        parsed_path.scheme
        or parsed_path.netloc
        or parsed_path.fragment
        or not parsed_path.path.startswith("/api/v1/")
        or "\x00" in api_request.path
        or api_request.method not in ALLOWED_METHODS
    ):
        return _encrypted_api_response(400, b'{"detail":"Invalid request"}')

    cookie = api_request.cookie
    cookie_value = _cookie_value(cookie, "survey_session")
    try:
        body = decode_base64(api_request.body) if api_request.body else b""
    except SecureChannelError:
        return _encrypted_api_response(400, b'{"detail":"Invalid request"}')
    client_ip = request.headers.get("x-real-ip", "")
    upstream_headers: dict[str, str] = {}
    content_type = _header(api_request.headers, "content-type")
    if content_type:
        upstream_headers["content-type"] = content_type
    accept = _header(api_request.headers, "accept")
    if accept:
        upstream_headers["accept"] = accept
    if client_ip:
        upstream_headers["x-real-ip"] = client_ip
    cookies = {"survey_session": cookie_value} if cookie_value else {}

    auth_path = parsed_path.path.startswith("/api/v1/auth/")
    requires_auth = not (auth_path and parsed_path.path in PUBLIC_AUTH_PATHS)
    if requires_auth:
        try:
            verify_response = await _http_request(
                "GET",
                "http://auth-service:8000/internal/verify",
                headers={"x-internal-secret": settings.app_internal_secret, **_ip_header(client_ip)},
                cookies=cookies,
            )
        except httpx.RequestError:
            logger.exception("Session verification service unavailable")
            return _encrypted_api_response(503, b'{"detail":"Authentication service unavailable"}')
        if verify_response.status_code != 204:
            return _encrypted_api_response(401, b'{"detail":"Unauthorized"}')
        user_headers = {
            "x-user-id": verify_response.headers["x-user-id"],
            "x-user-role": verify_response.headers["x-user-role"],
            "x-username": verify_response.headers["x-username"],
        }
        upstream_headers.update(user_headers)
        upstream_headers["x-internal-secret"] = settings.app_internal_secret

    upstream = "http://auth-service:8000" if auth_path else "http://survey-service:8000"
    if parsed_path.path == "/api/v1/auth/me":
        upstream_headers["x-internal-secret"] = settings.app_internal_secret
    try:
        upstream_response = await _http_request(
            api_request.method,
            upstream + api_request.path,
            headers=upstream_headers,
            cookies=cookies,
            content=body,
        )
    except httpx.RequestError:
        logger.exception("API service unavailable")
        return _encrypted_api_response(503, b'{"detail":"Service unavailable"}')

    response_headers: dict[str, str] = {}
    response_content_type = upstream_response.headers.get("content-type")
    if response_content_type:
        response_headers["content-type"] = response_content_type
    set_cookie = upstream_response.headers.get("set-cookie")
    body = upstream_response.content
    if len(body) > MAX_RECORD_BYTES:
        return _encrypted_api_response(502, b'{"detail":"Response too large"}')
    return {
        "status": upstream_response.status_code,
        "headers": response_headers,
        "set_cookie": set_cookie,
        "body": encode_base64(body),
    }


def _encrypted_api_response(status: int, body: bytes) -> dict[str, object]:
    return {
        "status": status,
        "headers": {"content-type": "application/json"},
        "set_cookie": None,
        "body": encode_base64(body),
    }


def _cookie_value(cookie: str | None, name: str) -> str | None:
    if not cookie:
        return None
    for pair in cookie.split(";"):
        key, separator, value = pair.strip().partition("=")
        if separator and key == name and value:
            return value
    return None


def _header(headers: dict[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def _ip_header(client_ip: str) -> dict[str, str]:
    return {"x-real-ip": client_ip} if client_ip else {}


async def _http_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
        return await client.request(method, url, **kwargs)
