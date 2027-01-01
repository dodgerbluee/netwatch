"""A small OpenID Connect service with invented people. It checks what Netwatch sends."""

import base64
import hashlib
import secrets
import threading
import time
from urllib.parse import urlencode

import uvicorn
from authlib.jose import JsonWebKey, jwt
from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse, Response

CLIENT = "netwatch"
SECRET = "invented-secret"  # noqa: S105


def build(issuer: str) -> FastAPI:
    app = FastAPI()
    key = JsonWebKey.generate_key("RSA", 2048, {"kid": "invented"}, is_private=True)
    person = {"sub": "", "preferred_username": ""}
    started: dict[str, dict[str, str]] = {}

    @app.get("/.well-known/openid-configuration")
    def discovery() -> dict[str, object]:
        return {
            "issuer": issuer,
            "authorization_endpoint": issuer + "/authorize",
            "token_endpoint": issuer + "/token",
            "userinfo_endpoint": issuer + "/userinfo",
            "jwks_uri": issuer + "/keys",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    @app.get("/keys")
    def keys() -> dict[str, object]:
        return {"keys": [key.as_dict(is_private=False)]}

    @app.post("/person/{sub}/{username}")
    def become(sub: str, username: str) -> None:
        """Who is signed in at this service from now on."""
        person.update(sub=sub, preferred_username=username)

    @app.get("/authorize")
    def authorize(
        redirect_uri: str, state: str, nonce: str, code_challenge: str, client_id: str
    ) -> RedirectResponse:
        if client_id != CLIENT:
            raise HTTPException(400)
        code = secrets.token_urlsafe(16)
        started[code] = person | {"nonce": nonce, "challenge": code_challenge}
        return RedirectResponse(f"{redirect_uri}?{urlencode({'code': code, 'state': state})}")

    @app.post("/token")
    def token(
        code: str = Form(),
        code_verifier: str = Form(),
        client_id: str = Form(),
        client_secret: str = Form(),
    ) -> Response:
        if (client_id, client_secret) != (CLIENT, SECRET):
            return JSONResponse({"error": "invalid_client"}, 401)
        if code not in started:
            return JSONResponse({"error": "invalid_grant"}, 400)
        claims = started.pop(code)
        digest = hashlib.sha256(code_verifier.encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != claims.pop("challenge"):
            raise HTTPException(400)
        now = int(time.time())
        payload = claims | {"iss": issuer, "aud": CLIENT, "iat": now, "exp": now + 60}
        signed = jwt.encode({"alg": "RS256", "kid": "invented"}, payload, key).decode()
        return JSONResponse({"access_token": "unused", "token_type": "Bearer", "id_token": signed})

    return app


def serve_in_background(port: int) -> None:
    app = build(f"http://127.0.0.1:{port}")
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    threading.Thread(target=uvicorn.Server(config).run, daemon=True).start()
