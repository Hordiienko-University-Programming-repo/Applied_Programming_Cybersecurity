import jwt
from server.audit import audit_request

from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from pydantic import BaseModel, Field, SecretStr

from server.accounts import get_user, init_db
from server.security import authenticate, create_token, decode_token, JWT_TTL
from server.ratelimit import RateLimiter
from server.http_app import EchoIn
from server.mfa import (
    init_mfa, mfa_enabled, verify_login_otp
)

app = FastAPI(title="Secure Net App")

init_db()
init_mfa()
limiter = RateLimiter()


class LoginIn(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=32,
        pattern=r"^[a-zA-Z0-9_.-]+$"
    )
    password: SecretStr
    otp: SecretStr | None = None
@app.middleware("http")
async def require_https(request: Request, call_next):
    if request.url.scheme != "https":
        return JSONResponse(
            status_code=400,
            content={"detail": "HTTPS required"}
        )

    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_error(request, error):
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid input"}
    )


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/echo-http")
def echo(data: EchoIn):
    return {"echo": data.msg}


@app.post("/auth/login")
def login(request: Request, data: LoginIn):
    username = data.username.lower()
    request.state.username = username
    ip = request.client.host if request.client else "unknown"

    if not limiter.allow_login(ip, username):
        raise HTTPException(
            status_code=429,
            detail="Too many attempts"
        )

    user = authenticate(
        username,
        data.password.get_secret_value()
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    code = data.otp.get_secret_value() if data.otp else None
    accepted, mfa = verify_login_otp(username, code)

    if not accepted:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials or OTP"
        )

    return {
        "access_token": create_token(user["username"], mfa=mfa),
        # OAuth token type, not a password.
        "token_type": "bearer",  # nosec B105
        "expires_in": JWT_TTL
    }

def require_user(request: Request):
    auth = request.headers.get("Authorization", "")
    scheme, _, token = auth.partition(" ")

    if scheme.lower() != "bearer" or not token or len(token) > 4096:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        payload = decode_token(token)
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        ) from None

    user = get_user(payload["sub"])

    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    request.state.username = user['username']
    if mfa_enabled(user["username"]) and payload.get("mfa") is not True:
        raise HTTPException(
            status_code=401,
            detail="MFA required"
        )
    return user


def require_admin(user=Depends(require_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Forbidden")

    return user


@app.get("/whoami")
def whoami(user=Depends(require_user)):
    return {
        "username": user["username"],
        "role": user["role"]
    }


@app.post("/echo-https")
def protected_echo(data: EchoIn, user=Depends(require_user)):
    return {
        "username": user["username"],
        "echo": data.msg
    }


@app.get("/admin/status")
def admin_status(user=Depends(require_admin)):
    return {
        "status": "ok",
        "role": user["role"]
    }


app.middleware("http")(audit_request)
