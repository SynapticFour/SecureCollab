# SPDX-License-Identifier: Apache-2.0
"""HTTP helpers with timeouts. Identity via Authorization Bearer token."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .crypto import _safe_name, local_state_path, write_private_file
from .exceptions import APIError

# Keys and bundles are tens of MB, and the server checks them before it answers.
HTTP_TIMEOUT = 120


def _token_path(email: str) -> Path:
    return local_state_path("tokens", f"{_safe_name(email.strip().lower())}.token")


def _auth_headers(token: str = "", email: str = "") -> list[tuple[str, str]]:
    """Use the given token, else SECURECOLLAB_TOKEN, else the one saved by ``api_login``."""
    token = token or os.environ.get("SECURECOLLAB_TOKEN", "").strip()
    if not token and email and _token_path(email).exists():
        token = _token_path(email).read_text(encoding="utf-8").strip()
    if not token:
        return []
    return [("Authorization", f"Bearer {token}")]


def api_get(api_base_url: str, path: str, email: str = "", token: str = "") -> dict[str, Any] | list[Any]:
    url = f"{api_base_url.rstrip('/')}{path}"
    req = Request(url, method="GET")
    for k, v in _auth_headers(token, email):
        req.add_header(k, v)
    return _send(req)


def api_post(
    api_base_url: str,
    path: str,
    data: dict[str, Any] | None = None,
    form: dict[str, Any] | None = None,
    file_path: Path | None = None,
    file_field: str = "file",
    email: str = "",
    token: str = "",
) -> dict[str, Any]:
    url = f"{api_base_url.rstrip('/')}{path}"
    if form is not None or file_path is not None:
        boundary = "----SecureCollabSDK"
        body_parts: list[bytes | str] = []
        if form:
            for k, v in form.items():
                body_parts.append(
                    f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
                )
        if file_path is not None and file_path.exists():
            raw = file_path.read_bytes()
            body_parts.append(
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
                f"filename=\"{file_path.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
            )
            body_parts.append(raw)
            body_parts.append(b"\r\n")
        body_parts.append(f"--{boundary}--\r\n".encode())
        body = b"".join(p if isinstance(p, bytes) else p.encode() for p in body_parts)
        req = Request(url, data=body, method="POST")
        req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        req.add_header("Content-Length", str(len(body)))
    else:
        req = Request(url, data=json.dumps(data or {}).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
    for k, v in _auth_headers(token, email):
        req.add_header(k, v)
    return _send(req)


def _send(req: Request) -> Any:
    try:
        with urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        try:
            detail = json.loads(e.read().decode()).get("detail")
        except (ValueError, AttributeError):
            detail = None
        hint = " Run `securecollab login` first." if e.code == 401 else ""
        raise APIError(f"HTTP {e.code}: {detail or e.reason}.{hint}") from e
    except URLError as e:
        raise APIError(f"Server not reachable: {e.reason}") from e


def api_login(api_base_url: str, email: str, password: str) -> str:
    """Log in and save the token for later calls with the same e-mail."""
    body = api_post(api_base_url, "/auth/login", data={"email": email, "password": password})
    token = body.get("token")
    if not isinstance(token, str) or not token:
        raise APIError("Login did not return a token")
    write_private_file(_token_path(email), token.encode("utf-8"))
    return token
