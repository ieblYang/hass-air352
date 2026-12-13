"""API client for 352 Air Purifier integration."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)

BASE_URL = "https://app.352air.com/api/v1"


class Air352ApiError(Exception):
    """Base exception for 352 Air API errors."""


class Air352ConnectionError(Air352ApiError):
    """Exception to indicate we cannot connect."""


class Air352AuthError(Air352ApiError):
    """Exception to indicate there is invalid auth."""


CannotConnect = Air352ConnectionError
InvalidAuth = Air352AuthError


class Air352ApiClient:
    """API Client for 352 Air."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the API client flexibly regardless of positional argument order."""
        self._session: aiohttp.ClientSession | None = None
        self._owns_session = False
        self._username: str = ""
        self._password: str = ""
        self._token: str | None = kwargs.get("token")
        self._user_id: str | None = None

        str_args: list[str] = []
        for arg in args:
            if isinstance(arg, aiohttp.ClientSession):
                self._session = arg
            elif isinstance(arg, str):
                str_args.append(arg)

        if len(str_args) >= 1:
            self._username = str_args[0]
        if len(str_args) >= 2:
            self._password = str_args[1]

        if "session" in kwargs and isinstance(kwargs["session"], aiohttp.ClientSession):
            self._session = kwargs["session"]
        if "username" in kwargs and kwargs["username"]:
            self._username = str(kwargs["username"])
        elif "account" in kwargs and kwargs["account"]:
            self._username = str(kwargs["account"])
        elif "phone" in kwargs and kwargs["phone"]:
            self._username = str(kwargs["phone"])
        if "password" in kwargs and kwargs["password"]:
            self._password = str(kwargs["password"])

    @property
    def token(self) -> str | None:
        """Return current auth token."""
        return self._token

    async def _ensure_session(self) -> aiohttp.ClientSession:
        """Ensure an active aiohttp ClientSession exists."""
        if not isinstance(self._session, aiohttp.ClientSession) or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        return self._session

    async def close(self) -> None:
        """Close owned session if created internally."""
        if self._owns_session and isinstance(self._session, aiohttp.ClientSession) and not self._session.closed:
            await self._session.close()

    def _get_headers(self, include_auth: bool = True) -> dict[str, str]:
        """Build request headers mimicking official mobile app to bypass WAF 403."""
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "okhttp/4.9.0",
            "Connection": "keep-alive",
        }
        if include_auth and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
            headers["token"] = self._token
        return headers

    @staticmethod
    def _encrypt_password(password: str) -> str:
        """Encrypt password with MD5 if not already 32-char hex."""
        if not password:
            return ""
        if len(password) == 32 and all(c in "0123456789abcdefABCDEF" for c in password):
            return password.lower()
        return hashlib.md5(password.encode("utf-8")).hexdigest().lower()

    async def _safe_json(self, resp: aiohttp.ClientResponse, endpoint: str) -> dict[str, Any]:
        """Safely parse response text as JSON and log raw HTML on 403/5xx errors."""
        text = await resp.text()
        if resp.status == 401:
            raise Air352AuthError(f"Unauthorized (401) on {endpoint}: {text[:200]}")

        if resp.status != 200:
            _LOGGER.error(
                "352 Air API [%s] HTTP %s 错误，响应内容: %s",
                endpoint,
                resp.status,
                text[:500],
            )
            raise Air352ConnectionError(f"HTTP {resp.status} on {endpoint}")

        try:
            data = json.loads(text)
        except json.JSONDecodeError as err:
            _LOGGER.error(
                "352 Air API [%s] 返回非 JSON 格式内容 (mimetype=%s): %s",
                endpoint,
                resp.content_type,
                text[:500],
            )
            raise Air352ConnectionError(f"Invalid JSON from {endpoint}") from err

        return data

    async def authenticate(self) -> str:
        """Authenticate with 352 Air cloud and retrieve access token."""
        session = await self._ensure_session()
        url = f"{BASE_URL}/enduser/login"
        payload = {
            "account": self._username,
            "username": self._username,
            "password": self._encrypt_password(self._password),
            "phone": self._username,
            "loginType": 1,
            "timestamp": int(time.time() * 1000),
        }

        _LOGGER.debug("Authenticating 352 Air account: %s", self._username)
        try:
            async with session.post(
                url,
                json=payload,
                headers=self._get_headers(include_auth=False),
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                data = await self._safe_json(resp, "enduser/login")
        except aiohttp.ClientError as err:
            raise Air352ConnectionError(f"Network error during login: {err}") from err

        code = data.get("code")
        if code is not None and code not in (0, 200, "0", "200"):
            msg = data.get("message") or data.get("msg") or str(data)
            _LOGGER.error("352 登录接口返回业务错误: code=%s, msg=%s", code, msg)
            raise Air352AuthError(f"Login failed ({code}): {msg}")

        res_data = data.get("data") if isinstance(data.get("data"), dict) else data
        token = (
            res_data.get("token")
            or res_data.get("access_token")
            or res_data.get("accessToken")
        )

        if not token:
            _LOGGER.error("352 登录响应中未找到 token 字段: %s", data)
            raise Air352AuthError("Token missing in login response")

        self._token = token
        self._user_id = str(res_data.get("userId") or res_data.get("id") or "")
        _LOGGER.debug("352 Air authentication succeeded")
        return self._token

    async def _request(
        self,
        method: str,
        path: str,
        json_data: dict[str, Any] | None = None,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        """Make an authenticated API request with automatic re-login on 401."""
        if not self._token:
            await self.authenticate()

        session = await self._ensure_session()
        url = f"{BASE_URL}/{path.lstrip('/')}"
        try:
            async with session.request(
                method,
                url,
                json=json_data,
                headers=self._get_headers(include_auth=True),
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                return await self._safe_json(resp, path)
        except Air352AuthError:
            if retry_auth:
                _LOGGER.info("352 Token expired, re-authenticating...")
                await self.authenticate()
                return await self._request(method, path, json_data=json_data, retry_auth=False)
            raise
        except aiohttp.ClientError as err:
            raise Air352ConnectionError(f"Network error calling {path}: {err}") from err

    async def get_devices(self) -> list[dict[str, Any]]:
        """Fetch list of bound devices."""
        data = await self._request("GET", "enduser/devices")
        res_data = data.get("data", data)
        if isinstance(res_data, list):
            return res_data
        if isinstance(res_data, dict):
            return res_data.get("devices") or res_data.get("list") or []
        return []

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Fetch current status/properties for a specific device."""
        data = await self._request("GET", f"device/{device_id}/status")
        res_data = data.get("data", data)
        return res_data if isinstance(res_data, dict) else {}

    async def control_device(self, device_id: str, properties: dict[str, Any]) -> bool:
        """Send control commands to a device."""
        payload = {"deviceId": device_id, "properties": properties}
        data = await self._request("POST", f"device/{device_id}/control", json_data=payload)
        code = data.get("code")
        return code in (None, 0, 200, "0", "200")


Air352Api = Air352ApiClient
