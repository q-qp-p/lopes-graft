import json
import logging
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any, cast

from graft.engines.secops.auth import SecOpsAuthResolver
from graft.engines.secops.config import SecOpsConfig

logger = logging.getLogger("graft.secops.client")


class _SameOriginHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        orig_parsed = urllib.parse.urlsplit(req.full_url)
        new_parsed = urllib.parse.urlsplit(newurl)
        if new_parsed.scheme != "https" or new_parsed.netloc != orig_parsed.netloc:
            raise urllib.error.URLError(
                f"Blocked cross-origin or non-HTTPS redirect from {orig_parsed.netloc} "
                f"to {new_parsed.scheme}://{new_parsed.netloc}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_https_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    https_proxies = {
        k.lower(): v for k, v in urllib.request.getproxies().items() if k.lower() == "https"
    }
    opener.add_handler(urllib.request.ProxyHandler(https_proxies))
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener.add_handler(_SameOriginHTTPSRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


class SecOpsApiError(RuntimeError):
    def __init__(
        self,
        message: str,
        status_code: int,
        status: str = "",
        details: list[dict[str, object]] | None = None,
        method: str = "",
        path: str = "",
    ) -> None:
        status_part = f" ({status})" if status else ""
        endpoint_target = f"{method} {path}".strip()
        endpoint_part = f" on {endpoint_target}" if endpoint_target else ""
        super().__init__(f"SecOps API Error {status_code}{status_part}{endpoint_part}: {message}")
        self.status_code = status_code
        self.status = status
        self.details = details or []
        self.method = method
        self.path = path


class SecOpsClient:
    def __init__(
        self,
        config: SecOpsConfig,
        auth_resolver: SecOpsAuthResolver | None = None,
        max_retries: int = 3,
        base_delay_seconds: float = 1.0,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._config = config
        self._auth_resolver = auth_resolver or SecOpsAuthResolver(
            service_account_email=config.service_account_email
        )
        self._max_retries = max_retries
        self._base_delay_seconds = base_delay_seconds
        self._timeout_seconds = timeout_seconds
        self._opener = _build_https_opener()

    def _open(self, req: urllib.request.Request, timeout: float) -> Any:
        return self._opener.open(req, timeout=timeout)

    def _resolve_url(
        self,
        path: str,
        params: Mapping[str, str] | None = None,
        api_version: str | None = None,
    ) -> str:
        base_url = (
            f"https://{self._config.location}-chronicle.googleapis.com/{api_version}"
            if api_version
            else self._config.base_url
        )
        if path.startswith("http://"):
            raise ValueError(f"Insecure cleartext HTTP URL rejected (HTTPS required): {path}")
        if path.startswith("https://"):
            url = path
        elif path.startswith(":"):
            url = f"{base_url}/{self._config.instance_path}{path}"
        elif path.startswith("/"):
            url = f"{base_url}{path}"
        elif path.startswith("projects/"):
            url = f"{base_url}/{path}"
        else:
            url = f"{base_url}/{self._config.instance_path}/{path}"

        base_parsed = urllib.parse.urlsplit(base_url)
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError(f"Invalid URL scheme (HTTPS required): {url}")
        if parsed.netloc != base_parsed.netloc:
            raise ValueError(
                f"Cross-origin SecOps URL rejected (expected {base_parsed.netloc}): {url}"
            )

        raw_segments = parsed.path.split("/")
        decoded_segments = urllib.parse.unquote(parsed.path).split("/")
        if ".." in raw_segments or ".." in decoded_segments:
            raise ValueError(f"Path traversal rejected in SecOps URL: {url}")

        quoted_path = urllib.parse.quote(parsed.path, safe="/:@-%")
        url = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, quoted_path, parsed.query, parsed.fragment)
        )

        if params:
            query = urllib.parse.urlencode(dict(params))
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{query}"

        return url

    def request(
        self,
        method: str,
        path: str,
        body: Mapping[str, object] | None = None,
        params: Mapping[str, str] | None = None,
        api_version: str | None = None,
    ) -> dict[str, object]:
        http_method = method.upper()
        url = self._resolve_url(path, params, api_version=api_version)
        if not url.startswith("https://"):
            raise ValueError(f"Invalid URL scheme (HTTPS required): {url}")

        headers = {
            "Accept": "application/json",
            **self._auth_resolver.get_authorization_header(),
        }

        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(  # noqa: S310
            url=url,
            data=data,
            headers=headers,
            method=http_method,
        )

        attempts = 0
        while True:
            try:
                with self._open(req, timeout=self._timeout_seconds) as response:
                    raw = response.read()
                    if not raw:
                        return {}
                    return cast(dict[str, object], json.loads(raw.decode("utf-8")))
            except urllib.error.HTTPError as err:
                status_code = err.code
                if status_code in (429, 502, 503, 504) and attempts < self._max_retries:
                    attempts += 1
                    sleep_time = self._base_delay_seconds * (2 ** (attempts - 1))
                    logger.warning(
                        "SecOps API returned HTTP %d on %s %s; retrying in %.1fs (attempt %d/%d)",
                        status_code,
                        http_method,
                        path,
                        sleep_time,
                        attempts,
                        self._max_retries,
                    )
                    time.sleep(sleep_time)
                    continue

                error_msg = err.reason
                error_status = ""
                error_details: list[dict[str, object]] = []

                try:
                    payload_raw = err.read()
                    if payload_raw:
                        error_json: Any = json.loads(payload_raw.decode("utf-8"))
                        if (
                            isinstance(error_json, list)
                            and error_json
                            and isinstance(error_json[0], dict)
                        ):
                            error_json = error_json[0]
                        if isinstance(error_json, dict) and isinstance(
                            error_json.get("error"), dict
                        ):
                            error_info = error_json["error"]
                            error_msg = error_info.get("message", error_msg)
                            error_status = str(error_info.get("status", ""))
                            raw_details = error_info.get("details", [])
                            error_details = raw_details if isinstance(raw_details, list) else []
                except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError, OSError):
                    pass

                raise SecOpsApiError(
                    message=str(error_msg),
                    status_code=status_code,
                    status=error_status,
                    details=error_details,
                    method=http_method,
                    path=path,
                ) from err
            except (urllib.error.URLError, TimeoutError, OSError) as err:
                error_msg = getattr(err, "reason", str(err))
                if attempts < self._max_retries:
                    attempts += 1
                    sleep_time = self._base_delay_seconds * (2 ** (attempts - 1))
                    logger.warning(
                        "SecOps API transport error on %s %s (%s); "
                        "retrying in %.1fs (attempt %d/%d)",
                        http_method,
                        path,
                        error_msg,
                        sleep_time,
                        attempts,
                        self._max_retries,
                    )
                    time.sleep(sleep_time)
                    continue
                status_code = 504 if isinstance(err, TimeoutError) else 0
                raise SecOpsApiError(
                    message=f"Network transport error: {error_msg}",
                    status_code=status_code,
                    status="UNAVAILABLE",
                    method=http_method,
                    path=path,
                ) from err
