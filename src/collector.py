"""Core Meraki Dashboard API v1 request wrapper."""

from __future__ import annotations

import argparse
import email.utils
import json
import os
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urljoin, urlparse

from dotenv import load_dotenv
import requests


DEFAULT_BASE_URL = "https://api.meraki.com/api/v1"


class MerakiAPIError(RuntimeError):
    """Raised when Meraki returns an HTTP error or a request cannot complete."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        response: Optional[requests.Response] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response = response


class MerakiFetcher:
    """Synchronous Meraki REST API v1 fetcher."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        session: Optional[requests.Session] = None,
        timeout: float = 30,
        maximum_retries: int = 3,
        wait_on_rate_limit: bool = True,
        nginx_429_retry_wait_time: float = 2,
    ) -> None:
        if not api_key:
            raise ValueError("api_key is required")

        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.maximum_retries = maximum_retries
        self.wait_on_rate_limit = wait_on_rate_limit
        self.nginx_429_retry_wait_time = nginx_429_retry_wait_time
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json: Optional[Any] = None,
    ) -> requests.Response:
        url = self._resolve_url(path_or_url)
        retries = self.maximum_retries

        while True:
            try:
                response = self.session.request(
                    method.upper(),
                    url,
                    params=params,
                    json=json,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                if retries <= 0:
                    raise MerakiAPIError(
                        f"Meraki API request failed: {exc}",
                        status_code=503,
                    ) from exc
                time.sleep(1)
                retries -= 1
                continue

            status = response.status_code
            if status == 429:
                if not self.wait_on_rate_limit or retries <= 0:
                    raise MerakiAPIError(
                        "Meraki API rate limit exceeded",
                        status_code=status,
                        response=response,
                    )
                wait = self._retry_after(response, retries)
                time.sleep(wait)
                retries -= 1
                continue

            if status >= 500:
                if retries <= 0:
                    raise MerakiAPIError(
                        f"Meraki API server error ({status})",
                        status_code=status,
                        response=response,
                    )
                time.sleep(1)
                retries -= 1
                continue

            if status >= 400:
                raise MerakiAPIError(
                    f"Meraki API request failed ({status})",
                    status_code=status,
                    response=response,
                )

            return response

    def get(
        self,
        path_or_url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Any]:
        response = self.request("GET", path_or_url, params=params)
        if response.status_code == 204 or not getattr(response, "content", b"{}"):
            return None
        return response.json()

    def fetch_all(
        self,
        path_or_url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        total_pages: int = -1,
    ) -> list[Any]:
        """Fetch every linked page and flatten list or {'items': [...]} results."""
        url: Optional[str] = self._resolve_url(path_or_url)
        first_params = params
        pages = 0
        items: list[Any] = []

        while url and (total_pages < 0 or pages < total_pages):
            response = self.request("GET", url, params=first_params)
            first_params = None
            pages += 1

            if response.status_code != 204:
                payload = response.json()
                if isinstance(payload, list):
                    items.extend(payload)
                elif isinstance(payload, dict) and isinstance(payload.get("items"), list):
                    items.extend(payload["items"])
                else:
                    return [payload]

            url = self._next_link(response)

        return items

    def fetch_page(
        self,
        path_or_url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Any]:
        """Fetch one page without following pagination links."""
        return self.get(path_or_url, params=params)

    @staticmethod
    def _next_link(response: requests.Response) -> Optional[str]:
        link_header = response.headers.get("Link", "")
        for part in link_header.split(","):
            section = part.strip()
            if 'rel="next"' not in section:
                continue
            left = section.find("<")
            right = section.find(">", left + 1)
            if left >= 0 and right >= 0:
                return section[left + 1:right]
        return None

    def _resolve_url(self, path_or_url: str) -> str:
        if urlparse(path_or_url).scheme:
            return path_or_url
        if path_or_url.startswith("/"):
            path_or_url = path_or_url.lstrip("/")
        return urljoin(f"{self.base_url}/", path_or_url)

    def _retry_after(self, response: requests.Response, retries: int) -> float:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                return max(float(retry_after), 0)
            except ValueError:
                try:
                    retry_at = email.utils.parsedate_to_datetime(retry_after)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=timezone.utc)
                    return max((retry_at - datetime.now(timezone.utc)).total_seconds(), 0)
                except (TypeError, ValueError, OverflowError):
                    pass

        attempt = self.maximum_retries - retries
        return min((2 ** attempt) * (1 + random.random()), self.nginx_429_retry_wait_time)


# Compatibility aliases for callers that prefer collector terminology.
MerakiCollector = MerakiFetcher


def fetch(api_key: str, path_or_url: str, **kwargs: Any) -> Optional[Any]:
    """Convenience wrapper for a single API request."""
    return MerakiFetcher(api_key, **{
        key: value
        for key, value in kwargs.items()
        if key not
        in {"params", "json", "method", "total_pages", "paginate"}
    }).get(path_or_url, params=kwargs.get("params"))


def load_mock_data() -> dict[str, Any]:
    """Load sanitized, API-shaped fixtures for offline demonstrations."""
    examples = Path(__file__).resolve().parent.parent / "examples"
    return {
        "organization": json.loads((examples / "mock_organization.json").read_text(encoding="utf-8")),
        "networks": json.loads((examples / "mock_networks.json").read_text(encoding="utf-8")),
        "devices": json.loads((examples / "mock_devices.json").read_text(encoding="utf-8")),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Collect Meraki Dashboard API evidence.")
    parser.add_argument(
        "--mock-mode",
        action="store_true",
        help="print sanitized example data without credentials or network access",
    )
    args = parser.parse_args(argv)

    if args.mock_mode:
        print(json.dumps(load_mock_data(), indent=2))
        return 0

    load_dotenv()
    api_key = os.getenv("MERAKI_API_KEY")
    org_id = os.getenv("MERAKI_ORG_ID")
    if not api_key or not org_id:
        parser.error("set MERAKI_API_KEY and MERAKI_ORG_ID in .env or the environment")

    fetcher = MerakiFetcher(api_key)
    evidence = {
        "organization": fetcher.get(f"/organizations/{org_id}"),
        "networks": fetcher.fetch_all(f"/organizations/{org_id}/networks"),
        "devices": fetcher.fetch_all(f"/organizations/{org_id}/inventoryDevices"),
    }
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
