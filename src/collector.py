"""Core Meraki Dashboard API v1 request wrapper."""

from __future__ import annotations

import email.utils
import random
import time
from datetime import datetime, timezone
from typing import Any, Mapping, Optional
from urllib.parse import urljoin, urlparse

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

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "MerakiFetcher":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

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


def collect_snapshot(fetcher: MerakiFetcher, org_id: str) -> dict[str, Any]:
    """Collect read-only organization and network configuration for assessment."""
    collection_errors: list[dict[str, Any]] = []

    def collect(
        path: str,
        endpoint: str,
        *,
        paginated: bool = False,
    ) -> Any:
        try:
            if paginated:
                return fetcher.fetch_all(path)
            return fetcher.get(path)
        except MerakiAPIError as exc:
            collection_errors.append(
                {
                    "endpoint": endpoint,
                    "status_code": exc.status_code,
                    "message": (
                        f"Meraki API returned HTTP {exc.status_code}."
                        if exc.status_code is not None
                        else "Request failed after retries."
                    ),
                }
            )
            return None

    organization_path = f"/organizations/{org_id}"
    admins = collect(
        f"{organization_path}/admins",
        "/organizations/{organizationId}/admins",
        paginated=True,
    )
    login_security = collect(
        f"{organization_path}/loginSecurity",
        "/organizations/{organizationId}/loginSecurity",
    )
    networks = collect(
        f"{organization_path}/networks",
        "/organizations/{organizationId}/networks",
        paginated=True,
    )
    config_templates = collect(
        f"{organization_path}/configTemplates",
        "/organizations/{organizationId}/configTemplates",
        paginated=True,
    )
    devices = collect(
        f"{organization_path}/inventory/devices",
        "/organizations/{organizationId}/inventory/devices",
        paginated=True,
    )

    network_evidence = None
    if networks is not None:
        network_evidence = []
        for network in networks:
            if not isinstance(network, dict):
                collection_errors.append(
                    {
                        "endpoint": "/organizations/{organizationId}/networks",
                        "status_code": None,
                        "message": "A network response item was not an object.",
                    }
                )
                network_evidence.append(
                    {
                        "network": None,
                        "firewall_rules": None,
                        "site_to_site_vpn": None,
                        "syslog_servers": None,
                    }
                )
                continue

            network_id = network.get("id")
            product_types = network.get("productTypes")
            if not network_id:
                collection_errors.append(
                    {
                        "endpoint": "/organizations/{organizationId}/networks",
                        "status_code": None,
                        "message": "A network response item did not include an ID.",
                    }
                )
                network_evidence.append(
                    {
                        "network": network,
                        "firewall_rules": None,
                        "site_to_site_vpn": None,
                        "syslog_servers": None,
                    }
                )
                continue

            network_path = f"/networks/{network_id}"
            appliance_enabled = isinstance(product_types, list) and "appliance" in product_types
            firewall_rules = None
            site_to_site_vpn = None
            if appliance_enabled:
                firewall_rules = collect(
                    f"{network_path}/appliance/firewall/l3FirewallRules",
                    "/networks/{networkId}/appliance/firewall/l3FirewallRules",
                )
                site_to_site_vpn = collect(
                    f"{network_path}/appliance/vpn/siteToSiteVpn",
                    "/networks/{networkId}/appliance/vpn/siteToSiteVpn",
                )

            syslog_servers = collect(
                f"{network_path}/syslogServers",
                "/networks/{networkId}/syslogServers",
            )
            network_evidence.append(
                {
                    "network": network,
                    "firewall_rules": firewall_rules,
                    "site_to_site_vpn": site_to_site_vpn,
                    "syslog_servers": syslog_servers,
                }
            )

    return {
        "admins": admins,
        "login_security": login_security,
        "networks": network_evidence,
        "config_templates": config_templates,
        "devices": devices,
        "collection_errors": collection_errors,
    }
