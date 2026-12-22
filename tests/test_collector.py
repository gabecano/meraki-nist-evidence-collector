import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout
from io import StringIO
import json

from src.collector import MerakiFetcher, main


class Response:
    def __init__(self, status_code=200, payload=None, headers=None, content=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content if content is not None else (b"{}" if payload is not None else b"")
        self._payload = payload

    def json(self):
        return self._payload


class MerakiFetcherTests(unittest.TestCase):
    def test_mock_mode_prints_fixtures_without_api_requests(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--mock-mode"]), 0)

        data = json.loads(output.getvalue())
        self.assertEqual(set(data), {"organization", "networks", "devices"})
        self.assertEqual(data["organization"]["name"], "Example Organization")

    def test_authorization_header_and_get(self):
        session = Mock()
        session.headers = {}
        session.request.return_value = Response(payload={"id": "123"})

        fetcher = MerakiFetcher("secret", session=session)
        result = fetcher.get("/organizations/123")

        self.assertEqual(result, {"id": "123"})
        self.assertEqual(session.headers["Authorization"], "Bearer secret")
        session.request.assert_called_once()

    @patch("src.collector.time.sleep")
    def test_retries_429_using_retry_after(self, sleep):
        session = Mock()
        session.headers = {}
        session.request.side_effect = [
            Response(status_code=429, headers={"Retry-After": "2"}),
            Response(payload=[{"id": "N"}]),
        ]

        fetcher = MerakiFetcher("secret", session=session)

        self.assertEqual(fetcher.get("/organizations"), [{"id": "N"}])
        sleep.assert_called_once_with(2)

    @patch("src.collector.time.sleep")
    def test_fetch_all_follows_next_link(self, sleep):
        session = Mock()
        session.headers = {}
        session.request.side_effect = [
            Response(
                payload=[{"id": "1"}],
                headers={"Link": '<https://api.meraki.com/api/v1/networks/2>; rel="next"'},
            ),
            Response(payload=[{"id": "2"}]),
        ]

        fetcher = MerakiFetcher("secret", session=session)

        self.assertEqual(fetcher.fetch_all("/networks"), [{"id": "1"}, {"id": "2"}])


if __name__ == "__main__":
    unittest.main()
