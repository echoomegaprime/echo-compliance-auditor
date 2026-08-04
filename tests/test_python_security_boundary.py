from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

import security


def _loopback_request(query: bytes = b"") -> Request:
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/protected",
            "raw_path": b"/protected",
            "query_string": query,
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 80),
        }
    )


class PythonSecurityBoundaryTests(unittest.TestCase):
    def test_loopback_peer_still_requires_a_credential(self) -> None:
        with patch.object(security, "api_key", return_value="test-service-key"):
            with self.assertRaises(HTTPException) as raised:
                security._check_auth("protected-test", None, request=_loopback_request())
        self.assertEqual(raised.exception.status_code, 401)
        self.assertFalse(security.trust_loopback())

    def test_query_string_is_not_accepted_as_an_api_key(self) -> None:
        request = _loopback_request(b"key=test-service-key")
        self.assertIsNone(security.extract_api_key(request, None))


if __name__ == "__main__":
    unittest.main()
