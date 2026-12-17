import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from app.directory_scan import MAX_REQUESTS, discover_directories
from app.scanner import ScanCancelled


class DirectoryDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.target = SimpleNamespace(url="https://93.184.216.34/app",
            in_scope=["https://93.184.216.34/app"], out_of_scope=["https://93.184.216.34/app/backup"])
        self.requests = []
        self.delay = patch("app.directory_scan.REQUEST_DELAY", 0)
        self.delay.start()

    def tearDown(self):
        self.delay.stop()

    async def run_discovery(self, handler, checkpoint=lambda *_: None):
        def record(request):
            self.requests.append(request)
            return handler(request)
        return await discover_directories(self.target, checkpoint, transport=httpx.MockTransport(record))

    async def test_records_real_responses_without_retaining_bodies_or_following_redirects(self):
        def handler(request):
            if request.url.path.endswith("/admin/"):
                return httpx.Response(403, text="Admin denied")
            if request.url.path.endswith("/.env"):
                return httpx.Response(200, text="SECRET=never-save-this")
            if request.url.path.endswith("/login"):
                return httpx.Response(302, headers={"Location": "http://127.0.0.1/private"})
            return httpx.Response(404, text="Missing")
        result = await self.run_discovery(handler)
        self.assertEqual(len(result["alerts"]), 3)
        self.assertTrue(all(item["risk"] == "Informational" for item in result["alerts"]))
        self.assertNotIn("never-save-this", json.dumps(result))
        self.assertTrue(all(request.url.host == "93.184.216.34" for request in self.requests))
        self.assertTrue(all(request.method == "GET" for request in self.requests))
        self.assertFalse(any("/backup/" in request.url.path for request in self.requests))
        self.assertLessEqual(len(self.requests), MAX_REQUESTS)

    async def test_filters_soft_404_and_generic_denial_even_with_reflected_paths(self):
        for status in (200, 403):
            with self.subTest(status=status):
                result = await self.run_discovery(lambda request: httpx.Response(status,
                    text=f"Fallback page for {request.url.path} request 123456789"))
                self.assertEqual(result["alerts"], [])

    async def test_request_budget_shared_across_multiple_scope_paths(self):
        self.target.in_scope += ["https://93.184.216.34/help", "https://93.184.216.34/docs"]
        await self.run_discovery(lambda request: httpx.Response(404))
        self.assertEqual(len(self.requests), MAX_REQUESTS)
        self.assertTrue(any(request.url.path.startswith("/help/") for request in self.requests))

    async def test_cancellation_prevents_requests(self):
        def cancel(*_):
            raise ScanCancelled()
        with self.assertRaises(ScanCancelled):
            await self.run_discovery(lambda request: httpx.Response(404), cancel)
        self.assertEqual(self.requests, [])

    async def test_network_errors_do_not_claim_complete_coverage(self):
        def handler(request):
            if request.url.path.endswith("/admin/"):
                raise httpx.ConnectError("Offline", request=request)
            return httpx.Response(404)
        with self.assertRaisesRegex(RuntimeError, "coverage is incomplete"):
            await self.run_discovery(handler)

    async def test_body_reads_are_bounded(self):
        result = await self.run_discovery(lambda request: httpx.Response(200,
            text="x" * 100000 if request.url.path.endswith("/admin/") else "missing"))
        self.assertEqual(len(result["alerts"]), 1)
        self.assertLess(len(json.dumps(result)), 3000)
