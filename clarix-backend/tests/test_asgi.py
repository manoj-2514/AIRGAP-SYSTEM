import importlib.util
import unittest

from tests.helpers import Env


@unittest.skipUnless(importlib.util.find_spec("fastapi"), "FastAPI is an optional dependency")
class FastApiStaticServing(Env):
    def test_frontend_and_security_headers_are_served(self):
        try:
            from fastapi.testclient import TestClient
        except ImportError as error:
            self.skipTest(f"FastAPI test client dependencies are unavailable: {error}")
        from clarix.web.asgi import create_fastapi_app

        with TestClient(create_fastapi_app(self.ctx)) as client:
            response = client.get("/")
            self.assertEqual(response.status_code, 200)
            self.assertIn("Clarix", response.text)
            self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")
            self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
            api_response = client.get("/api/overview")
            self.assertEqual(api_response.status_code, 200)
            self.assertEqual(api_response.headers["Cache-Control"], "no-store")
