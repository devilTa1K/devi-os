import http.client
import json
import ssl
import threading
import unittest
from unittest.mock import patch
import web_bridge as web


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.server = web.HTTPServer(("127.0.0.1", 0), web.Handler)
        self.server.allowed = web.DEFAULTS
        self.addCleanup(self.server.server_close)

    def request(self, value, host="10.0.2.2:8765"):
        thread = threading.Thread(target=self.server.handle_request, daemon=True)
        thread.start()
        client = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        client.request("GET", "/read/" + value.encode().hex(), headers={"Host": host})
        reply = client.getresponse()
        data = reply.read().decode()
        client.close()
        thread.join(2)
        return reply.status, data

    @patch("web_bridge.fetch")
    def test_search(self, fetch):
        entries = [{"title": "Rust", "snippet": "<b>Safe</b> systems"}]
        fetch.return_value = "application/json", json.dumps({"query": {"search": entries}})
        status, text = self.request("?rust & os")
        self.assertEqual(status, 200)
        self.assertIn("1. Rust\nSafe systems", text)
        self.assertIn("srsearch=rust+%26+os", fetch.call_args.args[1])
        self.assertEqual(fetch.call_args.args[0], web.WIKI)

    @patch("web_bridge.fetch")
    def test_article(self, fetch):
        fetch.return_value = "text/html", "<script>x</script><p>Example</p>"
        self.assertEqual(self.request("wiki Operating system"), (200, "Example"))
        fetch.assert_called_once_with(web.WIKI, "/wiki/Operating_system")

    @patch("web_bridge.fetch")
    def test_limits(self, fetch):
        fetch.return_value = "text/plain", "a"*5000
        status, data = self.request("https://example.com")
        self.assertEqual(status, 200)
        self.assertLess(len(data), 3550)
        self.assertIn("truncated", data)

    @patch("web_bridge.fetch")
    def test_invalid(self, fetch):
        for url in ["https://localhost", "https://example.com:80", "http://example.com",
                    "https://example.com@127.0.0.1", "https://example.com/\r\nX: y", "?"]:
            self.assertEqual(self.request(url)[0], 400)
        self.assertEqual(self.request("x"*65)[0], 403)
        self.assertEqual(self.request("?rust", "localhost")[0], 403)
        fetch.assert_not_called()

    @patch("web_bridge.http.client.HTTPSConnection")
    def test_tls(self, conn):
        conn.return_value.request.side_effect = ssl.SSLCertVerificationError()
        self.assertEqual(self.request("https://example.com")[0], 502)
        ctx = conn.call_args.kwargs["context"]
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    @patch("web_bridge.http.client.HTTPSConnection")
    def test_redirect(self, conn):
        conn.return_value.getresponse.return_value.status = 302
        self.assertEqual(self.request("https://example.org")[0], 400)
        self.assertEqual(conn.call_count, 1)
