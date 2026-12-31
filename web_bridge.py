"""Opt-in, loopback-only text reader for DevilTalk under QEMU. Python 3.9+."""
import argparse
import hashlib
from collections import OrderedDict
import http.client
import json
import re
import ssl
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlencode, urlsplit, quote, urljoin, parse_qs

PORT = 8765
WIKI = "en.wikipedia.org"
DEFAULTS = {WIKI, "example.com", "example.org", "www.rust-lang.org", "doc.rust-lang.org"}
LIMIT = 256 * 1024


# Long link targets live only in this process. A token never changes authority.
TARGETS = OrderedDict()


def clean(text):
    return " ".join(text.split())


def link(url, label):
    label = clean(label)
    if not label or not url.isascii() or len(url) > 2048 or not url.isprintable():
        return label
    if len(url) > 64 or url.startswith("https://" + WIKI + "/wiki/"):
        token = "link " + hashlib.sha256(url.encode()).hexdigest()[:24]
        TARGETS[token] = url
        if len(TARGETS) > 128:
            TARGETS.popitem(last=False)
        url = token
    return "\x1e" + url + "\t" + label


class Links(HTMLParser):
    def __init__(self, base, search=False):
        super().__init__()
        self.base, self.search = base, search
        self.items = []
        self.href = ""
        self.title = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "template", "noscript"):
            self.hidden += 1
        if tag != "a" or self.hidden:
            return
        attrs = dict(attrs)
        if self.search and "result__a" not in (attrs.get("class") or "").split():
            return
        self.href = attrs.get("href") or ""
        self.title = []

    def handle_data(self, data):
        if self.href and not self.hidden:
            self.title.append(data)

    def handle_endtag(self, tag):
        if tag in ("script", "style", "template", "noscript"):
            self.hidden = max(0, self.hidden - 1)
        if tag != "a" or not self.href:
            return
        raw, self.href = self.href, ""
        if raw.startswith("#") or len(self.items) >= 8:
            return
        try:
            url = urljoin(self.base, raw)
            parts = urlsplit(url)
            if self.search and parts.hostname in ("duckduckgo.com", "html.duckduckgo.com"):
                url = parse_qs(parts.query).get("uddg", [""])[0]
            url = url.split("#")[0]
            parts = urlsplit(url)
            if (parts.scheme != "https" or not parts.hostname or parts.netloc != parts.hostname
                    or not re.fullmatch(r"[a-z0-9.-]+", parts.hostname) or " " in url):
                return
            title = clean("".join(self.title))[:100]
            if title and all(u != url for u, _ in self.items):
                self.items.append((url, title))
        except ValueError:
            return


class Reader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "svg", "noscript", "template"):
            self.hidden.append(tag)
        elif tag in ("p", "br", "li", "h1", "h2", "h3", "div"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(re.sub(r"\s+", " ", data))


def plain(markup):
    reader = Reader()
    reader.feed(markup)
    return "\n".join(line.strip() for line in "".join(reader.parts).splitlines() if line.strip())


def fetch(host, path):
    # Direct HTTPS only. Never forward client headers, credentials or cookies.
    conn = http.client.HTTPSConnection(host, 443, timeout=5, context=ssl.create_default_context())
    try:
        conn.request("GET", path, headers={
            "User-Agent": "DevilTalkReader/1.0 (https://github.com/devilTa1K/devi-os)",
            "Accept-Encoding": "identity",
        })
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Site returned HTTP %d. Redirects are disabled." % response.status)
        kind = response.headers.get_content_type()
        if kind not in ("text/html", "text/plain", "application/json"):
            raise ValueError("Unsupported content type.")
        return kind, response.read(LIMIT).decode("utf-8", "replace")
    finally:
        conn.close()


def read_page(value, allowed):
    if value.startswith("link "):
        if value not in TARGETS:
            raise ValueError("Link expired. Reload the results.")
        value = TARGETS[value]
    if value.startswith("!"):
        term = value[1:].strip()
        if not term:
            raise ValueError("Enter a web search term.")
        kind, data = fetch("html.duckduckgo.com", "/html/?" + urlencode({"q": term}))
        if kind != "text/html":
            raise ValueError("Unsupported search response.")
        parser = Links("https://html.duckduckgo.com/", True)
        parser.feed(data)
        if not parser.items:
            return "No web results available. Try Wiki or retry later."
        rows = ["DuckDuckGo / " + term]
        for url, title in parser.items:
            host = urlsplit(url).hostname
            rows.extend(["", link(url, title), host + ("" if host in allowed else "  [needs --allow]")])
        return "\n".join(rows)
    if value.startswith("?"):
        term = value[1:].strip()
        if not term:
            raise ValueError("Enter a search term.")
        path = "/w/api.php?" + urlencode(dict(action="query", format="json", list="search",
                                             srsearch=term, srlimit=6, srprop="snippet"))
        kind, data = fetch(WIKI, path)
        if kind != "application/json":
            raise ValueError("Unexpected search response.")
        entries = json.loads(data)["query"]["search"]
        rows = ["Wikipedia: " + term, "Click a title to open the article."]
        for i, entry in enumerate(entries, 1):
            title = clean(entry["title"])
            target = "https://" + WIKI + "/wiki/" + quote(title.replace(" ", "_"), safe="")
            rows.extend(["", link(target, f"{i}. {title}"), clean(plain(entry["snippet"]))])
        return "\n".join(rows if entries else rows + ["No results."])
    if value.startswith("wiki "):
        host, path = WIKI, "/wiki/" + quote(value[5:].strip().replace(" ", "_"), safe="")
    else:
        url = urlsplit(value)
        if url.scheme != "https" or url.netloc.lower() not in allowed or url.fragment:
            raise ValueError("Use an allowed HTTPS host without a port or fragment.")
        host = url.netloc.lower()
        path = (url.path or "/") + ("?" + url.query if url.query else "")
        if " " in path or "\\" in path:
            raise ValueError("Invalid path.")
    kind, data = fetch(host, path)
    if kind != "text/html":
        return data.replace("\x1e", " ")
    parser = Links("https://" + host + path)
    parser.feed(data)
    lines = [link(url, title + " / " + urlsplit(url).hostname)
             for url, title in parser.items if urlsplit(url).hostname in allowed]
    body = plain(data).replace("\x1e", " ")
    if not lines:
        return body
    return body[:1900] + "\n\nLinks\n" + "\n".join(lines)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(6)

    def log_message(self, *args):
        pass  # Keep queries out of the console.

    def do_GET(self):
        if (self.headers.get("Host") != f"10.0.2.2:{PORT}" or
                not re.fullmatch(r"/read/(?:[0-9a-f]{2}){1,64}", self.path)):
            self.send_error(403)
            return
        try:
            value = bytes.fromhex(self.path[6:]).decode("ascii")
            if not value.isprintable():
                raise ValueError("Invalid input.")
            text = read_page(value, self.server.allowed)
            status = 200
        except ssl.SSLCertVerificationError:
            status, text = 502, "Certificate verification failed. Connection refused."
        except (OSError, http.client.HTTPException):
            status, text = 502, "Windows could not reach the HTTPS site."
        except (ValueError, KeyError, TypeError, AttributeError, AssertionError) as error:
            status, text = 400, str(error)[:180]
        body = text.replace("<", "[").replace(">", "]").encode("ascii", "replace")
        if len(body) > 3550:
            body = body[:3520] + b"\n[Preview truncated]"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=us-ascii")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow", action="append", default=[], help="Additional trusted HTTPS hostname")
    args = parser.parse_args()
    if any(not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", h) for h in args.allow):
        parser.error("Supply plain hostnames only")
    with HTTPServer(("127.0.0.1", PORT), Handler) as server:
        server.allowed = DEFAULTS.union(h.lower() for h in args.allow)
        print("DevilTalk text bridge on localhost:8765. Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
