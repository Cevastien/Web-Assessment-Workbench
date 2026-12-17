"""Deliberately vulnerable, disposable test fixture. Bind only inside the lab."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import sqlite3


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(Path(__file__).parent / "crawl-site"), **kwargs)

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path in {"/admin/", "/health"}:
            self.send_response(403 if parsed.path == "/admin/" else 200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Administrator access required" if parsed.path == "/admin/" else b"Fixture healthy")
            return
        if parsed.path != "/search":
            return super().do_GET()
        value = parse_qs(parsed.query).get("id", ["1"])[0]
        with sqlite3.connect(":memory:") as db:
            db.executescript("CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES(1,'Local fixture product');")
            try:
                # Intentionally unsafe query, solely for the isolated SQL scanner test.
                rows = db.execute("SELECT name FROM products WHERE id=" + value).fetchall()
                body = "<html><title>Search fixture</title><body>" + str(rows) + "</body></html>"
                self.send_response(200)
            except sqlite3.Error as error:
                body = "SQLite error: " + str(error)
                self.send_response(500)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())


ThreadingHTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
