"""Deliberately vulnerable demo app for scripts/e2e/run_e2e.py. NEVER deploy. Binds to 127.0.0.1 only."""
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

DEMO_RCE = False                                         # keeps the /ping pattern for SAST, but the branch can never run
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"   # hardcoded secret (SAST + secret scan)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
db.execute("INSERT INTO items VALUES (1, 'apple')")


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        body = "<html><body><a href='/search?q=a'>search</a> <a href='/item?id=1'>item</a></body></html>"
        if u.path == "/search":                      # reflected XSS
            body = f"<html><body>Results for {q.get('q', [''])[0]}</body></html>"
        elif u.path == "/item":                      # SQL injection (string concatenation)
            try:
                rows = db.execute("SELECT name FROM items WHERE id=" + q.get("id", ["0"])[0]).fetchall()
                body = f"<html><body>{rows}</body></html>"
            except sqlite3.Error as e:
                body = f"<html><body>SQL error: {e}</body></html>"
        elif u.path == "/ping" and DEMO_RCE:                      # command injection
            body = subprocess.check_output("echo " + q.get("host", [""])[0], shell=True).decode()
        data = body.encode()
        self.send_response(200)                      # no CSP, X-Frame-Options, nosniff
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    import sys
    p = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    eval(input("x") if False else "1")               # eval use (SAST)
    HTTPServer(("127.0.0.1", p), H).serve_forever()
