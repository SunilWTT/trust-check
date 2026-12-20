import json, os, sys
from http.server import BaseHTTPRequestHandler
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _lib import process


class handler(BaseHTTPRequestHandler):
    def _go(self, method):
        raw = ''
        if method == 'POST':
            n = min(int(self.headers.get('Content-Length') or 0), 8192)
            raw = self.rfile.read(n).decode('utf-8', 'replace')
        ip = (self.headers.get('x-forwarded-for') or self.headers.get('x-real-ip') or self.client_address[0]).split(',')[0].strip()
        code, obj = process(method, raw, ip)
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self): self._go('GET')
    def do_POST(self): self._go('POST')
