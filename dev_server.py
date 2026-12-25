"""Run the whole site locally:  python dev_server.py   ->  http://127.0.0.1:8000
Reads API keys from a local .env file (never uploaded to GitHub) or from environment variables."""
import os, sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, 'api'))
env = os.path.join(ROOT, '.env')
if os.path.isfile(env):
    for line in open(env, encoding='utf-8-sig'):
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1); os.environ.setdefault(k.strip(), v.strip().strip('"\''))
from check import handler as ApiHandler


class Dev(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw): super().__init__(*a, directory=ROOT, **kw)
    def end_headers(self): self.send_header('Cache-Control', 'no-store'); super().end_headers()
    def _api(self, m): ApiHandler._go(self, m)
    def do_GET(self):
        if self.path.split('?')[0] == '/api/check': return self._api('GET')
        if self.path.startswith(('/api/', '/.env', '/dev_server')): self.send_error(404); return
        super().do_GET()
    def do_POST(self):
        if self.path.split('?')[0] == '/api/check': return self._api('POST')
        self.send_error(404)


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '8000'))
    print(f'TrustCheck running at http://127.0.0.1:{port}  (Ctrl+C to stop)')
    ThreadingHTTPServer(('127.0.0.1', port), Dev).serve_forever()
