from scanner import scan
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Type','text/plain'); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self,*args): pass

def test_passive_scan():
    s=HTTPServer(('127.0.0.1',0),H); threading.Thread(target=s.serve_forever,daemon=True).start()
    try:
        out=scan(f'http://127.0.0.1:{s.server_port}/')
        assert out['status']==200
        assert any(x['title']=='Missing Content-Security-Policy' for x in out['findings'])
    finally: s.shutdown()
