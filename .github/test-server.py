# Локальный сайт для проверок: обычные файлы из .github/test плюс /guarded.bin,
# который, как файловые сайты на DLE, отдаётся только при переходе со страницы сайта.
import http.server, sys, functools, os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'test')

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith('/guarded.bin'):
            ref = self.headers.get('Referer', '')
            sys.stderr.write(f'guarded.bin Referer={ref!r}\n')
            if not ref.startswith(f'http://127.0.0.1:{self.server.server_port}/'):
                self.send_response(302)
                self.send_header('Location', '/page.html')
                self.end_headers()
                return
            self.path = '/file.bin'
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Disposition', 'attachment; filename="guarded.bin"')
            with open(os.path.join(ROOT, 'file.bin'), 'rb') as f:
                data = f.read()
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        super().do_GET()

http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), functools.partial(Handler, directory=ROOT)).serve_forever()
