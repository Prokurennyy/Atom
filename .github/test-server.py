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
            import time
            data = os.urandom(2_000_000)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            for i in range(0, len(data), 100_000):  # медленно: ~4 с, вкладка закроется раньше
                self.wfile.write(data[i:i + 100_000])
                self.wfile.flush()
                time.sleep(0.2)
            sys.stderr.write('guarded.bin sent fully\n')
            return
        if self.path.startswith('/slow.zip'):
            # Медленная загрузка ~40 МБ за ~40 с — для снимка панели загрузок с ходом.
            import time
            self.send_response(200)
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', 'attachment; filename="atom-wallpapers.zip"')
            self.send_header('Content-Length', str(40_000_000))
            self.end_headers()
            chunk = os.urandom(500_000)
            try:
                for _ in range(80):
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(0.5)
            except OSError:
                pass
            return
        super().do_GET()

    def do_POST(self):
        # Форма входа шага 0b: тело (тестовые логин и пароль) читается и не пишется в журнал.
        n = int(self.headers.get('Content-Length') or 0)
        self.rfile.read(min(n, 65536))
        self.send_response(303)
        self.send_header('Location', '/welcome.html')
        self.end_headers()

http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), functools.partial(Handler, directory=ROOT)).serve_forever()
