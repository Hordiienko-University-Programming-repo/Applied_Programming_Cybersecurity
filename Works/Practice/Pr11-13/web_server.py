from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class LabHandler(SimpleHTTPRequestHandler):
    def version_string(self):
        return "PR11-13"


if __name__ == "__main__":
    directory = Path(__file__).resolve().parent / "web-demo"
    handler = partial(LabHandler, directory=directory)

    with ThreadingHTTPServer(("10.77.11.20", 8080), handler) as server:
        print("web запущено на 10.77.11.20:8080", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
