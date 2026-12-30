"""External controller HTTP API; fake demo entrypoint for claim/status only."""
from urllib.parse import urlparse, parse_qs
from .httpio import Handler, ThreadingHTTPServer
from .core import require

def server(workflow, host='127.0.0.1', port=0):
    class ControllerHandler(Handler):
        def read(self):
            p = urlparse(self.path)
            require(p.path == '/status', 'unknown endpoint')
            return workflow.ledger.get(parse_qs(p.query)['id'][0])
        def write(self, body):
            require(self.path == '/claim', 'unknown endpoint')
            return workflow.claim(body['pid'], body['grant'], body['target'], body['content'], body['before'])
    return ThreadingHTTPServer((host, port), ControllerHandler)
