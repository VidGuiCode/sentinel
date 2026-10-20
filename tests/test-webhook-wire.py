"""Live webhook-wire tests on the loopback interface only (audits
A2/A4). Unlike the stubbed notify suite, this file asserts what a
real receiver sees on the wire: the JSON content type (opener-level
addheaders used to lose to urllib's form-urlencoded default), the
POST body, and the refusal of redirects into the link-local range.
Binds 127.0.0.1 sockets only; no external network. Exit nonzero on
failure.
"""
import http.server
import importlib.util
import json
import pathlib
import socket
import threading

spec = importlib.util.spec_from_file_location(
    'sm_wire', pathlib.Path(__file__).resolve().parent.parent / 'sentinel-monitor.py')
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

import urllib.request  # noqa: E402 - after the module load, like the worker

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))
    print(('PASS' if cond else 'FAIL'), '-', name)


SEEN = []


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != '/hook':
            # audit A2: a redirect into the cloud-metadata range
            self.send_response(302)
            self.send_header('Location',
                             'http://169.254.169.254/latest/meta-data/')
            self.end_headers()
            return
        n = int(self.headers.get('Content-Length', 0))
        SEEN.append({'ct': self.headers.get('Content-Type'),
                     'ua': self.headers.get('User-Agent'),
                     'body': self.rfile.read(n)})
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        self.send_response(302)
        self.send_header('Location',
                         'http://169.254.169.254/latest/meta-data/')
        self.end_headers()

    def log_message(self, *a):
        pass


srv = http.server.HTTPServer(('127.0.0.1', 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

# Any attempt to leave the loopback fails loud and is recorded, so a
# "blocked" verdict below proves the guard, not a dead route.
ESCAPES = []
_real_cc = socket.create_connection


def _no_escape(address, *a, **kw):
    if address[0] in ('127.0.0.1', '::1'):
        return _real_cc(address, *a, **kw)
    ESCAPES.append(address)
    raise OSError('wire-test: blocked non-loopback connect')


socket.create_connection = _no_escape
try:
    # A4: JSON on the wire
    ok, detail = sm._webhook_post(
        urllib.request, f'http://127.0.0.1:{port}/hook',
        {'title': 't', 'message': 'm', 'content': 'm', 'text': 'm'})
    check('delivery succeeds', ok is True and detail == 'HTTP 204')
    check('wire content type is application/json',
          bool(SEEN) and SEEN[0]['ct'] == 'application/json')
    check('wire user agent is sentinel',
          bool(SEEN) and SEEN[0]['ua'] == f'sentinel/{sm.VERSION}')
    check('wire body is the json payload',
          bool(SEEN) and json.loads(SEEN[0]['body'])['title'] == 't')

    # A2: a redirect into link-local is refused, never followed
    ok2, detail2 = sm._webhook_post(
        urllib.request, f'http://127.0.0.1:{port}/redirect', {'a': 1})
    check('redirect to link-local refused',
          ok2 is False and 'redirect refused' in (detail2 or ''))
    check('no non-loopback connection attempted', ESCAPES == [])
    # Review bug 2: the redirect hop's pin must unwind with the fetch
    check('pin registry empty after redirect fetch', sm._PINNED == {})

    # A2: guard refusals arrive through the delivery path
    ok3, detail3 = sm._webhook_post(
        urllib.request, 'http://[::ffff:169.254.169.254]/', {'a': 1})
    check('v4-mapped metadata url refused by the delivery path',
          ok3 is False and 'link-local' in (detail3 or ''))
finally:
    socket.create_connection = _real_cc
    srv.shutdown()

# Review bug 1: the pinned getaddrinfo must synthesize connectable
# IPv6 sockaddrs (an empty-string scope id raised TypeError in
# connect() and, through _notify_worker, silently killed every
# later webhook delivery for AAAA hosts, localhost included).
sm._pin_install()
sm._pin_acquire('v6pin.test', ['::1'])
infos = sm.socket.getaddrinfo('v6pin.test', 8080)
sa = infos[0][4]
check('v6 sockaddr carries a numeric scope',
      sa == ('::1', 8080, 0, 0) and infos[0][0] == socket.AF_INET6)
af, st, proto, _cn, sa = infos[0]
sock = socket.socket(af, st, proto)
try:
    try:
        sock.connect(sa)
        no_typeerror = True
    except TypeError:
        no_typeerror = False
    except OSError:
        no_typeerror = True   # refused/unreachable is fine
finally:
    sock.close()
    sm._pin_release('v6pin.test')
check('v6 connect through the pin raises no TypeError', no_typeerror)

sm._pin_acquire('v6scope.test', ['fe80::1%eth0'])
sa2 = sm.socket.getaddrinfo('v6scope.test', 8080)[0][4]
sm._pin_release('v6scope.test')
check('scoped v6 keeps its scope id', sa2 == ('fe80::1', 8080, 0, 'eth0'))

# Review bug 4: pins are reference-counted - an inner fetch ending
# must not unpin a host an outer fetch still holds.
with sm._PinnedResolution('ref.test', ['127.0.0.1']):
    with sm._PinnedResolution('ref.test', ['127.0.0.1']):
        pass
    held = bool(sm.socket.getaddrinfo('ref.test', 80))
gone = 'ref.test' not in sm._PINNED
check('overlapping same-host pins hold', held)
check('refcount reaches zero after the outer fetch', gone)

failed = [name for name, ok in checks if not ok]
if failed:
    raise SystemExit('FAILURES: %s' % failed)
print('WEBHOOK-WIRE-TEST-OK')
