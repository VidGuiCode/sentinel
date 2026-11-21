"""Unit-test the v0.6.2 health collector logic without curses or Docker.

Stubs the collector inputs (config + feature status) and drives
_collect_health against a local HTTP server and a local TCP listener,
plus the malformed-config paths. Exits nonzero on any failure.
"""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import importlib.util
import pathlib
import sys
import types
_curses = types.ModuleType('curses')
for _n in ['COLOR_CYAN', 'COLOR_GREEN', 'COLOR_YELLOW', 'COLOR_RED',
           'COLOR_BLUE', 'COLOR_MAGENTA', 'COLOR_WHITE', 'A_BOLD']:
    setattr(_curses, _n, 0)
sys.modules.setdefault('curses', _curses)
_spec = importlib.util.spec_from_file_location(
    'sm_under_test',
    pathlib.Path(__file__).resolve().parent.parent / 'sentinel-monitor.py')
sm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sm)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/ok':
            self.send_response(200)
        elif self.path == '/boom':
            self.send_response(500)
        else:
            self.send_response(404)
        self.end_headers()
        self.wfile.write(b'x')

    def log_message(self, *a):
        pass


httpd = HTTPServer(('127.0.0.1', 0), Handler)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
lsock.bind(('127.0.0.1', 0))
lsock.listen(1)
open_port = lsock.getsockname()[1]
closed_port = open_port + 1
# keep lsock open for the whole test: it is the "open" listener.
# only closed_port is free (never bound).

mon = sm.SentinelMonitor.__new__(sm.SentinelMonitor)
mon.health_checks = {
    'good': {'url': f'http://127.0.0.1:{port}/ok', 'expect': 200},
    'bad-status': {'url': f'http://127.0.0.1:{port}/boom', 'expect': 200},
    'unreachable': {'url': 'http://127.0.0.1:1/nope', 'expect': 200},
    'not-a-dict': 'http://127.0.0.1:%d/ok' % port,
    'bad-url': {'url': 'notaurl', 'expect': 200},
}
mon.listeners = [open_port, closed_port, 'notaport']
mon._light_mode = False
states = {}

def fake_status(name, state, detail='', fix=''):
    states[name] = state

mon._set_feature_status = fake_status
result = sm.SentinelMonitor._collect_health(mon)
print(json.dumps(result, indent=1))

checks = [
    ('good is healthy', result['containers']['good']['state'] == 'healthy'),
    ('bad-status is down', result['containers']['bad-status']['state'] == 'down'),
    ('unreachable is down', result['containers']['unreachable']['state'] == 'down'),
    ('not-a-dict is down', result['containers']['not-a-dict']['state'] == 'down'),
    ('bad-url is down', result['containers']['bad-url']['state'] == 'down'),
    ('open port healthy', result['listeners'][str(open_port)]['state'] == 'healthy'),
    ('closed port down', result['listeners'][str(closed_port)]['state'] == 'down'),
    ('bad port skipped', 'notaport' not in result['listeners']),
    ('counts', result['healthy'] == 2 and result['down'] == 5),
    ('feature error', states.get('health') == 'error'),
]
failed = [name for name, ok in checks if not ok]
for name, ok in checks:
    print(('PASS' if ok else 'FAIL'), '-', name)

# Light mode: HTTP checks stay off when urllib is not yet loaded
# (the ~10MB RSS promise), TCP listeners still run on plain socket.
# This needs a fresh interpreter (the current one already loaded
# urllib.request in the first _collect_health call above), so run it
# as a subprocess with -S fresh sys.modules.
import subprocess as _sp
_light_probe = (
    'import importlib.util,pathlib,socket,sys,types;'
    '_c=types.ModuleType("curses");'
    '[setattr(_c,n,0) for n in ["COLOR_CYAN","COLOR_GREEN","COLOR_YELLOW",'
    '"COLOR_RED","COLOR_BLUE","COLOR_MAGENTA","COLOR_WHITE","A_BOLD"]];'
    'sys.modules.setdefault("curses",_c);'
    'spec=importlib.util.spec_from_file_location('
    '"sm",pathlib.Path("sentinel-monitor.py").resolve());'
    'sm=importlib.util.module_from_spec(spec);spec.loader.exec_module(sm);'
    's=socket.socket();s.bind(("127.0.0.1",0));s.listen(1);'
    f'op=s.getsockname()[1];'
    'm=sm.SentinelMonitor.__new__(sm.SentinelMonitor);'
    'm.health_checks={"good":{"url":"http://127.0.0.1:1/ok","expect":200}};'
    'm.listeners=[op,op+1];m._light_mode=True;'
    'm._set_feature_status=lambda *a:None;'
    'r=sm.SentinelMonitor._collect_health(m);'
    'print("SKIP:",r["containers"]["good"]["state"],'
    '"TCP:",r["listeners"][str(op)]["state"],'
    '"URLLIB:",("urllib.request" in sys.modules))'
)
_proc = _sp.run([sys.executable, '-c', _light_probe], capture_output=True,
                text=True, cwd=pathlib.Path(__file__).resolve().parent.parent)
_light_out = (_proc.stdout or '') + (_proc.stderr or '')
print(_light_out.strip().splitlines()[-1] if _light_out.strip() else 'NO OUTPUT')
light_checks = [
    ('light http skipped', 'SKIP: unconfigured' in _light_out),
    ('light tcp still runs', 'TCP: healthy' in _light_out),
    ('light loads no urllib', 'URLLIB: False' in _light_out),
]
for name, ok in light_checks:
    print(('PASS' if ok else 'FAIL'), '-', name)
    if not ok:
        failed.append(name)

# Substring merge: short check name hits the full Docker name.
mon3 = sm.SentinelMonitor.__new__(sm.SentinelMonitor)
mon3.update_data = None  # not used; merge logic lives inline below
fake_health = {'containers': {'web': {'state': 'down', 'detail': 'got 500, want 200'}}}
fake_docker = {'containers': [
    {'name': 'project-web-1', 'status': 'running'},
    {'name': 'db', 'status': 'running'},
]}
per_container = fake_health['containers']
for container in fake_docker['containers']:
    nm = container.get('name') or ''
    e = per_container.get(nm)
    if e is None:
        for k, cand in per_container.items():
            if k and k in nm:
                e = cand
                break
    container['health'] = e['state'] if e else 'unconfigured'
merge_ok = (fake_docker['containers'][0]['health'] == 'down'
            and fake_docker['containers'][1]['health'] == 'unconfigured')
print(('PASS' if merge_ok else 'FAIL'), '-', 'substring merge')
if not merge_ok:
    failed.append('substring merge')
httpd.shutdown()
lsock.close()
if failed:
    raise SystemExit('FAILURES: %s' % failed)
print('HEALTH-TEST-OK')
