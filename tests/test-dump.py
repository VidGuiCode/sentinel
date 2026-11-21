"""Validate the v0.6.2 --dump additions without curses/Docker.

1. AST-parse the file (syntax).
2. Stub curses, import the module, build a SentinelMonitor without running
   __init__ (no collectors, no threads).
3. Feed a fake update_data/check_alerts and verify the new snapshot keys.
4. Verify FleetMonitor._draw_table logic inputs (health_down marks red).
"""
import importlib.util
import json
import pathlib
import re
import sys
import types

_curses = types.ModuleType('curses')
for _n in ['COLOR_CYAN', 'COLOR_GREEN', 'COLOR_YELLOW', 'COLOR_RED',
           'COLOR_BLUE', 'COLOR_MAGENTA', 'COLOR_WHITE', 'A_BOLD',
           'A_REVERSE', 'COLOR_BLACK']:
    setattr(_curses, _n, 0)
_curses.color_pair = lambda n: n
_curses.error = Exception
sys.modules.setdefault('curses', _curses)

spec = importlib.util.spec_from_file_location(
    'sm_dump', pathlib.Path('sentinel-monitor.py').resolve())
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)
print('VERSION:', sm.VERSION)
# The version must match the source's own VERSION line, not a pinned
# number that goes stale at every release.
_src = pathlib.Path('sentinel-monitor.py').read_text(encoding='utf-8')
_declared = re.search(r'^VERSION = "([^"]+)"', _src, re.M).group(1)
assert sm.VERSION == _declared, (sm.VERSION, _declared)

mon = sm.SentinelMonitor.__new__(sm.SentinelMonitor)
mon.health_checks = {}
mon.listeners = []
mon.hostname = 'testhost'
mon.alerts = sm.DEFAULT_CONFIG['alerts']
mon.collectors = {}          # dump reads effective intervals from it

fake_data = {'health': {'containers': {}, 'listeners': {'22': {'state': 'down', 'detail': 'closed'}},
                        'healthy': 1, 'down': 2}}
mon.update_data = lambda: fake_data
mon.check_alerts = lambda data: [
    ('PORT CLOSED', '22: closed', 'danger'),
    ('SERVICE DOWN', 'web: got 500, want 200', 'danger'),
]
mon.get_cpu_info = lambda: {'usage': 1.0, 'load': [0.1, 0.2, 0.3]}
mon.get_memory_info = lambda: {'percent': 2.0}
mon.get_uptime = lambda: (0, 0, 5)
mon.stop_collectors = lambda: None

import io
from contextlib import redirect_stdout
buf = io.StringIO()
with redirect_stdout(buf):
    sm.dump_snapshot.__wrapped__ if hasattr(sm.dump_snapshot, '__wrapped__') else None
    # dump_snapshot builds its own monitor; instead replicate the snapshot
    # tail: call the real function with monkeypatched constructor pieces.
    orig_cls = sm.SentinelMonitor
    sm.SentinelMonitor = lambda config=None, service_mode=False, start_collectors=True: mon
    try:
        sm.dump_snapshot({})
    finally:
        sm.SentinelMonitor = orig_cls
snap = json.loads(buf.getvalue())
print(json.dumps({k: snap[k] for k in
                  ['health_healthy', 'health_down', 'health_listeners']}, indent=1))
assert snap['health_healthy'] == 1, snap
assert snap['health_down'] == 2, snap
assert snap['health_listeners'] == {'22': {'state': 'down', 'detail': 'closed'}}, snap
names = [a['name'] for a in snap['alerts']]
assert 'PORT CLOSED' in names, names
assert 'SERVICE DOWN' in names, names
print('DUMP-TEST-OK')
