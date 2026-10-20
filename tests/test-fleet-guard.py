"""Fleet security tests (audit A1/A9) without ssh or network.

Cover the hostile-hosts-file refusals (leading-dash ssh option
injection), the '--' terminator and shlex quoting in the probe argv,
and the fully quoted remote command the fleet Enter key builds.
Exit nonzero on failure.
"""
import importlib.util
import json
import os
import pathlib
import shlex
import sys
import tempfile

spec = importlib.util.spec_from_file_location(
    'sm_fleet', pathlib.Path(__file__).resolve().parent.parent / 'sentinel-monitor.py')
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))
    print(('PASS' if cond else 'FAIL'), '-', name)


def write_hosts(entries):
    fd, path = tempfile.mkstemp(suffix='.json')
    with os.fdopen(fd, 'w') as f:
        json.dump({'nodes': entries}, f)
    return path


# Hostile entries are skipped, honest entries survive (audit A1)
path = write_hosts([
    {'name': 'pwn', 'host': '-oProxyCommand=evil', 'port': 22},
    {'name': 'dashuser', 'host': 'ok.example', 'user': '-oProxyCommand=e2'},
    {'name': 'space', 'host': 'a b.example'},
    {'name': 'at', 'host': 'user@host.example'},
    {'name': 'good', 'host': 'pi4.example', 'user': 'pi', 'port': 2222},
    {'name': 'v6', 'host': 'fe80::10', 'port': 22},
])
nodes, err = sm.load_hosts_file(path)
os.unlink(path)
check('file loads with mixed nodes', err is None and len(nodes) == 2)
check('leading-dash host skipped',
      all(n['host'] != '-oProxyCommand=evil' for n in nodes))
check('leading-dash user skipped',
      all(n.get('user') != '-oProxyCommand=e2' for n in nodes))
check('space and @ hosts skipped',
      all(' ' not in n['host'] and '@' not in n['host'] for n in nodes))
good = next((n for n in nodes if n['name'] == 'good'), None)
check('honest node kept with user and port',
      good == {'name': 'good', 'host': 'pi4.example', 'user': 'pi',
               'port': 2222, 'key': '', 'index': 4})
check('IPv6 literal host kept',
      any(n['host'] == 'fe80::10' for n in nodes))

# Review bug 5: bracketed IPv6 is a valid ssh destination and stays
# accepted; stray brackets anywhere else stay rejected.
path = write_hosts([
    {'name': 'br', 'host': '[2001:db8::1]', 'port': 22},
    {'name': 'badbr', 'host': 'a[b]c'},
    {'name': 'plain', 'host': 'second.example'},
])
nodes3, err3 = sm.load_hosts_file(path)
os.unlink(path)
check('bracketed IPv6 host kept',
      err3 is None and any(n['host'] == '[2001:db8::1]' for n in nodes3))
check('stray brackets still rejected',
      all(n['name'] != 'badbr' for n in nodes3)
      and any(n['host'] == 'second.example' for n in nodes3))

# A file whose only entries are hostile reports no usable nodes
path = write_hosts([{'host': '-oProxyCommand=evil'}])
nodes2, err2 = sm.load_hosts_file(path)
os.unlink(path)
check('all-hostile file refused',
      nodes2 == [] and err2 is not None)

# Probe argv: '--' before the destination, path quoted (audit A1/A9)
argv = sm.fleet_probe_argv({'host': 'h.example', 'user': 'u', 'port': 22,
                            'key': ''}, "sen tin.el;rm -rf /")
check("'--' ends option parsing before the target",
      '--' in argv and argv.index('--') < next(
          i for i, a in enumerate(argv) if 'u@h.example' in a))
quoted_path = shlex.quote("sen tin.el;rm -rf /")
check('remote path is one quoted token', quoted_path in argv)
check('bare unquoted path absent', "sen tin.el;rm -rf /" not in argv)

# The remote shell command quotes every interpolation (audit A9)
evil = "x'; touch /tmp/PWNED_MARKER; echo '"
cmd = sm.fleet_shell_cmd(evil)
check('path occurrences all quoted', cmd.count(shlex.quote(evil)) == 2)
check('not-found message fully quoted',
      shlex.quote('sentinel not found at '
                  + evil + ', dropping to shell') in cmd)
# The fixed parts survive: if/python3/else/echo/exec $SHELL structure
check('command structure intact',
      cmd.startswith('if [ -f ') and 'exec $SHELL -l; fi' in cmd)

failed = [name for name, ok in checks if not ok]
if failed:
    raise SystemExit('FAILURES: %s' % failed)
print('FLEET-GUARD-TEST-OK')
