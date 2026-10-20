# Sentinel v0.6.6 — Security Audit & Test Report

**Date:** 2026-10-18 · **Target:** `sentinel-monitor.py` (5,792 lines, v0.6.6), `install-sentinel.sh`, `sentinel.service`, `tests/`, docs
**Method:** 3 parallel deep reviews (process/command paths, HTTP/network surface, files/config/install) + independent Lead verification of every accepted finding + executable probes on Windows (Python 3.13.1) and real Linux (WSL2, Python 3.12.3). Every PoC below was **executed**, not just read. No project file was modified by the audit; probes live in `.tmp-audit/`.

---

## 1. Test results (functional)

| Suite | Windows Py 3.13 | Linux (WSL) Py 3.12 |
|---|---|---|
| `tests/test-actions.py` (65 checks) | PASS | PASS |
| `tests/test-intervals.py` (33 checks) | PASS | PASS |
| `tests/test-notify.py` (39 checks) | PASS | PASS |
| `tests/test-reload.py` (57 checks) | PASS | PASS |
| `context/test-health.py` (14 checks + 1 skip) | PASS | — |
| `context/test-dump.py` | FAIL (stale: asserts v0.6.4) | — |
| E2E webhook delivery (`--test-notify` → live local receiver) | **PASS with a defect — see A4** | — |
| `python -m py_compile` / `bash -n` installer | OK | OK |
| `sentinel --dump` on a real Linux host with Docker | OK (valid JSON snapshot) | — |

---

## 2. Executive summary

The **core execution discipline is genuinely good**: zero `shell=True`/`os.system`/`eval` in the shipped file, argv-list subprocesses everywhere, strict typed-input validators (PID, ping host), a whitelist-only Docker Engine client over the unix socket that refuses `tcp://`/`ssh://` `DOCKER_HOST`, and a fleet probe that consumes remote JSON strictly as display data. Several popular attack vectors were tested and are **correctly blocked** (list in §5).

The real problems cluster in four places:

1. **The URL guard does not survive contact with HTTP semantics** — it validates the *first* URL's *first* DNS answer only. Redirects, v4-mapped IPv6 literals (pre-CVE-2024-4032 Pythons), DNS rebinding, and non-link-local metadata IPs (Alibaba) all defeat the documented "cloud-metadata range is refused" promise. Verified live.
2. **Config-file-driven command execution** — a hostile `hosts.json` turns `ssh` options into local code execution (`ProxyCommand`); a quote in `--sentinel-path` breaks the remote command string. Both verified with markers/`ssh -G`.
3. **Root-context hygiene** — world-readable config that ends up holding webhook tokens, `/tmp` append-on-exception from a `sudo` TUI, a root service with zero systemd hardening, and an installer that pipes root installs from the network with no integrity check and no `curl --fail`.
4. **A confirmed functional bug the tests mask**: webhook POSTs go out as `application/x-www-form-urlencoded`, not JSON (A4) — the unit test stubs urllib, so it asserts a header the wire never sees.

---

## 3. Findings

Severity is calibrated for the default deployment (README workflow; `sentinel.service` runs as root when enabled).

| Id | Severity | Title | Where (verified) |
|---|---|---|---|
| A1 | **Medium (High as root)** | ssh option injection via hosts.json `host`/`user` → local `ProxyCommand` exec | sentinel-monitor.py:5292-5326, 5444-5455 |
| A2 | **Medium** | SSRF: URL guard bypassed by redirects, v4-mapped IPv6 (Py≤3.12), DNS rebinding, non-link-local metadata IPs | sentinel-monitor.py:230-250, 2765-2772, 4035-4039, 5757-5762 |
| A3 | **Medium** | Docker restart/stop confirm TOCTOU — acts on a different container than confirmed | 4205-4216, 4303-4316, re-sort at 770 |
| A4 | **Medium** (functional) | Webhook POST sends wrong `Content-Type` (urlencoded, not JSON) — strict receivers reject it; tests mask the bug | 253-267 |
| A5 | **Medium** | Installer: unsigned root download, no checksum, no `curl --fail` (HTTP error body installed + chmod +x) | install-sentinel.sh:127-133; README:18,204,219 |
| A6 | **Medium** | `/tmp/sentinel.log` append-on-exception → symlink attack under `sudo sentinel` | 5137-5139, 5433-5435 |
| A7 | **Medium** | `--init-config` writes config 0644 — webhook tokens become world-readable | 494-502 |
| A8 | **Medium** | `sentinel.service` runs as root with no hardening directives | sentinel.service (whole file) |
| A9 | **Low** | Fleet remote command quoting: unquoted `sentinel_path` in probe argv and in the `echo` branch of `_ssh_into_selected` | 5326, 5447-5451 |
| A10 | **Low** | Installer `eval echo ~$REAL_USER` + unquoted `chown` (verified exec; realism limited under sudo) | install-sentinel.sh:141-150 |
| A11 | **Low** | `kill_pid`: huge-PID `OverflowError` uncaught → confirm modal wedges; `validate_action_pid` accepts superscript digits whose `int()` raises | 1793-1835, 612-622; handler 5137 |
| A12 | **Low** | PID-reuse race: SIGKILL after 3 s may hit a recycled PID | 1817-1833 |
| A13 | **Low** | `SENTINEL_DEBUG` /tmp append — same symlink pattern, env-gated | 99-113 |
| A14 | **Low** | `--init-config` silently overwrites an existing config; write follows symlinks (own `~/.config` only) | 494-502, 5701-5704 |
| A15 | **Low** | `SECURITY_MONITORING.md` overstates code: phantom "Suspicious IP" alert; `suspicious_ip_threshold` parsed but never used; regexes/statistics described do not exist | SECURITY_MONITORING.md §2-4; sentinel-monitor.py:155, 3074-3080, 3179-3181 |
| A16 | **Info** | `sudo -n wg` silent retry spends passwordless sudo without consent | 2514-2531 |
| A17 | **Info** | `/var/log/sentinel.log` 0644 by root service (metrics + auth-log IPs/usernames world-readable); add logrotate | 5629 |
| A18 | **Info** | `run_cmd_full` defined twice (dead first copy) | 1665-1678 vs 1680-1693 |
| A19 | **Info** | `yes \| sensors-detect` as root on every install; `. /etc/os-release` sourced; docs/tests claims stale ("three suites/157 checks" vs four/~190; `context/test-dump.py` asserts v0.6.4) | install-sentinel.sh:47-49,113-117; README:373-375 |
| A20 | **Low** | Documented webhook bounds (≤10 hooks, cooldown 60-86400) not enforced on the **startup** config or `--test-notify` — hand-edited `cooldown: 0` self-floods receivers | 1055, 208-227, 1235-1258, 5746 |
| A21 | **Low** | `--dump` starts all collectors and dials out (ifconfig.me/icanhazip, raw.githubusercontent, health checks) — contradicts its own "no collector, no network call" contract; fleet-amplified | 5150-5153 vs 1105-1148, 5155-5246 |

---

## 4. Detail and proof

### A1 — ssh option injection via hosts.json (Medium, High as root)

`load_hosts_file` (5266-5309) normalizes `host`/`user` with **no charset check**. `fleet_probe_host` (5319-5326) and `_ssh_into_selected` (5444-5455) place `user@host` as the ssh destination token. OpenSSH parses any argument beginning with `-` as an option **before** treating it as a hostname.

**Proof (executed, `ssh -G` parse-only — never connects, never runs commands):**
hosts.json `{"nodes":[{"name":"pwn","host":"-oProxyCommand=echo PWNED_LOCAL","port":22}]}`
→ `load_hosts_file` accepts it (probe: `.tmp-audit/probe_fleet.py`)
→ `ssh -G` resolves `proxycommand echo PWNED_LOCAL` — the token was consumed as an option.

**Scenario:** the README's fleet workflow is shared/copy-pasted host files. A hostile or tampered hosts.json plus `sudo sentinel --host hosts.json` executes `ProxyCommand` **locally as root** at connect time (OpenSSH runs it via `/bin/sh -c`). Softer variants: `-oUser=root`, `-L` port forwards. The `user` field partially masks the dash-host when prefixed (`user@-o...` no longer starts with `-`), but an empty user — as in the PoC — leaves it bare.

**Fix (both builders):**
```python
argv += ['--', target, 'python3', sentinel_path, '--dump']   # getopt stops at --
```
plus validate in `load_hosts_file`: `if not re.match(r'^[A-Za-z0-9]', target): skip entry` (same style as `validate_ping_host`, 625-635).

### A2 — SSRF: the URL guard checks too little, too early (Medium)

`_url_guard_detail` (230-250) checks scheme → hostname → `getaddrinfo` → refuse if **any** answer `is_link_local`. The fetchers then use `urllib.request.build_opener()` — the stock opener with `HTTPRedirectHandler` — and let urllib resolve DNS again independently.

Four verified bypass classes:

1. **Redirect following** (all Python versions). **Executed proof** (`.tmp-audit/probe_srf_guard.py`): local server on `127.0.0.1` returns `302 → http://169.254.169.254/latest/meta-data/`. Guard verdict on the original URL: `None` (allowed). Instrumented socket layer then recorded a connect attempt to **`169.254.169.254`** — the exact address the guard exists to block. The guard is never re-applied to redirect targets. Affects health checks (2765-2772), the notifier worker (4035-4039), and `--test-notify` (5757-5762).
2. **v4-mapped IPv6 literal** (Python < 3.9.19/3.10.14/3.11.9/3.12.4 — pre-CVE-2024-4032 stdlib fix; i.e., most deployments of a "Python 3.6+" tool). **Executed on WSL Python 3.12.3:** `_url_guard_detail('http://[::ffff:169.254.169.254]/')` → `None` (allowed), because `IPv6Address('::ffff:a9fe:a9fe').is_link_local` is `False` on unpatched `ipaddress`; the kernel then translates the mapped address to plain 169.254.169.254 on connect. (Verified blocked on 3.13.1/Windows — the guard implicitly depends on the stdlib patch level.) A NAT64 variant (`[64:ff9b::a9fe:a9fe]`) is theoretically equivalent on NAT64-enabled hosts.
3. **DNS rebinding TOCTOU** (structural, demonstrated in `.tmp-audit/probe_rebind.py`): the guard's `getaddrinfo` and urllib's connect-time resolution are **two independent lookups**; a hostname that answers public-then-link-local passes the guard and connects to the blocked range.
4. **Non-link-local metadata endpoints** (executed): Alibaba's `http://100.100.100.200/latest/meta-data/` → guard `None`. The guard implements "169.254/16" not "cloud metadata".

**Mitigating factors:** health checks and webhooks read only `resp.status`, never the body — so this is **blind GET forgery**, not a data-exfil channel; and the URL must enter the victim's config (health check for a container, webhook copied from docs/tutorials). IMDSv2-style token metadata is unaffected. Severity stays Medium because the root service makes even blind internal GETs meaningful (GET-with-side-effects endpoints exist), and the guard's core promise is defeated.

**Fix:** resolve once, then pin: build an opener with `HTTPRedirectHandler` removed (or a subclass whose `redirect_request` re-runs the guard and refuses otherwise), and connect by the already-validated IP with `Host` set. Extend the refusal set to loopback-metadata exceptions where the product allows, or at least document that only 169.254/16 is refused. Minimum viable: `opener = urllib.request.build_opener(urllib.request.HTTPSHandler()) ` minus redirects + re-check per hop + `ipaddress.ip_address(...).ipv4_mapped` unwrap in the guard:
```python
ip = ipaddress.ip_address(i[4][0])
if ip.version == 6:
    ip = ip.ipv4_mapped or ip          # unwrap ::ffff:a.b.c.d on Py<=3.12
if ip.is_link_local: ...
```

### A3 — Docker confirm TOCTOU (Medium)

`x`/`s` (4303-4316) open the confirm modal with **only the display label**. `y` (4205-4211) calls `docker_restart_target()` with no argument, which re-resolves `containers[self._docker_cursor]` (1700-1707). The docker collector re-sorts the list every refresh (5 s) by `(running-first, -cpu%)` — line 770 — so the entry at a fixed cursor index changes **while the modal is open**. The user confirms "Restart container web?" and Sentinel restarts whatever drifted into that slot (a CPU spike is often *why* the user opened the menu). The kill path does this correctly (stores `pid`, 4162-4163).

**Fix:** `_confirm_open('restart', label, cid=cid)`; on `y`, pass `cid`; optionally verify it still exists, else abort with "container changed".

### A4 — Webhook POST uses the wrong Content-Type (Medium, functional; verified E2E)

`_webhook_post` (253-267) sets `Content-Type: application/json` via `opener.addheaders`. urllib's `do_request_` stamps `Content-type: application/x-www-form-urlencoded` into the Request's **unredirected** headers when the *Request object* has no content type — and unredirected headers win the merge in `do_open`. Opener-level headers never participate in that check. **Executed proof** (`.tmp-audit/probe_e2e_webhook.py`): a live local receiver got `Content-Type: application/x-www-form-urlencoded` with a JSON body. The README promises Discord/Slack/Gotify delivery; strict JSON endpoints reject urlencoded bodies, so notifications can silently fail exactly where they matter. `tests/test-notify.py` passes because it stubs `_webhook_post`'s urllib and asserts the *intended* header, not the wire.

**Fix:**
```python
req = urllib_request.Request(url, data=data, method='POST',
                             headers={'Content-Type': 'application/json',
                                      'User-Agent': f'sentinel/{VERSION}'})
with urllib_request.urlopen(req, timeout=timeout) as resp: ...
```
and make the test hit a real local listener (like the E2E probe) instead of a stub.

### A5 — Installer supply chain (Medium)

install-sentinel.sh:127-133: no checksum/signature on the root-installed payload; `curl -sL` without `-f` — a 404/500/rate-limit page from raw.githubusercontent (exit code 0 without `--fail`) is written to `/usr/local/bin/sentinel` and `chmod 755`'d. (`set -e` does stop a *mid-transfer* abort before chmod — only the HTTP-error-body path installs.) README:18/204/219 markets `curl | sudo bash`, and line 201 tells users to re-run it for updates — a compromised repo/account/CDN is arbitrary root code on every update.

**Fix:** `curl -fsSL`, then verify a pinned SHA-256 (or minisign) before chmod; refuse overwrite on verification failure; document a pinned-version install URL.

### A6 — `/tmp/sentinel.log` symlink append as root (Medium)

TUI main loop (5137-5139) and fleet draw (5433-5435) append exception text to the fixed world-writable-`/tmp` path with plain `open(..., 'a')`. A local user pre-plants `ln -s /etc/crontab /tmp/sentinel.log`; any `sudo sentinel` exception appends a timestamped line **as root** — malformed-file DoS against cron/sudo/sudoers, `authorized_keys` lockout, `/root/.bashrc` noise. Needs local account + admin running TUI as root + one exception (a flaky panel is enough).

**Fix:** `os.open(path, O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW, 0o600)` with a per-uid name (`/tmp/sentinel-{uid}.log`), or write to stderr/journal.

### A7 — Config secrets world-readable (Medium)

`save_default_config` (494-502): `mkdir(parents=True)` → 0755, `write_text` → 0644, never tightened. Users then paste Discord/Slack webhook tokens into it (README §notifications). Any local user reads them; webhook URLs are bearer credentials. Same for `/etc/sentinel/config.json` (third search path, 341-345) if used.

**Fix:** create 0600 (`os.open` with mode / `os.chmod`), warn in the `d` diagnostics overlay when a webhook-bearing config is group/world-readable.

### A8 — Root service without hardening (Medium)

`sentinel.service` ships with `User=` commented out and zero sandboxing. Verified needs of `--service`: `/proc`,`/sys` reads; `/var/log` reads (adm); `/var/run/docker.sock` rw; exec `wg`/`iwgetid`/`kubectl`; egress to ifconfig.me/icanhazip.com, raw.githubusercontent.com, config URLs; write `/var/log/sentinel.log`. It needs no `/etc` writes, no SUID, no kernel knobs.

**Fix (drop-in unit):** `User=sentinel`, `Group=sentinel`, `SupplementaryGroups=adm docker`, `Environment=HOME=/var/lib/sentinel` (config search is `$HOME`-based) or pre-seed `/etc/sentinel/config.json` + `ProtectHome=true`; `UMask=0027` (also fixes A17); `NoNewPrivileges=true` (also disables the A16 `sudo -n` retry); `PrivateTmp=true`; `ProtectSystem=strict` + `ReadWritePaths=/var/log`; `ProtectHome/Kernel{Tunables,Modules,Logs}/Clock/Hostname=true`; `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; `CapabilityBoundingSet=` (add `CAP_NET_ADMIN` only if the wg panel must work); `SystemCallFilter=@system-service`. Document trade-offs (docker group ≈ root-equivalent; kubectl needs a kubeconfig under the new HOME).

### A9 — Fleet remote-command quoting (Low)

Two spots, both verified:
- `fleet_probe_host` (5326): `argv += [target, 'python3', sentinel_path, '--dump']` — ssh joins command args with spaces for the remote shell; a `--sentinel-path` containing `;` or backticks runs as remote shell code (probe showed the exact remote line `'u@host python3 sentinel-monitor.py; touch /tmp/PWNED_REMOTE --dump'`). Operator-supplied CLI value, so mostly self-inflicted — but it is a quoting defect and inconsistent with the sibling function.
- `_ssh_into_selected` (5447-5451): the first two interpolations are `shlex.quote`d; the `echo '...{self.sentinel_path}...'` branch is raw. **Executed on WSL bash**: path `x'; touch /tmp/PWNED_MARKER; echo '` created the marker inside the remote command string context. Also note a plain apostrophe in a legitimate path (`/opt/o'brien/sentinel.py`) breaks the fallback branch.

**Fix:** `shlex.quote(sentinel_path)` as one token in the probe argv (`argv += [target, 'python3', shlex.quote(sentinel_path), '--dump']`), and drop the literal single quotes in the echo: `echo {shlex.quote('sentinel not found at ' + self.sentinel_path)}, ...` — do not nest quotes.

### A10 — Installer `eval` (Low; executed proof)

install-sentinel.sh:141-142: `REAL_HOME=$(eval echo ~$REAL_USER)`; unquoted `chown $REAL_USER:$REAL_USER` (150). **Executed on WSL**: `REAL_USER="root; touch /tmp/PWNED_EVAL"` → marker created. Realism is limited: `sudo` sets `SUDO_USER` itself and `env_reset` scrubs `USER`; injection needs root to run the installer with a crafted environment (wrapper/self-inflicted). **Fix:** `REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)`; quote all expansions; refuse empty results.

### A11/A12 — kill robustness (Low; OverflowError executed on Linux)

- `validate_action_pid` (612-622) accepts any digit run; `int('9'*24)` then makes `os.kill` raise **`OverflowError`** — not in the except tuples at 1811-1816/1829-1833 (executed on WSL: "OverflowError … CONFIRMED"). The exception propagates past `self._confirm = None` (4219), wedging the modal; each `y` re-raises. Same wedge for `isdigit()`-true-but-not-decimal glyphs (e.g. `³`): `int()` raises `ValueError` inside the validator, uncaught. **Fix:** `OverflowError` into both tuples; validator uses `part.isdecimal()` inside try/except; clamp to `pid_max` (4194304).
- SIGTERM → 3 s poll → SIGKILL (1817-1833): the target may exit and the PID be recycled; SIGKILL then hits an unrelated process (root context). **Fix:** record `/proc/<pid>/stat` field 22 (starttime) before signaling; re-check before SIGKILL.

### A20 — Webhook bounds skipped at startup (Low)

`SentinelMonitor.__init__` (1055) assigns `self.notifications` **raw** from config; the documented bounds (≤10 hooks, cooldown 60-86400 in `valid_notifications`, 208-227) are enforced only by `apply_config` on hot-reload (1235-1258) — which keeps the raw value on failure. A hand-edited `notifications.cooldown: 0` is live at boot: `_check_alert_edges` enqueues a "still firing" job every refresh (1-10 s) and the worker POSTs to every hook sequentially — webhook self-flood / receiver DoS. `--test-notify` (5746) likewise reads the raw list. **Fix:** run startup and `--test-notify` config through the same validator/normalizer.

### A21 — `--dump` starts collectors and dials out (Low)

The `dump_snapshot` docstring promises "starts no collector, makes no network call" (5150-5153), but collectors are registered and started unconditionally in `__init__` (1105-1148). Every fleet refresh therefore makes each probed host dial ifconfig.me/icanhazip.com and raw.githubusercontent.com and fire its configured health checks, racing process exit. Only notifications are truly suppressed (`_no_notify`, 5158). **Fix:** skip collector start on the dump path (or set `_collector_stop` before registration); correct the docstring.

### A13/A14/A15/A16/A17/A18/A19 — see table §3

Notably verified personally: `suspicious_ip_threshold` exists **only** in `DEFAULT_CONFIG` (line 155) — parsed, never read; `SECURITY_MONITORING.md` describes regexes (timestamp/host/PID groups, sudo COMMAND), per-user failed ratios, an error-type taxonomy, and a "Suspicious IP" alert that the code does not contain; `sudo -n wg` retry (2514-2531) spends passwordless sudo with no consent; `/var/log/sentinel.log` lands 0644 under the root service; `run_cmd_full` is defined twice identically (1665-1693).

---

## 5. Verified correctly defended (no action)

- **No shell anywhere:** zero `shell=True`/`os.system`/`os.exec*`/`os.spawn*`/`pty`/`eval`/`pickle` in the shipped file (three independent greps + manual trace of all 5 `subprocess.run` and 3 `os.kill` sites). `run_cmd*` splits strings with `shlex.split` and executes argv directly.
- **Typed PID:** `isdigit` + `int` + `pid<=1` + self-guard — rejects `-5`, `0`, `+5`, `0x10`, `1;-rm`; kill uses `os.kill` signals only (wedge edge cases aside, A11).
- **Typed ping host:** regex forces first char alphanumeric, ≤253 chars, no spaces/metachars → no ping flag injection (625-635, 1900-1912).
- **Docker actions:** container *ids* (never names) through a `^[A-Za-z0-9][A-Za-z0-9._\-]+$` whitelist (638-650) — no `/`, CRLF, or spaces; `http.client.putrequest` additionally rejects control chars (verified `InvalidURL`); client is unix-socket-only and refuses `DOCKER_HOST` `tcp://`/`ssh://` (697-701); responses `json.loads` only.
- **Fleet `--dump` data:** consumed strictly as display data (`.get` + numeric coercion); no deserialization into commands, no path joins, nothing written from remote data; `--dump` itself leaks no secrets (no config, no webhook URLs, no key paths).
- **Package updates:** fully static argv tables (527-536); no user data interpolated.
- **Config hot-reload:** malformed JSON keeps live values, records a one-shot note, never crashes the loop (450-491; test-covered).
- **System logs:** strictly read-only tails with permission prechecks.
- **Weird IP encodings:** hex/octal/decimal forms of 169.254.169.254 resolve on Linux and are **blocked** by the resolve-then-check design (verified on WSL); mixed public+link-local DNS answers are blocked (guard refuses if *any* answer is link-local); `user:pass@host` userinfo cannot smuggle a link-local target (urlsplit `.hostname` ignores it); CRLF/whitespace in URLs is stripped by `urlsplit` before the request line.
- **No terminal-escape injection:** all rendering goes through curses `addstr` (ncurses never forwards raw ESC sequences); health details never reach the TUI (only ●/✗ marks); `--dump` is `json.dumps`-escaped; fleet table truncates remote-derived strings.
- **Webhook/alert payloads are JSON-safe:** `json.dumps` round-trips quotes/backslashes/ESC (`\u001b`) — verified; attacker-influenced alert text (SSH usernames from auth logs, container names) cannot structurally inject the payload.
- **Public-IP and update-check collectors are clean:** hardcoded endpoints, tiny bounded reads (64 B / 8 KB), strict parse (IPv4 regex / `VERSION = "…"` token), display-only use.
- **Light-mode "skips HTTP" claim is true:** public-IP/update collectors unregistered and health checks gated on urllib being unloaded — verified against registration code.

---

## 6. Fix order

1. **A1** — `--` before ssh destination + host charset validation (two lines, kills the worst case).
2. **A4** — Request-object headers in `_webhook_post` (three lines; restores the product's headline feature).
3. **A2** — no-redirect opener (or per-hop re-guard) + resolve-once/connect-once + `ipv4_mapped` unwrap + a timeout on the guard's DNS.
4. **A3** — store `cid` in the confirm dict.
5. **A5/A6/A7/A8** — installer `-fsSL` + checksum; O_NOFOLLOW crash log; config 0600; hardened unit.
6. **A20/A21/A9-A19** — startup-config validation, no collectors in `--dump`, then the remainder in table order.

## 7. Probe artifacts

`.tmp-audit/`: `probe_srf_guard.py` (redirect + encodings), `probe_rebind.py` (TOCTOU), `probe_fleet.py` (ssh -G + remote-line), `probe_linux.sh` (WSL markers), `probe_pid.sh` (OverflowError), `probe_e2e_webhook.py` (live delivery). All are re-runnable; none touch the product.

---

## 8. Addendum (2026-10-18, same day): fixes applied

All findings A1-A21 were fixed in the working tree (the maintainer's
uncommitted v0.6.6 work was already present and untouched). Fix
summary, each verified by the tests and probes below:

| Id | Fix applied |
|---|---|
| A1 | `load_hosts_file` rejects host/user values that could read as ssh options (`_valid_ssh_target`); both fleet ssh builders place `--` before the destination. End-to-end proof: the hostile `-oProxyCommand` token is now treated as a hostname and refused by ssh itself ("hostname contains invalid characters", no proxycommand set) — `.tmp-audit/probe_ssh_postfix.py`. |
| A2 | `_url_guard_full` unwraps `::ffff:`/NAT64-mapped addresses before the link-local check (blocked on every stdlib now — tested); the guard's DNS has a 3 s timeout (`_resolve_host`); every fetch runs through `_guarded_open`, which pins DNS to the validated addresses for the connect (rebinding window closed) and installs a redirect handler that re-runs the guard on every hop and refuses link-local targets. |
| A3 | `x`/`s` store the container id in the confirm box; `y` resolves that exact id (`docker_restart_target/stop_target(cid=...)`); a vanished id reports "Container changed or went away". Regression-tested in `tests/test-actions.py`. |
| A4 | `_webhook_post` builds the `Request` with `Content-Type: application/json` + UA headers (opener-level addheaders removed). The wire is asserted against a live loopback receiver in `tests/test-webhook-wire.py` — the same test class that caught the bug. |
| A5 | Installer: `curl -fsSL` into `mktemp`, `python3 -m py_compile` gate, optional pinned `$SENTINEL_SHA256`, `install -m 755` only after checks pass; the existing binary survives any failed download. |
| A6/A13 | Crash/debug logs append per-uid files under /tmp with `O_NOFOLLOW` and 0600 (`_safe_append`); the fixed `/tmp/sentinel.log` path is gone. |
| A7/A14 | `--init-config` creates the config 0600 inside a 0700 directory and never overwrites or writes through an existing file (O_EXCL + existence notice). |
| A8 | `sentinel.service` ships NoNewPrivileges, PrivateTmp, ProtectSystem=full, ProtectHome=read-only, kernel/clock/hostname/SUID/namespace/realtime restrictions, `SystemCallFilter=@system-service`, `UMask=0027`, plus a commented dedicated-user setup. |
| A9 | `fleet_probe_argv` passes the remote path as one `shlex.quote`d token; `fleet_shell_cmd` quotes every interpolation including the not-found message. Proof on real bash: the old marker payload now executes as literal text — `.tmp-audit/verify_quote.sh`. |
| A10 | Installer home lookup via `getent passwd` (no `eval`), quoted `chown`, `/root` fallback. |
| A11 | `validate_action_pid` uses `isdecimal()` with an int() guard and a pid_max clamp; `kill_pid` catches `OverflowError` in both signal paths. |
| A12 | `/proc/<pid>/stat` starttime recorded before SIGTERM and re-checked before SIGKILL (`_proc_starttime`/`_proc_alive`); a recycled PID is left alone. |
| A15 | `SECURITY_MONITORING.md` rewritten where it overstated: actual four regex patterns and two extracted fields, global failed ratio, real error-type keys, phantom "Suspicious IP" alert removed, unused `suspicious_ip_threshold` noted, line-number claims replaced. |
| A16 | `sudo -n wg` retry gated behind `allow_sudo_wg` (default false), documented in README. |
| A17 | Service log created 0640 (existing files keep their mode; the unit's UMask=0027 covers the rest). |
| A18 | Duplicate `run_cmd_full` deleted. |
| A19 | Installer parses os-release with awk, runs `sensors-detect --auto`; README test-claims updated; `context/test-dump.py` derives the expected VERSION from the source instead of a pinned constant. |
| A20 | Startup config and `--test-notify` run through `valid_notifications` (safe default until validated). |
| A21 | `--dump` builds the monitor with `start_collectors=False`; the docstring's "no collector, no network call" promise now holds. |

**Verification (all executed):**
- Windows (Py 3.13.1): `test-actions` 68, `test-intervals` 33, `test-notify` 41 (+4 new), `test-reload` 58, `test-fleet-guard` 13 (new), `test-webhook-wire` 7 (new), `context/test-health` 14, `context/test-dump` OK — **234 checks, 0 failures**.
- Linux/WSL (Py 3.12.3): the same eight suites — **0 failures**; installer `bash -n` OK.
- Attack re-runs: redirect→169.254.169.254 refused with no non-loopback connect attempt (wire suite); `http://[::ffff:169.254.169.254]/` and `http://[64:ff9b::a9fe:a9fe]/` blocked on Python 3.12.3; quote-payload `--sentinel-path` executes as literal text on real bash; ssh option token rejected by ssh itself; `--dump` still produces a valid snapshot on a live Docker host.

**Residual risk (documented, not fixed):** DNS pinning covers the
fetch paths in this process; a concurrent unrelated resolution of the
same hostname inside the pin window also receives the pinned answer
(correct, but shared). The guard blocks 169.254/16 by design scope —
non-link-local metadata endpoints (Alibaba 100.100.100.200, Oracle
192.0.0.192) remain reachable by design (now stated in the README);
restrict at the network layer if that matters. `127.1`-style short
IPv4 still resolves to loopback on Linux (allowed by design). Webhook
delivery stays sequential without retry (A-family Info items F7).

### 8.1 Independent review round

A forked reviewer re-audited the fixes, re-ran every suite on both
platforms, and probed the new code dynamically. It confirmed the A1-A21
fixes and found five defects **introduced by the fixes themselves** —
all corrected and regression-tested in a second pass:

1. **(High)** The pinned `getaddrinfo` synthesized IPv6 sockaddrs with
   an empty-string scope id; `connect()` raises `TypeError` on that,
   which `_webhook_post`'s except tuple does not catch — one AAAA
   resolution (even `localhost`) would have killed the notify thread
   and silently dropped all future webhook deliveries. Fixed (numeric
   0 scope; `%scope` literals keep their name) — regression-tested in
   `tests/test-webhook-wire.py` (shape + real `connect()`).
2. Redirect-hop pins never released, freezing that host's DNS for the
   process lifetime. Fixed: per-fetch handler tracks hop pins,
   `_guarded_open` releases them in a `finally`.
3. `--dump`'s `start_collectors=False` dropped all health data from
   the fleet probe (dead per-host marks). Fixed: one synchronous
   health pass when checks are configured — verified on Linux with a
   live listener + HTTP check (`.tmp-audit/verify_dump_health.sh`).
4. Pins were not reference-counted: overlapping same-host fetches
   unpinned each other, reopening the rebind window. Fixed with a
   per-host refcount.
5. `_valid_ssh_target` rejected bracketed IPv6 destinations. Fixed;
   stray brackets stay rejected.

The reviewer also flagged partial closures, addressed in the same
pass: README now states exactly which metadata ranges the guard
refuses, `--init-config` warns about existing world-readable configs,
the dead `suspicious_ip_threshold` key no longer ships, and the
installer cleans its temp file when `install` fails. Remaining known
residuals: an existing 0644 config or 0644 service log keeps its mode
(UMask covers new files; one-time `chmod` on upgrade), and the service
still runs as root by default (documented drop-in user block in the
unit).

**Final verification:** 242 checks across the eight suites pass on
Windows (Py 3.13.1) and Linux/WSL (Py 3.12.3); installer `bash -n`
clean; the E2E webhook CLI probe shows `Content-Type:
application/json` on the wire; the SSRF probe shows the redirect
refused with zero non-loopback connect attempts; the ssh `-G` probe
shows the hostile token treated as a (rejected) hostname with no
ProxyCommand; the bash quote probe shows the old marker payload
executing as literal text.
