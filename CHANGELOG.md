# Changelog

## v0.6.7 - security hardening and CI

Fixes from the v0.6.6 security audit (see SECURITY_AUDIT.md). First
release with the CI pipeline: `.github/workflows/ci.yml` runs every
tracked suite - six stub suites, the loopback webhook wire suite, and
the health and dump suites - on Ubuntu (Python 3.8-3.13) and Windows
(3.13). The health and dump suites used to live in an untracked
`context/` directory, so a clean checkout had nothing for CI to run;
they now ship in `tests/`.

- Fleet mode: `--` ends ssh option parsing before the destination, and
  `load_hosts_file` refuses host or user values that could read as ssh
  options (a hostile hosts.json could run `ProxyCommand` locally).
  The remote command quotes every interpolation, `--sentinel-path`
  included.
- URL guard: redirect hops are re-checked before they are followed,
  IPv6 aliases of the link-local range are unwrapped before the check
  (no dependence on the CVE-2024-4032 stdlib patch), the guard's DNS
  lookup has a timeout, and the fetch pins DNS to the validated
  addresses so rebinding cannot swap in a blocked IP at connect time.
- Webhook delivery sends `Content-Type: application/json` on the wire
  (opener-level headers lost to urllib's form-urlencoded default;
  strict receivers rejected deliveries).
- Docker restart/stop confirmations carry the container id, so a list
  re-sort between `x`/`s` and `y` cannot act on the wrong container.
- `kill`: huge PIDs report an error instead of raising `OverflowError`
  through the confirm box, and the SIGKILL re-checks `/proc` starttime
  so a recycled PID is never killed.
- `--init-config` creates the config 0600 in a 0700 directory (webhook
  tokens are bearer credentials) and never overwrites an existing file.
- Crash and debug logs append per-uid files under /tmp with O_NOFOLLOW
  instead of a fixed world-writable path.
- The service unit ships hardening directives (NoNewPrivileges,
  PrivateTmp, ProtectSystem=full, ProtectHome=read-only, kernel and
  namespace restrictions, UMask=0027) plus a commented dedicated-user
  setup.
- `notifications` bounds are enforced at startup and in `--test-notify`
  (a hand-edited `cooldown: 0` no longer floods receivers).
- `--dump` starts no collectors: a fleet probe no longer dials
  public-IP/update endpoints on the remote host.
- The WireGuard panel's silent `sudo -n wg` retry is now gated behind
  `allow_sudo_wg` (default false).
- The installer verifies downloads before installing (`curl -fsSL`,
  a Python syntax check, an optional pinned `SENTINEL_SHA256`), never
  `eval`s user data for the home directory, quotes its expansions, and
  runs `sensors-detect --auto` instead of `yes | sensors-detect`.
- `run_cmd_full` is defined once; the service log writes 0640.

Post-fix review round (independent re-audit of the changes):

- Pinned IPv6 sockaddrs carry a numeric scope id instead of an empty
  string (the empty string raised `TypeError` on every IPv6 connect,
  which would have killed the notify thread for any AAAA host,
  `localhost` included); scoped literals keep their scope.
- Redirect-hop DNS pins release when the fetch ends (they used to
  freeze that host's resolution for the process lifetime) and pins
  are reference-counted per host (overlapping fetches no longer unpin
  each other).
- `--dump` runs one synchronous health pass when checks are
  configured, restoring the fleet table's per-host health marks that
  the no-collectors change had dropped; third-party endpoints stay
  off.
- Bracketed IPv6 hosts (`[2001:db8::1]`) are accepted again by the
  fleet hosts file; stray brackets stay rejected.
- `--init-config` warns when an existing config file is
  group/world-readable; the README documents `chmod 600` for upgrades
  and states exactly which metadata ranges the URL guard refuses.
- The dead `suspicious_ip_threshold` key no longer ships in the
  default template (ignored when present in old files).
- The installer cleans its temp file when `install` itself fails.

## v0.6.6 - webhook notifications

`config.json` takes a new `notifications` key.
The key holds `webhooks` (a list of URLs) and `cooldown` (seconds).
The default `{'webhooks': [], 'cooldown': 300}` keeps the feature off.
An empty `webhooks` list sends nothing.

An alert state change POSTs one JSON object to each webhook.
The body carries the same line under four keys:
`title`, `message`, `content`, and `text`.
So Discord, Slack, and Gotify-style endpoints all find their field.
`title` is `Sentinel <hostname>`.

Three events fire: `fired`, `still firing`, and `resolved`.
`fired` marks a new alert.
`still firing` repeats the same alert after the cooldown passed.
`resolved` reports that the alert cleared.
`cooldown` is the minimum seconds between two sends for the same alert name.
The range is 60 to 86400 seconds; the default is 300.
One notification state covers one alert name.
Two containers down at once merge into one notification.
The cooldown reminder catches the second.

The key covers every alert the panel already raises.
Those are CPU, TEMP, MEM, BATTERY, DOCKER STOPPED, SERVICE DOWN,
PORT CLOSED, K8S FAILED/PENDING, and the security alerts.

`notifications` joins the safe keys for hot-reload.
An edit applies live, with no restart.
Delivery runs on one background thread.
The thread starts on the first event.

Light mode skips webhook delivery.
HTTP needs `urllib`, about 2MB RSS.
That is the same promise as the health checks.
`sentinel --dump` and the fleet probes never send notifications.
The interactive panel and `--service` mode do.

Every webhook URL passes the same guard as the health checks.
Only http and https are allowed.
The host must resolve.
A link-local address (the cloud-metadata range) is refused.
LAN and localhost webhooks (self-hosted Gotify, ntfy) stay allowed.

`sentinel --test-notify` sends one test message to every configured webhook.
It prints `OK` or `FAIL` per URL.
It exits 0 on full success and 1 on any failure.
It works on hosts with no curses.

The diagnostics overlay (`d`) shows a `notify` entry with the delivery state.

`tests/test-notify.py` holds 38 checks.
All checks use stubs or temp files.
No check starts a collector.
No check starts a child process.

## v0.6.5 - per-panel refresh intervals

`config.json` takes a new `intervals` key.
`intervals` maps a collector name to a refresh interval in seconds.
The range is 1 to 604800 seconds.
The default `{}` keeps built-in defaults.
The known names and built-in defaults, in seconds, are:
docker 5, docker_df 30, kubernetes 15, wireguard 10,
proxy 5 (10 in light mode), security 5, processes 5,
public_ip 300, update_check 86400 (604800 in light mode),
probes 30, ssid 60, health 30.

`intervals` joins the safe keys for hot-reload.
An edit applies the new cadence live, with no restart.
Each collector re-reads its interval every cycle.
A removed entry restores that panel's built-in default at once.
An emptied key restores every built-in default at once.
An explicit value wins over the light-mode derivation.
A bad value rejects the whole key.
Bad means an unknown name, an out-of-range number, or a wrong type.
The old cadence stays.
The footer notes the cause:
`bad intervals value kept (need known panel, seconds 1-604800)`.
The note reaches the diagnostics overlay (`d`).

`sentinel --dump` adds an `intervals` map.
The map holds the effective seconds per collector.
So a host reports how fresh its own panels are.

`tests/test-intervals.py` holds 33 checks.
All checks use stubs or temp files.
No check starts a collector.
No check starts a child process.

## v0.6.4 - config hot-reload

Edits to `config.json` act at once.
Sentinel reads the file mtime on each refresh.
No restart serves for safe keys.
Safe keys are theme, layout, refresh rate, alerts, health checks,
listeners, proxy logs, security logs, and security alerts.
Held keys wait for restart and state it.
Held keys are `light_mode`, `log_file`, and CLI flags
(`--theme`, `--light`).
A bad edit keeps old facts and notes the cause in the footer.
The error text reaches the diagnostics overlay (`d`).
A removed check stops at once (no stale keys linger).

A lost `curses` module now prints a fix, not a traceback.
The fix names the package per host
(`python3-curses`, `python-curses`, `windows-curses`).
Probe modes (`--dump`, `--service`) still run with no curses.

The HTTP paths harden their edges.
A health check now resolves its host first and refuses a link-local
target, so a pasted cloud-metadata address cannot turn the monitor
into a proxy for instance credentials.
Plain LAN and localhost checks stay allowed.
The config writer and the bench tools write through pathlib.

`tests/test-reload.py` holds 58 checks.
All checks use stubs or temp files.
No check starts a collector.
No check starts a child process.

## v0.6.3 - quick actions

Sentinel is now a tool, not just a panel.
Sentinel restarts and stops containers.
Sentinel kills a process by PID.
Sentinel counts and applies OS updates.
Sentinel pings a host.
Each destructive key asks first.
Press `y` to run.
Press `n` or `Esc` to cancel.

Press `j`/`k` or arrows to mark a container.
Press `x` to restart the marked container.
Press `s` to stop the marked container.
Press `k` to type a PID, then kill it.
The kill sends SIGTERM first.
The kill sends SIGKILL after 3s.
Sentinel never kills PID 1.
Sentinel never kills its own PID.
Press `u` to count OS updates.
The count shows in the header.
`u` uses `apt`, `dnf`, or `pacman`.
Press `a` to apply updates.
`a` needs a prior `u` check.
`a` stops the panel for the sudo prompt.
Press `p` to ping a host.
`p` sends 3 probes and shows mean latency.
`p` asks for no confirm.
`p` changes nothing on the host.

The Docker path uses the Engine API socket.
The kill path uses `os.kill`.
The update path uses argv lists, never a shell.
The ping path uses argv lists, never a shell.
The host check rejects shell text.
`tests/test-actions.py` holds 66 checks.
All checks use dry-run or stubs.
No check restarts a container.
No check kills a PID.
No check starts a child process.

## v0.6.2 - service health checks

A container that runs is not a service that works.
Sentinel adds `health_checks` for each container.
`health_checks` holds an HTTP url and an expected status.
Sentinel adds `listeners` for each container.
`listeners` holds TCP ports that must accept calls.
A background collector checks both items each 30s.

The collector uses stdlib only (`urllib`, `socket`).
The Docker panel shows green `●` for health.
The Docker panel shows red `✗` for failure.

Failures trigger `SERVICE DOWN` and `PORT CLOSED` alerts.
The diagnostics overlay shows failures (`d`, `H` header letter).
`sentinel --dump` includes failures.
The fleet table includes failures.
A check name can be short (`web` matches `project-web-1`).
A full name always wins.
Light mode skips HTTP checks (they need `urllib`).
TCP listener checks still run in light mode.

## v0.6.1 - multi-host fleet over SSH

Sentinel needs no agent.
Sentinel needs no daemon.
Sentinel needs no new dependency.
`sentinel --host hosts.json` shows one table for all hosts.
The table shows these items:

- name
- CPU%
- MEM%
- load
- uptime
- containers
- pods
- alerts per host

`j/k` and arrows move the cursor.
`Enter` opens an SSH session to the selected host.
`Enter` starts Sentinel on that host.
`r` probes all hosts again at the same time.
`q` quits the fleet table.

A host that fails stays visible.
The row shows the reason (`timeout`, `Permission denied (publickey)`, ...).

Each host runs `python3 sentinel-monitor.py --dump`.
The command writes one JSON line.
The command reuses the same readers as the TUI.
So the fleet table and the local panel always agree.
The remote host needs only `python3` and this file.
Sentinel runs one probe per host on a daemon thread.

Each probe stops after a 15s timeout.
Sentinel calls `ssh` with an argv list.
Sentinel never passes hostnames to a shell.
Sentinel sets `BatchMode=yes`.
So a password prompt never stops the table.

## v0.6.0 - performance, resilience, and clear failure reports

This release lowers load on the host.
An empty panel states the reason for the blank view.

Each change below includes the reason for the change.
[PERFORMANCE.md](PERFORMANCE.md) holds all measured numbers.
All numbers come from simulated device profiles.
The profiles limit CPU and memory with Docker containers.
The profiles are not physical hardware.

---

### Architecture - the fetch loop no longer blocks the UI

**Background collectors replace the sequential fetch loop.**
`update_data()` fetched CPU, memory, disk, network, processes, Docker, Kubernetes, proxy logs and security logs in sequence.
`update_data()` ran on the render thread.
So one slow call froze the full UI.

Slow work now runs on 10 to 12 daemon threads (`Collector`).
Each collector uses its own interval.
`update_data()` only merges the latest snapshot.
`update_data()` never waits for a collector.

Sentinel sets each interval from the change rate of the data.
Sentinel does not set intervals from the refresh rate.
The intervals are:

- processes 5s
- Docker 5s
- Docker disk usage 30s
- Kubernetes 15s
- WireGuard 10s
- security logs 5s
- permission probes 30s
- SSID 60s
- public IP 300s
- update check daily (weekly in light mode)

Sentinel no longer polls Docker and Kubernetes each 2 seconds.
That data changes only each few minutes.

The collector publishes results with a single tuple swap.
Readers on the UI thread take no lock.
Readers cannot block.
A collector that fails keeps the last good result.
The collector records the error.
The collector does not stop.

**Why:** one slow subprocess stalled all panels.
It also stalled cheap `/proc` reads.
Those reads had no link to the slow call.

### Subprocesses removed from the hot path

- **Docker Engine API replaces Docker CLI.** `docker ps`, `docker stats` and
  `docker system df -v` spawned subprocesses with `shell=True` on each
  cycle. Each spawn used a double fork. The volume fallback spawned
  `docker system df -v | grep | awk` once per volume. Sentinel now uses a
  small stdlib HTTP client for `/var/run/docker.sock`. Sentinel reports a
  non-local `DOCKER_HOST` value as `unsupported_host`.
- **Sentinel replaces `curl` with `urllib`.** `urllib` serves the public IP lookup. `urllib` serves the GitHub update check.
- **Sentinel removes `shell=True` fully (1 to 0 occurrences).** The single `subprocess.run` call takes an argv list. It never takes a shell string.
- **WiFi SSID now uses a 60s collector.** `get_network_info()` ran inline on
  the render path. It spawned `iwgetid` from the UI thread. That spawn was
  the last subprocess on the UI thread. The SSID changes only on roam or
  reconnect.

**Why:** `shell=True` costs two forks per call.
A block in any fork froze the UI.

### Process scan made cheap

The scan read two files for each PID.
The files were `/proc/<pid>/stat` and `/proc/<pid>/status`.
RSS now comes from field 24 of `stat`.
So Sentinel needs no second file.

Sentinel needs no line scan of that file.
The full scan now runs on a 5s collector.
The scan no longer runs on each refresh.

### Display - repaint only what changed (P5)

The draw loop painted the full screen each 500ms.
It painted even with no change in data.
It used roughly 2000 `addstr` calls for an identical frame.
Sentinel now builds a cheap frame signature.
The signature uses these items:

- data-cache generation
- feature-status revision
- terminal size
- theme
- layout
- refresh rate
- open overlay

The signature decides if the frame can change.
If the frame cannot change, Sentinel skips the full repaint.
Sentinel then updates only the header clock with one `addstr`.
At the default 2s refresh, this cuts full repaints by roughly 75%.

`getch()` returns at once on a keypress.
It waits no extra time for its timeout.
Sentinel sets the timeout to the first of two events.
The events are the next data refresh and the next clock second.
The old fixed timeout was 500ms.
Key latency stays the same.

The loop wakes only for work.
`SENTINEL_NO_FRAMESKIP=1` forces the old always-repaint action.
Use it only for terminals that mishandle partial updates.

### Memory

Sentinel imports `http.client` (~8MB, it pulls in `email.parser`) at the call site.
Sentinel imports `urllib.request` (~2MB) at the call site.
Sentinel no longer imports both modules at start.
A host with no Docker daemon loads no Docker client.

Light mode starts no network collectors.
The two collectors are public IP and update check.
They were the sole cause for `urllib` use.
Through `urllib`, they also caused `ssl` and `email` use.
That use cost ~10MB RSS for a public-IP readout and a version check.

Test in isolation gives 23.6MB normal and 13.7MB light.
Both features show `disabled in light mode` in the diagnostics overlay.
The overlay shows the control to restore them.

### Failure reports - no more silent blanks (P6)

- **Sentinel cuts 36 bare `except:` blocks to 0.** Each handler names the
  exceptions that it expects. Broad `except Exception` handlers stay only
  for two aims. One aim keeps collector threads alive. One aim keeps the
  profile side-channel safe. Sentinel documents both cases.
- **Per-feature status registry.** Each degradable feature holds a state.
  The state has a detail string and a fix hint. The state is one of
  (`ok`, `no_permission`, `not_installed`, `socket_missing`,
  `unsupported_host`, `unavailable`, `error`). The header shows a colored
  letter for each feature. The diagnostics overlay (`d`) lists all features
  with detail and exact command. The command fixes the issue.
- **Panels state their own status.** A blank panel once showed no text.
  So "no permission" looked the same as "no data". Docker and Kubernetes
  state status inline. Security and the proxy readout state status inline.
  Each panel points to `d` when action can fix the cause.
- **Sentinel retries permission probes each 30 seconds.** Sentinel finds a fix with no restart. The fixes include:
  - join the `docker` group
  - change mode on a log with `chmod`
  - start a daemon
- **A configuration file that fails to parse appears in the diagnostics overlay.** Sentinel does not fall back to defaults in silence.

### Benchmark and verification harness (new - `bench/`)

Sentinel had no way to measure this work in the past.

- `bench/runner.py` samples data for a target process. It samples these items:
  - CPU%
  - RSS
  - voluntary/involuntary context switches
  - cgroup CPU/throttling
  It drives the process through a real pty.
- `bench/run_profiles.sh` runs a tool under labeled device profiles. Pi 3
  uses `--cpus=0.5 --memory=256m`. Pi 4 and small VPS use `--cpus=1
  --memory=512m`. `SENTINEL_SCRIPT` selects the revision to measure.
  Produce before/after numbers in one session under the same host load. It
  retries a run that gives no samples (see Known issues).
- `bench/capture_frame.py` draws Sentinel in a pty of fixed size. It
  replays the ANSI stream to a text grid. Assert the frame on the text
  grid. `docker run -t` in a non-interactive shell gives a pty of size 0x0.
  Curses draws no output there. A plain smoke test then passes on a blank
  screen.
- `bench/degraded.sh` and `bench/Dockerfile.degraded` cover five permission cases. The cases are:
  - no docker socket
  - unreadable socket
  - unreadable `/var/log`
  - dropped capabilities with read-only rootfs
  - Pi 3 limits
  Each case draws the UI. Each case states the absent item. All five pass.
- `bench/arm_smoke.sh` and `bench/Dockerfile.arm` run Sentinel on aarch64
  and armv7 under QEMU user-mode emulation (`binfmt_misc`). The script
  starts Sentinel. The script parses `/proc`. The ARM `/proc/cpuinfo`
  layout has no `model name` field. The script paints a frame in normal
  mode and light mode. It still explains degraded features.

  16/16 checks pass on both architectures. QEMU timings describe the emulator, not the hardware. Sentinel publishes no ARM performance numbers.
- `SENTINEL_PROFILE=<path>` writes counts as JSONL. It writes these items:
  - per-stage timings
  - per-collector durations
  - subprocess counts
  - frame-drawn/skipped counts

### Not done

Sentinel has no rewrite in Rust or Go.
The evidence does not support a rewrite (see [PERFORMANCE.md](PERFORMANCE.md#should-this-be-rewritten)).
Sentinel CPU cost stays at or below btop cost.
The rest of the gap is resident memory.
The Python interpreter causes that gap, not interpreted execution speed.
