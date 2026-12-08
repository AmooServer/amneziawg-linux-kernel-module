# AmooPG Host Crash-Guard & Lifecycle Tools (`node/`)

Host-side operational tooling for `amneziawg.ko` (`3.1.20261113-02-amoopg.2`). Manages **only** `amneziawg.ko` staged outside `/lib/modules` under `/opt/amneziawg/modules/<uname-r>/amneziawg.ko`, with zero modifications or interference to `gkos.ko`, `gkos-guard.service`, `wireguard.ko`, or container `.env` files.

## Install & Upgrade

```bash
sudo ./awg-node install ./amneziawg-7.0.0-44-generic-26.04.ko
# Or pre-stage for an installed but non-running kernel:
sudo /usr/local/sbin/awg-node add-module ./amneziawg-7.0.0-45-generic-26.04.ko
```

`awg-node install`:
1. Refuses installation if an official DKMS or distro `/lib/modules/.../amneziawg.ko*` exists (`A145-11`), and warns if legacy `awg` (`< v3`) or `awg-quick@*` units are present (`A145-07`).
2. Copies the `.ko` into a root-only temporary directory, validates `modinfo` (`name`, `version`, `vermagic`), isolated slab/workqueue strings (`amneziawg_peer`, `amneziawg_allowedips_node`, `amneziawg_ratelimiter_entry`, `awg-kex-%s`, `awg-crypt-%s`), Ubuntu distro GCC watermark, and `>= 15` shared `modversions` symbol CRCs against host `wireguard.ko`, then atomically moves it into `/opt/amneziawg/modules/<uname-r>/`.
3. Atomically installs `/usr/local/sbin/awg-node`, `/etc/modprobe.d/amneziawg.conf` (`blacklist amneziawg` + `install amneziawg /bin/false`), `awg-guard.service`, and `awg-guard-watch.{service,timer}`.
4. Releases `/run/awg-node.lock` before calling `systemctl`, starts `awg-guard.service` + `awg-guard-watch.timer`, and verifies the unit is active, `/sys/module/amneziawg` is loaded with matching identity (`srcversion`, GNU `build-id` when `readelf` is present, and `armed` `sha256` against staged `.ko` `sha256`), and `/var/lib/amneziawg/armed` matches the current `boot_id`.

## Status & Crash-Guard Semantics

```bash
sudo /usr/local/sbin/awg-node status
```

Reports `guard_state`, `guard_unit_active`, `module_loaded`, `param_enabled`, `staged_sha256`, `staged_srcversion`, `build_match`, `awg_link_count` (across all network namespaces), `last_event`, and `last_culprit`.

- **Boot & Runtime Crash Protection**: `awg-guard.service` resolves `modinfo -F depends` via `modprobe` on cold boot, fsyncs `/var/lib/amneziawg/armed` (recording `boot_id`, `sha256`, `srcversion`, `build_id`) before `insmod`, and trips to `/var/lib/amneziawg/tripped` on unclean reboots or kernel `TAINT_DIE` (bit 7). `awg-guard-watch.timer` periodically checks `TAINT_DIE` at runtime, sets `/sys/module/amneziawg/parameters/enabled=N`, and attributes oops stack traces (`culprit=amneziawg|gkos|unknown`).
- **Kernel Upgrades**: If the host boots into a new kernel without a staged `/opt/amneziawg/modules/<uname-r>/amneziawg.ko`, `awg-guard.service` exits `0` without arming or tripping so `docker.service` starts normally and `node` automatically falls back to embedded userspace `amneziawg-go`.
- **Rearm / Enable / Disable**:
  - `sudo awg-node disable`: writes `/var/lib/amneziawg/disabled` and sets `parameters/enabled=N`.
  - `sudo awg-node enable` / `sudo awg-node rearm`: quarantines `disabled`/`tripped` under `/root/quarantine/` and activates via `systemctl restart awg-guard.service`.

## Zero-`gkos`-Impact Rollback & Uninstall

```bash
sudo ./awg-rollback.sh
sudo /usr/local/sbin/awg-node uninstall
```

`awg-rollback.sh` disables the kernel engine (`enabled=N`), sends `SIGTERM` **only** to `amneziawg` worker PIDs inside the node container's PID tree, waits for all `amneziawg` links across all network namespaces to drain, unloads `amneziawg.ko`, and verifies every former interface name has respawned as a `tun` device with its `gk:` alias (`ROLLBACK_OK userspace=active`).

Before it changes anything, `awg-rollback.sh` reads the `amneziawg` and `gkos` links in every network namespace and the node container's worker processes. It stops with nothing changed when a namespace cannot be read (exit `8`), or when `gkos` links exist and no non-AmneziaWG core worker was found to check afterwards (exit `6`). In that second case set `AWG_CONTAINER_PID` to the node container's main PID, or set `AWG_ROLLBACK_SKIP_GKOS_CHECK=1` to roll back without the worker check. Exit codes: `1` not root, `3` links or `refcnt` did not drain, `4` `awg-node stop` refused, `6` a non-AmneziaWG worker changed or could not be checked, `7` a former interface did not return as `tun`, `8` a namespace could not be read.

## Important Operational Limitations

1. **`parameters/enabled` is a Node Selection Flag, Not a Data-Plane Kill Switch**: Writing `N` to `/sys/module/amneziawg/parameters/enabled` (via `awg-node disable` or a guard trip) instructs `AmooServer/node` probes and reconciliation paths not to select `amneziawg.ko` for new or respawned interfaces. Existing `amneziawg` netdevices continue forwarding traffic until retired by `node` or `awg-rollback.sh`.
2. **Host-Wide Panic / Taint Coupling with `gkos-guard`**: Kernel `TAINT_DIE` (`/proc/sys/kernel/tainted` bit 7) and unclean-reboot (`boot_id`) signals are host-wide kernel properties. A hard kernel panic or oops caused by any kernel component on the host (`amneziawg.ko`, `gkos.ko`, or in-tree drivers) may trip both `awg-guard` and `gkos-guard` on the following boot (`panic` / `panic_on_oops` sysctls apply host-wide). When a non-fatal oops sets `TAINT_DIE`, `awg-node` scans the current boot's kernel log (`RIP:` / `Call Trace:`) and records best-effort attribution (`culprit=amneziawg|gkos|unknown`) in `/var/lib/amneziawg/tripped` and `awg-node status` to guide operator triage before running `awg-node rearm`.
3. **Runtime Manual `systemctl stop awg-guard.service` & Automatic Re-Attach**: While the OS is running (not `stopping`) and active `amneziawg` links exist in any network namespace (or `refcnt > 0`), `guard-stop` refuses destructive link deletion and `rmmod`, keeping `/var/lib/amneziawg/armed` intact (`last_event=... guard_stop_refused`). Because systemd marks `awg-guard.service` inactive after `ExecStop` exits `0`, `awg-guard-watch.timer` automatically detects `armed` (for current `boot_id`) + matching loaded module + inactive unit (while system state != `stopping`) and runs `systemctl --no-block start awg-guard.service` (`last_event=... guard_watch_reattached`) so subsequent clean reboots still execute `ExecStop` instead of false-tripping `unclean_reboot`. Use `awg-rollback.sh` first to drain interfaces cleanly onto userspace `amneziawg-go`. A reboot before the timer's next run after a refused stop still runs no `ExecStop` and trips `unclean_reboot`: wait for `guard_watch_reattached` in `last_event`, or run `sudo systemctl start awg-guard.service`, before rebooting.
4. **Link Scans Fail Closed (`HOST-R3-06`)**: `guard-stop` outside shutdown, `stop`, `uninstall`, the idle module replace in `install`, and `awg-rollback.sh` treat a network namespace that cannot be read as "`amneziawg` links may exist" and refuse while the module is loaded; `status` prints `awg_link_count=unknown`. `rmmod` destroys every `amneziawg` link in every namespace, so outside shutdown `guard-stop` rescans before each `rmmod` attempt. Before it deletes a link, `awg-node` checks that the name still belongs to the `amneziawg` link with the scanned interface index; a few milliseconds remain between that check and the delete, because `ip link del` resolves the name again.
5. **Kernel I-Packet Grammar Is a Strict Subset of `amneziawg-go` v3.1.20261116 (`KSRC-R3-03`)**: the kernel takes one value per tag, `<c>` and `<t>` without a value, and tokens split on ASCII whitespace with no `<` inside a token. It rejects tagless text, an expanded packet above 1200 bytes, and the `<d>`, `<ds>` and `<dz>` tags. A rejected form returns `EINVAL` and changes nothing. `node` rejects the same forms first (`kernelAcceptsIPacket`) and keeps such an interface on userspace `amneziawg-go`. The byte expansion matches `newObfChain` by code reading; a byte-level capture against the userspace engine is still open.
