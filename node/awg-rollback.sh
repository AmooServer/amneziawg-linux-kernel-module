#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# AmooPG 1-Command Zero-gkos-Impact Kernel AmneziaWG Rollback
# Invariants:
#   - NEVER reads, copies, or edits .env or secret files
#   - NEVER restarts the whole node Docker container
#   - NEVER restarts or drops gkos, wireguard, or xray workers

set -euo pipefail

AWG_NODE_BIN="${AWG_NODE_BIN:-/usr/local/sbin/awg-node}"
AWG_SYS_MODULE_DIR="${AWG_SYS_MODULE_DIR:-/sys/module/amneziawg}"
AWG_PROC_DIR="${AWG_PROC_DIR:-/proc}"
AWG_IP="${AWG_IP:-ip}"
AWG_ROLLBACK_WAIT_SEC="${AWG_ROLLBACK_WAIT_SEC:-30}"

if [ "${AWG_ALLOW_NONROOT_TEST:-0}" != "1" ] && [ "$(id -u)" -ne 0 ]; then
	echo "awg-rollback.sh: must be run as root" >&2
	exit 1
fi

count_links() {
	local kind="$1"
	local out
	out=$("$AWG_IP" -o link show type "$kind" 2>/dev/null || true)
	if [ -z "$out" ]; then
		printf '0\n'
	else
		printf '%s\n' "$out" | wc -l | tr -d '[:space:]'
	fi
}

read_refcnt() {
	if [ -r "$AWG_SYS_MODULE_DIR/refcnt" ]; then
		local rc
		rc=$(tr -d '[:space:]' < "$AWG_SYS_MODULE_DIR/refcnt" 2>/dev/null || echo 0)
		case "$rc" in
			''|*[!0-9-]*) printf '0\n' ;;
			*) printf '%s\n' "$rc" ;;
		esac
	else
		printf '0\n'
	fi
}

# Match worker PIDs by _PG_CORE_BACKEND=<type> without ever printing environ contents.
find_backend_pids() {
	local backend="$1"
	local env_file pid
	for env_file in "${AWG_PROC_DIR}"/[0-9]*/environ; do
		[ -r "$env_file" ] || continue
		pid="${env_file%/environ}"
		pid="${pid##*/}"
		[ "$pid" = "$$" ] && continue
		if LC_ALL=C tr '\0' '\n' < "$env_file" 2>/dev/null | grep -Fix "_PG_CORE_BACKEND=${backend}" >/dev/null; then
			printf '%s\n' "$pid"
		fi
	done | sort -n | paste -sd ',' -
}

GKOS_BEFORE=$(count_links gkos)
GKOS_PID_BEFORE=$(find_backend_pids gamerkhaan)

# 1. Persist /var/lib/amneziawg/disabled and set /sys/module/amneziawg/parameters/enabled = N
"$AWG_NODE_BIN" disable

# 2. Send SIGTERM ONLY to isolated AmneziaWG worker process(es) so controller respawns onto userspace tun
AWG_PIDS=$(find_backend_pids amneziawg)
if [ -n "$AWG_PIDS" ]; then
	OLD_IFS="$IFS"
	IFS=','
	for pid in $AWG_PIDS; do
		[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null || true
	done
	IFS="$OLD_IFS"
fi

# 3. Poll until all amneziawg netdevs are retired and module refcnt drops to 0
elapsed_ticks=0
max_ticks=$(( AWG_ROLLBACK_WAIT_SEC * 5 ))
while [ "$elapsed_ticks" -lt "$max_ticks" ]; do
	awg_links=$(count_links amneziawg)
	refcnt=$(read_refcnt)
	if [ "$awg_links" -eq 0 ] && { [ ! -d "$AWG_SYS_MODULE_DIR" ] || [ "$refcnt" -eq 0 ]; }; then
		break
	fi
	sleep 0.2
	elapsed_ticks=$(( elapsed_ticks + 1 ))
done

awg_links=$(count_links amneziawg)
refcnt=$(read_refcnt)
if [ "$awg_links" -ne 0 ] || { [ -d "$AWG_SYS_MODULE_DIR" ] && [ "$refcnt" -ne 0 ]; }; then
	echo "FATAL: amneziawg still active after ${AWG_ROLLBACK_WAIT_SEC}s (links=${awg_links} refcnt=${refcnt})" >&2
	exit 3
fi

# 4. Unload amneziawg.ko cleanly via host crash-guard CLI
"$AWG_NODE_BIN" stop
if [ -d "$AWG_SYS_MODULE_DIR" ]; then
	echo "FATAL: amneziawg.ko still loaded at ${AWG_SYS_MODULE_DIR}" >&2
	exit 4
fi

# 5. Assert zero gkos link or worker disruption
GKOS_AFTER=$(count_links gkos)
GKOS_PID_AFTER=$(find_backend_pids gamerkhaan)
if [ "$GKOS_BEFORE" -ne "$GKOS_AFTER" ]; then
	echo "FATAL: gkos link count changed (${GKOS_BEFORE} -> ${GKOS_AFTER})" >&2
	exit 5
fi
if [ "$GKOS_PID_BEFORE" != "$GKOS_PID_AFTER" ]; then
	echo "FATAL: gkos worker PID changed (${GKOS_PID_BEFORE:-none} -> ${GKOS_PID_AFTER:-none})" >&2
	exit 6
fi

printf 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded gkos_links=%s gkos_pid=%s\n' \
	"$GKOS_AFTER" "${GKOS_PID_AFTER:-none}"
