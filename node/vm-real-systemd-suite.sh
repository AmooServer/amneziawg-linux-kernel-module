#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# AmooPG awg-node real-systemd 3-boot harness (HOST-R3-05)
#
# Runs only inside a throwaway VM that starts it at boot as a systemd service; "print-unit"
# prints that unit. Before the first boot the launcher places in the VM image:
#   /etc/amoopg-throwaway-vm      throwaway-VM marker (the harness refuses to run without it)
#   /usr/local/sbin/awg-node      awg-node under test
#   /test/amneziawg-new.ko        module under test
#   /test/amneziawg-old.ko        optional: an older build that install must reject (SD01a)
#   /var/lib/awg-harness-phase    "1"
# Boot 1: install, reinstall, restart, a refused stop with a link in another namespace, the
# watch-timer re-attach, a restart with a live link, disable then enable, then "systemctl reboot"
# with the live link still up. Boot 2: the clean reboot did not trip; then "reboot -f". Boot 3:
# the dirty reboot tripped; rearm, uninstall. Output goes to /dev/ttyS0 and ends with
# "=== REAL_SYSTEMD_FINAL_RC=<n> ===".
set -Eeuo pipefail

if [ "${1:-}" = "print-unit" ]; then
	cat <<'EOF_UNIT'
[Unit]
Description=AmooPG awg-node real-systemd 3-boot harness (throwaway VM only)
After=multi-user.target awg-guard.service awg-guard-watch.timer
ConditionPathExists=/etc/amoopg-throwaway-vm

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/awg-real-systemd-harness.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0

[Install]
WantedBy=multi-user.target
EOF_UNIT
	exit 0
fi

if [ ! -f /etc/amoopg-throwaway-vm ]; then
	echo "vm-real-systemd-suite.sh: refusing to run outside a throwaway VM (/etc/amoopg-throwaway-vm missing)" >&2
	exit 99
fi

exec > /dev/ttyS0 2>&1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
STATE=/var/lib/amneziawg
PHASE=$(tr -d '[:space:]' < /var/lib/awg-harness-phase 2>/dev/null || echo 1)
echo "=== REAL_SYSTEMD_BOOT phase=${PHASE} kernel=$(uname -r) pid1=$(cat /proc/1/comm) ==="

pass_sd() {
	local n
	n=$(tr -d '[:space:]' < /var/lib/awg-harness-pass 2>/dev/null || echo 0)
	printf '%d\n' $(( n + 1 )) > /var/lib/awg-harness-pass
	echo "OK $*"
}

fail_sd() {
	trap - ERR
	echo "FAIL REAL_SYSTEMD phase=${PHASE}: $*"
	systemctl status awg-guard.service awg-guard-watch.timer awg-guard-watch.service --no-pager || true
	journalctl -u awg-guard.service -u awg-guard-watch.service -n 50 --no-pager || true
	cat "$STATE/last_event" 2>/dev/null || true
	echo "=== REAL_SYSTEMD_FINAL_RC=1 ==="
	sync
	poweroff -f
	exit 1
}
trap 'fail_sd "command failed at line ${LINENO}"' ERR

param_enabled() {
	tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled 2>/dev/null || true
}

link_index() {
	ip -n "$1" -o link show dev "$2" 2>/dev/null | cut -d: -f1 || true
}

# Kernel warnings of this boot that name amneziawg or a kernel bug fail the run. The one-time
# out-of-tree and unsigned-module notices are expected for a module built outside the distro.
check_dmesg() {
	local bad
	bad=$(dmesg --level=emerg,alert,crit,err,warn 2>/dev/null \
		| grep -E 'amneziawg|BUG:|WARNING:|Oops|Call Trace|RIP:|KASAN|lockdep' \
		| grep -Ev 'loading out-of-tree module taints kernel|module verification failed: signature' || true)
	if [ -n "$bad" ]; then
		printf '%s\n' "$bad"
		fail_sd "kernel warnings in boot ${PHASE} name amneziawg or a kernel bug"
	fi
	pass_sd "SD-dmesg boot ${PHASE}: no warning names amneziawg or a kernel bug"
}

refused_stop_logged() {
	grep -q 'guard_stop_refused' "$STATE/last_event" 2>/dev/null || \
		journalctl -u awg-guard.service --no-pager 2>/dev/null | grep -q 'refusing destructive guard-stop'
}

reattach_logged() {
	grep -q 'guard_watch_reattached' "$STATE/last_event" 2>/dev/null || \
		journalctl -u awg-guard-watch.service --no-pager 2>/dev/null | grep -q 're-attaching inactive awg-guard.service'
}

if [ "$PHASE" = "1" ]; then
	echo "HARNESS_SHA256=$(sha256sum "$0" | awk '{print $1}')"
	cat /test/build-provenance.txt 2>/dev/null || true
	echo "AWG_NODE_SHA256=$(sha256sum /usr/local/sbin/awg-node | awk '{print $1}')"
	echo "AWG_NEW_KO_SHA256=$(sha256sum /test/amneziawg-new.ko | awk '{print $1}')"
	echo "AWG_NEW_KO_SRCVERSION=$(modinfo -F srcversion /test/amneziawg-new.ko)"
	[ ! -d /sys/module/amneziawg ] || fail_sd "amneziawg loaded on a cold boot before install"

	if [ -f /test/amneziawg-old.ko ]; then
		echo "--- SD01a install rejects an older build ---"
		rc_old=0
		awg-node install /test/amneziawg-old.ko || rc_old=$?
		[ "$rc_old" -ne 0 ] || fail_sd "awg-node install accepted the older build"
		[ ! -d /sys/module/amneziawg ] || fail_sd "amneziawg loaded although install rejected the older build"
		pass_sd "SD01a install_rejects_older_build (rc=${rc_old})"
	fi

	echo "--- SD01b install under real systemd ---"
	T0=$(date +%s)
	awg-node install /test/amneziawg-new.ko || fail_sd "awg-node install failed"
	ELAPSED=$(( $(date +%s) - T0 ))
	[ "$ELAPSED" -lt 60 ] || fail_sd "install took ${ELAPSED}s (lock stall?)"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after install"
	systemctl is-active --quiet awg-guard-watch.timer || fail_sd "awg-guard-watch.timer not active after install"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg not loaded after install"
	[ "$(param_enabled)" = "Y" ] || fail_sd "enabled != Y after install"
	pass_sd "SD01b install_real_systemd elapsed=${ELAPSED}s srcversion=$(tr -d '[:space:]' < /sys/module/amneziawg/srcversion)"

	echo "--- SD02 idempotent reinstall ---"
	awg-node install /test/amneziawg-new.ko || fail_sd "idempotent reinstall failed"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after reinstall"
	systemctl is-active --quiet awg-guard-watch.timer || fail_sd "awg-guard-watch.timer not active after reinstall"
	pass_sd "SD02 install_idempotent"

	echo "--- SD03 restart with no links ---"
	systemctl restart awg-guard.service || fail_sd "systemctl restart failed"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after restart"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg not loaded after restart"
	pass_sd "SD03 restart_real_systemd"

	echo "--- SD04a stop refused while a link exists in another namespace ---"
	ip netns add ns_foreign
	ip -n ns_foreign link add awg_f type amneziawg
	ip -n ns_foreign link set awg_f up
	rc=0
	systemctl stop awg-guard.service || rc=$?
	refused_stop_logged || fail_sd "guard_stop_refused missing from last_event and the journal"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg unloaded although awg_f exists in ns_foreign"
	ip -n ns_foreign link show dev awg_f >/dev/null 2>&1 || fail_sd "awg_f in ns_foreign was deleted"
	[ -f "$STATE/armed" ] || fail_sd "armed missing after the refused stop"
	pass_sd "SD04a stop_refused_with_foreign_link (rc=${rc}, module and awg_f kept, armed)"

	echo "--- SD04b the watch timer re-attaches the unit, no manual restart ---"
	ip netns del ns_foreign
	REATTACH_OK=0
	WT0=$(date +%s)
	for _ in $(seq 1 30); do
		if systemctl is-active --quiet awg-guard.service && reattach_logged; then
			REATTACH_OK=1
			break
		fi
		sleep 1
	done
	[ "$REATTACH_OK" -eq 1 ] || fail_sd "awg-guard-watch.timer did not re-attach awg-guard.service within 30s"
	pass_sd "SD04b watch_timer_reattach elapsed=$(( $(date +%s) - WT0 ))s"

	echo "--- SD04c restart keeps a live link in another namespace ---"
	ip netns add ns_live
	ip -n ns_live link add awg_live type amneziawg
	ip -n ns_live link set awg_live up
	IDX0=$(link_index ns_live awg_live)
	[ -n "$IDX0" ] || fail_sd "could not create awg_live in ns_live"
	systemctl restart awg-guard.service || fail_sd "systemctl restart failed with a live link"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after a restart with a live link"
	[ -d /sys/module/amneziawg ] || fail_sd "a restart with a live link unloaded amneziawg"
	[ "$(link_index ns_live awg_live)" = "$IDX0" ] || fail_sd "a restart lost or recreated awg_live (index ${IDX0} -> $(link_index ns_live awg_live))"
	[ -f "$STATE/armed" ] || fail_sd "armed missing after a restart with a live link"
	pass_sd "SD04c restart_keeps_live_link (ifindex=${IDX0}, module loaded, unit active)"

	echo "--- SD04d disable, then enable, with the live link up ---"
	awg-node disable || fail_sd "awg-node disable failed"
	[ "$(param_enabled)" = "N" ] || fail_sd "enabled != N after disable"
	[ -f "$STATE/disabled" ] || fail_sd "disabled marker missing after disable"
	awg-node enable || fail_sd "awg-node enable failed"
	[ ! -f "$STATE/disabled" ] || fail_sd "disabled marker still present after enable"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after enable"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg not loaded after enable"
	[ "$(param_enabled)" = "Y" ] || fail_sd "enabled != Y after enable"
	[ "$(link_index ns_live awg_live)" = "$IDX0" ] || fail_sd "disable and enable lost awg_live"
	pass_sd "SD04d disable_then_enable (enabled N to Y, disabled marker quarantined, awg_live kept)"

	check_dmesg
	echo "--- systemctl reboot with awg_live up in ns_live; boot 2 must not trip ---"
	printf '2\n' > /var/lib/awg-harness-phase
	sync
	systemctl reboot
	exit 0
fi

if [ "$PHASE" = "2" ]; then
	echo "--- SD05 clean reboot after enable, with a live link at shutdown ---"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after the clean reboot"
	systemctl is-active --quiet awg-guard-watch.timer || fail_sd "awg-guard-watch.timer not active after the clean reboot"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg not loaded after the clean reboot"
	[ "$(param_enabled)" = "Y" ] || fail_sd "enabled != Y after the clean reboot"
	[ -f "$STATE/armed" ] || fail_sd "armed missing after the clean reboot"
	[ ! -f "$STATE/tripped" ] || fail_sd "the guard tripped after a clean reboot with a live link at shutdown"
	[ ! -f "$STATE/disabled" ] || fail_sd "the disabled marker came back after the reboot"
	pass_sd "SD05 enable_then_clean_reboot (live link at shutdown; loaded, armed, not tripped)"
	check_dmesg
	echo "--- reboot -f skips ExecStop; boot 3 must trip ---"
	printf '3\n' > /var/lib/awg-harness-phase
	sync
	sleep 1
	reboot -f
	exit 0
fi

if [ "$PHASE" = "3" ]; then
	echo "--- SD06 the dirty reboot trips the guard; rearm ---"
	[ -f "$STATE/tripped" ] || fail_sd "the guard did not trip after reboot -f"
	[ ! -d /sys/module/amneziawg ] || fail_sd "amneziawg loaded although the guard tripped"
	pass_sd "SD06a dirty_reboot_trips (tripped, module not loaded)"
	awg-node rearm || fail_sd "awg-node rearm failed"
	systemctl is-active --quiet awg-guard.service || fail_sd "awg-guard.service not active after rearm"
	systemctl is-active --quiet awg-guard-watch.timer || fail_sd "awg-guard-watch.timer not active after rearm"
	[ -d /sys/module/amneziawg ] || fail_sd "amneziawg not loaded after rearm"
	[ ! -f "$STATE/tripped" ] || fail_sd "tripped still present after rearm"
	pass_sd "SD06b rearm (unit and watch timer active, module loaded)"

	echo "--- SD07 uninstall ---"
	awg-node uninstall || fail_sd "awg-node uninstall failed"
	[ ! -d /sys/module/amneziawg ] || fail_sd "amneziawg still loaded after uninstall"
	for u in awg-guard.service awg-guard-watch.timer awg-guard-watch.service; do
		[ ! -f "/etc/systemd/system/$u" ] || fail_sd "$u still exists after uninstall"
	done
	pass_sd "SD07 uninstall (3 units removed, module unloaded)"
	check_dmesg
	echo "last_event: $(cat "$STATE/last_event" 2>/dev/null || true)"
	echo "=== REAL_SYSTEMD_SUMMARY PASS=$(tr -d '[:space:]' < /var/lib/awg-harness-pass) FAIL=0 ==="
	echo "=== REAL_SYSTEMD_FINAL_RC=0 ==="
	sync
	poweroff -f
	exit 0
fi

fail_sd "unexpected phase=${PHASE}"
