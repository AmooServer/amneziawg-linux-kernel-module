#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# K09 Automated 39-Case Host Crash-Guard, Provenance & Zero-gkos-Impact Rollback Suite
# Runs inside an isolated throwaway QEMU VM (/etc/amoopg-throwaway-vm), or in pure
# zero-host-mutation mock mode when AWG_MOCK_UNIT_ONLY=1.
# Never touches real /etc/modprobe.d, /lib/modules, gkos, or .env files.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AWG_NODE="${AWG_NODE:-${SCRIPT_DIR}/awg-node}"
AWG_ROLLBACK="${AWG_ROLLBACK:-${SCRIPT_DIR}/awg-rollback.sh}"
AWG_BUILD="${AWG_BUILD:-${SCRIPT_DIR}/build-awg-kmod.sh}"
AWG_PACK="${AWG_PACK:-${SCRIPT_DIR}/verify-and-pack-awg-kmod.sh}"
AWG_VM_SUITE="${AWG_VM_SUITE:-${SCRIPT_DIR}/vm-test-suite.sh}"
KO_GOOD="${1:-${KO_GOOD:-}}"
KO_OTHER_DISTRO="${2:-${KO_OTHER_DISTRO:-}}"
HOST_DISTRO_ID="${HOST_DISTRO_ID:-}"
MOCK_ONLY="${AWG_MOCK_UNIT_ONLY:-0}"

# BUG-22: Mandatory throwaway-VM marker & active-service safety interlock BEFORE any trap or host call!
if [ "$MOCK_ONLY" != "1" ]; then
	MARKER_FILE="${AWG_VM_MARKER_FILE:-/etc/amoopg-throwaway-vm}"
	if [ ! -f "$MARKER_FILE" ]; then
		echo "FATAL: SAFETY_INTERLOCK: missing throwaway VM marker '${MARKER_FILE}'; refusing to run destructive guard suite on this host" >&2
		exit 99
	fi
	if [ ! -f /etc/amoopg-throwaway-vm ] && { [ -d /sys/module/gkos ] || [ -d /sys/module/amneziawg ]; }; then
		echo "FATAL: SAFETY_INTERLOCK: /sys/module/gkos or /sys/module/amneziawg loaded on host without /etc/amoopg-throwaway-vm" >&2
		exit 99
	fi
	if [ "$(id -u)" -ne 0 ]; then
		echo "test-awg-guard.sh: must run as root" >&2
		exit 1
	fi
	if command -v systemctl >/dev/null 2>&1; then
		if systemctl is-active --quiet docker.service 2>/dev/null || \
		   systemctl is-active --quiet gkos-guard.service 2>/dev/null; then
			echo "FATAL: SAFETY_INTERLOCK: docker.service or gkos-guard.service is active; refusing to run guard suite" >&2
			exit 99
		fi
	fi
	if command -v docker >/dev/null 2>&1; then
		if [ -n "$(docker ps -q 2>/dev/null || true)" ]; then
			echo "FATAL: SAFETY_INTERLOCK: running Docker containers detected; refusing to run guard suite" >&2
			exit 99
		fi
	fi
	if command -v ip >/dev/null 2>&1; then
		if [ -n "$(ip -o link show type gkos 2>/dev/null || true)" ] || \
		   [ -n "$(ip -o link show type amneziawg 2>/dev/null || true)" ]; then
			echo "FATAL: SAFETY_INTERLOCK: pre-existing gkos or amneziawg interfaces detected; refusing to run guard suite" >&2
			exit 99
		fi
	fi
	if [ -z "$KO_GOOD" ] || [ ! -f "$KO_GOOD" ]; then
		echo "usage: test-awg-guard.sh <KO_FOR_RUNNING_KERNEL> [KO_OTHER_DISTRO]" >&2
		exit 2
	fi
fi

TROOT=$(mktemp -d)
cleanup() {
	if [ "$MOCK_ONLY" != "1" ]; then
		ip netns del awg_k09_ns >/dev/null 2>&1 || true
		ip link del awgk09_0 >/dev/null 2>&1 || true
		/sbin/rmmod amneziawg >/dev/null 2>&1 || true
	fi
	if [ -n "${MOCK_ROOT_PID:-}" ]; then kill -9 "$MOCK_ROOT_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${MOCK_AWG_PID:-}" ]; then kill -9 "$MOCK_AWG_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${MOCK_GKOS_PID:-}" ]; then kill -9 "$MOCK_GKOS_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${MOCK_DECOY_PID:-}" ]; then kill -9 "$MOCK_DECOY_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${RB31_AWG_PID:-}" ]; then kill -9 "$RB31_AWG_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${RB35_AWG_PID:-}" ]; then kill -9 "$RB35_AWG_PID" >/dev/null 2>&1 || true; fi
	rm -rf "$TROOT"
}
trap cleanup EXIT

PASS_COUNT=0
FAIL_COUNT=0

pass_case() {
	PASS_COUNT=$(( PASS_COUNT + 1 ))
	printf 'OK k09_%02d %s\n' "$1" "$2"
}

fail_case() {
	FAIL_COUNT=$(( FAIL_COUNT + 1 ))
	printf 'FAIL k09_%02d %s\n' "$1" "$2" >&2
	exit 1
}

mkdir -p \
	"$TROOT/opt-awg" \
	"$TROOT/state-awg" \
	"$TROOT/modprobe.d" \
	"$TROOT/systemd" \
	"$TROOT/quarantine" \
	"$TROOT/boot" \
	"$TROOT/lib-modules" \
	"$TROOT/gkos-sbin" \
	"$TROOT/var-lib-gkos" \
	"$TROOT/fixtures" \
	"$TROOT/secret-canary"

# Canary gkos files & secret .env canary (must remain 100% untouched across all cases!)
printf '#!/bin/sh\necho gkos-untouched\n' > "$TROOT/gkos-sbin/gkos-node"
chmod 0755 "$TROOT/gkos-sbin/gkos-node"
printf 'boot_id=gkos-live-immutable\n' > "$TROOT/var-lib-gkos/armed"
GKOS_PRE_SHA=$(sha256sum "$TROOT/gkos-sbin/gkos-node" "$TROOT/var-lib-gkos/armed")

printf 'API_KEY=canary-untouched-secret\n' > "$TROOT/secret-canary/.env"
chmod 0600 "$TROOT/secret-canary/.env"
ENV_PRE_SHA=$(sha256sum "$TROOT/secret-canary/.env")

KREL="${AWG_UNAME_R:-$(uname -r 2>/dev/null || echo 7.0.0-44-generic)}"

if [ "$MOCK_ONLY" != "1" ]; then
	if [ -z "$HOST_DISTRO_ID" ]; then
		if LC_ALL=C tr -c '[:print:]\n' '\n' < "$KO_GOOD" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null; then
			HOST_DISTRO_ID="24.04"
		else
			HOST_DISTRO_ID="26.04"
		fi
	fi

	touch "$TROOT/boot/vmlinuz-${KREL}"
	printf 'VERSION_ID="%s"\n' "$HOST_DISTRO_ID" > "$TROOT/os-release"
	printf 'boot-alpha-1111\n' > "$TROOT/boot_id"
	printf '0\n' > "$TROOT/tainted"

	/sbin/rmmod amneziawg >/dev/null 2>&1 || true

	HOST_WG=""
	for cand in \
		"$(modinfo -k "$KREL" -n wireguard 2>/dev/null || true)" \
		"/lib/modules/${KREL}/kernel/drivers/net/wireguard/wireguard.ko" \
		"/lib/modules/${KREL}/kernel/drivers/net/wireguard/wireguard.ko.zst" \
		"/lib/modules/${KREL}/kernel/drivers/net/wireguard/wireguard.ko.xz"; do
		if [ -n "$cand" ] && [ -f "$cand" ]; then
			HOST_WG="$cand"
			break
		fi
	done
	[ -n "$HOST_WG" ] || { echo "FATAL: host wireguard.ko not found for $KREL" >&2; exit 2; }

	export AWG_OPT_DIR="$TROOT/opt-awg"
	export AWG_STATE_DIR="$TROOT/state-awg"
	export AWG_MODPROBE_CONF="$TROOT/modprobe.d/amneziawg.conf"
	export AWG_SYSTEMD_UNIT="$TROOT/systemd/awg-guard.service"
	export AWG_QUARANTINE_ROOT="$TROOT/quarantine"
	export AWG_LOCK_FILE="$TROOT/awg-node.lock"
	export AWG_BOOT_ID_FILE="$TROOT/boot_id"
	export AWG_TAINTED_FILE="$TROOT/tainted"
	export AWG_OS_RELEASE_FILE="$TROOT/os-release"
	export AWG_BOOT_DIR="$TROOT/boot"
	export AWG_LIB_MODULES_DIR="$TROOT/lib-modules"
	export AWG_HOST_WG_KO="$HOST_WG"
	export AWG_SKIP_SYSTEMCTL=1
	export AWG_TEST_HOOKS=1
	export AWG_UNAME_R="$KREL"

	make_replaced_ko() {
		local src="$1" dst="$2" old_str="$3" new_str="$4"
		cp "$src" "$dst"
		if command -v python3 >/dev/null 2>&1; then
			python3 - "$dst" "$old_str" "$new_str" <<'PY'
import sys
p, old_s, new_s = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
b = bytearray(open(p, "rb").read())
idx = b.find(old_s)
assert idx >= 0, f"{old_s!r} not found"
rep = new_s + b"\x00" * (len(old_s) - len(new_s))
b[idx:idx+len(old_s)] = rep[:len(old_s)]
open(p, "wb").write(b)
PY
		else
			LC_ALL=C sed "s/${old_str}/${new_str}/g" "$src" > "$dst"
		fi
	}

	# Case 01: Reject unpatched .ko containing colliding "wg_peer" slab string + reject DKMS conflict (A145-11)
	KO_BAD_SLAB="$TROOT/fixtures/bad-slab.ko"
	make_replaced_ko "$KO_GOOD" "$KO_BAD_SLAB" "amneziawg_peer" "wg_peer"
	if "$AWG_NODE" install "$KO_BAD_SLAB" >/dev/null 2>&1; then
		fail_case 1 "unpatched wg_peer slab .ko was not rejected"
	fi
	mkdir -p "$TROOT/lib-modules/${KREL}/updates/dkms"
	touch "$TROOT/lib-modules/${KREL}/updates/dkms/amneziawg.ko.zst"
	if "$AWG_NODE" install "$KO_GOOD" >/dev/null 2>&1; then
		fail_case 1 "DKMS /lib/modules amneziawg.ko.zst conflict was not rejected"
	fi
	rm -rf "$TROOT/lib-modules/${KREL}"
	pass_case 1 "rejected unpatched wg_peer slab .ko and conflicting DKMS module"

	# Case 02: Reject wrong vermagic
	if AWG_UNAME_R="7.0.0-43-generic" "$AWG_NODE" install "$KO_GOOD" >/dev/null 2>&1; then
		fail_case 2 "mismatched vermagic accepted"
	fi
	pass_case 2 "rejected mismatched vermagic"

	# Case 03: Reject wrong distro compiler / mismatched modversions
	OTHER_OS="26.04"
	[ "$HOST_DISTRO_ID" = "26.04" ] && OTHER_OS="24.04"
	printf 'VERSION_ID="%s"\n' "$OTHER_OS" > "$TROOT/os-release-other"
	if AWG_OS_RELEASE_FILE="$TROOT/os-release-other" "$AWG_NODE" install "$KO_GOOD" >/dev/null 2>&1; then
		fail_case 3 "wrong distro compiler watermark was not rejected"
	fi
	if [ -n "$KO_OTHER_DISTRO" ] && [ -f "$KO_OTHER_DISTRO" ]; then
		if "$AWG_NODE" install "$KO_OTHER_DISTRO" >/dev/null 2>&1; then
			fail_case 3 "other-distro .ko with mismatched modversions CRCs was not rejected"
		fi
	fi
	pass_case 3 "rejected wrong distro compiler watermark and mismatched modversions"

	# Case 04: Clean install outside /lib/modules + self-binary install + units + armed load
	"$AWG_NODE" install "$KO_GOOD" >/dev/null
	[ -f "$AWG_OPT_DIR/modules/$KREL/amneziawg.ko" ] || fail_case 4 "staged .ko missing"
	[ -f "$AWG_OPT_DIR/modules/$KREL/BUILD_ID" ] || fail_case 4 "staged BUILD_ID missing"
	[ -x "$AWG_OPT_DIR/sbin/awg-node" ] || fail_case 4 "atomic self-install to AWG_SBIN_PATH missing"
	[ ! -f "/lib/modules/$KREL/extra/amneziawg.ko" ] || fail_case 4 "module leaked into /lib/modules"
	grep -Fq 'install amneziawg /bin/false' "$AWG_MODPROBE_CONF" || fail_case 4 "modprobe.d /bin/false rule missing"
	grep -Fq 'modprobe@udp_tunnel.service' "$AWG_SYSTEMD_UNIT" || fail_case 4 "Wants=modprobe@udp_tunnel.service missing"
	[ -f "$TROOT/systemd/awg-guard-watch.timer" ] || fail_case 4 "awg-guard-watch.timer missing"
	[ -f "$AWG_STATE_DIR/armed" ] || fail_case 4 "armed state missing"
	[ -d /sys/module/amneziawg ] || fail_case 4 "amneziawg.ko not loaded"
	[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "Y" ] || fail_case 4 "enabled != Y"
	"$AWG_NODE" status | grep -Fx 'build_match=yes' >/dev/null || fail_case 4 "status build_match != yes"
	pass_case 4 "installed outside /lib/modules, staged BUILD_ID, watch timer, armed, and loaded"

	# Case 05: Clean shutdown guard-stop disarms & unloads; guard-start re-arms & loads
	AWG_MOCK_SYSTEM_STATE=stopping "$AWG_NODE" guard-stop >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 5 "module still loaded after shutdown guard-stop"
	[ ! -f "$AWG_STATE_DIR/armed" ] || fail_case 5 "armed file still present after clean guard-stop"
	"$AWG_NODE" guard-start >/dev/null
	[ -d /sys/module/amneziawg ] || fail_case 5 "module not reloaded on guard-start"
	[ -f "$AWG_STATE_DIR/armed" ] || fail_case 5 "armed file missing after guard-start"
	pass_case 5 "clean shutdown guard-stop and guard-start cycle succeeded"

	# Case 06: Simulated unclean reboot (boot_id changed while armed remains) -> trips & exits 0 unloaded
	/sbin/rmmod amneziawg
	printf 'boot-beta-2222\n' > "$TROOT/boot_id"
	"$AWG_NODE" guard-start >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 6 "module loaded despite unclean reboot"
	[ -f "$AWG_STATE_DIR/tripped" ] || fail_case 6 "tripped file not created"
	[ ! -f "$AWG_STATE_DIR/armed" ] || fail_case 6 "armed file not moved to tripped"
	grep -Fq 'reason=unclean_reboot' "$AWG_STATE_DIR/tripped" || fail_case 6 "unclean_reboot reason missing"
	pass_case 6 "unclean reboot detected via boot_id, tripped guard, exited 0 unloaded"

	# Case 07: Subsequent guard-start while tripped stays unloaded & exits 0
	"$AWG_NODE" guard-start >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 7 "module loaded while tripped"
	"$AWG_NODE" status | grep -Fx 'guard_state=tripped' >/dev/null || fail_case 7 "status != tripped"
	pass_case 7 "guard-start kept module unloaded while tripped"

	# Case 08: Isolated modprobe --config check without touching real /etc/modprobe.d (HOST-13)
	if modprobe -C "$TROOT/modprobe.d" amneziawg >/dev/null 2>&1; then
		fail_case 8 "modprobe -C $TROOT/modprobe.d amneziawg unexpectedly succeeded"
	fi
	[ ! -d /sys/module/amneziawg ] || fail_case 8 "modprobe loaded amneziawg.ko despite /bin/false rule"
	pass_case 8 "isolated modprobe -C verified /bin/false rule with 0 touches to real /etc/modprobe.d"

	# Case 09: rearm quarantines tripped and reloads module
	"$AWG_NODE" rearm >/dev/null
	[ ! -f "$AWG_STATE_DIR/tripped" ] || fail_case 9 "tripped file still present after rearm"
	ls "$AWG_QUARANTINE_ROOT"/awg-tripped-*/tripped >/dev/null 2>&1 || fail_case 9 "tripped file not quarantined"
	[ -d /sys/module/amneziawg ] || fail_case 9 "module not loaded after rearm"
	pass_case 9 "rearm quarantined tripped state and loaded module"

	# Case 10: Simulated kernel upgrade (7.0.0-45-generic with no staged .ko) -> exits 0 unarmed/untripped
	AWG_MOCK_SYSTEM_STATE=stopping "$AWG_NODE" guard-stop >/dev/null
	AWG_UNAME_R="7.0.0-45-generic" "$AWG_NODE" guard-start >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 10 "module loaded for un-staged kernel"
	[ ! -f "$AWG_STATE_DIR/armed" ] || fail_case 10 "armed created for missing kernel"
	[ ! -f "$AWG_STATE_DIR/tripped" ] || fail_case 10 "tripped created for missing kernel"
	AWG_UNAME_R="7.0.0-45-generic" "$AWG_NODE" status | grep -Fx 'guard_state=no_module_for_kernel' >/dev/null || fail_case 10 "status != no_module_for_kernel"
	pass_case 10 "kernel upgrade without staged .ko exited 0 cleanly for userspace fallback"

	# Case 11: Simulated kernel oops (TAINT_DIE = 128) at guard-stop -> sets enabled=N & trips without rmmod
	"$AWG_NODE" guard-start >/dev/null
	printf '128\n' > "$TROOT/tainted"
	"$AWG_NODE" guard-stop >/dev/null
	[ -f "$AWG_STATE_DIR/tripped" ] || fail_case 11 "TAINT_DIE did not trip guard"
	grep -Fq 'reason=kernel_taint_die_at_shutdown' "$AWG_STATE_DIR/tripped" || fail_case 11 "wrong taint trip reason"
	[ -d /sys/module/amneziawg ] || fail_case 11 "rmmod should not run on tainted kernel"
	[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "N" ] || fail_case 11 "enabled not set to N on taint trip"
	printf '0\n' > "$TROOT/tainted"
	"$AWG_NODE" rearm >/dev/null
	pass_case 11 "TAINT_DIE at guard-stop set enabled=N and tripped guard without running rmmod"

	# Case 12: uninstall refuses while link exists, then quarantines everything including modprobe.d conf
	ip link add awgk09_0 type amneziawg
	if "$AWG_NODE" uninstall >/dev/null 2>&1; then
		fail_case 12 "uninstall succeeded while awgk09_0 link existed"
	fi
	ip link del awgk09_0
	"$AWG_NODE" uninstall >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 12 "module still loaded after uninstall"
	[ ! -e "$AWG_OPT_DIR" ] || fail_case 12 "opt dir still exists after uninstall"
	[ ! -e "$AWG_STATE_DIR" ] || fail_case 12 "state dir still exists after uninstall"
	[ ! -e "$AWG_MODPROBE_CONF" ] || fail_case 12 "modprobe.d conf still exists after uninstall"
	ls -d "$AWG_QUARANTINE_ROOT"/awg-uninstall-* >/dev/null 2>&1 || fail_case 12 "uninstall quarantine missing"
	pass_case 12 "uninstall refused active link and quarantined all files + modprobe.d conf cleanly"

	# Case 13 (BUG-11 Real-Sysfs Secondary Netns): Secondary netns link detected across netns blocks stop/uninstall
	"$AWG_NODE" install "$KO_GOOD" >/dev/null
	ip netns add awg_k09_ns
	ip link add awgk09_ns0 type amneziawg
	ip link set awgk09_ns0 netns awg_k09_ns
	ip -n awg_k09_ns link set awgk09_ns0 up
	"$AWG_NODE" status | grep -Fx 'awg_link_count=1' >/dev/null || fail_case 13 "status did not count secondary-netns amneziawg link"
	rc=0
	"$AWG_NODE" stop >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 2 ] || fail_case 13 "real-sysfs stop did not refuse secondary-netns link with exit 2 (got $rc)"
	rc=0
	"$AWG_NODE" uninstall >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 2 ] || fail_case 13 "real-sysfs uninstall did not refuse secondary-netns link with exit 2 (got $rc)"
	ip -n awg_k09_ns link del awgk09_ns0
	ip netns del awg_k09_ns
	"$AWG_NODE" disable >/dev/null
	[ -f "$AWG_STATE_DIR/disabled" ] || fail_case 13 "disabled marker not created"
	[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "N" ] || fail_case 13 "enabled param != N after disable"
	"$AWG_NODE" stop >/dev/null
	"$AWG_NODE" guard-start >/dev/null
	[ ! -d /sys/module/amneziawg ] || fail_case 13 "guard-start loaded module while disabled"
	"$AWG_NODE" enable >/dev/null
	[ -d /sys/module/amneziawg ] || fail_case 13 "enable did not reload module"
	[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "Y" ] || fail_case 13 "enabled param != Y after enable"
	AWG_MOCK_SYSTEM_STATE=stopping "$AWG_NODE" guard-stop >/dev/null
	pass_case 13 "real-sysfs secondary-netns link blocked stop/uninstall (exit 2) and disable/enable succeeded"
fi

# ==============================================================================
# Pure Isolated Unit / Mock Cases (Cases 14–34; zero real kernel/host mutations!)
# ==============================================================================
MROOT="$TROOT/mock"
mkdir -p "$MROOT"/{bin,opt,state,modprobe.d,systemd,quarantine,boot,lib-modules,fake-proc,fake-netns}
printf 'VERSION_ID="26.04"\n' > "$MROOT/os-release"
printf 'boot-mock-1000\n' > "$MROOT/boot_id"
printf '0\n' > "$MROOT/tainted"
touch "$MROOT/boot/vmlinuz-7.0.0-44-generic"
FAKE_KO="$MROOT/fake-amneziawg.ko"
cat > "$FAKE_KO" <<'EOF_FKO'
FAKE_ELF_MODULE
amneziawg_peer
amneziawg_allowedips_node
amneziawg_ratelimiter_entry
awg-kex-%s
awg-crypt-%s
GCC: (Ubuntu 14.2.0-4ubuntu2) 14.2.0
EOF_FKO
FAKE_WG="$MROOT/fake-wireguard.ko"
printf 'FAKE_WG_REF\n' > "$FAKE_WG"

MOCK_MODINFO="$MROOT/bin/mock-modinfo"
cat > "$MOCK_MODINFO" <<'EOF_MI'
#!/usr/bin/env bash
field=""
while [ $# -gt 0 ]; do
	case "$1" in
		-F) field="$2"; shift 2 ;;
		-k) shift 2 ;;
		*) file="$1"; shift ;;
	esac
done
case "$field" in
	name) echo "amneziawg" ;;
	version) echo "${MOCK_MI_VER:-3.1.20261113-02-amoopg.3}" ;;
	vermagic) echo "${MOCK_MI_VMAGIC:-7.0.0-44-generic SMP preempt mod_unload modversions }" ;;
	srcversion) echo "${MOCK_MI_SRCVER:-ABCD1234EF5678901234567}" ;;
	depends) echo "${MOCK_MI_DEPS:-udp_tunnel,ip6_udp_tunnel,libcurve25519}" ;;
esac
EOF_MI
chmod 0755 "$MOCK_MODINFO"

MOCK_MODPROBE="$MROOT/bin/mock-modprobe"
cat > "$MOCK_MODPROBE" <<'EOF_MP'
#!/usr/bin/env bash
if [ "${1:-}" = "--dump-modversions" ]; then
	for i in $(seq 1 20); do
		printf '0x%08x\tsym_%02d\n' "$i" "$i"
	done
	exit 0
fi
[ -n "${MOCK_MP_LOG:-}" ] && printf '%s\n' "$*" >> "$MOCK_MP_LOG"
if [ "${MOCK_MP_FAIL_ON:-}" = "${1:-}" ]; then
	exit 1
fi
exit 0
EOF_MP
chmod 0755 "$MOCK_MODPROBE"

MOCK_READELF="$MROOT/bin/mock-readelf"
cat > "$MOCK_READELF" <<'EOF_RE'
#!/usr/bin/env bash
case "${1:-}" in
	-n) echo "    Build ID: ${MOCK_RE_BID:-11223344556677889900aabbccddeeff00112233}" ;;
	-p) echo "  [     0]  GCC: (Ubuntu 14.2.0-4ubuntu2) 14.2.0" ;;
	-S) echo "  [ 1] .text PROGBITS" ;;
esac
EOF_RE
chmod 0755 "$MOCK_READELF"

run_mock_awg_node() {
	AWG_ALLOW_NONROOT_TEST=1 \
	AWG_TEST_HOOKS=1 \
	AWG_OPT_DIR="$MROOT/opt" \
	AWG_STATE_DIR="$MROOT/state" \
	AWG_MODPROBE_CONF="$MROOT/modprobe.d/amneziawg.conf" \
	AWG_SYSTEMD_UNIT="$MROOT/systemd/awg-guard.service" \
	AWG_QUARANTINE_ROOT="$MROOT/quarantine" \
	AWG_LOCK_FILE="$MROOT/awg-node.lock" \
	AWG_SYS_MODULE_DIR="$MROOT/sys-awg" \
	AWG_SYS_GKOS_DIR="$MROOT/sys-gkos" \
	AWG_BOOT_ID_FILE="$MROOT/boot_id" \
	AWG_TAINTED_FILE="$MROOT/tainted" \
	AWG_OS_RELEASE_FILE="$MROOT/os-release" \
	AWG_BOOT_DIR="$MROOT/boot" \
	AWG_LIB_MODULES_DIR="$MROOT/lib-modules" \
	AWG_PROC_DIR="$MROOT/fake-proc" \
	AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
	AWG_HOST_WG_KO="$FAKE_WG" \
	AWG_UNAME_R="7.0.0-44-generic" \
	AWG_MODINFO="$MOCK_MODINFO" \
	AWG_MODPROBE="$MOCK_MODPROBE" \
	AWG_READELF="$MOCK_READELF" \
	"$@"
}

# Case 14 (HOST-13 / BUG-07 / A145-10 / HOST-12): Isolated fake-proc + fake-sysfs awg-rollback.sh drill
RB_SYS="$MROOT/rb-sys"
mkdir -p "$RB_SYS/parameters"
printf '0\n' > "$RB_SYS/refcnt"
printf 'Y\n' > "$RB_SYS/parameters/enabled"
RB_LINK_STATE="$MROOT/rb-link-state"
printf 'amneziawg\n' > "$RB_LINK_STATE"
RB_GKOS_COUNT_FILE="$MROOT/rb-gkos-count"
printf '2\n' > "$RB_GKOS_COUNT_FILE"

# Spawn 3 harmless background sleepers: container root -> (awg worker + gkos worker), plus an outside-tree decoy!
sleep 300 >/dev/null 2>&1 </dev/null &
MOCK_ROOT_PID=$!
(
	trap 'printf "tun\n" > "'"$RB_LINK_STATE"'"; exit 0' TERM
	while :; do sleep 0.1; done
) >/dev/null 2>&1 </dev/null &
MOCK_AWG_PID=$!
sleep 300 >/dev/null 2>&1 </dev/null &
MOCK_GKOS_PID=$!
sleep 300 >/dev/null 2>&1 </dev/null &
MOCK_DECOY_PID=$!
sleep 0.2

# Build synthetic AWG_PROC_DIR tree: MOCK_ROOT_PID (100) owns MOCK_AWG_PID and MOCK_GKOS_PID; MOCK_DECOY_PID has PPid 1!
mkdir -p "$MROOT/fake-proc/${MOCK_ROOT_PID}" \
         "$MROOT/fake-proc/${MOCK_AWG_PID}" \
         "$MROOT/fake-proc/${MOCK_GKOS_PID}" \
         "$MROOT/fake-proc/${MOCK_DECOY_PID}"
printf 'PPid:\t1\n' > "$MROOT/fake-proc/${MOCK_ROOT_PID}/status"
printf 'PPid:\t%s\n' "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_AWG_PID}/status"
printf 'PPid:\t%s\n' "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_GKOS_PID}/status"
printf 'PPid:\t1\n' > "$MROOT/fake-proc/${MOCK_DECOY_PID}/status"

printf '_PG_CORE_WORKER=1\0_PG_CORE_BACKEND=amneziawg\0' > "$MROOT/fake-proc/${MOCK_AWG_PID}/environ"
# HOST-R3-03: v1.14.10 non-AWG workers carry _PG_CORE_WORKER=1 WITHOUT _PG_CORE_BACKEND=gamerkhaan!
printf '_PG_CORE_WORKER=1\0' > "$MROOT/fake-proc/${MOCK_GKOS_PID}/environ"
printf '_PG_CORE_WORKER=1\0_PG_CORE_BACKEND=amneziawg\0' > "$MROOT/fake-proc/${MOCK_DECOY_PID}/environ"

printf '%s (node) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99111 0\n' "$MOCK_AWG_PID" "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_AWG_PID}/stat"
printf '%s (node) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 88222 0\n' "$MOCK_GKOS_PID" "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_GKOS_PID}/stat"
printf '%s (decoy) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77333 0\n' "$MOCK_DECOY_PID" > "$MROOT/fake-proc/${MOCK_DECOY_PID}/stat"

MOCK_RB_IP="$MROOT/bin/mock-rb-ip"
cat > "$MOCK_RB_IP" <<EOF_RBIP
#!/usr/bin/env bash
st=\$(cat "$RB_LINK_STATE" 2>/dev/null || echo none)
if [ "\$*" = "-o link show type amneziawg" ]; then
	[ "\$st" = "amneziawg" ] && echo "11: awgrb0: <POINTOPOINT,UP> mtu 1280"
	exit 0
fi
if [ "\$*" = "-o link show type gkos" ]; then
	cnt=\$(cat "$RB_GKOS_COUNT_FILE")
	# Simulate concurrent gkos link delta (2 -> 3) to verify HOST-12 warns instead of failing exit 5!
	echo 3 > "$RB_GKOS_COUNT_FILE"
	for idx in \$(seq 1 "\$cnt"); do echo "\$idx: gkos\${idx}: <POINTOPOINT,UP>"; done
	exit 0
fi
if [ "\$*" = "-d link show dev awgrb0" ]; then
	if [ "\$st" = "tun" ]; then
		printf '12: awgrb0: <POINTOPOINT,UP>\n    link/none\n    tun type tun\n    alias gk:core1:awgrb0\n'
	fi
	exit 0
fi
exit 0
EOF_RBIP
chmod 0755 "$MOCK_RB_IP"

MOCK_RB_RMMOD="$MROOT/bin/mock-rb-rmmod"
cat > "$MOCK_RB_RMMOD" <<EOF_RBRM
#!/usr/bin/env bash
rm -rf "$RB_SYS"
exit 0
EOF_RBRM
chmod 0755 "$MOCK_RB_RMMOD"

MOCK_RB_NODE="$MROOT/bin/mock-rb-awg-node"
cat > "$MOCK_RB_NODE" <<EOF_RBN
#!/usr/bin/env bash
AWG_ALLOW_NONROOT_TEST=1 \
AWG_OPT_DIR="$MROOT/opt" \
AWG_STATE_DIR="$MROOT/rb-state" \
AWG_QUARANTINE_ROOT="$MROOT/quarantine" \
AWG_LOCK_FILE="$MROOT/rb.lock" \
AWG_SYS_MODULE_DIR="$RB_SYS" \
AWG_BOOT_ID_FILE="$MROOT/boot_id" \
AWG_TAINTED_FILE="$MROOT/tainted" \
AWG_PROC_DIR="$MROOT/fake-proc" \
AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
AWG_IP="$MOCK_RB_IP" \
AWG_NSENTER=/bin/false \
AWG_RMMOD="$MOCK_RB_RMMOD" \
AWG_SKIP_SYSTEMCTL=1 \
exec "$AWG_NODE" "\$@"
EOF_RBN
chmod 0755 "$MOCK_RB_NODE"

RB_OUT=$(AWG_ALLOW_NONROOT_TEST=1 \
	AWG_NODE_BIN="$MOCK_RB_NODE" \
	AWG_SYS_MODULE_DIR="$RB_SYS" \
	AWG_PROC_DIR="$MROOT/fake-proc" \
	AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
	AWG_CONTAINER_PID="$MOCK_ROOT_PID" \
	AWG_IP="$MOCK_RB_IP" \
	AWG_NSENTER=/bin/false \
	AWG_ROLLBACK_WAIT_SEC=5 \
	AWG_ROLLBACK_TUN_WAIT_SEC=2 \
	"$AWG_ROLLBACK")
printf '%s\n' "$RB_OUT" | grep -Fq 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded' || fail_case 14 "missing ROLLBACK_OK output"
printf '%s\n' "$RB_OUT" | grep -Fq "gkos_pid=${MOCK_GKOS_PID}" || fail_case 14 "non-AWG _PG_CORE_WORKER=1 PID not tracked in rollback output: $RB_OUT"
[ ! -d "$RB_SYS" ] || fail_case 14 "fake sysfs module not unloaded"
[ -f "$MROOT/rb-state/disabled" ] || fail_case 14 "disabled marker missing"
kill -0 "$MOCK_GKOS_PID" 2>/dev/null || fail_case 14 "gkos worker killed!"
kill -0 "$MOCK_DECOY_PID" 2>/dev/null || fail_case 14 "outside-container decoy process killed (A145-10 violation)!"

# Second invocation must be an idempotent noop=true without killing anything
RB_OUT2=$(AWG_ALLOW_NONROOT_TEST=1 \
	AWG_NODE_BIN="$MOCK_RB_NODE" \
	AWG_SYS_MODULE_DIR="$RB_SYS" \
	AWG_PROC_DIR="$MROOT/fake-proc" \
	AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
	AWG_CONTAINER_PID="$MOCK_ROOT_PID" \
	AWG_IP="$MOCK_RB_IP" \
	AWG_NSENTER=/bin/false \
	"$AWG_ROLLBACK")
printf '%s\n' "$RB_OUT2" | grep -Fq 'amneziawg_ko=unloaded noop=true' || fail_case 14 "idempotent second rollback did not report amneziawg_ko=unloaded noop=true"

# HOST-R3-08: When 0 links exist but module refcnt > 0 prevents unload, no-op path must report amneziawg_ko=loaded_disabled!
mkdir -p "$RB_SYS/parameters"
printf '1\n' > "$RB_SYS/refcnt"
printf 'Y\n' > "$RB_SYS/parameters/enabled"
printf 'none\n' > "$RB_LINK_STATE"
RB_OUT_LD=$(AWG_ALLOW_NONROOT_TEST=1 \
	AWG_NODE_BIN="$MOCK_RB_NODE" \
	AWG_SYS_MODULE_DIR="$RB_SYS" \
	AWG_PROC_DIR="$MROOT/fake-proc" \
	AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
	AWG_CONTAINER_PID="$MOCK_ROOT_PID" \
	AWG_IP="$MOCK_RB_IP" \
	AWG_NSENTER=/bin/false \
	"$AWG_ROLLBACK")
printf '%s\n' "$RB_OUT_LD" | grep -Fq 'amneziawg_ko=loaded_disabled noop=true' || fail_case 14 "no-op with pinned module did not report amneziawg_ko=loaded_disabled: $RB_OUT_LD"

# Verify exit 7 (RECONCILE_REQUIRED) when former interface does not respawn as tun with gk: alias
mkdir -p "$RB_SYS/parameters"
printf '0\n' > "$RB_SYS/refcnt"
printf 'amneziawg\n' > "$RB_LINK_STATE"
(
	trap 'printf "missing_tun\n" > "'"$RB_LINK_STATE"'"; exit 0' TERM
	while :; do sleep 0.1; done
) >/dev/null 2>&1 </dev/null &
MOCK_AWG_PID=$!
sleep 0.1
mkdir -p "$MROOT/fake-proc/${MOCK_AWG_PID}"
printf 'PPid:\t%s\n' "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_AWG_PID}/status"
printf '_PG_CORE_BACKEND=amneziawg\0' > "$MROOT/fake-proc/${MOCK_AWG_PID}/environ"
printf '%s (node) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99222 0\n' "$MOCK_AWG_PID" "$MOCK_ROOT_PID" > "$MROOT/fake-proc/${MOCK_AWG_PID}/stat"

rc=0
AWG_ALLOW_NONROOT_TEST=1 \
AWG_NODE_BIN="$MOCK_RB_NODE" \
AWG_SYS_MODULE_DIR="$RB_SYS" \
AWG_PROC_DIR="$MROOT/fake-proc" \
AWG_RUN_NETNS_DIR="$MROOT/fake-netns" \
AWG_CONTAINER_PID="$MOCK_ROOT_PID" \
AWG_IP="$MOCK_RB_IP" \
AWG_NSENTER=/bin/false \
AWG_ROLLBACK_WAIT_SEC=3 \
AWG_ROLLBACK_TUN_WAIT_SEC=1 \
	"$AWG_ROLLBACK" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 7 ] || fail_case 14 "missing tun respawn did not return exit 7 RECONCILE_REQUIRED (got $rc)"

kill -9 "$MOCK_ROOT_PID" "$MOCK_GKOS_PID" "$MOCK_DECOY_PID" >/dev/null 2>&1 || true
MOCK_ROOT_PID=""; MOCK_GKOS_PID=""; MOCK_DECOY_PID=""; MOCK_AWG_PID=""
pass_case 14 "isolated fake-proc/fake-sysfs rollback verified PID-tree scoping, gkos starttime tolerance, idempotence, and exit 7"

# Case 15: guard_install_reports_unloaded (BUG-01)
rm -rf "$MROOT/sys-awg" "$MROOT/state"/*
ERR_15=$(run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_INSMOD=/bin/false AWG_IP=/bin/true "$AWG_NODE" install "$FAKE_KO" 2>&1) && fail_case 15 "install succeeded despite failed insmod" || true
printf '%s\n' "$ERR_15" | grep -Fq 'last_event=' || fail_case 15 "install failure did not report last_event: $ERR_15"
printf '%s\n' "$ERR_15" | grep -Fq 'insmod_failed' || fail_case 15 "install failure did not report insmod_failed: $ERR_15"
pass_case 15 "guard_install_reports_unloaded"

# Case 16: guard_dep_order_fake (BUG-02)
MP_LOG="$MROOT/mp-order.log"
: > "$MP_LOG"
rm -rf "$MROOT/sys-awg" "$MROOT/state"/*
MOCK_INSMOD_OK="$MROOT/bin/mock-insmod-ok"
cat > "$MOCK_INSMOD_OK" <<EOF_IOK
#!/usr/bin/env bash
printf 'INSMOD\n' >> "$MP_LOG"
mkdir -p "$MROOT/sys-awg/parameters" "$MROOT/sys-awg/notes"
printf 'ABCD1234EF5678901234567\n' > "$MROOT/sys-awg/srcversion"
printf '11223344556677889900aabbccddeeff00112233\n' > "$MROOT/sys-awg/notes/.note.gnu.build-id"
printf 'Y\n' > "$MROOT/sys-awg/parameters/enabled"
printf '0\n' > "$MROOT/sys-awg/refcnt"
exit 0
EOF_IOK
chmod 0755 "$MOCK_INSMOD_OK"

run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 MOCK_MP_LOG="$MP_LOG" MOCK_MP_FAIL_ON=ip6_udp_tunnel AWG_INSMOD="$MOCK_INSMOD_OK" AWG_IP=/bin/true "$AWG_NODE" guard-start >/dev/null 2>&1
[ ! -f "$MROOT/state/armed" ] || fail_case 16 "guard-start wrote armed despite failed dependency"
grep -Fq 'dependency_failed dep=ip6_udp_tunnel' "$MROOT/state/last_event" || fail_case 16 "missing dependency_failed event"

: > "$MP_LOG"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 MOCK_MP_LOG="$MP_LOG" AWG_INSMOD="$MOCK_INSMOD_OK" AWG_IP=/bin/true "$AWG_NODE" guard-start >/dev/null 2>&1
EXPECTED_ORDER=$(printf 'udp_tunnel\nip6_udp_tunnel\nlibcurve25519\nINSMOD\n')
[ "$(cat "$MP_LOG")" = "$EXPECTED_ORDER" ] || fail_case 16 "dependency load order mismatch: $(cat "$MP_LOG")"
[ -f "$MROOT/state/armed" ] || fail_case 16 "armed not written after deps succeeded"
pass_case 16 "guard_dep_order_fake"

# Case 17: guard_stop_runtime_refuses (BUG-08)
MOCK_IP_1LINK="$MROOT/bin/mock-ip-1link"
cat > "$MOCK_IP_1LINK" <<'EOF_IP1'
#!/usr/bin/env bash
if [ "$*" = "-o link show type amneziawg" ]; then
	echo "7: awg_live0: <POINTOPOINT,UP>"
fi
if [ "$*" = "-o -d link show dev awg_live0" ]; then
	printf '7: awg_live0: <POINTOPOINT,UP> mtu 1420 \\    link/none \\    amneziawg addrgenmode none\n'
fi
if [ "${1:-}" = "link" ] && [ "${2:-}" = "del" ]; then
	echo "DELETED" >> "${MOCK_DEL_LOG:-/dev/null}"
fi
exit 0
EOF_IP1
chmod 0755 "$MOCK_IP_1LINK"

DEL_LOG="$MROOT/del17.log"
: > "$DEL_LOG"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=running MOCK_DEL_LOG="$DEL_LOG" AWG_IP="$MOCK_IP_1LINK" AWG_NSENTER=/bin/false AWG_RMMOD=/bin/false "$AWG_NODE" guard-stop >/dev/null 2>&1
[ ! -s "$DEL_LOG" ] || fail_case 17 "runtime guard-stop deleted active link!"
[ -d "$MROOT/sys-awg" ] || fail_case 17 "runtime guard-stop unloaded module!"
[ -f "$MROOT/state/armed" ] || fail_case 17 "runtime guard-stop removed armed!"
grep -Fq 'guard_stop_refused' "$MROOT/state/last_event" || fail_case 17 "missing guard_stop_refused event"
pass_case 17 "guard_stop_runtime_refuses"

# Case 18: guard_stop_shutdown_cleans (BUG-08)
MOCK_RMMOD_OK="$MROOT/bin/mock-rmmod-ok"
cat > "$MOCK_RMMOD_OK" <<EOF_ROK
#!/usr/bin/env bash
rm -rf "$MROOT/sys-awg"
exit 0
EOF_ROK
chmod 0755 "$MOCK_RMMOD_OK"

run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=stopping MOCK_DEL_LOG="$DEL_LOG" AWG_IP="$MOCK_IP_1LINK" AWG_NSENTER=/bin/false AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" guard-stop >/dev/null 2>&1
grep -Fq 'DELETED' "$DEL_LOG" || fail_case 18 "shutdown guard-stop did not clean residual link"
[ ! -d "$MROOT/sys-awg" ] || fail_case 18 "shutdown guard-stop did not unload module"
[ ! -f "$MROOT/state/armed" ] || fail_case 18 "shutdown guard-stop did not disarm"
pass_case 18 "guard_stop_shutdown_cleans"

# Case 19: guard_start_rejects_foreign_module (BUG-09 + A145-06)
mkdir -p "$MROOT/sys-awg/parameters" "$MROOT/sys-awg/notes"
printf 'FOREIGN9999999999999999\n' > "$MROOT/sys-awg/srcversion"
printf 'ffffffffffffffffffffffffffffffffffffffff\n' > "$MROOT/sys-awg/notes/.note.gnu.build-id"
printf 'N\n' > "$MROOT/sys-awg/parameters/enabled"
printf '0\n' > "$MROOT/sys-awg/refcnt"
rm -f "$MROOT/state/armed"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_IP=/bin/true "$AWG_NODE" guard-start >/dev/null 2>&1
[ ! -f "$MROOT/state/armed" ] || fail_case 19 "foreign module was armed!"
[ "$(tr -d '[:space:]' < "$MROOT/sys-awg/parameters/enabled")" = "N" ] || fail_case 19 "foreign module was enabled!"
grep -Fq 'foreign_module_loaded' "$MROOT/state/last_event" || fail_case 19 "missing foreign_module_loaded event"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_IP=/bin/true "$AWG_NODE" status | grep -Fx 'build_match=no' >/dev/null || fail_case 19 "status build_match != no"
rm -rf "$MROOT/sys-awg"
pass_case 19 "guard_start_rejects_foreign_module"

# Case 20: guard_rearm_inactive_unit (BUG-10 + BUG-01 no flock held across systemctl)
UNIT_STATE="$MROOT/unit-active"
printf 'inactive\n' > "$UNIT_STATE"
MOCK_SYSTEMCTL="$MROOT/bin/mock-systemctl"
cat > "$MOCK_SYSTEMCTL" <<EOF_SC
#!/usr/bin/env bash
cmd="\${1:-}"
case "\$cmd" in
	is-active)
		[ "\$(cat "$UNIT_STATE")" = "active" ]
		exit \$?
		;;
	is-system-running)
		echo "running"
		exit 0
		;;
	restart|start)
		if printf '%s\n' "\$*" | grep -Fq 'awg-guard.service'; then
			# Prove parent awg-node released flock fd 9 BEFORE calling systemctl!
			(
				exec 8>"$MROOT/awg-node.lock"
				flock -n 8 || exit 91
			) || exit 91
			AWG_ALLOW_NONROOT_TEST=1 \
			AWG_OPT_DIR="$MROOT/opt" \
			AWG_STATE_DIR="$MROOT/state" \
			AWG_MODPROBE_CONF="$MROOT/modprobe.d/amneziawg.conf" \
			AWG_SYSTEMD_UNIT="$MROOT/systemd/awg-guard.service" \
			AWG_QUARANTINE_ROOT="$MROOT/quarantine" \
			AWG_LOCK_FILE="$MROOT/awg-node.lock" \
			AWG_SYS_MODULE_DIR="$MROOT/sys-awg" \
			AWG_BOOT_ID_FILE="$MROOT/boot_id" \
			AWG_TAINTED_FILE="$MROOT/tainted" \
			AWG_OS_RELEASE_FILE="$MROOT/os-release" \
			AWG_BOOT_DIR="$MROOT/boot" \
			AWG_LIB_MODULES_DIR="$MROOT/lib-modules" \
			AWG_HOST_WG_KO="$FAKE_WG" \
			AWG_UNAME_R="7.0.0-44-generic" \
			AWG_MODINFO="$MOCK_MODINFO" \
			AWG_MODPROBE="$MOCK_MODPROBE" \
			AWG_READELF="$MOCK_READELF" \
			AWG_INSMOD="$MOCK_INSMOD_OK" \
			AWG_IP=/bin/true \
			AWG_SKIP_SYSTEMCTL=1 \
				"$AWG_NODE" guard-start
			printf 'active\n' > "$UNIT_STATE"
		fi
		exit 0
		;;
	*)
		exit 0
		;;
esac
EOF_SC
chmod 0755 "$MOCK_SYSTEMCTL"

printf 'reason=unclean_reboot\n' > "$MROOT/state/tripped"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=0 AWG_SYSTEMCTL="$MOCK_SYSTEMCTL" AWG_INSMOD="$MOCK_INSMOD_OK" AWG_IP=/bin/true "$AWG_NODE" rearm >/dev/null 2>&1
[ "$(cat "$UNIT_STATE")" = "active" ] || fail_case 20 "rearm did not activate awg-guard.service via systemctl"
[ -f "$MROOT/state/armed" ] || fail_case 20 "armed missing after systemctl rearm"
[ ! -f "$MROOT/state/tripped" ] || fail_case 20 "tripped still exists after rearm"
pass_case 20 "guard_rearm_inactive_unit"

# Case 21: guard_trip_disables_param (BUG-12)
printf 'Y\n' > "$MROOT/sys-awg/parameters/enabled"
printf '128\n' > "$MROOT/tainted"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
[ "$(tr -d '[:space:]' < "$MROOT/sys-awg/parameters/enabled")" = "N" ] || fail_case 21 "guard-watch did not set parameters/enabled=N on TAINT_DIE"
[ -f "$MROOT/state/tripped" ] || fail_case 21 "guard-watch did not write tripped marker"
printf '0\n' > "$MROOT/tainted"
pass_case 21 "guard_trip_disables_param"

# Case 22: guard_oops_attribution (BUG-13)
DMESG_A="$MROOT/dmesg-awg.log"
cat > "$DMESG_A" <<'EOF_DA'
[  120.112] BUG: kernel NULL pointer dereference, address: 0000000000000010
[  120.113] Modules linked in: amneziawg(OE) gkos(OE) wireguard udp_tunnel
[  120.114] RIP: 0010:prepare_skb_header+0x44/0x120 [amneziawg]
[  120.115] Call Trace:
[  120.116]  wg_packet_receive+0x30/0x90 [amneziawg]
EOF_DA
rm -f "$MROOT/state/tripped"
printf '128\n' > "$MROOT/tainted"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_DMESG_FILE="$DMESG_A" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
grep -Fx 'culprit=amneziawg' "$MROOT/state/tripped" >/dev/null || fail_case 22 "failed to attribute [amneziawg] oops"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_IP=/bin/true "$AWG_NODE" status | grep -Fx 'last_culprit=amneziawg' >/dev/null || fail_case 22 "status last_culprit != amneziawg"

DMESG_B="$MROOT/dmesg-gkos.log"
cat > "$DMESG_B" <<'EOF_DB'
[  130.112] BUG: unable to handle page fault
[  130.113] Modules linked in: amneziawg(OE) gkos(OE) wireguard udp_tunnel
[  130.114] RIP: 0010:gkos_rx_poll+0x20/0x90 [gkos]
EOF_DB
rm -f "$MROOT/state/tripped"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_DMESG_FILE="$DMESG_B" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
grep -Fx 'culprit=gkos' "$MROOT/state/tripped" >/dev/null || fail_case 22 "failed to attribute [gkos] oops"

DMESG_C="$MROOT/dmesg-unk.log"
cat > "$DMESG_C" <<'EOF_DC'
[  140.112] WARNING: CPU: 0 PID: 12 at fs/ext4/inode.c:123
[  140.113] Modules linked in: amneziawg(OE) gkos(OE) wireguard
[  140.114] RIP: 0010:ext4_writepages+0x10/0x80
EOF_DC
rm -f "$MROOT/state/tripped"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_DMESG_FILE="$DMESG_C" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
grep -Fx 'culprit=unknown' "$MROOT/state/tripped" >/dev/null || fail_case 22 "failed to attribute unrelated oops as unknown"

# HOST-R3-04: >100KB log with an earlier [amneziawg] BUG followed by 100KB filler and a final [gkos] BUG
# plus a trailing non-fault [amneziawg] line must NOT hit SIGPIPE and must attribute to the LAST fault (gkos)!
DMESG_LARGE="$MROOT/dmesg-large.log"
{
	printf '[   10.001] BUG: earlier fault\n'
	printf '[   10.002] RIP: 0010:prepare_skb_header+0x44/0x120 [amneziawg]\n'
	printf '[   10.003] ---[ end trace 0000000000000001 ]---\n'
	awk 'BEGIN { for (i = 0; i < 1600; i++) printf "[   50.%04d] net_ratelimit:filler_kernel_log_line_padding_0123456789abcdef0123456789\n", i }'
	printf '[  200.001] BUG: unable to handle page fault in latest oops\n'
	printf '[  200.002] Modules linked in: amneziawg(OE) gkos(OE) wireguard\n'
	printf '[  200.003] RIP: 0010:gkos_rx_poll+0x20/0x90 [gkos]\n'
	printf '[  200.004] ---[ end trace 0000000000000002 ]---\n'
	printf '[  205.000] amneziawg: routine info line mentioning [amneziawg] after end trace\n'
} > "$DMESG_LARGE"
rm -f "$MROOT/state/tripped"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_DMESG_FILE="$DMESG_LARGE" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
grep -Fx 'culprit=gkos' "$MROOT/state/tripped" >/dev/null || fail_case 22 "failed to slice >100KB log to last [gkos] fault block"
printf '0\n' > "$MROOT/tainted"
pass_case 22 "guard_oops_attribution"

# Case 23: build_refuses_dirty_tree (BUG-21)
GIT_MOD="$MROOT/git-mod"
mkdir -p "$GIT_MOD/src"
git -C "$GIT_MOD" init -q
git -C "$GIT_MOD" config user.email "test@amoopg.local"
git -C "$GIT_MOD" config user.name "Test"
printf 'int x = 1;\n' > "$GIT_MOD/src/dummy.c"
git -C "$GIT_MOD" add src/dummy.c
git -C "$GIT_MOD" commit -q -m "clean commit"
CLEAN_SHA=$(git -C "$GIT_MOD" rev-parse HEAD)

if WORK_DIR="$MROOT/bwork" MOD_SRC_DIR="$GIT_MOD" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" >/dev/null 2>&1; then
	fail_case 23 "build-awg-kmod.sh accepted missing WANT_SHA"
fi
WORK_DIR="$MROOT/bwork" MOD_SRC_DIR="$GIT_MOD" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" "$CLEAN_SHA" >/dev/null
[ "$(cat "$MROOT/bwork/out/rev-full")" = "$CLEAN_SHA" ] || fail_case 23 "rev-full mismatch"

printf 'int x = 2;\n' > "$GIT_MOD/src/dummy.c"
if WORK_DIR="$MROOT/bwork" MOD_SRC_DIR="$GIT_MOD" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" "$CLEAN_SHA" >/dev/null 2>&1; then
	fail_case 23 "build-awg-kmod.sh accepted dirty git working tree!"
fi
pass_case 23 "build_refuses_dirty_tree"

# Case 24: pack_refuses_stale_rev (BINPROV-02)
POUT="$MROOT/pout"
mkdir -p "$POUT"
git -C "$GIT_MOD" checkout -q -- src/dummy.c
TREE_SHA=$(git -C "$GIT_MOD" rev-parse "${CLEAN_SHA}:src")
printf '%s\n' "$CLEAN_SHA" > "$POUT/rev-full"
printf '%s\n' "$TREE_SHA" > "$POUT/src-tree-hash"
sleep 1
cp "$FAKE_KO" "$POUT/amneziawg-7.0.0-44-generic-26.04.ko"
cp "$FAKE_KO" "$POUT/amneziawg-7.0.0-44-generic-24.04.ko"
SHA_F=$(sha256sum "$FAKE_KO" | awk '{print $1}')
cat > "$POUT/build-manifest.txt" <<EOF_BM
commit=${CLEAN_SHA}
src_tree_hash=${TREE_SHA}
ko_2604_sha256=${SHA_F}
ko_2404_sha256=${SHA_F}
EOF_BM

GIT_REPO="$GIT_MOD" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$POUT" "$MROOT/prel" >/dev/null

# Mismatched sha256 in manifest must fail
sed 's/^ko_2604_sha256=.*/ko_2604_sha256=0000000000000000000000000000000000000000000000000000000000000000/' "$POUT/build-manifest.txt" > "$POUT/build-manifest.bad"
cp "$POUT/build-manifest.bad" "$POUT/build-manifest.txt"
if GIT_REPO="$GIT_MOD" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$POUT" "$MROOT/prel" >/dev/null 2>&1; then
	fail_case 24 "verify-and-pack accepted mismatched manifest sha256!"
fi
cat > "$POUT/build-manifest.txt" <<EOF_BM2
commit=${CLEAN_SHA}
src_tree_hash=${TREE_SHA}
ko_2604_sha256=${SHA_F}
ko_2404_sha256=${SHA_F}
EOF_BM2

# Post-dated rev-full (-nt .ko) must fail
sleep 1
touch "$POUT/rev-full"
if GIT_REPO="$GIT_MOD" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$POUT" "$MROOT/prel" >/dev/null 2>&1; then
	fail_case 24 "verify-and-pack accepted post-dated rev-full newer than .ko!"
fi
pass_case 24 "pack_refuses_stale_rev"

# Case 25: harness_refuses_without_marker (BUG-22)
rc=0
AWG_MOCK_UNIT_ONLY=0 AWG_VM_MARKER_FILE="$MROOT/no-such-throwaway-marker" bash "${BASH_SOURCE[0]}" "$FAKE_KO" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 99 ] || fail_case 25 "test-awg-guard.sh did not exit 99 when throwaway VM marker missing (got $rc)"
rc=0
AWG_VM_MARKER_FILE="$MROOT/no-such-throwaway-marker" bash "$AWG_VM_SUITE" run "$FAKE_KO" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 99 ] || fail_case 25 "vm-test-suite.sh did not exit 99 when throwaway VM marker missing (got $rc)"
pass_case 25 "harness_refuses_without_marker"

# Case 26: guard_watch_reattaches_inactive_unit (HOST-R3-01)
rm -rf "$MROOT/sys-awg" "$MROOT/state"/* "$MROOT/opt"/*
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_INSMOD="$MOCK_INSMOD_OK" AWG_IP=/bin/true "$AWG_NODE" install "$FAKE_KO" >/dev/null 2>&1
SC26_LOG="$MROOT/sc26.log"
: > "$SC26_LOG"
MOCK_SC26="$MROOT/bin/mock-sc26"
cat > "$MOCK_SC26" <<EOF_SC26
#!/usr/bin/env bash
case "\${1:-}" in
	is-active)
		exit 3
		;;
	is-system-running)
		echo "\${MOCK_SC26_STATE:-running}"
		exit 0
		;;
	--no-block)
		# Verify flock fd 9 was released BEFORE systemctl --no-block start!
		(
			exec 8>"$MROOT/awg-node.lock"
			flock -n 8 || exit 91
		) || exit 91
		printf '%s\n' "\$*" >> "$SC26_LOG"
		exit 0
		;;
	*)
		exit 0
		;;
esac
EOF_SC26
chmod 0755 "$MOCK_SC26"

# Must NOT re-attach when system is 'stopping'
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=0 MOCK_SC26_STATE=stopping AWG_SYSTEMCTL="$MOCK_SC26" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
[ ! -s "$SC26_LOG" ] || fail_case 26 "guard-watch re-attached while system was stopping!"

# Must NOT re-attach when disabled or tripped exists
touch "$MROOT/state/disabled"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=0 MOCK_SC26_STATE=running AWG_SYSTEMCTL="$MOCK_SC26" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
[ ! -s "$SC26_LOG" ] || fail_case 26 "guard-watch re-attached while disabled!"
rm -f "$MROOT/state/disabled"

touch "$MROOT/state/tripped"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=0 MOCK_SC26_STATE=running AWG_SYSTEMCTL="$MOCK_SC26" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
[ ! -s "$SC26_LOG" ] || fail_case 26 "guard-watch re-attached while tripped!"
rm -f "$MROOT/state/tripped"

# Must re-attach via 'systemctl --no-block start awg-guard.service' when armed + loaded + inactive + running
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=0 MOCK_SC26_STATE=running AWG_SYSTEMCTL="$MOCK_SC26" AWG_IP=/bin/true "$AWG_NODE" guard-watch >/dev/null 2>&1
grep -Fx -- '--no-block start awg-guard.service' "$SC26_LOG" >/dev/null || fail_case 26 "guard-watch did not invoke systemctl --no-block start awg-guard.service"
grep -Fq 'guard_watch_reattached' "$MROOT/state/last_event" || fail_case 26 "missing guard_watch_reattached event"
pass_case 26 "guard_watch_reattaches_inactive_unit"

# Case 27: guard_sha256_identity_without_readelf (HOST-R3-02)
FAKE_KO_V2="$MROOT/fake-amneziawg-v2.ko"
cp "$FAKE_KO" "$FAKE_KO_V2"
printf '# header-only rebuild with identical srcversion\n' >> "$FAKE_KO_V2"
RM27_LOG="$MROOT/rm27.log"
: > "$RM27_LOG"
MOCK_RM27="$MROOT/bin/mock-rm27"
cat > "$MOCK_RM27" <<EOF_RM27
#!/usr/bin/env bash
printf 'RMMOD\n' >> "$RM27_LOG"
rm -rf "$MROOT/sys-awg"
exit 0
EOF_RM27
chmod 0755 "$MOCK_RM27"

rm -f "$MROOT/sys-awg/notes/.note.gnu.build-id"
# Simulate staged .ko replaced on disk with FAKE_KO_V2 (same srcversion, different sha256) without readelf
cp "$FAKE_KO_V2" "$MROOT/opt/modules/7.0.0-44-generic/amneziawg.ko"
(cd "$MROOT/opt/modules/7.0.0-44-generic" && sha256sum amneziawg.ko > amneziawg.ko.sha256)
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_READELF=/nonexistent/readelf AWG_IP=/bin/true "$AWG_NODE" status | grep -Fx 'build_match=no' >/dev/null || fail_case 27 "status did not report build_match=no on armed sha256 mismatch without readelf"

# Restore staged v1 so we test full 'install FAKE_KO_V2' replacing loaded v1 (same srcversion, different sha256, no readelf)
cp "$FAKE_KO" "$MROOT/opt/modules/7.0.0-44-generic/amneziawg.ko"
(cd "$MROOT/opt/modules/7.0.0-44-generic" && sha256sum amneziawg.ko > amneziawg.ko.sha256)
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_READELF=/nonexistent/readelf AWG_RMMOD="$MOCK_RM27" AWG_INSMOD="$MOCK_INSMOD_OK" AWG_IP=/bin/true "$AWG_NODE" install "$FAKE_KO_V2" >/dev/null 2>&1
grep -Fx 'RMMOD' "$RM27_LOG" >/dev/null || fail_case 27 "install did not rmmod idle module with mismatched sha256 when readelf absent"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_READELF=/nonexistent/readelf AWG_IP=/bin/true "$AWG_NODE" status | grep -Fx 'build_match=yes' >/dev/null || fail_case 27 "status build_match != yes after install of FAKE_KO_V2"
pass_case 27 "guard_sha256_identity_without_readelf"

# Case 28: link_scan_fails_closed_on_unreadable_netns (HOST-R3-06)
# A namespace that cannot be read may hold amneziawg links: stop and runtime guard-stop refuse
# while the module is loaded, and status prints awg_link_count=unknown.
[ -d "$MROOT/sys-awg" ] || fail_case 28 "precondition: module not loaded after case 27"
printf 'unreadable netns stand-in\n' > "$MROOT/fake-netns/blocked28"
rc=0
err28=$(run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_NSENTER=/bin/false AWG_IP=/bin/true AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" stop 2>&1 >/dev/null) || rc=$?
[ "$rc" -eq 2 ] || fail_case 28 "stop did not refuse (exit 2) with an unreadable netns (got $rc)"
printf '%s\n' "$err28" | grep -Fq "fake-netns/blocked28" || fail_case 28 "stop refusal did not name the unreadable namespace"
[ -d "$MROOT/sys-awg" ] || fail_case 28 "stop unloaded the module although a netns could not be read"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=running AWG_NSENTER=/bin/false AWG_IP=/bin/true AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" guard-stop >/dev/null 2>&1
[ -d "$MROOT/sys-awg" ] || fail_case 28 "runtime guard-stop unloaded the module although a netns could not be read"
[ -f "$MROOT/state/armed" ] || fail_case 28 "runtime guard-stop disarmed although a netns could not be read"
grep -Fq 'scan_complete=0' "$MROOT/state/last_event" || fail_case 28 "guard_stop_refused event lacks scan_complete=0"
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_NSENTER=/bin/false AWG_IP=/bin/true "$AWG_NODE" status 2>/dev/null | grep -Fx 'awg_link_count=unknown' >/dev/null || fail_case 28 "status did not print awg_link_count=unknown"
# The refusal names only a namespace that no path could read: blocked28b is the same file as
# ok28b, which the mock nsenter reads, so the message names blocked28 alone (round 4 review).
MOCK_NSENTER_SEL="$MROOT/bin/mock-nsenter-sel"
cat > "$MOCK_NSENTER_SEL" <<'EOF_NSS'
#!/usr/bin/env bash
case "${1:-}" in --net=*blocked*) exit 1 ;; esac
shift
exec "$@"
EOF_NSS
chmod +x "$MOCK_NSENTER_SEL"
printf 'second path stand-in\n' > "$MROOT/fake-netns/ok28b"
ln -f "$MROOT/fake-netns/ok28b" "$MROOT/fake-netns/blocked28b"
rc=0
err28b=$(run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_NSENTER="$MOCK_NSENTER_SEL" AWG_IP=/bin/true AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" stop 2>&1 >/dev/null) || rc=$?
[ "$rc" -eq 2 ] || fail_case 28 "stop did not refuse with one unreadable netns among readable ones (got $rc)"
printf '%s\n' "$err28b" | grep -Fq "fake-netns/blocked28)" || fail_case 28 "the refusal did not name blocked28 alone"
if printf '%s\n' "$err28b" | grep -Fq "blocked28b"; then
	fail_case 28 "the refusal named a namespace that another path could read"
fi
[ -d "$MROOT/sys-awg" ] || fail_case 28 "stop unloaded the module although a netns could not be read"
rm -f "$MROOT/fake-netns/blocked28" "$MROOT/fake-netns/blocked28b" "$MROOT/fake-netns/ok28b"
pass_case 28 "link_scan_fails_closed_on_unreadable_netns"

# Case 32: stop_rescans_before_rmmod (round 4 review P3-4)
# rmmod destroys every amneziawg link in every namespace, so stop checks again just before it.
# The mock ip shows a link in the host namespace from its second host-namespace read on, which is
# that rescan; reads inside a namespace go through the mock nsenter and see no link.
[ -d "$MROOT/sys-awg" ] || fail_case 32 "precondition: module not loaded after case 28"
MOCK_IP_LATE="$MROOT/bin/mock-ip-late"
LATE_COUNT="$MROOT/late-ip-count"
rm -f "$LATE_COUNT"
cat > "$MOCK_IP_LATE" <<EOF_IPL
#!/usr/bin/env bash
[ -n "\${MOCK_IN_NS:-}" ] && exit 0
n=\$(( \$(cat "$LATE_COUNT" 2>/dev/null || echo 0) + 1 ))
printf '%d\n' "\$n" > "$LATE_COUNT"
if [ "\$n" -ge 2 ]; then
	printf '%s\n' '41: awg_late: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000'
fi
exit 0
EOF_IPL
chmod 0755 "$MOCK_IP_LATE"
MOCK_NSENTER_TAG="$MROOT/bin/mock-nsenter-tag"
cat > "$MOCK_NSENTER_TAG" <<'EOF_NST'
#!/usr/bin/env bash
shift
MOCK_IN_NS=1 exec "$@"
EOF_NST
chmod 0755 "$MOCK_NSENTER_TAG"
rc=0
err32=$(run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_NSENTER="$MOCK_NSENTER_TAG" AWG_IP="$MOCK_IP_LATE" AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" stop 2>&1 >/dev/null) || rc=$?
[ "$rc" -eq 2 ] || fail_case 32 "stop did not refuse (exit 2) when a link appeared before rmmod (got $rc)"
printf '%s\n' "$err32" | grep -Fq "refusing unload while 1 amneziawg interface(s)" || fail_case 32 "the refusal did not count the link that appeared after the first check"
[ -d "$MROOT/sys-awg" ] || fail_case 32 "stop unloaded the module over a link created after the first check"
[ "$(cat "$LATE_COUNT" 2>/dev/null)" = "2" ] || fail_case 32 "expected two host-namespace scans, saw $(cat "$LATE_COUNT" 2>/dev/null || echo none)"
rm -f "$LATE_COUNT"
pass_case 32 "stop_rescans_before_rmmod"

# Case 29: guard_stop_skips_reused_link_name (HOST-R3-06)
# The name can move to another link between the scan and the delete: shutdown guard-stop deletes
# a link only while it is still the amneziawg link with the scanned ifindex.
MOCK_IP_REUSE="$MROOT/bin/mock-ip-reuse"
cat > "$MOCK_IP_REUSE" <<'EOF_IPR'
#!/usr/bin/env bash
if [ "$*" = "-o link show type amneziawg" ]; then
	echo "7: awg_live0: <POINTOPOINT,UP>"
fi
if [ "$*" = "-o -d link show dev awg_live0" ]; then
	case "${MOCK_REUSE:-}" in
		kind) printf '7: awg_live0: <BROADCAST,NOARP> mtu 1500 \\    link/ether 02:00:00:00:00:07 brd ff:ff:ff:ff:ff:ff \\    dummy addrgenmode eui64\n' ;;
		index) printf '9: awg_live0: <POINTOPOINT,UP> mtu 1420 \\    link/none \\    amneziawg addrgenmode none\n' ;;
	esac
fi
if [ "${1:-}" = "link" ] && [ "${2:-}" = "del" ]; then
	echo "DELETED" >> "${MOCK_DEL_LOG:-/dev/null}"
fi
exit 0
EOF_IPR
chmod 0755 "$MOCK_IP_REUSE"
DEL_LOG29="$MROOT/del29.log"
for reuse in kind index; do
	: > "$DEL_LOG29"
	mkdir -p "$MROOT/sys-awg/parameters"
	printf '0\n' > "$MROOT/sys-awg/refcnt"
	run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=stopping MOCK_REUSE="$reuse" MOCK_DEL_LOG="$DEL_LOG29" AWG_IP="$MOCK_IP_REUSE" AWG_NSENTER=/bin/false AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" guard-stop >/dev/null 2>&1
	[ ! -s "$DEL_LOG29" ] || fail_case 29 "shutdown guard-stop deleted a link whose ${reuse} no longer matched the scan"
	[ ! -d "$MROOT/sys-awg" ] || fail_case 29 "shutdown guard-stop did not unload after skipping the reused name (${reuse})"
done
pass_case 29 "guard_stop_skips_reused_link_name"

# Case 30: mock_system_state_needs_test_hooks (HOST-R3-06)
# Production runs never read AWG_MOCK_SYSTEM_STATE: without AWG_TEST_HOOKS=1 guard-stop sees a
# running system and refuses while a link exists.
DEL_LOG30="$MROOT/del30.log"
: > "$DEL_LOG30"
mkdir -p "$MROOT/sys-awg/parameters"
printf '0\n' > "$MROOT/sys-awg/refcnt"
run_mock_awg_node env AWG_TEST_HOOKS=0 AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=stopping MOCK_DEL_LOG="$DEL_LOG30" AWG_IP="$MOCK_IP_1LINK" AWG_NSENTER=/bin/false AWG_RMMOD="$MOCK_RMMOD_OK" "$AWG_NODE" guard-stop >/dev/null 2>&1
[ ! -s "$DEL_LOG30" ] || fail_case 30 "guard-stop read AWG_MOCK_SYSTEM_STATE without AWG_TEST_HOOKS=1 and deleted a link"
[ -d "$MROOT/sys-awg" ] || fail_case 30 "guard-stop read AWG_MOCK_SYSTEM_STATE without AWG_TEST_HOOKS=1 and unloaded"
grep -Fq 'guard_stop_refused state=running' "$MROOT/state/last_event" || fail_case 30 "missing guard_stop_refused state=running event"
rm -rf "$MROOT/sys-awg"
pass_case 30 "mock_system_state_needs_test_hooks"

# Case 31: rollback_fails_closed_before_any_change (HOST-R3-06, H7)
# awg-rollback.sh stops before 'awg-node disable' and before any SIGTERM when gkos links exist but
# no non-AmneziaWG worker was found (exit 6), or when a namespace cannot be read (exit 8).
RB31="$MROOT/rb31"
mkdir -p "$RB31/proc/500" "$RB31/netns" "$RB31/sys/parameters"
printf 'PPid:\t1\n' > "$RB31/proc/500/status"
printf '0\n' > "$RB31/sys/refcnt"
printf 'Y\n' > "$RB31/sys/parameters/enabled"
sleep 300 >/dev/null 2>&1 </dev/null &
RB31_AWG_PID=$!
mkdir -p "$RB31/proc/${RB31_AWG_PID}"
printf 'PPid:\t500\n' > "$RB31/proc/${RB31_AWG_PID}/status"
printf '_PG_CORE_WORKER=1\0_PG_CORE_BACKEND=amneziawg\0' > "$RB31/proc/${RB31_AWG_PID}/environ"
printf '%s (node) S 500 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55111 0\n' "$RB31_AWG_PID" > "$RB31/proc/${RB31_AWG_PID}/stat"
MOCK_RB31_IP="$MROOT/bin/mock-rb31-ip"
cat > "$MOCK_RB31_IP" <<'EOF_RB31IP'
#!/usr/bin/env bash
case "$*" in
	"-o link show type amneziawg")
		echo "21: awgrb31: <POINTOPOINT,UP>"
		;;
	"-o link show type gkos")
		echo "31: gk31a: <POINTOPOINT,UP>"
		echo "32: gk31b: <POINTOPOINT,UP>"
		;;
esac
exit 0
EOF_RB31IP
chmod 0755 "$MOCK_RB31_IP"
RB31_MARK="$MROOT/rb31-node-called"
MOCK_RB31_NODE="$MROOT/bin/mock-rb31-node"
cat > "$MOCK_RB31_NODE" <<EOF_RB31N
#!/usr/bin/env bash
touch "$RB31_MARK"
exit 0
EOF_RB31N
chmod 0755 "$MOCK_RB31_NODE"
run_rb31() {
	env AWG_ALLOW_NONROOT_TEST=1 AWG_NODE_BIN="$MOCK_RB31_NODE" AWG_SYS_MODULE_DIR="$RB31/sys" \
		AWG_PROC_DIR="$RB31/proc" AWG_RUN_NETNS_DIR="$RB31/netns" AWG_CONTAINER_PID=500 \
		AWG_IP="$MOCK_RB31_IP" AWG_NSENTER=/bin/false AWG_ROLLBACK_WAIT_SEC=1 AWG_ROLLBACK_TUN_WAIT_SEC=1 \
		"$@" bash "$AWG_ROLLBACK"
}
rb31_alive() {
	local st
	st=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null || true)
	case "$st" in
		S|R|D) return 0 ;;
	esac
	return 1
}
rc=0
run_rb31 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 6 ] || fail_case 31 "rollback did not stop (exit 6) with gkos links and no non-AmneziaWG worker found (got $rc)"
[ ! -e "$RB31_MARK" ] || fail_case 31 "rollback ran 'awg-node disable' before refusing"
rb31_alive "$RB31_AWG_PID" || fail_case 31 "rollback signalled the AmneziaWG worker before refusing"
printf 'unreadable netns stand-in\n' > "$RB31/netns/blocked31"
rc=0
err31=$(run_rb31 AWG_ROLLBACK_SKIP_GKOS_CHECK=1 2>&1 >/dev/null) || rc=$?
[ "$rc" -eq 8 ] || fail_case 31 "rollback did not stop (exit 8) with an unreadable netns (got $rc)"
printf '%s\n' "$err31" | grep -Fq "netns/blocked31" || fail_case 31 "rollback stop did not name the unreadable namespace"
[ ! -e "$RB31_MARK" ] || fail_case 31 "rollback ran 'awg-node disable' with an incomplete link scan"
rm -f "$RB31/netns/blocked31"
rc=0
run_rb31 AWG_ROLLBACK_SKIP_GKOS_CHECK=1 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || fail_case 31 "rollback with AWG_ROLLBACK_SKIP_GKOS_CHECK=1 did not reach the drain wait (got $rc)"
[ -e "$RB31_MARK" ] || fail_case 31 "rollback with AWG_ROLLBACK_SKIP_GKOS_CHECK=1 did not run 'awg-node disable'"
kill -9 "$RB31_AWG_PID" >/dev/null 2>&1 || true
RB31_AWG_PID=""
pass_case 31 "rollback_fails_closed_before_any_change"

# Case 33: guard_identity_rejects_armed_record_without_sha256 (REQA-P3-02, H6)
# An armed record for the current boot that carries no sha256 value cannot prove which binary is
# loaded: the loaded-identity check fails and status prints build_match=no. The control, the same
# setup with the sha256 of the staged .ko in the record, prints build_match=yes. No readelf: only
# the srcversion and the armed sha256 can tell the builds apart.
KREL33="7.0.0-44-generic"
KO33_DIR="$MROOT/opt/modules/${KREL33}"
mkdir -p "$KO33_DIR" "$MROOT/state" "$MROOT/sys-awg/parameters"
cp "$FAKE_KO" "$KO33_DIR/amneziawg.ko"
KO33_SHA=$(sha256sum "$KO33_DIR/amneziawg.ko" | awk '{print $1}')
printf '%s  amneziawg.ko\n' "$KO33_SHA" > "$KO33_DIR/amneziawg.ko.sha256"
printf 'Y\n' > "$MROOT/sys-awg/parameters/enabled"
printf '0\n' > "$MROOT/sys-awg/refcnt"
printf 'ABCD1234EF5678901234567\n' > "$MROOT/sys-awg/srcversion"
rm -rf "$MROOT/sys-awg/notes"
BOOT33=$(tr -d '[:space:]' < "$MROOT/boot_id")
status_case33() {
	run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_READELF=/nonexistent/readelf AWG_IP=/bin/true "$AWG_NODE" status 2>/dev/null
}
arm_case33() {
	# $1 is the sha256 line of the armed record; "none" writes no such line.
	{
		printf 'boot_id=%s\nkernel=%s\nversion=3.1.20261113-02-amoopg.3\n' "$BOOT33" "$KREL33"
		[ "$1" = "none" ] || printf '%s\n' "$1"
		printf 'srcversion=ABCD1234EF5678901234567\nbuild_id=none\narmed_at=2026-01-01T00:00:00Z\n'
	} > "$MROOT/state/armed"
}
arm_case33 "sha256=${KO33_SHA}"
status_case33 | grep -Fx 'build_match=yes' >/dev/null || fail_case 33 "control: status did not report build_match=yes for an armed record with the staged sha256"
arm_case33 "sha256="
status_case33 | grep -Fx 'build_match=no' >/dev/null || fail_case 33 "status did not report build_match=no for an armed record with an empty sha256= value"
arm_case33 none
status_case33 | grep -Fx 'build_match=no' >/dev/null || fail_case 33 "status did not report build_match=no for an armed record without a sha256 line"
arm_case33 "sha256=${KO33_SHA}"
status_case33 | grep -Fx 'build_match=yes' >/dev/null || fail_case 33 "control: status did not return to build_match=yes once the staged sha256 was back in the record"
rm -rf "$MROOT/sys-awg"
rm -f "$MROOT/state/armed"
pass_case 33 "guard_identity_rejects_armed_record_without_sha256"

# Case 34: guard_stop_rescans_before_each_rmmod_attempt (REQA-P3-02, HOST-R3-06)
# Outside shutdown guard-stop scans every namespace before EVERY rmmod attempt, not only once at
# the start. The mock ip shows no link until the first rmmod call has been made; that first rmmod
# fails and leaves the module loaded, so the link first shows in the rescan before attempt 2.
# Guard-stop must then not call rmmod again, keep the module loaded and armed, and record the
# refusal with the attempt number. A second rmmod call would unload the module (mock) and disarm.
RM34_COUNT="$MROOT/rm34-count"
RM34_LOG="$MROOT/rm34.log"
rm -f "$RM34_COUNT" "$MROOT/state/last_event"
: > "$RM34_LOG"
MOCK_IP_34="$MROOT/bin/mock-ip-34"
cat > "$MOCK_IP_34" <<'EOF_IP34'
#!/usr/bin/env bash
# A read inside a namespace (through the mock nsenter) never sees a link.
[ -n "${MOCK_IN_NS:-}" ] && exit 0
# Host namespace: no link until the first rmmod attempt has been made.
if [ "$*" = "-o link show type amneziawg" ] && [ -s "${MOCK_RM34_COUNT:-/nonexistent}" ]; then
	printf '%s\n' '51: awg_late34: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000'
fi
exit 0
EOF_IP34
chmod 0755 "$MOCK_IP_34"
MOCK_NSENTER_34="$MROOT/bin/mock-nsenter-34"
cat > "$MOCK_NSENTER_34" <<'EOF_NS34'
#!/usr/bin/env bash
shift
MOCK_IN_NS=1 exec "$@"
EOF_NS34
chmod 0755 "$MOCK_NSENTER_34"
MOCK_RMMOD_34="$MROOT/bin/mock-rmmod-34"
cat > "$MOCK_RMMOD_34" <<'EOF_RM34'
#!/usr/bin/env bash
n=$(( $(cat "$MOCK_RM34_COUNT" 2>/dev/null || echo 0) + 1 ))
printf '%d\n' "$n" > "$MOCK_RM34_COUNT"
printf 'RMMOD %d\n' "$n" >> "$MOCK_RM34_LOG"
# The first call fails and the module stays loaded; any later call would unload it.
if [ "$n" -eq 1 ]; then exit 1; fi
rm -rf "$MOCK_RM34_SYS"
exit 0
EOF_RM34
chmod 0755 "$MOCK_RMMOD_34"
mkdir -p "$MROOT/sys-awg/parameters" "$MROOT/state"
printf 'Y\n' > "$MROOT/sys-awg/parameters/enabled"
printf '0\n' > "$MROOT/sys-awg/refcnt"
printf '0\n' > "$MROOT/tainted"
printf 'boot_id=%s\nkernel=7.0.0-44-generic\nversion=3.1.20261113-02-amoopg.3\nsha256=%s\n' "$(tr -d '[:space:]' < "$MROOT/boot_id")" "$(sha256sum "$FAKE_KO" | awk '{print $1}')" > "$MROOT/state/armed"
rc=0
run_mock_awg_node env AWG_SKIP_SYSTEMCTL=1 AWG_MOCK_SYSTEM_STATE=running MOCK_RM34_COUNT="$RM34_COUNT" MOCK_RM34_LOG="$RM34_LOG" MOCK_RM34_SYS="$MROOT/sys-awg" AWG_IP="$MOCK_IP_34" AWG_NSENTER="$MOCK_NSENTER_34" AWG_RMMOD="$MOCK_RMMOD_34" "$AWG_NODE" guard-stop >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 0 ] || fail_case 34 "guard-stop did not return 0 when the rescan before attempt 2 found a link (got $rc)"
[ "$(wc -l < "$RM34_LOG" | tr -d '[:space:]')" = "1" ] || fail_case 34 "rmmod was called $(wc -l < "$RM34_LOG" | tr -d '[:space:]') times, expected exactly once"
[ -d "$MROOT/sys-awg" ] || fail_case 34 "guard-stop unloaded the module over a link that appeared after the first rmmod attempt"
[ -f "$MROOT/state/armed" ] || fail_case 34 "guard-stop disarmed over a link that appeared after the first rmmod attempt"
grep -Fq 'guard_stop_refused state=running rescan_attempt=2 scan_complete=1' "$MROOT/state/last_event" || fail_case 34 "last_event lacks 'guard_stop_refused state=running rescan_attempt=2 scan_complete=1'"
rm -rf "$MROOT/sys-awg"
rm -f "$MROOT/state/armed" "$RM34_COUNT"
pass_case 34 "guard_stop_rescans_before_each_rmmod_attempt"

# Case 35: rollback_ignores_awg_worker_descendants (non-AWG worker check, exit 6)
# The AmneziaWG worker's own children (hev-socks5-tunnel: _PG_CORE_WORKER=1, no _PG_CORE_BACKEND) come
# back with new PIDs when the rollback restarts that worker. They are not non-AmneziaWG workers and must
# not trip the exit-6 check; a real non-AmneziaWG worker (and its children) still must.
RB35="$MROOT/rb35"
mkdir -p "$RB35/bin"
fake35() {
	# <pid> <ppid> <comm> <environ format> <starttime>
	mkdir -p "$RB35/proc/$1"
	printf 'PPid:\t%s\n' "$2" > "$RB35/proc/$1/status"
	# shellcheck disable=SC2059
	printf "$4" > "$RB35/proc/$1/environ"
	printf '%s (%s) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %s 0\n' "$1" "$3" "$2" "$5" > "$RB35/proc/$1/stat"
}
cat > "$RB35/bin/ip" <<EOF_RB35IP
#!/usr/bin/env bash
st=\$(cat "$RB35/link-state" 2>/dev/null || true)
case "\$*" in
	"-o link show type amneziawg")
		[ "\$st" = amneziawg ] && echo "21: awgrb35: <POINTOPOINT,UP>"
		;;
	"-d link show dev awgrb35")
		if [ "\$st" = tun ]; then
			[ ! -f "$RB35/on-exit" ] || echo tun_check >> "$RB35/order.log"
			echo "21: awgrb35: <POINTOPOINT,UP> mtu 1420"
			echo "    link/none  promiscuity 0"
			echo "    tun type tun pi off alias gk:awgrb35"
		fi
		;;
esac
exit 0
EOF_RB35IP
cat > "$RB35/bin/node" <<EOF_RB35N
#!/usr/bin/env bash
if [ "\${1:-}" = stop ]; then
	rm -rf "$RB35/sys"
	# Case 36: a worker child that shows up after the first signature is gone again (status and
	# environ left, no stat) when the second signature reads it.
	if [ -s "$RB35/plant-vanished" ]; then
		v=\$(cat "$RB35/plant-vanished")
		mkdir -p "$RB35/proc/\$v"
		printf 'PPid:\t700\n' > "$RB35/proc/\$v/status"
		printf '_PG_CORE_WORKER=1\0' > "$RB35/proc/\$v/environ"
	fi
	# Case 37: a child of the terminated AmneziaWG worker outlives it and is reparented to the root.
	if [ -s "$RB35/plant-orphan" ]; then
		o=\$(cat "$RB35/plant-orphan")
		printf 'PPid:\t500\n' > "$RB35/proc/\$o/status"
	fi
fi
exit 0
EOF_RB35N
chmod 0755 "$RB35/bin/ip" "$RB35/bin/node"
# run_rb35 <pids that come back with new PIDs when the AmneziaWG worker is terminated>
run_rb35() {
	local renamed="$1"
	rm -rf "$RB35/proc" "$RB35/sys" "$RB35/netns"
	mkdir -p "$RB35/proc" "$RB35/netns" "$RB35/sys/parameters"
	printf '0\n' > "$RB35/sys/refcnt"
	printf 'Y\n' > "$RB35/sys/parameters/enabled"
	printf 'amneziawg\n' > "$RB35/link-state"
	fake35 500 1 node '' 1000
	# A process that exits between the glob and the read leaves a status path that no longer opens.
	# It must not cut the pid:ppid map short (awk aborts on an input file it cannot open); 4999 sorts
	# before the container root 500 in glob order.
	mkdir -p "$RB35/proc/4999"
	ln -s "$RB35/gone-4999" "$RB35/proc/4999/status"
	(
		trap 'for c in '"$renamed"'; do mv "'"$RB35"'/proc/$c" "'"$RB35"'/proc/$((c + 1000))"; done; printf "tun\n" > "'"$RB35"'/link-state"; [ ! -f "'"$RB35"'/on-exit" ] || . "'"$RB35"'/on-exit"; exit 0' TERM
		while :; do sleep 0.1; done
	) >/dev/null 2>&1 </dev/null &
	RB35_AWG_PID=$!
	sleep 0.2
	fake35 "$RB35_AWG_PID" 500 main '_PG_CORE_WORKER=1\0_PG_CORE_BACKEND=amneziawg\0' 1100
	local c
	for c in 61001 61002 61003; do
		fake35 "$c" "$RB35_AWG_PID" hev-socks5-tunnel '_PG_CORE_WORKER=1\0' 1200
	done
	fake35 700 500 main '_PG_CORE_WORKER=1\0' 1300
	for c in 701 702; do
		fake35 "$c" 700 hev-socks5-tunnel '_PG_CORE_WORKER=1\0' 1400
	done
	env AWG_ALLOW_NONROOT_TEST=1 AWG_NODE_BIN="$RB35/bin/node" AWG_SYS_MODULE_DIR="$RB35/sys" \
		AWG_PROC_DIR="$RB35/proc" AWG_RUN_NETNS_DIR="$RB35/netns" AWG_CONTAINER_PID=500 \
		AWG_IP="$RB35/bin/ip" AWG_NSENTER=/bin/false AWG_ROLLBACK_WAIT_SEC=3 AWG_ROLLBACK_TUN_WAIT_SEC=1 \
		bash "$AWG_ROLLBACK"
	local rc=$?
	kill -9 "$RB35_AWG_PID" >/dev/null 2>&1 || true
	RB35_AWG_PID=""
	return "$rc"
}
rc=0
out35=$(run_rb35 '61001 61002 61003' 2>&1) || rc=$?
[ "$rc" -eq 0 ] || fail_case 35 "rollback exited $rc when only the AmneziaWG worker's children came back with new PIDs: $out35"
printf '%s\n' "$out35" | grep -Fq 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded' || fail_case 35 "no ROLLBACK_OK after the AmneziaWG worker's children were replaced: $out35"
printf '%s\n' "$out35" | grep -Fq 'gkos_pid=700,701,702' || fail_case 35 "the real non-AmneziaWG worker and its children are not all in the signature: $out35"
rc=0
out35=$(run_rb35 '701 702' 2>&1) || rc=$?
[ "$rc" -eq 6 ] || fail_case 35 "rollback did not exit 6 when a non-AmneziaWG worker's children were replaced (got $rc)"
printf '%s\n' "$out35" | grep -Fq 'FATAL: non-AWG worker process changed' || fail_case 35 "no FATAL for a replaced non-AmneziaWG worker child: $out35"
pass_case 35 "rollback_ignores_awg_worker_descendants"

# Case 36: rollback_skips_vanished_worker_children (non-AWG worker check, exit 6)
# A worker child that exits while the second signature is taken was listed with start time 0 and
# tripped exit 6 (seen live as "<pid>:0"). A process that is gone is not a changed worker.
printf '7001\n' > "$RB35/plant-vanished"
rc=0
out36=$(run_rb35 '61001 61002 61003' 2>&1) || rc=$?
rm -f "$RB35/plant-vanished"
[ "$rc" -eq 0 ] || fail_case 36 "rollback exited $rc when a worker child vanished during the second signature: $out36"
printf '%s\n' "$out36" | grep -Fq 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded' || fail_case 36 "no ROLLBACK_OK after a worker child vanished: $out36"
printf '%s\n' "$out36" | grep -Eq 'gkos_pid=700,701,702([^,0-9]|$)' || fail_case 36 "the vanished child is still listed as a worker: $out36"
pass_case 36 "rollback_skips_vanished_worker_children"

# Case 37: rollback_ignores_orphaned_awg_children (non-AWG worker check, exit 6)
# A child of the terminated AmneziaWG worker can outlive it for a moment and be reparented to the
# container root. It was in the AmneziaWG worker's tree at SIGTERM (same PID and start time), so it is
# not a non-AmneziaWG worker.
printf '61001\n' > "$RB35/plant-orphan"
rc=0
out37=$(run_rb35 '61002 61003' 2>&1) || rc=$?
rm -f "$RB35/plant-orphan"
[ "$rc" -eq 0 ] || fail_case 37 "rollback exited $rc when an AmneziaWG worker child outlived the worker: $out37"
printf '%s\n' "$out37" | grep -Fq 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded' || fail_case 37 "no ROLLBACK_OK after an AmneziaWG worker child outlived the worker: $out37"
printf '%s\n' "$out37" | grep -Eq 'gkos_pid=700,701,702([^,0-9]|$)' || fail_case 37 "the orphaned AmneziaWG child is listed as a worker: $out37"
pass_case 37 "rollback_ignores_orphaned_awg_children"

# Case 38: rollback_checks_after_awg_worker_exit (non-AWG worker check timing)
# The AmneziaWG worker closes its userspace interfaces after its kernel link is gone, so it can still be
# running after the module is unloaded. The checks wait until it has exited; the wait is bounded by
# AWG_ROLLBACK_WAIT_SEC and ends with a warning.
printf 'sleep 1; echo worker_exit >> "%s/order.log"\n' "$RB35" > "$RB35/on-exit"
rm -f "$RB35/order.log"
rc=0
out38=$(run_rb35 '61001 61002 61003' 2>&1) || rc=$?
[ "$rc" -eq 0 ] || fail_case 38 "rollback exited $rc with a slow AmneziaWG worker exit: $out38"
[ "$(head -n 1 "$RB35/order.log" 2>/dev/null)" = worker_exit ] || fail_case 38 "the checks ran before the terminated AmneziaWG worker exited: $(tr '\n' ' ' 2>/dev/null < "$RB35/order.log")"
if printf '%s\n' "$out38" | grep -Fq 'still exiting'; then
	fail_case 38 "warned about an AmneziaWG worker that exited within the wait: $out38"
fi
printf 'sleep 6\n' > "$RB35/on-exit"
rc=0
out38=$(run_rb35 '61001 61002 61003' 2>&1) || rc=$?
rm -f "$RB35/on-exit" "$RB35/order.log"
[ "$rc" -eq 0 ] || fail_case 38 "rollback exited $rc when the AmneziaWG worker did not exit within the wait: $out38"
printf '%s\n' "$out38" | grep -Fq 'still exiting' || fail_case 38 "no warning when the AmneziaWG worker did not exit within the wait: $out38"
pass_case 38 "rollback_checks_after_awg_worker_exit"

# Case 39: single_distro_build_and_pack_target_distros (7.0.0-48-generic Ubuntu 26.04 single-distro pack + EXPECT_SRCVERSION)
C39_WORK="$MROOT/c39work"
C39_OUT="$C39_WORK/out"
C39_GIT="$MROOT/c39git"
rm -rf "$C39_WORK" "$C39_GIT"
mkdir -p "$C39_GIT/src"
git -C "$C39_GIT" init -q
git -C "$C39_GIT" config user.email "test@amoopg.local"
git -C "$C39_GIT" config user.name "Test"
printf 'int y = 1;\n' > "$C39_GIT/src/dummy.c"
git -C "$C39_GIT" add src/dummy.c
git -C "$C39_GIT" commit -q -m "c39 clean commit"
C39_SHA=$(git -C "$C39_GIT" rev-parse HEAD)
C39_TREE=$(git -C "$C39_GIT" rev-parse "${C39_SHA}:src")

if WORK_DIR="$C39_WORK" MOD_SRC_DIR="$C39_GIT" TARGET_DISTROS="bogus" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" "$C39_SHA" >/dev/null 2>&1; then
	fail_case 39 "build-awg-kmod.sh accepted unsupported TARGET_DISTROS=bogus"
fi
if WORK_DIR="$C39_WORK" MOD_SRC_DIR="$C39_GIT" TARGET_DISTROS="" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" "$C39_SHA" >/dev/null 2>&1; then
	fail_case 39 "build-awg-kmod.sh accepted empty TARGET_DISTROS"
fi
out39_b=$(WORK_DIR="$C39_WORK" MOD_SRC_DIR="$C39_GIT" KREL="7.0.0-48-generic" TARGET_DISTROS="26.04" AWG_BUILD_PREFLIGHT_ONLY=1 "$AWG_BUILD" "$C39_SHA" 2>&1) || fail_case 39 "single-distro preflight failed: $out39_b"
printf '%s\n' "$out39_b" | grep -Fq 'krel=7.0.0-48-generic distros=26.04' || fail_case 39 "unexpected preflight output: $out39_b"

# Single-distro 26.04 provenance verification (no 24.04 .ko present) + EXPECT_SRCVERSION gate
printf 'fake-ko-48-2604\n' > "$C39_OUT/amneziawg-7.0.0-48-generic-26.04.ko"
C39_KO_SHA=$(sha256sum "$C39_OUT/amneziawg-7.0.0-48-generic-26.04.ko" | awk '{print $1}')
cat > "$C39_OUT/build-manifest.txt" <<EOF_C39
commit=${C39_SHA}
src_tree_hash=${C39_TREE}
version=3.1.20261113-02-amoopg.3
kernel=7.0.0-48-generic
target_distros=26.04
ko_2604_sha256=${C39_KO_SHA}
ko_2604_srcversion=ABCD1234EF5678901234567
EOF_C39
out39_p=$(GIT_REPO="$C39_GIT" KREL="7.0.0-48-generic" TARGET_DISTROS="26.04" EXPECT_SRCVERSION="ABCD1234EF5678901234567" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$C39_OUT" "$C39_WORK/rel" 2>&1) || fail_case 39 "single-distro pack provenance failed: $out39_p"
printf '%s\n' "$out39_p" | grep -Fq 'PROVENANCE_OK' || fail_case 39 "missing PROVENANCE_OK: $out39_p"
if GIT_REPO="$C39_GIT" KREL="7.0.0-48-generic" TARGET_DISTROS="26.04" EXPECT_SRCVERSION="WRONGSRCVER" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$C39_OUT" "$C39_WORK/rel" >/dev/null 2>&1; then
	fail_case 39 "verify-and-pack accepted mismatched EXPECT_SRCVERSION"
fi
if GIT_REPO="$C39_GIT" KREL="7.0.0-48-generic" TARGET_DISTROS="bogus" AWG_MODINFO="$MOCK_MODINFO" AWG_PACK_PROVENANCE_ONLY=1 "$AWG_PACK" "$C39_OUT" "$C39_WORK/rel" >/dev/null 2>&1; then
	fail_case 39 "verify-and-pack accepted unsupported TARGET_DISTROS=bogus"
fi
pass_case 39 "single_distro_build_and_pack_target_distros"

GKOS_POST_SHA=$(sha256sum "$TROOT/gkos-sbin/gkos-node" "$TROOT/var-lib-gkos/armed")
[ "$GKOS_PRE_SHA" = "$GKOS_POST_SHA" ] || fail_case 27 "gkos canary files changed!"
ENV_POST_SHA=$(sha256sum "$TROOT/secret-canary/.env")
[ "$ENV_PRE_SHA" = "$ENV_POST_SHA" ] || fail_case 27 ".env canary content changed!"

printf 'K09_SUMMARY PASS=%d FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[ "$FAIL_COUNT" -eq 0 ]
