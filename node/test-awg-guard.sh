#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# K09 Automated 14-Case Host Crash-Guard & Zero-gkos-Impact Rollback Suite
# Runs inside an isolated root test environment (QEMU VM or container/netns).
# Verifies awg-node (cases 1-13) and awg-rollback.sh (case 14) with 0 gkos touches.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AWG_NODE="${AWG_NODE:-${SCRIPT_DIR}/awg-node}"
AWG_ROLLBACK="${AWG_ROLLBACK:-${SCRIPT_DIR}/awg-rollback.sh}"
KO_GOOD="${1:-${KO_GOOD:-}}"
KO_OTHER_DISTRO="${2:-${KO_OTHER_DISTRO:-}}"
HOST_DISTRO_ID="${HOST_DISTRO_ID:-}"

if [ "$(id -u)" -ne 0 ]; then
	echo "test-awg-guard.sh: must run as root" >&2
	exit 1
fi

if [ -z "$KO_GOOD" ] || [ ! -f "$KO_GOOD" ]; then
	echo "usage: test-awg-guard.sh <KO_FOR_RUNNING_KERNEL> [KO_OTHER_DISTRO]" >&2
	exit 2
fi

KREL=$(uname -r)
if [ -z "$HOST_DISTRO_ID" ]; then
	if LC_ALL=C tr -c '[:print:]\n' '\n' < "$KO_GOOD" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null; then
		HOST_DISTRO_ID="24.04"
	else
		HOST_DISTRO_ID="26.04"
	fi
fi

TROOT=$(mktemp -d /tmp/awg-guard-k09.XXXXXX)
cleanup() {
	ip netns del awg_k09_ns >/dev/null 2>&1 || true
	ip link del awgk09_0 >/dev/null 2>&1 || true
	ip link del awgrb0 >/dev/null 2>&1 || true
	if [ -n "${MOCK_GKOS_PID:-}" ]; then kill -9 "$MOCK_GKOS_PID" >/dev/null 2>&1 || true; fi
	if [ -n "${MOCK_AWG_PID:-}" ]; then kill -9 "$MOCK_AWG_PID" >/dev/null 2>&1 || true; fi
	/sbin/rmmod amneziawg >/dev/null 2>&1 || true
	rm -rf "$TROOT"
}
trap cleanup EXIT

mkdir -p \
	"$TROOT/opt-awg" \
	"$TROOT/state-awg" \
	"$TROOT/modprobe.d" \
	"$TROOT/systemd" \
	"$TROOT/quarantine" \
	"$TROOT/boot" \
	"$TROOT/gkos-sbin" \
	"$TROOT/var-lib-gkos" \
	"$TROOT/fixtures" \
	"$TROOT/secret-canary"

# Canary gkos files & secret .env canary (must remain 100% untouched across all 14 cases!)
printf '#!/bin/sh\necho gkos-untouched\n' > "$TROOT/gkos-sbin/gkos-node"
chmod 0755 "$TROOT/gkos-sbin/gkos-node"
printf 'boot_id=gkos-live-immutable\n' > "$TROOT/var-lib-gkos/armed"
GKOS_PRE_SHA=$(sha256sum "$TROOT/gkos-sbin/gkos-node" "$TROOT/var-lib-gkos/armed")

printf 'API_KEY=canary_do_not_read_or_modify\n' > "$TROOT/secret-canary/.env"
chmod 0600 "$TROOT/secret-canary/.env"
ENV_PRE_SHA=$(sha256sum "$TROOT/secret-canary/.env")
ENV_PRE_MTIME=$(stat -c '%Y' "$TROOT/secret-canary/.env")

touch "$TROOT/boot/vmlinuz-${KREL}"
printf 'VERSION_ID="%s"\n' "$HOST_DISTRO_ID" > "$TROOT/os-release"
printf 'boot-alpha-1111\n' > "$TROOT/boot_id"
printf '0\n' > "$TROOT/tainted"

# Ensure amneziawg is unloaded before starting K09
for d in $(ip -o link show type amneziawg 2>/dev/null | awk -F': ' '{sub(/@.*/, "", $2); print $2}'); do
	ip link del dev "$d" >/dev/null 2>&1 || true
done
/sbin/rmmod amneziawg >/dev/null 2>&1 || true

# Resolve host wireguard.ko reference for modversions gate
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
export AWG_HOST_WG_KO="$HOST_WG"
export AWG_SKIP_SYSTEMCTL=1
export AWG_UNAME_R="$KREL"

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

# Build binary-mutated negative test fixtures from KO_GOOD (preserving file size)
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
	elif command -v perl >/dev/null 2>&1; then
		perl -e 'my ($f,$o,$n)=@ARGV; open my $fh, "+<:raw", $f or die $!; local $/; my $d=<$fh>; my $i=index($d,$o); die "$o not found" if $i<0; my $r=$n.("\0" x (length($o)-length($n))); substr($d,$i,length($o),substr($r,0,length($o))); seek($fh,0,0); print $fh $d; close $fh;' "$dst" "$old_str" "$new_str"
	else
		LC_ALL=C sed "s/${old_str}/${new_str}/g" "$src" > "$dst"
	fi
}

# Case 01: Reject unpatched .ko containing colliding "wg_peer" slab string
KO_BAD_SLAB="$TROOT/fixtures/bad-slab.ko"
make_replaced_ko "$KO_GOOD" "$KO_BAD_SLAB" "amneziawg_peer" "wg_peer"
if "$AWG_NODE" install "$KO_BAD_SLAB" >/dev/null 2>&1; then
	fail_case 1 "unpatched wg_peer slab .ko was not rejected"
else
	pass_case 1 "rejected unpatched wg_peer slab .ko"
fi

# Case 02: Reject wrong vermagic
KO_BAD_VERMAGIC="$TROOT/fixtures/bad-vermagic.ko"
WRONG_KREL="7.0.0-99-generic"
if [ "${#WRONG_KREL}" -eq "${#KREL}" ]; then
	make_replaced_ko "$KO_GOOD" "$KO_BAD_VERMAGIC" "vermagic=${KREL}" "vermagic=${WRONG_KREL}"
else
	AWG_UNAME_R="7.0.0-43-generic" "$AWG_NODE" install "$KO_GOOD" >/dev/null 2>&1 && fail_case 2 "mismatched vermagic accepted" || true
	KO_BAD_VERMAGIC=""
fi
if [ -n "$KO_BAD_VERMAGIC" ]; then
	if "$AWG_NODE" install "$KO_BAD_VERMAGIC" >/dev/null 2>&1; then
		fail_case 2 "wrong vermagic .ko was not rejected"
	fi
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

# Case 04: Clean install outside /lib/modules + modprobe.d /bin/false + armed load
"$AWG_NODE" install "$KO_GOOD" >/dev/null
[ -f "$AWG_OPT_DIR/modules/$KREL/amneziawg.ko" ] || fail_case 4 "staged .ko missing"
[ ! -f "/lib/modules/$KREL/extra/amneziawg.ko" ] || fail_case 4 "module leaked into /lib/modules"
grep -Fq 'install amneziawg /bin/false' "$AWG_MODPROBE_CONF" || fail_case 4 "modprobe.d /bin/false rule missing"
grep -Fq 'RequiresMountsFor=/opt/amneziawg /var/lib/amneziawg' "$AWG_SYSTEMD_UNIT" || fail_case 4 "RequiresMountsFor missing"
[ -f "$AWG_STATE_DIR/armed" ] || fail_case 4 "armed state missing"
[ -d /sys/module/amneziawg ] || fail_case 4 "amneziawg.ko not loaded"
[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "Y" ] || fail_case 4 "enabled != Y"
pass_case 4 "installed outside /lib/modules, wrote modprobe.d /bin/false, armed, and loaded"

# Case 05: Clean guard-stop disarms & unloads; guard-start re-arms & loads
"$AWG_NODE" guard-stop >/dev/null
[ ! -d /sys/module/amneziawg ] || fail_case 5 "module still loaded after guard-stop"
[ ! -f "$AWG_STATE_DIR/armed" ] || fail_case 5 "armed file still present after clean guard-stop"
"$AWG_NODE" guard-start >/dev/null
[ -d /sys/module/amneziawg ] || fail_case 5 "module not reloaded on guard-start"
[ -f "$AWG_STATE_DIR/armed" ] || fail_case 5 "armed file missing after guard-start"
pass_case 5 "clean guard-stop and guard-start cycle succeeded"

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

# Case 08: modprobe.d no-autoload check (ip link add type amneziawg fails without autoloading .ko)
mkdir -p /etc/modprobe.d
BACKUP_MP=""
if [ -f /etc/modprobe.d/amneziawg.conf ]; then
	BACKUP_MP="$TROOT/orig-modprobe-amneziawg.conf"
	cp -p /etc/modprobe.d/amneziawg.conf "$BACKUP_MP"
fi
cp "$AWG_MODPROBE_CONF" /etc/modprobe.d/amneziawg.conf
if ip link add awgk09_0 type amneziawg >/dev/null 2>&1; then
	ip link del awgk09_0 >/dev/null 2>&1 || true
	fail_case 8 "ip link add type amneziawg unexpectedly succeeded while unloaded"
fi
if [ -n "$BACKUP_MP" ]; then cp -p "$BACKUP_MP" /etc/modprobe.d/amneziawg.conf; else rm -f /etc/modprobe.d/amneziawg.conf; fi
[ ! -d /sys/module/amneziawg ] || fail_case 8 "kernel autoloaded amneziawg.ko"
pass_case 8 "ip link add type amneziawg failed cleanly without autoloading module"

# Case 09: rearm quarantines tripped and reloads module
"$AWG_NODE" rearm >/dev/null
[ ! -f "$AWG_STATE_DIR/tripped" ] || fail_case 9 "tripped file still present after rearm"
ls "$AWG_QUARANTINE_ROOT"/awg-tripped-*/tripped >/dev/null 2>&1 || fail_case 9 "tripped file not quarantined"
[ -d /sys/module/amneziawg ] || fail_case 9 "module not loaded after rearm"
pass_case 9 "rearm quarantined tripped state and loaded module"

# Case 10: Simulated kernel upgrade (7.0.0-45-generic with no staged .ko) -> exits 0 unarmed/untripped
"$AWG_NODE" guard-stop >/dev/null
AWG_UNAME_R="7.0.0-45-generic" "$AWG_NODE" guard-start >/dev/null
[ ! -d /sys/module/amneziawg ] || fail_case 10 "module loaded for un-staged kernel"
[ ! -f "$AWG_STATE_DIR/armed" ] || fail_case 10 "armed created for missing kernel"
[ ! -f "$AWG_STATE_DIR/tripped" ] || fail_case 10 "tripped created for missing kernel"
AWG_UNAME_R="7.0.0-45-generic" "$AWG_NODE" status | grep -Fx 'guard_state=no_module_for_kernel' >/dev/null || fail_case 10 "status != no_module_for_kernel"
pass_case 10 "kernel upgrade without staged .ko exited 0 cleanly for userspace fallback"

# Case 11: Simulated kernel oops (TAINT_DIE = 128) at guard-stop -> trips without rmmod
"$AWG_NODE" guard-start >/dev/null
printf '128\n' > "$TROOT/tainted"
"$AWG_NODE" guard-stop >/dev/null
[ -f "$AWG_STATE_DIR/tripped" ] || fail_case 11 "TAINT_DIE did not trip guard"
grep -Fq 'reason=kernel_taint_die_at_shutdown' "$AWG_STATE_DIR/tripped" || fail_case 11 "wrong taint trip reason"
[ -d /sys/module/amneziawg ] || fail_case 11 "rmmod should not run on tainted kernel"
printf '0\n' > "$TROOT/tainted"
"$AWG_NODE" rearm >/dev/null
pass_case 11 "TAINT_DIE at guard-stop tripped guard without running rmmod"

# Case 12: uninstall refuses while link exists, then quarantines everything cleanly
ip link add awgk09_0 type amneziawg
if "$AWG_NODE" uninstall >/dev/null 2>&1; then
	fail_case 12 "uninstall succeeded while awgk09_0 link existed"
fi
ip link del awgk09_0
"$AWG_NODE" uninstall >/dev/null
[ ! -d /sys/module/amneziawg ] || fail_case 12 "module still loaded after uninstall"
[ ! -e "$AWG_OPT_DIR" ] || fail_case 12 "opt dir still exists after uninstall"
[ ! -e "$AWG_STATE_DIR" ] || fail_case 12 "state dir still exists after uninstall"
ls -d "$AWG_QUARANTINE_ROOT"/awg-uninstall-* >/dev/null 2>&1 || fail_case 12 "uninstall quarantine missing"
pass_case 12 "uninstall refused active link and quarantined all files cleanly"

# Case 13 (K-1 / R-1): Secondary netns refcnt > 0 blocks stop, and disable keeps .ko unloaded
"$AWG_NODE" install "$KO_GOOD" >/dev/null
ip netns add awg_k09_ns
ip link add awgk09_ns0 type amneziawg
ip link set awgk09_ns0 netns awg_k09_ns
# Host netns has 0 amneziawg links, but child netns holds refcnt > 0 (or ip netns delete releases it)
ip -n awg_k09_ns link set awgk09_ns0 up
FAKE_SYS="$TROOT/fake-sys-awg"
mkdir -p "$FAKE_SYS/parameters"
printf '1\n' > "$FAKE_SYS/refcnt"
printf 'Y\n' > "$FAKE_SYS/parameters/enabled"
if AWG_SYS_MODULE_DIR="$FAKE_SYS" "$AWG_NODE" stop >/dev/null 2>&1; then
	fail_case 13 "stop succeeded while refcnt=1 > 0"
fi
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
pass_case 13 "refcnt > 0 blocked stop and disable/enable controlled module & sysfs enabled"

# Case 14 (R-1): Targeted awg-rollback.sh drill with mock amneziawg & gamerkhaan workers
ip link add awgrb0 type amneziawg
env _PG_CORE_BACKEND=gamerkhaan sh -c 'trap "exit 0" INT; sleep 300' >/dev/null 2>&1 &
MOCK_GKOS_PID=$!
env _PG_CORE_BACKEND=amneziawg sh -c 'trap "ip link del awgrb0 >/dev/null 2>&1 || true; exit 0" TERM; while :; do sleep 0.1; done' >/dev/null 2>&1 &
MOCK_AWG_PID=$!
sleep 0.3
kill -0 "$MOCK_GKOS_PID" || fail_case 14 "mock gkos worker failed to start"
kill -0 "$MOCK_AWG_PID" || fail_case 14 "mock awg worker failed to start"

AWG_NODE_BIN="$AWG_NODE" "$AWG_ROLLBACK" >/dev/null

[ ! -d /sys/module/amneziawg ] || fail_case 14 "amneziawg.ko still loaded after awg-rollback.sh"
[ -f "$AWG_STATE_DIR/disabled" ] || fail_case 14 "disabled marker missing after awg-rollback.sh"
if kill -0 "$MOCK_AWG_PID" 2>/dev/null; then
	fail_case 14 "mock amneziawg worker was not terminated"
fi
MOCK_AWG_PID=""
kill -0 "$MOCK_GKOS_PID" || fail_case 14 "mock gamerkhaan worker was killed during rollback!"
kill -9 "$MOCK_GKOS_PID" >/dev/null 2>&1 || true
MOCK_GKOS_PID=""

GKOS_POST_SHA=$(sha256sum "$TROOT/gkos-sbin/gkos-node" "$TROOT/var-lib-gkos/armed")
[ "$GKOS_PRE_SHA" = "$GKOS_POST_SHA" ] || fail_case 14 "gkos canary files changed!"
ENV_POST_SHA=$(sha256sum "$TROOT/secret-canary/.env")
ENV_POST_MTIME=$(stat -c '%Y' "$TROOT/secret-canary/.env")
[ "$ENV_PRE_SHA" = "$ENV_POST_SHA" ] || fail_case 14 ".env canary content changed!"
[ "$ENV_PRE_MTIME" = "$ENV_POST_MTIME" ] || fail_case 14 ".env canary mtime changed!"
pass_case 14 "awg-rollback.sh unloaded amneziawg.ko with 0 gkos restarts and 0 .env touches"

printf 'K09_SUMMARY PASS=%d FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[ "$FAIL_COUNT" -eq 0 ]
