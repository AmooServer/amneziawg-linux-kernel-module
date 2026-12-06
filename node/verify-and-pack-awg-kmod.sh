#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Enforces all 7 binary verification gates on dual-distro amneziawg.ko artifacts
# and packs xz-compressed release modules + BUILDINFO + SHA256SUMS.

set -euo pipefail

WORK_DIR="${WORK_DIR:-/var/lib/masoud-project-temp/PG-AWG-kmod-v31-amoopg1}"
OUT_DIR="${1:-${WORK_DIR}/out}"
REL_DIR="${2:-${WORK_DIR}/rel}"
EXPECT_VER="${EXPECT_VER:-3.1.20261113-02-amoopg.1}"
KREL="${KREL:-7.0.0-44-generic}"

KO_2604="${OUT_DIR}/amneziawg-${KREL}-26.04.ko"
KO_2404="${OUT_DIR}/amneziawg-${KREL}-24.04.ko"
WG_2604="${OUT_DIR}/wireguard-${KREL}-26.04.ko"
WG_2404="${OUT_DIR}/wireguard-${KREL}-24.04.ko"
SYMVERS_2604="${OUT_DIR}/Module.symvers-26.04"
SYMVERS_2404="${OUT_DIR}/Module.symvers-24.04"

fail() {
	echo "GATE_FAIL: $*" >&2
	exit 1
}

resolve_wg_ref() {
	local base="$1"
	local cand
	for cand in "$base" "${base}.zst" "${base}.xz" "${base}.gz"; do
		if [ -f "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	return 1
}

extract_strings() {
	local f="$1"
	if command -v strings >/dev/null 2>&1; then
		LC_ALL=C strings -n 4 "$f"
	else
		LC_ALL=C tr -c '[:print:]\n' '\n' < "$f" | awk 'length($0) >= 4'
	fi
}

verify_symvers_table() {
	local ko="$1"
	local symvers="$2"
	[ -f "$symvers" ] || fail "missing Module.symvers file: $symvers"
	local ko_mv counts total mismatch
	ko_mv=$(modprobe --dump-modversions "$ko") || fail "modprobe --dump-modversions failed on $ko"
	counts=$(awk '
		NR == FNR {
			if (NF >= 2) sym[$2] = tolower($1)
			next
		}
		NF >= 2 {
			total++
			s = $2
			c = tolower($1)
			if (!(s in sym)) {
				mismatch++
				printf "MISSING_IN_SYMVERS %s (%s)\n", s, c > "/dev/stderr"
			} else if (sym[s] != c) {
				mismatch++
				printf "SYMVERS_CRC_MISMATCH %s ko=%s symvers=%s\n", s, c, sym[s] > "/dev/stderr"
			}
		}
		END {
			printf "%d %d\n", total + 0, mismatch + 0
		}
	' "$symvers" <(printf '%s\n' "$ko_mv"))
	total="${counts%% *}"
	mismatch="${counts#* }"
	[ "$total" -ge 15 ] || fail "$ko has too few modversion symbols ($total < 15)"
	[ "$mismatch" -eq 0 ] || fail "$ko had $mismatch mismatch(es) against $symvers"
}

verify_wg_join() {
	local ko="$1"
	local wg_ref="$2"
	local ko_mv wg_mv counts shared mismatch
	ko_mv=$(modprobe --dump-modversions "$ko") || fail "modprobe --dump-modversions failed on $ko"
	wg_mv=$(modprobe --dump-modversions "$wg_ref") || fail "modprobe --dump-modversions failed on $wg_ref"
	counts=$(awk '
		NR == FNR {
			if (NF >= 2) ref[$2] = tolower($1)
			next
		}
		NF >= 2 && ($2 in ref) {
			shared++
			if (ref[$2] != tolower($1)) {
				mismatch++
				printf "WG_CRC_MISMATCH %s ko=%s wg=%s\n", $2, $1, ref[$2] > "/dev/stderr"
			}
		}
		END {
			printf "%d %d\n", shared + 0, mismatch + 0
		}
	' <(printf '%s\n' "$wg_mv") <(printf '%s\n' "$ko_mv"))
	shared="${counts%% *}"
	mismatch="${counts#* }"
	[ "$shared" -ge 15 ] || fail "$ko shared only $shared symbols (< 15) with $wg_ref"
	[ "$mismatch" -eq 0 ] || fail "$ko had $mismatch CRC mismatch(es) vs $wg_ref"
	printf '%s\n' "$shared"
}

[ -f "$KO_2604" ] || fail "missing $KO_2604"
[ -f "$KO_2404" ] || fail "missing $KO_2404"
REF_WG_2604=$(resolve_wg_ref "$WG_2604") || fail "missing container wireguard reference for 26.04 ($WG_2604*)"
REF_WG_2404=$(resolve_wg_ref "$WG_2404") || fail "missing container wireguard reference for 24.04 ($WG_2404*)"

# Gate 1: modinfo name, version, and exact vermagic equality against container wireguard.ko
for pair in "26.04:${KO_2604}:${REF_WG_2604}" "24.04:${KO_2404}:${REF_WG_2404}"; do
	distro="${pair%%:*}"
	rest="${pair#*:}"
	ko="${rest%%:*}"
	wg="${rest#*:}"

	name=$(modinfo -F name "$ko" | tr -d '[:space:]')
	ver=$(modinfo -F version "$ko" | tr -d '[:space:]')
	vmagic=$(modinfo -F vermagic "$ko")
	wg_vmagic=$(modinfo -F vermagic "$wg")

	[ "$name" = "amneziawg" ] || fail "[$distro] modinfo name='$name' != 'amneziawg'"
	[ "$ver" = "$EXPECT_VER" ] || fail "[$distro] modinfo version='$ver' != '$EXPECT_VER'"
	case "$vmagic" in
		"${KREL} "*) ;;
		*) fail "[$distro] vermagic '$vmagic' does not start with '${KREL} '" ;;
	esac
	[ "$vmagic" = "$wg_vmagic" ] || fail "[$distro] vermagic '$vmagic' != wireguard '$wg_vmagic'"
done
echo "GATE 1 PASS: modinfo name, version (${EXPECT_VER}), and exact vermagic verified"

# Gate 2: Cross-distro srcversion equality (identical C source proof)
SRCVER_2604=$(modinfo -F srcversion "$KO_2604" | tr -d '[:space:]')
SRCVER_2404=$(modinfo -F srcversion "$KO_2404" | tr -d '[:space:]')
[ -n "$SRCVER_2604" ] || fail "empty srcversion on $KO_2604"
[ "$SRCVER_2604" = "$SRCVER_2404" ] || fail "srcversion mismatch: 26.04=$SRCVER_2604 vs 24.04=$SRCVER_2404"
echo "GATE 2 PASS: cross-distro srcversion identical (${SRCVER_2604})"

# Gate 3: Slab & workqueue coexistence strings check
for ko in "$KO_2604" "$KO_2404"; do
	strs=$(extract_strings "$ko")
	for req in amneziawg_peer amneziawg_allowedips_node amneziawg_ratelimiter_entry awg-kex-%s awg-crypt-%s; do
		printf '%s\n' "$strs" | grep -Fx "$req" >/dev/null || fail "$ko missing required string '$req'"
	done
	for bad in wg_peer allowedips_node ratelimiter_entry wg-kex-%s wg-crypt-%s; do
		if printf '%s\n' "$strs" | grep -Fx "$bad" >/dev/null; then
			fail "$ko contains colliding string '$bad'"
		fi
	done
done
echo "GATE 3 PASS: isolated amneziawg_* slabs and awg-* workqueues verified (0 gkos collisions)"

# Gate 4: Zero exported symbols (__ksymtab* must not exist)
for ko in "$KO_2604" "$KO_2404"; do
	if readelf -S "$ko" | grep '__ksymtab' >/dev/null; then
		fail "$ko exports global kernel symbols (__ksymtab present)"
	fi
done
echo "GATE 4 PASS: zero exported kernel symbols"

# Gate 5: Compiler .comment watermark check (24.04 gcc-13 vs 26.04 system gcc)
COMMENT_2404=$(LC_ALL=C readelf -p .comment "$KO_2404")
COMMENT_2604=$(LC_ALL=C readelf -p .comment "$KO_2604")
printf '%s\n' "$COMMENT_2404" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null || fail "24.04 module missing 'GCC: (Ubuntu 13.' watermark"
if printf '%s\n' "$COMMENT_2604" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null; then
	fail "26.04 module unexpectedly carries Ubuntu 13 GCC watermark"
fi
printf '%s\n' "$COMMENT_2604" | grep -E 'GCC: \(Ubuntu ' >/dev/null || fail "26.04 module missing Ubuntu GCC watermark"
echo "GATE 5 PASS: compiler toolchain watermarks verified (24.04=gcc-13, 26.04=system gcc)"

# Gate 6: Full modversions CRC join against Module.symvers AND container wireguard.ko (K-4)
verify_symvers_table "$KO_2604" "$SYMVERS_2604"
verify_symvers_table "$KO_2404" "$SYMVERS_2404"
SHARED_2604=$(verify_wg_join "$KO_2604" "$REF_WG_2604")
SHARED_2404=$(verify_wg_join "$KO_2404" "$REF_WG_2404")
echo "GATE 6 PASS: modversions CRCs verified (shared_26.04=${SHARED_2604}, shared_24.04=${SHARED_2404}, 0 mismatches)"

# Gate 7: Pack stripped .ko + .ko.xz + BUILDINFO + SHA256SUMS
rm -rf "$REL_DIR"
mkdir -p "$REL_DIR"
cp -p "$KO_2604" "${REL_DIR}/amneziawg-${KREL}-26.04.ko"
cp -p "$KO_2404" "${REL_DIR}/amneziawg-${KREL}-24.04.ko"
xz -9 -k "${REL_DIR}/amneziawg-${KREL}-26.04.ko"
xz -9 -k "${REL_DIR}/amneziawg-${KREL}-24.04.ko"

REV_FULL="unknown"
[ -f "${OUT_DIR}/rev-full" ] && REV_FULL=$(tr -d '[:space:]' < "${OUT_DIR}/rev-full")
META_2604="ubuntu:26.04"
[ -f "${OUT_DIR}/meta-26.04.txt" ] && META_2604=$(cat "${OUT_DIR}/meta-26.04.txt")
META_2404="ubuntu:24.04"
[ -f "${OUT_DIR}/meta-24.04.txt" ] && META_2404=$(cat "${OUT_DIR}/meta-24.04.txt")

(
	cd "$REL_DIR"
	sha256sum \
		"amneziawg-${KREL}-26.04.ko" \
		"amneziawg-${KREL}-26.04.ko.xz" \
		"amneziawg-${KREL}-24.04.ko" \
		"amneziawg-${KREL}-24.04.ko.xz" > SHA256SUMS
)

cat > "${REL_DIR}/BUILDINFO" <<EOF
amneziawg node modules, Ubuntu x86_64
commit ${REV_FULL}
version ${EXPECT_VER}
srcversion ${SRCVER_2604}
kernel ${KREL} (Ubuntu 26.04, file amneziawg-${KREL}-26.04.ko) vermagic "$(modinfo -F vermagic "$KO_2604")" meta "${META_2604}"
kernel ${KREL} (Ubuntu 24.04 HWE, file amneziawg-${KREL}-24.04.ko) vermagic "$(modinfo -F vermagic "$KO_2404")" meta "${META_2404}"
built in Ubuntu 26.04 and Ubuntu 24.04 containers with linux-headers-${KREL}; debug info stripped (strip --strip-debug)
sha256:
$(cat "${REL_DIR}/SHA256SUMS")
EOF

echo "GATE 7 PASS: release bundle written to ${REL_DIR} (7/7 GATES PASS)"
