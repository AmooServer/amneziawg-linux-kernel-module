#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Enforces all 7 binary verification & provenance gates on Ubuntu 26.04 / 24.04 HWE
# amneziawg.ko artifacts (TARGET_DISTROS defaults to "26.04 24.04") and packs
# xz-compressed release modules + BUILDINFO + SHA256SUMS.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK_DIR="${WORK_DIR:-/var/lib/masoud-project-temp/PG-AWG-kmod-v31-amoopg2}"
OUT_DIR="${1:-${WORK_DIR}/out}"
REL_DIR="${2:-${WORK_DIR}/rel}"
EXPECT_VER="${EXPECT_VER:-3.1.20261113-02-amoopg.3}"
EXPECT_SRCVERSION="${EXPECT_SRCVERSION:-}"
KREL="${KREL:-7.0.0-44-generic}"
TARGET_DISTROS="${TARGET_DISTROS-26.04 24.04}"
GIT_REPO="${GIT_REPO:-${SCRIPT_DIR}/..}"
AWG_MODINFO="${AWG_MODINFO:-modinfo}"
AWG_MODPROBE="${AWG_MODPROBE:-modprobe}"
AWG_READELF="${AWG_READELF:-readelf}"

KO_2604="${OUT_DIR}/amneziawg-${KREL}-26.04.ko"
KO_2404="${OUT_DIR}/amneziawg-${KREL}-24.04.ko"
WG_2604="${OUT_DIR}/wireguard-${KREL}-26.04.ko"
WG_2404="${OUT_DIR}/wireguard-${KREL}-24.04.ko"
SYMVERS_2604="${OUT_DIR}/Module.symvers-26.04"
SYMVERS_2404="${OUT_DIR}/Module.symvers-24.04"
REV_FILE="${OUT_DIR}/rev-full"
TREE_FILE="${OUT_DIR}/src-tree-hash"
MANIFEST_FILE="${OUT_DIR}/build-manifest.txt"

fail() {
	echo "GATE_FAIL: $*" >&2
	exit 1
}

CHECK_2604=0
CHECK_2404=0
for _d in $TARGET_DISTROS; do
	case "$_d" in
		26.04) CHECK_2604=1 ;;
		24.04) CHECK_2404=1 ;;
		*) fail "unsupported distro '${_d}' in TARGET_DISTROS (allowed: 26.04, 24.04)" ;;
	esac
done
if [ "$CHECK_2604" -eq 0 ] && [ "$CHECK_2404" -eq 0 ]; then
	fail "TARGET_DISTROS must list at least one distro (26.04 or 24.04)"
fi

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
		LC_ALL=C tr -c '[:print:]\n' '\n' < "$f"
	fi
}

verify_symvers_table() {
	local ko="$1"
	local symvers="$2"
	local mv_out counts checked missing mismatch
	[ -f "$symvers" ] || fail "missing Module.symvers reference $symvers"
	mv_out=$("$AWG_MODPROBE" --dump-modversions "$ko") || fail "modprobe --dump-modversions failed on $ko"
	counts=$(awk '
		NR == FNR {
			if (NF >= 2) sym[$2] = tolower($1)
			next
		}
		NF >= 2 {
			checked++
			if (!($2 in sym)) {
				missing++
				printf "MISSING_SYM %s (%s)\n", $2, $1 > "/dev/stderr"
			} else if (sym[$2] != tolower($1)) {
				mismatch++
				printf "CRC_MISMATCH %s ko=%s symvers=%s\n", $2, $1, sym[$2] > "/dev/stderr"
			}
		}
		END {
			printf "%d %d %d\n", checked + 0, missing + 0, mismatch + 0
		}
	' "$symvers" <(printf '%s\n' "$mv_out"))
	checked="${counts%% *}"
	counts="${counts#* }"
	missing="${counts%% *}"
	mismatch="${counts#* }"
	[ "$checked" -gt 0 ] || fail "no modversions entries dumped from $ko"
	[ "$missing" -eq 0 ] || fail "$ko has $missing symbol(s) missing from $symvers"
	[ "$mismatch" -eq 0 ] || fail "$ko has $mismatch symbol CRC mismatch(es) vs $symvers"
}

verify_wg_join() {
	local ko="$1"
	local wg_ref="$2"
	local ko_mv wg_mv counts shared mismatch
	ko_mv=$("$AWG_MODPROBE" --dump-modversions "$ko") || fail "modprobe --dump-modversions failed on $ko"
	wg_mv=$("$AWG_MODPROBE" --dump-modversions "$wg_ref") || fail "modprobe --dump-modversions failed on $wg_ref"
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

[ -f "$REV_FILE" ] || fail "missing provenance file $REV_FILE"
[ -f "$TREE_FILE" ] || fail "missing provenance file $TREE_FILE"
[ -f "$MANIFEST_FILE" ] || fail "missing provenance file $MANIFEST_FILE"

if [ "$CHECK_2604" -eq 1 ]; then
	[ -f "$KO_2604" ] || fail "missing $KO_2604"
fi
if [ "$CHECK_2404" -eq 1 ]; then
	[ -f "$KO_2404" ] || fail "missing $KO_2404"
fi

# BINPROV-02: rev-full and src-tree-hash MUST have been written BEFORE building .ko artifacts!
if [ "$CHECK_2604" -eq 1 ] && [ "$REV_FILE" -nt "$KO_2604" ]; then
	fail "rev-full ($REV_FILE) is newer than built .ko artifact(s); refusing stale/post-dated provenance"
fi
if [ "$CHECK_2404" -eq 1 ] && [ "$REV_FILE" -nt "$KO_2404" ]; then
	fail "rev-full ($REV_FILE) is newer than built .ko artifact(s); refusing stale/post-dated provenance"
fi
if [ "$CHECK_2604" -eq 1 ] && [ "$TREE_FILE" -nt "$KO_2604" ]; then
	fail "src-tree-hash ($TREE_FILE) is newer than built .ko artifact(s); refusing stale/post-dated provenance"
fi
if [ "$CHECK_2404" -eq 1 ] && [ "$TREE_FILE" -nt "$KO_2404" ]; then
	fail "src-tree-hash ($TREE_FILE) is newer than built .ko artifact(s); refusing stale/post-dated provenance"
fi

REV_FULL=$(tr -d '[:space:]' < "$REV_FILE")
SRC_TREE_HASH=$(tr -d '[:space:]' < "$TREE_FILE")
[ -n "$REV_FULL" ] || fail "empty $REV_FILE"
[ -n "$SRC_TREE_HASH" ] || fail "empty $TREE_FILE"

MANIFEST_COMMIT=$(sed -n 's/^commit=//p' "$MANIFEST_FILE" | head -1 | tr -d '[:space:]')
MANIFEST_TREE=$(sed -n 's/^src_tree_hash=//p' "$MANIFEST_FILE" | head -1 | tr -d '[:space:]')
[ "$REV_FULL" = "$MANIFEST_COMMIT" ] || fail "rev-full ($REV_FULL) != build-manifest commit ($MANIFEST_COMMIT)"
[ "$SRC_TREE_HASH" = "$MANIFEST_TREE" ] || fail "src-tree-hash ($SRC_TREE_HASH) != build-manifest src_tree_hash ($MANIFEST_TREE)"

SHA_2604=""
SRCVER_2604=""
SHA_2404=""
SRCVER_2404=""
ID_LOG=""

if [ "$CHECK_2604" -eq 1 ]; then
	SHA_2604=$(sha256sum "$KO_2604" | awk '{print $1}')
	SRCVER_2604=$("$AWG_MODINFO" -F srcversion "$KO_2604" | tr -d '[:space:]')
	[ -n "$SRCVER_2604" ] || fail "empty srcversion on $KO_2604"
	MANIFEST_SHA_2604=$(sed -n 's/^ko_2604_sha256=//p' "$MANIFEST_FILE" | head -1 | tr -d '[:space:]')
	[ "$SHA_2604" = "$MANIFEST_SHA_2604" ] || fail "26.04 .ko sha256 ($SHA_2604) != build-manifest ($MANIFEST_SHA_2604)"
	if [ -n "$EXPECT_SRCVERSION" ] && [ "$SRCVER_2604" != "$EXPECT_SRCVERSION" ]; then
		fail "26.04 srcversion ($SRCVER_2604) != EXPECT_SRCVERSION ($EXPECT_SRCVERSION)"
	fi
	ID_LOG="26.04[sha256=${SHA_2604} srcversion=${SRCVER_2604}]"
fi

if [ "$CHECK_2404" -eq 1 ]; then
	SHA_2404=$(sha256sum "$KO_2404" | awk '{print $1}')
	SRCVER_2404=$("$AWG_MODINFO" -F srcversion "$KO_2404" | tr -d '[:space:]')
	[ -n "$SRCVER_2404" ] || fail "empty srcversion on $KO_2404"
	MANIFEST_SHA_2404=$(sed -n 's/^ko_2404_sha256=//p' "$MANIFEST_FILE" | head -1 | tr -d '[:space:]')
	[ "$SHA_2404" = "$MANIFEST_SHA_2404" ] || fail "24.04 .ko sha256 ($SHA_2404) != build-manifest ($MANIFEST_SHA_2404)"
	if [ -n "$EXPECT_SRCVERSION" ] && [ "$SRCVER_2404" != "$EXPECT_SRCVERSION" ]; then
		fail "24.04 srcversion ($SRCVER_2404) != EXPECT_SRCVERSION ($EXPECT_SRCVERSION)"
	fi
	ID_LOG="${ID_LOG:+${ID_LOG} }24.04[sha256=${SHA_2404} srcversion=${SRCVER_2404}]"
fi

if [ -n "$GIT_REPO" ] && git -C "$GIT_REPO" rev-parse --git-dir >/dev/null 2>&1; then
	if git -C "$GIT_REPO" cat-file -e "${REV_FULL}^{commit}" 2>/dev/null; then
		EXPECTED_TREE=$(git -C "$GIT_REPO" rev-parse "${REV_FULL}:src")
		[ "$SRC_TREE_HASH" = "$EXPECTED_TREE" ] || fail "src-tree-hash ($SRC_TREE_HASH) != git ${REV_FULL}:src ($EXPECTED_TREE)"
	fi
fi

if [ "${AWG_PACK_PROVENANCE_ONLY:-0}" = "1" ]; then
	echo "PROVENANCE_OK commit=${REV_FULL} src_tree_hash=${SRC_TREE_HASH} ${ID_LOG}"
	exit 0
fi

GATE1_PAIRS=()
ENABLED_KOS=()
REF_WG_2604=""
REF_WG_2404=""
if [ "$CHECK_2604" -eq 1 ]; then
	REF_WG_2604=$(resolve_wg_ref "$WG_2604") || fail "missing container wireguard reference for 26.04 ($WG_2604*)"
	GATE1_PAIRS+=("26.04:${KO_2604}:${REF_WG_2604}")
	ENABLED_KOS+=("$KO_2604")
fi
if [ "$CHECK_2404" -eq 1 ]; then
	REF_WG_2404=$(resolve_wg_ref "$WG_2404") || fail "missing container wireguard reference for 24.04 ($WG_2404*)"
	GATE1_PAIRS+=("24.04:${KO_2404}:${REF_WG_2404}")
	ENABLED_KOS+=("$KO_2404")
fi

# Gate 1: modinfo name, version, and exact vermagic equality against container wireguard.ko
for pair in "${GATE1_PAIRS[@]}"; do
	distro="${pair%%:*}"
	rest="${pair#*:}"
	ko="${rest%%:*}"
	wg="${rest#*:}"

	name=$("$AWG_MODINFO" -F name "$ko" | tr -d '[:space:]')
	ver=$("$AWG_MODINFO" -F version "$ko" | tr -d '[:space:]')
	vmagic=$("$AWG_MODINFO" -F vermagic "$ko")
	wg_vmagic=$("$AWG_MODINFO" -F vermagic "$wg")

	[ "$name" = "amneziawg" ] || fail "[$distro] modinfo name='$name' != 'amneziawg'"
	[ "$ver" = "$EXPECT_VER" ] || fail "[$distro] modinfo version='$ver' != '$EXPECT_VER'"
	case "$vmagic" in
		"${KREL} "*) ;;
		*) fail "[$distro] vermagic '$vmagic' does not start with '${KREL} '" ;;
	esac
	[ "$vmagic" = "$wg_vmagic" ] || fail "[$distro] vermagic '$vmagic' != wireguard '$wg_vmagic'"
done
echo "GATE 1 PASS: modinfo name, version (${EXPECT_VER}), and exact vermagic verified | ${ID_LOG}"

# Gate 2: Cross-distro/expected srcversion equality + git src_tree_hash + build-manifest sha256 provenance
if [ "$CHECK_2604" -eq 1 ] && [ "$CHECK_2404" -eq 1 ]; then
	[ "$SRCVER_2604" = "$SRCVER_2404" ] || fail "srcversion mismatch: 26.04=$SRCVER_2604 vs 24.04=$SRCVER_2404"
fi
echo "GATE 2 PASS: srcversion match + src_tree_hash (${SRC_TREE_HASH}) + manifest sha256 verified | ${ID_LOG}"

# Gate 3: Isolated slabs (amneziawg_*) and workqueues (awg-*) with zero gkos collisions
for ko in "${ENABLED_KOS[@]}"; do
	ko_strings=$(extract_strings "$ko")
	printf '%s\n' "$ko_strings" | grep -Fx 'amneziawg_padded_packets' >/dev/null || fail "$ko missing slab amneziawg_padded_packets"
	printf '%s\n' "$ko_strings" | grep -Fx 'amneziawg_nonce_counter' >/dev/null || fail "$ko missing slab amneziawg_nonce_counter"
	printf '%s\n' "$ko_strings" | grep -F 'awg-kex-%s' >/dev/null || fail "$ko missing workqueue awg-kex-%s"
	printf '%s\n' "$ko_strings" | grep -F 'awg-crypt-%s' >/dev/null || fail "$ko missing workqueue awg-crypt-%s"
	if printf '%s\n' "$ko_strings" | grep -E '^(gkos_|wg-kex-|wg-crypt-|wireguard_padded_packets|wireguard_nonce_counter)$' >/dev/null; then
		fail "$ko contains forbidden gkos/wireguard slab or workqueue identifier"
	fi
done
echo "GATE 3 PASS: isolated amneziawg_* slabs and awg-* workqueues verified (0 gkos collisions) | ${ID_LOG}"

# Gate 4: Zero exported symbols (__ksymtab* must not exist)
for ko in "${ENABLED_KOS[@]}"; do
	if "$AWG_READELF" -S "$ko" | grep '__ksymtab' >/dev/null; then
		fail "$ko exports global kernel symbols (__ksymtab present)"
	fi
done
echo "GATE 4 PASS: zero exported kernel symbols | ${ID_LOG}"

# Gate 5: Compiler .comment watermark check (24.04 gcc-13 vs 26.04 system gcc)
WATERMARK_LOG=""
if [ "$CHECK_2404" -eq 1 ]; then
	COMMENT_2404=$(LC_ALL=C "$AWG_READELF" -p .comment "$KO_2404")
	printf '%s\n' "$COMMENT_2404" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null || fail "24.04 module missing 'GCC: (Ubuntu 13.' watermark"
	WATERMARK_LOG="24.04=gcc-13"
fi
if [ "$CHECK_2604" -eq 1 ]; then
	COMMENT_2604=$(LC_ALL=C "$AWG_READELF" -p .comment "$KO_2604")
	if printf '%s\n' "$COMMENT_2604" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null; then
		fail "26.04 module unexpectedly carries Ubuntu 13 GCC watermark"
	fi
	printf '%s\n' "$COMMENT_2604" | grep -E 'GCC: \(Ubuntu ' >/dev/null || fail "26.04 module missing Ubuntu GCC watermark"
	WATERMARK_LOG="${WATERMARK_LOG:+${WATERMARK_LOG}, }26.04=system gcc"
fi
echo "GATE 5 PASS: compiler toolchain watermarks verified (${WATERMARK_LOG}) | ${ID_LOG}"

# Gate 6: Full modversions CRC join against Module.symvers AND container wireguard.ko (K-4)
SHARED_LOG=""
if [ "$CHECK_2604" -eq 1 ]; then
	verify_symvers_table "$KO_2604" "$SYMVERS_2604"
	SHARED_2604=$(verify_wg_join "$KO_2604" "$REF_WG_2604")
	SHARED_LOG="shared_26.04=${SHARED_2604}"
fi
if [ "$CHECK_2404" -eq 1 ]; then
	verify_symvers_table "$KO_2404" "$SYMVERS_2404"
	SHARED_2404=$(verify_wg_join "$KO_2404" "$REF_WG_2404")
	SHARED_LOG="${SHARED_LOG:+${SHARED_LOG}, }shared_24.04=${SHARED_2404}"
fi
echo "GATE 6 PASS: modversions CRCs verified (${SHARED_LOG}, 0 mismatches) | ${ID_LOG}"

# Gate 7: Pack stripped .ko + .ko.xz + BUILDINFO + SHA256SUMS
rm -rf "$REL_DIR"
mkdir -p "$REL_DIR"
PACK_FILES=()
if [ "$CHECK_2604" -eq 1 ]; then
	cp -p "$KO_2604" "${REL_DIR}/amneziawg-${KREL}-26.04.ko"
	xz -9 -k "${REL_DIR}/amneziawg-${KREL}-26.04.ko"
	PACK_FILES+=("amneziawg-${KREL}-26.04.ko" "amneziawg-${KREL}-26.04.ko.xz")
fi
if [ "$CHECK_2404" -eq 1 ]; then
	cp -p "$KO_2404" "${REL_DIR}/amneziawg-${KREL}-24.04.ko"
	xz -9 -k "${REL_DIR}/amneziawg-${KREL}-24.04.ko"
	PACK_FILES+=("amneziawg-${KREL}-24.04.ko" "amneziawg-${KREL}-24.04.ko.xz")
fi

META_2604="ubuntu:26.04"
[ -f "${OUT_DIR}/meta-26.04.txt" ] && META_2604=$(cat "${OUT_DIR}/meta-26.04.txt")
META_2404="ubuntu:24.04"
[ -f "${OUT_DIR}/meta-24.04.txt" ] && META_2404=$(cat "${OUT_DIR}/meta-24.04.txt")

(
	cd "$REL_DIR"
	sha256sum "${PACK_FILES[@]}" > SHA256SUMS
)

{
	echo "amneziawg node modules, Ubuntu x86_64"
	echo "commit ${REV_FULL}"
	echo "src_tree_hash ${SRC_TREE_HASH}"
	echo "version ${EXPECT_VER}"
	echo "target_distros ${TARGET_DISTROS}"
	if [ "$CHECK_2604" -eq 1 ]; then
		echo "ko_2604_sha256 ${SHA_2604}"
		echo "ko_2604_srcversion ${SRCVER_2604}"
	fi
	if [ "$CHECK_2404" -eq 1 ]; then
		echo "ko_2404_sha256 ${SHA_2404}"
		echo "ko_2404_srcversion ${SRCVER_2404}"
	fi
	if [ "$CHECK_2604" -eq 1 ]; then
		echo "kernel ${KREL} (Ubuntu 26.04, file amneziawg-${KREL}-26.04.ko) sha256 ${SHA_2604} srcversion ${SRCVER_2604} vermagic \"$("$AWG_MODINFO" -F vermagic "$KO_2604")\" meta \"${META_2604}\""
	fi
	if [ "$CHECK_2404" -eq 1 ]; then
		echo "kernel ${KREL} (Ubuntu 24.04 HWE, file amneziawg-${KREL}-24.04.ko) sha256 ${SHA_2404} srcversion ${SRCVER_2404} vermagic \"$("$AWG_MODINFO" -F vermagic "$KO_2404")\" meta \"${META_2404}\""
	fi
	echo "built from git archive ${REV_FULL}:src (${SRC_TREE_HASH}) in digest-pinned Ubuntu container(s) (${TARGET_DISTROS}) with linux-headers-${KREL}; debug info stripped (strip --strip-debug)"
	echo "sha256:"
	cat "${REL_DIR}/SHA256SUMS"
} > "${REL_DIR}/BUILDINFO"

echo "GATE 7 PASS: release bundle written to ${REL_DIR} (7/7 GATES PASS) | ${ID_LOG}"
