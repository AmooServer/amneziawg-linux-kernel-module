#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Dual-distro reproducible container build pipeline for AmooPG amneziawg.ko:
#   - Ubuntu 26.04 (7.0.0-44-generic, x86_64-linux-gnu-gcc)          -> amneziawg-7.0.0-44-generic-26.04.ko
#   - Ubuntu 24.04 HWE (7.0.0-44.44~24.04*, x86_64-linux-gnu-gcc-13) -> amneziawg-7.0.0-44-generic-24.04.ko
# Enforces mandatory WANT_SHA, clean git tree, git-archive source extraction, and digest-pinned base images.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DEFAULT=$(cd "${SCRIPT_DIR}/.." && pwd)

WANT_SHA="${1:-}"
WORK_DIR="${WORK_DIR:-/var/lib/masoud-project-temp/PG-AWG-kmod-v31-amoopg2}"
MOD_SRC_DIR="${MOD_SRC_DIR:-$REPO_DEFAULT}"
VER="${VER:-3.1.20261113-02-amoopg.2}"
KREL="${KREL:-7.0.0-44-generic}"
IMG_2604="${IMG_2604:-ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd}"
IMG_2404="${IMG_2404:-ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391}"

if [ -z "$WANT_SHA" ]; then
	echo "FATAL: WANT_SHA commit argument is mandatory (usage: build-awg-kmod.sh <COMMIT_SHA>)" >&2
	exit 2
fi

if ! git -C "$MOD_SRC_DIR" rev-parse --git-dir >/dev/null 2>&1; then
	echo "FATAL: MOD_SRC_DIR ($MOD_SRC_DIR) is not a git repository" >&2
	exit 2
fi

DIRTY_STATUS=$(git -C "$MOD_SRC_DIR" status --porcelain --untracked-files=normal)
if [ -n "$DIRTY_STATUS" ]; then
	echo "FATAL: refusing build from dirty git working tree ($MOD_SRC_DIR):" >&2
	printf '%s\n' "$DIRTY_STATUS" >&2
	exit 2
fi

RESOLVED_SHA=$(git -C "$MOD_SRC_DIR" rev-parse --verify "${WANT_SHA}^{commit}" 2>/dev/null || true)
case "$RESOLVED_SHA" in
	"${WANT_SHA}"*)
		if [ "${#RESOLVED_SHA}" -ne 40 ]; then
			echo "FATAL: failed to resolve 40-char commit SHA for '${WANT_SHA}'" >&2
			exit 2
		fi
		;;
	*)
		echo "FATAL: could not resolve commit '${WANT_SHA}' in ${MOD_SRC_DIR}" >&2
		exit 2
		;;
esac

SRC_TREE_HASH=$(git -C "$MOD_SRC_DIR" rev-parse --verify "${RESOLVED_SHA}:src")

mkdir -p "${WORK_DIR}"/{out,rel,logs,mr/26.04,mr/24.04,out/provenance-26.04,out/provenance-24.04}

# Write rev-full and src-tree-hash BEFORE invoking make (BINPROV-02)
printf '%s\n' "$RESOLVED_SHA" > "${WORK_DIR}/out/rev-full"
printf '%s\n' "$SRC_TREE_HASH" > "${WORK_DIR}/out/src-tree-hash"

# Export immutable source archive strictly from git commit tree (BUG-21)
git -C "$MOD_SRC_DIR" archive --format=tar "$RESOLVED_SHA" src > "${WORK_DIR}/src-archive.tar"

if [ "${AWG_BUILD_PREFLIGHT_ONLY:-0}" = "1" ]; then
	echo "PREFLIGHT_OK commit=${RESOLVED_SHA} src_tree_hash=${SRC_TREE_HASH}"
	exit 0
fi

echo "== $(date -u +%T) building Ubuntu 26.04 module (${KREL}) from ${RESOLVED_SHA} in ${IMG_2604}"
docker run --rm --network host -v "${WORK_DIR}:/work" "$IMG_2604" bash -euxo pipefail -c '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq --no-install-recommends \
		build-essential bc bison flex libssl-dev libelf-dev dwarves kmod xz-utils zstd \
		"linux-headers-'"${KREL}"'" "linux-modules-'"${KREL}"'"
	apt-get install -y -qq --no-install-recommends "linux-image-'"${KREL}"'" || \
		apt-get install -y -qq --no-install-recommends "linux-image-unsigned-'"${KREL}"'"
	HDR_VER=$(dpkg-query -W -f="\${Version}" "linux-headers-'"${KREL}"'")
	case "$HDR_VER" in
		*~24.04*) echo "FATAL: unexpected 24.04 HWE headers in 26.04 container: $HDR_VER" >&2; exit 2 ;;
	esac
	rm -rf /tmp/build && mkdir -p /tmp/build && tar -xf /work/src-archive.tar -C /tmp/build && cd /tmp/build/src
	KBUILD_BUILD_TIMESTAMP="" KBUILD_BUILD_USER=amoopg KBUILD_BUILD_HOST=builder \
		make -C "/lib/modules/'"${KREL}"'/build" M="$PWD" \
		CC=x86_64-linux-gnu-gcc WIREGUARD_VERSION="'"${VER}"'" modules 2>&1 | tee /work/out/build-26.04.log
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-26.04.unstripped.ko"
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-26.04.ko"
	x86_64-linux-gnu-strip --strip-debug "/work/out/amneziawg-'"${KREL}"'-26.04.ko"
	rm -rf /work/out/provenance-26.04 && mkdir -p /work/out/provenance-26.04
	cp -p amneziawg.mod amneziawg.mod.c /work/out/provenance-26.04/
	find . -maxdepth 2 -name ".*.cmd" -exec cp -p --parents {} /work/out/provenance-26.04/ \;
	cp "/lib/modules/'"${KREL}"'/build/Module.symvers" "/work/out/Module.symvers-26.04"
	WG_SRC=$(ls "/lib/modules/'"${KREL}"'/kernel/drivers/net/wireguard/wireguard.ko"* | head -1)
	WG_EXT="${WG_SRC##*/wireguard.ko}"
	cp "$WG_SRC" "/work/out/wireguard-'"${KREL}"'-26.04.ko${WG_EXT}"
	cp "/boot/vmlinuz-'"${KREL}"'" "/work/mr/26.04/vmlinuz-'"${KREL}"'"
	rm -rf "/work/mr/26.04/lib" && mkdir -p "/work/mr/26.04/lib/modules"
	cp -a "/lib/modules/'"${KREL}"'" "/work/mr/26.04/lib/modules/"
	printf "image=%s headers=%s compiler=%s\n" "'"${IMG_2604}"'" "$HDR_VER" "$(x86_64-linux-gnu-gcc --version | head -1)" > /work/out/meta-26.04.txt
'

echo "== $(date -u +%T) building Ubuntu 24.04 HWE module (${KREL}) from ${RESOLVED_SHA} in ${IMG_2404}"
docker run --rm --network host -v "${WORK_DIR}:/work" "$IMG_2404" bash -euxo pipefail -c '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq --no-install-recommends \
		build-essential gcc-13 bc bison flex libssl-dev libelf-dev dwarves kmod xz-utils zstd \
		"linux-headers-'"${KREL}"'" "linux-modules-'"${KREL}"'"
	apt-get install -y -qq --no-install-recommends "linux-image-'"${KREL}"'" || \
		apt-get install -y -qq --no-install-recommends "linux-image-unsigned-'"${KREL}"'"
	HDR_VER=$(dpkg-query -W -f="\${Version}" "linux-headers-'"${KREL}"'")
	case "$HDR_VER" in
		7.0.0-44*~24.04*) ;;
		*) echo "FATAL: expected 24.04 HWE headers (7.0.0-44*~24.04*), got $HDR_VER" >&2; exit 2 ;;
	esac
	rm -rf /tmp/build && mkdir -p /tmp/build && tar -xf /work/src-archive.tar -C /tmp/build && cd /tmp/build/src
	KBUILD_BUILD_TIMESTAMP="" KBUILD_BUILD_USER=amoopg KBUILD_BUILD_HOST=builder \
		make -C "/lib/modules/'"${KREL}"'/build" M="$PWD" \
		CC=x86_64-linux-gnu-gcc-13 WIREGUARD_VERSION="'"${VER}"'" modules 2>&1 | tee /work/out/build-24.04.log
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-24.04.unstripped.ko"
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-24.04.ko"
	x86_64-linux-gnu-strip --strip-debug "/work/out/amneziawg-'"${KREL}"'-24.04.ko"
	rm -rf /work/out/provenance-24.04 && mkdir -p /work/out/provenance-24.04
	cp -p amneziawg.mod amneziawg.mod.c /work/out/provenance-24.04/
	find . -maxdepth 2 -name ".*.cmd" -exec cp -p --parents {} /work/out/provenance-24.04/ \;
	cp "/lib/modules/'"${KREL}"'/build/Module.symvers" "/work/out/Module.symvers-24.04"
	WG_SRC=$(ls "/lib/modules/'"${KREL}"'/kernel/drivers/net/wireguard/wireguard.ko"* | head -1)
	WG_EXT="${WG_SRC##*/wireguard.ko}"
	cp "$WG_SRC" "/work/out/wireguard-'"${KREL}"'-24.04.ko${WG_EXT}"
	cp "/boot/vmlinuz-'"${KREL}"'" "/work/mr/24.04/vmlinuz-'"${KREL}"'"
	rm -rf "/work/mr/24.04/lib" && mkdir -p "/work/mr/24.04/lib/modules"
	cp -a "/lib/modules/'"${KREL}"'" "/work/mr/24.04/lib/modules/"
	printf "image=%s headers=%s compiler=%s\n" "'"${IMG_2404}"'" "$HDR_VER" "$(x86_64-linux-gnu-gcc-13 --version | head -1)" > /work/out/meta-24.04.txt
'

SHA_2604=$(sha256sum "${WORK_DIR}/out/amneziawg-${KREL}-26.04.ko" | awk '{print $1}')
SHA_2404=$(sha256sum "${WORK_DIR}/out/amneziawg-${KREL}-24.04.ko" | awk '{print $1}')
SRCVER_2604=$(modinfo -F srcversion "${WORK_DIR}/out/amneziawg-${KREL}-26.04.ko" | tr -d '[:space:]')
SRCVER_2404=$(modinfo -F srcversion "${WORK_DIR}/out/amneziawg-${KREL}-24.04.ko" | tr -d '[:space:]')

cat > "${WORK_DIR}/out/build-manifest.txt" <<EOF
commit=${RESOLVED_SHA}
src_tree_hash=${SRC_TREE_HASH}
version=${VER}
image_2604=${IMG_2604}
image_2404=${IMG_2404}
ko_2604_sha256=${SHA_2604}
ko_2604_srcversion=${SRCVER_2604}
ko_2404_sha256=${SHA_2404}
ko_2404_srcversion=${SRCVER_2404}
EOF

echo "== $(date -u +%T) dual-distro build complete (commit=${RESOLVED_SHA} src_tree_hash=${SRC_TREE_HASH})"
