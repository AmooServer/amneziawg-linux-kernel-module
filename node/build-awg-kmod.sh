#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Dual-distro reproducible container build pipeline for AmooPG amneziawg.ko:
#   - Ubuntu 26.04 (7.0.0-44-generic, x86_64-linux-gnu-gcc)       -> amneziawg-7.0.0-44-generic-26.04.ko
#   - Ubuntu 24.04 HWE (7.0.0-44.44~24.04*, x86_64-linux-gnu-gcc-13) -> amneziawg-7.0.0-44-generic-24.04.ko
# Supports pre-tag testing by accepting <COMMIT_SHA> and/or MOD_SRC_DIR (K-4).

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DEFAULT=$(cd "${SCRIPT_DIR}/.." && pwd)

WANT_SHA="${1:-}"
WORK_DIR="${WORK_DIR:-/var/lib/masoud-project-temp/PG-AWG-kmod-v31-amoopg1}"
MOD_SRC_DIR="${MOD_SRC_DIR:-$REPO_DEFAULT}"
VER="${VER:-3.1.20261113-02-amoopg.1}"
KREL="${KREL:-7.0.0-44-generic}"
REPO_URL="${REPO_URL:-https://github.com/AmooServer/amneziawg-linux-kernel-module.git}"

mkdir -p "${WORK_DIR}"/{out,rel,logs,mr/26.04,mr/24.04}

if [ -d "${MOD_SRC_DIR}/src" ]; then
	if [ "$(readlink -f "$MOD_SRC_DIR")" != "$(readlink -f "${WORK_DIR}/mod")" ]; then
		rm -rf "${WORK_DIR}/mod"
		cp -a "$MOD_SRC_DIR" "${WORK_DIR}/mod"
	fi
else
	rm -rf "${WORK_DIR}/mod"
	if command -v gh >/dev/null 2>&1; then
		gh repo clone AmooServer/amneziawg-linux-kernel-module "${WORK_DIR}/mod"
	else
		git clone "$REPO_URL" "${WORK_DIR}/mod"
	fi
fi

if [ -d "${WORK_DIR}/mod/.git" ]; then
	if [ -n "$WANT_SHA" ]; then
		git -C "${WORK_DIR}/mod" checkout -q "$WANT_SHA"
		ACTUAL_SHA=$(git -C "${WORK_DIR}/mod" rev-parse HEAD)
		case "$ACTUAL_SHA" in
			"${WANT_SHA}"*) ;;
			*) echo "FATAL: checked out HEAD ${ACTUAL_SHA} != requested ${WANT_SHA}" >&2; exit 2 ;;
		esac
	fi
	git -C "${WORK_DIR}/mod" rev-parse HEAD > "${WORK_DIR}/out/rev-full"
else
	printf '%s\n' "${WANT_SHA:-staged-worktree}" > "${WORK_DIR}/out/rev-full"
fi

echo "== $(date -u +%T) building Ubuntu 26.04 module (${KREL})"
docker run --rm --network host -v "${WORK_DIR}:/work" ubuntu:26.04 bash -euxc '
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
	rm -rf /tmp/build && cp -a /work/mod /tmp/build && cd /tmp/build/src
	KBUILD_BUILD_TIMESTAMP="" KBUILD_BUILD_USER=amoopg KBUILD_BUILD_HOST=builder \
		make -C "/lib/modules/'"${KREL}"'/build" M="$PWD" \
		CC=x86_64-linux-gnu-gcc WIREGUARD_VERSION="'"${VER}"'" modules
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-26.04.unstripped.ko"
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-26.04.ko"
	x86_64-linux-gnu-strip --strip-debug "/work/out/amneziawg-'"${KREL}"'-26.04.ko"
	cp "/lib/modules/'"${KREL}"'/build/Module.symvers" "/work/out/Module.symvers-26.04"
	WG_SRC=$(ls "/lib/modules/'"${KREL}"'/kernel/drivers/net/wireguard/wireguard.ko"* | head -1)
	WG_EXT="${WG_SRC##*/wireguard.ko}"
	cp "$WG_SRC" "/work/out/wireguard-'"${KREL}"'-26.04.ko${WG_EXT}"
	cp "/boot/vmlinuz-'"${KREL}"'" "/work/mr/26.04/vmlinuz-'"${KREL}"'"
	rm -rf "/work/mr/26.04/lib" && mkdir -p "/work/mr/26.04/lib/modules"
	cp -a "/lib/modules/'"${KREL}"'" "/work/mr/26.04/lib/modules/"
	printf "headers=%s compiler=%s\n" "$HDR_VER" "$(x86_64-linux-gnu-gcc --version | head -1)" > /work/out/meta-26.04.txt
'

echo "== $(date -u +%T) building Ubuntu 24.04 HWE module (${KREL})"
docker run --rm --network host -v "${WORK_DIR}:/work" ubuntu:24.04 bash -euxc '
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
	rm -rf /tmp/build && cp -a /work/mod /tmp/build && cd /tmp/build/src
	KBUILD_BUILD_TIMESTAMP="" KBUILD_BUILD_USER=amoopg KBUILD_BUILD_HOST=builder \
		make -C "/lib/modules/'"${KREL}"'/build" M="$PWD" \
		CC=x86_64-linux-gnu-gcc-13 WIREGUARD_VERSION="'"${VER}"'" modules
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-24.04.unstripped.ko"
	cp amneziawg.ko "/work/out/amneziawg-'"${KREL}"'-24.04.ko"
	x86_64-linux-gnu-strip --strip-debug "/work/out/amneziawg-'"${KREL}"'-24.04.ko"
	cp "/lib/modules/'"${KREL}"'/build/Module.symvers" "/work/out/Module.symvers-24.04"
	WG_SRC=$(ls "/lib/modules/'"${KREL}"'/kernel/drivers/net/wireguard/wireguard.ko"* | head -1)
	WG_EXT="${WG_SRC##*/wireguard.ko}"
	cp "$WG_SRC" "/work/out/wireguard-'"${KREL}"'-24.04.ko${WG_EXT}"
	cp "/boot/vmlinuz-'"${KREL}"'" "/work/mr/24.04/vmlinuz-'"${KREL}"'"
	rm -rf "/work/mr/24.04/lib" && mkdir -p "/work/mr/24.04/lib/modules"
	cp -a "/lib/modules/'"${KREL}"'" "/work/mr/24.04/lib/modules/"
	printf "headers=%s compiler=%s\n" "$HDR_VER" "$(x86_64-linux-gnu-gcc-13 --version | head -1)" > /work/out/meta-24.04.txt
'

echo "== $(date -u +%T) dual-distro build complete"
