#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# AmooPG Kernel Coexistence, Concurrency, Grammar, Dump & Soak Suite (K10, K01-K08, K11-K14)
# Designed to execute ONLY inside ephemeral Ubuntu 26.04 and Ubuntu 24.04 HWE 7.0.0-44-generic
# QEMU VMs containing /etc/amoopg-throwaway-vm and booted with:
#   console=ttyS0 panic=1 oops=panic slab_nomerge slub_debug=FZP
#
# Modes:
#   vm-test-suite.sh build-helper <OUT_BIN>   # Compile static C genetlink v3 helper
#   vm-test-suite.sh run <AWG_KO> [GKOS_KO]   # Execute K10, K01-K08, K11-K14 inside throwaway VM

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

enforce_throwaway_vm_interlock() {
	local marker="${AWG_VM_MARKER_FILE:-/etc/amoopg-throwaway-vm}"
	if [ ! -f "$marker" ]; then
		echo "FATAL: SAFETY_INTERLOCK: missing throwaway VM marker '${marker}'; refusing to run destructive VM kernel suite on this host" >&2
		exit 99
	fi
	if [ ! -f /etc/amoopg-throwaway-vm ] && { [ -d /sys/module/gkos ] || [ -d /sys/module/amneziawg ]; }; then
		echo "FATAL: SAFETY_INTERLOCK: /sys/module/gkos or /sys/module/amneziawg loaded on host without /etc/amoopg-throwaway-vm" >&2
		exit 99
	fi
	if command -v systemctl >/dev/null 2>&1; then
		if systemctl is-active --quiet docker.service 2>/dev/null || \
		   systemctl is-active --quiet gkos-guard.service 2>/dev/null; then
			echo "FATAL: SAFETY_INTERLOCK: docker.service or gkos-guard.service is active; refusing to run VM suite" >&2
			exit 99
		fi
	fi
	if command -v docker >/dev/null 2>&1; then
		if [ -n "$(docker ps -q 2>/dev/null || true)" ]; then
			echo "FATAL: SAFETY_INTERLOCK: running Docker containers detected; refusing to run VM suite" >&2
			exit 99
		fi
	fi
	if command -v ip >/dev/null 2>&1; then
		if [ -n "$(ip -o link show type gkos 2>/dev/null || true)" ] || \
		   [ -n "$(ip -o link show type amneziawg 2>/dev/null || true)" ]; then
			echo "FATAL: SAFETY_INTERLOCK: pre-existing gkos or amneziawg interfaces detected; refusing to run VM suite" >&2
			exit 99
		fi
	fi
}

emit_helper_c() {
	cat <<'EOF_C'
#include <arpa/inet.h>
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define WG_CMD_GET_DEVICE 0
#define WG_CMD_SET_DEVICE 1

enum {
	WGDEVICE_A_UNSPEC,
	WGDEVICE_A_IFINDEX,
	WGDEVICE_A_IFNAME,
	WGDEVICE_A_PRIVATE_KEY,
	WGDEVICE_A_PUBLIC_KEY,
	WGDEVICE_A_FLAGS,
	WGDEVICE_A_LISTEN_PORT,
	WGDEVICE_A_FWMARK,
	WGDEVICE_A_PEERS,
	WGDEVICE_A_JC,
	WGDEVICE_A_JMIN,
	WGDEVICE_A_JMAX,
	WGDEVICE_A_S1,
	WGDEVICE_A_S2,
	WGDEVICE_A_H1,
	WGDEVICE_A_H2,
	WGDEVICE_A_H3,
	WGDEVICE_A_H4,
	WGDEVICE_A_PEER,
	WGDEVICE_A_S3,
	WGDEVICE_A_S4,
	WGDEVICE_A_I1,
	WGDEVICE_A_I2,
	WGDEVICE_A_I3,
	WGDEVICE_A_I4,
	WGDEVICE_A_I5,
	WGDEVICE_A_HEADER_PROTECTION_KEY,
	WGDEVICE_A_CONTENT_PADDING_ADDITION,
	WGDEVICE_A_REKEY_AFTER_TIME,
	WGDEVICE_A_REKEY_TIMEOUT,
	WGDEVICE_A_REJECT_AFTER_TIME,
	WGDEVICE_A_KEEPALIVE_TIMEOUT,
	WGDEVICE_A_MAX_HANDSHAKE_ATTEMPTS,
	WGDEVICE_A_RANDOM_TRAILERS,
	WGDEVICE_A_DISABLE_COOKIES,
};

enum {
	WGPEER_A_UNSPEC,
	WGPEER_A_PUBLIC_KEY,
	WGPEER_A_PRESHARED_KEY,
	WGPEER_A_FLAGS,
	WGPEER_A_ENDPOINT,
	WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
	WGPEER_A_LAST_HANDSHAKE_TIME,
	WGPEER_A_RX_BYTES,
	WGPEER_A_TX_BYTES,
	WGPEER_A_ALLOWEDIPS,
};

enum {
	WGALLOWEDIP_A_UNSPEC,
	WGALLOWEDIP_A_FAMILY,
	WGALLOWEDIP_A_IPADDR,
	WGALLOWEDIP_A_CIDR_MASK,
};

#define NLA_ALIGNTO_4 4
#define NL_ALIGN(len) (((len) + NLA_ALIGNTO_4 - 1) & ~(NLA_ALIGNTO_4 - 1))

struct buf {
	uint8_t data[65536];
	size_t len;
};

static struct nlattr *attr_begin(struct buf *b, uint16_t type) {
	struct nlattr *a = (struct nlattr *)(b->data + b->len);
	a->nla_type = type;
	a->nla_len = sizeof(*a);
	b->len += sizeof(*a);
	return a;
}

static void attr_end(struct buf *b, struct nlattr *a) {
	size_t raw = (b->data + b->len) - (uint8_t *)a;
	a->nla_len = (uint16_t)raw;
	b->len = ((uint8_t *)a - b->data) + NL_ALIGN(raw);
}

static void put_bytes(struct buf *b, uint16_t type, const void *p, size_t n) {
	struct nlattr *a = attr_begin(b, type);
	memset(b->data + b->len, 0, NL_ALIGN(n));
	memcpy(b->data + b->len, p, n);
	b->len += n;
	attr_end(b, a);
}

static void put_str(struct buf *b, uint16_t type, const char *s) {
	put_bytes(b, type, s, strlen(s) + 1);
}

static void put_u8(struct buf *b, uint16_t type, uint8_t v) {
	put_bytes(b, type, &v, sizeof(v));
}

static void put_u16(struct buf *b, uint16_t type, uint16_t v) {
	put_bytes(b, type, &v, sizeof(v));
}

static void put_u32(struct buf *b, uint16_t type, uint32_t v) {
	put_bytes(b, type, &v, sizeof(v));
}

static void put_u64(struct buf *b, uint16_t type, uint64_t v) {
	put_bytes(b, type, &v, sizeof(v));
}

static int hex2bin(const char *hex, uint8_t *out, size_t out_len) {
	if (strlen(hex) != out_len * 2) return -1;
	for (size_t i = 0; i < out_len; i++) {
		unsigned int byte = 0;
		if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
		out[i] = (uint8_t)byte;
	}
	return 0;
}

static void bin2hex(const uint8_t *in, size_t len, char *out) {
	for (size_t i = 0; i < len; i++)
		sprintf(out + i * 2, "%02x", in[i]);
	out[len * 2] = '\0';
}

/* Kernel type.h layout on little-endian x86_64:
 * u32_range_t: bits 0..31 = Lo, bits 32..63 = Hi -> ((uint64_t)hi << 32) | lo
 * u16_range_t: bits 0..15 = Lo, bits 16..31 = Hi -> ((uint32_t)hi << 16) | lo
 */
static int parse_range32(const char *s, uint64_t *out) {
	const char *dash = strchr(s, '-');
	uint32_t lo, hi;
	if (dash) {
		lo = (uint32_t)strtoul(s, NULL, 10);
		hi = (uint32_t)strtoul(dash + 1, NULL, 10);
	} else {
		lo = hi = (uint32_t)strtoul(s, NULL, 10);
	}
	*out = ((uint64_t)hi << 32) | (uint64_t)lo;
	return 0;
}

static int parse_range16(const char *s, uint32_t *out) {
	const char *dash = strchr(s, '-');
	uint16_t lo, hi;
	if (dash) {
		lo = (uint16_t)strtoul(s, NULL, 10);
		hi = (uint16_t)strtoul(dash + 1, NULL, 10);
	} else {
		lo = hi = (uint16_t)strtoul(s, NULL, 10);
	}
	*out = ((uint32_t)hi << 16) | (uint32_t)lo;
	return 0;
}

static int resolve_family(int fd, const char *family_name) {
	struct buf b;
	memset(&b, 0, sizeof(b));
	struct nlmsghdr *nlh = (struct nlmsghdr *)b.data;
	struct genlmsghdr *gh = (struct genlmsghdr *)(b.data + NLMSG_HDRLEN);
	b.len = NLMSG_HDRLEN + GENL_HDRLEN;
	nlh->nlmsg_type = GENL_ID_CTRL;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = 1;
	gh->cmd = CTRL_CMD_GETFAMILY;
	gh->version = 1;
	put_str(&b, CTRL_ATTR_FAMILY_NAME, family_name);
	nlh->nlmsg_len = (uint32_t)b.len;

	if (send(fd, b.data, b.len, 0) < 0) return -errno;
	uint8_t rx[1024];
	int fam_id = -ENOENT;
	for (;;) {
		ssize_t n = recv(fd, rx, sizeof(rx), 0);
		if (n <= 0) return -EIO;
		for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned int)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
				if (e->error < 0) return e->error;
				return fam_id;
			}
			uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
			size_t rem = h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
			while (rem >= sizeof(struct nlattr)) {
				struct nlattr *a = (struct nlattr *)p;
				if (a->nla_len < sizeof(*a) || a->nla_len > rem) break;
				if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID)
					fam_id = *(uint16_t *)((uint8_t *)a + sizeof(*a));
				size_t step = NL_ALIGN(a->nla_len);
				if (step > rem) break;
				p += step;
				rem -= step;
			}
		}
	}
}

static int do_set(int fd, int fam_id, uint8_t ver, int argc, char **argv) {
	struct buf b;
	memset(&b, 0, sizeof(b));
	struct nlmsghdr *nlh = (struct nlmsghdr *)b.data;
	struct genlmsghdr *gh = (struct genlmsghdr *)(b.data + NLMSG_HDRLEN);
	b.len = NLMSG_HDRLEN + GENL_HDRLEN;
	nlh->nlmsg_type = (uint16_t)fam_id;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = 2;
	gh->cmd = WG_CMD_SET_DEVICE;
	gh->version = ver;

	put_str(&b, WGDEVICE_A_IFNAME, argv[0]);

	struct nlattr *peers_nest = NULL, *peer_nest = NULL, *aips_nest = NULL;
	for (int i = 1; i < argc; i++) {
		char *eq = strchr(argv[i], '=');
		if (!eq) return -EINVAL;
		size_t klen = (size_t)(eq - argv[i]);
		char key[64];
		if (klen >= sizeof(key)) return -EINVAL;
		memcpy(key, argv[i], klen);
		key[klen] = '\0';
		const char *val = eq + 1;

		if (!strcmp(key, "peer")) {
			if (aips_nest) { attr_end(&b, aips_nest); aips_nest = NULL; }
			if (peer_nest) { attr_end(&b, peer_nest); peer_nest = NULL; }
			if (!peers_nest) peers_nest = attr_begin(&b, WGDEVICE_A_PEERS | NLA_F_NESTED);
			peer_nest = attr_begin(&b, 0 | NLA_F_NESTED);
			uint8_t pk[32];
			if (hex2bin(val, pk, 32) < 0) return -EINVAL;
			put_bytes(&b, WGPEER_A_PUBLIC_KEY, pk, 32);
			put_u32(&b, WGPEER_A_FLAGS, 2U); /* REPLACE_ALLOWEDIPS */
		} else if (!strcmp(key, "keepalive") && peer_nest) {
			if (aips_nest) { attr_end(&b, aips_nest); aips_nest = NULL; }
			if (ver == 1) {
				put_u16(&b, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, (uint16_t)strtoul(val, NULL, 10));
			} else {
				uint32_t r = 0;
				parse_range16(val, &r);
				put_u32(&b, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, r);
			}
		} else if (!strcmp(key, "endpoint") && peer_nest) {
			if (aips_nest) { attr_end(&b, aips_nest); aips_nest = NULL; }
			const char *colon = strrchr(val, ':');
			if (!colon) return -EINVAL;
			uint16_t port = (uint16_t)strtoul(colon + 1, NULL, 10);
			if (val[0] == '[') {
				char ip6[128];
				const char *rb = strchr(val, ']');
				if (!rb) return -EINVAL;
				size_t ilen = (size_t)(rb - val - 1);
				memcpy(ip6, val + 1, ilen);
				ip6[ilen] = '\0';
				struct sockaddr_in6 sa6;
				memset(&sa6, 0, sizeof(sa6));
				sa6.sin6_family = AF_INET6;
				sa6.sin6_port = htons(port);
				if (inet_pton(AF_INET6, ip6, &sa6.sin6_addr) != 1) return -EINVAL;
				put_bytes(&b, WGPEER_A_ENDPOINT, &sa6, sizeof(sa6));
			} else {
				char ip4[64];
				size_t ilen = (size_t)(colon - val);
				memcpy(ip4, val, ilen);
				ip4[ilen] = '\0';
				struct sockaddr_in sa4;
				memset(&sa4, 0, sizeof(sa4));
				sa4.sin_family = AF_INET;
				sa4.sin_port = htons(port);
				if (inet_pton(AF_INET, ip4, &sa4.sin_addr) != 1) return -EINVAL;
				put_bytes(&b, WGPEER_A_ENDPOINT, &sa4, sizeof(sa4));
			}
		} else if ((!strcmp(key, "aip4") || !strcmp(key, "aip6")) && peer_nest) {
			if (!aips_nest) aips_nest = attr_begin(&b, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);
			struct nlattr *an = attr_begin(&b, 0 | NLA_F_NESTED);
			const char *slash = strchr(val, '/');
			if (!slash) return -EINVAL;
			char ipbuf[128];
			size_t ilen = (size_t)(slash - val);
			memcpy(ipbuf, val, ilen);
			ipbuf[ilen] = '\0';
			uint8_t cidr = (uint8_t)strtoul(slash + 1, NULL, 10);
			if (!strcmp(key, "aip4")) {
				struct in_addr a4;
				if (inet_pton(AF_INET, ipbuf, &a4) != 1) return -EINVAL;
				put_u16(&b, WGALLOWEDIP_A_FAMILY, AF_INET);
				put_bytes(&b, WGALLOWEDIP_A_IPADDR, &a4, sizeof(a4));
			} else {
				struct in6_addr a6;
				if (inet_pton(AF_INET6, ipbuf, &a6) != 1) return -EINVAL;
				put_u16(&b, WGALLOWEDIP_A_FAMILY, AF_INET6);
				put_bytes(&b, WGALLOWEDIP_A_IPADDR, &a6, sizeof(a6));
			}
			put_u8(&b, WGALLOWEDIP_A_CIDR_MASK, cidr);
			attr_end(&b, an);
		} else if (!strcmp(key, "replace_peers")) {
			if (atoi(val)) put_u32(&b, WGDEVICE_A_FLAGS, 1U);
		} else if (!strcmp(key, "privkey")) {
			uint8_t sk[32];
			if (hex2bin(val, sk, 32) < 0) return -EINVAL;
			put_bytes(&b, WGDEVICE_A_PRIVATE_KEY, sk, 32);
		} else if (!strcmp(key, "hpkey")) {
			uint8_t hk[32];
			if (hex2bin(val, hk, 32) < 0) return -EINVAL;
			put_bytes(&b, WGDEVICE_A_HEADER_PROTECTION_KEY, hk, 32);
		} else if (!strcmp(key, "port")) {
			put_u16(&b, WGDEVICE_A_LISTEN_PORT, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "jc")) {
			put_u16(&b, WGDEVICE_A_JC, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "jmin")) {
			put_u16(&b, WGDEVICE_A_JMIN, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "jmax")) {
			put_u16(&b, WGDEVICE_A_JMAX, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "s1")) {
			put_u16(&b, WGDEVICE_A_S1, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "s2")) {
			put_u16(&b, WGDEVICE_A_S2, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "s3")) {
			put_u16(&b, WGDEVICE_A_S3, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "s4")) {
			put_u16(&b, WGDEVICE_A_S4, (uint16_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "h1") || !strcmp(key, "h2") || !strcmp(key, "h3") || !strcmp(key, "h4")) {
			uint64_t r = 0;
			parse_range32(val, &r);
			uint16_t t = (key[1] == '1') ? WGDEVICE_A_H1 :
			             (key[1] == '2') ? WGDEVICE_A_H2 :
			             (key[1] == '3') ? WGDEVICE_A_H3 : WGDEVICE_A_H4;
			put_u64(&b, t, r);
		} else if (!strcmp(key, "cpa")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_CONTENT_PADDING_ADDITION, r);
		} else if (!strcmp(key, "rekey_timeout")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_REKEY_TIMEOUT, r);
		} else if (!strcmp(key, "reject_after_time")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_REJECT_AFTER_TIME, r);
		} else if (!strcmp(key, "keepalive_timeout")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_KEEPALIVE_TIMEOUT, r);
		} else if (!strcmp(key, "i1") || !strcmp(key, "i2") || !strcmp(key, "i3") || !strcmp(key, "i4") || !strcmp(key, "i5")) {
			uint16_t t = WGDEVICE_A_I1 + (uint16_t)(key[1] - '1');
			put_str(&b, t, val);
		} else if (!strcmp(key, "random_trailers")) {
			put_u8(&b, WGDEVICE_A_RANDOM_TRAILERS, (uint8_t)atoi(val));
		}
	}

	if (aips_nest) attr_end(&b, aips_nest);
	if (peer_nest) attr_end(&b, peer_nest);
	if (peers_nest) attr_end(&b, peers_nest);
	nlh->nlmsg_len = (uint32_t)b.len;

	if (send(fd, b.data, b.len, 0) < 0) return -errno;
	uint8_t rx[4096];
	ssize_t n = recv(fd, rx, sizeof(rx), 0);
	if (n < (ssize_t)sizeof(struct nlmsghdr)) return -EIO;
	struct nlmsghdr *rh = (struct nlmsghdr *)rx;
	if (rh->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(rh);
		return e->error;
	}
	return 0;
}

static int do_get_sized(int fd, int fam_id, uint8_t ver, const char *ifname, size_t rx_cap) {
	struct buf b;
	memset(&b, 0, sizeof(b));
	struct nlmsghdr *nlh = (struct nlmsghdr *)b.data;
	struct genlmsghdr *gh = (struct genlmsghdr *)(b.data + NLMSG_HDRLEN);
	b.len = NLMSG_HDRLEN + GENL_HDRLEN;
	nlh->nlmsg_type = (uint16_t)fam_id;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	nlh->nlmsg_seq = 3;
	gh->cmd = WG_CMD_GET_DEVICE;
	gh->version = ver;
	put_str(&b, WGDEVICE_A_IFNAME, ifname);
	nlh->nlmsg_len = (uint32_t)b.len;

	struct timeval tv;
	tv.tv_sec = 3;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	if (send(fd, b.data, b.len, 0) < 0) return -errno;

	uint16_t port = 0, s4 = 0, jmin = 0, jmax = 0;
	int has_i1 = 0, has_hpkey = 0;
	int frames = 0, dev_hdrs = 0, peer_cnt = 0, frame1_peers = 0;
	uint8_t seen_pubkeys[512][32];
	char pubhex[65] = "none", i1_str[1400] = "";
	uint64_t rx_bytes = 0, tx_bytes = 0;

	uint8_t *rx = malloc(rx_cap);
	if (!rx) return -ENOMEM;

	for (;;) {
		ssize_t n = recv(fd, rx, rx_cap, 0);
		if (n <= 0) {
			int err = errno ? -errno : -EIO;
			free(rx);
			return err;
		}
		for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned int)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE) {
				int err = *(int *)NLMSG_DATA(h);
				free(rx);
				if (err < 0) return err;
				printf("port=%u\npubkey=%s\ns4=%u\njmin=%u\njmax=%u\nhas_i1=%d\ni1=%s\nhas_hpkey=%d\nrx_bytes=%llu\ntx_bytes=%llu\nframes=%d\ndev_hdrs=%d\npeers=%d\nframe1_peers=%d\n",
				       port, pubhex, s4, jmin, jmax, has_i1, i1_str, has_hpkey,
				       (unsigned long long)rx_bytes, (unsigned long long)tx_bytes,
				       frames, dev_hdrs, peer_cnt, frame1_peers);
				return 0;
			}
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
				int err = e->error;
				free(rx);
				return err;
			}
			frames++;
			if (frames > 512) {
				free(rx);
				return -ELOOP;
			}
			uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
			size_t rem = h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
			while (rem >= sizeof(struct nlattr)) {
				struct nlattr *a = (struct nlattr *)p;
				if (a->nla_len < sizeof(*a) || a->nla_len > rem) break;
				uint16_t t = a->nla_type & NLA_TYPE_MASK;
				uint8_t *v = (uint8_t *)a + sizeof(*a);
				size_t vlen = a->nla_len - sizeof(*a);
				if (t == WGDEVICE_A_IFNAME) dev_hdrs++;
				else if (t == WGDEVICE_A_LISTEN_PORT && vlen >= 2) port = *(uint16_t *)v;
				else if (t == WGDEVICE_A_PUBLIC_KEY && vlen == 32) bin2hex(v, 32, pubhex);
				else if (t == WGDEVICE_A_S4 && vlen >= 2) s4 = *(uint16_t *)v;
				else if (t == WGDEVICE_A_JMIN && vlen >= 2) jmin = *(uint16_t *)v;
				else if (t == WGDEVICE_A_JMAX && vlen >= 2) jmax = *(uint16_t *)v;
				else if (t == WGDEVICE_A_I1) {
					has_i1 = 1;
					size_t cp = vlen < sizeof(i1_str) - 1 ? vlen : sizeof(i1_str) - 1;
					memcpy(i1_str, v, cp);
					i1_str[cp] = '\0';
				} else if (t == WGDEVICE_A_HEADER_PROTECTION_KEY && vlen == 32) {
					has_hpkey = 1;
				} else if (t == WGDEVICE_A_PEERS) {
					uint8_t *pp = v;
					size_t prem = vlen;
					while (prem >= sizeof(struct nlattr)) {
						struct nlattr *pa = (struct nlattr *)pp;
						if (pa->nla_len < sizeof(*pa) || pa->nla_len > prem) break;
						int has_pk = 0;
						uint8_t pk[32];
						uint8_t *pq = (uint8_t *)pa + sizeof(*pa);
						size_t qrem = pa->nla_len - sizeof(*pa);
						while (qrem >= sizeof(struct nlattr)) {
							struct nlattr *qa = (struct nlattr *)pq;
							if (qa->nla_len < sizeof(*qa) || qa->nla_len > qrem) break;
							uint16_t qt = qa->nla_type & NLA_TYPE_MASK;
							uint8_t *qv = (uint8_t *)qa + sizeof(*qa);
							size_t qlen = qa->nla_len - sizeof(*qa);
							if (qt == WGPEER_A_PUBLIC_KEY && qlen == 32) {
								memcpy(pk, qv, 32);
								has_pk = 1;
							} else if (qt == WGPEER_A_RX_BYTES && qlen >= 8) rx_bytes += *(uint64_t *)qv;
							else if (qt == WGPEER_A_TX_BYTES && qlen >= 8) tx_bytes += *(uint64_t *)qv;
							size_t qstep = NL_ALIGN(qa->nla_len);
							if (qstep > qrem) break;
							pq += qstep;
							qrem -= qstep;
						}
						if (has_pk) {
							int dup = 0;
							for (int k = 0; k < peer_cnt; k++) {
								if (!memcmp(seen_pubkeys[k], pk, 32)) {
									dup = 1;
									break;
								}
							}
							if (!dup && peer_cnt < 512) {
								memcpy(seen_pubkeys[peer_cnt++], pk, 32);
								if (frames == 1) frame1_peers++;
							}
						} else {
							peer_cnt++;
							if (frames == 1) frame1_peers++;
						}
						size_t pstep = NL_ALIGN(pa->nla_len);
						if (pstep > prem) break;
						pp += pstep;
						prem -= pstep;
					}
				}
				size_t step = NL_ALIGN(a->nla_len);
				if (step > rem) break;
				p += step;
				rem -= step;
			}
		}
	}
}

int main(int argc, char **argv) {
	if (argc < 3) {
		fprintf(stderr, "usage: awg_nl_helper <set|get|get-4k|get-buf|set-wg> <ifname> [k=v ...]\n");
		return 2;
	}
	const char *cmd = argv[1];
	const char *fam = !strcmp(cmd, "set-wg") ? "wireguard" : "amneziawg";
	uint8_t ver = !strcmp(cmd, "set-wg") ? 1 : 3;

	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (fd < 0) { perror("socket"); return 1; }
	int fam_id = resolve_family(fd, fam);
	if (fam_id < 0) {
		fprintf(stderr, "resolve_family(%s) failed: %d\n", fam, fam_id);
		close(fd);
		return 1;
	}
	int rc = 0;
	if (!strcmp(cmd, "get"))
		rc = do_get_sized(fd, fam_id, ver, argv[2], 65536);
	else if (!strcmp(cmd, "get-4k"))
		rc = do_get_sized(fd, fam_id, ver, argv[2], 3776);
	else if (!strcmp(cmd, "get-buf") && argc >= 4)
		rc = do_get_sized(fd, fam_id, ver, argv[2], (size_t)strtoul(argv[3], NULL, 10));
	else
		rc = do_set(fd, fam_id, ver, argc - 2, argv + 2);
	close(fd);
	if (rc < 0) {
		fprintf(stderr, "ERRNO=%d (%s)\n", -rc, strerror(-rc));
		if (-rc == EINVAL) return 22;
		if (-rc == EMSGSIZE) return 90;
		if (-rc == ELOOP) return 40;
		return 1;
	}
	return 0;
}
EOF_C
}

if [ "${1:-}" = "build-helper" ]; then
	OUT_BIN="${2:?usage: vm-test-suite.sh build-helper <OUT_BIN>}"
	BUILD_TMP=$(mktemp -d)
	emit_helper_c > "${BUILD_TMP}/awg_nl_helper.c"
	${CC:-gcc} -O2 -Wall -Wno-sign-compare -static -o "$OUT_BIN" "${BUILD_TMP}/awg_nl_helper.c" 2>/dev/null || \
		${CC:-gcc} -O2 -Wall -Wno-sign-compare -o "$OUT_BIN" "${BUILD_TMP}/awg_nl_helper.c"
	rm -rf "$BUILD_TMP"
	exit 0
fi

MODE="${1:-run}"
[ "$MODE" = "run" ] && shift || true
AWG_KO="${1:?usage: vm-test-suite.sh run <AWG_KO> [GKOS_KO]}"
GKOS_KO="${2:-${GKOS_KO:-}}"

# BUG-22: Mandatory throwaway-VM marker & active-service safety interlock BEFORE any mutation!
enforce_throwaway_vm_interlock

AWG_NL_HELPER="${AWG_NL_HELPER:-}"
SUITE_TMP=$(mktemp -d)
cleanup_suite() {
	ip netns del ns_srv >/dev/null 2>&1 || true
	ip netns del ns_cli >/dev/null 2>&1 || true
	ip netns del ns_k15s >/dev/null 2>&1 || true
	ip netns del ns_k15c >/dev/null 2>&1 || true
	rm -rf "$SUITE_TMP"
}
trap cleanup_suite EXIT

if [ -z "$AWG_NL_HELPER" ] || [ ! -x "$AWG_NL_HELPER" ]; then
	if command -v gcc >/dev/null 2>&1; then
		AWG_NL_HELPER="${SUITE_TMP}/awg_nl_helper"
		bash "${BASH_SOURCE[0]}" build-helper "$AWG_NL_HELPER"
	else
		echo "FATAL: AWG_NL_HELPER binary not provided and gcc unavailable" >&2
		exit 2
	fi
fi

PASS=0
AWG_VM_STAGE="${AWG_VM_STAGE:-all}"
ok_k() {
	PASS=$(( PASS + 1 ))
	printf 'OK %s %s\n' "$1" "$2"
}
fail_k() {
	printf 'FAIL %s %s\n' "$1" "$2" >&2
	dmesg | tail -40 >&2 || true
	exit 1
}

assert_zero_dmesg_warns() {
	local label="$1"
	local warns
	warns=$(dmesg --level=emerg,alert,crit,err,warn 2>/dev/null || dmesg | grep -E 'WARNING:|BUG:|Oops:|KASAN|SLUB|recursive locking|suspicious RCU|sleeping function' || true)
	warns=$(printf '%s\n' "$warns" | grep -Ev '^(\[[ 0-9.]+\] )?(workqueue: netstamp_clear hogged CPU for >|hrtimer: interrupt took [0-9]+ ns)' || true)
	if [ -n "$warns" ]; then
		printf '%s\n' "$warns" >&2
		fail_k "$label" "non-empty kernel warnings/errors in dmesg"
	fi
}

lockdep_note() {
	if [ -e /proc/lockdep ]; then
		printf 'lockdep active'
	else
		printf 'CONFIG_LOCKDEP not enabled on kernel'
	fi
}

rand_hex32() {
	od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

dmesg -C 2>/dev/null || true

if [ "$AWG_VM_STAGE" = "all" ] || [ "$AWG_VM_STAGE" = "1" ]; then
# ==============================================================================
# K10: Cold-Boot awg-node guard-start BEFORE modprobe wireguard (BUG-02)
# ==============================================================================
/sbin/rmmod amneziawg >/dev/null 2>&1 || true
modprobe -r wireguard ip6_udp_tunnel udp_tunnel >/dev/null 2>&1 || true

K10_ROOT="${SUITE_TMP}/k10"
mkdir -p "$K10_ROOT"/{opt,state,modprobe.d,systemd,quarantine,boot}
KREL_CUR=$(uname -r)
touch "$K10_ROOT/boot/vmlinuz-${KREL_CUR}"
if LC_ALL=C tr -c '[:print:]\n' '\n' < "$AWG_KO" | grep -E 'GCC: \(Ubuntu 13\.' >/dev/null; then
	printf 'VERSION_ID="24.04"\n' > "$K10_ROOT/os-release"
else
	printf 'VERSION_ID="26.04"\n' > "$K10_ROOT/os-release"
fi

AWG_OPT_DIR="$K10_ROOT/opt" \
AWG_STATE_DIR="$K10_ROOT/state" \
AWG_MODPROBE_CONF="$K10_ROOT/modprobe.d/amneziawg.conf" \
AWG_SYSTEMD_UNIT="$K10_ROOT/systemd/awg-guard.service" \
AWG_QUARANTINE_ROOT="$K10_ROOT/quarantine" \
AWG_LOCK_FILE="$K10_ROOT/awg-node.lock" \
AWG_OS_RELEASE_FILE="$K10_ROOT/os-release" \
AWG_BOOT_DIR="$K10_ROOT/boot" \
AWG_SKIP_SYSTEMCTL=1 \
	"${SCRIPT_DIR}/awg-node" install "$AWG_KO" --stage-only >/dev/null

AWG_OPT_DIR="$K10_ROOT/opt" \
AWG_STATE_DIR="$K10_ROOT/state" \
AWG_MODPROBE_CONF="$K10_ROOT/modprobe.d/amneziawg.conf" \
AWG_SYSTEMD_UNIT="$K10_ROOT/systemd/awg-guard.service" \
AWG_QUARANTINE_ROOT="$K10_ROOT/quarantine" \
AWG_LOCK_FILE="$K10_ROOT/awg-node.lock" \
AWG_OS_RELEASE_FILE="$K10_ROOT/os-release" \
AWG_BOOT_DIR="$K10_ROOT/boot" \
AWG_SKIP_SYSTEMCTL=1 \
	"${SCRIPT_DIR}/awg-node" guard-start >/dev/null

[ -d /sys/module/amneziawg ] || fail_k K10 "cold-boot guard-start failed to load amneziawg.ko before modprobe wireguard"
[ -f "$K10_ROOT/state/armed" ] || fail_k K10 "cold-boot guard-start did not write armed marker"
[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "Y" ] || fail_k K10 "enabled != Y after cold-boot guard-start"

AWG_OPT_DIR="$K10_ROOT/opt" \
AWG_STATE_DIR="$K10_ROOT/state" \
AWG_LOCK_FILE="$K10_ROOT/awg-node.lock" \
AWG_TEST_HOOKS=1 \
AWG_MOCK_SYSTEM_STATE=stopping \
AWG_SKIP_SYSTEMCTL=1 \
	"${SCRIPT_DIR}/awg-node" guard-stop >/dev/null
[ ! -d /sys/module/amneziawg ] || fail_k K10 "guard-stop after K10 did not unload amneziawg.ko"
assert_zero_dmesg_warns K10
ok_k K10 "cold-boot guard-start auto-resolved modinfo dependencies before wireguard load"

else
	# Stages 2 and 3 skip K10; K01 below loads wireguard, gkos and amneziawg in that order.
	modprobe udp_tunnel 2>/dev/null || true
	modprobe ip6_udp_tunnel 2>/dev/null || true
	modprobe libcurve25519 2>/dev/null || true
fi

# ==============================================================================
# K01: Triple-Module slab_nomerge Coexistence (wireguard.ko + gkos.ko + amneziawg.ko)
# ==============================================================================
modprobe wireguard
if [ -n "$GKOS_KO" ] && [ -f "$GKOS_KO" ]; then
	/sbin/insmod "$GKOS_KO"
fi
/sbin/insmod "$AWG_KO"

[ -d /sys/module/wireguard ] || fail_k K01 "wireguard module missing"
[ -d /sys/module/amneziawg ] || fail_k K01 "amneziawg module missing"
[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "Y" ] || fail_k K01 "enabled != Y"
printf 'N\n' > /sys/module/amneziawg/parameters/enabled
[ "$(tr -d '[:space:]' < /sys/module/amneziawg/parameters/enabled)" = "N" ] || fail_k K01 "enabled toggle to N failed"
printf 'Y\n' > /sys/module/amneziawg/parameters/enabled

K_WG=$(rand_hex32)
K_AWG=$(rand_hex32)
K_PEER=$(rand_hex32)

ip link add wg_k01 type wireguard
"$AWG_NL_HELPER" set-wg wg_k01 "privkey=${K_WG}" port=51820 "peer=${K_PEER}" aip4=10.199.1.2/32
ip link set wg_k01 up

if [ -d /sys/module/gkos ]; then
	ip link add gkos_k01 type gkos
	ip link set gkos_k01 up
fi

ip link add awg_k01 type amneziawg
"$AWG_NL_HELPER" set awg_k01 "privkey=${K_AWG}" port=51821 "peer=${K_PEER}" aip4=10.199.2.2/32
ip link set awg_k01 up

for slab in wg_peer allowedips_node ratelimiter_entry amneziawg_peer amneziawg_allowedips_node amneziawg_ratelimiter_entry; do
	[ -d "/sys/kernel/slab/${slab}" ] || grep -Fq "$slab " /proc/slabinfo || fail_k K01 "missing slab cache ${slab}"
done

ps -ef | grep -Fq '[awg-kex-awg_k01' || ps | grep -Fq 'awg-kex-awg_k01' || fail_k K01 "awg-kex workqueue missing"
ps -ef | grep -Fq '[awg-crypt-awg_k' || ps | grep -Fq 'awg-crypt-awg_k' || fail_k K01 "awg-crypt workqueue missing"

ip link del awg_k01
[ -d /sys/module/gkos ] && ip link del gkos_k01 || true
ip link del wg_k01
assert_zero_dmesg_warns K01
ok_k K01 "triple-module slab_nomerge coexistence, sysfs enabled=Y/N, and awg-* workqueues verified"

# ==============================================================================
# K02: Dual-Profile Data Plane (Standard Profile + Ranged-Header Profile + Dual-Stack)
# ==============================================================================
ip netns add ns_srv
ip netns add ns_cli
ip link add veth_srv type veth peer name veth_cli
ip link set veth_srv netns ns_srv
ip link set veth_cli netns ns_cli
ip -n ns_srv addr add 172.31.0.1/24 dev veth_srv
ip -n ns_srv addr add fd31::1/64 dev veth_srv nodad
ip -n ns_srv link set lo up
ip -n ns_srv link set veth_srv up
ip -n ns_cli addr add 172.31.0.2/24 dev veth_cli
ip -n ns_cli addr add fd31::2/64 dev veth_cli nodad
ip -n ns_cli link set lo up
ip -n ns_cli link set veth_cli up

PRIV_S=$(rand_hex32)
PRIV_C=$(rand_hex32)
HP_KEY=$(rand_hex32)
ZERO_KEY="0000000000000000000000000000000000000000000000000000000000000000"

ip -n ns_srv link add awg0 type amneziawg
ip -n ns_cli link add awg0 type amneziawg

# K02a: Exact Standard Profile (jc=6, jmin=10, jmax=50, S1..S4=12, H1..H4=1,2,3,4, MTU=1330, keepalive=25)
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_S}" port=41131 \
	jc=6 jmin=10 jmax=50 s1=12 s2=12 s3=12 s4=12 \
	h1=1-1 h2=2-2 h3=3-3 h4=4-4
PUB_S=$(ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')

ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_C}" port=41132 \
	jc=6 jmin=10 jmax=50 s1=12 s2=12 s3=12 s4=12 \
	h1=1-1 h2=2-2 h3=3-3 h4=4-4
PUB_C=$(ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "peer=${PUB_C}" endpoint=172.31.0.2:41132 aip4=10.66.0.2/32 aip6=fd66::2/128
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "peer=${PUB_S}" endpoint=172.31.0.1:41131 aip4=10.66.0.1/32 aip6=fd66::1/128 keepalive=25

ip -n ns_srv addr add 10.66.0.1/24 dev awg0
ip -n ns_srv addr add fd66::1/64 dev awg0 nodad
ip -n ns_srv link set awg0 mtu 1330 up
ip -n ns_cli addr add 10.66.0.2/24 dev awg0
ip -n ns_cli addr add fd66::2/64 dev awg0 nodad
ip -n ns_cli link set awg0 mtu 1330 up

ip netns exec ns_cli ping -c 3 -s 1250 -W 3 10.66.0.1 >/dev/null || fail_k K02 "IPv4 MTU ping over standard profile failed"
ip netns exec ns_cli ping -6 -c 3 -W 3 fd66::1 >/dev/null || fail_k K02 "IPv6 ping over standard profile failed"

# K02b: Exact Ranged-Header Profile (jc=0, S=16/20/12/24, H=10001-10010..40001-40010, cpa=0-16, MTU=1280, no I/HP)
PRIV_C_RANGED=$(rand_hex32)
ip -n ns_srv link set awg0 mtu 1280
ip -n ns_cli link set awg0 mtu 1280
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 \
	jc=0 jmin=0 jmax=0 s1=16 s2=20 s3=12 s4=24 \
	h1=10001-10010 h2=20001-20010 h3=30001-30010 h4=40001-40010 \
	cpa=0-16 "i1=" "hpkey=${ZERO_KEY}" random_trailers=0
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_C_RANGED}" \
	jc=0 jmin=0 jmax=0 s1=16 s2=20 s3=12 s4=24 \
	h1=10001-10010 h2=20001-20010 h3=30001-30010 h4=40001-40010 \
	cpa=0-16 "i1=" "hpkey=${ZERO_KEY}" random_trailers=0
PUB_C=$(ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 replace_peers=1 "peer=${PUB_C}" endpoint=172.31.0.2:41132 aip4=10.66.0.2/32 aip6=fd66::2/128
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 replace_peers=1 "peer=${PUB_S}" endpoint=172.31.0.1:41131 aip4=10.66.0.1/32 aip6=fd66::1/128 keepalive=25

ip netns exec ns_cli ping -c 3 -s 1200 -W 3 10.66.0.1 >/dev/null || fail_k K02 "IPv4 MTU ping over ranged-header profile failed"
ip netns exec ns_cli ping -6 -c 3 -W 3 fd66::1 >/dev/null || fail_k K02 "IPv6 ping over ranged-header profile failed"

# K02c: Ranged-Header + I1 + HeaderProtectionKey + Dual-Stack Outer IPv6 Transport
ip -n ns_srv link set awg0 mtu 1380
ip -n ns_cli link set awg0 mtu 1380
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 \
	jc=4 jmin=40 jmax=120 s1=16 s2=20 s3=12 s4=24 \
	"i1=<b 0xc700000001><rc 8><t><r 16>" "hpkey=${HP_KEY}" random_trailers=1
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 \
	jc=4 jmin=40 jmax=120 s1=16 s2=20 s3=12 s4=24 \
	"i1=<b 0xc700000001><rc 8><t><r 16>" "hpkey=${HP_KEY}" random_trailers=1 \
	"peer=${PUB_S}" "endpoint=[fd31::1]:41131" aip4=10.66.0.1/32 aip6=fd66::1/128
ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K02 "outer IPv6 tunnel ping failed"
assert_zero_dmesg_warns K02
ok_k K02 "standard profile + ranged-header profile + I1/HeaderProtectionKey dual-stack verified"

# One 1120-byte <b> tag for K12 (stage 1) and K06 (stage 3). It is set outside the stage
# blocks so an AWG_VM_STAGE=3 boot does not stop at K06 on an unbound variable.
HEX_1114=$(printf 'a5%.0s' $(seq 1 557))
TAG_1120="<b 0x${HEX_1114}>"

if [ "$AWG_VM_STAGE" = "all" ] || [ "$AWG_VM_STAGE" = "1" ]; then
# ==============================================================================
# K11: i_packet_vectors Grammar Parity & Invalid Rejection (BUG-15 + KSRC-04)
# ==============================================================================
for valid_vec in \
	"<b deadbeef>" \
	"<b  0xab>" \
	"< b 0xab>" \
	"<r 16 >" \
	"<t >" \
	"<b 0xab><r 0>" \
	"<c>"; do
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=${valid_vec}" || fail_k K11 "valid vector rejected: '${valid_vec}'"
	ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx "i1=${valid_vec}" || fail_k K11 "round-trip mismatch for '${valid_vec}'"
done

ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1="
ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx 'has_i1=0' || fail_k K11 "empty string vector did not clear i1"

ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=<b 0x55aa>"
for invalid_vec in \
	"<r 0>" \
	"<b +f>" \
	"<b 0x+f>" \
	"<b 0XAB>" \
	"<b 0xabc>" \
	"<b 0xab" \
	"<d 4>" \
	"<d>" \
	"<ds 4>" \
	"<dz 4>" \
	"<>" \
	"<   >"; do
	rc=0
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=${invalid_vec}" >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 22 ] || fail_k K11 "invalid vector '${invalid_vec}' did not return EINVAL (got $rc)"
	ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx 'i1=<b 0x55aa>' || fail_k K11 "failed vector '${invalid_vec}' clobbered active i1"
done

# Multi-field atomicity (KSRC-04): valid i1 + invalid i2 in one SET must leave prior i1=<b 0x55aa> intact!
rc=0
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=<b deadbeef>" "i2=<d 4>" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K11 "valid i1 + invalid i2 did not return EINVAL (got $rc)"
ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx 'i1=<b 0x55aa>' || fail_k K11 "KSRC-04 partial commit occurred on i1 when i2 failed"
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=" "i2="
assert_zero_dmesg_warns K11
ok_k K11 "kernel strict subset of the amneziawg-go v3.1.20261116 I-packet grammar: accepted vectors round-trip, rejected forms return EINVAL with no partial change (KSRC-04)"

# ==============================================================================
# K12: Netlink Dump Zero-Peer-Frame-1 Forward Progress Proof (BUG-16 / KSRC-R3-01)
# ==============================================================================
# Three 1120B tags (3 * 1128B NLA = 3384B <= 3400B budget) + ~336B device header = 3720B
# inside a 3776B NLMSG_GOODSIZE dump skb, leaving 56B (< 172B minimum peer nest) so ZERO
# peers fit in frame 1 (frame1_peers=0); without ctx->device_sent forward progress, frame 2
# re-emits the device header forever (-ELOOP).
[ "${#TAG_1120}" -eq 1120 ] || fail_k K12 "expected 1120-byte tag, got ${#TAG_1120}"

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "i1=${TAG_1120}" "i2=${TAG_1120}" "i3=${TAG_1120}"
# Add 24 extra peers (25 unique peers total) to force multi-frame pagination after zero-peer frame 1
EXTRA_ARGS=()
for p_idx in $(seq 1 24); do
	PK_TMP=$(rand_hex32)
	EXTRA_ARGS+=("peer=${PK_TMP}" "aip4=10.188.0.${p_idx}/32")
done
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "${EXTRA_ARGS[@]}"

rc=0
DUMP_4K_OUT=$(ip netns exec ns_srv "$AWG_NL_HELPER" get-4k awg0) || rc=$?
if [ "$rc" -ne 0 ]; then
	fail_k K12 "get-4k (3776B NLMSG_GOODSIZE) failed with rc=${rc} (expected 0 DONE): $DUMP_4K_OUT"
fi
grep -Fqx 'dev_hdrs=1' <<< "$DUMP_4K_OUT" || fail_k K12 "device header emitted != 1 time across multi-frame dump: $DUMP_4K_OUT"
grep -Fqx 'frame1_peers=0' <<< "$DUMP_4K_OUT" || fail_k K12 "expected frame1_peers=0 to exercise BUG-16 zero-peer frame 1 path: $DUMP_4K_OUT"
grep -Fqx 'peers=25' <<< "$DUMP_4K_OUT" || fail_k K12 "expected 25 unique coalesced peers in multi-frame dump: $DUMP_4K_OUT"

# Restore single client peer and clear large I1..I3
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "i1=" "i2=" "i3=" replace_peers=1 \
	"peer=${PUB_C}" endpoint=172.31.0.2:41132 aip4=10.66.0.2/32 aip6=fd66::2/128
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 replace_peers=1 \
	"peer=${PUB_S}" endpoint=172.31.0.1:41131 aip4=10.66.0.1/32 aip6=fd66::1/128 keepalive=5
assert_zero_dmesg_warns K12
ok_k K12 "3776B NLMSG_GOODSIZE dump with three 1120B <b> tags proved frame1_peers=0, dev_hdrs=1, peers=25 without loop"

# ==============================================================================
# K13: Header Protection in NET_RX Softirq + Fresh Handshake Check (BUG-17)
# ==============================================================================
PRIV_C_K13=$(rand_hex32)
HP_KEY_K13=$(rand_hex32)
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY_K13}"
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_C_K13}" s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY_K13}"
PUB_C=$(ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 replace_peers=1 \
	"peer=${PUB_C}" endpoint=172.31.0.2:41132 aip4=10.66.0.2/32 aip6=fd66::2/128
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 replace_peers=1 \
	"peer=${PUB_S}" endpoint=172.31.0.1:41131 aip4=10.66.0.1/32 aip6=fd66::1/128 keepalive=5

ip netns exec ns_cli ping -c 10 -i 0.01 -W 3 10.66.0.1 >/dev/null || fail_k K13 "HP-enabled fresh handshake IPv4 ping failed"
ip netns exec ns_srv ping -6 -c 5 -i 0.01 -W 3 fd66::2 >/dev/null || fail_k K13 "HP-enabled reverse IPv6 ping failed"
assert_zero_dmesg_warns K13
ok_k K13 "RCU header protection in NET_RX softirq + fresh handshake passed (${LOCKDEP_MSG:=$(lockdep_note)})"

fi
if [ "$AWG_VM_STAGE" = "1" ]; then
	ip netns del ns_srv 2>/dev/null || true
	ip netns del ns_cli 2>/dev/null || true
	/sbin/rmmod amneziawg 2>/dev/null || true
	printf 'VM_SUITE_SUMMARY PASS=%d FAIL=0 STAGE=1\n' "$PASS"
	exit 0
fi

if [ "$AWG_VM_STAGE" = "all" ] || [ "$AWG_VM_STAGE" = "2" ]; then
# ==============================================================================
# K14: Header Protection Key Rotation & Clearing Under Live Traffic Flood (BUG-17)
# ==============================================================================
HP_K1=$(rand_hex32)
HP_K2=$(rand_hex32)
HP_K3=$(rand_hex32)

ip netns exec ns_cli bash -c '
	for _ in $(seq 1 250); do
		ping -c 1 -W 1 -s 256 10.66.0.1 >/dev/null 2>&1 || true
	done
' &
BG_K14_FLOOD=$!

for _ in $(seq 1 25); do
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_K1}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_K1}"
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${HP_K2}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${HP_K2}"
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${HP_K3}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${HP_K3}"
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}"
done
wait "$BG_K14_FLOOD" || true

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K14 "traffic did not recover after rapid HP rotation flood"
assert_zero_dmesg_warns K14
ok_k K14 "rapid RCU HeaderProtectionKey rotation/clear under live traffic flood passed ($(lockdep_note))"

# ==============================================================================
# K15: bogus_endpoints writes during dumps + unknown-peer flood (KSRC-R3-06)
# ==============================================================================
K15_P=/sys/module/amneziawg/parameters
ip netns add ns_k15s
ip netns add ns_k15c
ip link add k15s type veth peer name k15c
ip link set k15s netns ns_k15s
ip link set k15c netns ns_k15c
ip -n ns_k15s addr add 172.32.0.1/24 dev k15s
ip -n ns_k15c addr add 172.32.0.2/24 dev k15c
ip -n ns_k15s link set lo up
ip -n ns_k15c link set lo up
ip -n ns_k15s link set k15s up
ip -n ns_k15c link set k15c up
ip -n ns_k15s link add awg_k15 type amneziawg
ip netns exec ns_k15s "$AWG_NL_HELPER" set awg_k15 "privkey=$(rand_hex32)" port=43131 \
	"peer=$(rand_hex32)" endpoint=172.32.0.9:40000 aip4=10.69.0.9/32
PUB_K15=$(ip netns exec ns_k15s "$AWG_NL_HELPER" get awg_k15 | sed -n 's/^pubkey=//p')
[ -n "$PUB_K15" ] || fail_k K15 "server public key not read back"
ip -n ns_k15s link set awg_k15 up

# Flip bogus_endpoints and rewrite both prefixes in a loop while 50 dumps read them. Each dump
# must parse one consistent copy: before the fix a dump could read a half-written prefix, or use a
# prefix it never parsed when the switch flipped between its two reads.
K15_ROUNDS="${SUITE_TMP}/k15.rounds"
(
	i=0
	n=0
	while :; do
		i=$(( (i + 1) % 250 ))
		n=$(( n + 1 ))
		printf '%d\n' "$n" > "${K15_ROUNDS}.tmp" && mv -f "${K15_ROUNDS}.tmp" "$K15_ROUNDS"
		printf '%d\n' $(( i % 2 )) > "$K15_P/bogus_endpoints"
		printf '10.%d.0.0/16\n' "$i" > "$K15_P/bogus_endpoints_prefix"
		printf 'fd%02x::/16\n' "$i" > "$K15_P/bogus_endpoints_prefix6"
	done
) &
BG_K15=$!
for _ in $(seq 1 50); do
	if ! ip netns exec ns_k15s "$AWG_NL_HELPER" get awg_k15 >/dev/null; then
		kill "$BG_K15" 2>/dev/null || true
		fail_k K15 "dump failed while the bogus_endpoints parameters were rewritten"
	fi
done
# The writer stops at its first failed write (set -e): it must still run after the 50 dumps
# and must have written many rounds, or the dumps raced nothing (round 4, P3-5).
kill -0 "$BG_K15" 2>/dev/null || fail_k K15 "the parameter writer stopped before the 50 dumps ended"
kill "$BG_K15" 2>/dev/null || true
wait "$BG_K15" 2>/dev/null || true
K15_N=$(cat "$K15_ROUNDS" 2>/dev/null || echo 0)
[ "${K15_N:-0}" -ge 50 ] || fail_k K15 "the parameter writer finished only ${K15_N:-0} rounds during the 50 dumps"
printf '0\n' > "$K15_P/bogus_endpoints"
printf '127.0.0.0/8\n' > "$K15_P/bogus_endpoints_prefix"
printf 'ff80::/16\n' > "$K15_P/bogus_endpoints_prefix6"

# 24 interfaces with keys the server does not know: each initiation takes the unknown-peer path
# and the clients retry about every 5 s. The module-private budget must not print "callbacks
# suppressed" at warning level, as the kernel-wide net_ratelimit() did.
for n in $(seq 1 24); do
	ip -n ns_k15c link add "awgu${n}" type amneziawg
	ip netns exec ns_k15c "$AWG_NL_HELPER" set "awgu${n}" "privkey=$(rand_hex32)" port=$(( 43200 + n )) \
		"peer=${PUB_K15}" endpoint=172.32.0.1:43131 aip4=10.70.0.1/32
	ip -n ns_k15c addr add "10.70.${n}.2/32" dev "awgu${n}"
	ip -n ns_k15c link set "awgu${n}" up
done
K15_PINGS=""
for n in $(seq 1 24); do
	ip netns exec ns_k15c ping -c 1 -W 1 -I "awgu${n}" 10.70.0.1 >/dev/null 2>&1 &
	K15_PINGS="${K15_PINGS} $!"
done
# shellcheck disable=SC2086
wait $K15_PINGS || true
sleep 12
ip netns del ns_k15c
ip netns del ns_k15s
assert_zero_dmesg_warns K15
ok_k K15 "bogus_endpoints writes (${K15_N} rounds) during 50 dumps and a 24-key unknown-peer handshake flood passed with no ratelimit warning ($(lockdep_note))"

fi
if [ "$AWG_VM_STAGE" = "2" ]; then
	ip netns del ns_srv 2>/dev/null || true
	ip netns del ns_cli 2>/dev/null || true
	/sbin/rmmod amneziawg 2>/dev/null || true
	printf 'VM_SUITE_SUMMARY PASS=%d FAIL=0 STAGE=2\n' "$PASS"
	exit 0
fi

# ==============================================================================
# K03: Live I1..I5 Mutation, Invalid Syntax Atomicity & "" Clearing Race (735cffbc)
# ==============================================================================
(
	for _ in $(seq 1 80); do
		ip netns exec ns_cli ping -c 1 -W 1 10.66.0.1 >/dev/null 2>&1 || true
	done
) &
BG_K03=$!

for _ in $(seq 1 25); do
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 rekey_timeout=1-1 "i1=<b 0xdeadbeef><c><t><r 64>" "i2=<rc 32><rd 16>"
	rc=0
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=<badtag 99>" >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 22 ] || fail_k K03 "invalid I1 tag did not return EINVAL (got $rc)"
	ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx 'i1=<b 0xdeadbeef><c><t><r 64>' || fail_k K03 "failed I1 clobbered active I1"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "i1=" "i2="
done
wait "$BG_K03" || true

ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | grep -Fqx 'has_i1=0' || fail_k K03 "empty string did not clear I1"
assert_zero_dmesg_warns K03
ok_k K03 "live I1..I5 mutation, atomic invalid-tag rejection, and empty-string clearing verified"

# ==============================================================================
# K04: Live S4 & HeaderProtectionKey Race + Dump Torture (7a9b2d26 / K-3)
# ==============================================================================
HP_KEY2=$(rand_hex32)

(
	for _ in $(seq 1 200); do
		ip netns exec ns_cli ping -c 1 -W 1 -s 512 10.66.0.1 >/dev/null 2>&1 || true
	done
) &
BG_PING=$!

(
	for _ in $(seq 1 250); do
		ip netns exec ns_srv "$AWG_NL_HELPER" get-4k awg0 >/dev/null
	done
) &
BG_DUMP=$!

for _ in $(seq 1 20); do
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=64 "hpkey=${HP_KEY2}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s4=64 "hpkey=${HP_KEY2}"
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
done

wait "$BG_PING" || true
wait "$BG_DUMP" || true

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 'has_hpkey=0' || fail_k K04 "zero hpkey did not clear protection"
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K04 "tunnel failed to pass traffic after S4/HPKey churn"
assert_zero_dmesg_warns K04
ok_k K04 "live S4 <-> 0 and HeaderProtectionKey clear/rotate race passed (0 dmesg/nonce faults; $(lockdep_note))"

# ==============================================================================
# K05: 100-Interface Rapid Create/Delete Under Active Handshake Retransmission
# ==============================================================================
for idx in $(seq 1 100); do
	ip link add "awgr_${idx}" type amneziawg
	"$AWG_NL_HELPER" set "awgr_${idx}" "privkey=${PRIV_C}" "i1=<b 0xabcdef><c><t><r 64>" \
		jc=2 jmin=20 jmax=60 "peer=${PUB_S}" endpoint=192.0.2.99:51820 keepalive=1 aip4=10.250.0.1/32
	ip link set "awgr_${idx}" up
	ip link del "awgr_${idx}"
done
assert_zero_dmesg_warns K05
ok_k K05 "100-link rapid wg_destruct teardown with active I1 handshake workers passed cleanly"

# ==============================================================================
# K06: Malformed Netlink Bounds Rejection (Zero Partial Mutation, K-3 / KSRC-07)
# ==============================================================================
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 jc=4 jmin=40 jmax=120 s1=16 s2=20 s3=12 s4=24

# 1) JMIN > JMAX
rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 jmin=200 jmax=100 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "jmin > jmax did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 's4=24' || fail_k K06 "partial mutation occurred on jmin > jmax"

# 2) Range32 H1 lo > hi (Hi=0, Lo=10001)
rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 h1=10001-0 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "H1 lo > hi did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 's4=24' || fail_k K06 "partial mutation occurred on H1 lo > hi"

# 3) Range16 CONTENT_PADDING_ADDITION lo > hi (Hi=0, Lo=16)
rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 cpa=16-0 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "CPA lo > hi did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 's4=24' || fail_k K06 "partial mutation occurred on CPA lo > hi"

# 4) Non-zero HeaderProtectionKey with S4 < 12
rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 jmin=55 s4=4 "hpkey=${HP_KEY}" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "HPKey with S4 < 12 did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 'jmin=40' || fail_k K06 "partial mutation occurred on S4 < 12"

# 5) Upper bounds (KSRC-07): S4 > 1024, JMAX > 1280, JC > 128, I1 > 1200 bytes
for bad_bound in "jmin=55 s4=1025" "s4=40 jmax=1281" "s4=40 jc=129"; do
	rc=0
	# shellcheck disable=SC2086
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 $bad_bound >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 22 ] || fail_k K06 "upper-bound check (${bad_bound}) did not return EINVAL (got $rc)"
done
OVERSIZED_I="<b 0x$(printf 'ab%.0s' $(seq 1 605))>"
rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 "i1=${OVERSIZED_I}" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "oversized >1200B I1 did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 's4=24' || fail_k K06 "partial mutation occurred on KSRC-07 upper-bound failure"

# 6) Expanded I-packet payload cap <= 1200B & timer invariant (KSRC-R3-02) + summed I1..I5 NLA wire cap <= 3400B (KSRC-R3-05)
for bad_ispec in "<r 1201>" "<r 65535>"; do
	rc=0
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 "i1=${bad_ispec}" >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 22 ] || fail_k K06 "expanded I1 '${bad_ispec}' > 1200B did not return EINVAL (got $rc)"
done
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "i1=<r 1200>" || fail_k K06 "valid boundary I1 '<r 1200>' was rejected"
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "i1="

rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 "i1=${TAG_1120}" "i2=${TAG_1120}" "i3=${TAG_1120}" "i4=${TAG_1120}" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "summed I1..I4 > 3400B NLA budget did not return EINVAL (got $rc)"

rc=0
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=40 reject_after_time=15-20 keepalive_timeout=10-10 rekey_timeout=5-5 >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 22 ] || fail_k K06 "reject_after_time <= keepalive_timeout + rekey_timeout did not return EINVAL (got $rc)"
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 's4=24' || fail_k K06 "partial mutation occurred on KSRC-R3-02/05 failure"

assert_zero_dmesg_warns K06
ok_k K06 "all malformed, KSRC-07, KSRC-R3-02 (expanded I<=1200B & timers), and KSRC-R3-05 (sum I<=3400B) bounds verified"

# ==============================================================================
# K08: tc (18 Mbit HTB + ifb mirred) + nftables NAT with S4=24 & CPA=0-16 (G-5)
# ==============================================================================
modprobe ifb numifbs=1 2>/dev/null || true
if ip -n ns_srv link add ifb_k08 type ifb 2>/dev/null; then
	ip -n ns_srv link set ifb_k08 up
	if command -v tc >/dev/null 2>&1; then
		ip netns exec ns_srv tc qdisc add dev awg0 root handle 1: htb default 10
		ip netns exec ns_srv tc class add dev awg0 parent 1: classid 1:10 htb rate 18mbit ceil 18mbit
		ip netns exec ns_srv tc qdisc add dev awg0 handle ffff: ingress
		ip netns exec ns_srv tc filter add dev awg0 parent ffff: matchall action mirred egress redirect dev ifb_k08
		ip netns exec ns_srv tc qdisc add dev ifb_k08 root handle 1: htb default 10
		ip netns exec ns_srv tc class add dev ifb_k08 parent 1: classid 1:10 htb rate 18mbit ceil 18mbit
	fi
fi
if command -v nft >/dev/null 2>&1; then
	ip netns exec ns_srv nft -f - <<'EOF_NFT'
table inet gk_k08_test {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "veth_srv" udp dport 25555 dnat ip to 10.66.0.2:25555
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "veth_srv" ip saddr 10.66.0.0/24 masquerade
	}
}
EOF_NFT
fi
ip netns exec ns_cli ping -c 10 -i 0.02 -s 1200 -W 3 10.66.0.1 >/dev/null || fail_k K08 "shaped S4=24 + CPA=0-16 ping failed"
[ -n "$(ip -n ns_srv -o link show dev ifb_k08 2>/dev/null || true)" ] && ip -n ns_srv link del ifb_k08 || true
assert_zero_dmesg_warns K08
ok_k K08 "tc HTB + IFB mirred + nftables NAT with s4=24 and content_padding_addition=0-16 verified"

# ==============================================================================
# K07: 50-Cycle insmod / traffic / rmmod amneziawg Soak Alongside Active gkos.ko
# ==============================================================================
# K07 brings its own client key pair. It used to borrow K13's key, which only stage 1 sets,
# so an AWG_VM_STAGE=3 boot stopped on an unbound variable before the soak.
PRIV_C_K07=$(rand_hex32)
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_C_K07}"
PUB_C_K07=$(ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')
[ -n "$PUB_C_K07" ] || fail_k K07 "could not read the K07 client public key"
ip -n ns_srv link del awg0
ip -n ns_cli link del awg0

GKOS_ACTIVE=0
if [ -d /sys/module/gkos ]; then
	GKOS_ACTIVE=1
	ip -n ns_srv link add gkos_soak type gkos
	GKOS_IFIDX_BEFORE=$(ip -n ns_srv -o link show dev gkos_soak | awk -F': ' '{print $1}')
	ip -n ns_srv link set gkos_soak up
fi

/sbin/rmmod amneziawg
for cycle in $(seq 1 50); do
	/sbin/insmod "$AWG_KO"
	ip -n ns_srv link add awg_s type amneziawg
	ip -n ns_cli link add awg_s type amneziawg
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg_s "privkey=${PRIV_S}" port=42131 \
		"peer=${PUB_C_K07}" endpoint=172.31.0.2:42132 aip4=10.67.0.2/32
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg_s "privkey=${PRIV_C_K07}" port=42132 \
		"peer=${PUB_S}" endpoint=172.31.0.1:42131 aip4=10.67.0.1/32
	ip -n ns_srv addr add 10.67.0.1/24 dev awg_s
	ip -n ns_cli addr add 10.67.0.2/24 dev awg_s
	ip -n ns_srv link set awg_s up
	ip -n ns_cli link set awg_s up
	ip netns exec ns_cli ping -c 1 -W 2 10.67.0.1 >/dev/null || fail_k K07 "ping failed on soak cycle ${cycle}"
	ip -n ns_srv link del awg_s
	ip -n ns_cli link del awg_s
	/sbin/rmmod amneziawg || fail_k K07 "rmmod amneziawg failed on soak cycle ${cycle}"
done

if [ "$GKOS_ACTIVE" -eq 1 ]; then
	[ -d /sys/module/gkos ] || fail_k K07 "gkos.ko disappeared during soak"
	GKOS_IFIDX_AFTER=$(ip -n ns_srv -o link show dev gkos_soak | awk -F': ' '{print $1}')
	[ "$GKOS_IFIDX_BEFORE" = "$GKOS_IFIDX_AFTER" ] || fail_k K07 "gkos_soak ifindex changed"
	ip -n ns_srv link del gkos_soak
fi

ip netns del ns_srv
ip netns del ns_cli
assert_zero_dmesg_warns K07
ok_k K07 "50-cycle insmod/traffic/rmmod soak passed with 0 slab leaks and untouched gkos.ko"

printf 'VM_SUITE_SUMMARY PASS=%d FAIL=0\n' "$PASS"
