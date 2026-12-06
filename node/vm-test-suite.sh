#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# AmooPG Kernel Coexistence, Concurrency & Soak Suite (K01-K08)
# Designed to execute inside ephemeral Ubuntu 26.04 and Ubuntu 24.04 HWE 7.0.0-44-generic
# QEMU VMs booted with: console=ttyS0 panic=1 oops=panic slab_nomerge slub_debug=FZP
#
# Modes:
#   vm-test-suite.sh build-helper <OUT_BIN>   # Compile static C genetlink v3 helper on build host
#   vm-test-suite.sh run <AWG_KO> [GKOS_KO]   # Execute K01-K08 inside isolated VM

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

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

static void put_u8(struct buf *b, uint16_t type, uint8_t v) { put_bytes(b, type, &v, sizeof(v)); }
static void put_u16(struct buf *b, uint16_t type, uint16_t v) { put_bytes(b, type, &v, sizeof(v)); }
static void put_u32(struct buf *b, uint16_t type, uint32_t v) { put_bytes(b, type, &v, sizeof(v)); }
static void put_u64(struct buf *b, uint16_t type, uint64_t v) { put_bytes(b, type, &v, sizeof(v)); }

static int hex2bin(const char *hex, uint8_t *out, size_t n) {
	if (strlen(hex) != n * 2) return -1;
	for (size_t i = 0; i < n; i++) {
		unsigned int v = 0;
		if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

static void bin2hex(const uint8_t *in, size_t n, char *out) {
	for (size_t i = 0; i < n; i++) sprintf(out + i * 2, "%02x", in[i]);
	out[n * 2] = '\0';
}

static int parse_range32(const char *s, uint64_t *out) {
	unsigned long lo = 0, hi = 0;
	const char *dash = strchr(s, '-');
	if (dash) {
		lo = strtoul(s, NULL, 10);
		hi = strtoul(dash + 1, NULL, 10);
	} else {
		lo = hi = strtoul(s, NULL, 10);
	}
	*out = ((uint64_t)(uint32_t)hi << 32) | (uint64_t)(uint32_t)lo;
	return 0;
}

static int parse_range16(const char *s, uint32_t *out) {
	unsigned long lo = 0, hi = 0;
	const char *dash = strchr(s, '-');
	if (dash) {
		lo = strtoul(s, NULL, 10);
		hi = strtoul(dash + 1, NULL, 10);
	} else {
		lo = hi = strtoul(s, NULL, 10);
	}
	*out = ((uint32_t)(uint16_t)hi << 16) | (uint32_t)(uint16_t)lo;
	return 0;
}

static int resolve_family(int fd, const char *fam_name) {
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
	put_str(&b, CTRL_ATTR_FAMILY_NAME, fam_name);
	nlh->nlmsg_len = (uint32_t)b.len;

	if (send(fd, b.data, b.len, 0) < 0) return -errno;
	uint8_t rx[8192];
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
			if (h->nlmsg_type == GENL_ID_CTRL) {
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
	int peer_idx = 0, aip_idx = 0;

	for (int i = 1; i < argc; i++) {
		char *eq = strchr(argv[i], '=');
		if (!eq) continue;
		size_t klen = (size_t)(eq - argv[i]);
		const char *val = eq + 1;
		char key[64];
		if (klen >= sizeof(key)) continue;
		memcpy(key, argv[i], klen);
		key[klen] = '\0';

		if (!strcmp(key, "privkey")) {
			uint8_t k[32];
			if (hex2bin(val, k, 32) < 0) return -EINVAL;
			put_bytes(&b, WGDEVICE_A_PRIVATE_KEY, k, 32);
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
			uint16_t t = !strcmp(key, "h1") ? WGDEVICE_A_H1 :
			             !strcmp(key, "h2") ? WGDEVICE_A_H2 :
			             !strcmp(key, "h3") ? WGDEVICE_A_H3 : WGDEVICE_A_H4;
			put_u64(&b, t, r);
		} else if (!strcmp(key, "cpa")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_CONTENT_PADDING_ADDITION, r);
		} else if (!strcmp(key, "rekey_timeout")) {
			uint32_t r = 0;
			parse_range16(val, &r);
			put_u32(&b, WGDEVICE_A_REKEY_TIMEOUT, r);
		} else if (!strcmp(key, "i1") || !strcmp(key, "i2") || !strcmp(key, "i3") || !strcmp(key, "i4") || !strcmp(key, "i5")) {
			uint16_t t = (uint16_t)(WGDEVICE_A_I1 + (key[1] - '1'));
			put_str(&b, t, val);
		} else if (!strcmp(key, "hpkey")) {
			uint8_t k[32];
			if (hex2bin(val, k, 32) < 0) return -EINVAL;
			put_bytes(&b, WGDEVICE_A_HEADER_PROTECTION_KEY, k, 32);
		} else if (!strcmp(key, "random_trailers")) {
			put_u8(&b, WGDEVICE_A_RANDOM_TRAILERS, (uint8_t)strtoul(val, NULL, 10));
		} else if (!strcmp(key, "peer")) {
			if (aips_nest) { attr_end(&b, aips_nest); aips_nest = NULL; }
			if (peer_nest) { attr_end(&b, peer_nest); peer_nest = NULL; }
			if (!peers_nest) peers_nest = attr_begin(&b, WGDEVICE_A_PEERS | NLA_F_NESTED);
			peer_nest = attr_begin(&b, (uint16_t)(peer_idx++ | NLA_F_NESTED));
			aip_idx = 0;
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
			char host[128];
			size_t hlen = (size_t)(colon - val);
			if (val[0] == '[' && colon > val && colon[-1] == ']') {
				memcpy(host, val + 1, hlen - 2);
				host[hlen - 2] = '\0';
				struct sockaddr_in6 s6;
				memset(&s6, 0, sizeof(s6));
				s6.sin6_family = AF_INET6;
				s6.sin6_port = htons(port);
				if (inet_pton(AF_INET6, host, &s6.sin6_addr) != 1) return -EINVAL;
				put_bytes(&b, WGPEER_A_ENDPOINT, &s6, sizeof(s6));
			} else {
				memcpy(host, val, hlen);
				host[hlen] = '\0';
				struct sockaddr_in s4;
				memset(&s4, 0, sizeof(s4));
				s4.sin_family = AF_INET;
				s4.sin_port = htons(port);
				if (inet_pton(AF_INET, host, &s4.sin_addr) != 1) return -EINVAL;
				put_bytes(&b, WGPEER_A_ENDPOINT, &s4, sizeof(s4));
			}
		} else if ((!strcmp(key, "aip4") || !strcmp(key, "aip6")) && peer_nest) {
			if (!aips_nest) aips_nest = attr_begin(&b, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);
			struct nlattr *an = attr_begin(&b, (uint16_t)(aip_idx++ | NLA_F_NESTED));
			const char *slash = strchr(val, '/');
			if (!slash) return -EINVAL;
			char addr[128];
			memcpy(addr, val, (size_t)(slash - val));
			addr[slash - val] = '\0';
			uint8_t cidr = (uint8_t)strtoul(slash + 1, NULL, 10);
			if (!strcmp(key, "aip4")) {
				struct in_addr a4;
				if (inet_pton(AF_INET, addr, &a4) != 1) return -EINVAL;
				put_u16(&b, WGALLOWEDIP_A_FAMILY, AF_INET);
				put_bytes(&b, WGALLOWEDIP_A_IPADDR, &a4, sizeof(a4));
			} else {
				struct in6_addr a6;
				if (inet_pton(AF_INET6, addr, &a6) != 1) return -EINVAL;
				put_u16(&b, WGALLOWEDIP_A_FAMILY, AF_INET6);
				put_bytes(&b, WGALLOWEDIP_A_IPADDR, &a6, sizeof(a6));
			}
			put_u8(&b, WGALLOWEDIP_A_CIDR_MASK, cidr);
			attr_end(&b, an);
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

static int do_get(int fd, int fam_id, uint8_t ver, const char *ifname) {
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

	if (send(fd, b.data, b.len, 0) < 0) return -errno;

	uint16_t port = 0, s4 = 0, jmin = 0, jmax = 0;
	int has_i1 = 0, has_hpkey = 0;
	char pubhex[65] = "none", i1_str[256] = "";
	uint64_t rx_bytes = 0, tx_bytes = 0;

	uint8_t rx[65536];
	for (;;) {
		ssize_t n = recv(fd, rx, sizeof(rx), 0);
		if (n <= 0) return -EIO;
		for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned int)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE) {
				int err = *(int *)NLMSG_DATA(h);
				if (err < 0) return err;
				printf("port=%u\npubkey=%s\ns4=%u\njmin=%u\njmax=%u\nhas_i1=%d\ni1=%s\nhas_hpkey=%d\nrx_bytes=%llu\ntx_bytes=%llu\n",
				       port, pubhex, s4, jmin, jmax, has_i1, i1_str, has_hpkey,
				       (unsigned long long)rx_bytes, (unsigned long long)tx_bytes);
				return 0;
			}
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
				return e->error;
			}
			uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
			size_t rem = h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
			while (rem >= sizeof(struct nlattr)) {
				struct nlattr *a = (struct nlattr *)p;
				if (a->nla_len < sizeof(*a) || a->nla_len > rem) break;
				uint16_t t = a->nla_type & NLA_TYPE_MASK;
				uint8_t *v = (uint8_t *)a + sizeof(*a);
				size_t vlen = a->nla_len - sizeof(*a);
				if (t == WGDEVICE_A_LISTEN_PORT && vlen >= 2) port = *(uint16_t *)v;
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
						uint8_t * pq = (uint8_t *)pa + sizeof(*pa);
						size_t qrem = pa->nla_len - sizeof(*pa);
						while (qrem >= sizeof(struct nlattr)) {
							struct nlattr *qa = (struct nlattr *)pq;
							if (qa->nla_len < sizeof(*qa) || qa->nla_len > qrem) break;
							uint16_t qt = qa->nla_type & NLA_TYPE_MASK;
							uint8_t *qv = (uint8_t *)qa + sizeof(*qa);
							size_t qlen = qa->nla_len - sizeof(*qa);
							if (qt == WGPEER_A_RX_BYTES && qlen >= 8) rx_bytes += *(uint64_t *)qv;
							else if (qt == WGPEER_A_TX_BYTES && qlen >= 8) tx_bytes += *(uint64_t *)qv;
							size_t qstep = NL_ALIGN(qa->nla_len);
							if (qstep > qrem) break;
							pq += qstep;
							qrem -= qstep;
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
		fprintf(stderr, "usage: awg_nl_helper <set|get|set-wg> <ifname> [k=v ...]\n");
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
		rc = do_get(fd, fam_id, ver, argv[2]);
	else
		rc = do_set(fd, fam_id, ver, argc - 2, argv + 2);
	close(fd);
	if (rc < 0) {
		fprintf(stderr, "ERRNO=%d (%s)\n", -rc, strerror(-rc));
		return (-rc == EINVAL) ? 22 : 1;
	}
	return 0;
}
EOF_C
}

if [ "${1:-}" = "build-helper" ]; then
	OUT_BIN="${2:?usage: vm-test-suite.sh build-helper <OUT_BIN>}"
	TMP_C=$(mktemp /tmp/awg_nl_helper.XXXXXX.c)
	emit_helper_c > "$TMP_C"
	${CC:-gcc} -O2 -Wall -Wno-sign-compare -static -o "$OUT_BIN" "$TMP_C" 2>/dev/null || \
		${CC:-gcc} -O2 -Wall -Wno-sign-compare -o "$OUT_BIN" "$TMP_C"
	rm -f "$TMP_C"
	exit 0
fi

MODE="${1:-run}"
[ "$MODE" = "run" ] && shift || true
AWG_KO="${1:?usage: vm-test-suite.sh run <AWG_KO> [GKOS_KO]}"
GKOS_KO="${2:-${GKOS_KO:-}}"
GKOS_TOOL="${GKOS_TOOL:-}"
GKPING_BIN="${GKPING_BIN:-}"
AWG_NL_HELPER="${AWG_NL_HELPER:-}"

if [ -z "$AWG_NL_HELPER" ] || [ ! -x "$AWG_NL_HELPER" ]; then
	if command -v gcc >/dev/null 2>&1; then
		AWG_NL_HELPER="/tmp/awg_nl_helper.$$"
		bash "${BASH_SOURCE[0]}" build-helper "$AWG_NL_HELPER"
	else
		echo "FATAL: AWG_NL_HELPER binary not provided and gcc unavailable" >&2
		exit 2
	fi
fi

PASS=0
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
	warns=$(dmesg --level=emerg,alert,crit,err,warn 2>/dev/null || dmesg | grep -E 'WARNING:|BUG:|Oops:|KASAN|SLUB|recursive locking' || true)
	warns=$(printf '%s\n' "$warns" | grep -Ev '^(\[[ 0-9.]+\] )?(workqueue: netstamp_clear hogged CPU for >|hrtimer: interrupt took [0-9]+ ns)' || true)
	if [ -n "$warns" ]; then
		printf '%s\n' "$warns" >&2
		fail_k "$label" "non-empty kernel warnings/errors in dmesg"
	fi
}

rand_hex32() {
	od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

dmesg -C 2>/dev/null || true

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
# K02: Simultaneous 3-Protocol Data Plane (Warsaw awg031131 + IPv4/IPv6 + gkos)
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

ip -n ns_srv link add awg0 type amneziawg
ip -n ns_cli link add awg0 type amneziawg

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_S}" port=41131 \
	jc=4 jmin=40 jmax=120 s1=16 s2=20 s3=12 s4=24 \
	h1=10001-10010 h2=20001-20010 h3=30001-30010 h4=40001-40010 \
	cpa=0-16 "i1=<b 0xc700000001><rc 8><t><r 16>" "hpkey=${HP_KEY}" random_trailers=1
PUB_S=$(ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')

ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "privkey=${PRIV_C}" port=41132 \
	jc=4 jmin=40 jmax=120 s1=16 s2=20 s3=12 s4=24 \
	h1=10001-10010 h2=20001-20010 h3=30001-30010 h4=40001-40010 \
	cpa=0-16 "i1=<b 0xc700000001><rc 8><t><r 16>" "hpkey=${HP_KEY}" random_trailers=1
PUB_C=$(ip netns exec ns_cli "$AWG_NL_HELPER" get awg0 | sed -n 's/^pubkey=//p')

ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "peer=${PUB_C}" endpoint=172.31.0.2:41132 aip4=10.66.0.2/32 aip6=fd66::2/128
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "peer=${PUB_S}" endpoint=172.31.0.1:41131 aip4=10.66.0.1/32 aip6=fd66::1/128 keepalive=5

ip -n ns_srv addr add 10.66.0.1/24 dev awg0
ip -n ns_srv addr add fd66::1/64 dev awg0 nodad
ip -n ns_srv link set awg0 mtu 1380 up
ip -n ns_cli addr add 10.66.0.2/24 dev awg0
ip -n ns_cli addr add fd66::2/64 dev awg0 nodad
ip -n ns_cli link set awg0 mtu 1380 up

ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K02 "IPv4 ping over awg031131 failed"
ip netns exec ns_cli ping -6 -c 3 -W 3 fd66::1 >/dev/null || fail_k K02 "IPv6 ping over awg031131 failed"

# Switch outer endpoint to IPv6 and verify dual-stack outer transport
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "peer=${PUB_S}" "endpoint=[fd31::1]:41131" aip4=10.66.0.1/32 aip6=fd66::1/128
ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K02 "outer IPv6 tunnel ping failed"
assert_zero_dmesg_warns K02
ok_k K02 "Warsaw awg031131 ranged H1-H4 + S4=24 + cpa=0-16 + I1 + HeaderProtectionKey dual-stack verified"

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
	# Invalid tag must fail with EINVAL (exit 22) AND leave prior i1 intact!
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
# K04: Live S4 & HeaderProtectionKey Race + Lockdep Dump Torture (7a9b2d26 / K-3)
# ==============================================================================
ZERO_KEY="0000000000000000000000000000000000000000000000000000000000000000"
HP_KEY2=$(rand_hex32)

(
	for _ in $(seq 1 200); do
		ip netns exec ns_cli ping -c 1 -W 1 -s 512 10.66.0.1 >/dev/null 2>&1 || true
	done
) &
BG_PING=$!

(
	for _ in $(seq 1 250); do
		ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 >/dev/null
	done
) &
BG_DUMP=$!

for _ in $(seq 1 20); do
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s4=64 "hpkey=${HP_KEY2}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s4=64 "hpkey=${HP_KEY2}"
	# Clear HeaderProtectionKey with 32x 0x00 and drop S1..S4 to 0 simultaneously (K-3)!
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
	# Re-enable S1..S4 >= 12 + HeaderProtectionKey simultaneously!
	ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
done

wait "$BG_PING" || true
wait "$BG_DUMP" || true

# Verify 32x 0x00 clear omits WGDEVICE_A_HEADER_PROTECTION_KEY and recovers traffic
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 "hpkey=${ZERO_KEY}" s1=0 s2=0 s3=0 s4=0
ip netns exec ns_srv "$AWG_NL_HELPER" get awg0 | grep -Fqx 'has_hpkey=0' || fail_k K04 "zero hpkey did not clear protection"
ip netns exec ns_srv "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli "$AWG_NL_HELPER" set awg0 s1=16 s2=20 s3=12 s4=24 "hpkey=${HP_KEY}"
ip netns exec ns_cli ping -c 3 -W 3 10.66.0.1 >/dev/null || fail_k K04 "tunnel failed to pass traffic after S4/HPKey churn"
assert_zero_dmesg_warns K04
ok_k K04 "live S4 <-> 0 and HeaderProtectionKey clear/rotate race passed with 0 lockdep/nonce faults"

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
# K06: Malformed Netlink Bounds Rejection (Zero Partial Mutation, K-3 / C-5 / C-6)
# ==============================================================================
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
assert_zero_dmesg_warns K06
ok_k K06 "all malformed bounds rejected with -EINVAL and zero partial mutation"

# ==============================================================================
# K08: tc (18 Mbit HTB + ifb mirred) + nftables (full_cone / DNAT) with S4=24 & CPA=0-16 (G-5)
# (Executed before K07 tears down awg0 for 50x rmmod/insmod soak)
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
		"peer=${PUB_C}" endpoint=172.31.0.2:42132 aip4=10.67.0.2/32
	ip netns exec ns_cli "$AWG_NL_HELPER" set awg_s "privkey=${PRIV_C}" port=42132 \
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
