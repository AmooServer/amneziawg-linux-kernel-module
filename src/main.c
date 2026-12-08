// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (C) 2024 AmneziaVPN <admin@amnezia.org>. All Rights Reserved.
 */

#include "version.h"
#include "device.h"
#include "noise.h"
#include "queueing.h"
#include "ratelimiter.h"
#include "netlink.h"
#include "uapi/wireguard.h"

#include <linux/ctype.h>
#include <linux/inet.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <net/genetlink.h>
#include <net/rtnetlink.h>

static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Allow AmooPG node to select kernel AmneziaWG engine (Y/N)");

static int validate_cidr_prefix(const char *val, bool is_v6,
				char *clean_out, size_t out_sz)
{
	char addr_str[INET6_ADDRSTRLEN];
	size_t len, addr_len, i;
	const char *slash;
	u8 addr[16];
	int plen;

	if (!val)
		return -EINVAL;
	len = strcspn(val, "\r\n");
	for (i = len; val[i] != '\0'; ++i) {
		if (val[i] != '\r' && val[i] != '\n')
			return -EINVAL;
	}
	if (len == 0 || len >= out_sz)
		return -EINVAL;

	memcpy(clean_out, val, len);
	clean_out[len] = '\0';

	slash = strchr(clean_out, '/');
	if (!slash || slash == clean_out || slash[1] == '\0')
		return -EINVAL;
	if (strchr(slash + 1, '/'))
		return -EINVAL;
	for (i = 1; slash[i] != '\0'; ++i) {
		if (!isdigit((unsigned char)slash[i]))
			return -EINVAL;
	}
	if (kstrtoint(slash + 1, 10, &plen) < 0)
		return -EINVAL;
	if (plen < 0 || plen > (is_v6 ? 128 : 32))
		return -EINVAL;

	addr_len = (size_t)(slash - clean_out);
	if (addr_len >= (is_v6 ? INET6_ADDRSTRLEN : INET_ADDRSTRLEN))
		return -EINVAL;
	memcpy(addr_str, clean_out, addr_len);
	addr_str[addr_len] = '\0';

	if (is_v6) {
		if (in6_pton(addr_str, -1, addr, '\0', NULL) != 1)
			return -EINVAL;
	} else {
		if (in4_pton(addr_str, -1, addr, '\0', NULL) != 1)
			return -EINVAL;
	}
	return 0;
}

static int bogus_prefix4_set(const char *val, const struct kernel_param *kp)
{
	char clean[INET_ADDRSTRLEN + 8];
	int ret = validate_cidr_prefix(val, false, clean, sizeof(clean));

	if (ret < 0)
		return ret;
	wg_bogus_prefix_store(*(char **)kp->arg, sizeof(clean), clean);
	return 0;
}

static int bogus_prefix6_set(const char *val, const struct kernel_param *kp)
{
	char clean[INET6_ADDRSTRLEN + 8];
	int ret = validate_cidr_prefix(val, true, clean, sizeof(clean));

	if (ret < 0)
		return ret;
	wg_bogus_prefix_store(*(char **)kp->arg, sizeof(clean), clean);
	return 0;
}

static int bogus_prefix_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%s\n", *(char **)kp->arg);
}

static const struct kernel_param_ops bogus_prefix4_ops = {
	.set = bogus_prefix4_set,
	.get = bogus_prefix_get,
};

static const struct kernel_param_ops bogus_prefix6_ops = {
	.set = bogus_prefix6_set,
	.get = bogus_prefix_get,
};

static int __init wg_mod_init(void)
{
	int ret;

#ifdef COMPAT_INIT_CRYPTO
	if ((ret = chacha20_mod_init()) || (ret = poly1305_mod_init()) ||
	    (ret = chacha20poly1305_mod_init()) || (ret = blake2s_mod_init()) ||
	    (ret = curve25519_mod_init()))
		return ret;
#endif

	ret = wg_allowedips_slab_init();
	if (ret < 0)
		goto err_allowedips;

#ifdef DEBUG
	ret = -ENOTRECOVERABLE;
	if (!wg_allowedips_selftest() || !wg_packet_counter_selftest() ||
	    !wg_ratelimiter_selftest())
		goto err_peer;
#endif
	wg_noise_init();

	ret = wg_peer_init();
	if (ret < 0)
		goto err_peer;

	ret = wg_device_init();
	if (ret < 0)
		goto err_device;

	ret = wg_genetlink_init();
	if (ret < 0)
		goto err_netlink;

	pr_info("AmneziaWG " WIREGUARD_VERSION " loaded. See amnezia.org for information.\n");
	pr_info("Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.\n");
	pr_info("Copyright (C) 2024-2025 AmneziaVPN <admin@amnezia.org>. All Rights Reserved.\n");

	return 0;

err_netlink:
	wg_device_uninit();
err_device:
	wg_peer_uninit();
err_peer:
	wg_allowedips_slab_uninit();
err_allowedips:
	return ret;
}

static void __exit wg_mod_exit(void)
{
	wg_genetlink_uninit();
	wg_device_uninit();
	rcu_barrier();
	wg_peer_uninit();
	wg_allowedips_slab_uninit();
}

module_param(bogus_endpoints, int, 0600);
module_param_cb(bogus_endpoints_prefix, &bogus_prefix4_ops,
		&bogus_endpoints_prefix, 0600);
module_param_cb(bogus_endpoints_prefix6, &bogus_prefix6_ops,
		&bogus_endpoints_prefix6, 0600);
module_init(wg_mod_init);
module_exit(wg_mod_exit);
MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("AmneziaWG secure network tunnel");
MODULE_AUTHOR("Jason A. Donenfeld <Jason@zx2c4.com>, AmneziaVPN <admin@amnezia.org>");
MODULE_VERSION(WIREGUARD_VERSION);
MODULE_ALIAS_RTNL_LINK(KBUILD_MODNAME);
MODULE_ALIAS_GENL_FAMILY(WG_GENL_NAME);
MODULE_INFO(intree, "Y");
