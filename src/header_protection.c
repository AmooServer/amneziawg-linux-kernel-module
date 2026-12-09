// SPDX-License-Identifier: GPL-2.0
#include "header_protection.h"
#include "device.h"

#include <crypto/chacha.h>
#include <linux/lockdep.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

static void awg_hp_key_free_rcu(struct rcu_head *rcu)
{
	struct awg_hp_key *k = container_of(rcu, struct awg_hp_key, rcu);

	kfree_sensitive(k);
}

bool awg_header_protection_init(struct chacha_state *state,
				struct wg_device *wg, const u8 *nonce)
{
	struct header_protection *p = &wg->header_protection;
	const struct awg_hp_key *k;
	bool res = false;
	u8 iv[16];

	if (!READ_ONCE(p->has_protection))
		return false;

	rcu_read_lock();
	k = rcu_dereference(p->key);
	if (likely(k)) {
		memset(iv, 0, 4);
		memcpy(iv + 4, nonce, HEADER_PROTECTION_NONCE_SIZE);
		chacha_init(state, k->key, iv);
		memzero_explicit(iv, sizeof(iv));
		res = true;
	}
	rcu_read_unlock();
	return res;
}

struct awg_hp_key *
awg_header_protection_alloc_key(const u8 key[HEADER_PROTECTION_KEY_SIZE])
{
	struct awg_hp_key *k;

	k = kzalloc(sizeof(*k), GFP_KERNEL);
	if (!k)
		return NULL;

	k->key[0] = get_unaligned_le32(key + 0);
	k->key[1] = get_unaligned_le32(key + 4);
	k->key[2] = get_unaligned_le32(key + 8);
	k->key[3] = get_unaligned_le32(key + 12);
	k->key[4] = get_unaligned_le32(key + 16);
	k->key[5] = get_unaligned_le32(key + 20);
	k->key[6] = get_unaligned_le32(key + 24);
	k->key[7] = get_unaligned_le32(key + 28);
	return k;
}

void awg_header_protection_free_key(struct awg_hp_key *hp_key)
{
	kfree_sensitive(hp_key);
}

void awg_header_protection_replace_key(struct header_protection *p,
				       struct awg_hp_key *new_key,
				       struct mutex *update_lock)
{
	struct awg_hp_key *old;

	lockdep_assert_held(update_lock);
	old = rcu_dereference_protected(p->key, lockdep_is_held(update_lock));
	rcu_assign_pointer(p->key, new_key);
	smp_wmb();
	WRITE_ONCE(p->has_protection, true);
	if (old)
		call_rcu(&old->rcu, awg_hp_key_free_rcu);
}

void awg_header_protection_clear(struct header_protection *p,
				 struct mutex *update_lock)
{
	struct awg_hp_key *old;

	lockdep_assert_held(update_lock);
	WRITE_ONCE(p->has_protection, false);
	smp_wmb();
	old = rcu_dereference_protected(p->key, lockdep_is_held(update_lock));
	rcu_assign_pointer(p->key, NULL);
	if (old)
		call_rcu(&old->rcu, awg_hp_key_free_rcu);
}

bool awg_header_protection_get_key(struct header_protection *p,
				   u8 key[HEADER_PROTECTION_KEY_SIZE])
{
	const struct awg_hp_key *k;
	bool has = false;

	if (!READ_ONCE(p->has_protection))
		return false;

	rcu_read_lock();
	k = rcu_dereference(p->key);
	if (k) {
		put_unaligned_le32(k->key[0], key + 0);
		put_unaligned_le32(k->key[1], key + 4);
		put_unaligned_le32(k->key[2], key + 8);
		put_unaligned_le32(k->key[3], key + 12);
		put_unaligned_le32(k->key[4], key + 16);
		put_unaligned_le32(k->key[5], key + 20);
		put_unaligned_le32(k->key[6], key + 24);
		put_unaligned_le32(k->key[7], key + 28);
		has = true;
	}
	rcu_read_unlock();
	return has;
}
