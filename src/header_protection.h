/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AWG_HEADER_PROTECTION
#define _AWG_HEADER_PROTECTION

#include "messages.h"

#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/types.h>
#include <crypto/chacha.h>

struct wg_device;

enum header_protection_lengths {
	HEADER_PROTECTION_KEY_SIZE = CHACHA_KEY_SIZE,
	HEADER_PROTECTION_NONCE_SIZE = 12,
};

struct awg_hp_key {
	u32 key[CHACHA_KEY_WORDS];
	struct rcu_head rcu;
};

struct header_protection {
	struct awg_hp_key __rcu *key;
	bool has_protection;
};

bool awg_header_protection_init(struct chacha_state *state,
				struct wg_device *wg, const u8 *nonce);
struct awg_hp_key *
awg_header_protection_alloc_key(const u8 key[HEADER_PROTECTION_KEY_SIZE]);
void awg_header_protection_free_key(struct awg_hp_key *hp_key);
void awg_header_protection_replace_key(struct header_protection *p,
				       struct awg_hp_key *new_key,
				       struct mutex *update_lock);
void awg_header_protection_clear(struct header_protection *p,
				 struct mutex *update_lock);
bool awg_header_protection_get_key(struct header_protection *p,
				   u8 key[HEADER_PROTECTION_KEY_SIZE]);

#endif
