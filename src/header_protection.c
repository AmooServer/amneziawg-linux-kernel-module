#include "header_protection.h"
#include "device.h"

#include <crypto/chacha.h>
#include <linux/string.h>

bool awg_header_protection_init(struct chacha_state *state, struct wg_device *wg, u8 *nonce) {
	struct header_protection* p = &wg->header_protection;
	bool res = false;
	u8 iv[16];

	down_read(&p->lock);
	if (!p->has_protection)
		goto out;

	memset(iv, 0, 4);
	memcpy(iv + 4, nonce, 12);

	chacha_init(state, p->key, iv);
	res = true;
out:
	up_read(&p->lock);
	return res;
}

void awg_header_protection_set_key(struct header_protection *p, u8 key[HEADER_PROTECTION_KEY_SIZE]) {
	down_write(&p->lock);
	if (!memchr_inv(key, 0, HEADER_PROTECTION_KEY_SIZE)) {
		memzero_explicit(p->key, sizeof(p->key));
		WRITE_ONCE(p->has_protection, false);
	} else {
		p->key[0] = get_unaligned_le32(key + 0);
		p->key[1] = get_unaligned_le32(key + 4);
		p->key[2] = get_unaligned_le32(key + 8);
		p->key[3] = get_unaligned_le32(key + 12);
		p->key[4] = get_unaligned_le32(key + 16);
		p->key[5] = get_unaligned_le32(key + 20);
		p->key[6] = get_unaligned_le32(key + 24);
		p->key[7] = get_unaligned_le32(key + 28);
		WRITE_ONCE(p->has_protection, true);
	}
	up_write(&p->lock);
}

bool awg_header_protection_get_key(struct header_protection *p, u8 key[HEADER_PROTECTION_KEY_SIZE]) {
	bool has;

	down_read(&p->lock);
	has = p->has_protection;
	if (has) {
		put_unaligned_le32(p->key[0], key + 0);
		put_unaligned_le32(p->key[1], key + 4);
		put_unaligned_le32(p->key[2], key + 8);
		put_unaligned_le32(p->key[3], key + 12);
		put_unaligned_le32(p->key[4], key + 16);
		put_unaligned_le32(p->key[5], key + 20);
		put_unaligned_le32(p->key[6], key + 24);
		put_unaligned_le32(p->key[7], key + 28);
	}
	up_read(&p->lock);
	return has;
}
