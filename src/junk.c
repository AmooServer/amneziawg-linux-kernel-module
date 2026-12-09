// SPDX-License-Identifier: GPL-2.0
#include "junk.h"
#include "messages.h"
#include "peer.h"

#include <linux/ctype.h>
#include <linux/hex.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>

#define JP_MAX_PACKET_SIZE 65535

static bool is_ascii_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\n' ||
	       c == '\r' || c == '\v' || c == '\f';
}

static int parse_b_tag(const char *val, struct list_head *head)
{
	struct jp_tag *tag;
	size_t slen, len, i;
	u8 *pkt;

	if (!val)
		return -EINVAL;

	if (val[0] == '0' && val[1] == 'x')
		val += 2;

	slen = strlen(val);
	if (slen == 0 || (slen & 1) != 0)
		return -EINVAL;

	len = slen / 2;
	if (len > JP_MAX_PACKET_SIZE)
		return -EINVAL;

	pkt = kmalloc(len, GFP_KERNEL);
	if (!pkt)
		return -ENOMEM;

	for (i = 0; i < len; ++i) {
		int hi = hex_to_bin(val[i * 2]);
		int lo = hex_to_bin(val[i * 2 + 1]);

		if (hi < 0 || lo < 0) {
			kfree(pkt);
			return -EINVAL;
		}
		pkt[i] = (u8)((hi << 4) | lo);
	}

	tag = kzalloc(sizeof(*tag), GFP_KERNEL);
	if (!tag) {
		kfree(pkt);
		return -ENOMEM;
	}

	tag->pkt = pkt;
	tag->pkt_size = (int)len;

	list_add(&tag->head, head);
	return 0;
}

static void pkt_counter_modifier(char *buf, int len, struct wg_peer *peer)
{
	int val = atomic_read(&peer->jp_packet_counter);

	val = htonl(val);
	memcpy(buf, &val, sizeof(val));
}

static int parse_c_tag(const char *val, struct list_head *head)
{
	struct jp_tag *tag;

	if (val)
		return -EINVAL;

	tag = kzalloc(sizeof(*tag), GFP_KERNEL);
	if (!tag)
		return -ENOMEM;

	tag->pkt_size = sizeof(u32);
	tag->func = pkt_counter_modifier;

	list_add(&tag->head, head);
	return 0;
}

static void unix_time_modifier(char *buf, int len, struct wg_peer *peer)
{
	u32 time = (u32)ktime_get_real_seconds();

	time = htonl(time);
	memcpy(buf, &time, sizeof(time));
}

static int parse_t_tag(const char *val, struct list_head *head)
{
	struct jp_tag *tag;

	if (val)
		return -EINVAL;

	tag = kzalloc(sizeof(*tag), GFP_KERNEL);
	if (!tag)
		return -ENOMEM;

	tag->pkt_size = sizeof(u32);
	tag->func = unix_time_modifier;

	list_add(&tag->head, head);
	return 0;
}

static void random_byte_modifier(char *buf, int len, struct wg_peer *peer)
{
	get_random_bytes(buf, len);
}

#define ALPHABET_LEN 26
#define LETTER_LEN (ALPHABET_LEN * 2)

static void random_char_modifier(char *buf, int len, struct wg_peer *peer)
{
	int i;
	u32 byte;

	for (i = 0; i < len; ++i) {
		byte = get_random_u32() % LETTER_LEN;
		buf[i] = (byte < ALPHABET_LEN) ? 'a' + byte : 'A' + byte - ALPHABET_LEN;
	}
}

#define DIGIT_LEN 10

static void random_digit_modifier(char *buf, int len, struct wg_peer *peer)
{
	int i;

	for (i = 0; i < len; ++i)
		buf[i] = '0' + get_random_u32() % DIGIT_LEN;
}

static int parse_len_tag(const char *val, jp_modifier_func func,
			 struct list_head *head)
{
	struct jp_tag *tag;
	int len;

	if (!val || kstrtoint(val, 10, &len) < 0 ||
	    len < 0 || len > JP_MAX_PACKET_SIZE)
		return -EINVAL;

	tag = kzalloc(sizeof(*tag), GFP_KERNEL);
	if (!tag)
		return -ENOMEM;

	tag->pkt_size = len;
	tag->func = len > 0 ? func : NULL;

	list_add(&tag->head, head);
	return 0;
}

int jp_parse_tags(char *str, struct list_head *head)
{
	char *p = str;
	int err;

	if (!p)
		return -EINVAL;

	while (*p) {
		char *start = strchr(p, '<');
		char *end, *cur;
		char *tokens[3] = { NULL, NULL, NULL };
		int ntoks = 0;

		if (!start)
			break;

		end = strchr(start + 1, '>');
		if (!end)
			return -EINVAL;

		*end = '\0';
		cur = start + 1;
		while (*cur) {
			while (*cur && is_ascii_ws(*cur))
				++cur;
			if (!*cur)
				break;
			if (ntoks >= 2)
				return -EINVAL;
			tokens[ntoks++] = cur;
			while (*cur && !is_ascii_ws(*cur)) {
				if (*cur == '<')
					return -EINVAL;
				++cur;
			}
			if (*cur) {
				*cur = '\0';
				++cur;
			}
		}

		if (ntoks == 0)
			return -EINVAL;

		if (!strcmp(tokens[0], "b")) {
			err = parse_b_tag(tokens[1], head);
		} else if (!strcmp(tokens[0], "c")) {
			err = parse_c_tag(tokens[1], head);
		} else if (!strcmp(tokens[0], "t")) {
			err = parse_t_tag(tokens[1], head);
		} else if (!strcmp(tokens[0], "r")) {
			err = parse_len_tag(tokens[1], random_byte_modifier, head);
		} else if (!strcmp(tokens[0], "rc")) {
			err = parse_len_tag(tokens[1], random_char_modifier, head);
		} else if (!strcmp(tokens[0], "rd")) {
			err = parse_len_tag(tokens[1], random_digit_modifier, head);
		} else {
			return -EINVAL;
		}
		if (err)
			return err;

		p = end + 1;
	}

	return 0;
}

void jp_tag_free(struct jp_tag *tag)
{
	kfree(tag->pkt);
}

void jp_spec_release_uncommitted(struct jp_spec *spec)
{
	kfree(spec->desc);
	kfree(spec->pkt);
	kfree(spec->mods);
	spec->desc = NULL;
	spec->pkt = NULL;
	spec->mods = NULL;
	spec->pkt_size = 0;
	spec->mods_size = 0;
}

void jp_spec_free(struct jp_spec *spec)
{
	char *old_desc;
	u8 *old_pkt;
	struct jp_modifier *old_mods;

	mutex_lock(&spec->lock);
	old_desc = spec->desc;
	old_pkt = spec->pkt;
	old_mods = spec->mods;
	spec->desc = NULL;
	spec->pkt = NULL;
	spec->mods = NULL;
	WRITE_ONCE(spec->pkt_size, 0);
	spec->mods_size = 0;
	mutex_unlock(&spec->lock);

	kfree(old_desc);
	kfree(old_pkt);
	kfree(old_mods);
}

int jp_spec_build(struct jp_spec *out, const char *str)
{
	int err = 0;
	int pkt_size = 0, mods_size = 0;
	int built_pkt = 0, built_mods = 0;
	struct jp_tag *tag, *tmp;
	struct jp_modifier *new_mods = NULL;
	char *buf = NULL, *new_desc = NULL;
	u8 *new_pkt = NULL;
	LIST_HEAD(head);

	memset(out, 0, sizeof(*out));
	if (!str || str[0] == '\0')
		return 0;

	new_desc = kstrdup(str, GFP_KERNEL);
	if (!new_desc) {
		err = -ENOMEM;
		goto out_tmp;
	}

	buf = kstrdup(new_desc, GFP_KERNEL);
	if (!buf) {
		err = -ENOMEM;
		goto out_tmp;
	}

	err = jp_parse_tags(buf, &head);
	if (err)
		goto out_tmp;

	list_for_each_entry(tag, &head, head) {
		if (tag->pkt_size < 0 ||
		    tag->pkt_size > JP_MAX_PACKET_SIZE - pkt_size) {
			err = -EINVAL;
			goto out_tmp;
		}
		pkt_size += tag->pkt_size;

		if (tag->func)
			++mods_size;
	}

	if (pkt_size <= 0) {
		err = -EINVAL;
		goto out_tmp;
	}

	new_pkt = kzalloc(pkt_size, GFP_KERNEL);
	if (!new_pkt) {
		err = -ENOMEM;
		goto out_tmp;
	}

	if (mods_size > 0) {
		new_mods = kcalloc(mods_size, sizeof(*new_mods), GFP_KERNEL);
		if (!new_mods) {
			err = -ENOMEM;
			goto out_tmp;
		}
	}

	list_for_each_entry_reverse(tag, &head, head) {
		if (tag->pkt && tag->pkt_size > 0)
			memcpy(new_pkt + built_pkt, tag->pkt, tag->pkt_size);

		if (tag->func) {
			new_mods[built_mods].func = tag->func;
			new_mods[built_mods].buf = (char *)(new_pkt + built_pkt);
			new_mods[built_mods].buf_len = tag->pkt_size;
			++built_mods;
		}

		built_pkt += tag->pkt_size;
	}

	out->desc = new_desc;
	out->pkt = new_pkt;
	out->mods = new_mods;
	out->pkt_size = built_pkt;
	out->mods_size = built_mods;
	new_desc = NULL;
	new_pkt = NULL;
	new_mods = NULL;

out_tmp:
	list_for_each_entry_safe(tag, tmp, &head, head) {
		jp_tag_free(tag);
		list_del(&tag->head);
		kfree(tag);
	}

	kfree(buf);
	kfree(new_desc);
	kfree(new_pkt);
	kfree(new_mods);
	return err;
}

void jp_spec_commit(struct jp_spec *dst, struct jp_spec *built)
{
	char *old_desc;
	u8 *old_pkt;
	struct jp_modifier *old_mods;

	mutex_lock(&dst->lock);
	old_desc = dst->desc;
	old_pkt = dst->pkt;
	old_mods = dst->mods;
	dst->desc = built->desc;
	dst->pkt = built->pkt;
	dst->mods = built->mods;
	dst->mods_size = built->mods_size;
	WRITE_ONCE(dst->pkt_size, built->pkt_size);
	mutex_unlock(&dst->lock);

	built->desc = NULL;
	built->pkt = NULL;
	built->mods = NULL;
	built->pkt_size = 0;
	built->mods_size = 0;

	kfree(old_desc);
	kfree(old_pkt);
	kfree(old_mods);
}

int jp_spec_setup(struct jp_spec *spec, const char *str)
{
	struct jp_spec built;
	int err;

	if (!str)
		return 0;

	err = jp_spec_build(&built, str);
	if (err)
		return err;

	jp_spec_commit(spec, &built);
	return 0;
}

void jp_spec_applymods(struct jp_spec *spec, struct wg_peer *peer)
{
	int i;
	struct jp_modifier *mod;

	for (i = 0; i < spec->mods_size; i++) {
		mod = &spec->mods[i];
		if (mod->func)
			mod->func(mod->buf, mod->buf_len, peer);
	}
}
