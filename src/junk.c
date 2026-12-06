#include "junk.h"
#include "messages.h"
#include "peer.h"

#include <linux/list.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/random.h>
#include <linux/ktime.h>

#define JP_MAX_PACKET_SIZE 65535

static int parse_b_tag(char* val, struct list_head* head) {
    int err;
    int i;
    int len;
    u8* pkt;
    struct jp_tag* tag;

    if (!val || strncmp(val, "0x", 2))
        return -EINVAL;
    val += 2;

    len = strlen(val);
    if (len == 0 || len % 2 != 0)
        return -EINVAL;
    len /= 2;

    pkt = kmalloc(len, GFP_KERNEL);
    if (!pkt)
        return -ENOMEM;

    for (i = len - 1; i >= 0; --i) {
        err = kstrtou8(val + i * 2, 16, pkt + i);
        if (err) {
            err = -EINVAL;
            goto error;
        }

        val[i * 2] = '\0';
    }

    tag = kzalloc(sizeof(*tag), GFP_KERNEL);
    if (!tag) {
        err = -ENOMEM;
        goto error;
    }

    tag->pkt = pkt;
    tag->pkt_size = len;

    list_add(&tag->head, head);
    return 0;

error:
    kfree(pkt);
    return err;
}

static void pkt_counter_modifier(char* buf, int len, struct wg_peer *peer) {
    int val = atomic_read(&peer->jp_packet_counter);
    val = htonl(val);
    memcpy(buf, &val, sizeof(val));
}

static int parse_c_tag(char* val, struct list_head* head) {
    struct jp_tag* tag;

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

static void unix_time_modifier(char* buf, int len, struct wg_peer *peer) {
    u32 time = (u32)ktime_get_real_seconds();
    time = htonl(time);
    memcpy(buf, &time, sizeof(time));
}

static int parse_t_tag(char* val, struct list_head* head) {
    struct jp_tag* tag;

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

static void random_byte_modifier(char* buf, int len, struct wg_peer *peer) {
    get_random_bytes(buf, len);
}

static int parse_r_tag(char* val, struct list_head* head) {
    struct jp_tag* tag;
    int len;

    if (!val || 0 > kstrtoint(val, 10, &len) || len < 0)
        return -EINVAL;

    tag = kzalloc(sizeof(*tag), GFP_KERNEL);
    if (!tag)
        return -ENOMEM;

    tag->pkt_size = len;
    tag->func = random_byte_modifier;

    list_add(&tag->head, head);
    return 0;
}

#define ALPHABET_LEN 26
#define LETTER_LEN (ALPHABET_LEN * 2)

static void random_char_modifier(char* buf, int len, struct wg_peer *peer) {
    int i;
    u32 byte;

    for (i = 0; i < len; ++i) {
        byte = get_random_u32() % LETTER_LEN;
        buf[i] = (byte < ALPHABET_LEN) ? 'a' + byte : 'A' + byte - ALPHABET_LEN;
    }
}

static int parse_rc_tag(char* val, struct list_head* head) {
    struct jp_tag* tag;
    int len;

    if (!val || 0 > kstrtoint(val, 10, &len) || len < 0)
        return -EINVAL;

    tag = kzalloc(sizeof(*tag), GFP_KERNEL);
    if (!tag)
        return -ENOMEM;

    tag->pkt_size = len;
    tag->func = random_char_modifier;

    list_add(&tag->head, head);
    return 0;
}

#define DIGIT_LEN 10

static void random_digit_modifier(char* buf, int len, struct wg_peer *peer) {
    int i;

    for (i = 0; i < len; ++i)
        buf[i] = '0' + get_random_u32() % DIGIT_LEN;
}

static int parse_rd_tag(char* val, struct list_head* head) {
    struct jp_tag* tag;
    int len;

    if (!val || 0 > kstrtoint(val, 10, &len) || len < 0)
        return -EINVAL;

    tag = kzalloc(sizeof(*tag), GFP_KERNEL);
    if (!tag)
        return -ENOMEM;

    tag->pkt_size = len;
    tag->func = random_digit_modifier;

    list_add(&tag->head, head);
    return 0;
}

int jp_parse_tags(char* str, struct list_head* head) {
    int err = 0;
    char* key;
    char* val;

    while (true)
    {
        strsep(&str, "<");
        val = strsep(&str, ">");
        if (!val)
            break;

        key = strsep(&val, " ");

        if (!strcmp(key, "b")) {
            err = parse_b_tag(val, head);
            if (err)
                return err;
        }
        else if (!strcmp(key, "c")) {
            err = parse_c_tag(val, head);
            if (err)
                return err;
        }
        else if (!strcmp(key, "t")) {
            err = parse_t_tag(val, head);
            if (err)
                return err;
        }
        else if (!strcmp(key, "r")) {
            err = parse_r_tag(val, head);
            if (err)
                return err;
        }
        else if (!strcmp(key, "rc")) {
            err = parse_rc_tag(val, head);
            if (err)
                return err;
        }
        else if (!strcmp(key, "rd")) {
            err = parse_rd_tag(val, head);
            if (err)
                return err;
        }
        else
            return -EINVAL;
    }

    return 0;
}

void jp_tag_free(struct jp_tag* tag) {
    kfree(tag->pkt);
}

void jp_spec_free(struct jp_spec *spec) {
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

int jp_spec_setup(struct jp_spec *spec, const char *str) {
    int err = 0;
    int pkt_size = 0, mods_size = 0;
    int built_pkt = 0, built_mods = 0;
    struct jp_tag *tag, *tmp;
    struct jp_modifier *new_mods = NULL, *old_mods;
    char *buf = NULL, *new_desc = NULL, *old_desc;
    u8 *new_pkt = NULL, *old_pkt;
    LIST_HEAD(head);

    if (str == NULL)
        return 0;

    if (str[0] == '\0') {
        jp_spec_free(spec);
        return 0;
    }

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
        if (tag->pkt)
            memcpy(new_pkt + built_pkt, tag->pkt, tag->pkt_size);

        if (tag->func) {
            new_mods[built_mods].func = tag->func;
            new_mods[built_mods].buf = (char *)(new_pkt + built_pkt);
            new_mods[built_mods].buf_len = tag->pkt_size;
            ++built_mods;
        }

        built_pkt += tag->pkt_size;
    }

    mutex_lock(&spec->lock);
    old_desc = spec->desc;
    old_pkt = spec->pkt;
    old_mods = spec->mods;
    spec->desc = new_desc;
    spec->pkt = new_pkt;
    spec->mods = new_mods;
    spec->mods_size = built_mods;
    WRITE_ONCE(spec->pkt_size, built_pkt);
    mutex_unlock(&spec->lock);

    new_desc = NULL;
    new_pkt = NULL;
    new_mods = NULL;

    kfree(old_desc);
    kfree(old_pkt);
    kfree(old_mods);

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

void jp_spec_applymods(struct jp_spec* spec, struct wg_peer* peer) {
    int i;
    struct jp_modifier* mod;

    for (i = 0; i < spec->mods_size; i++) {
        mod = &spec->mods[i];
        if(mod->func)
            mod->func(mod->buf, mod->buf_len, peer);
    }
}
