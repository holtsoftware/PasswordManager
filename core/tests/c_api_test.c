/* Uses the library the way another language would: only through the public header. */
#include "pmcore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            ++failures;                                                     \
        }                                                                   \
    } while (0)
#define OK(call) CHECK((call) == PM_OK)

static pm_str str(const char* s) { pm_str r; r.data = s; r.len = strlen(s); return r; }
static bool is(pm_str s, const char* expected) { return s.len == strlen(expected) && memcmp(s.data, expected, s.len) == 0; }
static pm_secret* secret(const char* s)
{
    pm_secret* out = NULL;
    pm_bytes b;
    b.data = (const uint8_t*)s;
    b.len = strlen(s);
    OK(pm_secret_create(b, &out));
    return out;
}
static bool secret_is(const pm_secret* s, const char* expected)
{
    const pm_bytes b = pm_secret_data(s);
    return b.len == strlen(expected) && memcmp(b.data, expected, b.len) == 0;
}

/* A storage backend that keeps its files in memory. */
typedef struct { char path[96]; uint8_t* data; size_t len; int version; } file;
typedef struct { file files[16]; int count; int destroyed; } memory;

static file* find(memory* m, pm_str path)
{
    for (int i = 0; i < m->count; ++i)
        if (is(path, m->files[i].path)) return &m->files[i];
    return NULL;
}
static pm_status mem_list(void* u, pm_sink* out)
{
    memory* m = u;
    for (int i = 0; i < m->count; ++i) {
        char tag[16];
        snprintf(tag, sizeof tag, "%d", m->files[i].version);
        const pm_status s = pm_sink_add_file(out, str(m->files[i].path), str(tag));
        if (s != PM_OK) return s;
    }
    return PM_OK;
}
static pm_status mem_read(void* u, pm_str path, pm_sink* out)
{
    const file* f = find(u, path);
    pm_bytes b;
    if (!f) return PM_ERR_NOT_FOUND;
    b.data = f->data;
    b.len = f->len;
    return pm_sink_write(out, b);
}
static pm_status mem_write(void* u, pm_str path, pm_bytes data)
{
    memory* m = u;
    file* f = find(m, path);
    if (!f) {
        if (m->count == 16 || path.len >= sizeof f->path) return PM_ERR_STORAGE;
        f = &m->files[m->count++];
        memcpy(f->path, path.data, path.len);
    }
    free(f->data);
    f->data = malloc(data.len);
    if (!f->data) return PM_ERR_NO_MEMORY;
    memcpy(f->data, data.data, data.len);
    f->len = data.len;
    f->version++;
    return PM_OK;
}
static pm_status mem_remove(void* u, pm_str path) { (void)u; (void)path; return PM_OK; }
static void mem_destroy(void* u) { ((memory*)u)->destroyed++; }

int main(int argc, char** argv)
{
    static memory mem;
    char dir[2][512];
    pm_storage_callbacks cb = {sizeof cb, &mem, mem_list, mem_read, mem_write, mem_remove, mem_destroy};
    pm_config a = {sizeof a, {NULL, 0}, {NULL, 0}}, b = a;
    pm_storage* storage = NULL;
    pm_vault *va = NULL, *vb = NULL;
    pm_secret *password = secret("correct horse"), *key = NULL, *key_text = NULL, *typed_key = NULL, *value = NULL;
    pm_entry *e = NULL, *old = NULL;
    pm_list* list = NULL;
    pm_changes* changes = NULL;
    pm_summary item;
    pm_field_info info;
    pm_id password_field, otp_field, id;
    pm_otp_info otp;
    pm_password_options options = {sizeof options, 24, true, true, true, true, false};
    uint32_t left = 0;
    size_t count = 0;

    if (argc != 2) return 2;
    for (int i = 0; i < 2; ++i) snprintf(dir[i], sizeof dir[i], "%s/%c", argv[1], 'a' + i);
    a.data_dir = str(dir[0]);
    b.data_dir = str(dir[1]);

    CHECK(pm_version() > 0);
    for (pm_status s = PM_OK; s <= PM_ERR_KEY_CHANGED; ++s) CHECK(strcmp(pm_status_message(s), "Unknown status") != 0);
    CHECK(strcmp(pm_status_message(PM_ERR_KEY_CHANGED + 1), "Unknown status") == 0);

    OK(pm_storage_create_custom(&cb, &storage));
    OK(pm_vault_create(&a, storage, str("Mine"), password, &key, &va));
    if (failures) return 1;
    OK(pm_vault_get_name(va, &value));
    CHECK(secret_is(value, "Mine"));
    pm_secret_free(value);

    /* Make an entry, change its password, and look at its history. */
    {
        const pm_str user = str("adam"), url = str("https://github.com");
        pm_secret *first = secret("first"), *second = secret("second"), *setup = secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        OK(pm_entry_new(va, str("login"), &e));
        OK(pm_entry_set_title(e, str("GitHub")));
        OK(pm_entry_set_usernames(e, &user, 1));
        OK(pm_entry_set_urls(e, &url, 1));
        OK(pm_entry_add_field(e, str("password"), true, first, &password_field));
        OK(pm_entry_add_otp(e, setup, &otp_field));
        OK(pm_entry_save(e));
        OK(pm_entry_set_field(e, &password_field, second));
        OK(pm_entry_save(e));
        pm_secret_free(first); pm_secret_free(second); pm_secret_free(setup);
    }
    id = pm_entry_id(e);
    OK(pm_entry_history_count(e, &count));
    CHECK(count == 1);
    OK(pm_entry_load_history(e, 0, &old));
    OK(pm_entry_get_field(old, &password_field, &value));
    CHECK(secret_is(value, "first"));
    pm_secret_free(value);
    CHECK(pm_entry_set_title(old, str("x")) == PM_ERR_INVALID_ARG);
    pm_entry_free(old);
    OK(pm_entry_restore_history(e, 0));
    OK(pm_entry_get_field(e, &password_field, &value));
    CHECK(secret_is(value, "first"));
    pm_secret_free(value);

    /* RFC 6238: time 59 gives 94287082, of which 6 digits are the last 6. */
    OK(pm_entry_totp_code(e, &otp_field, 59000, &value, &left));
    CHECK(secret_is(value, "287082") && left == 1);
    pm_secret_free(value);
    OK(pm_entry_otp_info(e, &otp_field, &otp));
    CHECK(otp.digits == 6 && otp.period_seconds == 30);
    CHECK(pm_entry_field_count(e) == 2);
    OK(pm_entry_field_info(e, 1, &info));
    CHECK(is(info.kind, "otp") && info.is_secret);
    CHECK(pm_entry_field_info(e, 2, &info) == PM_ERR_INVALID_ARG);

    /* Passkeys: create one, find it, sign in, and refuse the wrong site. */
    {
        static const uint8_t bytes[] = {1, 2, 3, 4};
        pm_passkey_request r;
        pm_passkey_answer *made = NULL, *login = NULL, *none = NULL;
        pm_bytes credential;
        pm_summary found;
        memset(&r, 0, sizeof r);
        r.struct_size = sizeof r;
        r.origin = str("https://login.example.com");
        r.rp_id = str("example.com");
        r.challenge.data = r.user_id.data = bytes;
        r.challenge.len = r.user_id.len = sizeof bytes;
        r.user_name = str("adam");
        OK(pm_passkey_create(va, &r, NULL, &made));
        credential = pm_passkey_answer_part(made, PM_PASSKEY_CREDENTIAL_ID);
        CHECK(credential.len == 32 && pm_passkey_answer_part(made, PM_PASSKEY_SIGNATURE).len == 0);
        OK(pm_passkey_find(va, &r, &list));
        CHECK(pm_list_count(list) == 1);
        OK(pm_list_get(list, 0, &found));
        CHECK(is(found.title, "example.com") && is(found.username, "adam"));
        pm_list_free(list);
        r.credential_ids = &credential;
        r.credential_id_count = 1;
        OK(pm_passkey_get(va, &r, &found.id, &login));
        CHECK(pm_passkey_answer_part(login, PM_PASSKEY_SIGNATURE).len > 60);
        CHECK(pm_passkey_answer_part(login, PM_PASSKEY_USER_ID).len == 4 && pm_passkey_answer_part(login, 7).data == NULL);
        CHECK(pm_passkey_create(va, &r, NULL, &none) == PM_ERR_CONFLICT);
        r.origin = str("https://example.com.evil.net");
        CHECK(pm_passkey_get(va, &r, &found.id, &none) == PM_ERR_INVALID_ARG);
        CHECK(pm_passkey_find(va, &r, &list) == PM_ERR_INVALID_ARG);
        pm_passkey_answer_free(made);
        pm_passkey_answer_free(login);
        OK(pm_vault_trash_entry(va, &found.id));
        OK(pm_vault_empty_trash(va)); /* leaves one entry for the rest of the test */
    }

    /* A second device, using the secret key as typed text. */
    OK(pm_vault_sync(va, &changes));
    pm_changes_free(changes);
    OK(pm_secret_key_format(key, &key_text));
    OK(pm_secret_key_parse(key_text, &typed_key));
    OK(pm_vault_open(&b, storage, &vb));
    CHECK(pm_vault_is_locked(vb));
    CHECK(pm_vault_unlock(vb, key_text, typed_key) == PM_ERR_WRONG_CREDENTIALS);
    OK(pm_vault_unlock(vb, password, typed_key));
    OK(pm_vault_sync(vb, &changes));
    CHECK(pm_changes_count(changes) == 1 && pm_changes_warning_count(changes) == 0);
    pm_changes_free(changes);
    OK(pm_vault_search(vb, str("gihtub"), 10, &list));
    CHECK(pm_list_count(list) == 1);
    OK(pm_list_get(list, 0, &item));
    CHECK(is(item.title, "GitHub") && is(item.username, "adam") && memcmp(&item.id, &id, sizeof id) == 0);
    pm_list_free(list);
    OK(pm_vault_find_for_url(vb, str("https://github.com.evil.example/"), &list));
    CHECK(pm_list_count(list) == 0);
    pm_list_free(list);
    OK(pm_vault_trash_entry(vb, &id));
    OK(pm_vault_list(vb, &list));
    CHECK(pm_list_count(list) == 0);
    pm_list_free(list);
    OK(pm_vault_list_trash(vb, &list));
    CHECK(pm_list_count(list) == 1);
    pm_list_free(list);

    /* Locked vaults give nothing away, even to entries that were already open. */
    OK(pm_vault_lock(va));
    CHECK(pm_entry_get_field(e, &password_field, &value) == PM_ERR_LOCKED);
    CHECK(pm_vault_list(va, &list) == PM_ERR_LOCKED);

    /* Bad arguments are errors, not crashes. */
    CHECK(pm_vault_list(NULL, &list) == PM_ERR_INVALID_ARG);
    CHECK(pm_entry_set_title(e, str("\xff")) == PM_ERR_INVALID_ARG);
    CHECK(pm_vault_open(NULL, storage, &vb) == PM_ERR_INVALID_ARG);
    CHECK(pm_secret_data(NULL).data == NULL && pm_list_count(NULL) == 0 && pm_entry_title(NULL).data == NULL);
    pm_secret_free(NULL); pm_list_free(NULL); pm_entry_free(NULL); pm_changes_free(NULL); pm_vault_close(NULL); pm_storage_free(NULL);

    OK(pm_generate_password(&options, &value));
    CHECK(pm_secret_data(value).len == 24);
    pm_secret_free(value);

    pm_entry_free(e);
    pm_storage_free(storage);
    CHECK(mem.destroyed == 0); /* the vaults still use it */
    pm_vault_close(va);
    pm_vault_close(vb);
    CHECK(mem.destroyed == 1);
    pm_secret_free(password); pm_secret_free(key); pm_secret_free(key_text); pm_secret_free(typed_key);
    for (int i = 0; i < mem.count; ++i) free(mem.files[i].data);
    return failures == 0 ? 0 : 1;
}
