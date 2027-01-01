/*
 * Public C API of the password manager core. See PLAN.md, "C API".
 *
 * - Functions that can fail return a pm_status. Their outputs are only set on success.
 * - Free every object with its own free function, which accepts NULL.
 * - A pm_str or pm_bytes returned by a function belongs to the object it came from, and is valid until
 *   that object is changed or freed. The library copies what you pass in.
 * - Text is UTF-8. Convert master passwords to Unicode form NFC first, or the same password typed on
 *   another system may not match.
 * - A pm_vault can be used from any thread. Use other objects from one thread at a time.
 * - Creating, unlocking, syncing, and changing passwords or keys are slow. Call them in the background.
 */
#ifndef PMCORE_H
#define PMCORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#  if defined(PM_BUILDING_CORE)
#    define PM_API __declspec(dllexport)
#  else
#    define PM_API __declspec(dllimport)
#  endif
#else
#  define PM_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Values are part of the ABI: never renumber them, only add new ones. */
typedef int32_t pm_status;
enum {
    PM_OK = 0,
    PM_ERR_INVALID_ARG = 1,
    PM_ERR_NO_MEMORY = 2,
    PM_ERR_LOCKED = 3,
    PM_ERR_WRONG_CREDENTIALS = 4,
    PM_ERR_CORRUPT = 5,
    PM_ERR_NOT_FOUND = 6,
    PM_ERR_STORAGE = 7,
    PM_ERR_OFFLINE = 8,
    PM_ERR_CONFLICT = 9,
    PM_ERR_UNSUPPORTED_VERSION = 10,
    PM_ERR_CANCELLED = 11,
    PM_ERR_INTERNAL = 12,
    PM_ERR_IN_USE = 13,
    PM_ERR_KEY_CHANGED = 14
};

/* Library version as (major << 16) | (minor << 8) | patch. */
PM_API uint32_t pm_version(void);

/* English description of a status, for logs. Never NULL. Don't free it. */
PM_API const char* pm_status_message(pm_status status);

/* ---------- Basic types ---------- */

typedef struct pm_vault pm_vault;     /* an open vault */
typedef struct pm_storage pm_storage; /* where a vault syncs to */
typedef struct pm_list pm_list;       /* list or search results, without secrets */
typedef struct pm_entry pm_entry;     /* one entry, being viewed or edited */
typedef struct pm_changes pm_changes; /* what a sync changed */
typedef struct pm_secret pm_secret;   /* protected memory, wiped when freed */
typedef struct pm_sink pm_sink;       /* receives data from storage callbacks */

typedef struct { const char* data; size_t len; } pm_str;
typedef struct { const uint8_t* data; size_t len; } pm_bytes;
typedef struct { uint8_t bytes[16]; } pm_id;

/* ---------- Secrets ---------- */

PM_API pm_status pm_secret_create(pm_bytes data, pm_secret** out);
PM_API pm_bytes pm_secret_data(const pm_secret* secret);
PM_API void pm_secret_free(pm_secret* secret);

/* ---------- Storage ---------- */

/*
 * A storage backend. It only ever sees encrypted files. Paths are relative and use '/'. Callbacks run on
 * the thread that called into the library, and must not call functions on the vault that uses them.
 */
typedef struct {
    uint32_t struct_size; /* sizeof(pm_storage_callbacks) */
    void* user_data;
    /* Calls pm_sink_add_file for every file. */
    pm_status (*list)(void* user_data, pm_sink* out);
    /* Calls pm_sink_write with the contents. Returns PM_ERR_NOT_FOUND if the file doesn't exist. */
    pm_status (*read)(void* user_data, pm_str path, pm_sink* out);
    /* Replaces the whole file, or leaves it as it was on failure. */
    pm_status (*write)(void* user_data, pm_str path, pm_bytes data);
    /* Succeeds if the file doesn't exist. */
    pm_status (*remove)(void* user_data, pm_str path);
    void (*destroy)(void* user_data); /* may be NULL */
} pm_storage_callbacks;

PM_API pm_status pm_storage_open_folder(pm_str path, pm_storage** out);
PM_API pm_status pm_storage_create_custom(const pm_storage_callbacks* callbacks, pm_storage** out);
/* The change tag is any text that changes whenever the file does, such as an ETag. */
PM_API pm_status pm_sink_add_file(pm_sink* sink, pm_str path, pm_str change_tag);
PM_API pm_status pm_sink_write(pm_sink* sink, pm_bytes data); /* can be called repeatedly */
/* Vaults that use it keep working. It is destroyed after the last one closes. */
PM_API void pm_storage_free(pm_storage* storage);

/* ---------- Vault ---------- */

typedef struct {
    uint32_t struct_size; /* sizeof(pm_config) */
    pm_str data_dir;      /* the encrypted local copy. Use a separate folder for each vault. */
    pm_str cache_dir;     /* the encrypted search index. Can be empty to not save one. */
} pm_config;

/* Creates an unlocked vault. Fails with PM_ERR_CONFLICT if the storage already has one. */
PM_API pm_status pm_vault_create(const pm_config* config, pm_storage* storage, pm_str name,
                                 const pm_secret* password, pm_secret** out_secret_key, pm_vault** out);
/* Opens a vault, still locked. Only needs the storage the first time on a device. */
PM_API pm_status pm_vault_open(const pm_config* config, pm_storage* storage, pm_vault** out);
PM_API pm_status pm_vault_unlock(pm_vault* vault, const pm_secret* password, const pm_secret* secret_key);
PM_API pm_status pm_vault_lock(pm_vault* vault);
PM_API bool pm_vault_is_locked(const pm_vault* vault);
/* Locks and frees the vault. Free its entries first. */
PM_API void pm_vault_close(pm_vault* vault);

PM_API pm_status pm_vault_get_id(const pm_vault* vault, pm_id* out);
PM_API pm_status pm_vault_get_name(const pm_vault* vault, pm_secret** out);
PM_API pm_status pm_vault_set_name(pm_vault* vault, pm_str name);
/* PM_ERR_WRONG_CREDENTIALS if either is wrong. Changes nothing. */
PM_API pm_status pm_vault_check_password(pm_vault* vault, const pm_secret* password,
                                         const pm_secret* secret_key);
PM_API pm_status pm_vault_change_password(pm_vault* vault, const pm_secret* old_password,
                                          const pm_secret* secret_key, const pm_secret* new_password);
PM_API pm_status pm_vault_replace_secret_key(pm_vault* vault, const pm_secret* password,
                                             const pm_secret* old_key, pm_secret** out_new_key);
/* Encrypts everything again with a new vault key. Syncs before and after, so it needs the storage. */
PM_API pm_status pm_vault_replace_vault_key(pm_vault* vault, const pm_secret* password,
                                            const pm_secret* secret_key);

/* For fingerprint and face unlock only: the exported key opens the whole vault. */
PM_API pm_status pm_vault_export_key(pm_vault* vault, pm_secret** out);
PM_API pm_status pm_vault_unlock_with_key(pm_vault* vault, const pm_secret* key);

/* A main vault can keep the keys of other vaults, so that unlocking it is enough to open them too. Whoever can open
 * the main vault can then open the others. Changing another vault's master password doesn't affect this. */
PM_API pm_status pm_vault_link(pm_vault* main, pm_vault* other); /* both unlocked. Also updates a saved key */
/* PM_ERR_NOT_FOUND if it isn't linked. PM_ERR_WRONG_CREDENTIALS if its vault key was replaced: unlock it once
 * with its master password, and link it again. */
PM_API pm_status pm_vault_unlock_linked(pm_vault* main, pm_vault* other);
PM_API pm_status pm_vault_unlink(pm_vault* main, const pm_id* other);

/* The secret key as text: PM1- and 8 groups of 7 characters, with a checksum. */
PM_API pm_status pm_secret_key_format(const pm_secret* key, pm_secret** out_text);
PM_API pm_status pm_secret_key_parse(const pm_secret* text, pm_secret** out_key);

/* ---------- Sync ---------- */

/* Moving an entry to the trash or back is an update. Removed means it was erased for good. */
typedef int32_t pm_change_kind;
enum { PM_CHANGE_ADDED = 0, PM_CHANGE_UPDATED = 1, PM_CHANGE_REMOVED = 2 };

/* PM_ERR_KEY_CHANGED means the vault has to be locked and unlocked with the master password first. */
PM_API pm_status pm_vault_sync(pm_vault* vault, pm_changes** out);
PM_API pm_status pm_vault_cancel_sync(pm_vault* vault);
PM_API size_t pm_changes_count(const pm_changes* changes);
PM_API pm_status pm_changes_get(const pm_changes* changes, size_t index, pm_id* id, pm_change_kind* kind);
PM_API size_t pm_changes_warning_count(const pm_changes* changes);
PM_API pm_str pm_changes_warning(const pm_changes* changes, size_t index);
PM_API void pm_changes_free(pm_changes* changes);

/* ---------- Listing and searching ---------- */

typedef struct {
    pm_id id;
    pm_str type, title, username, url; /* the first username and URL */
    pm_id category;                    /* the category this is in. All zero for none */
    int64_t modified_ms;               /* since 1970, UTC */
    int32_t score;                     /* how well it matches a search, to merge several results. Or 0 */
} pm_summary;

PM_API pm_status pm_vault_list(pm_vault* vault, pm_list** out);       /* by title */
PM_API pm_status pm_vault_list_trash(pm_vault* vault, pm_list** out); /* newest first */
/* Tolerates typos. Best matches first. A max_results of 0 means no limit. */
PM_API pm_status pm_vault_search(pm_vault* vault, pm_str query, size_t max_results, pm_list** out);
/* For autofill: strict. Pass the page's real address from the browser. */
PM_API pm_status pm_vault_find_for_url(pm_vault* vault, pm_str url, pm_list** out);
/* Categories form a tree: the summary's `category` is the one it is inside of. Categories and templates are
 * entries of the types "category" and "template": make, rename, load and save them as such. They are not in the
 * lists above, except for templates in the trash. */
PM_API pm_status pm_vault_list_categories(pm_vault* vault, pm_list** out); /* by title */
PM_API pm_status pm_vault_list_templates(pm_vault* vault, pm_list** out);  /* by title */
/* What is in it moves to the category around it. Don't use pm_vault_trash_entry for this. */
PM_API pm_status pm_vault_remove_category(pm_vault* vault, const pm_id* category);
PM_API size_t pm_list_count(const pm_list* list);
PM_API pm_status pm_list_get(const pm_list* list, size_t index, pm_summary* out);
PM_API void pm_list_free(pm_list* list);

/* ---------- Entries ---------- */

PM_API pm_status pm_entry_new(pm_vault* vault, pm_str type, pm_entry** out);
/* A new login with the template's fields, their values, and everything else but its title. */
PM_API pm_status pm_entry_new_from_template(pm_vault* vault, const pm_id* template_id, pm_entry** out);
/* A new template with the entry's title, tags, category and fields, but without any values. */
PM_API pm_status pm_template_new_from_entry(const pm_entry* entry, pm_entry** out);
PM_API pm_status pm_entry_load(pm_vault* vault, const pm_id* id, pm_entry** out);
PM_API pm_status pm_entry_save(pm_entry* entry); /* locally. The next sync uploads it. */
PM_API void pm_entry_free(pm_entry* entry);

PM_API pm_id pm_entry_id(const pm_entry* entry);
PM_API pm_str pm_entry_type(const pm_entry* entry);
PM_API int64_t pm_entry_modified_ms(const pm_entry* entry); /* 0 if never saved */
PM_API pm_str pm_entry_title(const pm_entry* entry);
PM_API pm_status pm_entry_set_title(pm_entry* entry, pm_str title);
PM_API size_t pm_entry_username_count(const pm_entry* entry);
PM_API pm_str pm_entry_username(const pm_entry* entry, size_t index);
PM_API pm_status pm_entry_set_usernames(pm_entry* entry, const pm_str* items, size_t count);
PM_API size_t pm_entry_url_count(const pm_entry* entry);
PM_API pm_str pm_entry_url(const pm_entry* entry, size_t index);
PM_API pm_status pm_entry_set_urls(pm_entry* entry, const pm_str* items, size_t count);
PM_API size_t pm_entry_tag_count(const pm_entry* entry);
PM_API pm_str pm_entry_tag(const pm_entry* entry, size_t index);
PM_API pm_status pm_entry_set_tags(pm_entry* entry, const pm_str* items, size_t count);

PM_API pm_status pm_entry_category(const pm_entry* entry, pm_id* out); /* all zero for none */
/* NULL or all zero for none. PM_ERR_INVALID_ARG if it would put a category inside itself. */
PM_API pm_status pm_entry_set_category(pm_entry* entry, const pm_id* category);

/* Fields: "password", "text", "note", "otp", "recovery_codes", "passkey" and so on. Listing them never returns values.
 * They keep their order. The first "password" is the one to sign in with. */
typedef struct {
    pm_id id;
    pm_str kind;
    pm_str label; /* the name the user gave it. Empty for the usual name of its kind */
    bool is_secret; /* the app should hide it until asked */
} pm_field_info;

PM_API size_t pm_entry_field_count(const pm_entry* entry);
PM_API pm_status pm_entry_field_info(const pm_entry* entry, size_t index, pm_field_info* out);
PM_API pm_status pm_entry_get_field(const pm_entry* entry, const pm_id* field, pm_secret** out);
PM_API pm_status pm_entry_add_field(pm_entry* entry, pm_str kind, bool is_secret, const pm_secret* value,
                                    pm_id* out_id);
PM_API pm_status pm_entry_set_field(pm_entry* entry, const pm_id* field, const pm_secret* value);
PM_API pm_status pm_entry_set_field_label(pm_entry* entry, const pm_id* field, pm_str label);
PM_API pm_status pm_entry_move_field(pm_entry* entry, const pm_id* field, size_t index); /* its new place, from 0 */
PM_API pm_status pm_entry_remove_field(pm_entry* entry, const pm_id* field);

/* Older versions. Index 0 is the newest of them. */
PM_API pm_status pm_entry_history_count(const pm_entry* entry, size_t* out);
PM_API pm_status pm_entry_load_history(const pm_entry* entry, size_t index, pm_entry** out); /* read-only */
/* Copies an older version into `entry`. Save it to keep the result. */
PM_API pm_status pm_entry_restore_history(pm_entry* entry, size_t index);

/* Trash: kept for 30 days, then erased by a sync. */
PM_API pm_status pm_vault_trash_entry(pm_vault* vault, const pm_id* id);
PM_API pm_status pm_vault_restore_entry(pm_vault* vault, const pm_id* id);
PM_API pm_status pm_vault_empty_trash(pm_vault* vault);

/* Moves an entry or template to another unlocked vault, with its history. It keeps its ID. It goes into the category
 * with the same name and place there, which is made if needed. Nothing of it stays in the first vault, not even in the
 * trash. If this fails, the entry is still in the first vault, and may be in both. */
PM_API pm_status pm_vault_move_entry(pm_vault* vault, const pm_id* id, pm_vault* to);

/* ---------- 2FA codes ---------- */

typedef struct {
    uint32_t digits;
    uint32_t period_seconds; /* 0 for counter-based codes */
} pm_otp_info;

/* Adds an "otp" field from an otpauth:// link (such as from a QR code) or a plain setup key. */
PM_API pm_status pm_entry_add_otp(pm_entry* entry, const pm_secret* uri_or_key, pm_id* out_id);
PM_API pm_status pm_entry_otp_info(const pm_entry* entry, const pm_id* field, pm_otp_info* out);
PM_API pm_status pm_entry_totp_code(const pm_entry* entry, const pm_id* field, int64_t now_ms,
                                    pm_secret** out_code, uint32_t* out_seconds_left);
/* Each counter-based code can only be used once, so this also saves the entry. */
PM_API pm_status pm_entry_hotp_next(pm_entry* entry, const pm_id* field, pm_secret** out_code);

/* ---------- Passkeys ---------- */

/*
 * A website's request. The origin must be the page's real one, from the browser and never from the page
 * itself. Requests are refused with PM_ERR_INVALID_ARG if the origin may not use the RP ID.
 * Always ask the user before calling pm_passkey_create or pm_passkey_get.
 */
typedef struct {
    uint32_t struct_size; /* sizeof(pm_passkey_request) */
    pm_str origin;        /* such as "https://login.example.com", or "android:apk-key-hash:..." for an Android app */
    pm_str rp_id;         /* such as "example.com" */
    pm_bytes challenge;
    bool user_verified;   /* the master password or system authentication was just checked */
    /* For apps: whether https://<rp_id>/.well-known/assetlinks.json was just read and allows this app, with this
       signing key, to get logins. Apps are refused without it, or any app could use any website's passkeys. */
    bool app_verified;
    /* If a trusted browser makes its own client data, the SHA-256 hash of that. It is signed instead of ours, and
       PM_PASSKEY_CLIENT_DATA_JSON is then empty, and the challenge isn't needed. Only for websites. Usually empty. */
    pm_bytes client_data_hash;
    const pm_bytes* credential_ids; /* allowed when signing in, excluded when creating. Can be empty. */
    size_t credential_id_count;
    pm_str rp_name;                 /* the rest is only for creating */
    pm_bytes user_id;
    pm_str user_name;
    pm_str user_display_name;
} pm_passkey_request;

typedef struct pm_passkey_answer pm_passkey_answer;
typedef int32_t pm_passkey_part;
enum {
    PM_PASSKEY_CREDENTIAL_ID = 0,
    PM_PASSKEY_CLIENT_DATA_JSON = 1,
    PM_PASSKEY_AUTHENTICATOR_DATA = 2,
    PM_PASSKEY_ATTESTATION_OBJECT = 3, /* only when creating */
    PM_PASSKEY_PUBLIC_KEY = 4,         /* only when creating */
    PM_PASSKEY_SIGNATURE = 5,          /* only when signing in */
    PM_PASSKEY_USER_ID = 6
};

/* The entries with a passkey for this request. */
PM_API pm_status pm_passkey_find(pm_vault* vault, const pm_passkey_request* request, pm_list** out);
/* Creates a passkey and saves it in an existing entry, or in a new one if `entry` is NULL.
   Fails with PM_ERR_CONFLICT if the vault already has one of the excluded passkeys. */
PM_API pm_status pm_passkey_create(pm_vault* vault, const pm_passkey_request* request, const pm_id* entry,
                                   pm_passkey_answer** out);
PM_API pm_status pm_passkey_get(pm_vault* vault, const pm_passkey_request* request, const pm_id* entry,
                                pm_passkey_answer** out);
PM_API pm_bytes pm_passkey_answer_part(const pm_passkey_answer* answer, pm_passkey_part part);
PM_API void pm_passkey_answer_free(pm_passkey_answer* answer);

/* ---------- Importing ---------- */

typedef struct pm_import pm_import; /* what an export file contains, before it is imported */

typedef struct {
    pm_str type, title, username, url;
    bool trashed;        /* it was in the other app's trash */
    bool likely_duplicate; /* the vault, or an item before it, has the same title, usernames and websites */
} pm_import_item;

/* Reads a JSON export from Enpass's desktop app, without changing the vault. The vault has to be unlocked. */
PM_API pm_status pm_import_read_enpass(pm_vault* vault, pm_bytes json, pm_import** out);
PM_API size_t pm_import_count(const pm_import* import);
PM_API pm_status pm_import_get(const pm_import* import, size_t index, pm_import_item* out);
/* What can't be brought over. */
PM_API size_t pm_import_warning_count(const pm_import* import);
PM_API pm_str pm_import_warning(const pm_import* import, size_t index);
/* Saves the items to the vault. Slow for large files. If it fails, earlier items stay imported. */
PM_API pm_status pm_import_run(const pm_import* import, bool include_trashed, bool include_duplicates,
                               size_t* out_imported);
PM_API void pm_import_free(pm_import* import);

/* ---------- Generating passwords ---------- */

typedef struct {
    uint32_t struct_size; /* sizeof(pm_password_options) */
    uint32_t length;
    bool lower, upper, digits, symbols;
    bool avoid_ambiguous; /* leaves out characters that look alike */
} pm_password_options;

PM_API pm_status pm_generate_password(const pm_password_options* options, pm_secret** out);

typedef struct {
    uint32_t struct_size; /* sizeof(pm_passphrase_options) */
    uint32_t words; /* 3 to 64 */
    bool uppercase; /* the first letter of every word */
    bool digits;    /* a digit after one of the words */
    pm_str separator; /* between the words. At most 16 bytes, and may be empty */
} pm_passphrase_options;

PM_API pm_status pm_generate_passphrase(const pm_passphrase_options* options, pm_secret** out);

/* How hard results are to guess, for someone who knows the options: one of 2^bits. */
PM_API pm_status pm_password_bits(const pm_password_options* options, uint32_t* out_bits);
PM_API pm_status pm_passphrase_bits(const pm_passphrase_options* options, uint32_t* out_bits);

#ifdef __cplusplus
}
#endif

#endif
