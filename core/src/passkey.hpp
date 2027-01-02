#pragma once
#include "cbor.hpp"
#include "crypto.hpp"
#include <string>
#include <string_view>
#include <vector>

// Passkeys (WebAuthn). See PLAN.md, "Passkeys".
namespace pm {

struct Passkey {
    std::int64_t algorithm = -7; // COSE number. -7 is ES256, the only one so far.
    crypto::Bytes credential_id, user_id;
    std::string rp_id, user_name, user_display_name;
    SecretBytes private_key; // PKCS#8
};

Passkey create_passkey(std::string rp_id, crypto::View user_id, std::string user_name, std::string user_display_name);
SecretBytes encode_passkey(const Passkey& key);
Passkey decode_passkey(crypto::View in);

// Whether a page at `origin` may use passkeys of `rp_id`: its own host or a parent domain, and only over
// HTTPS (or on localhost). This is what makes passkeys safe against phishing.
// An Android app ("android:apk-key-hash:...") may use those of a website that allows it, which `app_verified` says.
bool is_app_origin(std::string_view origin);
bool rp_id_allowed(std::string_view origin, std::string_view rp_id, bool app_verified = false);

struct PasskeyRequest {
    std::string_view origin;
    crypto::View challenge;
    bool user_verified = false; // the master password or system authentication was just checked, not only a click
    bool app_verified = false;
    crypto::View client_data_hash = {}; // from a browser that makes its own client data, or empty
};
struct PasskeyAnswer {
    crypto::Bytes client_data_json, authenticator_data;
    crypto::Bytes attestation_object, public_key; // when creating. The public key is SubjectPublicKeyInfo.
    crypto::Bytes signature;                      // when signing in
};
PasskeyAnswer answer_create(const Passkey& key, const PasskeyRequest& request);
PasskeyAnswer answer_get(const Passkey& key, const PasskeyRequest& request);

}
