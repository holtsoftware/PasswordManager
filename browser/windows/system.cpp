#include "system.h"

#include <QCryptographicHash>
#include <bcrypt.h>
#include <ncrypt.h>

namespace {

QByteArray bytes(const BYTE* data, DWORD size) { return data ? QByteArray(reinterpret_cast<const char*>(data), static_cast<qsizetype>(size)) : QByteArray(); }
BYTE* raw(const QByteArray& b) { return reinterpret_cast<BYTE*>(const_cast<char*>(b.constData())); }
DWORD size(const QByteArray& b) { return static_cast<DWORD>(b.size()); }

// `list` must be complete: leaving out one could turn "only these" into "any".
bool readCredentials(const WEBAUTHN_CREDENTIAL_LIST& list, PasskeyAsk& ask)
{
    for (DWORD i = 0; i < list.cCredentials; ++i) {
        const auto* c = list.ppCredentials ? list.ppCredentials[i] : nullptr;
        if (!c || !c->pbId || c->cbId == 0)
            return false;
        ask.credentials << bytes(c->pbId, c->cbId);
    }
    return true;
}

}

const WebAuthn& WebAuthn::get()
{
    static const WebAuthn w = [] {
        WebAuthn f;
        const HMODULE dll = LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll)
            return f;
#define PM_WEBAUTHN(name) f.name = reinterpret_cast<decltype(f.name)>(reinterpret_cast<void*>(GetProcAddress(dll, #name)));
        PM_WEBAUTHN(WebAuthNPluginAddAuthenticator)
        PM_WEBAUTHN(WebAuthNPluginFreeAddAuthenticatorResponse)
        PM_WEBAUTHN(WebAuthNPluginRemoveAuthenticator)
        PM_WEBAUTHN(WebAuthNPluginGetAuthenticatorState)
        PM_WEBAUTHN(WebAuthNPluginGetOperationSigningPublicKey)
        PM_WEBAUTHN(WebAuthNPluginFreePublicKeyResponse)
        PM_WEBAUTHN(WebAuthNDecodeMakeCredentialRequest)
        PM_WEBAUTHN(WebAuthNFreeDecodedMakeCredentialRequest)
        PM_WEBAUTHN(WebAuthNEncodeMakeCredentialResponse)
        PM_WEBAUTHN(WebAuthNDecodeGetAssertionRequest)
        PM_WEBAUTHN(WebAuthNFreeDecodedGetAssertionRequest)
        PM_WEBAUTHN(WebAuthNEncodeGetAssertionResponse)
#undef PM_WEBAUTHN
        return f;
    }();
    return w;
}

bool WebAuthn::complete() const
{
    return WebAuthNPluginAddAuthenticator && WebAuthNPluginFreeAddAuthenticatorResponse && WebAuthNPluginRemoveAuthenticator
        && WebAuthNPluginGetAuthenticatorState && WebAuthNPluginGetOperationSigningPublicKey && WebAuthNPluginFreePublicKeyResponse
        && WebAuthNDecodeMakeCredentialRequest && WebAuthNFreeDecodedMakeCredentialRequest && WebAuthNEncodeMakeCredentialResponse
        && WebAuthNDecodeGetAssertionRequest && WebAuthNFreeDecodedGetAssertionRequest && WebAuthNEncodeGetAssertionResponse;
}

bool signedBy(const QByteArray& publicKey, const QByteArray& data, const QByteArray& signature)
{
    if (publicKey.size() < static_cast<qsizetype>(sizeof(BCRYPT_KEY_BLOB)) || signature.isEmpty())
        return false;
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    bool ok = false;
    if (NCryptOpenStorageProvider(&provider, nullptr, 0) == ERROR_SUCCESS
        && NCryptImportKey(provider, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, &key, raw(publicKey), size(publicKey), 0) == ERROR_SUCCESS) {
        const QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
        ULONG magic = 0;
        std::memcpy(&magic, publicKey.constData(), sizeof magic);
        BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
        const bool rsa = magic == BCRYPT_RSAPUBLIC_MAGIC;
        ok = NCryptVerifySignature(key, rsa ? &pss : nullptr, raw(hash), size(hash), raw(signature), size(signature), rsa ? BCRYPT_PAD_PSS : 0) == ERROR_SUCCESS;
    }
    if (key)
        NCryptFreeObject(key);
    if (provider)
        NCryptFreeObject(provider);
    return ok;
}

HRESULT readRequest(bool creating, const QByteArray& request, PasskeyAsk& ask)
{
    const auto& w = WebAuthn::get();
    ask = {};
    ask.creating = creating;
    bool ok = false;
    if (creating) {
        WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST* r = nullptr;
        if (const HRESULT hr = w.WebAuthNDecodeMakeCredentialRequest(size(request), raw(request), &r); FAILED(hr))
            return hr;
        ask.site = QString::fromUtf8(bytes(r->pbRpId, r->cbRpId));
        ask.clientDataHash = bytes(r->pbClientDataHash, r->cbClientDataHash);
        ask.mustVerify = r->pAuthenticatorOptions && r->pAuthenticatorOptions->lUv == 1;
        if (r->pRpInformation && r->pRpInformation->pwszName)
            ask.siteName = QString::fromWCharArray(r->pRpInformation->pwszName);
        if (const auto* user = r->pUserInformation) {
            ask.userId = bytes(user->pbId, user->cbId);
            ask.userName = user->pwszName ? QString::fromWCharArray(user->pwszName) : QString();
            ask.displayName = user->pwszDisplayName ? QString::fromWCharArray(user->pwszDisplayName) : QString();
        }
        ask.es256 = false;
        for (DWORD i = 0; i < r->WebAuthNCredentialParameters.cCredentialParameters; ++i)
            ask.es256 = ask.es256 || r->WebAuthNCredentialParameters.pCredentialParameters[i].lAlg == WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256;
        ok = readCredentials(r->CredentialList, ask);
        w.WebAuthNFreeDecodedMakeCredentialRequest(r);
    } else {
        WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST* r = nullptr;
        if (const HRESULT hr = w.WebAuthNDecodeGetAssertionRequest(size(request), raw(request), &r); FAILED(hr))
            return hr;
        ask.site = QString::fromUtf8(bytes(r->pbRpId, r->cbRpId));
        ask.clientDataHash = bytes(r->pbClientDataHash, r->cbClientDataHash);
        ask.mustVerify = r->pAuthenticatorOptions && r->pAuthenticatorOptions->lUv == 1;
        ok = readCredentials(r->CredentialList, ask);
        w.WebAuthNFreeDecodedGetAssertionRequest(r);
    }
    return ok ? S_OK : E_INVALIDARG;
}

HRESULT writeAnswer(const PasskeyAsk& ask, const PasskeyAnswer& answer, DWORD& outSize, BYTE*& out)
{
    const auto& w = WebAuthn::get();
    if (ask.creating) {
        WEBAUTHN_CREDENTIAL_ATTESTATION a{};
        a.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION;
        a.pwszFormatType = WEBAUTHN_ATTESTATION_TYPE_NONE;
        a.pbAuthenticatorData = raw(answer.authenticatorData);
        a.cbAuthenticatorData = size(answer.authenticatorData);
        return w.WebAuthNEncodeMakeCredentialResponse(&a, &outSize, &out);
    }
    WEBAUTHN_USER_ENTITY_INFORMATION user{};
    user.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
    user.cbId = size(answer.userId);
    user.pbId = raw(answer.userId);
    WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE r{};
    auto& a = r.WebAuthNAssertion;
    a.dwVersion = WEBAUTHN_ASSERTION_CURRENT_VERSION;
    a.pbAuthenticatorData = raw(answer.authenticatorData);
    a.cbAuthenticatorData = size(answer.authenticatorData);
    a.pbSignature = raw(answer.signature);
    a.cbSignature = size(answer.signature);
    a.Credential.dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
    a.Credential.cbId = size(answer.credentialId);
    a.Credential.pbId = raw(answer.credentialId);
    a.Credential.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
    a.pbUserId = raw(answer.userId);
    a.cbUserId = size(answer.userId);
    r.pUserInformation = answer.userId.isEmpty() ? nullptr : &user;
    r.dwNumberOfCredentials = 1;
    return w.WebAuthNEncodeGetAssertionResponse(&r, &outSize, &out);
}

QByteArray authenticatorInfo()
{
    // {1: ["FIDO_2_0"], 3: <which product: not told>, 4: {"rk": true, "up": true, "uv": true}, 9: ["internal"],
    //  10: [{"alg": -7, "type": "public-key"}]}
    return QByteArray("\xa5\x01\x81\x68" "FIDO_2_0" "\x03\x50") + QByteArray(16, '\0')
        + "\x04\xa3\x62" "rk" "\xf5\x62" "up" "\xf5\x62" "uv" "\xf5" "\x09\x81\x68" "internal"
          "\x0a\x81\xa2\x63" "alg" "\x26\x64" "type" "\x6a" "public-key";
}
