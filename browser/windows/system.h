#pragma once
#include "appclient.h"
#include "plugin.h"
#include "microsoft/webauthn.h"
#include "microsoft/webauthnplugin.h"

// Windows' own functions for passkey providers. Only newer versions of Windows 11 have them, so they are looked up.
struct WebAuthn {
    static const WebAuthn& get();
    bool complete() const;

#define PM_WEBAUTHN(name) decltype(&::name) name = nullptr;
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
};

// Whether the owner of this key (a CNG public key blob) signed it.
bool signedBy(const QByteArray& publicKey, const QByteArray& data, const QByteArray& signature);
// From and to the form that Windows uses (CTAP2, in CBOR). `bytes` is for the caller to free with CoTaskMemFree().
HRESULT readRequest(bool creating, const QByteArray& request, PasskeyAsk& ask);
HRESULT writeAnswer(const PasskeyAsk& ask, const PasskeyAnswer& answer, DWORD& size, BYTE*& bytes);
QByteArray authenticatorInfo(); // what kinds of passkeys we have, also in CBOR
