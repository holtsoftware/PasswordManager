#pragma once
// The interface that Windows calls passkey providers through, from Microsoft's pluginauthenticator.idl (MIT licensed).
#include <windows.h>
#include <unknwn.h>

enum WEBAUTHN_PLUGIN_REQUEST_TYPE { WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR = 1 };
struct WEBAUTHN_PLUGIN_OPERATION_REQUEST {
    HWND hWnd;
    GUID transactionId;
    DWORD cbRequestSignature;
    BYTE* pbRequestSignature;
    WEBAUTHN_PLUGIN_REQUEST_TYPE requestType;
    DWORD cbEncodedRequest;
    BYTE* pbEncodedRequest;
};
struct WEBAUTHN_PLUGIN_OPERATION_RESPONSE {
    DWORD cbEncodedResponse;
    BYTE* pbEncodedResponse;
};
struct WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST {
    GUID transactionId;
    DWORD cbRequestSignature;
    BYTE* pbRequestSignature;
};
enum PLUGIN_LOCK_STATUS { PluginLocked = 0, PluginUnlocked };

struct __declspec(uuid("d26bcf6f-b54c-43ff-9f06-d5bf148625f7")) __declspec(novtable) IPluginAuthenticator : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE MakeCredential(const WEBAUTHN_PLUGIN_OPERATION_REQUEST*, WEBAUTHN_PLUGIN_OPERATION_RESPONSE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetAssertion(const WEBAUTHN_PLUGIN_OPERATION_REQUEST*, WEBAUTHN_PLUGIN_OPERATION_RESPONSE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CancelOperation(const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetLockStatus(PLUGIN_LOCK_STATUS*) = 0;
};

// Ours. The same as in AppxManifest.xml.in, and never to be changed.
inline constexpr CLSID pluginClass = {0x2c0f6c5e, 0x9a41, 0x4f0b, {0xb3, 0x6d, 0x51, 0x0e, 0x7a, 0x94, 0xd8, 0x23}};
