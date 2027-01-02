// Windows starts this to ask for passkeys, and it asks the app. It also tells Windows that we have passkeys at all.
// Needs Windows 11 with the update of November 2025 or later, and to be installed as part of a package (AppxManifest.xml.in).
#include "socketname.h"
#include "system.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QProcess>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <winrt/base.h>

using namespace Qt::StringLiterals;

namespace {

std::atomic<int> working = 0;
std::atomic<ULONGLONG> lastUsed = 0;
std::mutex currentMutex;
GUID current{}; // the request that is being answered
std::atomic<bool> cancelled = false;

QByteArray windowsKey()
{
    const auto& w = WebAuthn::get();
    DWORD size = 0;
    BYTE* key = nullptr;
    if (FAILED(w.WebAuthNPluginGetOperationSigningPublicKey(pluginClass, &size, &key)) || !key)
        return {};
    const QByteArray out(reinterpret_cast<const char*>(key), static_cast<qsizetype>(size));
    w.WebAuthNPluginFreePublicKeyResponse(key);
    return out;
}

void startApp()
{
    AllowSetForegroundWindow(ASFW_ANY); // it is about to ask something
    QProcess::startDetached(QDir(QCoreApplication::applicationDirPath()).filePath(u"passwordmanager.exe"_s), {});
}

struct Plugin : winrt::implements<Plugin, IPluginAuthenticator> {
    HRESULT STDMETHODCALLTYPE MakeCredential(const WEBAUTHN_PLUGIN_OPERATION_REQUEST* in, WEBAUTHN_PLUGIN_OPERATION_RESPONSE* out) override
    {
        return reply(true, in, out);
    }
    HRESULT STDMETHODCALLTYPE GetAssertion(const WEBAUTHN_PLUGIN_OPERATION_REQUEST* in, WEBAUTHN_PLUGIN_OPERATION_RESPONSE* out) override
    {
        return reply(false, in, out);
    }
    HRESULT STDMETHODCALLTYPE CancelOperation(const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST* in) override
    {
        if (!in)
            return E_INVALIDARG;
        const std::lock_guard lock(currentMutex);
        if (working == 0 || in->transactionId != current)
            return NTE_NOT_FOUND;
        cancelled = true;
        return S_OK;
    }
    // Only the app knows, and it asks for the password when needed.
    HRESULT STDMETHODCALLTYPE GetLockStatus(PLUGIN_LOCK_STATUS* out) override
    {
        if (!out)
            return E_POINTER;
        *out = PluginLocked;
        return S_OK;
    }

private:
    // COM can't send an answer without a buffer, not even a refusal: Windows would see a failed call instead of our reason.
    static HRESULT reply(bool creating, const WEBAUTHN_PLUGIN_OPERATION_REQUEST* in, WEBAUTHN_PLUGIN_OPERATION_RESPONSE* out) noexcept
    {
        const HRESULT hr = answer(creating, in, out);
        if (FAILED(hr) && out)
            *out = {0, static_cast<BYTE*>(CoTaskMemAlloc(1))};
        return hr;
    }
    static HRESULT answer(bool creating, const WEBAUTHN_PLUGIN_OPERATION_REQUEST* in, WEBAUTHN_PLUGIN_OPERATION_RESPONSE* out) noexcept
    try {
        if (!in || !out)
            return E_INVALIDARG;
        *out = {};
        if (in->requestType != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR || !in->pbEncodedRequest || !in->pbRequestSignature)
            return E_INVALIDARG;
        {
            const std::lock_guard lock(currentMutex);
            if (working > 0)
                return HRESULT_FROM_WIN32(ERROR_BUSY); // one at a time
            ++working;
            current = in->transactionId;
            cancelled = false;
        }
        struct Done { ~Done() { lastUsed = GetTickCount64(); --working; } } done;

        // Any program of this user can call us, and could name any website. Windows signs what it asks.
        const QByteArray request(reinterpret_cast<const char*>(in->pbEncodedRequest), static_cast<qsizetype>(in->cbEncodedRequest));
        const QByteArray signature(reinterpret_cast<const char*>(in->pbRequestSignature), static_cast<qsizetype>(in->cbRequestSignature));
        if (!signedBy(windowsKey(), request, signature))
            return NTE_BAD_SIGNATURE;
        PasskeyAsk ask;
        if (const HRESULT hr = readRequest(creating, request, ask); FAILED(hr))
            return hr;
        AllowSetForegroundWindow(ASFW_ANY); // the app's question has to come to the front
        const PasskeyAnswer a = askApp(ask, browserSocketName(), startApp, [] { return cancelled.load(); });
        switch (a.result) {
        case PasskeyAnswer::Done: return writeAnswer(ask, a, out->cbEncodedResponse, out->pbEncodedResponse);
        case PasskeyAnswer::Denied: return NTE_USER_CANCELLED;
        case PasskeyAnswer::Exists: return NTE_EXISTS;
        case PasskeyAnswer::NotFound: return NTE_NOT_FOUND;
        case PasskeyAnswer::Failed: break;
        }
        return cancelled ? NTE_USER_CANCELLED : E_FAIL;
    } catch (const std::bad_alloc&) {
        return E_OUTOFMEMORY;
    } catch (...) {
        return E_FAIL;
    }
};

struct Factory : winrt::implements<Factory, IClassFactory> {
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** out) noexcept override
    {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        lastUsed = GetTickCount64();
        if (outer)
            return CLASS_E_NOAGGREGATION;
        return winrt::make<Plugin>().as(iid, out);
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL) noexcept override { return S_OK; }
};

// Answers Windows until it has been quiet for a while.
int serve()
{
    DWORD cookie = 0;
    const auto factory = winrt::make<Factory>();
    if (const HRESULT hr = CoRegisterClassObject(pluginClass, factory.get(), CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie); FAILED(hr))
        return hr;
    lastUsed = GetTickCount64();
    while (working > 0 || GetTickCount64() - lastUsed < 120000)
        Sleep(1000);
    CoRevokeClassObject(cookie);
    return 0;
}

HRESULT add()
{
    const auto& w = WebAuthn::get();
    if (!w.complete())
        return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); // an older Windows
    QFile file(u":/logo.svg"_s);
    const std::wstring logo = file.open(QIODevice::ReadOnly) ? QString::fromLatin1(file.readAll().toBase64()).toStdWString() : std::wstring();
    const QByteArray info = authenticatorInfo();
    const WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS options{
        L"Password Manager", pluginClass, nullptr, logo.empty() ? nullptr : logo.c_str(), logo.empty() ? nullptr : logo.c_str(),
        static_cast<DWORD>(info.size()), reinterpret_cast<const BYTE*>(info.constData()), 0, nullptr};
    WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE* response = nullptr;
    const HRESULT hr = w.WebAuthNPluginAddAuthenticator(&options, &response);
    if (response)
        w.WebAuthNPluginFreeAddAuthenticatorResponse(response);
    return hr;
}

}

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    winrt::init_apartment();
    const QStringList arguments = app.arguments();
    const QString what = arguments.value(1);
    if (what == u"--add" || what == u"--remove" || what == u"--state") {
        const auto& w = WebAuthn::get();
        HRESULT hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        AUTHENTICATOR_STATE state = AuthenticatorState_Disabled;
        if (what == u"--add")
            hr = add();
        else if (w.complete())
            hr = what == u"--remove" ? w.WebAuthNPluginRemoveAuthenticator(pluginClass) : w.WebAuthNPluginGetAuthenticatorState(pluginClass, &state);
        std::printf("%s: 0x%08lx%s\n", qPrintable(what), static_cast<unsigned long>(hr),
                    what != u"--state" || FAILED(hr) ? "" : state == AuthenticatorState_Enabled ? ", on" : ", off");
        return FAILED(hr) ? 1 : 0;
    }
    return serve();
}
