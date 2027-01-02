#include "platform.h"

#include <BreezeIcons>
#include <QAbstractNativeEventFilter>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QIcon>
#include <QQuickStyle>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTimer>
#include <QWindow>
#include <thread>

#include <windows.h>
#include <dpapi.h>
#include <wtsapi32.h>
#include <userconsentverifierinterop.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.UI.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>

using namespace Qt::StringLiterals;
namespace hello = winrt::Windows::Security::Credentials::UI;
namespace credentials = winrt::Windows::Security::Credentials;
using HelloResult = winrt::Windows::Foundation::IAsyncOperation<hello::UserConsentVerificationResult>;

namespace {

// Files that only this Windows user can decrypt, on this computer (DPAPI).
class DpapiStore : public SecretStore {
public:
    void write(const QString& name, const QByteArray& value, std::function<void(QString)> done) override
    {
        const QString error = save(name, value);
        QTimer::singleShot(0, [done, error] { done(error); });
    }
    void read(const QString& name, std::function<void(QByteArray, QString)> done) override
    {
        QByteArray value;
        const QString error = load(name, value);
        QTimer::singleShot(0, [done, value, error] { done(value, error); });
    }
    void remove(const QString& name) override { QFile::remove(path(name)); }

private:
    static QString path(const QString& name)
    {
        return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + u"/secrets/"_s + name;
    }
    static QString message(DWORD code) { return qt_error_string(static_cast<int>(code)); }
    static DATA_BLOB blob(const QByteArray& b)
    {
        return {static_cast<DWORD>(b.size()), reinterpret_cast<BYTE*>(const_cast<char*>(b.constData()))};
    }

    static QString save(const QString& name, const QByteArray& value)
    {
        // The name is mixed in, so that files can't be swapped.
        const QByteArray purpose = name.toUtf8();
        DATA_BLOB in = blob(value), extra = blob(purpose), out{};
        if (!CryptProtectData(&in, nullptr, &extra, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
            return message(GetLastError());
        const QByteArray sealed(reinterpret_cast<const char*>(out.pbData), static_cast<qsizetype>(out.cbData));
        LocalFree(out.pbData);
        QDir().mkpath(QFileInfo(path(name)).path());
        QSaveFile file(path(name));
        if (!file.open(QIODevice::WriteOnly) || file.write(sealed) != sealed.size() || !file.commit())
            return file.errorString();
        return {};
    }
    static QString load(const QString& name, QByteArray& value)
    {
        QFile file(path(name));
        if (!file.open(QIODevice::ReadOnly))
            return file.errorString();
        const QByteArray sealed = file.readAll(), purpose = name.toUtf8();
        DATA_BLOB in = blob(sealed), extra = blob(purpose), out{};
        if (!CryptUnprotectData(&in, nullptr, &extra, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
            return message(GetLastError());
        value = QByteArray(reinterpret_cast<const char*>(out.pbData), static_cast<qsizetype>(out.cbData));
        SecureZeroMemory(out.pbData, out.cbData);
        LocalFree(out.pbData);
        return {};
    }
};

class HelloAuth : public SystemAuth {
public:
    bool available() override
    {
        check();
        return available_;
    }
    bool canSign() override
    {
        check();
        return available_ && canSign_;
    }
    void signature(const QByteArray& challenge, bool create, std::function<void(QByteArray)> done) override
    {
        // The prompt belongs to another program, which may only come to the front if we allow it.
        AllowSetForegroundWindow(ASFW_ANY);
        // On its own thread, as waiting isn't allowed on the UI thread.
        std::thread([challenge, create, done] {
            QByteArray result;
            try {
                winrt::init_apartment();
                result = sign(challenge, create);
            } catch (const winrt::hresult_error&) {
            }
            if (qApp)
                QMetaObject::invokeMethod(qApp, [done, result] { done(result); }, Qt::QueuedConnection);
        }).detach();
    }
    void check()
    {
        if (!checked_) {
            checked_ = true;
            // On its own thread, as waiting isn't allowed on the UI thread.
            std::thread([this] {
                try {
                    winrt::init_apartment();
                    available_ = hello::UserConsentVerifier::CheckAvailabilityAsync().get() == hello::UserConsentVerifierAvailability::Available;
                    canSign_ = credentials::KeyCredentialManager::IsSupportedAsync().get();
                } catch (const winrt::hresult_error&) {
                }
            }).join();
        }
    }
    void authenticate(std::function<void(bool)> done) override
    {
        const auto finish = [done](bool ok) { QMetaObject::invokeMethod(qApp, [done, ok] { done(ok); }, Qt::QueuedConnection); };
        const QWindow* window = QGuiApplication::focusWindow();
        if (!window && !QGuiApplication::topLevelWindows().isEmpty())
            window = QGuiApplication::topLevelWindows().constFirst();
        if (!window)
            return finish(false);
        try {
            const auto interop = winrt::get_activation_factory<hello::UserConsentVerifier, IUserConsentVerifierInterop>();
            const winrt::hstring text(QCoreApplication::translate("Platform", "Unlock your vault").toStdWString());
            HelloResult operation{nullptr};
            winrt::check_hresult(interop->RequestVerificationForWindowAsync(
                reinterpret_cast<HWND>(window->winId()), static_cast<HSTRING>(winrt::get_abi(text)), winrt::guid_of<HelloResult>(),
                winrt::put_abi(operation)));
            operation.Completed([finish](const HelloResult& r, winrt::Windows::Foundation::AsyncStatus status) {
                finish(status == winrt::Windows::Foundation::AsyncStatus::Completed
                       && r.GetResults() == hello::UserConsentVerificationResult::Verified);
            });
        } catch (const winrt::hresult_error&) {
            finish(false);
        }
    }

private:
    static QByteArray sign(const QByteArray& challenge, bool create)
    {
        const winrt::hstring name = L"holtsoftware.passwordmanager";
        auto found = credentials::KeyCredentialManager::OpenAsync(name).get();
        if (create && found.Status() == credentials::KeyCredentialStatus::NotFound)
            found = credentials::KeyCredentialManager::RequestCreateAsync(name, credentials::KeyCredentialCreationOption::FailIfExists).get();
        if (found.Status() != credentials::KeyCredentialStatus::Success)
            return {};
        using winrt::Windows::Security::Cryptography::CryptographicBuffer;
        const auto* data = reinterpret_cast<const uint8_t*>(challenge.constData());
        const auto signedData = found.Credential()
            .RequestSignAsync(CryptographicBuffer::CreateFromByteArray(winrt::array_view<const uint8_t>(data, data + challenge.size()))).get();
        if (signedData.Status() != credentials::KeyCredentialStatus::Success)
            return {};
        winrt::com_array<uint8_t> bytes;
        CryptographicBuffer::CopyToByteArray(signedData.Result(), bytes);
        return QByteArray(reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size()));
    }

    bool checked_ = false;
    bool available_ = false;
    bool canSign_ = false;
};

// Windows reports a locked screen to a window, so this has a hidden one.
class ScreenLockWatcher : public QObject, public QAbstractNativeEventFilter {
public:
    ScreenLockWatcher(QObject* parent, std::function<void()> locked) : QObject(parent), locked_(std::move(locked))
    {
        if (QGuiApplication::platformName() != u"windows")
            return; // such as in tests, where windows aren't real
        window_.create();
        QCoreApplication::instance()->installNativeEventFilter(this);
        WTSRegisterSessionNotification(reinterpret_cast<HWND>(window_.winId()), NOTIFY_FOR_THIS_SESSION);
    }
    ~ScreenLockWatcher() override
    {
        if (window_.handle())
            WTSUnRegisterSessionNotification(reinterpret_cast<HWND>(window_.winId()));
    }
    bool nativeEventFilter(const QByteArray&, void* message, qintptr*) override
    {
        const auto* m = static_cast<const MSG*>(message);
        if (m->message == WM_WTSSESSION_CHANGE && m->wParam == WTS_SESSION_LOCK)
            locked_();
        return false;
    }

private:
    QWindow window_;
    std::function<void()> locked_;
};

}

std::unique_ptr<SecretStore> createSecretStore() { return std::make_unique<DpapiStore>(); }
void setUpAutofill(VaultController*) {}
std::function<void()> fillSettings() { return {}; }
std::unique_ptr<SystemAuth> createSystemAuth() { return std::make_unique<HelloAuth>(); }
QString systemAuthName() { return QCoreApplication::translate("Platform", "Windows Hello"); }
void setUpStyle()
{
    BreezeIcons::initIcons();
    QIcon::setThemeName(u"breeze"_s); // or Qt uses Windows' own icons first, which has only some of ours
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE"))
        QQuickStyle::setStyle(u"Fusion"_s);
}
void watchScreenLock(QObject* context, std::function<void()> locked) { new ScreenLockWatcher(context, std::move(locked)); }
