#pragma once
#include <QByteArray>
#include <QObject>
#include <functional>
#include <memory>

// The parts that differ between operating systems, behind interfaces that tests can replace.

// Where this device keeps the secret key.
class SecretStore {
public:
    virtual ~SecretStore() = default;
    // `error` is empty on success. The callbacks run on the calling thread, later.
    virtual void write(const QString& name, const QByteArray& value, std::function<void(QString error)> done) = 0;
    virtual void read(const QString& name, std::function<void(QByteArray value, QString error)> done) = 0;
    virtual void remove(const QString& name) = 0;
};

// Asks the system who is there: a fingerprint or the login password through polkit, or Windows Hello.
class SystemAuth {
public:
    virtual ~SystemAuth() = default;
    // Must answer at once. If the system is slow to say, false at first, and then `changed` is called.
    virtual bool available() = 0;
    std::function<void()> changed; // set by whoever uses this; called on the main thread
    virtual void authenticate(std::function<void(bool ok)> done) = 0;

    // Whether signature() works. If so, a copy of the vault key is saved, encrypted with a signature.
    virtual bool canSign() { return false; }
    // Asks the user, and then signs `challenge` with a key that the system never gives out. The same
    // challenge always gives the same signature. It's empty if that failed or the user refused.
    // `create` makes the key if there is none.
    virtual void signature(const QByteArray& challenge, bool create, std::function<void(QByteArray)> done)
    {
        Q_UNUSED(challenge)
        Q_UNUSED(create)
        done({});
    }
};

std::unique_ptr<SecretStore> createSecretStore();
std::unique_ptr<SystemAuth> createSystemAuth();
QString systemAuthName(); // to complete "Unlock with ..."; may differ after `changed`
void setUpStyle(); // call before loading QML
// Calls `locked` whenever the user's screen locks.
void watchScreenLock(QObject* context, std::function<void()> locked);
class VaultController;
void setUpAutofill(VaultController* vault); // does nothing where the system has no autofill
// Opens the system's settings page where the user picks the app that fills in logins. Empty where there is none.
std::function<void()> fillSettings();
