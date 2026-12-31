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
};

// Asks the system who is there: a fingerprint or the login password, through polkit.
class SystemAuth {
public:
    virtual ~SystemAuth() = default;
    virtual bool available() = 0;
    virtual void authenticate(std::function<void(bool ok)> done) = 0;
};

std::unique_ptr<SecretStore> createSecretStore();
std::unique_ptr<SystemAuth> createSystemAuth();
QString systemAuthName(); // to complete "Unlock with ..."
void setUpStyle(); // call before loading QML
// Calls `locked` whenever the user's screen locks.
void watchScreenLock(QObject* context, std::function<void()> locked);
