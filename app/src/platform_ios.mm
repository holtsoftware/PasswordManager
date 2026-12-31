#include "platform.h"

#include "keyseal.h"
#include "recoverysheet.h"

#include <BreezeIcons>
#include <QCoreApplication>
#include <QIcon>
#include <QMessageAuthenticationCode>
#include <QPointer>
#include <QQuickStyle>
#include <QTimer>
#include <atomic>
#include <memory>

#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

using namespace Qt::StringLiterals;

namespace {

NSString* const service = @"io.github.holtsoftware.passwordmanager";

QString message(OSStatus status)
{
    return QString::fromNSString((__bridge_transfer NSString*)SecCopyErrorMessageString(status, nullptr));
}

NSMutableDictionary* item(const QString& name)
{
    return [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: name.toNSString(),
    } mutableCopy];
}

// Keychain items that stay on this device: they aren't in backups or iCloud.
class KeychainStore : public SecretStore {
public:
    void write(const QString& name, const QByteArray& value, std::function<void(QString)> done) override
    {
        SecItemDelete((__bridge CFDictionaryRef)item(name));
        NSMutableDictionary* add = item(name);
        add[(__bridge id)kSecValueData] = value.toNSData();
        add[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        const OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add, nullptr);
        const QString error = status == errSecSuccess ? QString() : message(status);
        QTimer::singleShot(0, [done, error] { done(error); });
    }
    void read(const QString& name, std::function<void(QByteArray, QString)> done) override
    {
        NSMutableDictionary* query = item(name);
        query[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef found = nullptr;
        const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        const QByteArray value = status == errSecSuccess ? QByteArray::fromNSData((__bridge_transfer NSData*)found) : QByteArray();
        const QString error = status == errSecSuccess ? QString() : message(status);
        QTimer::singleShot(0, [done, value, error] { done(value, error); });
    }
    void remove(const QString& name) override { SecItemDelete((__bridge CFDictionaryRef)item(name)); }
};

// Face ID and Touch ID. They release a random secret from the Keychain, which "signs" the challenge.
// The system's service for this can take long to answer, so it is never asked on the main thread.
std::atomic<bool> biometricsAvailable = false, usesTouchId = false;

class BiometricAuth : public SystemAuth {
public:
    BiometricAuth()
    {
        check();
        const std::weak_ptr<bool> alive = alive_;
        observer_ = [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification object:nil
                                                                     queue:NSOperationQueue.mainQueue
                                                                usingBlock:^(NSNotification*) {
                                                                    if (alive.lock())
                                                                        check(); // it may have been set up in the meantime
                                                                }];
    }
    ~BiometricAuth() override { [NSNotificationCenter.defaultCenter removeObserver:observer_]; }

    bool available() override { return biometricsAvailable; }
    bool canSign() override { return true; }
    void authenticate(std::function<void(bool)> done) override
    {
        NSString* const why = reason();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            const bool ok = confirm([[LAContext alloc] init], why);
            QMetaObject::invokeMethod(qApp, [done, ok] { done(ok); }, Qt::QueuedConnection);
        });
    }
    void signature(const QByteArray& challenge, bool create, std::function<void(QByteArray)> done) override
    {
        NSString* const why = reason();
        // Unlike a lambda, a block doesn't copy what a reference refers to, and the caller's value is gone by then.
        const QByteArray copy = challenge;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ // it waits for the user
            QByteArray result = sign(copy, create, why);
            QMetaObject::invokeMethod(qApp, [done, result] { done(result); }, Qt::QueuedConnection);
        });
    }

private:
    void check()
    {
        const std::weak_ptr<bool> alive = alive_;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            LAContext* context = [[LAContext alloc] init];
            const bool available = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil];
            const bool touch = context.biometryType == LABiometryTypeTouchID;
            QMetaObject::invokeMethod(qApp, [this, alive, available, touch] {
                const bool same = biometricsAvailable == available && usesTouchId == touch;
                biometricsAvailable = available;
                usesTouchId = touch;
                if (same || !alive.lock())
                    return;
                qInfo("%s is %s", qPrintable(systemAuthName()), available ? "available" : "not available");
                if (changed)
                    changed();
            }, Qt::QueuedConnection);
        });
    }
    static NSString* reason() { return QCoreApplication::translate("Platform", "Unlock your vault").toNSString(); }

    static bool makeSecret()
    {
        // Gone if the enrolled faces or fingerprints change, or the passcode is turned off.
        SecAccessControlRef access = SecAccessControlCreateWithFlags(nullptr, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                                     kSecAccessControlBiometryCurrentSet, nullptr);
        QByteArray secret = randomBytes(32);
        if (!access || secret.isEmpty())
            return false;
        NSMutableDictionary* add = item(u"unlock"_s);
        add[(__bridge id)kSecAttrAccessControl] = (__bridge_transfer id)access;
        add[(__bridge id)kSecValueData] = secret.toNSData();
        wipe(secret);
        const OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add, nullptr);
        if (status != errSecSuccess)
            qWarning("Keychain: %s", qPrintable(message(status)));
        return status == errSecSuccess;
    }
    static bool secretExists()
    {
        LAContext* context = [[LAContext alloc] init];
        context.interactionNotAllowed = YES; // only look, without asking the user
        NSMutableDictionary* query = item(u"unlock"_s);
        query[(__bridge id)kSecUseAuthenticationContext] = context;
        const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, nullptr);
        return status != errSecItemNotFound;
    }
    static bool confirm(LAContext* context, NSString* why) // waits for the user, so never on the main thread
    {
        __block bool confirmed = false;
        dispatch_semaphore_t answered = dispatch_semaphore_create(0);
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:why
                          reply:^(BOOL ok, NSError* error) {
                              confirmed = ok;
                              if (!ok)
                                  qWarning("Face ID or Touch ID: %s", qPrintable(QString::fromNSString(error.description)));
                              dispatch_semaphore_signal(answered);
                          }];
        dispatch_semaphore_wait(answered, DISPATCH_TIME_FOREVER);
        return confirmed;
    }
    static QByteArray sign(const QByteArray& challenge, bool create, NSString* why)
    {
        // Without the secret, answer with a signature that doesn't fit, so the app discards what was made with the lost one.
        if (!create && !secretExists())
            return randomBytes(32);
        LAContext* context = [[LAContext alloc] init];
        if (!confirm(context, why))
            return {};
        // The Keychain checks this itself too, and accepts the answer just given.
        NSMutableDictionary* query = item(u"unlock"_s);
        query[(__bridge id)kSecReturnData] = @YES;
        query[(__bridge id)kSecUseAuthenticationContext] = context;
        CFTypeRef found = nullptr;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        if (status == errSecItemNotFound) {
            if (!create) {
                qWarning("Keychain: the key for Face ID or Touch ID can't be read anymore");
                return randomBytes(32);
            }
            if (!makeSecret())
                return {};
            status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        }
        if (status != errSecSuccess) {
            qWarning("Keychain: %s", qPrintable(message(status)));
            return {};
        }
        QByteArray secret = QByteArray::fromNSData((__bridge_transfer NSData*)found);
        const QByteArray result = QMessageAuthenticationCode::hash(challenge, secret, QCryptographicHash::Sha256);
        wipe(secret);
        return result;
    }

    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
    id observer_ = nil;
};

constexpr NSTimeInterval maxAway = 10 * 60; // like the app's own idle time, which doesn't count while iOS has it paused

}

std::unique_ptr<SecretStore> createSecretStore() { return std::make_unique<KeychainStore>(); }
std::unique_ptr<SystemAuth> createSystemAuth() { return std::make_unique<BiometricAuth>(); }
QString systemAuthName() { return usesTouchId ? u"Touch ID"_s : u"Face ID"_s; }

void setUpStyle()
{
    BreezeIcons::initIcons();
    QIcon::setThemeName(u"breeze"_s);
    QQuickStyle::setStyle(u"Material"_s);
    qputenv("QT_QUICK_CONTROLS_MATERIAL_ACCENT", "#1d6fb8");
    qputenv("QT_QUICK_CONTROLS_MATERIAL_PRIMARY", "#d3e4f5");
}

void setUpAutofill(VaultController*) {} // on iOS, that's an app extension of its own

void watchScreenLock(QObject* context, std::function<void()> locked)
{
    const QPointer<QObject> guard(context);
    const auto lock = [guard, locked] {
        if (guard)
            locked();
    };
    NSNotificationCenter* center = NSNotificationCenter.defaultCenter;
    NSOperationQueue* main = NSOperationQueue.mainQueue;
    [center addObserverForName:UIApplicationProtectedDataWillBecomeUnavailable object:nil queue:main
                    usingBlock:^(NSNotification*) { lock(); }];
    static NSDate* left = nil;
    static UIView* cover = nil;
    [center addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:main
                    usingBlock:^(NSNotification*) { left = [NSDate date]; }];
    [center addObserverForName:UIApplicationWillEnterForegroundNotification object:nil queue:main
                    usingBlock:^(NSNotification*) {
                        const NSTimeInterval away = left ? -left.timeIntervalSinceNow : 0;
                        if (away > maxAway || away < 0) // negative if the clock was changed
                            lock();
                    }];
    // iOS takes a picture of the app for its list of recent apps. Cover it first.
    [center addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:main
                    usingBlock:^(NSNotification*) {
                        for (UIScene* scene in UIApplication.sharedApplication.connectedScenes) {
                            UIWindow* window = [scene isKindOfClass:UIWindowScene.class] ? ((UIWindowScene*)scene).windows.firstObject : nil;
                            if (!window || cover)
                                continue;
                            cover = [[UIView alloc] initWithFrame:window.bounds];
                            cover.backgroundColor = [UIColor colorWithRed:0x1d / 255.0 green:0x6f / 255.0 blue:0xb8 / 255.0 alpha:1];
                            [window addSubview:cover];
                        }
                    }];
    [center addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:main
                    usingBlock:^(NSNotification*) {
                        [cover removeFromSuperview];
                        cover = nil;
                    }];
}

// Used by clipboard.cpp. iOS removes it by itself, and doesn't share it with the user's other devices.
void copySecretOnIos(const QString& text)
{
    [UIPasteboard.generalPasteboard setItems:@[@{UTTypeUTF8PlainText.identifier: text.toNSString()}]
                                     options:@{
                                         UIPasteboardOptionLocalOnly: @YES,
                                         UIPasteboardOptionExpirationDate: [NSDate dateWithTimeIntervalSinceNow:30],
                                     }];
}

void printRecoverySheet(const RecoverySheet& sheet, std::function<void(QString)> done)
{
    UIPrintInteractionController* printing = UIPrintInteractionController.sharedPrintController;
    UIPrintInfo* info = [UIPrintInfo printInfo];
    info.jobName = QCoreApplication::translate("RecoverySheet", "Recovery sheet").toNSString();
    printing.printInfo = info;
    printing.printingItem = sheet.pdf().toNSData();
    [printing presentAnimated:YES
            completionHandler:^(UIPrintInteractionController* controller, BOOL completed, NSError* error) {
                controller.printingItem = nil;
                if (error)
                    done(QString::fromNSString(error.localizedDescription));
                else if (completed)
                    done({});
            }];
}
