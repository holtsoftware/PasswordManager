#include "platform.h"

#include "accessiblerefresh.h"
#include "keychain_ios.h"
#include "keyseal.h"
#include "recoverysheet.h"

#include <BreezeIcons>
#include <QCoreApplication>
#include <QIcon>
#include <QDir>
#include <QPointer>
#include <QQuickStyle>
#include <QStandardPaths>
#include <QTimer>
#include <atomic>
#include <memory>

#import <AuthenticationServices/AuthenticationServices.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

using namespace Qt::StringLiterals;

namespace {

// Keychain items that stay on this device: they aren't in backups or iCloud.
class KeychainStore : public SecretStore {
public:
    void write(const QString& name, const QByteArray& value, std::function<void(QString)> done) override
    {
        SecItemDelete((__bridge CFDictionaryRef)keychain::item(name));
        NSMutableDictionary* add = keychain::item(name);
        add[(__bridge id)kSecValueData] = value.toNSData();
        add[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        const OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add, nullptr);
        const QString error = status == errSecSuccess ? QString() : keychain::message(status);
        QTimer::singleShot(0, [done, error] { done(error); });
    }
    void read(const QString& name, std::function<void(QByteArray, QString)> done) override
    {
        QString error;
        const QByteArray value = keychain::read(name, &error);
        QTimer::singleShot(0, [done, value, error] { done(value, error); });
    }
    void remove(const QString& name) override { SecItemDelete((__bridge CFDictionaryRef)keychain::item(name)); }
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
        signature("confirm", true, [done](const QByteArray& s) { done(!s.isEmpty()); });
    }
    void signature(const QByteArray& challenge, bool create, std::function<void(QByteArray)> done) override
    {
        NSString* const why = reason();
        // Unlike a lambda, a block doesn't copy what a reference refers to, and the caller's value is gone by then.
        const QByteArray copy = challenge;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ // it waits for the user
            QByteArray result = keychain::sign(copy, create, why);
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
    refreshAccessibleList();
}

void setUpAutofill(VaultController*) {} // on iOS, that's a program of its own: app/ios/autofill

std::function<void()> fillSettings()
{
    return [] { [ASSettingsHelper openCredentialProviderAppSettingsWithCompletionHandler:nil]; };
}

// Where the vaults are. Only their folders and nothing that gets locked: iOS ends apps that hold a lock there while
// they are paused.
QString sharedFolderOnIos()
{
    static const QString folder = [] {
        QString shared = groupFolderOnIos();
        if (shared.isEmpty()) {
            qWarning("There is no shared folder, so autofill won't work");
            return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        }
        shared += u"/PasswordManager"_s;
        QDir().mkpath(shared);
        return shared;
    }();
    return folder;
}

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
