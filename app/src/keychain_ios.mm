#include "keychain_ios.h"

#include "keyseal.h"

#include <QMessageAuthenticationCode>

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

using namespace Qt::StringLiterals;

namespace keychain {

static NSString* const service = @"io.github.holtsoftware.passwordmanager";

QString message(int status)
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

QByteArray read(const QString& name, QString* error)
{
    NSMutableDictionary* query = item(name);
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef found = nullptr;
    const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
    if (error)
        *error = status == errSecSuccess ? QString() : message(status);
    return status == errSecSuccess ? QByteArray::fromNSData((__bridge_transfer NSData*)found) : QByteArray();
}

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

// Waits for the user, so never on the main thread.
static bool confirm(LAContext* context, NSString* why)
{
    // iOS gives up with this undocumented error if its own prompt doesn't show within five seconds, which happens when
    // the device is busy. Nobody has refused anything then, so ask again.
    constexpr NSInteger promptDidNotShow = -1000;
    for (int attempt = 1;; ++attempt) {
        __block bool confirmed = false;
        __block NSInteger code = 0;
        dispatch_semaphore_t answered = dispatch_semaphore_create(0);
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:why
                          reply:^(BOOL ok, NSError* error) {
                              confirmed = ok;
                              code = error.code;
                              if (!ok)
                                  qWarning("Face ID or Touch ID: %s", qPrintable(QString::fromNSString(error.description)));
                              dispatch_semaphore_signal(answered);
                          }];
        dispatch_semaphore_wait(answered, DISPATCH_TIME_FOREVER);
        if (confirmed || code != promptDidNotShow || attempt == 3)
            return confirmed;
    }
}

QByteArray sign(const QByteArray& challenge, bool create, NSString* why)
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

}

QString groupFolderOnIos()
{
    NSURL* url = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:@"group.io.github.holtsoftware.passwordmanager"];
    return url ? QString::fromNSString(url.path) : QString();
}
