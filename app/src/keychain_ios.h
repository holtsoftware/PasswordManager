#pragma once
#include <QByteArray>
#include <QString>

@class NSString, NSMutableDictionary;

// The Keychain, for the app and its autofill. They share their items through the same access group, which is the
// first one in the entitlements of both.
namespace keychain {
QString message(int status);
NSMutableDictionary* item(const QString& name);
QByteArray read(const QString& name, QString* error = nullptr); // empty if that failed
// Asks for a face or finger, and then "signs" the challenge with a random secret that the Keychain releases for it.
// Empty if that failed or the user refused. Waits for the user, so never call this on the main thread.
QByteArray sign(const QByteArray& challenge, bool create, NSString* why);
}
// Where both can read. Empty if the app isn't allowed to have such a place.
QString groupFolderOnIos();
