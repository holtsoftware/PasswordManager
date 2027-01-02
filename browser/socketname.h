#pragma once
#include <QDir>
#include <QStandardPaths>
#include <QString>

// Where the app listens for the browser host. Only this user can connect.
inline QString browserSocketName()
{
#ifdef Q_OS_WIN
    // The name of a pipe. These are shared by all users of the computer, so it includes who it's for.
    return QStringLiteral("passwordmanager-browser-") + QDir::home().dirName();
#else
    return QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation) + QStringLiteral("/passwordmanager-browser");
#endif
}
