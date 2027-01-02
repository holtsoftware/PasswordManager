#pragma once
#include "pm.h"

#include <QByteArray>
#include <QJsonObject>
#include <QVariant>
#include <vector>

// What the browser extension and Android's passkey service have in common.

// Whether many owners share this domain, such as "co.uk".
bool isSharedDomain(const QString& domain);

// A pm_passkey_request, and everything it points to. From {origin, rpId, challenge, userId, credentials, rpName,
// userName, displayName}, with bytes in base64url. It can have clientDataHash instead of challenge.
struct PasskeyRequest {
    PasskeyRequest(const QJsonObject& m, bool verified);
    PasskeyRequest(const PasskeyRequest&) = delete;
    PasskeyRequest& operator=(const PasskeyRequest&) = delete;

    pmx::Text origin, rpId, rpName, userName, displayName;
    QByteArray challenge, userId, clientDataHash;
    std::vector<QByteArray> ids;
    std::vector<pm_bytes> idViews;
    pm_passkey_request r{};
    bool valid = true;
};

QVariantList passkeyEntries(const QString& vaultId, const pm_list* list); // {entry, title, username} for each
QString passkeyPart(const pm_passkey_answer* answer, pm_passkey_part part); // in base64url
