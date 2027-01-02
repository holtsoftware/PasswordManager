#include "system.h"

#include <QCborMap>
#include <QCborArray>
#include <QCryptographicHash>
#include <QTest>
#include <bcrypt.h>

using namespace Qt::StringLiterals;

class SystemTest : public QObject {
    Q_OBJECT
private Q_SLOTS:
    // With both kinds of keys that Windows may use.
    void signatures_data()
    {
        QTest::addColumn<bool>("rsa");
        QTest::newRow("RSA") << true;
        QTest::newRow("P-256") << false;
    }
    void signatures()
    {
        QFETCH(bool, rsa);
        BCRYPT_KEY_HANDLE key = nullptr;
        QCOMPARE(BCryptGenerateKeyPair(rsa ? BCRYPT_RSA_ALG_HANDLE : BCRYPT_ECDSA_P256_ALG_HANDLE, &key, rsa ? 2048 : 256, 0), 0);
        QCOMPARE(BCryptFinalizeKeyPair(key, 0), 0);
        ULONG size = 0;
        QCOMPARE(BCryptExportKey(key, nullptr, BCRYPT_PUBLIC_KEY_BLOB, nullptr, 0, &size, 0), 0);
        QByteArray blob(size, '\0');
        QCOMPARE(BCryptExportKey(key, nullptr, BCRYPT_PUBLIC_KEY_BLOB, reinterpret_cast<BYTE*>(blob.data()), size, &size, 0), 0);
        const QByteArray data = "what Windows asks";
        QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256), signature(1024, '\0');
        BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
        QCOMPARE(BCryptSignHash(key, rsa ? &pss : nullptr, reinterpret_cast<BYTE*>(hash.data()), static_cast<ULONG>(hash.size()),
                                reinterpret_cast<BYTE*>(signature.data()), static_cast<ULONG>(signature.size()), &size, rsa ? BCRYPT_PAD_PSS : 0), 0);
        signature.truncate(size);
        BCryptDestroyKey(key);

        QVERIFY(signedBy(blob, data, signature));
        QVERIFY(!signedBy(blob, data + "x", signature));
        QVERIFY(!signedBy(blob, data, {}));
        QVERIFY(!signedBy({}, data, signature)); // Windows gave us no key
        QVERIFY(!signedBy("nonsense", data, signature));
        signature[10] = static_cast<char>(signature[10] ^ 1);
        QVERIFY(!signedBy(blob, data, signature));
    }

    void info()
    {
        const QCborMap m = QCborValue::fromCbor(authenticatorInfo()).toMap();
        QCOMPARE(m[1].toArray()[0].toString(), u"FIDO_2_0"_s);
        QCOMPARE(m[3].toByteArray().size(), 16);
        QCOMPARE(m[4].toMap()[u"uv"_s].toBool(), true);
        QCOMPARE(m[10].toArray()[0].toMap()[u"alg"_s].toInteger(), -7);
    }

    // With Windows' own functions, where it has them.
    void requests()
    {
        if (!WebAuthn::get().complete())
            QSKIP("This Windows has no passkey providers");
        const QByteArray hash(32, 'h');
        const auto credential = [](const QByteArray& id) { return QCborMap{{u"id"_s, id}, {u"type"_s, u"public-key"_s}}; };
        const QByteArray create = QCborValue(QCborMap{
            {1, hash}, {2, QCborMap{{u"id"_s, u"ibis.example"_s}, {u"name"_s, u"Ibis"_s}}},
            {3, QCborMap{{u"id"_s, QByteArray("user-1")}, {u"name"_s, u"eve"_s}, {u"displayName"_s, u"Eve"_s}}},
            {4, QCborArray{QCborMap{{u"alg"_s, -7}, {u"type"_s, u"public-key"_s}}}},
            {5, QCborArray{credential("one"), credential("two")}}, {7, QCborMap{{u"rk"_s, true}, {u"uv"_s, true}}}}).toCbor();
        PasskeyAsk ask;
        HRESULT hr = readRequest(true, create, ask);
        if (hr == E_NOTIMPL) // Windows Server has the functions, but they do nothing
            QSKIP("This Windows has no passkey providers");
        if (FAILED(hr)) // the command's number may have to come first
            qInfo("Without the command: 0x%08lx, with it: 0x%08lx", static_cast<unsigned long>(hr), static_cast<unsigned long>(readRequest(true, '\x01' + create, ask)));
        QCOMPARE(hr, S_OK);
        QCOMPARE(ask.site, u"ibis.example"_s);
        QCOMPARE(ask.siteName, u"Ibis"_s);
        QCOMPARE(ask.userName, u"eve"_s);
        QCOMPARE(ask.userId, QByteArray("user-1"));
        QCOMPARE(ask.clientDataHash, hash);
        QCOMPARE(ask.credentials, (QList<QByteArray>{"one", "two"}));
        QVERIFY(ask.es256 && ask.mustVerify);

        const QByteArray get = QCborValue(QCborMap{{1, u"ibis.example"_s}, {2, hash}, {3, QCborArray{credential("one")}}}).toCbor();
        QCOMPARE(readRequest(false, get, ask), S_OK);
        QCOMPARE(ask.site, u"ibis.example"_s);
        QCOMPARE(ask.credentials, QList<QByteArray>{"one"});
        QVERIFY(!ask.mustVerify);
        QVERIFY(FAILED(readRequest(false, "nonsense", ask)));

        PasskeyAnswer answer{PasskeyAnswer::Done, "one", QByteArray(37, 'a'), "signature", "user-1"};
        DWORD size = 0;
        BYTE* bytes = nullptr;
        QCOMPARE(writeAnswer(ask, answer, size, bytes), S_OK);
        const QByteArray encoded(reinterpret_cast<const char*>(bytes), static_cast<qsizetype>(size));
        CoTaskMemFree(bytes);
        qInfo("Answer: %s", encoded.toHex().constData());
        QVERIFY(encoded.contains("signature") && encoded.contains(answer.authenticatorData));
    }
};

QTEST_GUILESS_MAIN(SystemTest)
#include "system_test.moc"
