/*
 *  Copyright (C) 2026 KeePassWM Contributors
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config-keepassx.h"
#include "core/ContinuousSyncPolicy.h"
#include "core/Database.h"
#include "core/Group.h"
#include "core/KeepasswmCore.h"
#include "core/Metadata.h"
#include "gui/remote/RemoteSettings.h"
#include "gui/remote/RemoteSyncState.h"
#ifdef KPXC_FEATURE_SSHAGENT
#include "gui/remote/SyncServerConnection.h"
#include "gui/remote/SyncServerSubscriber.h"
#endif

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTest>
#include <QtEndian>

#include <limits>

namespace
{
    QJsonObject loadCaseFile(const QString& fileName)
    {
        const QString fullPath = QDir(QStringLiteral(KEEPASSWM_CORE_SYNC_CASES_DIR)).filePath(fileName);
        QFile file(fullPath);
        if (!file.open(QIODevice::ReadOnly)) {
            qWarning("Could not open sync-protocol case file: %s", qPrintable(fullPath));
            return {};
        }
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) {
            qWarning("Invalid JSON in sync-protocol case file: %s (%s)",
                     qPrintable(fullPath),
                     qPrintable(err.errorString()));
            return {};
        }
        return doc.object();
    }

    QString kindName(KeepasswmCore::SyncServerMessageKind kind)
    {
        switch (kind) {
        case KeepasswmCore::SyncServerMessageKind::HelloOk:
            return QStringLiteral("hello_ok");
        case KeepasswmCore::SyncServerMessageKind::Pong:
            return QStringLiteral("pong");
        case KeepasswmCore::SyncServerMessageKind::StatOk:
            return QStringLiteral("stat_ok");
        case KeepasswmCore::SyncServerMessageKind::UnsubscribeOk:
            return QStringLiteral("unsubscribe_ok");
        case KeepasswmCore::SyncServerMessageKind::GetOk:
            return QStringLiteral("get_ok");
        case KeepasswmCore::SyncServerMessageKind::Error:
            return QStringLiteral("error");
        case KeepasswmCore::SyncServerMessageKind::Changed:
            return QStringLiteral("changed");
        case KeepasswmCore::SyncServerMessageKind::Heartbeat:
            return QStringLiteral("heartbeat");
        }
        return {};
    }

    QByteArray makePrefix(quint32 len)
    {
        QByteArray out(4, Qt::Uninitialized);
        qToBigEndian(len, reinterpret_cast<uchar*>(out.data()));
        return out;
    }
} // namespace

class TestSyncProtocol : public QObject
{
    Q_OBJECT

private slots:
    void testVersionAdvertisesSyncOps();
    void testSharedValidClientRequests();
    void testSharedValidServerMessages();
    void testSharedInvalidVaultNames();
    void testSharedInvalidHashes();
    void testSharedInvalidServerFrames();
    void testSharedKdbxHeaders();
    void testFramingAndBodyBounds();
    void testPutResponseHashVerification();
    void testRemoteSettingsJsonBackwardCompatibility();
    void testApprovalForTransportInvalidation();
    void testContinuousSyncPolicyKeepasswmServer();
    void testSubscriberBackoffSchedule();
    void testSubscriberBackoffStabilityReset();
};

void TestSyncProtocol::testVersionAdvertisesSyncOps()
{
    const auto ver = KeepasswmCore::version();
    QVERIFY2(ver.ok(), qPrintable(ver.errorMessage));
    const QStringList expectedOps = {
        QStringLiteral("sync.encode_client_request"),
        QStringLiteral("sync.decode_server_payload"),
        QStringLiteral("sync.decode_server_frame"),
        QStringLiteral("sync.validate_vault_name"),
        QStringLiteral("sync.validate_kdbx_header"),
    };
    for (const QString& expected : expectedOps) {
        bool found = false;
        for (const auto& op : ver.info.operations) {
            if (op.op == expected && op.rules.contains(1u)) {
                found = true;
                break;
            }
        }
        QVERIFY2(found, qPrintable(QStringLiteral("Missing advertised sync op: %1").arg(expected)));
    }
}

void TestSyncProtocol::testSharedValidClientRequests()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("01_valid_client_requests.json"));
    QCOMPARE(root.value(QStringLiteral("protocol")).toString(), QStringLiteral("kpwm-sync-v1"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    const QString maxVaultName =
        QStringLiteral("A0_b-1.c2_") + QString(113, QLatin1Char('a')) + QStringLiteral(".kdbx");
    QCOMPARE(maxVaultName.size(), 128);
    const QByteArray sampleHash =
        QByteArray::fromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    QCOMPARE(sampleHash.size(), 32);

    int covered = 0;
    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QByteArray expectedFramed =
            QByteArray::fromHex(vec.value(QStringLiteral("framed_hex")).toString().toLatin1());
        const QByteArray expectedPayload =
            QByteArray::fromHex(vec.value(QStringLiteral("payload_hex")).toString().toLatin1());
        QCOMPARE(expectedFramed.mid(4), expectedPayload);

        KeepasswmCore::SyncClientRequest req;
        if (id == QLatin1String("hello_v1")) {
            req.op = KeepasswmCore::SyncClientOp::Hello;
            req.id = 1;
            req.protocolVersion = 1;
        } else if (id == QLatin1String("hello_future_v2")) {
            req.op = KeepasswmCore::SyncClientOp::Hello;
            req.id = 2;
            req.protocolVersion = 2;
        } else if (id == QLatin1String("hello_zero_version")) {
            req.op = KeepasswmCore::SyncClientOp::Hello;
            req.id = 10;
            req.protocolVersion = 0;
        } else if (id == QLatin1String("ping_zero_id")) {
            req.op = KeepasswmCore::SyncClientOp::Ping;
            req.id = 0;
        } else if (id == QLatin1String("ping_max_u64_id")) {
            req.op = KeepasswmCore::SyncClientOp::Ping;
            req.id = std::numeric_limits<quint64>::max();
        } else if (id == QLatin1String("stat_min_vault_name")) {
            req.op = KeepasswmCore::SyncClientOp::Stat;
            req.id = 3;
            req.vault = QStringLiteral("a.kdbx");
        } else if (id == QLatin1String("stat_max_vault_name")) {
            req.op = KeepasswmCore::SyncClientOp::Stat;
            req.id = 4;
            req.vault = maxVaultName;
        } else if (id == QLatin1String("get_standard")) {
            req.op = KeepasswmCore::SyncClientOp::Get;
            req.id = 5;
            req.vault = QStringLiteral("personal-2026_v1.kdbx");
        } else if (id == QLatin1String("put_initial_create_min_body")) {
            req.op = KeepasswmCore::SyncClientOp::Put;
            req.id = 6;
            req.vault = QStringLiteral("personal.kdbx");
            req.bodyBytes = KeepasswmCore::SyncMinKdbxBytes;
        } else if (id == QLatin1String("put_cas_update_max_body")) {
            req.op = KeepasswmCore::SyncClientOp::Put;
            req.id = 7;
            req.vault = QStringLiteral("work.vault.kdbx");
            req.expectedSha256 = sampleHash;
            req.bodyBytes = KeepasswmCore::SyncMaxVaultBytes;
        } else if (id == QLatin1String("subscribe_standard")) {
            req.op = KeepasswmCore::SyncClientOp::Subscribe;
            req.id = 8;
            req.vault = QStringLiteral("personal.kdbx");
        } else if (id == QLatin1String("unsubscribe_standard")) {
            req.op = KeepasswmCore::SyncClientOp::Unsubscribe;
            req.id = 9;
            req.vault = QStringLiteral("personal.kdbx");
        } else {
            QFAIL(qPrintable(QStringLiteral("Uncovered valid_client_requests vector: %1").arg(id)));
        }

        const auto encoded = KeepasswmCore::syncEncodeClientRequest(req);
        QVERIFY2(encoded.ok(),
                 qPrintable(
                     QStringLiteral("Vector %1 failed: %2 / %3").arg(id, encoded.protocolError, encoded.errorMessage)));
        QCOMPARE(encoded.frame, expectedFramed);
        ++covered;
    }
    QCOMPARE(covered, vectors.size());
}

void TestSyncProtocol::testSharedValidServerMessages()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("02_valid_server_messages.json"));
    QCOMPARE(root.value(QStringLiteral("protocol")).toString(), QStringLiteral("kpwm-sync-v1"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QByteArray framed = QByteArray::fromHex(vec.value(QStringLiteral("framed_hex")).toString().toLatin1());
        const QByteArray payload = QByteArray::fromHex(vec.value(QStringLiteral("payload_hex")).toString().toLatin1());

        const auto byPayload = KeepasswmCore::syncDecodeServerPayload(payload);
        const auto byFrame = KeepasswmCore::syncDecodeServerFrame(framed);
        QVERIFY2(byPayload.ok(),
                 qPrintable(QStringLiteral("Payload vector %1 failed: %2 / %3")
                                .arg(id, byPayload.protocolError, byPayload.errorMessage)));
        QVERIFY2(byFrame.ok(),
                 qPrintable(QStringLiteral("Frame vector %1 failed: %2 / %3")
                                .arg(id, byFrame.protocolError, byFrame.errorMessage)));

        QCOMPARE(kindName(byPayload.message.kind), vec.value(QStringLiteral("expected_kind")).toString());
        QCOMPARE(kindName(byFrame.message.kind), vec.value(QStringLiteral("expected_kind")).toString());
        QCOMPARE(byPayload.message.id, byFrame.message.id);

        const QJsonValue expectedIdVal = vec.value(QStringLiteral("expected_id"));
        if (expectedIdVal.isNull()) {
            QVERIFY2(!byFrame.message.id.has_value(), qPrintable(id));
        } else if (id == QLatin1String("pong_max_u64_id")) {
            QVERIFY(byFrame.message.id.has_value());
            QCOMPARE(*byFrame.message.id, std::numeric_limits<quint64>::max());
        } else {
            QVERIFY(byFrame.message.id.has_value());
            QCOMPARE(*byFrame.message.id, static_cast<quint64>(expectedIdVal.toInteger()));
        }

        const QJsonValue expectedBodyVal = vec.value(QStringLiteral("expected_body_bytes"));
        if (!expectedBodyVal.isNull()) {
            QCOMPARE(byFrame.message.bodyBytes, static_cast<quint64>(expectedBodyVal.toInteger()));
            QCOMPARE(byPayload.message.bodyBytes, static_cast<quint64>(expectedBodyVal.toInteger()));
        }
    }
}

void TestSyncProtocol::testSharedInvalidVaultNames()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("03_invalid_vault_names.json"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QString value = vec.value(QStringLiteral("value")).toString();

        const auto res = KeepasswmCore::syncValidateVaultName(value);
        QCOMPARE(res.status, KeepasswmCore::Status::Ok);
        QVERIFY2(!res.valid, qPrintable(QStringLiteral("Expected invalid vault name for %1").arg(id)));
        QCOMPARE(res.protocolError, QStringLiteral("invalid_vault_name"));

#ifdef KPXC_FEATURE_SSHAGENT
        RemoteParams params;
        params.transport = RemoteTransport::KeepasswmServer;
        params.useSftp = true;
        params.sftpHost = QStringLiteral("127.0.0.1");
        params.sftpPort = 22;
        params.sftpUser = QStringLiteral("sync");
        params.sftpPath = value;
        params.sftpKeyEntry = QUuid::createUuid();
        QVERIFY2(!SyncServerConnection::missingSetting(params).isEmpty(),
                 qPrintable(QStringLiteral("Expected missingSetting rejection for %1").arg(id)));
#endif
    }
}

void TestSyncProtocol::testSharedInvalidHashes()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("04_invalid_hashes.json"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QString hashHex = vec.value(QStringLiteral("value")).toString();

        KeepasswmCore::SyncClientRequest req;
        req.op = KeepasswmCore::SyncClientOp::Put;
        req.id = 42;
        req.vault = QStringLiteral("Passwords.kdbx");
        req.expectedSha256Hex = hashHex;
        req.bodyBytes = 64;

        const auto res = KeepasswmCore::syncEncodeClientRequest(req);
        QCOMPARE(res.status, KeepasswmCore::Status::Ok);
        QVERIFY2(!res.encoded, qPrintable(QStringLiteral("Expected invalid hash rejection for %1").arg(id)));
        QCOMPARE(res.protocolError, QStringLiteral("invalid_vault_hash"));
    }
}

void TestSyncProtocol::testSharedInvalidServerFrames()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("06_invalid_server_frames.json"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QString expectedError = vec.value(QStringLiteral("expected_error")).toString();

        KeepasswmCore::SyncDecodeResult res;
        if (vec.contains(QStringLiteral("framed_hex"))) {
            const QByteArray framed =
                QByteArray::fromHex(vec.value(QStringLiteral("framed_hex")).toString().toLatin1());
            res = KeepasswmCore::syncDecodeServerFrame(framed);
        } else if (vec.contains(QStringLiteral("payload_hex"))) {
            const QByteArray payload =
                QByteArray::fromHex(vec.value(QStringLiteral("payload_hex")).toString().toLatin1());
            res = KeepasswmCore::syncDecodeServerPayload(payload);
        } else if (vec.contains(QStringLiteral("oversized_payload_bytes"))) {
            const int len = vec.value(QStringLiteral("oversized_payload_bytes")).toInt();
            const QByteArray oversized(len, '\0');
            res = KeepasswmCore::syncDecodeServerPayload(oversized);
        } else {
            QFAIL(qPrintable(QStringLiteral("Unexpected vector shape in 06_invalid_server_frames: %1").arg(id)));
        }

        QCOMPARE(res.status, KeepasswmCore::Status::Ok);
        QVERIFY2(!res.decoded, qPrintable(QStringLiteral("Expected rejection for %1").arg(id)));
        QCOMPARE(res.protocolError, expectedError);
    }
}

void TestSyncProtocol::testSharedKdbxHeaders()
{
    const QJsonObject root = loadCaseFile(QStringLiteral("07_kdbx_headers.json"));
    const QJsonArray vectors = root.value(QStringLiteral("vectors")).toArray();
    QVERIFY(!vectors.isEmpty());

    for (const QJsonValue& val : vectors) {
        const QJsonObject vec = val.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QByteArray bytes = QByteArray::fromHex(vec.value(QStringLiteral("bytes_hex")).toString().toLatin1());
        const bool expectedValid = vec.value(QStringLiteral("valid")).toBool();

        const auto res = KeepasswmCore::syncValidateKdbxHeader(bytes);
        QCOMPARE(res.status, KeepasswmCore::Status::Ok);
        QVERIFY2(res.valid == expectedValid, qPrintable(QStringLiteral("Mismatch on KDBX header vector %1").arg(id)));
    }
}

void TestSyncProtocol::testFramingAndBodyBounds()
{
#ifdef KPXC_FEATURE_SSHAGENT
    quint32 len = 0;
    QString err;

    QVERIFY(!SyncServerConnection::parseAndValidateHeaderLength(QByteArray(), &len, &err));
    QVERIFY(!SyncServerConnection::parseAndValidateHeaderLength(QByteArray(3, '\0'), &len, &err));
    QVERIFY(!SyncServerConnection::parseAndValidateHeaderLength(makePrefix(0), &len, &err));
    QVERIFY(SyncServerConnection::parseAndValidateHeaderLength(makePrefix(1), &len, &err));
    QCOMPARE(len, 1u);
    QVERIFY(
        SyncServerConnection::parseAndValidateHeaderLength(makePrefix(KeepasswmCore::SyncMaxHeaderBytes), &len, &err));
    QCOMPARE(len, KeepasswmCore::SyncMaxHeaderBytes);
    QVERIFY(!SyncServerConnection::parseAndValidateHeaderLength(
        makePrefix(KeepasswmCore::SyncMaxHeaderBytes + 1), &len, &err));
    QVERIFY(!SyncServerConnection::parseAndValidateHeaderLength(
        makePrefix(std::numeric_limits<quint32>::max()), &len, &err));

    QVERIFY(!SyncServerConnection::validateBodySize(0, KeepasswmCore::SyncMaxVaultBytes, &err));
    QVERIFY(!SyncServerConnection::validateBodySize(11, KeepasswmCore::SyncMaxVaultBytes, &err));
    QVERIFY(SyncServerConnection::validateBodySize(12, KeepasswmCore::SyncMaxVaultBytes, &err));
    QVERIFY(SyncServerConnection::validateBodySize(1024, 1024, &err));
    QVERIFY(!SyncServerConnection::validateBodySize(1025, 1024, &err));
    QVERIFY(SyncServerConnection::validateBodySize(
        KeepasswmCore::SyncMaxVaultBytes, KeepasswmCore::SyncMaxVaultBytes, &err));
    // Even if a malicious server advertises a limit above MAX_VAULT_BYTES, client clamps at 64 MiB.
    QVERIFY(!SyncServerConnection::validateBodySize(
        KeepasswmCore::SyncMaxVaultBytes + 1, KeepasswmCore::SyncMaxVaultBytes * 2, &err));
#endif
}

void TestSyncProtocol::testPutResponseHashVerification()
{
#ifdef KPXC_FEATURE_SSHAGENT
    const QByteArray payload = QByteArrayLiteral("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x00\x00\x04\x00"
                                                 "test-kdbx-body");
    const QByteArray uploadedSha = QCryptographicHash::hash(payload, QCryptographicHash::Sha256);
    const QString uploadedHex = QString::fromLatin1(uploadedSha.toHex());

    KeepasswmCore::SyncVaultStat validStat;
    validStat.exists = true;
    validStat.sha256 = uploadedSha;
    validStat.sha256Hex = uploadedHex;
    validStat.size = static_cast<quint64>(payload.size());
    validStat.mtime = 1700000000;

    QString err;
    QVERIFY2(SyncServerConnection::verifyPutResponseStat(validStat, uploadedSha, validStat.size, &err),
             qPrintable(err));

    // Flip 1 bit in server-returned SHA-256 -> must reject.
    KeepasswmCore::SyncVaultStat wrongShaStat = validStat;
    wrongShaStat.sha256[31] = static_cast<char>(wrongShaStat.sha256[31] ^ 0x01);
    wrongShaStat.sha256Hex = QString::fromLatin1(wrongShaStat.sha256.toHex());
    err.clear();
    QVERIFY(!SyncServerConnection::verifyPutResponseStat(wrongShaStat, uploadedSha, validStat.size, &err));
    QVERIFY(!err.isEmpty());

    // Mismatched hex representation vs raw digest -> must reject.
    KeepasswmCore::SyncVaultStat wrongHexStat = validStat;
    wrongHexStat.sha256Hex = QString(64, QLatin1Char('0'));
    QVERIFY(!SyncServerConnection::verifyPutResponseStat(wrongHexStat, uploadedSha, validStat.size, &err));

    // Mismatched reported byte size -> must reject.
    KeepasswmCore::SyncVaultStat wrongSizeStat = validStat;
    wrongSizeStat.size = validStat.size + 1;
    QVERIFY(!SyncServerConnection::verifyPutResponseStat(wrongSizeStat, uploadedSha, validStat.size, &err));

    // Non-existent stat or truncated digest -> must reject.
    KeepasswmCore::SyncVaultStat missingStat = validStat;
    missingStat.exists = false;
    QVERIFY(!SyncServerConnection::verifyPutResponseStat(missingStat, uploadedSha, validStat.size, &err));

    KeepasswmCore::SyncVaultStat shortShaStat = validStat;
    shortShaStat.sha256.chop(1);
    QVERIFY(!SyncServerConnection::verifyPutResponseStat(shortShaStat, uploadedSha, validStat.size, &err));
#endif
}

void TestSyncProtocol::testRemoteSettingsJsonBackwardCompatibility()
{
    auto db = QSharedPointer<Database>::create();
    const QUuid keyId = QUuid::createUuid();

    {
        RemoteSettings settings(db);

        auto* cmd = new RemoteParams();
        cmd->name = QStringLiteral("Custom");
        cmd->downloadCommand = QStringLiteral("dl");
        cmd->uploadCommand = QStringLiteral("ul");
        settings.addRemoteParams(cmd);

        auto* sftp = new RemoteParams();
        sftp->name = QStringLiteral("MySftp");
        sftp->useSftp = true;
        sftp->transport = RemoteTransport::Sftp;
        sftp->sftpHost = QStringLiteral("sftp.example");
        sftp->sftpPort = 2222;
        sftp->sftpUser = QStringLiteral("alice");
        sftp->sftpPath = QStringLiteral("/vaults/Passwords.kdbx");
        sftp->sftpKeyEntry = keyId;
        settings.addRemoteParams(sftp);

        auto* syncSrv = new RemoteParams();
        syncSrv->name = QStringLiteral("MySyncServer");
        syncSrv->useSftp = true;
        syncSrv->transport = RemoteTransport::KeepasswmServer;
        syncSrv->sftpHost = QStringLiteral("sync.example");
        syncSrv->sftpPort = 22;
        syncSrv->sftpUser = QStringLiteral("keepasswm");
        syncSrv->sftpPath = QStringLiteral("Passwords.kdbx");
        syncSrv->sftpKeyEntry = keyId;
        settings.addRemoteParams(syncSrv);

        settings.saveSettings();
        qDeleteAll(settings.getAllRemoteParams());
    }

    const QString rawSftpJson = db->metadata()->customData()->value(CustomData::SftpSyncSettings);
    const QJsonArray arr = QJsonDocument::fromJson(rawSftpJson.toUtf8()).array();
    QCOMPARE(arr.size(), 2);
    bool sawPlainSftp = false;
    bool sawSyncServer = false;
    for (const QJsonValue& item : arr) {
        const QJsonObject obj = item.toObject();
        if (obj.value(QStringLiteral("name")).toString() == QLatin1String("MySftp")) {
            QVERIFY(!obj.contains(QStringLiteral("protocol")));
            sawPlainSftp = true;
        } else if (obj.value(QStringLiteral("name")).toString() == QLatin1String("MySyncServer")) {
            QCOMPARE(obj.value(QStringLiteral("protocol")).toString(), QStringLiteral("kpwm-sync-v1"));
            sawSyncServer = true;
        }
    }
    QVERIFY(sawPlainSftp && sawSyncServer);

    // Reload and verify all 3 coexist cleanly.
    {
        RemoteSettings reloaded(db);
        const auto all = reloaded.getAllRemoteParams();
        QCOMPARE(all.size(), 3);
        const auto* cmd = reloaded.getRemoteParams(QStringLiteral("Custom"));
        const auto* sftp = reloaded.getRemoteParams(QStringLiteral("MySftp"));
        const auto* syncSrv = reloaded.getRemoteParams(QStringLiteral("MySyncServer"));
        QVERIFY(cmd && cmd->effectiveTransport() == RemoteTransport::CustomCommand && !cmd->usesDirectSsh());
        QVERIFY(sftp && sftp->effectiveTransport() == RemoteTransport::Sftp && sftp->usesDirectSsh());
        QVERIFY(syncSrv && syncSrv->effectiveTransport() == RemoteTransport::KeepasswmServer
                && syncSrv->usesDirectSsh());
        QVERIFY(syncSrv->usesKeepasswmServer());
        qDeleteAll(all);
    }

    // Explicit "protocol": "sftp" loads as Sftp; unknown protocol is never downgraded to Sftp,
    // AND unknown protocol targets are preserved verbatim when saving other settings.
    const QString mixedJson = QStringLiteral(
        R"([{"name":"ExplicitSftp","protocol":"sftp","host":"h","port":22,"user":"u","path":"a.kdbx"},)"
        R"({"name":"FutureProto","protocol":"kpwm-sync-v2","host":"future.example","port":2222,"user":"u","path":"a.kdbx","futureFlag":true},)"
        R"({"name":"BadTypeProto","protocol":123,"host":"h","port":22,"user":"u","path":"a.kdbx"}])");
    db->metadata()->customData()->set(CustomData::SftpSyncSettings, mixedJson);
    {
        RemoteSettings reloaded(db);
        const auto* explicitSftp = reloaded.getRemoteParams(QStringLiteral("ExplicitSftp"));
        QVERIFY(explicitSftp && explicitSftp->effectiveTransport() == RemoteTransport::Sftp);
        QVERIFY(!reloaded.getRemoteParams(QStringLiteral("FutureProto")));
        QVERIFY(!reloaded.getRemoteParams(QStringLiteral("BadTypeProto")));

        // Add another supported target and save; unknown protocol targets must survive unchanged.
        auto* added = new RemoteParams();
        added->name = QStringLiteral("AddedServer");
        added->useSftp = true;
        added->transport = RemoteTransport::KeepasswmServer;
        added->sftpHost = QStringLiteral("new.example");
        added->sftpPort = 22;
        added->sftpUser = QStringLiteral("sync");
        added->sftpPath = QStringLiteral("Vault.kdbx");
        added->sftpKeyEntry = keyId;
        reloaded.addRemoteParams(added);
        reloaded.saveSettings();
        qDeleteAll(reloaded.getAllRemoteParams());
    }

    const QJsonArray savedArr =
        QJsonDocument::fromJson(db->metadata()->customData()->value(CustomData::SftpSyncSettings).toUtf8()).array();
    QCOMPARE(savedArr.size(), 4);
    bool preservedFuture = false;
    bool preservedBadType = false;
    bool savedAdded = false;
    for (const QJsonValue& item : savedArr) {
        const QJsonObject obj = item.toObject();
        const QString name = obj.value(QStringLiteral("name")).toString();
        if (name == QLatin1String("FutureProto")) {
            QCOMPARE(obj.value(QStringLiteral("protocol")).toString(), QStringLiteral("kpwm-sync-v2"));
            QCOMPARE(obj.value(QStringLiteral("host")).toString(), QStringLiteral("future.example"));
            QCOMPARE(obj.value(QStringLiteral("futureFlag")).toBool(), true);
            preservedFuture = true;
        } else if (name == QLatin1String("BadTypeProto")) {
            QCOMPARE(obj.value(QStringLiteral("protocol")).toInt(), 123);
            preservedBadType = true;
        } else if (name == QLatin1String("AddedServer")) {
            QCOMPARE(obj.value(QStringLiteral("protocol")).toString(), QStringLiteral("kpwm-sync-v1"));
            savedAdded = true;
        }
    }
    QVERIFY(preservedFuture);
    QVERIFY(preservedBadType);
    QVERIFY(savedAdded);

    // Switching database on an existing RemoteSettings instance must not leak preserved unknown targets.
    auto otherDb = QSharedPointer<Database>::create();
    {
        RemoteSettings switcher(db);
        qDeleteAll(switcher.getAllRemoteParams());
        switcher.setDatabase(otherDb);
        switcher.saveSettings();
        qDeleteAll(switcher.getAllRemoteParams());
    }
    QVERIFY(!otherDb->metadata()->customData()->contains(CustomData::SftpSyncSettings));
}

void TestSyncProtocol::testApprovalForTransportInvalidation()
{
    auto db = QSharedPointer<Database>::create();
    const QUuid keyId = QUuid::createUuid();

    RemoteParams sftpParams;
    sftpParams.name = QStringLiteral("Vault");
    sftpParams.useSftp = true;
    sftpParams.transport = RemoteTransport::Sftp;
    sftpParams.sftpHost = QStringLiteral("sync.internal");
    sftpParams.sftpPort = 22;
    sftpParams.sftpUser = QStringLiteral("sync");
    sftpParams.sftpPath = QStringLiteral("Passwords.kdbx");
    sftpParams.sftpKeyEntry = keyId;

    RemoteParams serverParams = sftpParams;
    serverParams.transport = RemoteTransport::KeepasswmServer;

    RemoteParams customParams = sftpParams;
    customParams.useSftp = false;
    customParams.transport = RemoteTransport::CustomCommand;

    const QString sftpApproval = RemoteSyncState::approvalFor(sftpParams, db);
    const QString serverApproval = RemoteSyncState::approvalFor(serverParams, db);
    const QString customApproval = RemoteSyncState::approvalFor(customParams, db);

    QVERIFY(!sftpApproval.isEmpty());
    QVERIFY(!serverApproval.isEmpty());
    QVERIFY(!customApproval.isEmpty());
    QVERIFY(sftpApproval != serverApproval);
    QVERIFY(sftpApproval != customApproval);
    QVERIFY(serverApproval != customApproval);
}

void TestSyncProtocol::testContinuousSyncPolicyKeepasswmServer()
{
    ContinuousSyncPolicy::Config cfg;
    ContinuousSyncPolicy::State state;

    // Clean KeepasswmServer target uses LightStat (authoritative SHA-256) even without prior mtime/size cache.
    QCOMPARE(ContinuousSyncPolicy::decideCheckKind(
                 ContinuousSyncPolicy::TargetKind::KeepasswmServer, state, false, 1000, cfg),
             ContinuousSyncPolicy::CheckKind::LightStat);
    QCOMPARE(ContinuousSyncPolicy::decideCheckKind(
                 ContinuousSyncPolicy::TargetKind::KeepasswmServer, state, true, 1000, cfg),
             ContinuousSyncPolicy::CheckKind::FullSync);

    // While push subscription is healthy and local DB is clean, 20s polling timer is suppressed.
    state.pushSubscribed = true;
    const auto subscribedDone =
        ContinuousSyncPolicy::onCheckFinished(state,
                                              ContinuousSyncPolicy::TargetKind::KeepasswmServer,
                                              ContinuousSyncPolicy::SyncOutcome::SuccessFullSync,
                                              false,
                                              {true, 1024, 1700000000},
                                              2000,
                                              cfg);
    QVERIFY(!subscribedDone.shouldSchedule);

    // Local save still schedules fast debounce upload even while subscribed.
    const auto dirtyDone = ContinuousSyncPolicy::onCheckFinished(state,
                                                                 ContinuousSyncPolicy::TargetKind::KeepasswmServer,
                                                                 ContinuousSyncPolicy::SyncOutcome::SuccessFullSync,
                                                                 true,
                                                                 {true, 1024, 1700000000},
                                                                 3000,
                                                                 cfg);
    QVERIFY(dirtyDone.shouldSchedule);
    QCOMPARE(dirtyDone.delayMs, cfg.saveDebounceMs);

    // WindowFocus skips redundant polling while pushSubscribed and clean.
    const auto focusClean = ContinuousSyncPolicy::onEvent(state,
                                                          ContinuousSyncPolicy::TargetKind::KeepasswmServer,
                                                          ContinuousSyncPolicy::TriggerEvent::WindowFocus,
                                                          false,
                                                          100000,
                                                          cfg);
    QVERIFY(!focusClean.shouldSchedule);

    // If push subscription drops, fallback polling resumes cleanly.
    state.pushSubscribed = false;
    const auto fallbackDone =
        ContinuousSyncPolicy::onCheckFinished(state,
                                              ContinuousSyncPolicy::TargetKind::KeepasswmServer,
                                              ContinuousSyncPolicy::SyncOutcome::SuccessStatUnchanged,
                                              false,
                                              {true, 1024, 1700000000},
                                              4000,
                                              cfg);
    QVERIFY(fallbackDone.shouldSchedule);
    QCOMPARE(fallbackDone.delayMs, cfg.lightCheckIntervalMs);
}

void TestSyncProtocol::testSubscriberBackoffSchedule()
{
#ifdef KPXC_FEATURE_SSHAGENT
    // Midpoint jitter (0.5 => factor 1.0) reproduces exact schedule 1s -> 2s -> 4s -> 8s -> 16s -> 30s -> 60s cap.
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(0, 0.5), 1000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(1, 0.5), 2000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(2, 0.5), 4000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(3, 0.5), 8000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(4, 0.5), 16000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(5, 0.5), 30000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(6, 0.5), 60000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(20, 0.5), 60000);

    // Jitter bounds +/-20% and upper cap 60s.
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(0, 0.0), 800);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(0, 1.0), 1200);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(6, 0.0), 48000);
    QCOMPARE(SyncServerSubscriber::nextBackoffDelayMs(6, 1.0), 60000);
#endif
}

void TestSyncProtocol::testSubscriberBackoffStabilityReset()
{
#ifdef KPXC_FEATURE_SSHAGENT
    auto db = QSharedPointer<Database>::create();
    RemoteParams params;
    params.name = QStringLiteral("SyncServer");
    params.useSftp = true;
    params.transport = RemoteTransport::KeepasswmServer;
    params.sftpHost = QStringLiteral("flaky.example.invalid");
    params.sftpPort = 22;
    params.sftpUser = QStringLiteral("sync");
    params.sftpPath = QStringLiteral("Passwords.kdbx");
    params.sftpKeyEntry = QUuid::createUuid();

    SyncServerSubscriber sub;
    sub.setStabilityResetMs(120);
    int nextLookupId = 1;
    sub.setHostLookupHookForTest(
        [&nextLookupId](const QString&, SyncServerSubscriber::HostLookupCallback) { return nextLookupId++; },
        [](int) {});

    QSignalSpy reconnectSpy(&sub, &SyncServerSubscriber::reconnecting);
    const QString sha(64, QLatin1Char('a'));

    sub.start(params, db, params.name, QStringLiteral("approval-1"), sha, [] { return true; });
    QCOMPARE(sub.state(), SyncServerSubscriber::State::Connecting);
    QCOMPARE(sub.backoffAttempt(), 0);

    // Three rapid subscribe -> immediate drop cycles must escalate backoff (not reset to ~1s every time).
    for (int cycle = 0; cycle < 3; ++cycle) {
        if (cycle > 0) {
            sub.m_backoffTimer.stop();
            sub.m_state = SyncServerSubscriber::State::Connecting;
            ++sub.m_generation;
        }
        sub.onWorkerSubscribed(sub.m_generation, true, sha);
        QCOMPARE(sub.state(), SyncServerSubscriber::State::Subscribed);
        QCOMPARE(sub.backoffAttempt(), cycle);
        QVERIFY(sub.m_stabilityTimer.isActive());

        sub.onWorkerFinished(
            sub.m_generation, static_cast<int>(SyncServerSubscriber::EndReason::Disconnected), QStringLiteral("drop"));
        QCOMPARE(sub.state(), SyncServerSubscriber::State::Backoff);
        QCOMPARE(sub.backoffAttempt(), cycle + 1);
        QVERIFY(!sub.m_stabilityTimer.isActive());
    }

    QCOMPARE(reconnectSpy.count(), 3);
    const int delay0 = reconnectSpy.at(0).at(1).toInt();
    const int delay1 = reconnectSpy.at(1).at(1).toInt();
    const int delay2 = reconnectSpy.at(2).at(1).toInt();
    QVERIFY2(delay0 >= 800 && delay0 <= 1200, qPrintable(QString::number(delay0)));
    QVERIFY2(delay1 >= 1600 && delay1 <= 2400, qPrintable(QString::number(delay1)));
    QVERIFY2(delay2 >= 3200 && delay2 <= 4800, qPrintable(QString::number(delay2)));

    // Staying subscribed past the stability window resets backoff back to 0.
    sub.m_backoffTimer.stop();
    sub.m_state = SyncServerSubscriber::State::Connecting;
    ++sub.m_generation;
    sub.onWorkerSubscribed(sub.m_generation, true, sha);
    QCOMPARE(sub.backoffAttempt(), 3);
    QTRY_COMPARE_WITH_TIMEOUT(sub.backoffAttempt(), 0, 1000);

    // Subsequent disconnect after a stable session starts fresh from attempt 0 (~1s).
    sub.onWorkerFinished(
        sub.m_generation, static_cast<int>(SyncServerSubscriber::EndReason::Disconnected), QStringLiteral("late-drop"));
    QCOMPARE(sub.backoffAttempt(), 1);
    QCOMPARE(reconnectSpy.count(), 4);
    const int delayAfterStable = reconnectSpy.at(3).at(1).toInt();
    QVERIFY2(delayAfterStable >= 800 && delayAfterStable <= 1200, qPrintable(QString::number(delayAfterStable)));

    sub.stop();
    QCOMPARE(sub.state(), SyncServerSubscriber::State::Stopped);
    QCOMPARE(sub.backoffAttempt(), 0);
    QVERIFY(!sub.m_stabilityTimer.isActive());
#endif
}

QTEST_GUILESS_MAIN(TestSyncProtocol)
#include "TestSyncProtocol.moc"
