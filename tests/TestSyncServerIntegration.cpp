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

#include "config-keepassx-tests.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "gui/Application.h"
#include "gui/GuiFrontend.h"
#include "gui/MessageBox.h"
#include "gui/remote/DatabaseSettingsWidgetRemote.h"
#include "gui/remote/RemoteSettings.h"
#include "gui/remote/RemoteSyncState.h"
#include "gui/remote/SshSessionBase.h"
#include "gui/remote/SyncServerConnection.h"
#include "gui/remote/SyncServerSubscriber.h"
#include "gui2/ClassicBridge.h"
#include "gui2/ModernWindow.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/OpenSSHKey.h"
#include "sshagent/OpenSSHKeyGen.h"
#include "util/TemporaryFile.h"

#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QScopeGuard>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <pwd.h>
#include <signal.h>
#include <thread>
#include <time.h>
#include <unistd.h>

class TestSyncServerIntegration : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();
    void cleanupTestCase();

    void testHelloStatInitialPutGetCasPut();
    void testConcurrentCasConflictAutoMergeAndRetry();
    void testPushSubscriberInstantSync();
    void testHostKeyChangeUnapprovedAndTransportSwitchRefusal();
    void testVaultLockImmediateTeardownZeroTraffic();
    void testKilledTunnelBackoffReconnectAndCatchUp();
    void testDesyncMalformedFrameClosesSession();
    void testSettingsWidgetKeepasswmServerUiAndTestButton();
    void testStallingTcpConnectDoesNotBusySpinAndAbortsPromptly();
    void testLockReturnsPromptlyDuringStalledDnsLookup();
    void testLockReturnsPromptlyDuringStalledTcpAndSshHandshake();
    void testPreResolvedSshOptionsFdVerifiesKnownHostsByHostname();
    void testPreResolvedSshOptionsFdShutdownNoDoubleClose();
    void testSshSessionBaseOpenCancelDuringStalledHandshake();

private:
    bool requireServerAndStartSshd(bool regenerateHostKey = false, const QString& customForceCommand = {});
    void stopSshd();
    QSharedPointer<Database> createVault(const QString& path, const QString& entryTitle);
    RemoteParams addServerTarget(const QSharedPointer<Database>& db,
                                 const QString& vaultName,
                                 const QString& targetName = QStringLiteral("SyncServer"));
    void allowAutomaticSync(const QString& dbPath, const QString& targetName = QStringLiteral("SyncServer"));
    void trustCurrentServer(const QSharedPointer<Database>& db, const RemoteParams& params);
    QStringList entryTitlesInFile(const QString& path);
    bool uploadNewEntryAsOtherClient(const QString& vaultName,
                                     const QSharedPointer<Database>& keySourceDb,
                                     const RemoteParams& params,
                                     const QString& newEntryTitle);
    void lockWindow();

    QTemporaryDir m_dir;
    QString m_vaultDataDir;
    QString m_serverBin;
    QSharedPointer<CompositeKey> m_key;
    OpenSSHKey m_sshKey;
    quint16 m_sshPort = 0;
    std::unique_ptr<QProcess> m_sshd;
    std::unique_ptr<ModernWindow> m_window;
    bool m_envAvailable = false;
    QString m_skipReason;
};

int main(int argc, char* argv[])
{
    qputenv("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK", "1");
    Application app(argc, argv);
    app.setApplicationName(QStringLiteral("KeePassXC"));
    app.setApplicationVersion(KEEPASSXC_VERSION);
    app.setQuitOnLastWindowClosed(false);
    app.setAttribute(Qt::AA_Use96Dpi, true);
    app.applyTheme();
    TestSyncServerIntegration tc;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&tc, argc, argv);
}

void TestSyncServerIntegration::initTestCase()
{
    QVERIFY(Crypto::init());
    const auto configFile = TemporaryFile::createTempConfigFile();
    Config::createConfigFromFile(configFile, configFile);
    QLocale::setDefault(QLocale::c());
    Application::bootstrap();
    QVERIFY(m_dir.isValid());

    m_key = QSharedPointer<CompositeKey>::create();
    m_key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));

    const QString sshdPath = QStringLiteral("/usr/sbin/sshd");
    m_serverBin = qEnvironmentVariable("KEEPASSWM_SERVER_BIN");
    const bool required = qEnvironmentVariableIntValue("KEEPASSWM_REQUIRE_SERVER_TEST") == 1;

    if (!QFileInfo(sshdPath).isExecutable()) {
        m_skipReason = QStringLiteral("/usr/sbin/sshd is not available");
    } else if (m_serverBin.isEmpty() || !QFileInfo(m_serverBin).isExecutable()) {
        m_skipReason = QStringLiteral("KEEPASSWM_SERVER_BIN is unset or not executable");
    } else {
        m_envAvailable = true;
    }

    if (!m_envAvailable && required) {
        QFAIL(qPrintable(QStringLiteral("KEEPASSWM_REQUIRE_SERVER_TEST=1 but %1").arg(m_skipReason)));
    }

    QVERIFY(OpenSSHKeyGen::generateEd25519(m_sshKey));
    SshSessionBase::setKnownHostsFile(m_dir.filePath(QStringLiteral("known-hosts")));
    if (!m_envAvailable) {
        return;
    }

    QTcpServer portProbe;
    QVERIFY(portProbe.listen(QHostAddress::LocalHost));
    m_sshPort = portProbe.serverPort();
    portProbe.close();

    m_vaultDataDir = m_dir.filePath(QStringLiteral("server-vaults"));
    QVERIFY(QDir().mkpath(m_vaultDataDir));
    QFile::setPermissions(m_vaultDataDir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

void TestSyncServerIntegration::init()
{
    const char* testName = QTest::currentTestFunction();
    const bool needsServer = qstrcmp(testName, "testStallingTcpConnectDoesNotBusySpinAndAbortsPromptly") != 0
                             && qstrcmp(testName, "testLockReturnsPromptlyDuringStalledDnsLookup") != 0
                             && qstrcmp(testName, "testLockReturnsPromptlyDuringStalledTcpAndSshHandshake") != 0
                             && qstrcmp(testName, "testPreResolvedSshOptionsFdVerifiesKnownHostsByHostname") != 0
                             && qstrcmp(testName, "testPreResolvedSshOptionsFdShutdownNoDoubleClose") != 0;
    if (needsServer && !m_envAvailable) {
        QSKIP(qPrintable(m_skipReason));
    }
    config()->resetToDefaults();
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->set(Config::AutoSaveOnExit, false);
    config()->set(Config::UseAtomicSaves, false);
    config()->remove(Config::GUI_RemoteSyncState);
    MessageBox::setNextAnswer(MessageBox::NoButton);

    // Clean server vault directory between tests
    if (!m_vaultDataDir.isEmpty()) {
        QDir dataDir(m_vaultDataDir);
        for (const QFileInfo& fi : dataDir.entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot)) {
            if (fi.isDir()) {
                QDir(fi.absoluteFilePath()).removeRecursively();
            } else {
                QFile::remove(fi.absoluteFilePath());
            }
        }
    }
    QFile::remove(m_dir.filePath(QStringLiteral("known-hosts")));

    m_window = std::make_unique<ModernWindow>(true);
    m_window->show();
    m_window->resize(1024, 680);
    QApplication::processEvents();
}

void TestSyncServerIntegration::cleanup()
{
    lockWindow();
    m_window.reset();
    stopSshd();
    MessageBox::setNextAnswer(MessageBox::NoButton);
    QApplication::processEvents();
}

void TestSyncServerIntegration::cleanupTestCase()
{
    stopSshd();
    SshSessionBase::setKnownHostsFile({});
}

void TestSyncServerIntegration::lockWindow()
{
    if (!m_window) {
        return;
    }
    if (m_window->m_session.isUnlocked()) {
        m_window->lock();
    }
    QApplication::processEvents();
}

void TestSyncServerIntegration::stopSshd()
{
    if (m_sshd) {
        const qint64 pid = m_sshd->processId();
        if (pid > 0) {
            ::kill(static_cast<pid_t>(-pid), SIGKILL);
        }
        m_sshd->kill();
        m_sshd->waitForFinished(3000);
        m_sshd.reset();
    }
    const QString pidFilePath = m_dir.filePath(QStringLiteral("session-pids"));
    QFile pidFile(pidFilePath);
    if (pidFile.open(QIODevice::ReadOnly)) {
        const QByteArrayList lines = pidFile.readAll().split('\n');
        pidFile.close();
        for (const QByteArray& line : lines) {
            bool ok = false;
            const qint64 childPid = line.trimmed().toLongLong(&ok);
            if (ok && childPid > 1) {
                ::kill(static_cast<pid_t>(childPid), SIGKILL);
            }
        }
    }
    QFile::remove(pidFilePath);
}

bool TestSyncServerIntegration::requireServerAndStartSshd(bool regenerateHostKey, const QString& customForceCommand)
{
    stopSshd();
    const auto writeFile = [this](const QString& name, const QString& content, bool executable = false) {
        QFile file(m_dir.filePath(name));
        const bool ok = file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(content.toUtf8()) > 0;
        return ok
               && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner
                                      | (executable ? QFile::ExeOwner : QFile::Permissions()));
    };

    const QString hostKeyPath = m_dir.filePath(QStringLiteral("ssh-host-key"));
    if (regenerateHostKey || !QFileInfo::exists(hostKeyPath)) {
        OpenSSHKey hostKey;
        if (!OpenSSHKeyGen::generateEd25519(hostKey)
            || !writeFile(QStringLiteral("ssh-host-key"), hostKey.privateKey())) {
            return false;
        }
    }

    QString forceCmd = customForceCommand;
    if (forceCmd.isEmpty()) {
        const QString wrapperPath = m_dir.filePath(QStringLiteral("run-sync-server.sh"));
        if (!writeFile(QStringLiteral("run-sync-server.sh"),
                       QStringLiteral("#!/bin/sh\n"
                                      "echo $$ >> \"%1/session-pids\"\n"
                                      "exec \"%2\" --data-dir \"%3\" --heartbeat-secs 2\n")
                           .arg(m_dir.path(), m_serverBin, m_vaultDataDir),
                       true)) {
            return false;
        }
        forceCmd = wrapperPath;
    }

    if (!writeFile(QStringLiteral("ssh-authorized-keys"), m_sshKey.publicKey() + QLatin1Char('\n'))
        || !writeFile(QStringLiteral("sshd-config"),
                      QStringLiteral("Port %1\n"
                                     "ListenAddress 127.0.0.1\n"
                                     "HostKey %2/ssh-host-key\n"
                                     "AuthorizedKeysFile %2/ssh-authorized-keys\n"
                                     "PidFile none\n"
                                     "StrictModes no\n"
                                     "UsePAM no\n"
                                     "PasswordAuthentication no\n"
                                     "PermitRootLogin yes\n"
                                     "AllowTcpForwarding no\n"
                                     "ForceCommand %3\n")
                          .arg(m_sshPort)
                          .arg(m_dir.path(), forceCmd))) {
        return false;
    }

    m_sshd = std::make_unique<QProcess>();
    m_sshd->setProcessChannelMode(QProcess::MergedChannels);
    m_sshd->setChildProcessModifier([] { ::setsid(); });
    m_sshd->start(QStringLiteral("/usr/sbin/sshd"),
                  {QStringLiteral("-D"), QStringLiteral("-e"), QStringLiteral("-f"), m_dir.filePath("sshd-config")});
    QByteArray output;
    while (!output.contains("Server listening")) {
        if (!m_sshd->waitForReadyRead(5000)) {
            qWarning() << "sshd failed to start:" << output << m_sshd->errorString();
            return false;
        }
        output += m_sshd->readAll();
    }
    return true;
}

QSharedPointer<Database> TestSyncServerIntegration::createVault(const QString& path, const QString& entryTitle)
{
    auto db = QSharedPointer<Database>::create();
    db->setKey(m_key);
    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(entryTitle);
    entry->setGroup(db->rootGroup());
    QString err;
    if (!db->saveAs(path, Database::Atomic, {}, &err)) {
        qWarning("Failed to save test vault %s: %s", qPrintable(path), qPrintable(err));
        return {};
    }
    return db;
}

RemoteParams TestSyncServerIntegration::addServerTarget(const QSharedPointer<Database>& db,
                                                        const QString& vaultName,
                                                        const QString& targetName)
{
    auto* group = new Group();
    group->setUuid(QUuid::createUuid());
    group->setName(QStringLiteral("SSH keys"));
    group->setParent(db->rootGroup());

    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Sync key"));
    entry->attachments()->set(QStringLiteral("id_ed25519"), m_sshKey.privateKey().toUtf8());
    KeeAgentSettings keeAgent;
    keeAgent.setSelectedType(QStringLiteral("attachment"));
    keeAgent.setAttachmentName(QStringLiteral("id_ed25519"));
    keeAgent.setUseConfirmConstraintWhenAdding(true);
    keeAgent.toEntry(entry);
    entry->setGroup(group);

    RemoteParams params;
    params.name = targetName;
    params.useSftp = true;
    params.transport = RemoteTransport::KeepasswmServer;
    params.sftpHost = QStringLiteral("127.0.0.1");
    params.sftpPort = m_sshPort;
    params.sftpUser = QString::fromLocal8Bit(::getpwuid(::getuid())->pw_name);
    params.sftpPath = vaultName;
    params.sftpKeyEntry = entry->uuid();

    RemoteSettings settings(db);
    settings.addRemoteParams(new RemoteParams(params));
    settings.saveSettings();
    qDeleteAll(settings.getAllRemoteParams());
    return params;
}

void TestSyncServerIntegration::allowAutomaticSync(const QString& dbPath, const QString& targetName)
{
    auto db = QSharedPointer<Database>::create();
    QString err;
    QVERIFY2(db->open(dbPath, m_key, &err), qPrintable(err));
    auto rec = RemoteSyncState::loadForDatabase(dbPath);
    rec.mainTarget = targetName;
    rec.autoSyncApproval = ClassicBridge::remoteSyncApproval(db, targetName);
    QVERIFY(!rec.autoSyncApproval.isEmpty());
    RemoteSyncState::saveForDatabase(dbPath, rec);
}

void TestSyncServerIntegration::trustCurrentServer(const QSharedPointer<Database>& db, const RemoteParams& params)
{
    MessageBox::setNextAnswer(MessageBox::Yes);
    const auto resetAnswer = qScopeGuard([] { MessageBox::setNextAnswer(MessageBox::NoButton); });
    SyncServerConnection conn(params);
    QString err;
    QVERIFY2(conn.open(m_window.get(), db, &err, {}, true), qPrintable(err));
}

QStringList TestSyncServerIntegration::entryTitlesInFile(const QString& path)
{
    auto db = QSharedPointer<Database>::create();
    QString err;
    if (!db->open(path, m_key, &err)) {
        qWarning("entryTitlesInFile open failed for %s: %s", qPrintable(path), qPrintable(err));
        return {};
    }
    QStringList titles;
    for (const auto* entry : db->rootGroup()->entriesRecursive()) {
        if (!entry->isRecycled() && entry->title() != QLatin1String("Sync key")) {
            titles << entry->title();
        }
    }
    titles.sort();
    return titles;
}

bool TestSyncServerIntegration::uploadNewEntryAsOtherClient(const QString& vaultName,
                                                            const QSharedPointer<Database>& keySourceDb,
                                                            const RemoteParams& params,
                                                            const QString& newEntryTitle)
{
    SyncServerConnection client(params);
    QString err;
    if (!client.open(nullptr, keySourceDb, &err, {}, false)) {
        qWarning("Other client open failed: %s", qPrintable(err));
        return false;
    }
    const QString tmpPath =
        m_dir.filePath(QStringLiteral("other-%1-%2.kdbx").arg(vaultName, QUuid::createUuid().toString(QUuid::Id128)));
    if (!client.get(tmpPath, &err)) {
        qWarning("Other client get failed: %s", qPrintable(err));
        return false;
    }
    const QByteArray expectedSha = QByteArray::fromHex(client.lastServerSha256Hex().toLatin1());
    auto otherDb = QSharedPointer<Database>::create();
    if (!otherDb->open(tmpPath, m_key, &err)) {
        qWarning("Other client db open failed: %s", qPrintable(err));
        return false;
    }
    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(newEntryTitle);
    entry->setGroup(otherDb->rootGroup());
    if (!otherDb->save(Database::Atomic, {}, &err)) {
        qWarning("Other client db save failed: %s", qPrintable(err));
        return false;
    }
    const auto putRes = client.put(tmpPath, expectedSha, &err);
    QFile::remove(tmpPath);
    if (putRes != SyncServerConnection::ReplaceResult::Replaced) {
        qWarning("Other client put failed: %s", qPrintable(err));
        return false;
    }
    return true;
}

// Scenario 1: hello / stat(Missing) / initial put(None) / get / CAS put(Some(sha256))
void TestSyncServerIntegration::testHelloStatInitialPutGetCasPut()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s1-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial Entry"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("Passwords.kdbx"));
    QVERIFY(db->save());

    trustCurrentServer(db, params);

    SyncServerConnection conn(params);
    QString err;
    QVERIFY2(conn.open(nullptr, db, &err, {}, false), qPrintable(err));
    QVERIFY(conn.isOpen());
    QVERIFY(!conn.serverVersion().isEmpty());
    QVERIFY(conn.effectiveMaxVaultBytes() >= KeepasswmCore::SyncMinKdbxBytes);
    QVERIFY(conn.effectiveMaxVaultBytes() <= KeepasswmCore::SyncMaxVaultBytes);

    // 1. stat(Missing)
    SyncServerConnection::StatResult st;
    QVERIFY2(conn.stat(&st, &err), qPrintable(err));
    QVERIFY(!st.exists);
    QVERIFY(conn.isFileMissing());

    // 2. initial put(None)
    const QString sha1Expected = RemoteSyncState::computeFileSha256(localPath);
    QCOMPARE(conn.put(localPath, std::nullopt, &err), SyncServerConnection::ReplaceResult::Replaced);
    QCOMPARE(conn.lastServerSha256Hex(), sha1Expected);

    // 3. stat(Present)
    QVERIFY2(conn.stat(&st, &err), qPrintable(err));
    QVERIFY(st.exists);
    QCOMPARE(st.sha256Hex, sha1Expected);
    QCOMPARE(st.sha256, QByteArray::fromHex(sha1Expected.toLatin1()));

    // 4. get
    const QString downloadedPath = m_dir.filePath(QStringLiteral("s1-downloaded.kdbx"));
    QVERIFY2(conn.get(downloadedPath, &err), qPrintable(err));
    QCOMPARE(RemoteSyncState::computeFileSha256(downloadedPath), sha1Expected);
    QCOMPARE(entryTitlesInFile(downloadedPath), QStringList({QStringLiteral("Initial Entry")}));

    // 5. CAS put(Some(sha1)) -> Replaced, then stale CAS put(Some(sha1)) -> ChangedOnServer
    auto* second = new Entry();
    second->setUuid(QUuid::createUuid());
    second->setTitle(QStringLiteral("Second Entry"));
    second->setGroup(db->rootGroup());
    QVERIFY(db->save());
    const QString sha2Expected = RemoteSyncState::computeFileSha256(localPath);
    QVERIFY(sha2Expected != sha1Expected);

    QCOMPARE(conn.put(localPath, QByteArray::fromHex(sha1Expected.toLatin1()), &err),
             SyncServerConnection::ReplaceResult::Replaced);
    QCOMPARE(conn.lastServerSha256Hex(), sha2Expected);

    // Stale CAS must return ChangedOnServer without closing the session
    QCOMPARE(conn.put(localPath, QByteArray::fromHex(sha1Expected.toLatin1()), &err),
             SyncServerConnection::ReplaceResult::ChangedOnServer);
    QVERIFY(conn.isOpen());
    QCOMPARE(conn.lastServerSha256Hex(), sha2Expected);
}

// Scenario 2: Concurrent CAS ERROR_CODE_CONFLICT -> automatic merge -> retry upload
void TestSyncServerIntegration::testConcurrentCasConflictAutoMergeAndRetry()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s2-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Base Entry"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("ConflictVault.kdbx"));
    QVERIFY(db->save());

    trustCurrentServer(db, params);

    // Seed initial vault on server via manual sync
    const auto seedRes = ClassicBridge::syncWithRemote(
        m_window.get(), db, params.name, [&](QString* err) { return db->save(Database::Atomic, {}, err); });
    QVERIFY2(seedRes.success && seedRes.uploaded, qPrintable(seedRes.errorMessage));

    // Add a local entry on Client A
    auto* entryA = new Entry();
    entryA->setUuid(QUuid::createUuid());
    entryA->setTitle(QStringLiteral("From Client A"));
    entryA->setGroup(db->rootGroup());
    QVERIFY(db->save());

    // Inject a deterministic concurrent upload from Client B right before Client A calls put(),
    // guaranteeing a real ERROR_CODE_CONFLICT from keepasswm-server followed by re-get, re-merge, and CAS retry.
    bool injectedRace = false;
    const quint64 putsBefore = SyncServerConnection::putCount();
    const auto syncRes = ClassicBridge::syncWithRemote(m_window.get(), db, params.name, [&](QString* err) {
        if (!db->save(Database::Atomic, {}, err)) {
            return false;
        }
        if (!injectedRace) {
            injectedRace = true;
            return uploadNewEntryAsOtherClient(
                QStringLiteral("ConflictVault.kdbx"), db, params, QStringLiteral("From Client B During Race"));
        }
        return true;
    });

    QVERIFY2(syncRes.success, qPrintable(syncRes.errorMessage));
    QVERIFY(syncRes.uploaded);
    QVERIFY(injectedRace);
    // At least 2 puts: attempt 1 hit ERROR_CODE_CONFLICT, attempt 2 succeeded!
    QVERIFY(SyncServerConnection::putCount() >= putsBefore + 2);

    // Verify both local and server vaults contain all three entries
    const QStringList expected = {
        QStringLiteral("Base Entry"), QStringLiteral("From Client A"), QStringLiteral("From Client B During Race")};
    QCOMPARE(entryTitlesInFile(localPath), expected);

    const QString verifyPath = m_dir.filePath(QStringLiteral("s2-verify.kdbx"));
    SyncServerConnection verifyConn(params);
    QString err;
    QVERIFY2(verifyConn.open(nullptr, db, &err, {}, false), qPrintable(err));
    QVERIFY2(verifyConn.get(verifyPath, &err), qPrintable(err));
    QCOMPARE(entryTitlesInFile(verifyPath), expected);
}

// Scenario 3: Two-client / SyncServerSubscriber <500ms ChangedEvent push -> automatic pull
void TestSyncServerIntegration::testPushSubscriberInstantSync()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s3-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("PushVault.kdbx"));
    QVERIFY(db->save());

    trustCurrentServer(db, params);
    {
        SyncServerConnection seedConn(params);
        QString err;
        QVERIFY2(seedConn.open(nullptr, db, &err, {}, false), qPrintable(err));
        QCOMPARE(seedConn.put(localPath, std::nullopt, &err), SyncServerConnection::ReplaceResult::Replaced);
    }
    allowAutomaticSync(localPath, params.name);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_syncServerSubscriber && m_window->m_syncServerSubscriber->isHealthy(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(!m_window->m_syncing, 5000);

    // While subscribed and clean, the 20s SFTP LightStat polling timer must be suppressed!
    QVERIFY(!m_window->m_autoSyncTimer.isActive());

    const quint64 eventsBefore = SyncServerSubscriber::changedEventCount();
    const quint64 heartbeatsBefore = SyncServerSubscriber::heartbeatCount();
    const quint64 connectsBefore = SyncServerSubscriber::connectAttemptCount();

    QElapsedTimer pushTimer;
    pushTimer.start();
    QVERIFY(uploadNewEntryAsOtherClient(QStringLiteral("PushVault.kdbx"), db, params, QStringLiteral("Instant Push")));

    // Wait for ChangedEvent push notification (<500ms latency target)
    QTRY_VERIFY_WITH_TIMEOUT(SyncServerSubscriber::changedEventCount() > eventsBefore, 3000);
    const qint64 eventLatencyMs = pushTimer.elapsed();
    QVERIFY2(eventLatencyMs < 1000, qPrintable(QStringLiteral("Push event took %1 ms").arg(eventLatencyMs)));

    // ModernWindow must automatically pull the pushed entry
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Instant Push")), 5000);

    // Verify heartbeats arrive on the SAME persistent subscribed channel (--heartbeat-secs 2) without reconnecting
    QTRY_VERIFY_WITH_TIMEOUT(SyncServerSubscriber::heartbeatCount() > heartbeatsBefore, 5000);
    QCOMPARE(SyncServerSubscriber::connectAttemptCount(), connectsBefore);
    QVERIFY(m_window->m_syncServerSubscriber->isHealthy());
}

// Scenario 4: Host-key change rejection + unapproved autoSyncApproval refusal + transport-switch approval invalidation
void TestSyncServerIntegration::testHostKeyChangeUnapprovedAndTransportSwitchRefusal()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s4-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("SecVault.kdbx"));
    QVERIFY(db->save());
    trustCurrentServer(db, params);
    {
        SyncServerConnection seedConn(params);
        QString err;
        QVERIFY2(seedConn.open(nullptr, db, &err, {}, false), qPrintable(err));
        QCOMPARE(seedConn.put(localPath, std::nullopt, &err), SyncServerConnection::ReplaceResult::Replaced);
    }

    // 4a. Unapproved autoSyncApproval -> ModernWindow refuses to connect subscriber or auto-sync
    {
        auto rec = RemoteSyncState::loadForDatabase(localPath);
        rec.mainTarget = params.name;
        rec.autoSyncApproval = QStringLiteral("0000000000000000000000000000000000000000000000000000000000000000");
        RemoteSyncState::saveForDatabase(localPath, rec);

        const quint64 attemptsBefore = SyncServerSubscriber::connectAttemptCount();
        m_window->openDatabase(localPath, QStringLiteral("disposable"));
        QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
        QTest::qWait(300);
        QCOMPARE(m_window->m_autoSync, ModernWindow::AutoSync::Paused);
        QCOMPARE(SyncServerSubscriber::connectAttemptCount(), attemptsBefore);
        QVERIFY(!m_window->m_syncServerSubscriber->isHealthy());
        lockWindow();
    }

    // 4b. Transport-switch approval invalidation: approve as SFTP, tamper CustomData to kpwm-sync-v1 -> Paused
    {
        RemoteParams sftpVersion = params;
        sftpVersion.transport = RemoteTransport::Sftp;
        const QString sftpApproval = RemoteSyncState::approvalFor(sftpVersion, db);
        auto rec = RemoteSyncState::loadForDatabase(localPath);
        rec.mainTarget = params.name;
        rec.autoSyncApproval = sftpApproval;
        RemoteSyncState::saveForDatabase(localPath, rec);

        const quint64 attemptsBefore = SyncServerSubscriber::connectAttemptCount();
        m_window->openDatabase(localPath, QStringLiteral("disposable"));
        QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
        QTest::qWait(300);
        QCOMPARE(m_window->m_autoSync, ModernWindow::AutoSync::Paused);
        QCOMPARE(SyncServerSubscriber::connectAttemptCount(), attemptsBefore);
        lockWindow();
    }

    // 4c. Host-key change rejection: regenerate sshd host key -> both SyncServerConnection and SyncServerSubscriber
    // reject
    QVERIFY(requireServerAndStartSshd(/*regenerateHostKey=*/true));
    {
        SyncServerConnection conn(params);
        QString err;
        QVERIFY(!conn.open(nullptr, db, &err, {}, false));
        QVERIFY(conn.isHostKeyMismatch());
        QVERIFY(err.contains(QStringLiteral("changed"), Qt::CaseInsensitive));
    }
    {
        allowAutomaticSync(localPath, params.name);
        m_window->openDatabase(localPath, QStringLiteral("disposable"));
        QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Halted, 5000);
        QCOMPARE(m_window->m_syncServerSubscriber->haltReason(), SyncServerSubscriber::HaltReason::HostKeyMismatch);

        // Once halted on HostKeyMismatch, updateSyncTargets(), system wake, and default resetBackoffAndReconnect(false)
        // must NOT hammer the server with fresh connection attempts.
        const quint64 haltedAttempts = SyncServerSubscriber::connectAttemptCount();
        m_window->updateSyncTargets();
        m_window->handleSystemWake();
        m_window->m_syncServerSubscriber->resetBackoffAndReconnect();
        QTest::qWait(250);
        QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Halted);
        QCOMPARE(m_window->m_syncServerSubscriber->haltReason(), SyncServerSubscriber::HaltReason::HostKeyMismatch);
        QCOMPARE(SyncServerSubscriber::connectAttemptCount(), haltedAttempts);

        // Once the old host key is removed, the new key is trusted, and manual resumeFromHalt=true is triggered,
        // the subscriber recovers cleanly.
        QFile::remove(m_dir.filePath(QStringLiteral("known-hosts")));
        trustCurrentServer(db, params);
        m_window->m_syncServerSubscriber->resetBackoffAndReconnect(/*resumeFromHalt=*/true);
        QTRY_VERIFY_WITH_TIMEOUT(m_window->m_syncServerSubscriber->isHealthy(), 5000);
        QVERIFY(SyncServerSubscriber::connectAttemptCount() > haltedAttempts);
    }
}

// Scenario 5: Vault lock immediate teardown (zero traffic while locked)
void TestSyncServerIntegration::testVaultLockImmediateTeardownZeroTraffic()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s5-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("LockVault.kdbx"));
    QVERIFY(db->save());
    trustCurrentServer(db, params);
    {
        SyncServerConnection seedConn(params);
        QString err;
        QVERIFY2(seedConn.open(nullptr, db, &err, {}, false), qPrintable(err));
        QCOMPARE(seedConn.put(localPath, std::nullopt, &err), SyncServerConnection::ReplaceResult::Replaced);
    }
    allowAutomaticSync(localPath, params.name);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_syncServerSubscriber->isHealthy(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(!m_window->m_syncing, 5000);

    // Lock the vault and measure teardown speed
    QElapsedTimer teardownTimer;
    teardownTimer.start();
    m_window->lock();
    QVERIFY(!m_window->m_session.isUnlocked());
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Stopped);
    QVERIFY2(teardownTimer.elapsed() < 1500,
             qPrintable(QStringLiteral("Subscriber teardown took %1 ms").arg(teardownTimer.elapsed())));

    const quint64 subAttemptsBefore = SyncServerSubscriber::connectAttemptCount();
    const quint64 subEventsBefore = SyncServerSubscriber::changedEventCount();
    const quint64 subHeartbeatsBefore = SyncServerSubscriber::heartbeatCount();

    // Mutate vault on server while locked using a separate client
    QVERIFY(uploadNewEntryAsOtherClient(QStringLiteral("LockVault.kdbx"), db, params, QStringLiteral("While Locked")));
    const quint64 statsAfterOtherClient = SyncServerConnection::statCount();
    const quint64 downloadsAfterOtherClient = SyncServerConnection::downloadCount();

    // Wait and verify zero traffic from ModernWindow / SyncServerSubscriber while locked
    QTest::qWait(600);
    QCOMPARE(SyncServerSubscriber::connectAttemptCount(), subAttemptsBefore);
    QCOMPARE(SyncServerSubscriber::changedEventCount(), subEventsBefore);
    QCOMPARE(SyncServerSubscriber::heartbeatCount(), subHeartbeatsBefore);
    QCOMPARE(SyncServerConnection::statCount(), statsAfterOtherClient);
    QCOMPARE(SyncServerConnection::downloadCount(), downloadsAfterOtherClient);
    QVERIFY(!entryTitlesInFile(localPath).contains(QStringLiteral("While Locked")));
}

// Scenario 6: Killed SSH tunnel -> backoff reconnect -> catch-up sync
void TestSyncServerIntegration::testKilledTunnelBackoffReconnectAndCatchUp()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s6-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("ReconnectVault.kdbx"));
    QVERIFY(db->save());
    trustCurrentServer(db, params);
    {
        SyncServerConnection seedConn(params);
        QString err;
        QVERIFY2(seedConn.open(nullptr, db, &err, {}, false), qPrintable(err));
        QCOMPARE(seedConn.put(localPath, std::nullopt, &err), SyncServerConnection::ReplaceResult::Replaced);
    }
    allowAutomaticSync(localPath, params.name);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_syncServerSubscriber->isHealthy(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(!m_window->m_syncing, 5000);

    // Kill the SSH server to sever the live push tunnel
    stopSshd();
    QTRY_COMPARE_WITH_TIMEOUT(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Backoff, 5000);

    // Bring SSH server back up with the same host key and upload an entry while subscriber is backing off
    QVERIFY(requireServerAndStartSshd(/*regenerateHostKey=*/false));
    QVERIFY(uploadNewEntryAsOtherClient(
        QStringLiteral("ReconnectVault.kdbx"), db, params, QStringLiteral("Missed While Offline")));

    // Subscriber automatically reconnects via backoff, sees newer initial StatOk, and triggers catch-up pull
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_syncServerSubscriber->isHealthy(), 10000);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Missed While Offline")), 10000);
}

// Mandatory desync rule: oversized header length prefix -> reject before allocation & close SSH session
void TestSyncServerIntegration::testDesyncMalformedFrameClosesSession()
{
    const QString badServerScript = m_dir.filePath(QStringLiteral("bad-server.sh"));
    {
        QFile f(badServerScript);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        // Emit 4-byte BE length 0x00004001 (16385 > MAX_HEADER_BYTES) immediately as the Hello response.
        f.write("#!/bin/sh\nprintf '\\000\\000\\100\\001'\n");
        QVERIFY(f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    }
    QVERIFY(requireServerAndStartSshd(/*regenerateHostKey=*/false, badServerScript));

    const QString localPath = m_dir.filePath(QStringLiteral("s7-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("BadVault.kdbx"));
    QVERIFY(db->save());

    MessageBox::setNextAnswer(MessageBox::Yes);
    const auto resetAnswer = qScopeGuard([] { MessageBox::setNextAnswer(MessageBox::NoButton); });
    SyncServerConnection conn(params);
    QString err;
    QVERIFY(!conn.open(m_window.get(), db, &err, {}, true));
    QVERIFY(!conn.isOpen());
    QVERIFY2(err.contains(QStringLiteral("16384")), qPrintable(err));
}

void TestSyncServerIntegration::testSettingsWidgetKeepasswmServerUiAndTestButton()
{
    QVERIFY(requireServerAndStartSshd());

    const QString localPath = m_dir.filePath(QStringLiteral("s8-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams seedParams = addServerTarget(db, QStringLiteral("Seed.kdbx"), QStringLiteral("Seed"));
    QVERIFY(db->save());

    DatabaseSettingsWidgetRemote page;
    page.enableSftp();
    page.enableAutoSync();
    page.loadSettings(db);

    auto* combo = page.findChild<QComboBox*>(QStringLiteral("connectionComboBox"));
    auto* pathLabel = page.findChild<QLabel*>(QStringLiteral("sftpPathLabel"));
    auto* pathEdit = page.findChild<QLineEdit*>(QStringLiteral("sftpPath"));
    auto* msgWidget = page.findChild<QWidget*>(QStringLiteral("messageWidget"));
    QVERIFY(combo && pathLabel && pathEdit && msgWidget);

    combo->setCurrentIndex(1);
    QCOMPARE(combo->currentText(), QStringLiteral("KeePassWM Sync Server (SSH)"));
    QCOMPARE(pathLabel->text(), QStringLiteral("Vault filename:"));
    QCOMPARE(pathEdit->placeholderText(), QStringLiteral("e.g.: Passwords.kdbx"));

    page.findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("NewServer"));
    page.findChild<QLineEdit*>(QStringLiteral("sftpHost"))->setText(QStringLiteral("127.0.0.1"));
    page.findChild<QSpinBox*>(QStringLiteral("sftpPort"))->setValue(m_sshPort);
    page.findChild<QLineEdit*>(QStringLiteral("sftpUser"))->setText(seedParams.sftpUser);
    auto* keyCombo = page.findChild<QComboBox*>(QStringLiteral("sftpKey"));
    keyCombo->setCurrentIndex(keyCombo->findData(seedParams.sftpKeyEntry));

    // Invalid vault filename (path traversal) must be rejected by Save
    pathEdit->setText(QStringLiteral("../evil.kdbx"));
    page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
    QVERIFY(msgWidget->property("text").toString().contains(QStringLiteral(".kdbx")));

    // Valid vault filename -> Test button succeeds against real sshd + keepasswm-server
    pathEdit->setText(QStringLiteral("UiTest.kdbx"));
    MessageBox::setNextAnswer(MessageBox::Yes);
    page.findChild<QPushButton*>(QStringLiteral("testSftpButton"))->click();
    MessageBox::setNextAnswer(MessageBox::NoButton);
    QTRY_VERIFY_WITH_TIMEOUT(msgWidget->property("text").toString().contains(QStringLiteral("The connection works")),
                             5000);

    page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
    QVERIFY(page.saveSettings());

    RemoteSettings reloaded(db);
    const auto* saved = reloaded.getRemoteParams(QStringLiteral("NewServer"));
    QVERIFY(saved && saved->usesKeepasswmServer());
    QCOMPARE(saved->sftpPath, QStringLiteral("UiTest.kdbx"));
    qDeleteAll(reloaded.getAllRemoteParams());
}

void TestSyncServerIntegration::testStallingTcpConnectDoesNotBusySpinAndAbortsPromptly()
{
    QTcpServer stallingServer;
    QVERIFY(stallingServer.listen(QHostAddress::LocalHost, 0));
    std::unique_ptr<QTcpSocket> acceptedSocket;
    connect(&stallingServer, &QTcpServer::newConnection, &stallingServer, [&] {
        // Accept TCP and intentionally withhold the SSH banner to simulate a stalling/tarpitting peer.
        acceptedSocket.reset(stallingServer.nextPendingConnection());
    });

    const QString localPath = m_dir.filePath(QStringLiteral("stall-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("Stall.kdbx"));
    QString keyErr;
    SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(db, params.sftpKeyEntry, &keyErr);
    QVERIFY2(key != nullptr, qPrintable(keyErr));

    std::atomic<bool> stopRequested{false};
    SshSessionBase::BackgroundConnectResult connectResult;
    qint64 workerCpuMs = 0;

    std::thread worker([&] {
        ssh_init();
        ssh_session session = ssh_new();
        Q_ASSERT(session);
        timespec cpuStart{};
        timespec cpuEnd{};
        ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpuStart);

        connectResult = SshSessionBase::connectAndAuthenticateBackground(session,
                                                                         QStringLiteral("127.0.0.1"),
                                                                         static_cast<int>(stallingServer.serverPort()),
                                                                         params.sftpUser.toUtf8(),
                                                                         std::move(key),
                                                                         stopRequested);

        ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpuEnd);
        const qint64 deltaNs =
            (static_cast<qint64>(cpuEnd.tv_sec - cpuStart.tv_sec) * 1000000000LL) + (cpuEnd.tv_nsec - cpuStart.tv_nsec);
        workerCpuMs = deltaNs / 1000000LL;
        ssh_disconnect(session);
        ssh_free(session);
    });

    // Wait for TCP accept, then let the non-blocking SSH handshake stall for 450 ms.
    QTRY_VERIFY_WITH_TIMEOUT(acceptedSocket != nullptr, 3000);
    QTest::qWait(450);

    QElapsedTimer abortTimer;
    abortTimer.start();
    stopRequested.store(true, std::memory_order_seq_cst);
    worker.join();
    const qint64 abortMs = abortTimer.elapsed();

    QVERIFY(connectResult.canceled);
    QVERIFY(!connectResult.ok);
    QVERIFY2(abortMs < 500, qPrintable(QStringLiteral("Abort took %1 ms").arg(abortMs)));
    // A busy-spin loop would consume ~450 ms of thread CPU time; proper poll-flag waiting uses only a few ms.
    QVERIFY2(workerCpuMs < 150,
             qPrintable(QStringLiteral("Worker consumed %1 ms CPU during 450 ms stall").arg(workerCpuMs)));
}

void TestSyncServerIntegration::testLockReturnsPromptlyDuringStalledDnsLookup()
{
    const QString localPath = m_dir.filePath(QStringLiteral("stall-dns-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("SecretEntry"));
    QVERIFY(db);
    RemoteParams params = addServerTarget(db, QStringLiteral("SlowDns.kdbx"));
    params.sftpHost = QStringLiteral("slow-resolver.example.invalid");
    params.sftpPort = 2222;
    {
        RemoteSettings settings(db);
        delete settings.getRemoteParams(params.name);
        settings.removeRemoteParams(params.name);
        settings.addRemoteParams(new RemoteParams(params));
        settings.saveSettings();
        qDeleteAll(settings.getAllRemoteParams());
    }
    QVERIFY(db->save());
    allowAutomaticSync(localPath, params.name);

    bool lookupStarted = false;
    QString lookupHost;
    int abortedLookupId = -1;
    SyncServerSubscriber::HostLookupCallback pendingCallback;
    const auto resetHook = qScopeGuard([this] {
        if (m_window && m_window->m_syncServerSubscriber) {
            m_window->m_syncServerSubscriber->setHostLookupHookForTest({}, {});
        }
    });
    m_window->m_syncServerSubscriber->setHostLookupHookForTest(
        [&](const QString& host, SyncServerSubscriber::HostLookupCallback onDone) {
            lookupStarted = true;
            lookupHost = host;
            pendingCallback = std::move(onDone);
            // Simulate a multi-second dead DNS resolver by leaving the lookup pending.
            return 42;
        },
        [&](int lookupId) { abortedLookupId = lookupId; });

    const quint64 connectAttemptsBefore = SyncServerSubscriber::connectAttemptCount();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(lookupStarted, 3000);
    QCOMPARE(lookupHost, QStringLiteral("slow-resolver.example.invalid"));
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Connecting);
    // While DNS is pending, no worker thread is spawned and no SSH private key is extracted yet.
    QCOMPARE(SyncServerSubscriber::connectAttemptCount(), connectAttemptsBefore);

    QElapsedTimer lockTimer;
    lockTimer.start();
    m_window->lock();
    const qint64 lockMs = lockTimer.elapsed();

    QVERIFY(!m_window->m_session.isUnlocked());
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Stopped);
    QCOMPARE(abortedLookupId, 42);
    QVERIFY2(lockMs < 500, qPrintable(QStringLiteral("lock() took %1 ms during stalled DNS").arg(lockMs)));

    // Even if the stalled resolver returns late after lock, the stale callback must be ignored safely.
    QVERIFY(pendingCallback != nullptr);
    pendingCallback({QHostAddress(QHostAddress::LocalHost)}, {});
    QApplication::processEvents();
    QVERIFY(!m_window->m_session.isUnlocked());
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Stopped);
    QCOMPARE(SyncServerSubscriber::connectAttemptCount(), connectAttemptsBefore);
}

void TestSyncServerIntegration::testLockReturnsPromptlyDuringStalledTcpAndSshHandshake()
{
    QTcpServer stallingServer;
    QVERIFY(stallingServer.listen(QHostAddress::LocalHost, 0));
    std::unique_ptr<QTcpSocket> acceptedSocket;
    connect(&stallingServer, &QTcpServer::newConnection, &stallingServer, [&] {
        // Accept TCP and withhold the SSH banner to keep the worker inside ssh_connect().
        acceptedSocket.reset(stallingServer.nextPendingConnection());
    });

    const QString localPath = m_dir.filePath(QStringLiteral("stall-handshake-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("SecretEntry"));
    QVERIFY(db);
    RemoteParams params = addServerTarget(db, QStringLiteral("StallHandshake.kdbx"));
    // Use "localhost" (not an IP literal) so this also exercises real QHostInfo -> SSH_OPTIONS_FD end-to-end.
    params.sftpHost = QStringLiteral("localhost");
    params.sftpPort = static_cast<int>(stallingServer.serverPort());
    {
        RemoteSettings settings(db);
        delete settings.getRemoteParams(params.name);
        settings.removeRemoteParams(params.name);
        settings.addRemoteParams(new RemoteParams(params));
        settings.saveSettings();
        qDeleteAll(settings.getAllRemoteParams());
    }
    QVERIFY(db->save());
    allowAutomaticSync(localPath, params.name);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(m_window->m_session.isUnlocked(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(acceptedSocket != nullptr, 5000);
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Connecting);

    QElapsedTimer lockTimer;
    lockTimer.start();
    m_window->lock();
    const qint64 lockMs = lockTimer.elapsed();

    QVERIFY(!m_window->m_session.isUnlocked());
    QCOMPARE(m_window->m_syncServerSubscriber->state(), SyncServerSubscriber::State::Stopped);
    QVERIFY2(lockMs < 500, qPrintable(QStringLiteral("lock() took %1 ms during stalled SSH handshake").arg(lockMs)));
}

void TestSyncServerIntegration::testPreResolvedSshOptionsFdVerifiesKnownHostsByHostname()
{
    if (!QFileInfo(QStringLiteral("/usr/sbin/sshd")).isExecutable()) {
        QSKIP("/usr/sbin/sshd is not available");
    }
    if (m_sshPort == 0) {
        QTcpServer portProbe;
        QVERIFY(portProbe.listen(QHostAddress::LocalHost));
        m_sshPort = portProbe.serverPort();
        portProbe.close();
    }

    OpenSSHKey hostKey;
    QVERIFY(OpenSSHKeyGen::generateEd25519(hostKey));
    {
        QFile keyFile(m_dir.filePath(QStringLiteral("ssh-host-key")));
        QVERIFY(keyFile.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QVERIFY(keyFile.write(hostKey.privateKey().toUtf8()) > 0);
        QVERIFY(keyFile.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
    }
    QVERIFY(requireServerAndStartSshd(/*regenerateHostKey=*/false, QStringLiteral("/bin/true")));

    // Write known_hosts entry for a non-existent hostname so libssh MUST NOT call getaddrinfo()
    // and MUST verify known_hosts using the original SSH_OPTIONS_HOST name rather than 127.0.0.1.
    const QString aliasHost = QStringLiteral("custom-alias.example.invalid");
    {
        QFile kh(m_dir.filePath(QStringLiteral("known-hosts")));
        QVERIFY(kh.open(QIODevice::WriteOnly | QIODevice::Truncate));
        const QString line = QStringLiteral("[%1]:%2 %3\n").arg(aliasHost).arg(m_sshPort).arg(hostKey.publicKey());
        QVERIFY(kh.write(line.toUtf8()) > 0);
    }

    const QString localPath = m_dir.filePath(QStringLiteral("fd-knownhosts-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Entry"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("Vault.kdbx"));

    const QList<QHostAddress> preResolved{QHostAddress(QHostAddress::LocalHost)};
    std::atomic<bool> stopRequested{false};

    // 1. Matching alias hostname succeeds end-to-end (SSH kex + known_hosts + pubkey auth) over SSH_OPTIONS_FD.
    {
        QString keyErr;
        SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(db, params.sftpKeyEntry, &keyErr);
        QVERIFY2(key != nullptr, qPrintable(keyErr));

        ssh_init();
        ssh_session session = ssh_new();
        QVERIFY(session != nullptr);
        const auto res = SshSessionBase::connectAndAuthenticateBackground(
            session, aliasHost, m_sshPort, params.sftpUser.toUtf8(), std::move(key), stopRequested, {}, preResolved);
        QVERIFY2(res.ok, qPrintable(res.errorMessage));
        QVERIFY(res.usedPreconnectedFd);
        const socket_t savedFd = ssh_get_fd(session);
        QVERIFY(savedFd != SSH_INVALID_SOCKET);
        SshSessionBase::closeBackgroundSession(session, res.usedPreconnectedFd);
        // Verify fd was cleanly closed (no leak).
        errno = 0;
        QCOMPARE(::fcntl(savedFd, F_GETFD), -1);
        QCOMPARE(errno, EBADF);
    }

    // 2. Different hostname over the same resolved 127.0.0.1 IP must fail known_hosts (NeedsConfirmation).
    {
        QString keyErr;
        SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(db, params.sftpKeyEntry, &keyErr);
        QVERIFY2(key != nullptr, qPrintable(keyErr));

        ssh_init();
        ssh_session session = ssh_new();
        QVERIFY(session != nullptr);
        const auto res =
            SshSessionBase::connectAndAuthenticateBackground(session,
                                                             QStringLiteral("unknown-alias.example.invalid"),
                                                             m_sshPort,
                                                             params.sftpUser.toUtf8(),
                                                             std::move(key),
                                                             stopRequested,
                                                             {},
                                                             preResolved);
        QVERIFY(!res.ok);
        QVERIFY(res.needsConfirmation);
        QVERIFY(res.usedPreconnectedFd);
        const socket_t savedFd = ssh_get_fd(session);
        QVERIFY(savedFd != SSH_INVALID_SOCKET);
        SshSessionBase::closeBackgroundSession(session, res.usedPreconnectedFd);
        errno = 0;
        QCOMPARE(::fcntl(savedFd, F_GETFD), -1);
        QCOMPARE(errno, EBADF);
    }
}

void TestSyncServerIntegration::testPreResolvedSshOptionsFdShutdownNoDoubleClose()
{
    // Regression test for SSH_OPTIONS_FD teardown: shutting down the pre-connected socket during a
    // stalled SSH handshake must close the fd exactly once (never leaking it and never double-closing
    // a reused fd number owned by another thread).
    QTcpServer stallingServer;
    QVERIFY(stallingServer.listen(QHostAddress::LocalHost, 0));
    const int port = stallingServer.serverPort();
    QList<QTcpSocket*> accepted;
    connect(&stallingServer, &QTcpServer::newConnection, &stallingServer, [&stallingServer, &accepted] {
        while (QTcpSocket* sock = stallingServer.nextPendingConnection()) {
            accepted.append(sock);
        }
    });
    const auto cleanupAccepted = qScopeGuard([&accepted] { qDeleteAll(accepted); });

    const QString localPath = m_dir.filePath(QStringLiteral("fd-shutdown-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Entry"));
    QVERIFY(db);
    const RemoteParams params = addServerTarget(db, QStringLiteral("Vault.kdbx"));

    QString keyErr;
    SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(db, params.sftpKeyEntry, &keyErr);
    QVERIFY2(key != nullptr, qPrintable(keyErr));

    ssh_init();
    ssh_session session = ssh_new();
    QVERIFY(session != nullptr);

    std::atomic<bool> stopRequested{false};
    std::atomic<socket_t> activeFd{SSH_INVALID_SOCKET};
    const QList<QHostAddress> preResolved{QHostAddress(QHostAddress::LocalHost)};

    SshSessionBase::BackgroundConnectResult connectRes;
    std::thread worker([&] {
        connectRes = SshSessionBase::connectAndAuthenticateBackground(
            session,
            QStringLiteral("stalling.example.invalid"),
            port,
            params.sftpUser.toUtf8(),
            std::move(key),
            stopRequested,
            [&activeFd](socket_t fd) { activeFd.store(fd, std::memory_order_seq_cst); },
            preResolved);
    });

    QTRY_VERIFY_WITH_TIMEOUT(activeFd.load(std::memory_order_seq_cst) != SSH_INVALID_SOCKET, 5000);
    // Let ssh_connect() flush its client banner and enter the stalled handshake poll state.
    QTest::qWait(80);

    const socket_t trackedFd = activeFd.load(std::memory_order_seq_cst);
    QVERIFY(trackedFd != SSH_INVALID_SOCKET);
    stopRequested.store(true, std::memory_order_seq_cst);
    SshSessionBase::shutDownSocket(trackedFd);
    worker.join();

    QVERIFY(connectRes.canceled);
    QVERIFY(connectRes.usedPreconnectedFd);

    const bool libsshAlreadyClosedFd = (ssh_get_fd(session) == SSH_INVALID_SOCKET);
    if (libsshAlreadyClosedFd) {
        // Place a live sentinel fd at the exact same descriptor slot to catch any double-close.
        const int devNullFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        QVERIFY(devNullFd >= 0);
        const int sentinelFd = (devNullFd == trackedFd) ? devNullFd : ::dup2(devNullFd, trackedFd);
        if (devNullFd != trackedFd) {
            ::close(devNullFd);
        }
        QCOMPARE(sentinelFd, trackedFd);
        const auto closeSentinel = qScopeGuard([sentinelFd] { ::close(sentinelFd); });

        SshSessionBase::closeBackgroundSession(session, connectRes.usedPreconnectedFd);
        // Sentinel fd must still be open (proving closeBackgroundSession did not double-close it).
        QVERIFY(::fcntl(sentinelFd, F_GETFD) != -1);
    } else {
        // libssh still owns trackedFd; closeBackgroundSession() must close it exactly once via ssh_free().
        QCOMPARE(ssh_get_fd(session), trackedFd);
        SshSessionBase::closeBackgroundSession(session, connectRes.usedPreconnectedFd);
        errno = 0;
        QCOMPARE(::fcntl(trackedFd, F_GETFD), -1);
        QCOMPARE(errno, EBADF);
    }
}

void TestSyncServerIntegration::testSshSessionBaseOpenCancelDuringStalledHandshake()
{
    QTcpServer stallingServer;
    QVERIFY(stallingServer.listen(QHostAddress::LocalHost, 0));
    const quint16 port = stallingServer.serverPort();
    QList<QTcpSocket*> accepted;
    connect(&stallingServer, &QTcpServer::newConnection, this, [&] {
        while (auto* sock = stallingServer.nextPendingConnection()) {
            accepted.append(sock);
        }
    });
    const auto cleanupAccepted = qScopeGuard([&accepted] { qDeleteAll(accepted); });

    const QString localPath = m_dir.filePath(QStringLiteral("ssh-open-cancel-local.kdbx"));
    auto db = createVault(localPath, QStringLiteral("Entry"));
    QVERIFY(db);
    RemoteParams params = addServerTarget(db, QStringLiteral("Vault.kdbx"));
    params.sftpHost = QStringLiteral("127.0.0.1");
    params.sftpPort = port;

    std::atomic<bool> sessionValid{true};
    QTimer invalidateTimer;
    invalidateTimer.setSingleShot(true);
    connect(&invalidateTimer, &QTimer::timeout, this, [&] { sessionValid.store(false, std::memory_order_release); });
    invalidateTimer.start(150);

    SshSessionBase ssh(params);
    QString err;
    QElapsedTimer elapsed;
    elapsed.start();
    const bool opened =
        ssh.open(nullptr, db, &err, [&sessionValid] { return sessionValid.load(std::memory_order_acquire); }, false);

    QVERIFY(!opened);
    QVERIFY2(elapsed.elapsed() < 3000, qPrintable(QString::number(elapsed.elapsed())));
    QVERIFY(err.contains(QStringLiteral("canceled"), Qt::CaseInsensitive));
    QVERIFY(!ssh.isServerUnreachable());
}

#include "TestSyncServerIntegration.moc"
