/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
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

#include "TestSSHAgent.h"
#include "config-keepassx-tests.h"
#include "core/Config.h"
#include "crypto/Crypto.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/ManagedSSHAgent.h"
#include "sshagent/OpenSSHKeyGen.h"
#include "sshagent/SSHAgent.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QLocalSocket>
#include <QProcessEnvironment>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTest>
#include <cstdio>

#ifndef Q_OS_WIN
#include <cerrno>
#include <csignal>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

    const QString helperSock = qEnvironmentVariable("KPXC_TEST_MANAGED_SSH_HELPER").trimmed();
    if (!helperSock.isEmpty()) {
        ManagedSSHAgent helperAgent;
        if (!helperAgent.start(helperSock)) {
            std::fprintf(stderr, "Helper ManagedSSHAgent::start failed: %s\n", qPrintable(helperAgent.errorString()));
            return 2;
        }
        std::printf("%lld\n", static_cast<long long>(helperAgent.processId()));
        std::fflush(stdout);
        return app.exec();
    }

    TestSSHAgent tc;
    return QTest::qExec(&tc, argc, argv);
}

void TestSSHAgent::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());

    // Create temporary config file
    Config::createConfigFromFile(TemporaryFile::createTempConfigFile(), {});

    // default config must not enable agent
    SSHAgent agent;
    QVERIFY(!agent.isEnabled());

    m_agentSocketFile.reset(new TemporaryFile(this));

    m_agentSocketFileName = m_agentSocketFile->fileName();
    QVERIFY(!m_agentSocketFileName.isEmpty());

    QStringList arguments;
    arguments << "-D" << "-a" << m_agentSocketFileName;

    QElapsedTimer timer;
    timer.start();

    qDebug() << "ssh-agent starting with arguments" << arguments;
    m_agentProcess.setProcessChannelMode(QProcess::ForwardedChannels);
    m_agentProcess.start("ssh-agent", arguments);
    m_agentProcess.closeWriteChannel();

    if (!m_agentProcess.waitForStarted()) {
        QSKIP("ssh-agent could not be started");
    }

    qDebug() << "ssh-agent started as pid" << m_agentProcess.processId();

    // we need to wait for the agent to open the socket before going into real tests
    QFileInfo socketFileInfo(m_agentSocketFileName);
    while (!timer.hasExpired(2000)) {
        if (socketFileInfo.exists()) {
            break;
        }
        QTest::qWait(10);
    }

    QVERIFY(socketFileInfo.exists());
    qDebug() << "ssh-agent initialized in" << timer.elapsed() << "ms";

    // initialize test key
    const QString keyString = QString("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                                      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                                      "QyNTUxOQAAACDdlO5F2kF2WzedrBAHBi9wBHeISzXZ0IuIqrp0EzeazAAAAKjgCfj94An4\n"
                                      "/QAAAAtzc2gtZWQyNTUxOQAAACDdlO5F2kF2WzedrBAHBi9wBHeISzXZ0IuIqrp0EzeazA\n"
                                      "AAAEBe1iilZFho8ZGAliiSj5URvFtGrgvmnEKdiLZow5hOR92U7kXaQXZbN52sEAcGL3AE\n"
                                      "d4hLNdnQi4iqunQTN5rMAAAAH29wZW5zc2hrZXktdGVzdC1wYXJzZUBrZWVwYXNzeGMBAg\n"
                                      "MEBQY=\n"
                                      "-----END OPENSSH PRIVATE KEY-----\n");

    const QByteArray keyData = keyString.toLatin1();

    QVERIFY(m_key.parsePKCS1PEM(keyData));
}

void TestSSHAgent::init()
{
    // Reset the config state
    SSHAgent agent;
    agent.setEnabled(false);
#ifndef Q_OS_WIN
    agent.setUseManagedAgent(false);
#endif
    QString empty;
    agent.setAuthSockOverride(empty);
}

void TestSSHAgent::testConfiguration()
{
    SSHAgent agent;
    agent.setEnabled(true);
    QVERIFY(agent.isEnabled());

    // this will either be an empty string or the real ssh-agent socket path, doesn't matter
    QString defaultSocketPath = agent.socketPath(false);

    // overridden path must match default before setting an override
    QCOMPARE(agent.socketPath(true), defaultSocketPath);

    agent.setAuthSockOverride(m_agentSocketFileName);

    // overridden path must match what we set
    QCOMPARE(agent.socketPath(true), m_agentSocketFileName);

    // non-overridden path must match the default
    QCOMPARE(agent.socketPath(false), defaultSocketPath);
}

void TestSSHAgent::testIdentity()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    KeeAgentSettings settings;
    bool keyInAgent;

    // test adding a key works
    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && keyInAgent);

    // test non-conflicting key ownership doesn't throw an error
    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));

    // test conflicting key ownership throws an error
    QUuid secondUuid("{11111111-1111-1111-1111-111111111111}");
    QVERIFY(!agent.addIdentity(m_key, settings, secondUuid));

    // test removing a key works
    QVERIFY(agent.removeIdentity(m_key));
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testRemoveOnClose()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    KeeAgentSettings settings;
    bool keyInAgent;

    settings.setRemoveAtDatabaseClose(true);
    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && keyInAgent);
    agent.setEnabled(false);
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testLifetimeConstraint()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    KeeAgentSettings settings;
    bool keyInAgent;

    settings.setUseLifetimeConstraintWhenAdding(true);
    settings.setLifetimeConstraintDuration(2); // two seconds

    // identity should be in agent immediately after adding
    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && keyInAgent);

    QElapsedTimer timer;
    timer.start();

    // wait for the identity to time out
    while (!timer.hasExpired(5000)) {
        QVERIFY(agent.checkIdentity(m_key, keyInAgent));

        if (!keyInAgent) {
            break;
        }

        QTest::qWait(100);
    }

    QVERIFY(!keyInAgent);
}

void TestSSHAgent::testConfirmConstraint()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    KeeAgentSettings settings;
    bool keyInAgent;

    settings.setUseConfirmConstraintWhenAdding(true);

    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));

    // we can't test confirmation itself is working but we can test the agent accepts the key
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && keyInAgent);

    QVERIFY(agent.removeIdentity(m_key));
    QVERIFY(agent.checkIdentity(m_key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testToOpenSSHKey()
{
    KeeAgentSettings settings;
    settings.setSelectedType("file");
    settings.setFileName(QString("%1/id_rsa-encrypted-asn1").arg(QString(KEEPASSX_TEST_DATA_DIR)));

    OpenSSHKey key;
    settings.toOpenSSHKey("username", "correctpassphrase", QString(), nullptr, key, false);

    QVERIFY(!key.publicKey().isEmpty());
}

void TestSSHAgent::testKeyGenRSA()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    OpenSSHKey key;
    KeeAgentSettings settings;
    bool keyInAgent;

    QVERIFY(OpenSSHKeyGen::generateRSA(key, 2048));

    QVERIFY(agent.addIdentity(key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && keyInAgent);
    QVERIFY(agent.removeIdentity(key));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testKeyGenECDSA()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    OpenSSHKey key;
    KeeAgentSettings settings;
    bool keyInAgent;

    QVERIFY(OpenSSHKeyGen::generateECDSA(key, 256));

    QVERIFY(agent.addIdentity(key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && keyInAgent);
    QVERIFY(agent.removeIdentity(key));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testKeyGenEd25519()
{
    SSHAgent agent;
    agent.setEnabled(true);
    agent.setAuthSockOverride(m_agentSocketFileName);

    QVERIFY(agent.isAgentRunning());

    OpenSSHKey key;
    KeeAgentSettings settings;
    bool keyInAgent;

    QVERIFY(OpenSSHKeyGen::generateEd25519(key));

    QVERIFY(agent.addIdentity(key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && keyInAgent);
    QVERIFY(agent.removeIdentity(key));
    QVERIFY(agent.checkIdentity(key, keyInAgent) && !keyInAgent);
}

void TestSSHAgent::testManagedAgentLifecycle()
{
#ifndef Q_OS_WIN
    if (ManagedSSHAgent::findSshAgentBinary().isEmpty()) {
        QSKIP("ssh-agent binary not available");
    }

    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    QVERIFY(QFile::setPermissions(tempDir.path(),
                                  QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

    const bool hadXdg = qEnvironmentVariableIsSet("XDG_RUNTIME_DIR");
    const QByteArray oldXdg = qgetenv("XDG_RUNTIME_DIR");
    qputenv("XDG_RUNTIME_DIR", QFile::encodeName(tempDir.path()));
    const auto restoreEnv = qScopeGuard([&] {
        if (hadXdg) {
            qputenv("XDG_RUNTIME_DIR", oldXdg);
        } else {
            qunsetenv("XDG_RUNTIME_DIR");
        }
    });

    const QVariant oldAppId = qApp->property("KPXC_QUALIFIED_APPNAME");
    qApp->setProperty("KPXC_QUALIFIED_APPNAME", QStringLiteral("io.github.wmdanor.KeePassWM"));
    const auto restoreAppId = qScopeGuard([oldAppId] { qApp->setProperty("KPXC_QUALIFIED_APPNAME", oldAppId); });
    QCOMPARE(ManagedSSHAgent::socketFileNameForCurrentApp(), QStringLiteral("keepasswm-ssh-agent.sock"));

    SSHAgent agent;
    const auto cleanupAgent = qScopeGuard([&agent] {
        agent.setEnabled(false);
        agent.setUseManagedAgent(false);
    });

    agent.setUseManagedAgent(true);
    agent.setEnabled(true);

    QVERIFY(agent.isManagedAgentRunning());
    QVERIFY(agent.isAgentRunning());
    QVERIFY(agent.socketPath(true).startsWith(tempDir.path() + QLatin1Char('/')));
    QCOMPARE(agent.managedIdentityAgentConfigValue(),
             QStringLiteral("${XDG_RUNTIME_DIR}/%1").arg(ManagedSSHAgent::socketFileNameForCurrentApp()));

    KeeAgentSettings settings;
    bool loaded = false;
    QVERIFY(agent.addIdentity(m_key, settings, m_uuid));
    QVERIFY(agent.checkIdentity(m_key, loaded) && loaded);

    QList<QSharedPointer<OpenSSHKey>> listed;
    QVERIFY(agent.listIdentities(listed));
    QCOMPARE(listed.size(), 1);

    QVERIFY(agent.removeIdentity(m_key));
    QVERIFY(agent.checkIdentity(m_key, loaded) && !loaded);

    const QString sockPath = agent.socketPath(true);
    agent.setEnabled(false);
    QVERIFY(!agent.isManagedAgentRunning());
    QVERIFY(!QFileInfo::exists(sockPath));
#else
    QSKIP("Managed OpenSSH ssh-agent is POSIX-only");
#endif
}

void TestSSHAgent::testManagedAgentSecurityAndStaleSocket()
{
#ifndef Q_OS_WIN
    if (ManagedSSHAgent::findSshAgentBinary().isEmpty()) {
        QSKIP("ssh-agent binary not available");
    }

    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    QVERIFY(QFile::setPermissions(tempDir.path(),
                                  QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

    // 1. Refuse to overwrite a regular file
    const QString regularPath = tempDir.filePath(QStringLiteral("regular.sock"));
    {
        QFile f(regularPath);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("keep");
    }
    ManagedSSHAgent agent;
    QVERIFY(!agent.start(regularPath));
    QVERIFY(QFileInfo::exists(regularPath));
    {
        QFile f(regularPath);
        QVERIFY(f.open(QIODevice::ReadOnly));
        QCOMPARE(f.readAll(), QByteArray("keep"));
    }

    // 2. Refuse to follow or remove a symlink
    const QString symlinkPath = tempDir.filePath(QStringLiteral("sym.sock"));
    QVERIFY(QFile::link(regularPath, symlinkPath));
    QVERIFY(!agent.start(symlinkPath));
    QVERIFY(QFileInfo(symlinkPath).isSymLink());

    // 3. Refuse to clobber a socket already owned by a live agent
    const QString liveSock = tempDir.filePath(QStringLiteral("live.sock"));
    ManagedSSHAgent liveAgent;
    QVERIFY2(liveAgent.start(liveSock), qPrintable(liveAgent.errorString()));
    QVERIFY(!agent.start(liveSock));
    QVERIFY(agent.errorString().contains(QLatin1String("already listening"), Qt::CaseInsensitive));
    QVERIFY(liveAgent.isRunning());
    liveAgent.stop();

    // 4. Refuse an insecure group/world-readable parent directory
    const QString openDir = tempDir.filePath(QStringLiteral("open-dir"));
    QVERIFY(QDir().mkdir(openDir));
    QVERIFY(QFile::setPermissions(openDir,
                                  QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner
                                      | QFileDevice::ReadGroup | QFileDevice::ExeGroup));
    QVERIFY(!agent.start(openDir + QStringLiteral("/agent.sock")));

    // 5. Recover cleanly from a genuinely stale ECONNREFUSED Unix domain socket
    const QString staleSock = tempDir.filePath(QStringLiteral("stale.sock"));
    const QByteArray staleBytes = QFile::encodeName(staleSock);
    QVERIFY(staleBytes.size() < static_cast<qsizetype>(sizeof(sockaddr_un::sun_path)));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, staleBytes.constData(), static_cast<size_t>(staleBytes.size()) + 1);
    const int rawFd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    QVERIFY(rawFd >= 0);
    QCOMPARE(::bind(rawFd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);
    ::close(rawFd);

    QVERIFY2(agent.start(staleSock), qPrintable(agent.errorString()));
    QVERIFY(agent.isRunning());
    agent.stop();
    QVERIFY(!agent.isRunning());
    QVERIFY(!QFileInfo::exists(staleSock));
#else
    QSKIP("Managed OpenSSH ssh-agent is POSIX-only");
#endif
}

void TestSSHAgent::testManagedAgentDiesOnParentSigkill()
{
#ifdef Q_OS_LINUX
    if (ManagedSSHAgent::findSshAgentBinary().isEmpty()) {
        QSKIP("ssh-agent binary not available");
    }

    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    QVERIFY(QFile::setPermissions(tempDir.path(),
                                  QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

    QString sockPath = tempDir.filePath(QStringLiteral("killed.sock"));
    QVERIFY(QFile::encodeName(sockPath).size() <= 99);

    QProcess helper;
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("KPXC_TEST_MANAGED_SSH_HELPER"), sockPath);
    helper.setProcessEnvironment(env);
    helper.start(QCoreApplication::applicationFilePath(), QStringList());
    QVERIFY(helper.waitForStarted(5000));

    QByteArray outBuf;
    QTRY_VERIFY_WITH_TIMEOUT(([&] {
                                 outBuf.append(helper.readAllStandardOutput());
                                 return outBuf.contains('\n') || helper.state() == QProcess::NotRunning;
                             }()),
                             5000);
    QCOMPARE(helper.state(), QProcess::Running);

    bool ok = false;
    const qint64 agentPid = QString::fromLocal8Bit(outBuf).trimmed().toLongLong(&ok);
    QVERIFY2(ok && agentPid > 0, qPrintable(QString::fromLocal8Bit(helper.readAllStandardError())));

    // Load an identity into the helper-owned managed agent
    SSHAgent client;
    client.setEnabled(true);
    client.setAuthSockOverride(sockPath);
    KeeAgentSettings settings;
    bool loaded = false;
    QVERIFY(client.addIdentity(m_key, settings, m_uuid));
    QVERIFY(client.checkIdentity(m_key, loaded) && loaded);

    const qint64 helperPid = helper.processId();
    QVERIFY(helperPid > 0);
    QCOMPARE(::kill(static_cast<pid_t>(helperPid), SIGKILL), 0);
    QVERIFY(helper.waitForFinished(5000));

    // Kernel PR_SET_PDEATHSIG immediately terminates ssh-agent when helper is SIGKILLed
    QTRY_VERIFY_WITH_TIMEOUT(::kill(static_cast<pid_t>(agentPid), 0) == -1 && errno == ESRCH, 2000);

    QLocalSocket probe;
    probe.connectToServer(sockPath);
    QVERIFY(!probe.waitForConnected(200));
#else
    QSKIP("Parent SIGKILL PDEATHSIG verification requires Linux");
#endif
}

void TestSSHAgent::cleanupTestCase()
{
    if (m_agentProcess.state() != QProcess::NotRunning) {
        qDebug() << "Killing ssh-agent pid" << m_agentProcess.processId();
        m_agentProcess.terminate();
        m_agentProcess.waitForFinished();
    }
}
