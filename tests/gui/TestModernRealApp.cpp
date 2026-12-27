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

#include "config-keepassx-tests.h"
#include "config-keepassx.h"

#ifdef KPXC_FEATURE_BROWSER
#include "browser/BrowserMessageBuilder.h"
#include "browser/BrowserShared.h"
#include <botan/sodium.h>
#endif

#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Totp.h"
#include "crypto/Crypto.h"
#include "crypto/kdf/Argon2Kdf.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>
#include <QtEndian>

#include <functional>

namespace
{
    constexpr int DEFAULT_TIMEOUT_MS = 15000;
    constexpr int POLL_INTERVAL_MS = 60;

    // 100% synthetic made-up test credentials (public repository; never real secrets).
    const QString MASTER_PASSWORD = QStringLiteral("MadeUp-Master-Pass-2026!");
    const QString WRONG_PASSWORD = QStringLiteral("Wrong-MadeUp-Pass-0000");
    const QString RFC6238_TEST_TOTP_SECRET = QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    struct CommandResult
    {
        bool started = false;
        bool finished = false;
        int exitCode = -1;
        QString stdOut;
        QString stdErr;
    };

    CommandResult runCommand(const QString& program,
                             const QStringList& args,
                             const QProcessEnvironment& env = QProcessEnvironment::systemEnvironment(),
                             const QByteArray& stdIn = {},
                             int timeoutMs = 10000)
    {
        QProcess proc;
        proc.setProcessEnvironment(env);
        proc.start(program, args);
        CommandResult res;
        if (!proc.waitForStarted(5000)) {
            res.stdErr = proc.errorString();
            return res;
        }
        res.started = true;
        if (!stdIn.isEmpty()) {
            proc.write(stdIn);
        }
        proc.closeWriteChannel();
        res.finished = proc.waitForFinished(timeoutMs);
        if (!res.finished) {
            proc.kill();
            proc.waitForFinished(3000);
        }
        res.exitCode = proc.exitCode();
        res.stdOut = QString::fromUtf8(proc.readAllStandardOutput());
        res.stdErr = QString::fromUtf8(proc.readAllStandardError());
        return res;
    }

    bool waitUntil(const std::function<bool()>& condition, int timeoutMs = DEFAULT_TIMEOUT_MS)
    {
        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < timeoutMs) {
            if (condition()) {
                return true;
            }
            QTest::qWait(POLL_INTERVAL_MS);
        }
        return condition();
    }

    struct SyntheticEntrySpec
    {
        QString title;
        QString username;
        QString password;
        QString url;
        QString totpSecret;
    };

    bool createSyntheticVault(const QString& path,
                              const QString& masterPassword,
                              const QList<SyntheticEntrySpec>& entries,
                              const QString& browserClientId = {},
                              const QString& browserClientPublicKey = {},
                              QString* errorOut = nullptr)
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(masterPassword));

        Database db;
        auto kdf = QSharedPointer<Argon2Kdf>::create(Argon2Kdf::Type::Argon2id);
        kdf->setRounds(1);
        kdf->setMemory(1024);
        kdf->setParallelism(1);
        db.setKdf(kdf);
        if (!db.setKey(key)) {
            if (errorOut) {
                *errorOut = QStringLiteral("Failed to set synthetic master key");
            }
            return false;
        }
        db.rootGroup()->setName(QStringLiteral("Synthetic E2E Vault"));

        for (const auto& spec : entries) {
            auto* entry = new Entry();
            entry->setUuid(QUuid::createUuid());
            entry->setTitle(spec.title);
            entry->setUsername(spec.username);
            entry->setPassword(spec.password);
            entry->setUrl(spec.url);
            if (!spec.totpSecret.isEmpty()) {
                entry->setTotp(Totp::createSettings(spec.totpSecret));
            }
            entry->setGroup(db.rootGroup());
        }

        if (!browserClientId.isEmpty() && !browserClientPublicKey.isEmpty()) {
            db.metadata()->customData()->set(
                CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, browserClientId), browserClientPublicKey);
        }

        QString saveError;
        if (!db.saveAs(path, Database::Atomic, {}, &saveError)) {
            if (errorOut) {
                *errorOut = saveError;
            }
            return false;
        }
        return true;
    }

    struct IsolatedProfile
    {
        // Keep the root path short under /tmp so XDG_RUNTIME_DIR Unix sockets never hit sun_path limits.
        QTemporaryDir root{QStringLiteral("/tmp/kx_e2e_XXXXXX")};
        QString homeDir;
        QString configDir;
        QString runtimeDir;
        QString tmpDir;
        QString configFile;
        QString localConfigFile;
        QString appId;

        bool init(const QString& tag, const QString& iniContent)
        {
            if (!root.isValid()) {
                return false;
            }
            homeDir = root.filePath(QStringLiteral("h"));
            configDir = root.filePath(QStringLiteral("c"));
            runtimeDir = root.filePath(QStringLiteral("r"));
            tmpDir = root.filePath(QStringLiteral("t"));
            for (const auto& d : {homeDir, configDir, runtimeDir, tmpDir}) {
                if (!QDir().mkpath(d)) {
                    return false;
                }
            }
            QFile::setPermissions(runtimeDir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

            configFile = root.filePath(QStringLiteral("keepassxc.ini"));
            localConfigFile = root.filePath(QStringLiteral("keepassxc-local.ini"));
            {
                QFile cfg(configFile);
                if (!cfg.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                    return false;
                }
                cfg.write(iniContent.toUtf8());
            }
            {
                QFile lcfg(localConfigFile);
                if (!lcfg.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                    return false;
                }
            }
            appId = QStringLiteral("io.github.wmdanor.KeePassWM.E2E.%1").arg(tag);
            return true;
        }

        QProcessEnvironment buildEnv(const QString& guiOverride = {}) const
        {
            auto env = QProcessEnvironment::systemEnvironment();
            env.remove(QStringLiteral("KEEPASSXC_GUI"));
            env.remove(QStringLiteral("KEEPASSXC_APP_ID"));
            env.insert(QStringLiteral("HOME"), homeDir);
            env.insert(QStringLiteral("XDG_CONFIG_HOME"), configDir);
            env.insert(QStringLiteral("XDG_RUNTIME_DIR"), runtimeDir);
            env.insert(QStringLiteral("TMPDIR"), tmpDir);
            env.insert(QStringLiteral("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK"), QStringLiteral("1"));
            if (!guiOverride.isEmpty()) {
                env.insert(QStringLiteral("KEEPASSXC_GUI"), guiOverride);
            }
            return env;
        }

        QStringList baseArgs() const
        {
            return {QStringLiteral("--config"),
                    configFile,
                    QStringLiteral("--localconfig"),
                    localConfigFile,
                    QStringLiteral("--app-id"),
                    appId};
        }
    };

    struct WindowInfo
    {
        QString id;
        QString title;
    };

    WindowInfo findVisibleWindow(qint64 pid, const QString& titleContains = {})
    {
        const auto search = runCommand(
            QStringLiteral("xdotool"),
            {QStringLiteral("search"), QStringLiteral("--pid"), QString::number(pid), QStringLiteral("--onlyvisible")});
        if (!search.finished || search.exitCode != 0) {
            return {};
        }
        const auto lines = search.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const auto& rawWid : lines) {
            const auto wid = rawWid.trimmed();
            if (wid.isEmpty()) {
                continue;
            }
            const auto nameRes = runCommand(QStringLiteral("xdotool"), {QStringLiteral("getwindowname"), wid});
            const auto title = nameRes.stdOut.trimmed();
            if (titleContains.isEmpty() || title.contains(titleContains, Qt::CaseInsensitive)) {
                return {wid, title};
            }
        }
        return {};
    }

    WindowInfo waitForVisibleWindow(qint64 pid, const QString& titleContains = {}, int timeoutMs = DEFAULT_TIMEOUT_MS)
    {
        WindowInfo found;
        waitUntil(
            [&] {
                found = findVisibleWindow(pid, titleContains);
                return !found.id.isEmpty();
            },
            timeoutMs);
        return found;
    }

    bool focusWindow(const QString& wid)
    {
        runCommand(QStringLiteral("xdotool"), {QStringLiteral("windowraise"), wid});
        const auto res =
            runCommand(QStringLiteral("xdotool"), {QStringLiteral("windowfocus"), QStringLiteral("--sync"), wid});
        QTest::qWait(80);
        return res.finished && res.exitCode == 0;
    }

    bool sendKey(const QString& keyCombo)
    {
        const auto res = runCommand(QStringLiteral("xdotool"),
                                    {QStringLiteral("key"), QStringLiteral("--clearmodifiers"), keyCombo});
        QTest::qWait(60);
        return res.finished && res.exitCode == 0;
    }

    bool typeText(const QString& text)
    {
        const auto res = runCommand(QStringLiteral("xdotool"),
                                    {QStringLiteral("type"),
                                     QStringLiteral("--clearmodifiers"),
                                     QStringLiteral("--delay"),
                                     QStringLiteral("12"),
                                     QStringLiteral("--"),
                                     text});
        QTest::qWait(80);
        return res.finished && res.exitCode == 0;
    }

    bool clickWindowPoint(const QString& wid, int x, int y)
    {
        const auto res = runCommand(QStringLiteral("xdotool"),
                                    {QStringLiteral("mousemove"),
                                     QStringLiteral("--window"),
                                     wid,
                                     QStringLiteral("--sync"),
                                     QString::number(x),
                                     QString::number(y),
                                     QStringLiteral("click"),
                                     QStringLiteral("1")});
        QTest::qWait(80);
        return res.finished && res.exitCode == 0;
    }

    QString readClipboard()
    {
        const auto res = runCommand(QStringLiteral("xclip"),
                                    {QStringLiteral("-o"), QStringLiteral("-selection"), QStringLiteral("clipboard")},
                                    QProcessEnvironment::systemEnvironment(),
                                    {},
                                    3000);
        if (!res.finished || res.exitCode != 0) {
            return {};
        }
        return res.stdOut;
    }

    bool waitForClipboardEquals(const QString& expected, int timeoutMs = 8000)
    {
        return waitUntil([&] { return readClipboard() == expected; }, timeoutMs);
    }

    bool waitForClipboardEmpty(int timeoutMs = 8000)
    {
        return waitUntil([&] { return readClipboard().isEmpty(); }, timeoutMs);
    }

    bool terminateCleanly(QProcess& proc, QString* diagnosticsOut = nullptr)
    {
        if (proc.state() == QProcess::NotRunning) {
            return proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0;
        }
        proc.terminate();
        if (!proc.waitForFinished(10000)) {
            proc.kill();
            proc.waitForFinished(3000);
            if (diagnosticsOut) {
                *diagnosticsOut = QStringLiteral("Timed out waiting for clean SIGTERM exit. stderr:\n%1")
                                      .arg(QString::fromUtf8(proc.readAllStandardError()));
            }
            return false;
        }
        if (proc.exitStatus() != QProcess::NormalExit || proc.exitCode() != 0) {
            if (diagnosticsOut) {
                *diagnosticsOut = QStringLiteral("Unexpected exit status=%1 code=%2 stderr:\n%3")
                                      .arg(proc.exitStatus())
                                      .arg(proc.exitCode())
                                      .arg(QString::fromUtf8(proc.readAllStandardError()));
            }
            return false;
        }
        return true;
    }

#ifdef KPXC_FEATURE_BROWSER
    bool writeNativeMessage(QProcess& proxy, const QJsonObject& obj)
    {
        const QByteArray payload = QJsonDocument(obj).toJson(QJsonDocument::Compact);
        const quint32 len = qToLittleEndian(static_cast<quint32>(payload.size()));
        if (proxy.write(reinterpret_cast<const char*>(&len), sizeof(len)) != sizeof(len)) {
            return false;
        }
        if (proxy.write(payload) != payload.size()) {
            return false;
        }
        return proxy.waitForBytesWritten(5000);
    }

    bool readNativeMessage(QProcess& proxy, QJsonObject& outObj, int timeoutMs = 10000)
    {
        QByteArray header;
        QElapsedTimer timer;
        timer.start();
        while (header.size() < static_cast<int>(sizeof(quint32)) && timer.elapsed() < timeoutMs) {
            if (proxy.bytesAvailable() == 0) {
                proxy.waitForReadyRead(qMax(50, timeoutMs - static_cast<int>(timer.elapsed())));
            }
            header.append(proxy.read(static_cast<int>(sizeof(quint32)) - header.size()));
        }
        if (header.size() != static_cast<int>(sizeof(quint32))) {
            return false;
        }
        quint32 rawLen = 0;
        memcpy(&rawLen, header.constData(), sizeof(quint32));
        const quint32 payloadLen = qFromLittleEndian(rawLen);
        if (payloadLen == 0 || payloadLen > 1024 * 1024) {
            return false;
        }
        QByteArray payload;
        while (payload.size() < static_cast<int>(payloadLen) && timer.elapsed() < timeoutMs) {
            if (proxy.bytesAvailable() == 0) {
                proxy.waitForReadyRead(qMax(50, timeoutMs - static_cast<int>(timer.elapsed())));
            }
            payload.append(proxy.read(static_cast<int>(payloadLen) - payload.size()));
        }
        if (payload.size() != static_cast<int>(payloadLen)) {
            return false;
        }
        QJsonParseError parseError;
        const auto doc = QJsonDocument::fromJson(payload, &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            return false;
        }
        outObj = doc.object();
        return true;
    }

    QByteArray makeRandomNonceBytes()
    {
        QByteArray nonce(static_cast<int>(Botan::Sodium::crypto_box_noncebytes()), '\0');
        Botan::Sodium::randombytes_buf(nonce.data(), static_cast<size_t>(nonce.size()));
        return nonce;
    }

    bool sendEncryptedRequest(QProcess& proxy,
                              const QJsonObject& plainRequest,
                              const QString& clientId,
                              const QString& serverPublicKey,
                              const QString& clientSecretKey,
                              QJsonObject& plainResponseOut,
                              QJsonObject* rawResponseOut = nullptr)
    {
        const QString nonce = QString::fromLatin1(makeRandomNonceBytes().toBase64());
        const QString encrypted =
            browserMessageBuilder()->encryptMessage(plainRequest, nonce, serverPublicKey, clientSecretKey);
        if (encrypted.isEmpty()) {
            return false;
        }
        QJsonObject envelope;
        envelope.insert(QStringLiteral("action"), plainRequest.value(QStringLiteral("action")));
        envelope.insert(QStringLiteral("message"), encrypted);
        envelope.insert(QStringLiteral("nonce"), nonce);
        envelope.insert(QStringLiteral("clientID"), clientId);
        if (!writeNativeMessage(proxy, envelope)) {
            return false;
        }
        const QString expectedAction = plainRequest.value(QStringLiteral("action")).toString();
        QJsonObject rawResponse;
        QElapsedTimer respTimer;
        respTimer.start();
        while (respTimer.elapsed() < 10000) {
            if (!readNativeMessage(proxy, rawResponse, qMax(500, 10000 - static_cast<int>(respTimer.elapsed())))) {
                return false;
            }
            const QString respAction = rawResponse.value(QStringLiteral("action")).toString();
            if (respAction == QStringLiteral("database-unlocked") || respAction == QStringLiteral("database-locked")) {
                continue;
            }
            if (!expectedAction.isEmpty() && respAction != expectedAction) {
                continue;
            }
            break;
        }
        if (rawResponseOut) {
            *rawResponseOut = rawResponse;
        }
        if (rawResponse.contains(QStringLiteral("errorCode"))) {
            plainResponseOut = rawResponse;
            return true;
        }
        const QString respNonce = rawResponse.value(QStringLiteral("nonce")).toString();
        const QString respMsg = rawResponse.value(QStringLiteral("message")).toString();
        const QJsonObject decrypted =
            browserMessageBuilder()->decryptMessage(respMsg, respNonce, serverPublicKey, clientSecretKey);
        if (decrypted.isEmpty()) {
            return false;
        }
        plainResponseOut = decrypted;
        return true;
    }
#endif
} // namespace

class TestModernRealApp : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testKeepasswmCoreRuntimeIntegration();
    void testUnlockSearchCopyAndLockIpc();
    void testCreateEditSaveAndReopenPersistence();
    void testSingleInstanceForwardingAndInterfaceModes();
    void testBrowserProxyEndToEndWithModernApp();

private:
    QString m_keepassxcBin;
    QString m_cliBin;
    QString m_proxyBin;
};

void TestModernRealApp::initTestCase()
{
    QVERIFY(Crypto::init());

    const QDir appDir(QCoreApplication::applicationDirPath());
    m_keepassxcBin = appDir.absoluteFilePath(QStringLiteral("../../src/keepassxc"));
    m_cliBin = appDir.absoluteFilePath(QStringLiteral("../../src/cli/keepassxc-cli"));
    m_proxyBin = appDir.absoluteFilePath(QStringLiteral("../../src/proxy/keepassxc-proxy"));

    QVERIFY2(QFileInfo(m_keepassxcBin).isExecutable(),
             qPrintable(QStringLiteral("Missing keepassxc binary at %1").arg(m_keepassxcBin)));
    QVERIFY2(QFileInfo(m_cliBin).isExecutable(),
             qPrintable(QStringLiteral("Missing keepassxc-cli binary at %1").arg(m_cliBin)));

    QVERIFY2(!qEnvironmentVariableIsEmpty("DISPLAY"), "DISPLAY is not set; run testmodernrealapp under xvfb-run.");
    QVERIFY2(!QStandardPaths::findExecutable(QStringLiteral("xdotool")).isEmpty(),
             "xdotool is required for real-app E2E tests.");
    QVERIFY2(!QStandardPaths::findExecutable(QStringLiteral("xclip")).isEmpty(),
             "xclip is required for real-app E2E tests.");
}

void TestModernRealApp::testKeepasswmCoreRuntimeIntegration()
{
    IsolatedProfile profile;
    QVERIFY(profile.init(QStringLiteral("CoreRuntime"), QStringLiteral("[GUI]\nInterface=modern\n")));
    const auto env = profile.buildEnv();
    const QString expectedCoreLine = QStringLiteral("Core: 0.1.0 (abi 1, ping ok)");

    const auto cliRes = runCommand(m_cliBin, {QStringLiteral("--debug-info")}, env);
    QVERIFY2(
        cliRes.started && cliRes.finished && cliRes.exitCode == 0,
        qPrintable(
            QStringLiteral("keepassxc-cli --debug-info failed (rc=%1): %2").arg(cliRes.exitCode).arg(cliRes.stdErr)));
    QVERIFY2(
        cliRes.stdOut.contains(expectedCoreLine),
        qPrintable(QStringLiteral("keepassxc-cli --debug-info missing expected core line:\n%1").arg(cliRes.stdOut)));

    const auto appRes = runCommand(m_keepassxcBin, {QStringLiteral("--debug-info")}, env);
    QVERIFY2(appRes.started && appRes.finished && appRes.exitCode == 0,
             qPrintable(
                 QStringLiteral("keepassxc --debug-info failed (rc=%1): %2").arg(appRes.exitCode).arg(appRes.stdErr)));
    QVERIFY2(appRes.stdOut.contains(expectedCoreLine),
             qPrintable(QStringLiteral("keepassxc --debug-info missing expected core line:\n%1").arg(appRes.stdOut)));
}

void TestModernRealApp::testUnlockSearchCopyAndLockIpc()
{
    IsolatedProfile profile;
    QVERIFY(profile.init(QStringLiteral("UnlockSearchCopy"),
                         QStringLiteral("[GUI]\nInterface=modern\n[Security]\nClearClipboardTimeout=30\n")));

    const QString vaultPath = profile.root.filePath(QStringLiteral("vault-e2e.kdbx"));
    QString vaultErr;
    QVERIFY2(createSyntheticVault(vaultPath,
                                  MASTER_PASSWORD,
                                  {
                                      {QStringLiteral("Acme Portal"),
                                       QStringLiteral("acme.user@example.test"),
                                       QStringLiteral("MadeUp-Acme-Pass-1111!"),
                                       QStringLiteral("https://acme.example.test"),
                                       {}},
                                      {QStringLiteral("Beta Mail"),
                                       QStringLiteral("beta.user@example.test"),
                                       QStringLiteral("MadeUp-Beta-Pass-2026!"),
                                       QStringLiteral("https://mail.example.test"),
                                       RFC6238_TEST_TOTP_SECRET},
                                      {QStringLiteral("Gamma Notes"),
                                       QStringLiteral("gamma.user@example.test"),
                                       QStringLiteral("MadeUp-Gamma-Pass-3333!"),
                                       QStringLiteral("https://gamma.example.test"),
                                       {}},
                                  },
                                  {},
                                  {},
                                  &vaultErr),
             qPrintable(vaultErr));

    const auto env = profile.buildEnv(QStringLiteral("modern"));
    QProcess app;
    app.setProcessEnvironment(env);
    app.start(m_keepassxcBin, profile.baseArgs() << vaultPath);
    QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
    auto stopGuard = qScopeGuard([&app] {
        if (app.state() != QProcess::NotRunning) {
            app.terminate();
            if (!app.waitForFinished(5000)) {
                app.kill();
                app.waitForFinished(3000);
            }
        }
    });

    const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("vault-e2e.kdbx"));
    QVERIFY2(!win.id.isEmpty(),
             qPrintable(QStringLiteral("Real KeePassWM window did not appear. stderr:\n%1")
                            .arg(QString::fromUtf8(app.readAllStandardError()))));
    QVERIFY2(win.title.contains(QStringLiteral("KeePassWM")), qPrintable(win.title));
    QVERIFY(focusWindow(win.id));

    // 1. Wrong password must keep the vault locked.
    QVERIFY(typeText(WRONG_PASSWORD));
    QVERIFY(sendKey(QStringLiteral("Return")));
    QTest::qWait(400);
    QVERIFY(sendKey(QStringLiteral("ctrl+b")));
    QTest::qWait(200);
    QVERIFY2(readClipboard() != QStringLiteral("acme.user@example.test")
                 && readClipboard() != QStringLiteral("beta.user@example.test"),
             "Vault unexpectedly unlocked or copied data with wrong password.");

    // 2. Clear password field and unlock with the correct synthetic master password.
    QVERIFY(sendKey(QStringLiteral("ctrl+a")));
    QVERIFY(sendKey(QStringLiteral("BackSpace")));
    QVERIFY(typeText(MASTER_PASSWORD));
    QVERIFY(sendKey(QStringLiteral("Return")));

    // 3. Search for "Beta Mail", click row 0 of the center entry list pane, and copy username/password/URL/TOTP.
    QVERIFY(waitUntil(
        [&] {
            if (!focusWindow(win.id)) {
                return false;
            }
            sendKey(QStringLiteral("ctrl+f"));
            sendKey(QStringLiteral("ctrl+a"));
            typeText(QStringLiteral("Beta Mail"));
            sendKey(QStringLiteral("Return"));
            // Center pane (entryList) starts at x~245..550 on 1140x720 ModernWindow; row 0 center is around (380, 235).
            clickWindowPoint(win.id, 380, 235);
            sendKey(QStringLiteral("ctrl+b"));
            return waitForClipboardEquals(QStringLiteral("beta.user@example.test"), 1500);
        },
        12000));

    QVERIFY(sendKey(QStringLiteral("ctrl+c")));
    QVERIFY2(waitForClipboardEquals(QStringLiteral("MadeUp-Beta-Pass-2026!")),
             qPrintable(QStringLiteral("Expected Beta Mail password on clipboard, got: '%1'").arg(readClipboard())));

    QVERIFY(sendKey(QStringLiteral("ctrl+shift+u")));
    QVERIFY2(waitForClipboardEquals(QStringLiteral("https://mail.example.test")),
             qPrintable(QStringLiteral("Expected Beta Mail URL on clipboard, got: '%1'").arg(readClipboard())));

    QVERIFY(sendKey(QStringLiteral("ctrl+t")));
    const QRegularExpression sixDigits(QStringLiteral("^\\d{6}$"));
    QVERIFY2(waitUntil([&] { return sixDigits.match(readClipboard()).hasMatch(); }, 6000),
             qPrintable(QStringLiteral("Expected 6-digit TOTP code on clipboard, got: '%1'").arg(readClipboard())));

    // 4. Lock the running real app via external `--lock` IPC and confirm clipboard is cleared & vault is locked.
    const auto lockRes = runCommand(m_keepassxcBin, profile.baseArgs() << QStringLiteral("--lock"), env);
    QVERIFY2(lockRes.finished && lockRes.exitCode == 0,
             qPrintable(QStringLiteral("--lock IPC failed (rc=%1): %2 %3")
                            .arg(lockRes.exitCode)
                            .arg(lockRes.stdOut, lockRes.stdErr)));
    const QString lockCombined = lockRes.stdOut + QLatin1Char('\n') + lockRes.stdErr;
    QVERIFY2(lockCombined.contains(QStringLiteral("Databases have been locked.")), qPrintable(lockCombined));
    QVERIFY2(waitForClipboardEmpty(),
             qPrintable(QStringLiteral("Clipboard was not cleared on lock: '%1'").arg(readClipboard())));

    // Confirm vault is genuinely locked: Ctrl+B must not copy anything.
    QVERIFY(focusWindow(win.id));
    QVERIFY(sendKey(QStringLiteral("ctrl+b")));
    QTest::qWait(250);
    QVERIFY2(readClipboard().isEmpty(),
             qPrintable(QStringLiteral("Expected empty clipboard while locked, got: '%1'").arg(readClipboard())));

    // 5. Re-unlock via keyboard and confirm vault is responsive again.
    QVERIFY(typeText(MASTER_PASSWORD));
    QVERIFY(sendKey(QStringLiteral("Return")));
    QVERIFY(waitUntil(
        [&] {
            focusWindow(win.id);
            clickWindowPoint(win.id, 380, 235);
            sendKey(QStringLiteral("ctrl+b"));
            return waitForClipboardEquals(QStringLiteral("acme.user@example.test"), 1500);
        },
        10000));

    // 6. Clean exit via SIGTERM.
    QString termDiag;
    QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
}

void TestModernRealApp::testCreateEditSaveAndReopenPersistence()
{
    IsolatedProfile profile;
    QVERIFY(profile.init(QStringLiteral("Persist"),
                         QStringLiteral("[GUI]\nInterface=modern\n[General]\nAutoSaveAfterEveryChange=false\n")));

    const QString vaultPath = profile.root.filePath(QStringLiteral("persist-e2e.kdbx"));
    QString vaultErr;
    QVERIFY2(createSyntheticVault(vaultPath,
                                  MASTER_PASSWORD,
                                  {
                                      {QStringLiteral("Alpha Initial"),
                                       QStringLiteral("alpha.user@example.test"),
                                       QStringLiteral("MadeUp-Alpha-Pass-1000!"),
                                       QStringLiteral("https://alpha.example.test"),
                                       {}},
                                  },
                                  {},
                                  {},
                                  &vaultErr),
             qPrintable(vaultErr));

    const auto env = profile.buildEnv(QStringLiteral("modern"));

    // Launch real app and unlock directly using `--pw-stdin`.
    {
        QProcess app;
        app.setProcessEnvironment(env);
        app.start(m_keepassxcBin, profile.baseArgs() << QStringLiteral("--pw-stdin") << vaultPath);
        QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
        app.write((MASTER_PASSWORD + QLatin1Char('\n')).toUtf8());
        app.closeWriteChannel();
        auto stopGuard = qScopeGuard([&app] {
            if (app.state() != QProcess::NotRunning) {
                app.terminate();
                if (!app.waitForFinished(5000)) {
                    app.kill();
                    app.waitForFinished(3000);
                }
            }
        });

        const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("persist-e2e.kdbx"));
        QVERIFY2(!win.id.isEmpty(), "Real KeePassWM window did not appear for --pw-stdin launch.");
        QVERIFY(focusWindow(win.id));

        // Verify --pw-stdin unlocked the database.
        QVERIFY(waitUntil(
            [&] {
                focusWindow(win.id);
                clickWindowPoint(win.id, 380, 235);
                sendKey(QStringLiteral("ctrl+b"));
                return waitForClipboardEquals(QStringLiteral("alpha.user@example.test"), 1500);
            },
            10000));

        // Create a new entry purely via keyboard shortcuts & Tab traversal:
        // Ctrl+N focuses Title -> Tab (Group) -> Tab (Template) -> Tab (Username) -> Tab (Password)
        // -> Tab (Show) -> Tab (Generate) -> Tab (URL) -> Ctrl+Return (Commit) -> Ctrl+S (Save).
        QVERIFY(sendKey(QStringLiteral("ctrl+n")));
        QTest::qWait(250);
        QVERIFY(typeText(QStringLiteral("Created In E2E")));
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Group combo
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Template combo
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Username
        QVERIFY(typeText(QStringLiteral("created.user@example.test")));
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Password
        QVERIFY(typeText(QStringLiteral("MadeUp-Created-Pass-99!")));
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Show password toggle
        QVERIFY(sendKey(QStringLiteral("Tab"))); // Generate password toggle
        QVERIFY(sendKey(QStringLiteral("Tab"))); // URL
        QVERIFY(typeText(QStringLiteral("https://created.example.test")));
        QVERIFY(sendKey(QStringLiteral("ctrl+Return")));
        QTest::qWait(250);
        QVERIFY(sendKey(QStringLiteral("ctrl+s")));

        // Verify persistence on disk using the real keepassxc-cli binary!
        QString cliOut;
        QVERIFY2(
            waitUntil(
                [&] {
                    const auto res = runCommand(
                        m_cliBin,
                        {QStringLiteral("show"), QStringLiteral("-s"), vaultPath, QStringLiteral("Created In E2E")},
                        env,
                        (MASTER_PASSWORD + QLatin1Char('\n')).toUtf8());
                    cliOut = res.stdOut + QLatin1Char('\n') + res.stdErr;
                    return res.finished && res.exitCode == 0
                           && res.stdOut.contains(QStringLiteral("UserName: created.user@example.test"))
                           && res.stdOut.contains(QStringLiteral("Password: MadeUp-Created-Pass-99!"))
                           && res.stdOut.contains(QStringLiteral("URL: https://created.example.test"));
                },
                10000),
            qPrintable(QStringLiteral("New entry did not persist on disk. keepassxc-cli output:\n%1").arg(cliOut)));

        QString termDiag;
        QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    }

    // Relaunch a fresh real app process, verify created entry loads, edit it, save, and verify on disk.
    {
        QProcess app;
        app.setProcessEnvironment(env);
        app.start(m_keepassxcBin, profile.baseArgs() << vaultPath);
        QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
        auto stopGuard = qScopeGuard([&app] {
            if (app.state() != QProcess::NotRunning) {
                app.terminate();
                if (!app.waitForFinished(5000)) {
                    app.kill();
                    app.waitForFinished(3000);
                }
            }
        });

        const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("persist-e2e.kdbx"));
        QVERIFY(!win.id.isEmpty());
        QVERIFY(focusWindow(win.id));
        QVERIFY(typeText(MASTER_PASSWORD));
        QVERIFY(sendKey(QStringLiteral("Return")));

        QVERIFY(waitUntil(
            [&] {
                focusWindow(win.id);
                sendKey(QStringLiteral("ctrl+f"));
                sendKey(QStringLiteral("ctrl+a"));
                typeText(QStringLiteral("Created In E2E"));
                sendKey(QStringLiteral("Return"));
                clickWindowPoint(win.id, 380, 235);
                sendKey(QStringLiteral("ctrl+b"));
                return waitForClipboardEquals(QStringLiteral("created.user@example.test"), 1500);
            },
            12000));

        QVERIFY(sendKey(QStringLiteral("ctrl+c")));
        QVERIFY(waitForClipboardEquals(QStringLiteral("MadeUp-Created-Pass-99!")));

        // Edit the selected entry via Ctrl+E -> rename title -> Ctrl+Return -> Ctrl+S.
        QVERIFY(sendKey(QStringLiteral("ctrl+e")));
        QTest::qWait(250);
        QVERIFY(sendKey(QStringLiteral("ctrl+a")));
        QVERIFY(typeText(QStringLiteral("Edited In E2E")));
        QVERIFY(sendKey(QStringLiteral("ctrl+Return")));
        QTest::qWait(250);
        QVERIFY(sendKey(QStringLiteral("ctrl+s")));

        QString cliOut;
        QVERIFY2(
            waitUntil(
                [&] {
                    const auto res = runCommand(
                        m_cliBin,
                        {QStringLiteral("show"), QStringLiteral("-s"), vaultPath, QStringLiteral("Edited In E2E")},
                        env,
                        (MASTER_PASSWORD + QLatin1Char('\n')).toUtf8());
                    cliOut = res.stdOut + QLatin1Char('\n') + res.stdErr;
                    return res.finished && res.exitCode == 0
                           && res.stdOut.contains(QStringLiteral("UserName: created.user@example.test"))
                           && res.stdOut.contains(QStringLiteral("Password: MadeUp-Created-Pass-99!"));
                },
                10000),
            qPrintable(QStringLiteral("Edited entry did not persist on disk. keepassxc-cli output:\n%1").arg(cliOut)));

        QString termDiag;
        QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    }
}

void TestModernRealApp::testSingleInstanceForwardingAndInterfaceModes()
{
    IsolatedProfile profile;
    QVERIFY(profile.init(QStringLiteral("SingleInstance"), QStringLiteral("[GUI]\nInterface=modern\n")));

    const QString vaultA = profile.root.filePath(QStringLiteral("vault-a.kdbx"));
    const QString vaultB = profile.root.filePath(QStringLiteral("vault-b.kdbx"));
    QString vaultErr;
    QVERIFY2(createSyntheticVault(vaultA,
                                  MASTER_PASSWORD,
                                  {{QStringLiteral("Vault A Item"),
                                    QStringLiteral("a@example.test"),
                                    QStringLiteral("MadeUp-A-1!"),
                                    QStringLiteral("https://a.example.test"),
                                    {}}},
                                  {},
                                  {},
                                  &vaultErr),
             qPrintable(vaultErr));
    QVERIFY2(createSyntheticVault(vaultB,
                                  MASTER_PASSWORD,
                                  {{QStringLiteral("Vault B Item"),
                                    QStringLiteral("b@example.test"),
                                    QStringLiteral("MadeUp-B-2!"),
                                    QStringLiteral("https://b.example.test"),
                                    {}}},
                                  {},
                                  {},
                                  &vaultErr),
             qPrintable(vaultErr));

    // 1. Launch Modern UI with vault-a.kdbx, then forward vault-b.kdbx from a second invocation.
    {
        const auto env = profile.buildEnv();
        QProcess app;
        app.setProcessEnvironment(env);
        app.start(m_keepassxcBin, profile.baseArgs() << vaultA);
        QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
        auto stopGuard = qScopeGuard([&app] {
            if (app.state() != QProcess::NotRunning) {
                app.terminate();
                if (!app.waitForFinished(5000)) {
                    app.kill();
                    app.waitForFinished(3000);
                }
            }
        });

        const auto winA = waitForVisibleWindow(app.processId(), QStringLiteral("vault-a.kdbx"));
        QVERIFY2(!winA.id.isEmpty(), "Modern window for vault-a.kdbx did not appear.");

#ifndef QT_DEBUG
        const auto secondRes = runCommand(m_keepassxcBin, profile.baseArgs() << vaultB, env);
        QVERIFY2(secondRes.finished && secondRes.exitCode == 0,
                 qPrintable(QStringLiteral("Second instance exited with rc=%1: %2 %3")
                                .arg(secondRes.exitCode)
                                .arg(secondRes.stdOut, secondRes.stdErr)));
        const QString combined = secondRes.stdOut + QLatin1Char('\n') + secondRes.stdErr;
        QVERIFY2(combined.contains(QStringLiteral("Another instance of KeePassXC is already running.")),
                 qPrintable(combined));

        // First instance must switch to vault-b.kdbx.
        const auto winB = waitForVisibleWindow(app.processId(), QStringLiteral("vault-b.kdbx"));
        QVERIFY2(!winB.id.isEmpty(), "Running Modern instance did not open forwarded vault-b.kdbx.");
#endif

        QString termDiag;
        QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    }

    // 2. Launch Classic interface via config, verify window & --lock IPC, then verify KEEPASSXC_GUI=modern override.
    IsolatedProfile classicProfile;
    QVERIFY(classicProfile.init(QStringLiteral("ClassicMode"),
                                QStringLiteral("[GUI]\nInterface=classic\n[General]\nUpdateCheckMessageShown=true\n")));
    {
        const auto env = classicProfile.buildEnv();
        QProcess app;
        app.setProcessEnvironment(env);
        app.start(m_keepassxcBin, classicProfile.baseArgs());
        QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
        auto stopGuard = qScopeGuard([&app] {
            if (app.state() != QProcess::NotRunning) {
                app.terminate();
                if (!app.waitForFinished(5000)) {
                    app.kill();
                    app.waitForFinished(3000);
                }
            }
        });

        const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("KeePass"));
        QVERIFY2(!win.id.isEmpty(), "Classic window did not appear.");

#ifndef QT_DEBUG
        const auto lockRes = runCommand(m_keepassxcBin, classicProfile.baseArgs() << QStringLiteral("--lock"), env);
        QVERIFY2(lockRes.finished && lockRes.exitCode == 0, qPrintable(lockRes.stdErr));
        QVERIFY((lockRes.stdOut + lockRes.stdErr).contains(QStringLiteral("Databases have been locked.")));
#endif

        QString termDiag;
        QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    }

    {
        const auto env = classicProfile.buildEnv(QStringLiteral("modern"));
        QProcess app;
        app.setProcessEnvironment(env);
        app.start(m_keepassxcBin, classicProfile.baseArgs() << vaultA);
        QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
        auto stopGuard = qScopeGuard([&app] {
            if (app.state() != QProcess::NotRunning) {
                app.terminate();
                if (!app.waitForFinished(5000)) {
                    app.kill();
                    app.waitForFinished(3000);
                }
            }
        });

        const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("vault-a.kdbx"));
        QVERIFY2(!win.id.isEmpty(), "Modern override window did not appear.");
        QVERIFY2(win.title.contains(QStringLiteral("KeePassWM")), qPrintable(win.title));

        QString termDiag;
        QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    }
}

void TestModernRealApp::testBrowserProxyEndToEndWithModernApp()
{
#ifndef KPXC_FEATURE_BROWSER
    QSKIP("Browser support is disabled.");
#else
    QVERIFY2(QFileInfo(m_proxyBin).isExecutable(),
             qPrintable(QStringLiteral("Missing keepassxc-proxy binary at %1").arg(m_proxyBin)));

    // Generate ephemeral Curve25519 keypairs for the browser session and the synthetic association key.
    QByteArray sessionPub(static_cast<int>(Botan::Sodium::crypto_box_publickeybytes()), '\0');
    QByteArray sessionSec(static_cast<int>(Botan::Sodium::crypto_box_secretkeybytes()), '\0');
    QCOMPARE(Botan::Sodium::crypto_box_keypair(reinterpret_cast<uint8_t*>(sessionPub.data()),
                                               reinterpret_cast<uint8_t*>(sessionSec.data())),
             0);
    const QString clientPublicKey = QString::fromLatin1(sessionPub.toBase64());
    const QString clientSecretKey = QString::fromLatin1(sessionSec.toBase64());

    QByteArray assocPub(static_cast<int>(Botan::Sodium::crypto_box_publickeybytes()), '\0');
    QByteArray assocSec(static_cast<int>(Botan::Sodium::crypto_box_secretkeybytes()), '\0');
    QCOMPARE(Botan::Sodium::crypto_box_keypair(reinterpret_cast<uint8_t*>(assocPub.data()),
                                               reinterpret_cast<uint8_t*>(assocSec.data())),
             0);
    const QString assocKeyId = QStringLiteral("e2e-synthetic-browser");
    const QString assocKeyB64 = QString::fromLatin1(assocPub.toBase64());

    IsolatedProfile profile;
    QVERIFY(profile.init(
        QStringLiteral("BrowserE2E"),
        QStringLiteral(
            "[GUI]\nInterface=modern\n[Browser]\nEnabled=true\nAlwaysAllowAccess=true\nUnlockDatabase=true\n")));

    const QString vaultPath = profile.root.filePath(QStringLiteral("browser-e2e.kdbx"));
    QString vaultErr;
    QVERIFY2(createSyntheticVault(vaultPath,
                                  MASTER_PASSWORD,
                                  {
                                      {QStringLiteral("Beta Mail"),
                                       QStringLiteral("beta.user@example.test"),
                                       QStringLiteral("MadeUp-Beta-Pass-2026!"),
                                       QStringLiteral("https://mail.example.test"),
                                       {}},
                                  },
                                  assocKeyId,
                                  assocKeyB64,
                                  &vaultErr),
             qPrintable(vaultErr));

    const auto env = profile.buildEnv(QStringLiteral("modern"));
    QProcess app;
    app.setProcessEnvironment(env);
    app.start(m_keepassxcBin, profile.baseArgs() << vaultPath);
    QVERIFY2(app.waitForStarted(5000), qPrintable(app.errorString()));
    auto stopAppGuard = qScopeGuard([&app] {
        if (app.state() != QProcess::NotRunning) {
            app.terminate();
            if (!app.waitForFinished(5000)) {
                app.kill();
                app.waitForFinished(3000);
            }
        }
    });

    const auto win = waitForVisibleWindow(app.processId(), QStringLiteral("browser-e2e.kdbx"));
    QVERIFY2(!win.id.isEmpty(), "Real KeePassWM window did not appear for browser E2E.");

    // Wait for the real keepassxc browser Unix socket to be created inside the isolated XDG_RUNTIME_DIR.
    const QString expectedSocket =
        profile.runtimeDir + QStringLiteral("/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer");
    QVERIFY2(waitUntil([&] { return QFileInfo::exists(expectedSocket); }, 10000),
             qPrintable(QStringLiteral("Browser server socket did not appear at %1").arg(expectedSocket)));

    QProcess proxy;
    proxy.setProcessEnvironment(env);
    proxy.start(m_proxyBin, {});
    QVERIFY2(proxy.waitForStarted(5000), qPrintable(proxy.errorString()));
    auto stopProxyGuard = qScopeGuard([&proxy] {
        if (proxy.state() != QProcess::NotRunning) {
            proxy.closeWriteChannel();
            if (!proxy.waitForFinished(5000)) {
                proxy.kill();
                proxy.waitForFinished(3000);
            }
        }
    });

    const QString clientId = QStringLiteral("e2e-client-session-1");

    // 1. Key exchange over real keepassxc-proxy -> real keepassxc.
    {
        QJsonObject req;
        req.insert(QStringLiteral("action"), QStringLiteral("change-public-keys"));
        req.insert(QStringLiteral("publicKey"), clientPublicKey);
        req.insert(QStringLiteral("nonce"), QString::fromLatin1(makeRandomNonceBytes().toBase64()));
        req.insert(QStringLiteral("clientID"), clientId);
        QVERIFY(writeNativeMessage(proxy, req));
    }
    QJsonObject keyResp;
    QVERIFY2(readNativeMessage(proxy, keyResp), "No change-public-keys response from keepassxc-proxy.");
    QCOMPARE(keyResp.value(QStringLiteral("action")).toString(), QStringLiteral("change-public-keys"));
    QCOMPARE(keyResp.value(QStringLiteral("success")).toString(), QStringLiteral("true"));
    const QString serverPublicKey = keyResp.value(QStringLiteral("publicKey")).toString();
    QVERIFY(!serverPublicKey.isEmpty());

    // 2. While vault is locked, get-databasehash (without triggering unlock) returns DATABASE_NOT_OPENED (errorCode 1).
    {
        QJsonObject req;
        req.insert(QStringLiteral("action"), QStringLiteral("get-databasehash"));
        QJsonObject resp;
        QVERIFY(sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp));
        QCOMPARE(resp.value(QStringLiteral("errorCode")).toString(), QStringLiteral("1"));
    }

    // 3. Unlock the real KeePassWM Modern GUI via keyboard input.
    QVERIFY(focusWindow(win.id));
    QVERIFY(typeText(MASTER_PASSWORD));
    QVERIFY(sendKey(QStringLiteral("Return")));

    // 4. Poll encrypted get-databasehash until vault unlock finishes.
    QString dbHash;
    QVERIFY2(waitUntil(
                 [&] {
                     QJsonObject req;
                     req.insert(QStringLiteral("action"), QStringLiteral("get-databasehash"));
                     QJsonObject resp;
                     if (!sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp)) {
                         return false;
                     }
                     if (resp.value(QStringLiteral("success")).toString() == QStringLiteral("true")) {
                         dbHash = resp.value(QStringLiteral("hash")).toString();
                         return !dbHash.isEmpty();
                     }
                     return false;
                 },
                 10000),
             "get-databasehash did not succeed after unlocking the real KeePassWM window.");

    // 5. Verify pre-seeded synthetic browser association via test-associate.
    {
        QJsonObject req;
        req.insert(QStringLiteral("action"), QStringLiteral("test-associate"));
        req.insert(QStringLiteral("id"), assocKeyId);
        req.insert(QStringLiteral("key"), assocKeyB64);
        QJsonObject resp;
        QVERIFY(sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp));
        QCOMPARE(resp.value(QStringLiteral("success")).toString(), QStringLiteral("true"));
        QCOMPARE(resp.value(QStringLiteral("id")).toString(), assocKeyId);
    }

    // 6. Query credentials via get-logins for https://mail.example.test.
    {
        QJsonObject keyObj;
        keyObj.insert(QStringLiteral("id"), assocKeyId);
        keyObj.insert(QStringLiteral("key"), assocKeyB64);
        QJsonArray keys;
        keys.append(keyObj);

        QJsonObject req;
        req.insert(QStringLiteral("action"), QStringLiteral("get-logins"));
        req.insert(QStringLiteral("url"), QStringLiteral("https://mail.example.test"));
        req.insert(QStringLiteral("keys"), keys);
        QJsonObject resp;
        QVERIFY(sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp));
        QCOMPARE(resp.value(QStringLiteral("success")).toString(), QStringLiteral("true"));
        QCOMPARE(resp.value(QStringLiteral("count")).toInt(), 1);
        const auto entries = resp.value(QStringLiteral("entries")).toArray();
        QCOMPARE(entries.size(), 1);
        const auto entry = entries.at(0).toObject();
        QCOMPARE(entry.value(QStringLiteral("name")).toString(), QStringLiteral("Beta Mail"));
        QCOMPARE(entry.value(QStringLiteral("login")).toString(), QStringLiteral("beta.user@example.test"));
        QCOMPARE(entry.value(QStringLiteral("password")).toString(), QStringLiteral("MadeUp-Beta-Pass-2026!"));
    }

    // 7. Lock the database via browser protocol lock-database and confirm subsequent queries see it locked.
    {
        QJsonObject req;
        req.insert(QStringLiteral("action"), QStringLiteral("lock-database"));
        QJsonObject resp;
        QVERIFY(sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp));
        QCOMPARE(resp.value(QStringLiteral("success")).toString(), QStringLiteral("true"));
    }
    QVERIFY2(waitUntil(
                 [&] {
                     QJsonObject req;
                     req.insert(QStringLiteral("action"), QStringLiteral("get-databasehash"));
                     QJsonObject resp;
                     return sendEncryptedRequest(proxy, req, clientId, serverPublicKey, clientSecretKey, resp)
                            && resp.value(QStringLiteral("errorCode")).toString() == QStringLiteral("1");
                 },
                 8000),
             "Vault did not lock after lock-database browser protocol command.");

    // 8. Terminate keepassxc cleanly and confirm keepassxc-proxy exits cleanly when the app closes.
    QString termDiag;
    QVERIFY2(terminateCleanly(app, &termDiag), qPrintable(termDiag));
    QVERIFY2(proxy.waitForFinished(5000), "keepassxc-proxy did not exit when keepassxc closed.");
    QCOMPARE(proxy.exitStatus(), QProcess::NormalExit);
#endif
}

QTEST_GUILESS_MAIN(TestModernRealApp)
#include "TestModernRealApp.moc"
