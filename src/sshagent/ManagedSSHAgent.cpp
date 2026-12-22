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

#include "ManagedSSHAgent.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QLocalSocket>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QThread>

#ifndef Q_OS_WIN
#include <cerrno>
#include <csignal>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#ifdef Q_OS_LINUX
#include <sys/prctl.h>
#endif
#endif

namespace
{
#ifndef Q_OS_WIN
    // Keep Unix domain socket paths safely below macOS (104-byte) and Linux (108-byte) sun_path limits
    constexpr qsizetype MaxUnixSocketPathBytes = 99;
    constexpr int AgentStartupTimeoutMs = 2000;
    constexpr int AgentStopTimeoutMs = 1500;

    QString trimTrailingSlash(QString path)
    {
        while (path.size() > 1 && path.endsWith(QLatin1Char('/'))) {
            path.chop(1);
        }
        return path;
    }

    bool hasControlOrQuoteChar(const QString& value)
    {
        for (const QChar ch : value) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || ch == QLatin1Char('"')) {
                return true;
            }
        }
        return false;
    }

    // Verify path is a real non-symlink directory owned by the current effective UID with 0700 permissions
    bool isSecureOwnedDirectory(const QString& dirPath)
    {
        const QString clean = trimTrailingSlash(dirPath);
        if (clean.isEmpty()) {
            return false;
        }
        struct stat st
        {
        };
        if (::lstat(QFile::encodeName(clean).constData(), &st) != 0) {
            return false;
        }
        const bool isDir = S_ISDIR(st.st_mode);
        const bool isOwner = (st.st_uid == ::geteuid());
        const bool isPrivate = ((st.st_mode & 0777) == 0700);
        return isDir && isOwner && isPrivate;
    }

    bool ensureSecureDirectory(const QString& dirPath, QString& errorOut)
    {
        const QString clean = trimTrailingSlash(dirPath);
        if (clean.isEmpty()) {
            errorOut = ManagedSSHAgent::tr("Managed SSH agent socket directory is empty.");
            return false;
        }

        const QByteArray encoded = QFile::encodeName(clean);
        struct stat st
        {
        };
        if (::lstat(encoded.constData(), &st) != 0) {
            if (errno != ENOENT) {
                errorOut = ManagedSSHAgent::tr("Could not inspect socket directory %1: %2")
                               .arg(clean, QString::fromLocal8Bit(std::strerror(errno)));
                return false;
            }
            const QString parentPath = QFileInfo(clean).path();
            if (!parentPath.isEmpty() && !QDir().mkpath(parentPath)) {
                errorOut = ManagedSSHAgent::tr("Could not create parent directory for %1.").arg(clean);
                return false;
            }
            if (::mkdir(encoded.constData(), 0700) != 0 && errno != EEXIST) {
                errorOut = ManagedSSHAgent::tr("Could not create socket directory %1: %2")
                               .arg(clean, QString::fromLocal8Bit(std::strerror(errno)));
                return false;
            }
        }

        if (!isSecureOwnedDirectory(clean)) {
            errorOut = ManagedSSHAgent::tr("Refusing to place managed SSH agent socket in insecure directory %1 "
                                           "(must be user-owned 0700 non-symlink).")
                           .arg(clean);
            return false;
        }
        return true;
    }

    bool probeLiveSocket(const QString& socketPath)
    {
        QLocalSocket socket;
        socket.connectToServer(socketPath, QIODevice::ReadWrite);
        if (socket.waitForConnected(200)) {
            socket.disconnectFromServer();
            return true;
        }
        return false;
    }

    void unlinkSocketIfOwned(const QString& socketPath)
    {
        const QString clean = trimTrailingSlash(socketPath);
        if (clean.isEmpty()) {
            return;
        }
        const QByteArray encoded = QFile::encodeName(clean);
        struct stat st
        {
        };
        if (::lstat(encoded.constData(), &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == ::geteuid()) {
            ::unlink(encoded.constData());
        }
    }

    // Validate socket path safety, reject live sockets, and remove confirmed stale user-owned sockets
    bool prepareSocketPath(const QString& rawPath, QString& cleanPathOut, QString& errorOut)
    {
        const QString clean = trimTrailingSlash(rawPath.trimmed());
        if (clean.isEmpty() || !clean.startsWith(QLatin1Char('/')) || hasControlOrQuoteChar(clean)) {
            errorOut = ManagedSSHAgent::tr("Invalid managed SSH agent socket path: %1").arg(rawPath);
            return false;
        }
        const QByteArray encoded = QFile::encodeName(clean);
        if (encoded.size() > MaxUnixSocketPathBytes) {
            errorOut = ManagedSSHAgent::tr("Managed SSH agent socket path exceeds %1 bytes: %2")
                           .arg(MaxUnixSocketPathBytes)
                           .arg(clean);
            return false;
        }

        const QString parentDir = QFileInfo(clean).path();
        if (!ensureSecureDirectory(parentDir, errorOut)) {
            return false;
        }

        struct stat st
        {
        };
        if (::lstat(encoded.constData(), &st) != 0) {
            if (errno == ENOENT) {
                cleanPathOut = clean;
                return true;
            }
            errorOut = ManagedSSHAgent::tr("Could not inspect socket path %1: %2")
                           .arg(clean, QString::fromLocal8Bit(std::strerror(errno)));
            return false;
        }

        if (!S_ISSOCK(st.st_mode)) {
            errorOut = ManagedSSHAgent::tr("Refusing to overwrite non-socket path: %1").arg(clean);
            return false;
        }
        if (st.st_uid != ::geteuid()) {
            errorOut = ManagedSSHAgent::tr("Refusing to use SSH agent socket owned by another user: %1").arg(clean);
            return false;
        }
        if (probeLiveSocket(clean)) {
            errorOut = ManagedSSHAgent::tr("Another process is already listening on the managed SSH agent socket: %1")
                           .arg(clean);
            return false;
        }
        if (::unlink(encoded.constData()) != 0) {
            errorOut = ManagedSSHAgent::tr("Could not remove stale SSH agent socket %1: %2")
                           .arg(clean, QString::fromLocal8Bit(std::strerror(errno)));
            return false;
        }

        cleanPathOut = clean;
        return true;
    }

#ifdef Q_OS_LINUX
    // Ensure ssh-agent immediately receives SIGTERM if KeePassXC exits or is SIGKILLed, even if ssh-agent is setgid
    void configureLinuxChildDeathSignal(QProcess* process)
    {
        const pid_t expectedParent = ::getpid();
        process->setChildProcessModifier([expectedParent]() {
            // PR_SET_NO_NEW_PRIVS preserves PR_SET_PDEATHSIG across setgid _ssh exec without altering UID ownership
            ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            if (::prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0 || ::getppid() != expectedParent) {
                ::_exit(126);
            }
        });
    }
#endif

    QString sanitizedAppSocketSuffix(const QString& appId)
    {
        if (appId.isEmpty() || appId == QLatin1String("org.keepassxc.KeePassXC")) {
            return {};
        }
        if (appId.endsWith(QLatin1String(".Modern"), Qt::CaseInsensitive)) {
            return QStringLiteral("modern");
        }
        QString out;
        out.reserve(24);
        for (const QChar ch : appId.toLower()) {
            if (ch.isLetterOrNumber() || ch == QLatin1Char('-') || ch == QLatin1Char('_')) {
                out.append(ch);
            } else {
                out.append(QLatin1Char('-'));
            }
            if (out.size() >= 24) {
                break;
            }
        }
        while (out.endsWith(QLatin1Char('-'))) {
            out.chop(1);
        }
        return out;
    }

    QString shortFallbackRuntimeDir(const QString& sockName)
    {
#ifdef Q_OS_MACOS
        const QString homeSshDir = QDir::homePath() + QStringLiteral("/.keepassxc");
        if (QFile::encodeName(homeSshDir + QLatin1Char('/') + sockName).size() <= MaxUnixSocketPathBytes) {
            return homeSshDir;
        }
#else
        Q_UNUSED(sockName)
#endif
        return trimTrailingSlash(QDir::tempPath()) + QStringLiteral("/keepassxc-ssh-") + QString::number(::geteuid());
    }

    // Poll until ssh-agent accepts connections on targetPath or exits prematurely
    bool waitForSocketReady(QProcess* process, const QString& targetPath, QString& errorOut)
    {
        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < AgentStartupTimeoutMs) {
            if (process->waitForFinished(10)) {
                const QString stdErr = QString::fromLocal8Bit(process->readAllStandardError()).trimmed();
                errorOut = stdErr.isEmpty()
                               ? ManagedSSHAgent::tr("Managed ssh-agent exited unexpectedly during startup.")
                               : ManagedSSHAgent::tr("Managed ssh-agent failed to start: %1").arg(stdErr);
                unlinkSocketIfOwned(targetPath);
                return false;
            }
            if (probeLiveSocket(targetPath)) {
                return true;
            }
            QThread::msleep(10);
        }

        errorOut = ManagedSSHAgent::tr("Timed out waiting for managed ssh-agent to listen on %1.").arg(targetPath);
        process->terminate();
        if (!process->waitForFinished(AgentStopTimeoutMs)) {
            process->kill();
            process->waitForFinished(500);
        }
        unlinkSocketIfOwned(targetPath);
        return false;
    }
#endif // !Q_OS_WIN
} // namespace

ManagedSSHAgent::ManagedSSHAgent(QObject* parent)
    : QObject(parent)
{
}

ManagedSSHAgent::~ManagedSSHAgent()
{
    stop();
}

bool ManagedSSHAgent::isSupported()
{
#ifdef Q_OS_WIN
    return false;
#else
    return true;
#endif
}

QString ManagedSSHAgent::socketFileNameForCurrentApp()
{
#ifdef Q_OS_WIN
    return {};
#else
    const QString appId = QCoreApplication::instance()
                              ? QCoreApplication::instance()->property("KPXC_QUALIFIED_APPNAME").toString().trimmed()
                              : QString();
    if (appId == QLatin1String("io.github.wmdanor.KeePassWM")) {
        return QStringLiteral("keepasswm-ssh-agent.sock");
    }
    const QString suffix = sanitizedAppSocketSuffix(appId);
    if (suffix.isEmpty()) {
        return QStringLiteral("keepassxc-ssh-agent.sock");
    }
    return QStringLiteral("keepassxc-%1-ssh-agent.sock").arg(suffix);
#endif
}

QString ManagedSSHAgent::defaultSocketPath()
{
#ifdef Q_OS_WIN
    return {};
#else
    const QString sockName = socketFileNameForCurrentApp();
#ifndef Q_OS_MACOS
    const QString xdgRuntime = trimTrailingSlash(qEnvironmentVariable("XDG_RUNTIME_DIR").trimmed());
    if (!xdgRuntime.isEmpty() && !hasControlOrQuoteChar(xdgRuntime) && isSecureOwnedDirectory(xdgRuntime)) {
        const QString candidate = xdgRuntime + QLatin1Char('/') + sockName;
        if (QFile::encodeName(candidate).size() <= MaxUnixSocketPathBytes) {
            return candidate;
        }
    }
#endif
    return shortFallbackRuntimeDir(sockName) + QLatin1Char('/') + sockName;
#endif
}

QString ManagedSSHAgent::defaultIdentityAgentConfigValue()
{
#ifdef Q_OS_WIN
    return {};
#else
    const QString sockName = socketFileNameForCurrentApp();
#ifndef Q_OS_MACOS
    const QString xdgRuntime = trimTrailingSlash(qEnvironmentVariable("XDG_RUNTIME_DIR").trimmed());
    if (!xdgRuntime.isEmpty() && !hasControlOrQuoteChar(xdgRuntime) && isSecureOwnedDirectory(xdgRuntime)) {
        const QString candidate = xdgRuntime + QLatin1Char('/') + sockName;
        if (QFile::encodeName(candidate).size() <= MaxUnixSocketPathBytes) {
            return QStringLiteral("${XDG_RUNTIME_DIR}/%1").arg(sockName);
        }
    }
#else
    const QString homeSshDir = QDir::homePath() + QStringLiteral("/.keepassxc");
    if (QFile::encodeName(homeSshDir + QLatin1Char('/') + sockName).size() <= MaxUnixSocketPathBytes) {
        return QStringLiteral("~/.keepassxc/%1").arg(sockName);
    }
#endif
    return defaultSocketPath();
#endif
}

QString ManagedSSHAgent::findSshAgentBinary()
{
#ifdef Q_OS_WIN
    return {};
#else
    QString bin = QStandardPaths::findExecutable(QStringLiteral("ssh-agent"));
    if (!bin.isEmpty()) {
        return bin;
    }
    const QStringList candidates = {QStringLiteral("/usr/bin/ssh-agent"), QStringLiteral("/bin/ssh-agent")};
    for (const QString& candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.exists() && info.isFile() && info.isExecutable()) {
            return candidate;
        }
    }
    return {};
#endif
}

bool ManagedSSHAgent::start(const QString& customSocketPath)
{
#ifdef Q_OS_WIN
    Q_UNUSED(customSocketPath)
    m_error = tr("KeePassXC-managed OpenSSH ssh-agent is only supported on Linux and macOS.");
    return false;
#else
    const QString desiredRaw = customSocketPath.trimmed().isEmpty() ? defaultSocketPath() : customSocketPath.trimmed();
    const QString cleanDesired = trimTrailingSlash(desiredRaw);
    if (isRunning() && cleanDesired == m_activeSocketPath && probeLiveSocket(m_activeSocketPath)) {
        m_error.clear();
        return true;
    }

    stop();
    m_error.clear();

    // Locate OpenSSH ssh-agent executable and verify safe 0700 parent dir + socket path
    const QString agentBinary = findSshAgentBinary();
    if (agentBinary.isEmpty()) {
        m_error = tr("Could not find the OpenSSH ssh-agent binary. Install openssh-client and try again.");
        return false;
    }

    QString targetPath;
    if (!prepareSocketPath(cleanDesired, targetPath, m_error)) {
        return false;
    }

    // Isolate child environment so agent never inherits an ambient SSH_AUTH_SOCK
    QScopedPointer<QProcess> process(new QProcess());
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.remove(QStringLiteral("SSH_AUTH_SOCK"));
    process->setProcessEnvironment(env);

#ifdef Q_OS_LINUX
    configureLinuxChildDeathSignal(process.data());
    const QStringList args = {QStringLiteral("-D"), QStringLiteral("-a"), targetPath};
#else
    QString catBinary = QStandardPaths::findExecutable(QStringLiteral("cat"));
    if (catBinary.isEmpty() && QFileInfo::exists(QStringLiteral("/bin/cat"))) {
        catBinary = QStringLiteral("/bin/cat");
    }
    const QStringList args = catBinary.isEmpty() ? QStringList{QStringLiteral("-D"), QStringLiteral("-a"), targetPath}
                                                 : QStringList{QStringLiteral("-a"), targetPath, catBinary};
#endif

    // Launch ssh-agent directly without a shell and wait until socket accepts connections
    process->start(agentBinary, args, QIODevice::ReadWrite);
    if (!process->waitForStarted(AgentStartupTimeoutMs)) {
        m_error = tr("Failed to start managed ssh-agent (%1): %2").arg(agentBinary, process->errorString());
        unlinkSocketIfOwned(targetPath);
        return false;
    }
#ifdef Q_OS_LINUX
    process->closeWriteChannel();
#else
    if (catBinary.isEmpty()) {
        process->closeWriteChannel();
    }
#endif

    if (!waitForSocketReady(process.data(), targetPath, m_error)) {
        return false;
    }

    m_activeSocketPath = targetPath;
    m_process.reset(process.take());

    // Clear active state and unlink socket if child ssh-agent terminates unexpectedly
    connect(m_process.data(),
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this,
            [this](int exitCode, QProcess::ExitStatus exitStatus) {
                if (m_stopping) {
                    return;
                }
                const QString socket = m_activeSocketPath;
                m_activeSocketPath.clear();
                unlinkSocketIfOwned(socket);
                m_error = (exitStatus == QProcess::CrashExit)
                              ? tr("Managed ssh-agent crashed unexpectedly.")
                              : tr("Managed ssh-agent exited unexpectedly (code %1).").arg(exitCode);
                emit stoppedUnexpectedly(m_error);
            });

    return true;
#endif
}

void ManagedSSHAgent::stop()
{
#ifndef Q_OS_WIN
    m_stopping = true;
    const QString socket = m_activeSocketPath;
    m_activeSocketPath.clear();

    if (m_process) {
        m_process->disconnect(this);
        m_process->closeWriteChannel();
        if (m_process->state() != QProcess::NotRunning) {
            m_process->terminate();
            if (!m_process->waitForFinished(AgentStopTimeoutMs)) {
                m_process->kill();
                m_process->waitForFinished(500);
            }
        }
        m_process.reset();
    }

    unlinkSocketIfOwned(socket);
    m_stopping = false;
#endif
}

bool ManagedSSHAgent::isRunning() const
{
#ifdef Q_OS_WIN
    return false;
#else
    return m_process && m_process->state() == QProcess::Running && !m_activeSocketPath.isEmpty();
#endif
}

QString ManagedSSHAgent::socketPath() const
{
#ifdef Q_OS_WIN
    return {};
#else
    return m_activeSocketPath;
#endif
}

QString ManagedSSHAgent::errorString() const
{
    return m_error;
}

qint64 ManagedSSHAgent::processId() const
{
#ifdef Q_OS_WIN
    return 0;
#else
    return m_process ? m_process->processId() : 0;
#endif
}
