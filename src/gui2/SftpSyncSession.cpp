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

#include "SftpSyncSession.h"

#include "RemoteSyncState.h"
#include "gui/remote/RemoteProcess.h"
#include "gui/remote/RemoteSettings.h"

#include <QCommandLineParser>
#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTimer>
#include <QUuid>

namespace
{
    const QString TempDatabase = QStringLiteral("{TEMP_DATABASE}");
    // `lpwd` needs no answer from the server, so its output marks the end of the commands before it
    const QString EndMarkerCommand = QStringLiteral("lpwd");

    bool hasEndMarker(const QString& output)
    {
        static const QRegularExpression marker(QStringLiteral("^Local working directory:.*\\n"),
                                               QRegularExpression::MultilineOption);
        return marker.match(output).hasMatch();
    }

    struct Command
    {
        QString program;
        QStringList options;
        QStringList positional;
    };

    std::optional<Command> parseCommand(const QString& commandLine)
    {
        auto arguments = QProcess::splitCommand(commandLine);
        if (arguments.isEmpty()) {
            return {};
        }
        Command command;
        const QFileInfo program(arguments.first());
        const auto name = program.fileName();
        if (name == QLatin1String("scp")) {
            // sftp is installed next to scp
            command.program = arguments.first().chopped(3) + QStringLiteral("sftp");
        } else if (name == QLatin1String("sftp")) {
            command.program = arguments.first();
        } else {
            return {};
        }

        // Options with the same meaning in both programs. Any other option makes the parser fail.
        QCommandLineParser parser;
        const QStringList switches{"4", "6", "C", "q"};
        const QStringList valueOptions{"F", "J", "P", "S", "i", "l", "o"};
        for (const auto& option : switches) {
            parser.addOption(QCommandLineOption(option));
        }
        for (const auto& option : valueOptions) {
            parser.addOption(QCommandLineOption(option, {}, QStringLiteral("value")));
        }
        if (name == QLatin1String("sftp")) {
            parser.addOption(QCommandLineOption(QStringLiteral("b"), {}, QStringLiteral("value")));
        } else {
            parser.addOption(QCommandLineOption(QStringLiteral("p")));
        }
        if (!parser.parse(arguments)) {
            return {};
        }
        if (name == QLatin1String("sftp") && parser.isSet(QStringLiteral("b"))
            && parser.values(QStringLiteral("b")) != QStringList{"-"}) {
            return {};
        }
        for (const auto& option : switches) {
            if (parser.isSet(option)) {
                command.options << QStringLiteral("-") + option;
            }
        }
        for (const auto& option : valueOptions) {
            for (const auto& value : parser.values(option)) {
                command.options << QStringLiteral("-") + option << value;
            }
        }
        command.positional = parser.positionalArguments();
        return command;
    }

    // Empty for every path that scp, sftp or a remote shell could read differently
    QString plainRemotePath(QString path)
    {
        static const QRegularExpression special(QStringLiteral("[\\x00-\\x1f\\x7f\\\\\"'`$*?\\[\\]{}|&;<>()!#]"));
        if (path.startsWith(QLatin1String("~/"))) {
            path = path.mid(2);
        }
        if (path.isEmpty() || path.startsWith(QLatin1Char('~')) || path.startsWith(QLatin1Char('-'))
            || path.endsWith(QLatin1Char('/')) || path.contains(special)) {
            return {};
        }
        return path;
    }

    bool setRemoteFile(SftpSyncSession::Target& target, const QString& argument)
    {
        // An IPv6 address is written in brackets
        const auto hostEnd = qMax(0, argument.indexOf(QLatin1String("]:")));
        const auto colon = argument.indexOf(QLatin1Char(':'), hostEnd);
        if (colon <= 0 || argument.contains(QLatin1String("://"))) {
            return false;
        }
        target.host = argument.left(colon);
        const auto path = plainRemotePath(argument.mid(colon + 1));
        if (target.host.contains(QLatin1Char('/')) || path.isEmpty()) {
            return false;
        }
        target.path = path;
        return true;
    }

    std::optional<SftpSyncSession::Target> parseTarget(const QString& commandLine, const QString& input, bool upload)
    {
        const auto command = parseCommand(commandLine);
        if (!command) {
            return {};
        }
        SftpSyncSession::Target target;
        target.program = command->program;
        target.options = command->options;

        if (command->positional.size() == 2) {
            // scp host:path {TEMP_DATABASE}
            const auto& local = command->positional.at(upload ? 0 : 1);
            const auto& remote = command->positional.at(upload ? 1 : 0);
            if (local != TempDatabase || !input.trimmed().isEmpty() || !setRemoteFile(target, remote)) {
                return {};
            }
            return target;
        }

        // sftp host, with "get path {TEMP_DATABASE}" as input
        if (command->positional.size() != 1) {
            return {};
        }
        target.host = command->positional.first();
        if (target.host.contains(QLatin1String("://")) || target.host.contains(QLatin1Char('/'))
            || (target.host.contains(QLatin1Char(':')) && !target.host.endsWith(QLatin1Char(']')))) {
            return {};
        }
        auto lines = input.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (auto& line : lines) {
            line = line.trimmed();
        }
        lines.removeAll(QString());
        if (!lines.isEmpty() && QStringList{"exit", "bye", "quit"}.contains(lines.constLast(), Qt::CaseInsensitive)) {
            lines.removeLast();
        }
        if (lines.size() != 1 || lines.first().contains(QLatin1Char('\\'))) {
            return {};
        }
        const auto words = QProcess::splitCommand(lines.first());
        if (words.size() != 3 || words.first() != (upload ? QLatin1String("put") : QLatin1String("get"))
            || words.at(upload ? 1 : 2) != TempDatabase) {
            return {};
        }
        const auto path = plainRemotePath(words.at(upload ? 2 : 1));
        if (path.isEmpty()) {
            return {};
        }
        target.path = path;
        return target;
    }

    QString quoted(QString path)
    {
        path.replace(QLatin1Char('\\'), QLatin1String("\\\\")).replace(QLatin1Char('"'), QLatin1String("\\\""));
        return QStringLiteral("\"%1\"").arg(path);
    }

    QString quotedLocal(const QString& path)
    {
        return quoted(QDir::fromNativeSeparators(path));
    }

    // Different for each computer, so that two of them never write to the same file. It stays the same on this
    // computer, so that the next upload cleans up after an interrupted one.
    QString uploadPathFor(const QString& path)
    {
        QByteArray id = QSysInfo::machineUniqueId();
        if (id.isEmpty()) {
            id = QUuid::createUuid().toByteArray();
        }
        const auto hash =
            QCryptographicHash::hash("KeePassWM sync " + id + QDir::homePath().toUtf8(), QCryptographicHash::Sha256);
        return QStringLiteral("%1.%2.tmp").arg(path, QString::fromLatin1(hash.toHex().left(12)));
    }
} // namespace

std::optional<SftpSyncSession::Target> SftpSyncSession::targetFor(const RemoteParams& params)
{
    const auto download = parseTarget(params.downloadCommand, params.downloadInput, false);
    const auto upload = parseTarget(params.uploadCommand, params.uploadInput, true);
    if (!download || !upload || download->program != upload->program || download->options != upload->options
        || download->host != upload->host || download->path != upload->path) {
        return {};
    }
    return download;
}

SftpSyncSession::SftpSyncSession(Target target)
    : m_target(std::move(target))
{
}

SftpSyncSession::~SftpSyncSession()
{
    if (m_process.state() == QProcess::NotRunning) {
        return;
    }
    m_process.closeWriteChannel();
    if (!m_process.waitForFinished(1000)) {
        m_process.kill();
        m_process.waitForFinished(1000);
    }
}

QString SftpSyncSession::failureText(const QString& fallback)
{
    auto detail = QString::fromLocal8Bit(m_process.readAllStandardError()).trimmed();
    if (detail.size() > 500) {
        detail.truncate(500);
        detail += QStringLiteral("…");
    }
    return detail.isEmpty() ? fallback : QStringLiteral("%1\n%2").arg(fallback, detail);
}

bool SftpSyncSession::ensureStarted(int timeoutMsec, QString* error)
{
    if (m_process.state() == QProcess::Running) {
        return true;
    }
    // "-b -" stops at the first command that fails. It would also turn off questions from ssh, which
    // the original commands allow. For ssh options, the first value counts.
    const auto arguments = m_target.options
                           + QStringList{QStringLiteral("-o"),
                                         QStringLiteral("BatchMode=no"),
                                         QStringLiteral("-b"),
                                         QStringLiteral("-"),
                                         m_target.host};
    m_output.clear();
    m_process.setProcessEnvironment(RemoteProcess::processEnvironment());
    m_process.start(m_target.program, arguments);
    if (!m_process.waitForStarted(timeoutMsec)) {
        *error = tr("Could not start `%1`: %2").arg(m_target.program, m_process.errorString());
        return false;
    }
    return true;
}

bool SftpSyncSession::run(const QString& command, int timeoutMsec, QString* error)
{
    m_process.readAllStandardError();
    m_output.clear();
    m_process.write(QStringLiteral("%1\n%2\n").arg(command, EndMarkerCommand).toUtf8());

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    bool done = false;
    const auto readOutput = [&] {
        m_output += QString::fromUtf8(m_process.readAllStandardOutput());
        if (hasEndMarker(m_output)) {
            done = true;
            loop.quit();
        }
    };
    QObject::connect(&m_process, &QProcess::readyReadStandardOutput, &loop, readOutput);
    QObject::connect(&m_process, &QProcess::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    timer.start(timeoutMsec);
    readOutput();
    if (!done && m_process.state() == QProcess::Running) {
        loop.exec();
    }
    if (done) {
        return true;
    }
    if (m_process.state() == QProcess::Running) {
        m_process.kill();
        m_process.waitForFinished(1000);
        *error = tr("The connection to %1 did not finish in time.").arg(m_target.host);
    } else {
        *error = failureText(tr("The connection to %1 failed.").arg(m_target.host));
    }
    return false;
}

bool SftpSyncSession::fetch(const QString& localPath, int timeoutMsec, QString* error)
{
    // -p also copies the permissions, which replace() then gives to the new file
    if (!run(QStringLiteral("get -p %1 %2").arg(quoted(m_target.path), quotedLocal(localPath)), timeoutMsec, error)) {
        return false;
    }
    m_permissions = QFile::permissions(localPath);
    return true;
}

bool SftpSyncSession::download(const QString& localPath, int timeoutMsec, QString* error)
{
    if (!ensureStarted(timeoutMsec, error) || !fetch(localPath, timeoutMsec, error)) {
        return false;
    }
    if (QFileInfo(localPath).size() == 0) {
        *error = tr("The database on %1 is empty.").arg(m_target.host);
        return false;
    }
    return true;
}

bool SftpSyncSession::isSymbolicLink(int timeoutMsec)
{
    // sftp follows links when it lists a single file, so list the folder. The leading "-" ignores errors.
    const auto slash = m_target.path.lastIndexOf(QLatin1Char('/'));
    const auto folder = slash < 0 ? QStringLiteral(".") : m_target.path.left(slash + 1);
    const auto name = m_target.path.mid(slash + 1);
    QString error;
    if (!run(QStringLiteral("-ls -la %1").arg(quoted(folder)), timeoutMsec, &error)) {
        return false;
    }
    const auto lines = m_output.split(QLatin1Char('\n'));
    for (const auto& line : lines) {
        const auto entry = line.trimmed();
        // Depending on the server and the folder, the name comes with or without the path
        if (entry.startsWith(QLatin1Char('l'))
            && (entry.endsWith(QLatin1Char(' ') + name) || entry.endsWith(QLatin1Char('/') + name))) {
            return true;
        }
    }
    return false;
}

SftpSyncSession::ReplaceResult SftpSyncSession::replace(const QString& localPath,
                                                        const QString& expectedSha256,
                                                        const QString& checkPath,
                                                        int timeoutMsec,
                                                        QString* error)
{
    // The session has to be the one that downloaded the file. A lost connection is an error, not a new start.
    if (m_process.state() != QProcess::Running) {
        *error = failureText(tr("The connection to %1 was lost.").arg(m_target.host));
        return ReplaceResult::Failed;
    }

    const auto uploadPath = quoted(uploadPathFor(m_target.path));
    const auto removeUpload = QStringLiteral("-rm %1").arg(uploadPath);
    // Remove a leftover first. A connection that is still open on the server could otherwise write into the new file.
    if (!run(removeUpload, timeoutMsec, error)) {
        return ReplaceResult::Failed;
    }
    QFile::setPermissions(localPath, m_permissions);

    // -f writes the file to the server's disk before it replaces the old one, -p keeps the permissions
    if (!run(QStringLiteral("put -fp %1 %2").arg(quotedLocal(localPath), uploadPath), timeoutMsec, error)
        || !fetch(checkPath, timeoutMsec, error)) {
        return ReplaceResult::Failed;
    }

    const auto currentSha256 = RemoteSyncState::computeFileSha256(checkPath);
    if (currentSha256.isEmpty() || currentSha256 != expectedSha256) {
        QString ignored;
        run(removeUpload, timeoutMsec, &ignored);
        return ReplaceResult::ChangedOnServer;
    }

    // sftp replaces the old file in one step if the server can, and fails without a change if it cannot
    if (!run(QStringLiteral("rename %1 %2").arg(uploadPath, quoted(m_target.path)), timeoutMsec, error)) {
        return ReplaceResult::Failed;
    }
    return ReplaceResult::Replaced;
}
