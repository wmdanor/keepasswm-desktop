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

#include "RemoteProcess.h"

#include "config-keepassx.h"
#if !defined(Q_OS_WIN)
#include <QProcessEnvironment>
#if defined(KPXC_FEATURE_SSHAGENT)
#include "sshagent/SSHAgent.h"
#endif
#endif
#include <QTemporaryDir>
#include <QUuid>

RemoteProcess::RemoteProcess(QObject* parent)
    : m_process(new QProcess(parent))
{
}

RemoteProcess::~RemoteProcess()
{
}

void RemoteProcess::setTempFileLocation(const QString& tempFile)
{
    m_tempFileLocation = tempFile;
}

void RemoteProcess::setForwardSshAgent(bool forward)
{
    m_forwardSshAgent = forward;
}

void RemoteProcess::start(const QString& command)
{
    // Split first, so that spaces or quotes in the temporary path cannot change the arguments
    QStringList cmdList = QProcess::splitCommand(command);
    for (auto& arg : cmdList) {
        arg = resolveTemplateVariables(arg);
    }
    if (!cmdList.isEmpty()) {
        const QString program = cmdList.takeFirst();
#if !defined(Q_OS_WIN)
        auto env = QProcessEnvironment::systemEnvironment();
#if defined(KPXC_FEATURE_SSHAGENT)
        if (m_forwardSshAgent && sshAgent() && sshAgent()->isEnabled()) {
            const QString sock = sshAgent()->socketPath(true);
            if (!sock.isEmpty()) {
                env.insert(QStringLiteral("SSH_AUTH_SOCK"), sock);
            }
        } else if (!m_forwardSshAgent) {
            env.remove(QStringLiteral("SSH_AUTH_SOCK"));
        }
#else
        if (!m_forwardSshAgent) {
            env.remove(QStringLiteral("SSH_AUTH_SOCK"));
        }
#endif
        m_process->setProcessEnvironment(env);
#endif
        m_process->start(program, cmdList);
    }

    m_process->waitForStarted();
}

qint64 RemoteProcess::write(const QString& input)
{
    auto resolved = resolveTemplateVariables(input);
    return m_process->write(resolved.toUtf8());
}

bool RemoteProcess::waitForBytesWritten()
{
    return m_process->waitForBytesWritten();
}

void RemoteProcess::closeWriteChannel()
{
    m_process->closeWriteChannel();
}

bool RemoteProcess::waitForFinished(int msecs)
{
    return m_process->waitForFinished(msecs);
}

int RemoteProcess::exitCode() const
{
    return m_process->exitCode();
}

QString RemoteProcess::readOutput()
{
    return m_process->readAllStandardOutput();
}

QString RemoteProcess::readError()
{
    return m_process->readAllStandardError();
}

void RemoteProcess::kill() const
{
    m_process->kill();
}

QString RemoteProcess::resolveTemplateVariables(const QString& input) const
{
    QString resolved = input;
    return resolved.replace("{TEMP_DATABASE}", m_tempFileLocation);
}
