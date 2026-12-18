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

#ifndef KEEPASSXC_MANAGEDSSHAGENT_H
#define KEEPASSXC_MANAGEDSSHAGENT_H

#include <QObject>
#include <QScopedPointer>
#include <QString>

class QProcess;

/**
 * Supervises a dedicated OpenSSH ssh-agent child process tied to this
 * KeePassXC process so loaded SSH keys are automatically cleared on exit
 * or unexpected termination (including SIGKILL on Linux and pipe EOF on
 * other POSIX platforms).
 */
class ManagedSSHAgent : public QObject
{
    Q_OBJECT

public:
    explicit ManagedSSHAgent(QObject* parent = nullptr);
    ~ManagedSSHAgent() override;

    static bool isSupported();
    static QString socketFileNameForCurrentApp();
    static QString defaultSocketPath();
    static QString defaultIdentityAgentConfigValue();
    static QString findSshAgentBinary();

    bool start(const QString& customSocketPath = {});
    void stop();

    bool isRunning() const;
    QString socketPath() const;
    QString errorString() const;
    qint64 processId() const;

signals:
    void stoppedUnexpectedly(const QString& reason);

private:
    QScopedPointer<QProcess> m_process;
    QString m_activeSocketPath;
    QString m_error;
    bool m_stopping = false;
};

#endif // KEEPASSXC_MANAGEDSSHAGENT_H
