/*
 *  Copyright (C) 2023 KeePassXC Team <team@keepassxc.org>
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

#include "RemoteHandler.h"

#include "RemoteProcess.h"
#include "RemoteSettings.h"

#include "core/AsyncTask.h"
#include "core/Database.h"

#include <QMutex>
#include <QTemporaryDir>

#include <memory>
#include <vector>

namespace
{
    // Each download gets its own folder that only the current user can open, whatever permissions the
    // download command gives the file. The file is used after download() returns, so the folders are kept until
    // removeDownload() or exit.
    QMutex tempDirsMutex;
    std::vector<std::unique_ptr<QTemporaryDir>> tempDirs;

    QString downloadPath(const QTemporaryDir& tempDir)
    {
        return QDir::toNativeSeparators(tempDir.filePath("RemoteDatabase.kdbx"));
    }

    QString getTempFileLocation()
    {
        auto tempDir = std::make_unique<QTemporaryDir>();
        if (!tempDir->isValid()) {
            return {};
        }
        const auto filePath = downloadPath(*tempDir);
        QMutexLocker locker(&tempDirsMutex);
        tempDirs.push_back(std::move(tempDir));
        return filePath;
    }

    QString processDetail(const RemoteHandler::RemoteResult& result)
    {
        QString detail = result.stdError.trimmed();
        if (detail.isEmpty()) {
            detail = result.stdOutput.trimmed();
        }
        if (detail.size() > 500) {
            detail.truncate(500);
            detail += QStringLiteral("…");
        }
        return detail;
    }
} // namespace

std::function<QScopedPointer<RemoteProcess>(QObject*)> RemoteHandler::m_createRemoteProcess([](QObject* parent) {
    return QScopedPointer<RemoteProcess>(new RemoteProcess(parent));
});

RemoteHandler::RemoteHandler(QObject* parent)
    : QObject(parent)
{
}

void RemoteHandler::setRemoteProcessFunc(std::function<QScopedPointer<RemoteProcess>(QObject*)> func)
{
    m_createRemoteProcess = std::move(func);
}

void RemoteHandler::removeDownload(const QString& filePath)
{
    QMutexLocker locker(&tempDirsMutex);
    std::erase_if(tempDirs, [&filePath](const auto& tempDir) { return downloadPath(*tempDir) == filePath; });
}

void RemoteHandler::setForwardSshAgent(bool forward)
{
    m_forwardSshAgent = forward;
}

RemoteHandler::RemoteResult RemoteHandler::download(const RemoteParams* params)
{
    const bool forwardSshAgent = m_forwardSshAgent;
    return AsyncTask::runAndWaitForFuture([params, forwardSshAgent] {
        RemoteResult result;
        if (!params) {
            result.success = false;
            result.errorMessage = tr("Invalid download parameters provided.");
            return result;
        }

        auto filePath = getTempFileLocation();
        if (filePath.isEmpty()) {
            result.success = false;
            result.errorMessage = tr("Unable to create a temporary folder for the download.");
            return result;
        }
        auto remoteProcess = m_createRemoteProcess(nullptr); // use nullptr parent, otherwise there is a warning
        remoteProcess->setTempFileLocation(filePath);
        remoteProcess->setForwardSshAgent(forwardSshAgent);
        remoteProcess->start(params->downloadCommand);
        if (!params->downloadInput.isEmpty()) {
            remoteProcess->write(params->downloadInput + "\n");
            remoteProcess->waitForBytesWritten();
            remoteProcess->closeWriteChannel();
        }

        bool finished = remoteProcess->waitForFinished(params->downloadTimeoutMsec);
        int statusCode = remoteProcess->exitCode();

        result.stdOutput = remoteProcess->readOutput();
        result.stdError = remoteProcess->readError();

        if (finished && statusCode == 0) {
            // Check if the file actually downloaded
            QFileInfo fileInfo(filePath);
            if (!fileInfo.exists() || fileInfo.size() == 0) {
                result.success = false;
                result.errorMessage = tr("Command `%1` failed to download database.").arg(params->downloadCommand);
            } else {
                result.success = true;
                result.filePath = filePath;
            }
        } else if (finished) {
            const QString detail = processDetail(result);
            result.success = false;
            result.errorMessage =
                tr("Command `%1` exited with status code: %2").arg(params->downloadCommand).arg(statusCode)
                + (detail.isEmpty() ? QString() : tr("\n%1").arg(detail));
        } else {
            remoteProcess->kill();
            result.success = false;
            result.errorMessage =
                tr("Command `%1` did not finish in time. Process was killed.").arg(params->downloadCommand);
        }
        if (!result.success) {
            removeDownload(filePath);
        }

        return result;
    });
}

RemoteHandler::RemoteResult RemoteHandler::upload(const QString& filePath, const RemoteParams* params)
{
    const bool forwardSshAgent = m_forwardSshAgent;
    return AsyncTask::runAndWaitForFuture([filePath, params, forwardSshAgent] {
        RemoteResult result;
        if (!params) {
            result.success = false;
            result.errorMessage = tr("Invalid database pointer or upload parameters provided.");
            return result;
        }

        auto remoteProcess = m_createRemoteProcess(nullptr); // use nullptr parent, otherwise there is a warning
        remoteProcess->setTempFileLocation(filePath);
        remoteProcess->setForwardSshAgent(forwardSshAgent);
        remoteProcess->start(params->uploadCommand);
        if (!params->uploadInput.isEmpty()) {
            remoteProcess->write(params->uploadInput + "\n");
            remoteProcess->waitForBytesWritten();
            remoteProcess->closeWriteChannel();
        }

        bool finished = remoteProcess->waitForFinished(params->uploadTimeoutMsec);
        int statusCode = remoteProcess->exitCode();

        result.stdOutput = remoteProcess->readOutput();
        result.stdError = remoteProcess->readError();

        if (finished && statusCode == 0) {
            result.success = true;
        } else if (finished) {
            const QString detail = processDetail(result);
            result.success = false;
            result.errorMessage = tr("Failed to upload merged database. Command `%1` exited with status code: %2")
                                      .arg(params->uploadCommand)
                                      .arg(statusCode)
                                  + (detail.isEmpty() ? QString() : tr("\n%1").arg(detail));
        } else {
            remoteProcess->kill();
            result.success = false;
            result.errorMessage =
                tr("Failed to upload merged database. Command `%1` did not finish in time. Process was killed.")
                    .arg(params->uploadCommand);
        }

        return result;
    });
}
