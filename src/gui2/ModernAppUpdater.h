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

#ifndef KEEPASSXC_MODERNAPPUPDATER_H
#define KEEPASSXC_MODERNAPPUPDATER_H

#include "ModernReleaseUpdateHelper.h"
#include "config-keepassx.h"

#include <QObject>
#include <QPointer>
#include <QTimer>

#include <functional>

class QCryptographicHash;
class QFile;
class QNetworkAccessManager;
class QNetworkReply;

class ModernAppUpdater : public QObject
{
    Q_OBJECT

public:
    explicit ModernAppUpdater(QObject* parent = nullptr, QNetworkAccessManager* nam = nullptr);
    ~ModernAppUpdater() override;

    bool isBusy() const;
    void fetchReleases(bool isAutoCheck = false);
    void startInstall(const ModernReleaseUpdateHelper::ReleaseInfo& release, const QString& explicitSavePath = {});
    void cancel();

    static bool
    atomicInstallVerifiedFile(const QString& stagedFilePath, const QString& targetPath, QString* errorOut = nullptr);

signals:
    void releasesFetched(const ModernReleaseUpdateHelper::ReleaseCatalog& catalog, bool isAutoCheck);
    void fetchFailed(const QString& errorMessage, bool isAutoCheck);
    void progressChanged(int percent, const QString& stageText);
    void installCompleted(const ModernReleaseUpdateHelper::ReleaseInfo& release,
                          const QString& installedPath,
                          bool shouldRestartInPlace);
    void installFailed(const QString& errorMessage);
    void installCanceled();

private:
#ifdef KPXC_FEATURE_UPDATES
    using BufferCallback = std::function<void(const QByteArray& data, int httpStatus, const QString& error)>;

    // Tries each address in turn until one is not 404
    void fetchReleasesFrom(QList<QUrl> apiUrls, bool isAutoCheck, quint64 opId);

    void startValidatedBufferGet(const QUrl& url,
                                 bool isApiJson,
                                 const QString& expectedTag,
                                 const QString& expectedAssetName,
                                 qint64 maxBytes,
                                 int hopsRemaining,
                                 quint64 opId,
                                 BufferCallback callback);

    void downloadAndVerifyAppImage(const ModernReleaseUpdateHelper::ReleaseInfo& release,
                                   const ModernReleaseUpdateHelper::SignedManifest& manifest,
                                   const QString& targetPath,
                                   bool restartInPlace,
                                   const QUrl& url,
                                   int hopsRemaining,
                                   quint64 opId);

    void finishInstallFailure(quint64 opId, const QString& message);
    void cleanupActiveResources();
    QString formatHttpError(QNetworkReply* reply, int statusCode) const;

    QNetworkAccessManager* m_nam = nullptr;
    QPointer<QNetworkReply> m_activeReply;
    QTimer m_stallTimer;
    QString m_stagedFilePath;
#endif
    bool m_busy = false;
    quint64 m_operationId = 0;
};

#endif // KEEPASSXC_MODERNAPPUPDATER_H
