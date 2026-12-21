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

#include "ModernAppUpdater.h"

#include "crypto/Random.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QScopeGuard>
#include <QStandardPaths>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>

#if defined(Q_OS_UNIX)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace
{
#if defined(Q_OS_UNIX)
    QString errnoMessage(const QString& action, int err)
    {
        return QStringLiteral("%1: %2").arg(action, QString::fromLocal8Bit(std::strerror(err)));
    }

    QString randomHex16()
    {
        return QString::fromLatin1(randomGen()->randomArray(8).toHex());
    }

    bool writeAllFd(int fd, const char* data, ssize_t len, int* errOut)
    {
        ssize_t written = 0;
        while (written < len) {
            const ssize_t n = ::write(fd, data + written, static_cast<size_t>(len - written));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errOut) {
                    *errOut = errno;
                }
                return false;
            }
            written += n;
        }
        return true;
    }

    QString ensurePrivateStagingDir(QString* errorOut)
    {
        const QString base = QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
        if (base.isEmpty()) {
            if (errorOut) {
                *errorOut = QStringLiteral("Could not determine cache directory for update staging.");
            }
            return {};
        }
        const QString dirPath = QDir(base).filePath(QStringLiteral("modern-updates"));
        const QFileInfo fi(dirPath);
        if (fi.exists() && (fi.isSymLink() || !fi.isDir())) {
            if (errorOut) {
                *errorOut = QStringLiteral("Update staging path is not a regular directory.");
            }
            return {};
        }
        if (!fi.exists() && !QDir().mkpath(dirPath)) {
            if (errorOut) {
                *errorOut = QStringLiteral("Failed to create update staging directory.");
            }
            return {};
        }
        const QByteArray dirBytes = QFile::encodeName(dirPath);
        if (::chmod(dirBytes.constData(), 0700) != 0) {
            if (errorOut) {
                *errorOut = errnoMessage(QStringLiteral("Failed to secure staging directory permissions"), errno);
            }
            return {};
        }
        return dirPath;
    }
#endif

#ifdef KPXC_FEATURE_UPDATES
    constexpr int ApiTimeoutMs = 30000;
    constexpr int StreamStallTimeoutMs = 60000;

    bool isRedirectStatus(int code)
    {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    bool isTrustedApiUrl(const QUrl& url)
    {
        const QUrl expected(QString::fromLatin1(ModernReleaseUpdateHelper::ReleasesApiUrl));
        return url.isValid() && url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) == 0
               && (url.port() == -1 || url.port() == 443) && url.userInfo().isEmpty() && !url.hasFragment()
               && url.host().compare(expected.host(), Qt::CaseInsensitive) == 0 && url.path() == expected.path()
               && url.query() == expected.query();
    }

    QNetworkRequest buildSafeRequest(const QUrl& url, bool isApiJson, bool sendApiHeaders)
    {
        QNetworkRequest req(url);
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        req.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        req.setRawHeader("User-Agent", QByteArray("KeePassXC-Modern/") + KEEPASSXC_VERSION);
        if (isApiJson && sendApiHeaders) {
            req.setRawHeader("Accept", "application/vnd.github+json");
            req.setRawHeader("X-GitHub-Api-Version", "2022-11-28");
        }
        return req;
    }
#endif
} // namespace

ModernAppUpdater::ModernAppUpdater(QObject* parent)
    : QObject(parent)
{
#ifdef KPXC_FEATURE_UPDATES
    m_nam = new QNetworkAccessManager(this);
    m_stallTimer.setSingleShot(true);
    m_stallTimer.setInterval(StreamStallTimeoutMs);
    connect(&m_stallTimer, &QTimer::timeout, this, [this] {
        if (m_activeReply) {
            m_activeReply->abort();
        }
    });
#endif
}

ModernAppUpdater::~ModernAppUpdater()
{
    cancel();
}

bool ModernAppUpdater::isBusy() const
{
    return m_busy;
}

void ModernAppUpdater::fetchReleases(bool isAutoCheck)
{
#ifndef KPXC_FEATURE_UPDATES
    emit fetchFailed(tr("In-app update checks are disabled in this build."), isAutoCheck);
    return;
#else
    if (m_busy) {
        return;
    }
    m_busy = true;
    const quint64 opId = ++m_operationId;
    const QUrl apiUrl(QString::fromLatin1(ModernReleaseUpdateHelper::ReleasesApiUrl));

    startValidatedBufferGet(
        apiUrl,
        true,
        {},
        {},
        ModernReleaseUpdateHelper::MaxApiJsonBytes,
        ModernReleaseUpdateHelper::MaxRedirectHops,
        opId,
        [this, opId, isAutoCheck](const QByteArray& data, int httpStatus, const QString& error) {
            if (opId != m_operationId) {
                return;
            }
            m_busy = false;
            if (!error.isEmpty()) {
                emit fetchFailed(error, isAutoCheck);
                return;
            }
            if (httpStatus != 200) {
                emit fetchFailed(tr("GitHub returned HTTP %1 while loading releases.").arg(httpStatus), isAutoCheck);
                return;
            }
            QString parseErr;
            const auto identity = ModernReleaseUpdateHelper::CurrentAppIdentity::current();
            const auto catalog = ModernReleaseUpdateHelper::parseReleasesJson(data, identity, &parseErr);
            if (!catalog.has_value()) {
                emit fetchFailed(parseErr, isAutoCheck);
                return;
            }
            emit releasesFetched(*catalog, isAutoCheck);
        });
#endif
}

void ModernAppUpdater::startInstall(const ModernReleaseUpdateHelper::ReleaseInfo& release,
                                    const QString& explicitSavePath)
{
#ifndef KPXC_FEATURE_UPDATES
    Q_UNUSED(release);
    Q_UNUSED(explicitSavePath);
    emit installFailed(tr("In-app updates are disabled in this build."));
    return;
#else
    if (m_busy) {
        return;
    }
    // Fail closed unless the build pins an Ed25519 key and the release carries signed metadata.
    const auto identity = ModernReleaseUpdateHelper::CurrentAppIdentity::current();
    if (!identity.hasPinnedKey()) {
        emit installFailed(tr("Release signing key is not configured in this build. Installation is disabled."));
        return;
    }
    if (!release.hasSigningAssets || !release.appImageAsset.isValid() || !release.manifestAsset.isValid()
        || !release.signatureAsset.isValid()) {
        emit installFailed(tr("This release is missing required signed manifest assets."));
        return;
    }

    // Validate destination path before initiating any network transfer.
    const bool restartInPlace = explicitSavePath.isEmpty();
    const QString targetPath = restartInPlace ? identity.appImagePath : explicitSavePath;
    if (restartInPlace && (!identity.runningFromAppImage || !identity.appImageWritable)) {
        emit installFailed(
            tr("Current installation is not a writable AppImage. Use Download Verified AppImage instead."));
        return;
    }
    if (targetPath.isEmpty()) {
        emit installFailed(tr("No destination path selected for the verified AppImage."));
        return;
    }
    const QFileInfo targetInfo(targetPath);
    if (targetInfo.isSymLink() || (targetInfo.exists() && !targetInfo.isFile())) {
        emit installFailed(tr("Destination path must be a regular file, not a symlink or directory."));
        return;
    }

    // Guard async callbacks with a monotonic opId so cancel() invalidates in-flight steps.
    m_busy = true;
    const quint64 opId = ++m_operationId;
    emit progressChanged(5, tr("Downloading signed release manifest…"));

    // Step 1: fetch the bounded manifest JSON before requesting the signature or AppImage.
    startValidatedBufferGet(
        release.manifestAsset.downloadUrl,
        false,
        release.tagName,
        release.manifestAsset.name,
        ModernReleaseUpdateHelper::MaxManifestBytes,
        ModernReleaseUpdateHelper::MaxRedirectHops,
        opId,
        [this, opId, release, identity, targetPath, restartInPlace](
            const QByteArray& manifestBytes, int statusCode, const QString& error) {
            if (opId != m_operationId) {
                return;
            }
            if (!error.isEmpty() || statusCode != 200) {
                finishInstallFailure(
                    opId,
                    error.isEmpty() ? tr("Failed to download release manifest (HTTP %1).").arg(statusCode) : error);
                return;
            }
            // Step 2: fetch detached Ed25519 signature and verify all manifest bindings prior to binary download.
            emit progressChanged(10, tr("Downloading Ed25519 signature…"));
            startValidatedBufferGet(
                release.signatureAsset.downloadUrl,
                false,
                release.tagName,
                release.signatureAsset.name,
                ModernReleaseUpdateHelper::MaxSignatureBytes,
                ModernReleaseUpdateHelper::MaxRedirectHops,
                opId,
                [this, opId, release, identity, manifestBytes, targetPath, restartInPlace](
                    const QByteArray& sigBytes, int sigStatus, const QString& sigError) {
                    if (opId != m_operationId) {
                        return;
                    }
                    if (!sigError.isEmpty() || sigStatus != 200) {
                        finishInstallFailure(opId,
                                             sigError.isEmpty()
                                                 ? tr("Failed to download release signature (HTTP %1).").arg(sigStatus)
                                                 : sigError);
                        return;
                    }
                    emit progressChanged(15, tr("Verifying Ed25519 signature…"));
                    ModernReleaseUpdateHelper::SignedManifest manifest;
                    QString verifyErr;
                    if (!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
                            manifestBytes, sigBytes, release, identity, &manifest, &verifyErr)) {
                        finishInstallFailure(opId, verifyErr);
                        return;
                    }
                    // Step 3: stream and verify the AppImage against the authenticated manifest.
                    downloadAndVerifyAppImage(release,
                                              manifest,
                                              targetPath,
                                              restartInPlace,
                                              release.appImageAsset.downloadUrl,
                                              ModernReleaseUpdateHelper::MaxRedirectHops,
                                              opId);
                });
        });
#endif
}

void ModernAppUpdater::cancel()
{
    ++m_operationId;
#ifdef KPXC_FEATURE_UPDATES
    const bool wasBusy = m_busy;
    cleanupActiveResources();
    m_busy = false;
    if (wasBusy) {
        emit installCanceled();
    }
#else
    m_busy = false;
#endif
}

bool ModernAppUpdater::atomicInstallVerifiedFile(const QString& stagedFilePath,
                                                 const QString& targetPath,
                                                 QString* errorOut)
{
#if !defined(Q_OS_UNIX)
    Q_UNUSED(stagedFilePath);
    Q_UNUSED(targetPath);
    if (errorOut) {
        *errorOut = QStringLiteral("Atomic AppImage replacement is only supported on Unix systems.");
    }
    return false;
#else
    if (stagedFilePath.isEmpty() || targetPath.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Invalid source or destination path.");
        }
        return false;
    }

    // Refuse symlinks or non-regular targets so replacement cannot traverse outside targetDir.
    const QFileInfo targetInfo(targetPath);
    if (targetInfo.isSymLink() || (targetInfo.exists() && !targetInfo.isFile())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Refusing to replace symlink or non-regular file.");
        }
        return false;
    }
    const QDir parentDir = targetInfo.dir();
    if (!parentDir.exists()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Destination directory does not exist.");
        }
        return false;
    }

    // Open staged binary with O_NOFOLLOW and verify it is a regular file.
    const QByteArray srcBytes = QFile::encodeName(stagedFilePath);
    const int srcFd = ::open(srcBytes.constData(), O_RDONLY | O_NOFOLLOW);
    if (srcFd < 0) {
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed to open verified staged AppImage"), errno);
        }
        return false;
    }
    const auto closeSrc = qScopeGuard([srcFd] { ::close(srcFd); });

    struct stat srcStat = {};
    if (::fstat(srcFd, &srcStat) != 0 || !S_ISREG(srcStat.st_mode)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Staged update file is not a regular file.");
        }
        return false;
    }

    // Use a hidden dotfile without .AppImage suffix so watched folders never see partial files.
    const QString partPath = parentDir.filePath(QStringLiteral(".keepassxc-modern-update-%1.part").arg(randomHex16()));
    const QByteArray partBytes = QFile::encodeName(partPath);
    const int dstFd = ::open(partBytes.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (dstFd < 0) {
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed to create temporary update file"), errno);
        }
        return false;
    }

    // Always remove the temp dotfile if any step fails before rename() commits.
    bool committed = false;
    const auto cleanupPart = qScopeGuard([dstFd, &partBytes, &committed] {
        if (dstFd >= 0 && !committed) {
            ::unlink(partBytes.constData());
        }
    });

    // Copy in fixed 64 KiB chunks while handling EINTR and partial writes.
    std::array<char, 65536> buf = {};
    while (true) {
        const ssize_t n = ::read(srcFd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(dstFd);
            if (errorOut) {
                *errorOut = errnoMessage(QStringLiteral("Failed reading staged update file"), errno);
            }
            return false;
        }
        if (n == 0) {
            break;
        }
        int writeErr = 0;
        if (!writeAllFd(dstFd, buf.data(), n, &writeErr)) {
            ::close(dstFd);
            if (errorOut) {
                *errorOut = errnoMessage(QStringLiteral("Failed writing temporary update file"), writeErr);
            }
            return false;
        }
    }

    // Flush contents and mark executable before swapping onto the target path.
    if (::fsync(dstFd) != 0) {
        const int err = errno;
        ::close(dstFd);
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed flushing temporary update file"), err);
        }
        return false;
    }
    if (::fchmod(dstFd, 0755) != 0) {
        const int err = errno;
        ::close(dstFd);
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed setting executable permissions on update"), err);
        }
        return false;
    }
    if (::close(dstFd) != 0) {
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed closing temporary update file"), errno);
        }
        return false;
    }

    // Atomically replace target and fsync parent directory metadata (best effort).
    const QByteArray targetBytes = QFile::encodeName(targetInfo.absoluteFilePath());
    if (::rename(partBytes.constData(), targetBytes.constData()) != 0) {
        const int err = errno;
        ::unlink(partBytes.constData());
        if (errorOut) {
            *errorOut = errnoMessage(QStringLiteral("Failed to atomically replace AppImage"), err);
        }
        return false;
    }
    committed = true;

    const QByteArray parentBytes = QFile::encodeName(parentDir.absolutePath());
    const int dirFd = ::open(parentBytes.constData(), O_RDONLY | O_DIRECTORY);
    if (dirFd >= 0) {
        ::fsync(dirFd);
        ::close(dirFd);
    }
    return true;
#endif
}

#ifdef KPXC_FEATURE_UPDATES
void ModernAppUpdater::startValidatedBufferGet(const QUrl& url,
                                               bool isApiJson,
                                               const QString& expectedTag,
                                               const QString& expectedAssetName,
                                               qint64 maxBytes,
                                               int hopsRemaining,
                                               quint64 opId,
                                               BufferCallback callback)
{
    // Validate each initial URL and redirect hop against strict HTTPS allowlists.
    const bool validUrl =
        isApiJson ? isTrustedApiUrl(url)
                  : ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(url, expectedTag, expectedAssetName);
    if (!validUrl) {
        callback({}, 0, tr("Blocked untrusted download URL."));
        return;
    }

    // Send GitHub API headers only to GitHub hosts, never to redirected CDN origins.
    const bool isGitHubHost = url.host().compare(QLatin1String("github.com"), Qt::CaseInsensitive) == 0
                              || url.host().compare(QLatin1String("api.github.com"), Qt::CaseInsensitive) == 0;
    QNetworkRequest req = buildSafeRequest(url, isApiJson, isGitHubHost);
    req.setTransferTimeout(ApiTimeoutMs);

    QNetworkReply* reply = m_nam->get(req);
    m_activeReply = reply;

    auto buffer = std::make_shared<QByteArray>();
    auto oversized = std::make_shared<bool>(false);

    // Abort immediately if the streamed response exceeds the caller-specified byte cap.
    connect(reply, &QNetworkReply::readyRead, this, [reply, buffer, oversized, maxBytes] {
        if (*oversized) {
            reply->readAll();
            return;
        }
        const QByteArray chunk = reply->readAll();
        if (buffer->size() + chunk.size() > maxBytes) {
            *oversized = true;
            buffer->clear();
            reply->abort();
            return;
        }
        buffer->append(chunk);
    });

    connect(reply,
            &QNetworkReply::finished,
            this,
            [this,
             reply,
             buffer,
             oversized,
             isApiJson,
             expectedTag,
             expectedAssetName,
             maxBytes,
             hopsRemaining,
             opId,
             callback = std::move(callback)]() mutable {
                const auto cleanup = qScopeGuard([reply] { reply->deleteLater(); });
                if (opId != m_operationId) {
                    return;
                }
                m_activeReply = nullptr;

                if (*oversized) {
                    callback({}, 0, tr("Server response exceeded maximum allowed size."));
                    return;
                }
                // Follow redirects manually with a bounded hop count; block redirects on the API endpoint.
                const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                if (isRedirectStatus(statusCode)) {
                    if (isApiJson) {
                        callback({}, statusCode, tr("Blocked unexpected redirect from GitHub Releases API."));
                        return;
                    }
                    if (hopsRemaining <= 0) {
                        callback({}, statusCode, tr("Too many redirects while downloading release metadata."));
                        return;
                    }
                    const QUrl nextUrl =
                        reply->url().resolved(QUrl(QString::fromUtf8(reply->rawHeader("Location")).trimmed()));
                    startValidatedBufferGet(nextUrl,
                                            false,
                                            expectedTag,
                                            expectedAssetName,
                                            maxBytes,
                                            hopsRemaining - 1,
                                            opId,
                                            std::move(callback));
                    return;
                }
                if (reply->error() != QNetworkReply::NoError) {
                    callback({}, statusCode, formatHttpError(reply, statusCode));
                    return;
                }
                const QByteArray tail = reply->readAll();
                if (buffer->size() + tail.size() > maxBytes) {
                    callback({}, 0, tr("Server response exceeded maximum allowed size."));
                    return;
                }
                buffer->append(tail);
                callback(*buffer, statusCode, {});
            });
}

void ModernAppUpdater::downloadAndVerifyAppImage(const ModernReleaseUpdateHelper::ReleaseInfo& release,
                                                 const ModernReleaseUpdateHelper::SignedManifest& manifest,
                                                 const QString& targetPath,
                                                 bool restartInPlace,
                                                 const QUrl& url,
                                                 int hopsRemaining,
                                                 quint64 opId)
{
    // Validate URL before opening the private staging file.
    if (!ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(url, release.tagName, manifest.assetName)) {
        finishInstallFailure(opId, tr("Blocked untrusted AppImage download URL."));
        return;
    }

#if !defined(Q_OS_UNIX)
    Q_UNUSED(targetPath);
    Q_UNUSED(restartInPlace);
    Q_UNUSED(hopsRemaining);
    finishInstallFailure(opId, tr("AppImage updates are only supported on Linux."));
    return;
#else
    // Create a mode-0700 cache dir and exclusive O_NOFOLLOW staging file.
    QString stageErr;
    const QString stagingDir = ensurePrivateStagingDir(&stageErr);
    if (stagingDir.isEmpty()) {
        finishInstallFailure(opId, stageErr);
        return;
    }

    const QString stagedPath = QDir(stagingDir).filePath(QStringLiteral("update-%1.staged").arg(randomHex16()));
    const QByteArray stagedBytes = QFile::encodeName(stagedPath);
    const int fd = ::open(stagedBytes.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        finishInstallFailure(opId, errnoMessage(QStringLiteral("Failed to create staging file"), errno));
        return;
    }
    auto file = std::make_shared<QFile>();
    if (!file->open(fd, QIODevice::WriteOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        QFile::remove(stagedPath);
        finishInstallFailure(opId, tr("Failed to open staging file for download."));
        return;
    }
    m_stagedFilePath = stagedPath;

    const bool isGitHubHost = url.host().compare(QLatin1String("github.com"), Qt::CaseInsensitive) == 0;
    QNetworkRequest req = buildSafeRequest(url, false, isGitHubHost);
    QNetworkReply* reply = m_nam->get(req);
    m_activeReply = reply;
    m_stallTimer.start();

    auto hasher = std::make_shared<QCryptographicHash>(QCryptographicHash::Sha256);
    auto headerBytes = std::make_shared<QByteArray>();
    auto bytesReceived = std::make_shared<qint64>(0);
    auto streamError = std::make_shared<QString>();
    const qint64 expectedSize = manifest.assetSize;

    emit progressChanged(18, tr("Downloading AppImage…"));

    // Stream chunks directly to disk while enforcing signed size bounds and updating SHA-256.
    connect(reply,
            &QNetworkReply::readyRead,
            this,
            [this, reply, file, hasher, headerBytes, bytesReceived, streamError, expectedSize, opId] {
                if (opId != m_operationId || !streamError->isEmpty()) {
                    reply->readAll();
                    return;
                }
                const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                if (isRedirectStatus(status)) {
                    reply->readAll();
                    return;
                }
                m_stallTimer.start();
                const QByteArray chunk = reply->readAll();
                if (chunk.isEmpty()) {
                    return;
                }
                if (*bytesReceived + chunk.size() > expectedSize
                    || *bytesReceived + chunk.size() > ModernReleaseUpdateHelper::MaxAppImageBytes) {
                    *streamError = tr("Downloaded AppImage exceeded signed manifest size.");
                    reply->abort();
                    return;
                }
                if (headerBytes->size() < 16) {
                    headerBytes->append(chunk.left(16 - headerBytes->size()));
                }
                if (file->write(chunk) != chunk.size()) {
                    *streamError = tr("Failed writing downloaded AppImage to staging storage.");
                    reply->abort();
                    return;
                }
                hasher->addData(chunk);
                *bytesReceived += chunk.size();
                const int pct = expectedSize > 0
                                    ? std::clamp(18 + static_cast<int>((*bytesReceived * 72LL) / expectedSize), 18, 90)
                                    : 50;
                emit progressChanged(pct,
                                     tr("Downloading AppImage (%1 / %2)…")
                                         .arg(ModernReleaseUpdateHelper::formatFileSize(*bytesReceived),
                                              ModernReleaseUpdateHelper::formatFileSize(expectedSize)));
            });

    connect(reply,
            &QNetworkReply::finished,
            this,
            [this,
             reply,
             file,
             hasher,
             headerBytes,
             bytesReceived,
             streamError,
             stagedPath,
             release,
             manifest,
             targetPath,
             restartInPlace,
             hopsRemaining,
             opId] {
                const auto cleanupReply = qScopeGuard([reply] { reply->deleteLater(); });
                m_stallTimer.stop();
                if (opId != m_operationId) {
                    file->close();
                    QFile::remove(stagedPath);
                    return;
                }
                m_activeReply = nullptr;

                // Clean up staging file and recurse on validated CDN redirects.
                const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                if (isRedirectStatus(statusCode)) {
                    file->close();
                    QFile::remove(stagedPath);
                    m_stagedFilePath.clear();
                    if (hopsRemaining <= 0) {
                        finishInstallFailure(opId, tr("Too many redirects while downloading AppImage."));
                        return;
                    }
                    const QUrl nextUrl =
                        reply->url().resolved(QUrl(QString::fromUtf8(reply->rawHeader("Location")).trimmed()));
                    downloadAndVerifyAppImage(
                        release, manifest, targetPath, restartInPlace, nextUrl, hopsRemaining - 1, opId);
                    return;
                }

                if (!streamError->isEmpty()) {
                    file->close();
                    finishInstallFailure(opId, *streamError);
                    return;
                }
                if (reply->error() != QNetworkReply::NoError || statusCode != 200) {
                    file->close();
                    const QString err = reply->error() != QNetworkReply::NoError
                                            ? formatHttpError(reply, statusCode)
                                            : tr("GitHub returned HTTP %1 while downloading AppImage.").arg(statusCode);
                    finishInstallFailure(opId, err);
                    return;
                }

                const QByteArray tail = reply->readAll();
                if (!tail.isEmpty()) {
                    if (*bytesReceived + tail.size() > manifest.assetSize
                        || *bytesReceived + tail.size() > ModernReleaseUpdateHelper::MaxAppImageBytes) {
                        file->close();
                        finishInstallFailure(opId, tr("Downloaded AppImage exceeded signed manifest size."));
                        return;
                    }
                    if (headerBytes->size() < 16) {
                        headerBytes->append(tail.left(16 - headerBytes->size()));
                    }
                    if (file->write(tail) != tail.size()) {
                        file->close();
                        finishInstallFailure(opId, tr("Failed writing downloaded AppImage to staging storage."));
                        return;
                    }
                    hasher->addData(tail);
                    *bytesReceived += tail.size();
                }

                if (!file->flush()) {
                    file->close();
                    finishInstallFailure(opId, tr("Failed flushing downloaded AppImage to disk."));
                    return;
                }
                file->close();

                // Verify exact byte count, Type-2 AppImage magic bytes, and constant-time SHA-256.
                emit progressChanged(93, tr("Verifying SHA-256 and AppImage format…"));

                if (*bytesReceived != manifest.assetSize) {
                    finishInstallFailure(opId, tr("Downloaded AppImage size does not match signed manifest."));
                    return;
                }
                if (!ModernReleaseUpdateHelper::verifyAppImageHeader(*headerBytes)) {
                    finishInstallFailure(opId, tr("Downloaded file is not a valid Type-2 Linux AppImage."));
                    return;
                }
                const QString actualSha256 = QString::fromLatin1(hasher->result().toHex());
                if (!ModernReleaseUpdateHelper::constantTimeHexEquals(actualSha256, manifest.assetSha256)) {
                    finishInstallFailure(opId, tr("Downloaded AppImage SHA-256 failed verification."));
                    return;
                }

                // Atomically swap verified binary into targetPath and unconditionally delete stagedPath.
                emit progressChanged(97, tr("Installing verified AppImage…"));

                QString installErr;
                const bool installed = atomicInstallVerifiedFile(stagedPath, targetPath, &installErr);
                QFile::remove(stagedPath);
                m_stagedFilePath.clear();
                m_busy = false;
                if (!installed) {
                    emit installFailed(installErr);
                    return;
                }
                emit progressChanged(100, tr("Verified AppImage installed."));
                emit installCompleted(release, targetPath, restartInPlace);
            });
#endif
}

void ModernAppUpdater::finishInstallFailure(quint64 opId, const QString& message)
{
    if (opId != m_operationId) {
        return;
    }
    cleanupActiveResources();
    m_busy = false;
    emit installFailed(message);
}

void ModernAppUpdater::cleanupActiveResources()
{
    m_stallTimer.stop();
    if (m_activeReply) {
        auto* reply = m_activeReply.data();
        m_activeReply = nullptr;
        reply->abort();
        reply->deleteLater();
    }
    if (!m_stagedFilePath.isEmpty()) {
        QFile::remove(m_stagedFilePath);
        m_stagedFilePath.clear();
    }
}

QString ModernAppUpdater::formatHttpError(QNetworkReply* reply, int statusCode) const
{
    if ((statusCode == 403 || statusCode == 429) && reply
        && reply->rawHeader("X-RateLimit-Remaining").trimmed() == "0") {
        bool ok = false;
        const qint64 resetEpoch = reply->rawHeader("X-RateLimit-Reset").trimmed().toLongLong(&ok);
        if (ok && resetEpoch > 0) {
            const QString resetTime =
                QDateTime::fromSecsSinceEpoch(resetEpoch).toLocalTime().toString(QStringLiteral("HH:mm"));
            return tr("GitHub API rate limit reached. Try again after %1.").arg(resetTime);
        }
        return tr("GitHub API rate limit reached. Please try again later.");
    }
    if (statusCode > 0) {
        return tr("GitHub request failed (HTTP %1).").arg(statusCode);
    }
    return reply ? reply->errorString() : tr("Network request failed.");
}
#endif
