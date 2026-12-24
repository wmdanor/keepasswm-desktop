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

#ifndef KEEPASSXC_MODERNRELEASEUPDATEHELPER_H
#define KEEPASSXC_MODERNRELEASEUPDATEHELPER_H

#include <QByteArray>
#include <QDateTime>
#include <QList>
#include <QString>
#include <QUrl>

#include <optional>

class ModernReleaseUpdateHelper
{
public:
    static constexpr const char* RepositoryOwner = "wmdanor";
    // The repository's name after and before its rename, in the order they are tried. Keep both: signed manifests of
    // releases from before the rename carry the old name.
    static constexpr const char* RepositoryNames[] = {"keepasswm-desktop", "keepassxc"};
    static constexpr const char* ReleasesWebUrl = "https://github.com/wmdanor/keepasswm-desktop/releases";
    static constexpr const char* ManifestSchema = "keepassxc-modern-release-v1";

    static constexpr qint64 AutoCheckIntervalMs = 12LL * 60LL * 60LL * 1000LL;
    static constexpr qint64 MaxApiJsonBytes = 2LL * 1024LL * 1024LL;
    static constexpr qint64 MaxManifestBytes = 256LL * 1024LL;
    static constexpr qint64 MaxSignatureBytes = 256LL;
    static constexpr qint64 MaxAppImageBytes = 250LL * 1024LL * 1024LL;
    static constexpr int MaxRedirectHops = 5;

    enum class ReleaseChannel
    {
        Stable,
        Preview
    };

    enum class ReleaseInstallState
    {
        Installed,
        UpdateAvailable,
        SameBuildDifferentCommit,
        OlderBuild,
        SwitchChannel
    };

    struct CurrentAppIdentity
    {
        QString version;
        int buildNumber = 0;
        QString commitSha;
        QString channel; // "stable", "preview", or "local"
        QString releaseTag;
        QString appImagePath;
        bool runningFromAppImage = false;
        bool appImageWritable = false;
        QByteArray pinnedEd25519PubKey; // Release key, 32 bytes when valid
        QByteArray pinnedPreviewEd25519PubKey; // Preview key, 32 bytes when valid
        QString arch;

        bool hasPinnedKey() const
        {
            return pinnedEd25519PubKey.size() == 32;
        }

        // Each channel trusts only its own key, so the key that signs unreviewed previews cannot sign a stable release.
        const QByteArray& pinnedKeyFor(ReleaseChannel channel) const
        {
            return channel == ReleaseChannel::Stable ? pinnedEd25519PubKey : pinnedPreviewEd25519PubKey;
        }

        bool canVerify(ReleaseChannel channel) const
        {
            return pinnedKeyFor(channel).size() == 32;
        }

        static CurrentAppIdentity current();
    };

    struct ReleaseAsset
    {
        QString name;
        QUrl downloadUrl;
        qint64 size = 0;
        QString sha256Digest; // normalized 64 lowercase hex
        QString uploaderLogin;

        bool isValid() const
        {
            return !name.isEmpty() && downloadUrl.isValid() && size > 0;
        }
    };

    struct ReleaseInfo
    {
        ReleaseChannel channel = ReleaseChannel::Stable;
        QString tagName;
        QString title;
        QString versionName;
        QString prTitle;
        int prNumber = 0;
        int buildNumber = 0;
        QString commitSha;
        QDateTime publishedAt;
        QUrl htmlUrl;
        QString bodyPlainSummary;
        QString bodyExpectedSha256;
        QString authorLogin;
        ReleaseAsset appImageAsset;
        ReleaseAsset manifestAsset;
        ReleaseAsset signatureAsset;
        bool hasSigningAssets = false;
        ReleaseInstallState installState = ReleaseInstallState::UpdateAvailable;
        QString stateSummary;
    };

    struct ReleaseCatalog
    {
        QList<ReleaseInfo> stableReleases;
        QList<ReleaseInfo> previewReleases;
        std::optional<ReleaseInfo> latestStable;
        bool hasStableUpdate = false;
        int skippedUntrustedCount = 0;
    };

    struct SignedManifest
    {
        QString schema;
        QString repo;
        QString channel;
        QString tag;
        QString version;
        int buildNumber = 0;
        QString commitSha;
        QString arch;
        QString assetName;
        qint64 assetSize = 0;
        QString assetSha256;
        QString publishedAt;
    };

    static QString currentArch();
    static QList<QUrl> releasesApiUrls();
    static bool isTrustedGitHubActor(const QString& login);
    static bool isTrustedReleaseAssetUrl(const QUrl& url, const QString& expectedTag, const QString& expectedAssetName);
    static bool
    isTrustedDownloadRedirectUrl(const QUrl& url, const QString& expectedTag, const QString& expectedAssetName);
    static bool isTrustedGitHubWebUrl(const QUrl& url);

    static QString normalizeSha256Hex(const QString& raw);
    static bool sha256HexEquals(const QString& a, const QString& b);
    static bool commitsMatch(const QString& a, const QString& b);

    static QByteArray parseEd25519PublicKeyHex(const QString& hex);
    static QString formatPublicKeyFingerprint(const QByteArray& pubKey32);
    static QString formatPublicKeyFullFingerprint(const QByteArray& pubKey32);
    static bool verifyEd25519Signature(const QByteArray& messageBytes,
                                       const QByteArray& signatureBase64,
                                       const QByteArray& pubKey32,
                                       QString* errorOut = nullptr);

    static bool parseAndVerifySignedManifest(const QByteArray& manifestBytes,
                                             const QByteArray& signatureBytes,
                                             const ReleaseInfo& expectedRelease,
                                             const CurrentAppIdentity& identity,
                                             SignedManifest* manifestOut,
                                             QString* errorOut = nullptr);

    static bool verifyAppImageHeader(const QByteArray& headerBytes);

    static std::optional<ReleaseCatalog>
    parseReleasesJson(const QByteArray& jsonBytes, const CurrentAppIdentity& identity, QString* errorOut = nullptr);

    static ReleaseInstallState
    evaluateInstallState(const ReleaseInfo& release, const CurrentAppIdentity& identity, QString* summaryOut = nullptr);

    static bool shouldRunAutoCheck(bool autoCheckEnabled, qint64 lastCheckMs, qint64 nowMs);
    static bool shouldShowUpdateBanner(const ReleaseCatalog& catalog, const QString& dismissedTag);
    static QString sanitizePlainSummary(const QString& markdownBody);
};

#endif // KEEPASSXC_MODERNRELEASEUPDATEHELPER_H
