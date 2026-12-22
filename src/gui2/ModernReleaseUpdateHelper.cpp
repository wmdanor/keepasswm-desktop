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

#include "ModernReleaseUpdateHelper.h"

#include "config-keepassx.h"
#include "git-info.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

#include <botan/ed25519.h>
#include <botan/pubkey.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <exception>
#include <vector>

namespace
{
    const QSet<QString>& trustedCdnHosts()
    {
        static const QSet<QString> hosts = {
            QStringLiteral("release-assets.githubusercontent.com"),
            QStringLiteral("objects.githubusercontent.com"),
            QStringLiteral("github-releases.githubusercontent.com"),
        };
        return hosts;
    }

    bool hasSafeHttpsAuthority(const QUrl& url)
    {
        if (!url.isValid() || url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) != 0) {
            return false;
        }
        if (url.port() != -1 && url.port() != 443) {
            return false;
        }
        if (!url.userInfo().isEmpty() || url.hasFragment()) {
            return false;
        }
        return true;
    }

    bool hasPathTraversalToken(const QString& encodedPath, const QString& decodedPath)
    {
        const QString lowerEncoded = encodedPath.toLower();
        if (lowerEncoded.contains(QLatin1String("%2e")) || lowerEncoded.contains(QLatin1String("%2f"))
            || lowerEncoded.contains(QLatin1String("%5c")) || lowerEncoded.contains(QLatin1String("\\"))
            || decodedPath.contains(QLatin1String("\\"))) {
            return true;
        }
        const auto segments = decodedPath.split(QLatin1Char('/'));
        for (const auto& seg : segments) {
            if (seg == QLatin1String("..") || seg == QLatin1String(".")) {
                return true;
            }
        }
        return false;
    }

    bool isSafeTagSegment(const QString& tag)
    {
        static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._-]+$"));
        return !tag.isEmpty() && re.match(tag).hasMatch() && !tag.contains(QLatin1String(".."));
    }

    bool isSafeAssetName(const QString& name)
    {
        static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._-]+$"));
        return !name.isEmpty() && re.match(name).hasMatch() && !name.contains(QLatin1String(".."));
    }

    bool isAppImageAssetNameForArch(const QString& name, const QString& arch)
    {
        if (!isSafeAssetName(name)) {
            return false;
        }
        if (arch.isEmpty()) {
            return false;
        }
        static const QRegularExpression re(
            QStringLiteral("^KeePassXC-Modern-[A-Za-z0-9._-]+-([A-Za-z0-9_]+)\\.AppImage$"));
        const auto m = re.match(name);
        return m.hasMatch() && m.captured(1) == arch;
    }

    QString extractMetadataLine(const QString& body, const QString& label)
    {
        const QString pattern =
            QStringLiteral("^\\s*\\*\\*%1:\\*\\*\\s*(.+?)\\s*$").arg(QRegularExpression::escape(label));
        const QRegularExpression re(pattern,
                                    QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
        const auto m = re.match(body);
        if (!m.hasMatch()) {
            return {};
        }
        QString val = m.captured(1).trimmed();
        if (val.size() >= 2 && val.startsWith(QLatin1Char('`')) && val.endsWith(QLatin1Char('`'))) {
            val = val.mid(1, val.size() - 2).trimmed();
        }
        return val;
    }

    QString extractBodySha256(const QString& body, const QString& assetName)
    {
        const QString labeled = extractMetadataLine(body, QStringLiteral("SHA-256"));
        if (!labeled.isEmpty()) {
            const QString norm = ModernReleaseUpdateHelper::normalizeSha256Hex(labeled);
            if (!norm.isEmpty()) {
                return norm;
            }
        }
        if (!assetName.isEmpty()) {
            const QRegularExpression lineRe(
                QStringLiteral("\\b([0-9a-fA-F]{64})\\s+\\*?%1\\b").arg(QRegularExpression::escape(assetName)));
            const auto m = lineRe.match(body);
            if (m.hasMatch()) {
                return m.captured(1).toLower();
            }
        }
        return {};
    }

    QString channelToString(ModernReleaseUpdateHelper::ReleaseChannel channel)
    {
        return channel == ModernReleaseUpdateHelper::ReleaseChannel::Stable ? QStringLiteral("stable")
                                                                            : QStringLiteral("preview");
    }

    bool isStrictHexString(const QString& s, int expectedLength)
    {
        if (s.size() != expectedLength) {
            return false;
        }
        for (const QChar ch : s) {
            const ushort u = ch.unicode();
            const bool isHex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
            if (!isHex) {
                return false;
            }
        }
        return true;
    }

    int parseStrictNonNegativeInt(const QJsonValue& val, bool* ok)
    {
        if (ok) {
            *ok = false;
        }
        if (!val.isDouble()) {
            return 0;
        }
        const double d = val.toDouble();
        if (!std::isfinite(d) || d < 0.0 || d > 2147483647.0) {
            return 0;
        }
        const int i = static_cast<int>(d);
        // Reject fractional JSON numbers without exact floating-point equality comparison.
        if (std::fabs(d - static_cast<double>(i)) > 1e-9) {
            return 0;
        }
        if (ok) {
            *ok = true;
        }
        return i;
    }

    qint64 parseStrictPositiveInt64(const QJsonValue& val, bool* ok)
    {
        if (ok) {
            *ok = false;
        }
        if (!val.isDouble()) {
            return 0;
        }
        const double d = val.toDouble();
        if (!std::isfinite(d) || d <= 0.0 || d > static_cast<double>(ModernReleaseUpdateHelper::MaxAppImageBytes)) {
            return 0;
        }
        const auto i = static_cast<qint64>(d);
        // Reject fractional JSON numbers without exact floating-point equality comparison.
        if (std::fabs(d - static_cast<double>(i)) > 1e-9) {
            return 0;
        }
        if (ok) {
            *ok = true;
        }
        return i;
    }

    QString formatVersionLabel(const QString& version)
    {
        return version.startsWith(QLatin1Char('v')) ? version.mid(1) : version;
    }
} // namespace

QString ModernReleaseUpdateHelper::currentArch()
{
#if defined(Q_PROCESSOR_X86_64)
    return QStringLiteral("x86_64");
#elif defined(Q_PROCESSOR_ARM_64)
    return QStringLiteral("aarch64");
#else
    return {};
#endif
}

ModernReleaseUpdateHelper::CurrentAppIdentity ModernReleaseUpdateHelper::CurrentAppIdentity::current()
{
    CurrentAppIdentity id;
    id.version = QStringLiteral(KEEPASSXC_VERSION);
    id.buildNumber = KEEPASSXC_MODERN_BUILD_NUMBER;
    id.commitSha = QStringLiteral(GIT_COMMIT_SHA).trimmed().toLower();
    if (id.commitSha.isEmpty()) {
        id.commitSha = QStringLiteral(GIT_HEAD).trimmed().toLower();
    }
    id.channel = QStringLiteral(KEEPASSXC_MODERN_CHANNEL).trimmed().toLower();
    if (id.channel != QLatin1String("stable") && id.channel != QLatin1String("preview")) {
        id.channel = QStringLiteral("local");
    }
    id.releaseTag = QStringLiteral(KEEPASSXC_MODERN_RELEASE_TAG).trimmed();
    id.pinnedEd25519PubKey = parseEd25519PublicKeyHex(QStringLiteral(KEEPASSXC_MODERN_UPDATE_PUBKEY));
    id.arch = currentArch();

    const QString envAppImage = qEnvironmentVariable("APPIMAGE").trimmed();
    if (!envAppImage.isEmpty()) {
        const QFileInfo fi(envAppImage);
        if (fi.exists() && fi.isFile() && !fi.isSymLink()) {
            id.appImagePath = fi.absoluteFilePath();
            id.runningFromAppImage = true;
            const QFileInfo parentInfo(fi.absolutePath());
            id.appImageWritable = parentInfo.exists() && parentInfo.isDir() && parentInfo.isWritable();
        }
    }
    return id;
}

bool ModernReleaseUpdateHelper::isTrustedGitHubActor(const QString& login)
{
    const QString lower = login.trimmed().toLower();
    return lower == QLatin1String("wmdanor") || lower == QLatin1String("github-actions[bot]");
}

bool ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(const QUrl& url,
                                                         const QString& expectedTag,
                                                         const QString& expectedAssetName)
{
    if (!hasSafeHttpsAuthority(url) || url.hasQuery()) {
        return false;
    }
    if (!isSafeTagSegment(expectedTag) || !isSafeAssetName(expectedAssetName)) {
        return false;
    }
    if (url.host().compare(QLatin1String("github.com"), Qt::CaseInsensitive) != 0) {
        return false;
    }
    const QString encodedPath = url.path(QUrl::FullyEncoded);
    const QString decodedPath = url.path(QUrl::FullyDecoded);
    if (hasPathTraversalToken(encodedPath, decodedPath)) {
        return false;
    }
    const QString expectedPath =
        QStringLiteral("/%1/%2/releases/download/%3/%4")
            .arg(QLatin1String(RepositoryOwner), QLatin1String(RepositoryName), expectedTag, expectedAssetName);
    return encodedPath == expectedPath && decodedPath == expectedPath;
}

bool ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(const QUrl& url,
                                                             const QString& expectedTag,
                                                             const QString& expectedAssetName)
{
    if (isTrustedReleaseAssetUrl(url, expectedTag, expectedAssetName)) {
        return true;
    }
    if (!hasSafeHttpsAuthority(url)) {
        return false;
    }
    const QString hostLower = url.host().toLower();
    if (!trustedCdnHosts().contains(hostLower)) {
        return false;
    }
    const QString encodedPath = url.path(QUrl::FullyEncoded);
    const QString decodedPath = url.path(QUrl::FullyDecoded);
    return !decodedPath.isEmpty() && !hasPathTraversalToken(encodedPath, decodedPath);
}

bool ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(const QUrl& url)
{
    if (!hasSafeHttpsAuthority(url) || url.hasQuery()) {
        return false;
    }
    if (url.host().compare(QLatin1String("github.com"), Qt::CaseInsensitive) != 0) {
        return false;
    }
    const QString encodedPath = url.path(QUrl::FullyEncoded);
    const QString decodedPath = url.path(QUrl::FullyDecoded);
    if (hasPathTraversalToken(encodedPath, decodedPath) || encodedPath != decodedPath) {
        return false;
    }
    static const QRegularExpression releasesRe(QStringLiteral("^/wmdanor/keepassxc/releases(/tag/[A-Za-z0-9._-]+)?$"));
    static const QRegularExpression prRe(QStringLiteral("^/wmdanor/keepassxc/pull/[1-9][0-9]*$"));
    return releasesRe.match(decodedPath).hasMatch() || prRe.match(decodedPath).hasMatch();
}

QString ModernReleaseUpdateHelper::normalizeSha256Hex(const QString& raw)
{
    QString s = raw.trimmed();
    if (s.startsWith(QLatin1String("sha256:"), Qt::CaseInsensitive)) {
        s = s.mid(7).trimmed();
    }
    if (!isStrictHexString(s, 64)) {
        return {};
    }
    return s.toLower();
}

bool ModernReleaseUpdateHelper::constantTimeHexEquals(const QString& a, const QString& b)
{
    const QString na = normalizeSha256Hex(a);
    const QString nb = normalizeSha256Hex(b);
    if (na.isEmpty() || nb.isEmpty() || na.size() != nb.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (int i = 0; i < na.size(); ++i) {
        diff |= static_cast<unsigned char>(na.at(i).toLatin1() ^ nb.at(i).toLatin1());
    }
    return diff == 0;
}

bool ModernReleaseUpdateHelper::commitsMatch(const QString& a, const QString& b)
{
    const QString na = a.trimmed().toLower();
    const QString nb = b.trimmed().toLower();
    if (na.size() < 7 || nb.size() < 7) {
        return false;
    }
    if (!isStrictHexString(na, na.size()) || !isStrictHexString(nb, nb.size())) {
        return false;
    }
    return na.startsWith(nb) || nb.startsWith(na);
}

QByteArray ModernReleaseUpdateHelper::parseEd25519PublicKeyHex(const QString& hex)
{
    const QString trimmed = hex.trimmed();
    if (!isStrictHexString(trimmed, 64)) {
        return {};
    }
    const QByteArray bytes = QByteArray::fromHex(trimmed.toLatin1());
    return bytes.size() == 32 ? bytes : QByteArray();
}

QString ModernReleaseUpdateHelper::formatPublicKeyFingerprint(const QByteArray& pubKey32)
{
    if (pubKey32.size() != 32) {
        return {};
    }
    const QByteArray digest = QCryptographicHash::hash(pubKey32, QCryptographicHash::Sha256).toHex().toUpper();
    return QStringLiteral("%1:%2:%3:%4")
        .arg(QString::fromLatin1(digest.mid(0, 4)),
             QString::fromLatin1(digest.mid(4, 4)),
             QString::fromLatin1(digest.mid(8, 4)),
             QString::fromLatin1(digest.mid(12, 4)));
}

QString ModernReleaseUpdateHelper::formatPublicKeyFullFingerprint(const QByteArray& pubKey32)
{
    if (pubKey32.size() != 32) {
        return {};
    }
    return QString::fromLatin1(QCryptographicHash::hash(pubKey32, QCryptographicHash::Sha256).toHex().toUpper());
}

bool ModernReleaseUpdateHelper::verifyEd25519Signature(const QByteArray& messageBytes,
                                                       const QByteArray& signatureBase64,
                                                       const QByteArray& pubKey32,
                                                       QString* errorOut)
{
    if (pubKey32.size() != 32) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release signing key is not configured in this build.");
        }
        return false;
    }
    const QByteArray trimmedB64 = signatureBase64.trimmed();
    if (trimmedB64.isEmpty() || trimmedB64.size() > MaxSignatureBytes) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release signature file has invalid size.");
        }
        return false;
    }
    const auto decoded = QByteArray::fromBase64Encoding(trimmedB64, QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded || decoded.decoded.size() != 64) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release signature is not a valid 64-byte Ed25519 base64 signature.");
        }
        return false;
    }
    try {
        std::vector<uint8_t> pubVec(reinterpret_cast<const uint8_t*>(pubKey32.constData()),
                                    reinterpret_cast<const uint8_t*>(pubKey32.constData()) + pubKey32.size());
        Botan::Ed25519_PublicKey pk(pubVec);
        Botan::PK_Verifier verifier(pk, "Pure");
        const bool ok = verifier.verify_message(reinterpret_cast<const uint8_t*>(messageBytes.constData()),
                                                static_cast<size_t>(messageBytes.size()),
                                                reinterpret_cast<const uint8_t*>(decoded.decoded.constData()),
                                                static_cast<size_t>(decoded.decoded.size()));
        if (!ok && errorOut) {
            *errorOut = QStringLiteral("Ed25519 signature verification failed for release manifest.");
        }
        return ok;
    } catch (const std::exception&) {
        if (errorOut) {
            *errorOut = QStringLiteral("Ed25519 signature verification encountered a cryptographic error.");
        }
        return false;
    }
}

bool ModernReleaseUpdateHelper::parseAndVerifySignedManifest(const QByteArray& manifestBytes,
                                                             const QByteArray& signatureBytes,
                                                             const ReleaseInfo& expectedRelease,
                                                             const CurrentAppIdentity& identity,
                                                             SignedManifest* manifestOut,
                                                             QString* errorOut)
{
    if (manifestBytes.isEmpty() || manifestBytes.size() > MaxManifestBytes) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest has invalid size.");
        }
        return false;
    }

    // Verify signature strictly BEFORE trusting any field inside the JSON manifest.
    if (!verifyEd25519Signature(manifestBytes, signatureBytes, identity.pinnedEd25519PubKey, errorOut)) {
        return false;
    }

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(manifestBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Signed release manifest is not valid JSON.");
        }
        return false;
    }
    const QJsonObject obj = doc.object();

    // Parse authenticated manifest fields and reject invalid integer encodings.
    SignedManifest m;
    m.schema = obj.value(QStringLiteral("schema")).toString();
    m.repo = obj.value(QStringLiteral("repo")).toString();
    m.channel = obj.value(QStringLiteral("channel")).toString().trimmed().toLower();
    m.tag = obj.value(QStringLiteral("tag")).toString();
    m.version = obj.value(QStringLiteral("version")).toString();
    m.commitSha = obj.value(QStringLiteral("commit_sha")).toString().trimmed().toLower();
    m.arch = obj.value(QStringLiteral("arch")).toString().trimmed();
    m.assetName = obj.value(QStringLiteral("asset_name")).toString();
    m.assetSha256 = normalizeSha256Hex(obj.value(QStringLiteral("asset_sha256")).toString());
    m.publishedAt = obj.value(QStringLiteral("published_at")).toString();

    bool buildOk = false;
    m.buildNumber = parseStrictNonNegativeInt(obj.value(QStringLiteral("build_number")), &buildOk);
    bool sizeOk = false;
    m.assetSize = parseStrictPositiveInt64(obj.value(QStringLiteral("asset_size")), &sizeOk);

    // Bind manifest schema, repository slug, architecture, channel, and tag to expected release.
    const QString expectedRepo =
        QStringLiteral("%1/%2").arg(QLatin1String(RepositoryOwner), QLatin1String(RepositoryName));
    if (m.schema != QLatin1String(ManifestSchema)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Unsupported release manifest schema.");
        }
        return false;
    }
    if (m.repo != expectedRepo) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest repository does not match wmdanor/keepassxc.");
        }
        return false;
    }
    if (identity.arch.isEmpty() || m.arch != identity.arch) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest architecture does not match this system.");
        }
        return false;
    }
    if (m.channel != channelToString(expectedRelease.channel)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest channel does not match the selected release.");
        }
        return false;
    }
    if (m.tag != expectedRelease.tagName) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest tag does not match the selected release.");
        }
        return false;
    }
    // Enforce exact asset filename, version/build metadata, and positive bounded byte size.
    if (m.version.isEmpty() || !buildOk) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest is missing version or build number.");
        }
        return false;
    }
    if (expectedRelease.buildNumber > 0 && m.buildNumber != expectedRelease.buildNumber) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest build number does not match release metadata.");
        }
        return false;
    }
    if (m.assetName != expectedRelease.appImageAsset.name) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest asset filename does not match the AppImage asset.");
        }
        return false;
    }
    if (!sizeOk || m.assetSize != expectedRelease.appImageAsset.size) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest asset size does not match GitHub release metadata.");
        }
        return false;
    }
    // Verify commit SHA format/prefix and cross-check SHA-256 against GitHub API and release notes.
    if (m.assetSha256.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest is missing a valid SHA-256 digest.");
        }
        return false;
    }
    if (!isStrictHexString(m.commitSha, 40) && !isStrictHexString(m.commitSha, 7)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest is missing a valid commit SHA.");
        }
        return false;
    }
    if (!expectedRelease.commitSha.isEmpty() && !commitsMatch(m.commitSha, expectedRelease.commitSha)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Release manifest commit SHA does not match release metadata.");
        }
        return false;
    }
    if (!expectedRelease.appImageAsset.sha256Digest.isEmpty()
        && !constantTimeHexEquals(m.assetSha256, expectedRelease.appImageAsset.sha256Digest)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Signed manifest SHA-256 disagrees with GitHub asset digest.");
        }
        return false;
    }
    if (!expectedRelease.bodyExpectedSha256.isEmpty()
        && !constantTimeHexEquals(m.assetSha256, expectedRelease.bodyExpectedSha256)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Signed manifest SHA-256 disagrees with release notes checksum.");
        }
        return false;
    }

    if (manifestOut) {
        *manifestOut = m;
    }
    return true;
}

bool ModernReleaseUpdateHelper::verifyAppImageHeader(const QByteArray& headerBytes)
{
    if (headerBytes.size() < 11) {
        return false;
    }
    const auto* p = reinterpret_cast<const unsigned char*>(headerBytes.constData());
    const bool isElf = (p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F');
    const bool isType2AppImage = (p[8] == 0x41 && p[9] == 0x49 && p[10] == 0x02);
    return isElf && isType2AppImage;
}

ModernReleaseUpdateHelper::ReleaseInstallState
ModernReleaseUpdateHelper::evaluateInstallState(const ReleaseInfo& release,
                                                const CurrentAppIdentity& identity,
                                                QString* summaryOut)
{
    const auto setSummary = [&](const QString& text) {
        if (summaryOut) {
            *summaryOut = text;
        }
    };

    if (release.channel == ReleaseChannel::Preview) {
        if (identity.channel == QLatin1String("preview") && !identity.releaseTag.isEmpty()
            && identity.releaseTag == release.tagName) {
            if (!release.commitSha.isEmpty() && !identity.commitSha.isEmpty()) {
                if (commitsMatch(release.commitSha, identity.commitSha)) {
                    setSummary(QStringLiteral("Installed preview"));
                    return ReleaseInstallState::Installed;
                }
                setSummary(QStringLiteral("Updated PR commit available"));
                return ReleaseInstallState::SameBuildDifferentCommit;
            }
            if (identity.buildNumber > 0 && release.buildNumber > identity.buildNumber) {
                setSummary(QStringLiteral("Newer preview build available"));
                return ReleaseInstallState::UpdateAvailable;
            }
            setSummary(QStringLiteral("Installed preview"));
            return ReleaseInstallState::Installed;
        }
        setSummary(QStringLiteral("PR preview build"));
        return ReleaseInstallState::SwitchChannel;
    }

    // Stable release evaluation
    if (identity.channel == QLatin1String("preview")) {
        setSummary(QStringLiteral("Switch back to stable"));
        return ReleaseInstallState::SwitchChannel;
    }
    if (identity.channel == QLatin1String("local") || identity.buildNumber <= 0) {
        if (!release.commitSha.isEmpty() && !identity.commitSha.isEmpty()
            && commitsMatch(release.commitSha, identity.commitSha)) {
            setSummary(QStringLiteral("Same commit as local build"));
            return ReleaseInstallState::Installed;
        }
        setSummary(QStringLiteral("Stable release"));
        return ReleaseInstallState::UpdateAvailable;
    }
    if (release.buildNumber > identity.buildNumber) {
        setSummary(QStringLiteral("Update available"));
        return ReleaseInstallState::UpdateAvailable;
    }
    if (release.buildNumber == identity.buildNumber) {
        if (!release.commitSha.isEmpty() && !identity.commitSha.isEmpty()
            && !commitsMatch(release.commitSha, identity.commitSha)) {
            setSummary(QStringLiteral("Different commit for same build"));
            return ReleaseInstallState::SameBuildDifferentCommit;
        }
        setSummary(QStringLiteral("Installed"));
        return ReleaseInstallState::Installed;
    }
    setSummary(QStringLiteral("Older stable release (rollback)"));
    return ReleaseInstallState::OlderBuild;
}

QString ModernReleaseUpdateHelper::sanitizePlainSummary(const QString& markdownBody)
{
    QString text = markdownBody;
    // Drop fenced code blocks (such as checksums blocks) from the card excerpt
    static const QRegularExpression codeBlockRe(QStringLiteral("```[\\s\\S]*?```"));
    text.replace(codeBlockRe, QString());
    // Strip HTML tags conservatively so output is clean plain text even before Qt::PlainText
    static const QRegularExpression htmlTagRe(QStringLiteral("<[^>]*>"));
    text.replace(htmlTagRe, QString());
    // Convert markdown links [label](url) -> label
    static const QRegularExpression mdLinkRe(QStringLiteral("\\[([^\\]]+)\\]\\([^)]+\\)"));
    text.replace(mdLinkRe, QStringLiteral("\\1"));

    QStringList kept;
    const auto lines = text.split(QLatin1Char('\n'));
    for (QString line : lines) {
        line = line.trimmed();
        if (line.isEmpty()) {
            continue;
        }
        if (line.startsWith(QLatin1String("**PR Title:**"), Qt::CaseInsensitive)
            || line.startsWith(QLatin1String("**Commit:**"), Qt::CaseInsensitive)
            || line.startsWith(QLatin1String("**Version:**"), Qt::CaseInsensitive)
            || line.startsWith(QLatin1String("**Build:**"), Qt::CaseInsensitive)
            || line.startsWith(QLatin1String("**SHA-256:**"), Qt::CaseInsensitive)
            || line.startsWith(QLatin1String("**PR:**"), Qt::CaseInsensitive)) {
            continue;
        }
        while (line.startsWith(QLatin1Char('#'))) {
            line = line.mid(1).trimmed();
        }
        line.remove(QStringLiteral("**"));
        line.remove(QLatin1Char('`'));
        if (!line.isEmpty()) {
            kept.append(line);
        }
        if (kept.size() >= 3) {
            break;
        }
    }

    QString joined = kept.join(QLatin1Char(' ')).simplified();
    constexpr int maxChars = 240;
    if (joined.size() > maxChars) {
        joined = joined.left(maxChars - 1).trimmed() + QStringLiteral("…");
    }
    return joined;
}

std::optional<ModernReleaseUpdateHelper::ReleaseCatalog>
ModernReleaseUpdateHelper::parseReleasesJson(const QByteArray& jsonBytes,
                                             const CurrentAppIdentity& identity,
                                             QString* errorOut)
{
    // Reject oversized responses and require a top-level JSON array from the Releases API.
    if (jsonBytes.isEmpty() || jsonBytes.size() > MaxApiJsonBytes) {
        if (errorOut) {
            *errorOut = QStringLiteral("GitHub releases response had an unexpected size.");
        }
        return std::nullopt;
    }

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(jsonBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isArray()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not parse GitHub releases JSON.");
        }
        return std::nullopt;
    }

    static const QRegularExpression stableTagRe(QStringLiteral("^([0-9]+\\.[0-9]+\\.[0-9]+)-modern-gui\\.([0-9]+)$"));
    static const QRegularExpression previewTagRe(QStringLiteral("^pr-([1-9][0-9]*)$"));

    ReleaseCatalog catalog;
    const QJsonArray releases = doc.array();
    // Classify each non-draft release as either a stable build or a PR preview.
    for (const auto& entryVal : releases) {
        if (!entryVal.isObject()) {
            continue;
        }
        const QJsonObject relObj = entryVal.toObject();
        if (relObj.value(QStringLiteral("draft")).toBool(false)) {
            continue;
        }
        const QString tag = relObj.value(QStringLiteral("tag_name")).toString().trimmed();
        const bool isPrerelease = relObj.value(QStringLiteral("prerelease")).toBool(false);

        ReleaseInfo info;
        const auto stableMatch = stableTagRe.match(tag);
        const auto previewMatch = previewTagRe.match(tag);
        if (stableMatch.hasMatch() && !isPrerelease) {
            info.channel = ReleaseChannel::Stable;
            bool ok = false;
            info.buildNumber = stableMatch.captured(2).toInt(&ok);
            if (!ok || info.buildNumber <= 0) {
                continue;
            }
            info.versionName = formatVersionLabel(tag);
        } else if (previewMatch.hasMatch() && isPrerelease) {
            info.channel = ReleaseChannel::Preview;
            bool ok = false;
            info.prNumber = previewMatch.captured(1).toInt(&ok);
            if (!ok || info.prNumber <= 0) {
                continue;
            }
        } else {
            continue;
        }

        // Enforce repository publisher allowlist (wmdanor or github-actions[bot]).
        const QString authorLogin =
            relObj.value(QStringLiteral("author")).toObject().value(QStringLiteral("login")).toString();
        if (!isTrustedGitHubActor(authorLogin)) {
            ++catalog.skippedUntrustedCount;
            continue;
        }

        info.tagName = tag;
        info.authorLogin = authorLogin;
        info.title = relObj.value(QStringLiteral("name")).toString().trimmed();
        if (info.title.isEmpty()) {
            info.title = tag;
        }
        const QString publishedStr = relObj.value(QStringLiteral("published_at")).toString();
        info.publishedAt = QDateTime::fromString(publishedStr, Qt::ISODate).toUTC();
        const QUrl htmlUrl(relObj.value(QStringLiteral("html_url")).toString().trimmed());
        if (isTrustedGitHubWebUrl(htmlUrl)) {
            info.htmlUrl = htmlUrl;
        }

        // Extract optional structured metadata (PR title, commit SHA, version, build) from release body.
        const QString body = relObj.value(QStringLiteral("body")).toString();
        info.prTitle = extractMetadataLine(body, QStringLiteral("PR Title"));
        const QString bodyCommit = extractMetadataLine(body, QStringLiteral("Commit")).toLower();
        if (isStrictHexString(bodyCommit, 7) || isStrictHexString(bodyCommit, 40)) {
            info.commitSha = bodyCommit;
        } else {
            const QString targetCommit =
                relObj.value(QStringLiteral("target_commitish")).toString().trimmed().toLower();
            if (isStrictHexString(targetCommit, 40)) {
                info.commitSha = targetCommit;
            }
        }
        const QString bodyVersion = extractMetadataLine(body, QStringLiteral("Version"));
        if (!bodyVersion.isEmpty()) {
            info.versionName = formatVersionLabel(bodyVersion);
        } else if (info.versionName.isEmpty()) {
            info.versionName = tag;
        }
        if (info.channel == ReleaseChannel::Preview) {
            const QString bodyBuild = extractMetadataLine(body, QStringLiteral("Build"));
            bool buildOk = false;
            const int parsedBuild = bodyBuild.toInt(&buildOk);
            if (buildOk && parsedBuild > 0) {
                info.buildNumber = parsedBuild;
            }
        }

        // Filter assets to this architecture plus manifest/signature sidecars from trusted uploaders.
        const QJsonArray assets = relObj.value(QStringLiteral("assets")).toArray();
        QHash<QString, ReleaseAsset> validAssetsByName;
        bool foundUntrustedAsset = false;
        for (const auto& assetVal : assets) {
            if (!assetVal.isObject()) {
                continue;
            }
            const QJsonObject aObj = assetVal.toObject();
            const QString aName = aObj.value(QStringLiteral("name")).toString().trimmed();
            if (!isSafeAssetName(aName)) {
                continue;
            }
            const bool isRelevant = isAppImageAssetNameForArch(aName, identity.arch)
                                    || aName.endsWith(QLatin1String(".AppImage.manifest.json"))
                                    || aName.endsWith(QLatin1String(".AppImage.manifest.json.sig"));
            if (!isRelevant) {
                continue;
            }
            const QString uploaderLogin =
                aObj.value(QStringLiteral("uploader")).toObject().value(QStringLiteral("login")).toString();
            const QUrl downloadUrl(aObj.value(QStringLiteral("browser_download_url")).toString().trimmed());
            if (!isTrustedGitHubActor(uploaderLogin) || !isTrustedReleaseAssetUrl(downloadUrl, tag, aName)) {
                foundUntrustedAsset = true;
                continue;
            }
            bool sizeOk = false;
            const qint64 aSize = parseStrictPositiveInt64(aObj.value(QStringLiteral("size")), &sizeOk);
            if (!sizeOk) {
                continue;
            }
            ReleaseAsset asset;
            asset.name = aName;
            asset.downloadUrl = downloadUrl;
            asset.size = aSize;
            asset.uploaderLogin = uploaderLogin;
            asset.sha256Digest = normalizeSha256Hex(aObj.value(QStringLiteral("digest")).toString());
            validAssetsByName.insert(aName, asset);
        }

        // Prefer an AppImage asset that has both its .manifest.json and .manifest.json.sig sidecars.
        QString chosenAppImageName;
        for (auto it = validAssetsByName.cbegin(); it != validAssetsByName.cend(); ++it) {
            if (!isAppImageAssetNameForArch(it.key(), identity.arch)) {
                continue;
            }
            const QString manifestName = it.key() + QStringLiteral(".manifest.json");
            const QString sigName = manifestName + QStringLiteral(".sig");
            if (validAssetsByName.contains(manifestName) && validAssetsByName.contains(sigName)) {
                chosenAppImageName = it.key();
                break;
            }
            if (chosenAppImageName.isEmpty()) {
                chosenAppImageName = it.key();
            }
        }

        if (chosenAppImageName.isEmpty()) {
            if (foundUntrustedAsset) {
                ++catalog.skippedUntrustedCount;
            }
            continue;
        }

        info.appImageAsset = validAssetsByName.value(chosenAppImageName);
        const QString manifestName = chosenAppImageName + QStringLiteral(".manifest.json");
        const QString sigName = manifestName + QStringLiteral(".sig");
        // Previews contain unreviewed code and are never signed, so the app must not install one.
        if (info.channel == ReleaseChannel::Stable && validAssetsByName.contains(manifestName)
            && validAssetsByName.contains(sigName)) {
            info.manifestAsset = validAssetsByName.value(manifestName);
            info.signatureAsset = validAssetsByName.value(sigName);
            info.hasSigningAssets =
                info.manifestAsset.size <= MaxManifestBytes && info.signatureAsset.size <= MaxSignatureBytes;
        }

        info.bodyExpectedSha256 = extractBodySha256(body, chosenAppImageName);
        info.bodyPlainSummary = sanitizePlainSummary(body);
        info.installState = evaluateInstallState(info, identity, &info.stateSummary);

        if (info.channel == ReleaseChannel::Stable) {
            catalog.stableReleases.append(info);
        } else {
            catalog.previewReleases.append(info);
        }
    }

    std::sort(
        catalog.stableReleases.begin(), catalog.stableReleases.end(), [](const ReleaseInfo& a, const ReleaseInfo& b) {
            if (a.buildNumber != b.buildNumber) {
                return a.buildNumber > b.buildNumber;
            }
            return a.publishedAt > b.publishedAt;
        });
    std::sort(
        catalog.previewReleases.begin(), catalog.previewReleases.end(), [](const ReleaseInfo& a, const ReleaseInfo& b) {
            if (a.publishedAt != b.publishedAt) {
                return a.publishedAt > b.publishedAt;
            }
            return a.prNumber > b.prNumber;
        });

    if (!catalog.stableReleases.isEmpty()) {
        catalog.latestStable = catalog.stableReleases.first();
        catalog.hasStableUpdate = (catalog.latestStable->installState == ReleaseInstallState::UpdateAvailable);
    }

    return catalog;
}

bool ModernReleaseUpdateHelper::shouldRunAutoCheck(bool autoCheckEnabled, qint64 lastCheckMs, qint64 nowMs)
{
    if (!autoCheckEnabled) {
        return false;
    }
    if (lastCheckMs <= 0 || nowMs < lastCheckMs) {
        return true;
    }
    return (nowMs - lastCheckMs) >= AutoCheckIntervalMs;
}

bool ModernReleaseUpdateHelper::shouldShowUpdateBanner(const ReleaseCatalog& catalog, const QString& dismissedTag)
{
    if (!catalog.hasStableUpdate || !catalog.latestStable.has_value()) {
        return false;
    }
    if (!catalog.latestStable->hasSigningAssets) {
        return false;
    }
    return catalog.latestStable->tagName != dismissedTag.trimmed();
}

QString ModernReleaseUpdateHelper::formatFileSize(qint64 bytes)
{
    if (bytes <= 0) {
        return QStringLiteral("0 B");
    }
    constexpr double kKiB = 1024.0;
    constexpr double kMiB = kKiB * 1024.0;
    if (static_cast<double>(bytes) >= kMiB) {
        return QStringLiteral("%1 MB").arg(static_cast<double>(bytes) / kMiB, 0, 'f', 1);
    }
    if (static_cast<double>(bytes) >= kKiB) {
        return QStringLiteral("%1 KB").arg(static_cast<double>(bytes) / kKiB, 0, 'f', 0);
    }
    return QStringLiteral("%1 B").arg(bytes);
}
