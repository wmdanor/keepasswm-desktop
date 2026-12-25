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

#include "config-keepassx.h"
#include "crypto/Random.h"
#include "gui2/ModernAppUpdater.h"
#include "gui2/ModernReleaseUpdateHelper.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUrl>

#include <botan/ed25519.h>
#include <botan/pubkey.h>

#include <vector>

namespace
{
    struct TestKeyPair
    {
        std::unique_ptr<Botan::Ed25519_PrivateKey> priv;
        QByteArray pubBytes;
        QString pubHex;
    };

    TestKeyPair generateTestKeyPair()
    {
        auto rng = randomGen()->getRng();
        TestKeyPair kp;
        kp.priv = std::make_unique<Botan::Ed25519_PrivateKey>(*rng);
        const auto pubVec = kp.priv->get_public_key();
        kp.pubBytes = QByteArray(reinterpret_cast<const char*>(pubVec.data()), static_cast<int>(pubVec.size()));
        kp.pubHex = QString::fromLatin1(kp.pubBytes.toHex());
        return kp;
    }

    QByteArray signBase64(const TestKeyPair& kp, const QByteArray& message)
    {
        auto rng = randomGen()->getRng();
        Botan::PK_Signer signer(*kp.priv, *rng, "Pure");
        const auto sig = signer.sign_message(
            reinterpret_cast<const uint8_t*>(message.constData()), static_cast<size_t>(message.size()), *rng);
        return QByteArray(reinterpret_cast<const char*>(sig.data()), static_cast<int>(sig.size())).toBase64();
    }

    QByteArray makeManifestJson(const QString& channel = QStringLiteral("stable"),
                                const QString& tag = QStringLiteral("2.8.0-wm.4"),
                                const QString& version = QStringLiteral("2.8.0-wm.4"),
                                int buildNumber = 4,
                                const QString& commitSha = QStringLiteral("0123456789abcdef0123456789abcdef01234567"),
                                const QString& arch = QStringLiteral("x86_64"),
                                const QString& assetName = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage"),
                                qint64 assetSize = 12345678,
                                const QString& assetSha256 = QString(64, QLatin1Char('a')),
                                const QString& repo = QStringLiteral("wmdanor/keepassxc"))
    {
        QJsonObject obj;
        obj.insert(QStringLiteral("schema"), QString::fromLatin1(ModernReleaseUpdateHelper::ManifestSchema));
        obj.insert(QStringLiteral("repo"), repo);
        obj.insert(QStringLiteral("channel"), channel);
        obj.insert(QStringLiteral("tag"), tag);
        obj.insert(QStringLiteral("version"), version);
        obj.insert(QStringLiteral("build_number"), buildNumber);
        obj.insert(QStringLiteral("commit_sha"), commitSha);
        obj.insert(QStringLiteral("arch"), arch);
        obj.insert(QStringLiteral("asset_name"), assetName);
        obj.insert(QStringLiteral("asset_size"), assetSize);
        obj.insert(QStringLiteral("asset_sha256"), assetSha256);
        obj.insert(QStringLiteral("published_at"), QStringLiteral("2026-12-20T00:00:00Z"));
        return QJsonDocument(obj).toJson(QJsonDocument::Indented);
    }

    ModernReleaseUpdateHelper::CurrentAppIdentity makeTestIdentity(const QByteArray& pubKey,
                                                                   const QString& channel = QStringLiteral("stable"),
                                                                   int buildNumber = 3,
                                                                   const QString& tag = QStringLiteral("2.8.0-wm.3"),
                                                                   const QString& commitSha = QStringLiteral("aaaaaaa"))
    {
        ModernReleaseUpdateHelper::CurrentAppIdentity id;
        id.version = QStringLiteral("2.8.0-wm.3");
        id.buildNumber = buildNumber;
        id.channel = channel;
        id.releaseTag = tag;
        id.commitSha = commitSha;
        id.pinnedEd25519PubKey = pubKey;
        id.arch = QStringLiteral("x86_64");
        return id;
    }

    ModernReleaseUpdateHelper::ReleaseInfo makeStableRelease()
    {
        ModernReleaseUpdateHelper::ReleaseInfo rel;
        rel.channel = ModernReleaseUpdateHelper::ReleaseChannel::Stable;
        rel.tagName = QStringLiteral("2.8.0-wm.4");
        rel.versionName = QStringLiteral("2.8.0-wm.4");
        rel.buildNumber = 4;
        rel.commitSha = QStringLiteral("0123456789abcdef0123456789abcdef01234567");
        rel.authorLogin = QStringLiteral("github-actions[bot]");
        rel.appImageAsset.name = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage");
        rel.appImageAsset.size = 12345678;
        rel.appImageAsset.sha256Digest = QString(64, QLatin1Char('a'));
        rel.appImageAsset.uploaderLogin = QStringLiteral("github-actions[bot]");
        rel.appImageAsset.downloadUrl =
            QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/2.8.0-wm.4/%1")
                     .arg(rel.appImageAsset.name));
        rel.bodyExpectedSha256 = QString(64, QLatin1Char('a'));
        rel.hasSigningAssets = true;
        return rel;
    }

#ifdef KPXC_FEATURE_UPDATES
    class FakeReply : public QNetworkReply
    {
    public:
        FakeReply(const QNetworkRequest& request, int status, QByteArray body, QObject* parent)
            : QNetworkReply(parent)
            , m_body(std::move(body))
        {
            setRequest(request);
            setUrl(request.url());
            setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
            if (status == 404) {
                setError(ContentNotFoundError, QStringLiteral("Not found"));
            }
            open(ReadOnly);
            QTimer::singleShot(0, this, [this] {
                emit readyRead();
                setFinished(true);
                emit finished();
            });
        }

        void abort() override
        {
        }

        qint64 bytesAvailable() const override
        {
            return m_body.size() + QNetworkReply::bytesAvailable();
        }

    protected:
        qint64 readData(char* data, qint64 maxSize) override
        {
            const auto size = std::min<qint64>(maxSize, m_body.size());
            std::copy_n(m_body.constData(), size, data);
            m_body.remove(0, size);
            return size;
        }

    private:
        QByteArray m_body;
    };

    // Answers for a repository that has the given name, and with 404 for every other address
    class FakeGitHub : public QNetworkAccessManager
    {
    public:
        explicit FakeGitHub(const QString& repo)
            : m_path(QStringLiteral("/repos/%1/releases").arg(repo))
        {
        }

        QStringList requestedPaths;
        QHash<QString, QByteArray> files;

    protected:
        QNetworkReply* createRequest(Operation, const QNetworkRequest& request, QIODevice*) override
        {
            const auto path = request.url().path();
            requestedPaths << path;
            if (files.contains(path)) {
                return new FakeReply(request, 200, files.value(path), this);
            }
            return path == m_path ? new FakeReply(request, 200, "[]", this) : new FakeReply(request, 404, "{}", this);
        }

    private:
        QString m_path;
    };
#endif
} // namespace

class TestModernUpdater : public QObject
{
    Q_OBJECT

private slots:
    void testUrlAndActorAllowlists();
    void testRepositoryRename_data();
    void testRepositoryRename();
    void testEd25519ManifestVerificationAndBindings();
    void testPreviewKeyIsSeparate();
    void testInstallRefusesPreviewOfUnknownKey();
    void testReleasesJsonParsingAndState();
    void testAutoCheckThrottleAndBannerLogic();
    void testAppImageHeaderValidation();
    void testAtomicInstallVerifiedFile();
    void testPinnedReleaseSigningKey();
};

void TestModernUpdater::testUrlAndActorAllowlists()
{
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubActor(QStringLiteral("wmdanor")));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubActor(QStringLiteral("WMDANOR")));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubActor(QStringLiteral("github-actions[bot]")));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedGitHubActor(QStringLiteral("evil-user")));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedGitHubActor(QStringLiteral("wmdanor-evil")));

    const QString tag = QStringLiteral("2.8.0-wm.4");
    const QString asset = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage");
    const QUrl goodUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/%1/%2").arg(tag, asset));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(goodUrl, tag, asset));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(goodUrl, tag, asset));

    // Reject wrong scheme, port, userinfo, fragment, query, host, path traversal
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("http://github.com/wmdanor/keepassxc/releases/download/%1/%2").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com:8443/wmdanor/keepassxc/releases/download/%1/%2").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://user@github.com/wmdanor/keepassxc/releases/download/%1/%2").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/%1/%2#frag").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/%1/%2?x=1").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com.evil.example/wmdanor/keepassxc/releases/download/%1/%2")
                 .arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com/other/keepassxc/releases/download/%1/%2").arg(tag, asset)),
        tag,
        asset));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/") + tag + QStringLiteral("/..%2f")
             + asset),
        tag,
        asset));

    // CDN redirect hosts allowed only over HTTPS 443 with no userinfo/fragment/traversal
    const QUrl goodCdn(QStringLiteral("https://release-assets.githubusercontent.com/github-production/abc?sig=xyz"));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(goodCdn, tag, asset));
    const QUrl goodObjects(QStringLiteral("https://objects.githubusercontent.com/github-production/abc?sig=xyz"));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(goodObjects, tag, asset));
    const QUrl evilCdn(QStringLiteral("https://objects.githubusercontent.com.evil.test/abc"));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(evilCdn, tag, asset));
    const QUrl plainCdn(QStringLiteral("http://objects.githubusercontent.com/abc"));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedDownloadRedirectUrl(plainCdn, tag, asset));

    // Web URLs
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases"))));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/tag/2.8.0-wm.4"))));
    QVERIFY(ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/pull/34"))));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(
        QUrl(QStringLiteral("https://github.com/other/repo/releases"))));
    QVERIFY(!ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(
        QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases?foo=bar"))));
}

void TestModernUpdater::testRepositoryRename_data()
{
    QTest::addColumn<QString>("repo");
    QTest::addColumn<bool>("trusted");

    QTest::newRow("before the rename") << QStringLiteral("wmdanor/keepassxc") << true;
    QTest::newRow("after the rename") << QStringLiteral("wmdanor/keepasswm-desktop") << true;
    QTest::newRow("another repository") << QStringLiteral("wmdanor/keepasswm-android") << false;
    QTest::newRow("another owner") << QStringLiteral("other/keepasswm-desktop") << false;
}

void TestModernUpdater::testRepositoryRename()
{
    QFETCH(QString, repo);
    QFETCH(bool, trusted);

    const auto release = makeStableRelease();
    const auto& asset = release.appImageAsset;
    const auto webUrl = QStringLiteral("https://github.com/") + repo;
    QCOMPARE(ModernReleaseUpdateHelper::isTrustedReleaseAssetUrl(
                 QUrl(QStringLiteral("%1/releases/download/%2/%3").arg(webUrl, release.tagName, asset.name)),
                 release.tagName,
                 asset.name),
             trusted);
    QCOMPARE(ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(QUrl(webUrl + QStringLiteral("/releases"))), trusted);
    QCOMPARE(ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(QUrl(webUrl + QStringLiteral("/pull/34"))), trusted);

    const auto kp = generateTestKeyPair();
    const auto manifest = makeManifestJson(QStringLiteral("stable"),
                                           release.tagName,
                                           release.versionName,
                                           release.buildNumber,
                                           release.commitSha,
                                           QStringLiteral("x86_64"),
                                           asset.name,
                                           asset.size,
                                           asset.sha256Digest,
                                           repo);
    QString error;
    QCOMPARE(ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
                 manifest, signBase64(kp, manifest), release, makeTestIdentity(kp.pubBytes), nullptr, &error),
             trusted);

#ifdef KPXC_FEATURE_UPDATES
    // The API is asked under each known name, so a rename needs no new app version
    FakeGitHub github(repo);
    ModernAppUpdater updater(nullptr, &github);
    QSignalSpy fetched(&updater, &ModernAppUpdater::releasesFetched);
    QSignalSpy failed(&updater, &ModernAppUpdater::fetchFailed);
    updater.fetchReleases();
    QTRY_COMPARE(fetched.count() + failed.count(), 1);
    QCOMPARE(fetched.count(), trusted ? 1 : 0);
    QVERIFY(!updater.isBusy());
    QVERIFY(github.requestedPaths.size() <= 2);
#endif
}

void TestModernUpdater::testEd25519ManifestVerificationAndBindings()
{
    const auto kp = generateTestKeyPair();
    const auto otherKp = generateTestKeyPair();
    const auto parsedPub = ModernReleaseUpdateHelper::parseEd25519PublicKeyHex(kp.pubHex);
    QCOMPARE(parsedPub, kp.pubBytes);
    QVERIFY(ModernReleaseUpdateHelper::parseEd25519PublicKeyHex(QStringLiteral("not-hex")).isEmpty());
    QCOMPARE(ModernReleaseUpdateHelper::formatPublicKeyFingerprint(parsedPub).size(), 19); // XXXX:XXXX:XXXX:XXXX

    const auto id = makeTestIdentity(parsedPub);
    const auto rel = makeStableRelease();
    const QByteArray manifest = makeManifestJson();
    const QByteArray sig = signBase64(kp, manifest);

    ModernReleaseUpdateHelper::SignedManifest verified;
    QString err;
    QVERIFY2(ModernReleaseUpdateHelper::parseAndVerifySignedManifest(manifest, sig, rel, id, &verified, &err),
             qPrintable(err));
    QCOMPARE(verified.tag, rel.tagName);
    QCOMPARE(verified.assetSize, rel.appImageAsset.size);
    QCOMPARE(verified.assetSha256, QString(64, QLatin1Char('a')));

    // Empty pinned key fails closed
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        manifest, sig, rel, makeTestIdentity({}), nullptr, &err));

    // Wrong key fails
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        manifest, sig, rel, makeTestIdentity(otherKp.pubBytes), nullptr, &err));

    // Tampered manifest byte fails
    QByteArray tampered = manifest;
    tampered.replace("12345678", "12345679");
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(tampered, sig, rel, id, nullptr, &err));

    // Corrupt / wrong-length signature fails
    QVERIFY(
        !ModernReleaseUpdateHelper::parseAndVerifySignedManifest(manifest, QByteArray("AAAA"), rel, id, nullptr, &err));

    // Cross-channel swap fails
    const QByteArray previewManifest = makeManifestJson(QStringLiteral("preview"));
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        previewManifest, signBase64(kp, previewManifest), rel, id, nullptr, &err));

    // Tag swap fails
    const QByteArray wrongTag = makeManifestJson(QStringLiteral("stable"), QStringLiteral("2.8.0-wm.9"));
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        wrongTag, signBase64(kp, wrongTag), rel, id, nullptr, &err));

    // Arch mismatch fails
    const QByteArray wrongArch = makeManifestJson(QStringLiteral("stable"),
                                                  rel.tagName,
                                                  rel.versionName,
                                                  rel.buildNumber,
                                                  rel.commitSha,
                                                  QStringLiteral("aarch64"));
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        wrongArch, signBase64(kp, wrongArch), rel, id, nullptr, &err));

    // Asset size mismatch fails
    const QByteArray wrongSize = makeManifestJson(QStringLiteral("stable"),
                                                  rel.tagName,
                                                  rel.versionName,
                                                  rel.buildNumber,
                                                  rel.commitSha,
                                                  QStringLiteral("x86_64"),
                                                  rel.appImageAsset.name,
                                                  rel.appImageAsset.size + 1);
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
        wrongSize, signBase64(kp, wrongSize), rel, id, nullptr, &err));

    // GitHub asset.digest mismatch fails
    auto badDigestRel = rel;
    badDigestRel.appImageAsset.sha256Digest = QString(64, QLatin1Char('b'));
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(manifest, sig, badDigestRel, id, nullptr, &err));

    // Release body SHA-256 mismatch fails
    auto badBodyRel = rel;
    badBodyRel.bodyExpectedSha256 = QString(64, QLatin1Char('c'));
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(manifest, sig, badBodyRel, id, nullptr, &err));

    // Commit mismatch fails
    auto badCommitRel = rel;
    badCommitRel.commitSha = QStringLiteral("fedcba9876543210fedcba9876543210fedcba98");
    QVERIFY(!ModernReleaseUpdateHelper::parseAndVerifySignedManifest(manifest, sig, badCommitRel, id, nullptr, &err));

    // SHA-256 hex equality
    QVERIFY(ModernReleaseUpdateHelper::sha256HexEquals(QStringLiteral("sha256:") + QString(64, QLatin1Char('A')),
                                                       QString(64, QLatin1Char('a'))));
    QVERIFY(!ModernReleaseUpdateHelper::sha256HexEquals(QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b'))));
    QVERIFY(!ModernReleaseUpdateHelper::sha256HexEquals(QStringLiteral("abcd"), QStringLiteral("abcd")));
}

void TestModernUpdater::testPreviewKeyIsSeparate()
{
    const auto releaseKp = generateTestKeyPair();
    const auto previewKp = generateTestKeyPair();
    auto id = makeTestIdentity(releaseKp.pubBytes);
    id.pinnedPreviewEd25519PubKey = previewKp.pubBytes;

    const auto stable = makeStableRelease();
    auto preview = stable;
    preview.channel = ModernReleaseUpdateHelper::ReleaseChannel::Preview;
    preview.tagName = QStringLiteral("pr-34");
    preview.prNumber = 34;
    preview.versionName = QStringLiteral("2.8.0-wm.0-pr.34.12");
    preview.buildNumber = 12;
    preview.appImageAsset.name = QStringLiteral("KeePassWM-pr-34-x86_64.AppImage");

    const QByteArray stableManifest = makeManifestJson();
    const QByteArray previewManifest = makeManifestJson(QStringLiteral("preview"),
                                                        preview.tagName,
                                                        preview.versionName,
                                                        preview.buildNumber,
                                                        preview.commitSha,
                                                        QStringLiteral("x86_64"),
                                                        preview.appImageAsset.name);
    const auto verify = [](const QByteArray& manifest,
                           const TestKeyPair& signer,
                           const ModernReleaseUpdateHelper::ReleaseInfo& release,
                           const ModernReleaseUpdateHelper::CurrentAppIdentity& identity) {
        return ModernReleaseUpdateHelper::parseAndVerifySignedManifest(
            manifest, signBase64(signer, manifest), release, identity, nullptr);
    };

    // Each key works for its own channel
    QVERIFY(verify(stableManifest, releaseKp, stable, id));
    QVERIFY(verify(previewManifest, previewKp, preview, id));

    // The preview key must never sign a stable release, and the release key never signs a preview
    QVERIFY(!verify(stableManifest, previewKp, stable, id));
    QVERIFY(!verify(previewManifest, releaseKp, preview, id));

    // A correctly signed preview is not accepted in place of a stable release
    QVERIFY(!verify(previewManifest, previewKp, stable, id));

    // A build without a preview key installs no previews, but still verifies stable releases
    id.pinnedPreviewEd25519PubKey.clear();
    QVERIFY(!id.canVerify(ModernReleaseUpdateHelper::ReleaseChannel::Preview));
    QVERIFY(!verify(previewManifest, previewKp, preview, id));
    QVERIFY(verify(stableManifest, releaseKp, stable, id));

    // A preview that is installed finds the way back to stable
    id.channel = QStringLiteral("preview");
    id.releaseTag = preview.tagName;
    QCOMPARE(ModernReleaseUpdateHelper::evaluateInstallState(stable, id),
             ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel);
    QVERIFY(verify(stableManifest, releaseKp, stable, id));
}

void TestModernUpdater::testInstallRefusesPreviewOfUnknownKey()
{
#ifndef KPXC_FEATURE_UPDATES
    QSKIP("Update checks are disabled in this build");
#else
    const auto unknownKp = generateTestKeyPair();
    auto preview = makeStableRelease();
    preview.channel = ModernReleaseUpdateHelper::ReleaseChannel::Preview;
    preview.tagName = QStringLiteral("pr-34");
    preview.appImageAsset.name = QStringLiteral("KeePassWM-pr-34-x86_64.AppImage");
    const auto setAsset = [&preview](ModernReleaseUpdateHelper::ReleaseAsset& asset, const QString& suffix) {
        asset.name = preview.appImageAsset.name + suffix;
        asset.size = 100;
        asset.downloadUrl = QUrl(
            QStringLiteral("https://github.com/wmdanor/keepasswm-desktop/releases/download/pr-34/%1").arg(asset.name));
    };
    setAsset(preview.manifestAsset, QStringLiteral(".manifest.json"));
    setAsset(preview.signatureAsset, QStringLiteral(".manifest.json.sig"));
    setAsset(preview.appImageAsset, {});

    FakeGitHub github(QStringLiteral("wmdanor/keepasswm-desktop"));
    const QByteArray manifest = makeManifestJson(QStringLiteral("preview"), preview.tagName);
    github.files.insert(preview.manifestAsset.downloadUrl.path(), manifest);
    github.files.insert(preview.signatureAsset.downloadUrl.path(), signBase64(unknownKp, manifest));

    ModernAppUpdater updater(nullptr, &github);
    QSignalSpy failed(&updater, &ModernAppUpdater::installFailed);
    updater.startInstall(preview, QStringLiteral("/nonexistent/KeePassWM.AppImage"));
    QTRY_COMPARE(failed.count(), 1);
    const QString error = failed.first().first().toString();
    if (ModernReleaseUpdateHelper::CurrentAppIdentity::current().canVerify(preview.channel)) {
        QVERIFY2(error.contains(QStringLiteral("signature verification failed")), qPrintable(error));
    } else {
        QVERIFY2(error.contains(QStringLiteral("preview signing key")), qPrintable(error));
        QVERIFY(github.requestedPaths.isEmpty());
    }
    // The AppImage itself is never downloaded
    QVERIFY(!github.requestedPaths.contains(preview.appImageAsset.downloadUrl.path()));
#endif
}

void TestModernUpdater::testReleasesJsonParsingAndState()
{
    const auto makeAsset =
        [](const QString& tag, const QString& name, qint64 size, const QString& uploader, const QString& digest = {}) {
            QJsonObject a;
            a.insert(QStringLiteral("name"), name);
            a.insert(QStringLiteral("size"), size);
            a.insert(QStringLiteral("browser_download_url"),
                     QStringLiteral("https://github.com/wmdanor/keepassxc/releases/download/%1/%2").arg(tag, name));
            if (!digest.isEmpty()) {
                a.insert(QStringLiteral("digest"), digest);
            }
            QJsonObject up;
            up.insert(QStringLiteral("login"), uploader);
            a.insert(QStringLiteral("uploader"), up);
            return a;
        };

    const QString sha4 = QString(64, QLatin1Char('4'));
    const QString sha2 = QString(64, QLatin1Char('2'));
    const QString sha34 = QString(64, QLatin1Char('3'));

    QJsonArray arr;

    // Stable build 4 (newer)
    {
        const QString tag = QStringLiteral("2.8.0-wm.4");
        const QString app = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage");
        QJsonObject r;
        r.insert(QStringLiteral("tag_name"), tag);
        r.insert(QStringLiteral("name"), QStringLiteral("KeePassWM 2.8.0-wm.4"));
        r.insert(QStringLiteral("prerelease"), false);
        r.insert(QStringLiteral("draft"), false);
        r.insert(QStringLiteral("published_at"), QStringLiteral("2026-12-20T12:00:00Z"));
        r.insert(QStringLiteral("html_url"),
                 QStringLiteral("https://github.com/wmdanor/keepassxc/releases/tag/%1").arg(tag));
        r.insert(QStringLiteral("author"),
                 QJsonObject{{QStringLiteral("login"), QStringLiteral("github-actions[bot]")}});
        r.insert(
            QStringLiteral("body"),
            QStringLiteral(
                "**Commit:** `1111111`\n**SHA-256:** `%1`\n\nAdded **verified** <script>alert(1)</script> updater.")
                .arg(sha4));
        r.insert(
            QStringLiteral("assets"),
            QJsonArray{
                makeAsset(tag, app + QStringLiteral(".zsync"), 200000, QStringLiteral("github-actions[bot]")),
                makeAsset(tag, app, 50000000, QStringLiteral("github-actions[bot]"), QStringLiteral("sha256:") + sha4),
                makeAsset(tag, app + QStringLiteral(".manifest.json"), 512, QStringLiteral("github-actions[bot]")),
                makeAsset(tag, app + QStringLiteral(".manifest.json.sig"), 90, QStringLiteral("github-actions[bot]"))});
        arr.append(r);
    }

    // Stable build 3 (installed same commit)
    {
        const QString tag = QStringLiteral("2.8.0-wm.3");
        const QString app = QStringLiteral("KeePassWM-2.8.0-wm.3-x86_64.AppImage");
        QJsonObject r;
        r.insert(QStringLiteral("tag_name"), tag);
        r.insert(QStringLiteral("prerelease"), false);
        r.insert(QStringLiteral("draft"), false);
        r.insert(QStringLiteral("published_at"), QStringLiteral("2026-12-19T12:00:00Z"));
        r.insert(QStringLiteral("author"), QJsonObject{{QStringLiteral("login"), QStringLiteral("wmdanor")}});
        r.insert(QStringLiteral("body"), QStringLiteral("**Commit:** `aaaaaaa`"));
        r.insert(QStringLiteral("assets"),
                 QJsonArray{makeAsset(tag, app, 49000000, QStringLiteral("wmdanor")),
                            makeAsset(tag, app + QStringLiteral(".manifest.json"), 512, QStringLiteral("wmdanor")),
                            makeAsset(tag, app + QStringLiteral(".manifest.json.sig"), 90, QStringLiteral("wmdanor"))});
        arr.append(r);
    }

    // Stable build 2 (rollback)
    {
        const QString tag = QStringLiteral("2.8.0-wm.2");
        const QString app = QStringLiteral("KeePassWM-2.8.0-wm.2-x86_64.AppImage");
        QJsonObject r;
        r.insert(QStringLiteral("tag_name"), tag);
        r.insert(QStringLiteral("prerelease"), false);
        r.insert(QStringLiteral("draft"), false);
        r.insert(QStringLiteral("published_at"), QStringLiteral("2026-12-18T12:00:00Z"));
        r.insert(QStringLiteral("author"), QJsonObject{{QStringLiteral("login"), QStringLiteral("wmdanor")}});
        r.insert(QStringLiteral("body"), QStringLiteral("%1  %2").arg(sha2, app));
        r.insert(QStringLiteral("assets"),
                 QJsonArray{makeAsset(tag, app, 48000000, QStringLiteral("wmdanor")),
                            makeAsset(tag, app + QStringLiteral(".manifest.json"), 512, QStringLiteral("wmdanor")),
                            makeAsset(tag, app + QStringLiteral(".manifest.json.sig"), 90, QStringLiteral("wmdanor"))});
        arr.append(r);
    }

    // Untrusted author release (must be skipped)
    {
        const QString tag = QStringLiteral("2.8.0-wm.99");
        const QString app = QStringLiteral("KeePassWM-2.8.0-wm.99-x86_64.AppImage");
        QJsonObject r;
        r.insert(QStringLiteral("tag_name"), tag);
        r.insert(QStringLiteral("prerelease"), false);
        r.insert(QStringLiteral("draft"), false);
        r.insert(QStringLiteral("author"), QJsonObject{{QStringLiteral("login"), QStringLiteral("attacker")}});
        r.insert(QStringLiteral("assets"), QJsonArray{makeAsset(tag, app, 48000000, QStringLiteral("attacker"))});
        arr.append(r);
    }

    // PR Preview release
    {
        const QString tag = QStringLiteral("pr-34");
        const QString app = QStringLiteral("KeePassWM-pr-34-x86_64.AppImage");
        QJsonObject r;
        r.insert(QStringLiteral("tag_name"), tag);
        r.insert(QStringLiteral("name"), QStringLiteral("PR #34 Preview"));
        r.insert(QStringLiteral("prerelease"), true);
        r.insert(QStringLiteral("draft"), false);
        r.insert(QStringLiteral("published_at"), QStringLiteral("2026-12-20T14:00:00Z"));
        r.insert(QStringLiteral("html_url"), QStringLiteral("https://github.com/wmdanor/keepassxc/pull/34"));
        r.insert(QStringLiteral("author"),
                 QJsonObject{{QStringLiteral("login"), QStringLiteral("github-actions[bot]")}});
        r.insert(QStringLiteral("body"),
                 QStringLiteral("**PR Title:** Fix Wayland Auto-Type Shift Latch\n**Commit:** `764d22d`\n**Build:** "
                                "`42`\n**SHA-256:** `%1`")
                     .arg(sha34));
        r.insert(
            QStringLiteral("assets"),
            QJsonArray{
                makeAsset(tag, app, 51000000, QStringLiteral("github-actions[bot]")),
                makeAsset(tag, app + QStringLiteral(".manifest.json"), 512, QStringLiteral("github-actions[bot]")),
                makeAsset(tag, app + QStringLiteral(".manifest.json.sig"), 90, QStringLiteral("github-actions[bot]"))});
        arr.append(r);
    }

    const auto id = makeTestIdentity(
        QByteArray(32, '\x11'), QStringLiteral("stable"), 3, QStringLiteral("2.8.0-wm.3"), QStringLiteral("aaaaaaa"));
    QString err;
    const auto catalog = ModernReleaseUpdateHelper::parseReleasesJson(QJsonDocument(arr).toJson(), id, &err);
    QVERIFY2(catalog.has_value(), qPrintable(err));
    QCOMPARE(catalog->skippedUntrustedCount, 1);
    QCOMPARE(catalog->stableReleases.size(), 3);
    QCOMPARE(catalog->previewReleases.size(), 1);
    QVERIFY(catalog->hasStableUpdate);
    QVERIFY(catalog->latestStable.has_value());
    QCOMPARE(catalog->latestStable->tagName, QStringLiteral("2.8.0-wm.4"));
    QCOMPARE(catalog->stableReleases.at(0).installState,
             ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable);
    QVERIFY(!catalog->stableReleases.at(0).bodyPlainSummary.contains(QLatin1String("<script>")));
    QCOMPARE(catalog->stableReleases.at(1).installState, ModernReleaseUpdateHelper::ReleaseInstallState::Installed);
    QCOMPARE(catalog->stableReleases.at(2).installState, ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild);
    QCOMPARE(catalog->stableReleases.at(2).bodyExpectedSha256, sha2);
    QCOMPARE(catalog->previewReleases.at(0).prNumber, 34);
    QCOMPARE(catalog->previewReleases.at(0).prTitle, QStringLiteral("Fix Wayland Auto-Type Shift Latch"));
    QCOMPARE(catalog->previewReleases.at(0).buildNumber, 42);
    QVERIFY(catalog->previewReleases.at(0).hasSigningAssets);
    QVERIFY(catalog->stableReleases.at(0).hasSigningAssets);
    // The .zsync file is for AppImage managers. The app must still pick the signed AppImage.
    QCOMPARE(catalog->stableReleases.at(0).appImageAsset.name, QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage"));
    QCOMPARE(catalog->previewReleases.at(0).installState,
             ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel);

    // Same build, different commit
    auto diffCommitId = id;
    diffCommitId.buildNumber = 4;
    diffCommitId.commitSha = QStringLiteral("2222222");
    QCOMPARE(ModernReleaseUpdateHelper::evaluateInstallState(catalog->stableReleases.at(0), diffCommitId),
             ModernReleaseUpdateHelper::ReleaseInstallState::SameBuildDifferentCommit);
}

void TestModernUpdater::testAutoCheckThrottleAndBannerLogic()
{
    const qint64 now = 1735000000000LL;
    const qint64 twelveHours = ModernReleaseUpdateHelper::AutoCheckIntervalMs;
    QVERIFY(!ModernReleaseUpdateHelper::shouldRunAutoCheck(false, 0, now));
    QVERIFY(ModernReleaseUpdateHelper::shouldRunAutoCheck(true, 0, now));
    QVERIFY(!ModernReleaseUpdateHelper::shouldRunAutoCheck(true, now - twelveHours + 1000, now));
    QVERIFY(ModernReleaseUpdateHelper::shouldRunAutoCheck(true, now - twelveHours, now));

    ModernReleaseUpdateHelper::ReleaseCatalog catalog;
    catalog.latestStable = makeStableRelease();
    catalog.hasStableUpdate = true;
    QVERIFY(ModernReleaseUpdateHelper::shouldShowUpdateBanner(catalog, {}));
    QVERIFY(!ModernReleaseUpdateHelper::shouldShowUpdateBanner(catalog, QStringLiteral("2.8.0-wm.4")));
    catalog.latestStable->hasSigningAssets = false;
    QVERIFY(!ModernReleaseUpdateHelper::shouldShowUpdateBanner(catalog, {}));
}

void TestModernUpdater::testAppImageHeaderValidation()
{
    QByteArray valid("\x7f"
                     "ELF\x02\x01\x01\x00"
                     "AI\x02\x00\x00\x00\x00\x00",
                     16);
    QVERIFY(ModernReleaseUpdateHelper::verifyAppImageHeader(valid));

    QByteArray plainElf("\x7f"
                        "ELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                        16);
    QVERIFY(!ModernReleaseUpdateHelper::verifyAppImageHeader(plainElf));

    QByteArray tooShort("\x7f"
                        "ELF",
                        4);
    QVERIFY(!ModernReleaseUpdateHelper::verifyAppImageHeader(tooShort));
}

void TestModernUpdater::testAtomicInstallVerifiedFile()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QString targetPath = tempDir.filePath(QStringLiteral("KeePassWM.AppImage"));
    const QString stagedPath = tempDir.filePath(QStringLiteral("verified.staged"));

    {
        QFile oldFile(targetPath);
        QVERIFY(oldFile.open(QIODevice::WriteOnly));
        QCOMPARE(oldFile.write("old-version-payload"), 19);
    }
    {
        QFile stagedFile(stagedPath);
        QVERIFY(stagedFile.open(QIODevice::WriteOnly));
        QCOMPARE(stagedFile.write("new-verified-appimage-payload"), 29);
    }

    QString err;
    QVERIFY2(ModernAppUpdater::atomicInstallVerifiedFile(stagedPath, targetPath, &err), qPrintable(err));

    QFile updated(targetPath);
    QVERIFY(updated.open(QIODevice::ReadOnly));
    QCOMPARE(updated.readAll(), QByteArray("new-verified-appimage-payload"));
    const auto perms = QFileInfo(targetPath).permissions();
    QVERIFY(perms.testFlag(QFileDevice::ExeOwner));
    QVERIFY(perms.testFlag(QFileDevice::ReadOwner));
    QVERIFY(perms.testFlag(QFileDevice::WriteOwner));
    QVERIFY(perms.testFlag(QFileDevice::ExeGroup));
    QVERIFY(perms.testFlag(QFileDevice::ExeOther));

    // Ensure no temporary files are left in the target directory
    const QDir dir(tempDir.path());
    QCOMPARE(dir.entryList(QDir::Files | QDir::Hidden, QDir::Name),
             QStringList({QStringLiteral("KeePassWM.AppImage"), QStringLiteral("verified.staged")}));

    // Refuse symlink destination
    const QString symlinkPath = tempDir.filePath(QStringLiteral("link.AppImage"));
    QVERIFY(QFile::link(targetPath, symlinkPath));
    QVERIFY(!ModernAppUpdater::atomicInstallVerifiedFile(stagedPath, symlinkPath, &err));

    // Refuse symlink source
    const QString stagedLink = tempDir.filePath(QStringLiteral("link.staged"));
    QVERIFY(QFile::link(stagedPath, stagedLink));
    QVERIFY(!ModernAppUpdater::atomicInstallVerifiedFile(stagedLink, targetPath, &err));

    // Refuse directory destination
    QVERIFY(!ModernAppUpdater::atomicInstallVerifiedFile(stagedPath, tempDir.path(), &err));

    // Unreadable/missing staged file leaves original target untouched
    QVERIFY(!ModernAppUpdater::atomicInstallVerifiedFile(
        tempDir.filePath(QStringLiteral("missing.staged")), targetPath, &err));
    QFile stillGood(targetPath);
    QVERIFY(stillGood.open(QIODevice::ReadOnly));
    QCOMPARE(stillGood.readAll(), QByteArray("new-verified-appimage-payload"));
}

void TestModernUpdater::testPinnedReleaseSigningKey()
{
    const QByteArray parsed =
        ModernReleaseUpdateHelper::parseEd25519PublicKeyHex(QStringLiteral(KEEPASSXC_MODERN_UPDATE_PUBKEY));
    QCOMPARE(parsed.size(), 32);

    const auto identity = ModernReleaseUpdateHelper::CurrentAppIdentity::current();
    QVERIFY(identity.hasPinnedKey());
    QCOMPARE(identity.pinnedEd25519PubKey, parsed);
    QVERIFY(!ModernReleaseUpdateHelper::formatPublicKeyFingerprint(parsed).isEmpty());

    // The preview key may be unset, but must never be the release key
    QCOMPARE(identity.pinnedPreviewEd25519PubKey,
             ModernReleaseUpdateHelper::parseEd25519PublicKeyHex(QStringLiteral(KEEPASSXC_MODERN_PREVIEW_PUBKEY)));
    QVERIFY(identity.pinnedPreviewEd25519PubKey != identity.pinnedEd25519PubKey);
}

QTEST_GUILESS_MAIN(TestModernUpdater)
#include "TestModernUpdater.moc"
