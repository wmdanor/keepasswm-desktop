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

#include "ModernUpdateDialog.h"

#include "ModernAppUpdater.h"
#include "ModernTheme.h"
#include "core/Config.h"
#include "core/Tools.h"
#include "gui/MessageBox.h"

#include <QCheckBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStyle>
#include <QTabWidget>
#include <QVBoxLayout>

namespace
{
    QLabel* makePlainLabel(const QString& text, QWidget* parent, const QString& role = {})
    {
        auto* label = new QLabel(text, parent);
        label->setTextFormat(Qt::PlainText);
        if (!role.isEmpty()) {
            label->setProperty("role", role);
        }
        return label;
    }

    void clearLayoutWidgets(QLayout* layout)
    {
        if (!layout) {
            return;
        }
        while (auto* item = layout->takeAt(0)) {
            if (auto* w = item->widget()) {
                delete w;
            }
            delete item;
        }
    }

    void repolish(QWidget* w)
    {
        if (!w || !w->style()) {
            return;
        }
        w->style()->unpolish(w);
        w->style()->polish(w);
        w->update();
    }

    QString defaultDownloadDirectory()
    {
        const QString saved = config()->get(Config::GUI_ModernUpdateDownloadDir).toString().trimmed();
        if (!saved.isEmpty() && QDir(saved).exists()) {
            return saved;
        }
        const QString appsDir = QDir::home().filePath(QStringLiteral("Applications"));
        if (QDir(appsDir).exists()) {
            return appsDir;
        }
        return QDir::homePath();
    }

    QString shortCommit(const QString& sha)
    {
        return sha.size() > 7 ? sha.left(7) : sha;
    }
} // namespace

ModernUpdateDialog::ModernUpdateDialog(QWidget* parent, bool autoFetch)
    : QDialog(parent)
    , m_updater(new ModernAppUpdater(this))
    , m_identity(ModernReleaseUpdateHelper::CurrentAppIdentity::current())
{
    setObjectName(QStringLiteral("modernUpdateDialog"));
    setProperty("modernDialog", true);
    setWindowTitle(tr("Updates & Previews"));
    resize(650, 640);
    setMinimumSize(520, 480);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(12);

    // Header row
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(10);
    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(2);
    auto* titleLabel = makePlainLabel(tr("Updates & Previews"), this, QStringLiteral("paneTitle"));
    auto* subtitleLabel =
        makePlainLabel(tr("Verified GitHub Releases from wmdanor/keepasswm-desktop"), this, QStringLiteral("infoText"));
    subtitleLabel->setWordWrap(true);
    titleCol->addWidget(titleLabel);
    titleCol->addWidget(subtitleLabel);

    m_refreshButton = new QPushButton(tr("Refresh"), this);
    m_refreshButton->setObjectName(QStringLiteral("updateRefreshButton"));
    m_refreshButton->setProperty("role", QStringLiteral("subtleAction"));
    m_refreshButton->setAutoDefault(false);
    m_refreshButton->setDefault(false);
    headerRow->addLayout(titleCol, 1);
    headerRow->addWidget(m_refreshButton, 0, Qt::AlignTop);
    root->addLayout(headerRow);

    // Identity & Trust card
    auto* identityCard = new QFrame(this);
    identityCard->setObjectName(QStringLiteral("updateIdentityCard"));
    auto* idLayout = new QVBoxLayout(identityCard);
    idLayout->setContentsMargins(14, 12, 14, 12);
    idLayout->setSpacing(6);

    auto* idTopRow = new QHBoxLayout();
    idTopRow->setSpacing(8);
    m_identityVersionLabel = makePlainLabel({}, identityCard);
    m_identityVersionLabel->setObjectName(QStringLiteral("updateIdentityVersionLabel"));
    m_identityChannelPill = makePlainLabel({}, identityCard);
    m_identityChannelPill->setObjectName(QStringLiteral("updateReleaseBadge"));
    idTopRow->addWidget(m_identityVersionLabel);
    idTopRow->addWidget(m_identityChannelPill);
    idTopRow->addStretch(1);
    idLayout->addLayout(idTopRow);

    m_identityModeLabel = makePlainLabel({}, identityCard, QStringLiteral("infoText"));
    m_identityModeLabel->setObjectName(QStringLiteral("updateIdentityModeLabel"));
    m_identityModeLabel->setWordWrap(true);
    idLayout->addWidget(m_identityModeLabel);

    m_identityKeyLabel = makePlainLabel({}, identityCard, QStringLiteral("infoText"));
    m_identityKeyLabel->setObjectName(QStringLiteral("updateIdentityKeyLabel"));
    m_identityKeyLabel->setWordWrap(true);
    idLayout->addWidget(m_identityKeyLabel);

    m_autoCheckBox = new QCheckBox(tr("Check for stable updates automatically on launch"), identityCard);
    m_autoCheckBox->setObjectName(QStringLiteral("updateAutoCheckBox"));
    m_autoCheckBox->setChecked(config()->get(Config::GUI_ModernUpdateAutoCheck).toBool());
    idLayout->addWidget(m_autoCheckBox);
    root->addWidget(identityCard);

    // Status / Progress card
    m_progressCard = new QFrame(this);
    m_progressCard->setObjectName(QStringLiteral("updateProgressCard"));
    auto* progLayout = new QVBoxLayout(m_progressCard);
    progLayout->setContentsMargins(14, 10, 14, 10);
    progLayout->setSpacing(8);
    auto* progTopRow = new QHBoxLayout();
    progTopRow->setSpacing(10);
    m_statusLabel = makePlainLabel({}, m_progressCard, QStringLiteral("infoText"));
    m_statusLabel->setObjectName(QStringLiteral("updateStatusLabel"));
    m_statusLabel->setWordWrap(true);
    m_cancelButton = new QPushButton(tr("Cancel"), m_progressCard);
    m_cancelButton->setObjectName(QStringLiteral("updateCancelButton"));
    m_cancelButton->setProperty("role", QStringLiteral("subtleAction"));
    progTopRow->addWidget(m_statusLabel, 1);
    progTopRow->addWidget(m_cancelButton, 0, Qt::AlignVCenter);
    progLayout->addLayout(progTopRow);

    m_progressBar = new QProgressBar(m_progressCard);
    m_progressBar->setObjectName(QStringLiteral("updateProgressBar"));
    m_progressBar->setRange(0, 100);
    m_progressBar->setTextVisible(false);
    m_progressBar->setFixedHeight(6);
    progLayout->addWidget(m_progressBar);
    m_progressCard->setVisible(false);
    root->addWidget(m_progressCard);

    // Channel tabs
    m_tabs = new QTabWidget(this);
    m_tabs->setObjectName(QStringLiteral("updateChannelTabs"));

    auto* stableScroll = new QScrollArea(m_tabs);
    stableScroll->setObjectName(QStringLiteral("updateStableScroll"));
    stableScroll->setWidgetResizable(true);
    stableScroll->setFrameShape(QFrame::NoFrame);
    stableScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_stableContent = new QWidget(stableScroll);
    m_stableContent->setObjectName(QStringLiteral("updateStableContent"));
    m_stableLayout = new QVBoxLayout(m_stableContent);
    m_stableLayout->setContentsMargins(8, 8, 8, 8);
    m_stableLayout->setSpacing(10);
    stableScroll->setWidget(m_stableContent);
    m_tabs->addTab(stableScroll, tr("Stable"));

    auto* previewScroll = new QScrollArea(m_tabs);
    previewScroll->setObjectName(QStringLiteral("updatePreviewScroll"));
    previewScroll->setWidgetResizable(true);
    previewScroll->setFrameShape(QFrame::NoFrame);
    previewScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_previewContent = new QWidget(previewScroll);
    m_previewContent->setObjectName(QStringLiteral("updatePreviewContent"));
    m_previewLayout = new QVBoxLayout(m_previewContent);
    m_previewLayout->setContentsMargins(8, 8, 8, 8);
    m_previewLayout->setSpacing(10);
    previewScroll->setWidget(m_previewContent);
    m_tabs->addTab(previewScroll, tr("Previews (PR)"));

    root->addWidget(m_tabs, 1);

    // Footer close button
    auto* footer = new QHBoxLayout();
    auto* releasesLinkBtn = new QPushButton(tr("Open Releases Page"), this);
    releasesLinkBtn->setObjectName(QStringLiteral("updateOpenReleasesButton"));
    releasesLinkBtn->setProperty("role", QStringLiteral("subtleAction"));
    auto* closeBtn = new QPushButton(tr("Close"), this);
    closeBtn->setObjectName(QStringLiteral("updateCloseButton"));
    closeBtn->setProperty("role", QStringLiteral("subtleAction"));
    footer->addWidget(releasesLinkBtn);
    footer->addStretch(1);
    footer->addWidget(closeBtn);
    root->addLayout(footer);

    connect(m_refreshButton, &QPushButton::clicked, this, &ModernUpdateDialog::refreshReleases);
    connect(m_cancelButton, &QPushButton::clicked, m_updater, &ModernAppUpdater::cancel);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::close);
    connect(releasesLinkBtn, &QPushButton::clicked, this, [] {
        const QUrl url(QString::fromLatin1(ModernReleaseUpdateHelper::ReleasesWebUrl));
        if (ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(url)) {
            QDesktopServices::openUrl(url);
        }
    });
    connect(m_autoCheckBox, &QCheckBox::toggled, this, [](bool checked) {
        config()->set(Config::GUI_ModernUpdateAutoCheck, checked);
        config()->sync();
    });

    connect(m_updater,
            &ModernAppUpdater::releasesFetched,
            this,
            [this](const ModernReleaseUpdateHelper::ReleaseCatalog& catalog, bool) {
                config()->set(Config::GUI_ModernUpdateLastCheckUtc, QDateTime::currentMSecsSinceEpoch());
                config()->sync();
                setBusyUi(false);
                populateCatalog(catalog);
                if (catalog.skippedUntrustedCount > 0) {
                    setBusyUi(false,
                              tr("Skipped %1 release(s) from untrusted publishers.").arg(catalog.skippedUntrustedCount),
                              -1,
                              false);
                }
            });
    connect(m_updater, &ModernAppUpdater::fetchFailed, this, [this](const QString& errorMessage, bool) {
        setBusyUi(false, errorMessage, -1, true);
    });
    connect(m_updater, &ModernAppUpdater::progressChanged, this, [this](int percent, const QString& stageText) {
        setBusyUi(true, stageText, percent, false);
    });
    connect(m_updater,
            &ModernAppUpdater::installCompleted,
            this,
            [this](const ModernReleaseUpdateHelper::ReleaseInfo& release,
                   const QString& installedPath,
                   bool shouldRestartInPlace) {
                setBusyUi(false, tr("Verified AppImage installed."), 100, false);
                if (shouldRestartInPlace) {
                    emit restartRequested(release.versionName);
                    accept();
                } else {
                    MessageBox::information(
                        this,
                        tr("Verified AppImage Saved"),
                        // MessageBox shows rich text
                        tr("Verified %1 AppImage was saved to:\n%2")
                            .arg(release.versionName.toHtmlEscaped(), installedPath.toHtmlEscaped()));
                }
            });
    connect(m_updater, &ModernAppUpdater::installFailed, this, [this](const QString& errorMessage) {
        setBusyUi(false, errorMessage, -1, true);
    });
    connect(m_updater, &ModernAppUpdater::installCanceled, this, [this] {
        setBusyUi(false, tr("Operation canceled."), -1, false);
    });

    updateIdentityCard();
    applyTheme();

    if (autoFetch && !qEnvironmentVariableIsSet("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK")) {
        refreshReleases();
    }
}

ModernUpdateDialog::~ModernUpdateDialog()
{
    if (m_updater) {
        m_updater->cancel();
    }
}

void ModernUpdateDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (event && event->type() == QEvent::ApplicationPaletteChange) {
        applyTheme();
    }
}

void ModernUpdateDialog::applyTheme()
{
    if (m_applyingTheme) {
        return;
    }
    m_applyingTheme = true;
    const auto css = ModernTheme::buildStylesheet(ModernTheme::colors(palette()));
    if (styleSheet() != css) {
        setStyleSheet(css);
    }
    m_applyingTheme = false;
}

void ModernUpdateDialog::updateIdentityCard()
{
    const QString commitText = m_identity.commitSha.isEmpty() ? tr("unknown") : shortCommit(m_identity.commitSha);
    const QString versionText = m_identity.buildNumber > 0
                                    ? tr("Installed: %1 (build %2, %3)")
                                          .arg(m_identity.version, QString::number(m_identity.buildNumber), commitText)
                                    : tr("Installed: %1 (%2)").arg(m_identity.version, commitText);
    m_identityVersionLabel->setText(versionText);

    QString channelLabel = tr("Local");
    QString badgeKind = QStringLiteral("signed");
    if (m_identity.channel == QLatin1String("stable")) {
        channelLabel = tr("Stable");
        badgeKind = QStringLiteral("installed");
    } else if (m_identity.channel == QLatin1String("preview")) {
        channelLabel = tr("Preview");
        badgeKind = QStringLiteral("preview");
    }
    m_identityChannelPill->setText(channelLabel);
    m_identityChannelPill->setProperty("badgeKind", badgeKind);
    repolish(m_identityChannelPill);

    if (m_identity.runningFromAppImage && m_identity.appImageWritable) {
        m_identityModeLabel->setText(m_identity.channel == QLatin1String("preview")
                                         ? tr("You are using a preview with unreviewed code. To go back, install the "
                                              "latest version under Stable.")
                                         : tr("Runtime: AppImage in-place updates enabled (%1)")
                                               .arg(QFileInfo(m_identity.appImagePath).fileName()));
    } else if (m_identity.runningFromAppImage) {
        m_identityModeLabel->setText(
            tr("Runtime: Read-only AppImage location (downloads verified AppImage to a chosen folder)"));
    } else {
        m_identityModeLabel->setText(
            tr("Runtime: Local or system build (downloads verified AppImage to a chosen folder)"));
    }

    if (m_identity.hasPinnedKey()) {
        const QString fp = ModernReleaseUpdateHelper::formatPublicKeyFingerprint(m_identity.pinnedEd25519PubKey);
        const QString fullFp =
            ModernReleaseUpdateHelper::formatPublicKeyFullFingerprint(m_identity.pinnedEd25519PubKey);
        m_identityKeyLabel->setText(tr("Signing Key (Ed25519): %1").arg(fp));
        QString keyToolTip = tr("SHA-256 fingerprint: %1").arg(fullFp);
        if (m_identity.canVerify(ModernReleaseUpdateHelper::ReleaseChannel::Preview)) {
            keyToolTip += QLatin1Char('\n')
                          + tr("Preview key SHA-256 fingerprint: %1")
                                .arg(ModernReleaseUpdateHelper::formatPublicKeyFullFingerprint(
                                    m_identity.pinnedPreviewEd25519PubKey));
        }
        m_identityKeyLabel->setToolTip(keyToolTip);
        m_identityKeyLabel->setProperty("keyState", QStringLiteral("ok"));
    } else {
        m_identityKeyLabel->setText(tr("Signing Key: Not configured (install disabled — fail closed)"));
        m_identityKeyLabel->setToolTip(
            tr("Rebuild with -DKEEPASSXC_MODERN_UPDATE_PUBKEY=<64-hex> or use an official signed release."));
        m_identityKeyLabel->setProperty("keyState", QStringLiteral("missing"));
    }
    repolish(m_identityKeyLabel);
}

void ModernUpdateDialog::refreshReleases()
{
    if (m_isBusy) {
        return;
    }
    setBusyUi(true, tr("Checking GitHub Releases…"), 0, false);
    m_updater->fetchReleases(false);
}

void ModernUpdateDialog::setCatalogForTesting(const ModernReleaseUpdateHelper::ReleaseCatalog& catalog,
                                              const ModernReleaseUpdateHelper::CurrentAppIdentity& identity)
{
    m_identity = identity;
    updateIdentityCard();
    setBusyUi(false);
    populateCatalog(catalog);
}

void ModernUpdateDialog::setProgressForTesting(int percent, const QString& stageText)
{
    setBusyUi(true, stageText, percent, false);
}

void ModernUpdateDialog::populateCatalog(const ModernReleaseUpdateHelper::ReleaseCatalog& catalog)
{
    m_catalog = catalog;
    m_actionButtons.clear();

    populateChannelList(m_stableLayout, catalog.stableReleases, tr("No published stable AppImage releases found."));
    populateChannelList(m_previewLayout, catalog.previewReleases, tr("No active PR preview builds found."));

    const int previewCount = catalog.previewReleases.size();
    m_tabs->setTabText(1, previewCount > 0 ? tr("Previews (%1)").arg(previewCount) : tr("Previews (PR)"));
}

void ModernUpdateDialog::populateChannelList(QVBoxLayout* layout,
                                             const QList<ModernReleaseUpdateHelper::ReleaseInfo>& releases,
                                             const QString& emptyMessage)
{
    clearLayoutWidgets(layout);
    if (releases.isEmpty()) {
        auto* empty = makePlainLabel(emptyMessage, layout->parentWidget(), QStringLiteral("infoText"));
        empty->setWordWrap(true);
        empty->setAlignment(Qt::AlignCenter);
        empty->setContentsMargins(16, 28, 16, 28);
        layout->addWidget(empty);
        layout->addStretch(1);
        return;
    }
    for (const auto& release : releases) {
        layout->addWidget(createReleaseCard(release));
    }
    layout->addStretch(1);
}

void ModernUpdateDialog::addBadge(QHBoxLayout* row, const QString& text, const QString& kind)
{
    auto* pill = makePlainLabel(text, row->parentWidget());
    pill->setObjectName(QStringLiteral("updateReleaseBadge"));
    pill->setProperty("badgeKind", kind);
    row->addWidget(pill);
}

QWidget* ModernUpdateDialog::createReleaseCard(const ModernReleaseUpdateHelper::ReleaseInfo& release)
{
    auto* card = new QFrame(this);
    card->setObjectName(QStringLiteral("updateReleaseCard"));
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(14, 12, 14, 12);
    layout->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(6);
    // Title row: show PR number/title for preview builds, version tag for stable builds.
    QString heading = release.versionName;
    if (release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview && release.prNumber > 0) {
        heading = release.prTitle.isEmpty() ? tr("PR #%1").arg(release.prNumber)
                                            : tr("PR #%1 — %2").arg(QString::number(release.prNumber), release.prTitle);
    }
    auto* titleLabel = makePlainLabel(heading, card);
    titleLabel->setObjectName(QStringLiteral("updateReleaseTitle"));
    titleLabel->setWordWrap(true);
    topRow->addWidget(titleLabel, 1);

    // Status pills: latest marker, relative install state, and signature presence.
    auto* badgesRow = new QHBoxLayout();
    badgesRow->setSpacing(4);
    const bool isLatestStable = m_catalog.latestStable.has_value()
                                && release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Stable
                                && release.tagName == m_catalog.latestStable->tagName;
    if (isLatestStable) {
        addBadge(badgesRow, tr("Latest"), QStringLiteral("latest"));
    }
    switch (release.installState) {
    case ModernReleaseUpdateHelper::ReleaseInstallState::Installed:
        addBadge(badgesRow, tr("Installed"), QStringLiteral("installed"));
        break;
    case ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable:
        if (m_identity.channel == QLatin1String("stable") && m_identity.buildNumber > 0) {
            addBadge(badgesRow, tr("Update"), QStringLiteral("update"));
        }
        break;
    case ModernReleaseUpdateHelper::ReleaseInstallState::SameBuildDifferentCommit:
        addBadge(badgesRow, tr("New Commit"), QStringLiteral("update"));
        break;
    case ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild:
        addBadge(badgesRow, tr("Rollback"), QStringLiteral("rollback"));
        break;
    case ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel:
        if (release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview) {
            addBadge(badgesRow, tr("Preview"), QStringLiteral("preview"));
        }
        break;
    }
    if (release.hasSigningAssets && release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview) {
        // The signature shows where a preview came from, not that someone checked it, so do not call it "Signed".
        addBadge(badgesRow, tr("Unreviewed"), QStringLiteral("warning"));
    } else if (release.hasSigningAssets) {
        addBadge(badgesRow, tr("Signed"), QStringLiteral("signed"));
    } else {
        addBadge(badgesRow, tr("Unsigned"), QStringLiteral("warning"));
    }
    topRow->addLayout(badgesRow);
    layout->addLayout(topRow);

    // Metadata line: UTC timestamp, short commit SHA, asset size, and preview version string.
    QStringList metaParts;
    if (release.publishedAt.isValid()) {
        metaParts.append(release.publishedAt.toUTC().toString(QStringLiteral("yyyy-MM-dd HH:mm 'UTC'")));
    }
    if (!release.commitSha.isEmpty()) {
        metaParts.append(shortCommit(release.commitSha));
    }
    metaParts.append(Tools::humanReadableFileSize(release.appImageAsset.size, 1));
    if (release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview && !release.versionName.isEmpty()) {
        metaParts.append(release.versionName);
    }
    auto* metaLabel = makePlainLabel(metaParts.join(QStringLiteral("  •  ")), card, QStringLiteral("infoText"));
    metaLabel->setWordWrap(true);
    layout->addWidget(metaLabel);

    if (!release.bodyPlainSummary.isEmpty()) {
        auto* summaryLabel = makePlainLabel(release.bodyPlainSummary, card, QStringLiteral("infoText"));
        summaryLabel->setWordWrap(true);
        layout->addWidget(summaryLabel);
    }

    // Action row: GitHub link (allowlist-validated) and fail-closed install/download action.
    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);
    actionRow->addStretch(1);

    if (release.htmlUrl.isValid() && ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(release.htmlUrl)) {
        auto* viewBtn = new QPushButton(tr("View on GitHub"), card);
        viewBtn->setProperty("role", QStringLiteral("subtleAction"));
        const QUrl targetUrl = release.htmlUrl;
        connect(viewBtn, &QPushButton::clicked, this, [targetUrl] {
            if (ModernReleaseUpdateHelper::isTrustedGitHubWebUrl(targetUrl)) {
                QDesktopServices::openUrl(targetUrl);
            }
        });
        actionRow->addWidget(viewBtn);
    }

    auto* actionBtn = new QPushButton(actionButtonLabel(release), card);
    actionBtn->setObjectName(QStringLiteral("updateReleaseActionButton_%1").arg(release.tagName));
    const bool isPrimary =
        isLatestStable
        && (release.installState == ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable
            || release.installState == ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel);
    actionBtn->setProperty("role", isPrimary ? QStringLiteral("primaryAction") : QStringLiteral("subtleAction"));

    // Fail closed unless both a pinned Ed25519 key for the channel and signed manifest assets are present.
    const bool canInstall = m_identity.canVerify(release.channel) && release.hasSigningAssets;
    actionBtn->setProperty("canInstall", canInstall);
    actionBtn->setEnabled(canInstall && !m_isBusy);
    if (canInstall) {
        // Nothing to explain
    } else if (release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview) {
        actionBtn->setToolTip(m_identity.canVerify(release.channel)
                                  ? tr("This preview is unsigned. Download it from GitHub instead.")
                                  : tr("This build cannot verify previews. Download it from GitHub instead."));
    } else if (!m_identity.hasPinnedKey()) {
        actionBtn->setToolTip(tr("Disabled: no pinned Ed25519 release signing key in this build."));
    } else {
        actionBtn->setToolTip(tr("Disabled: release is missing signed manifest or signature assets."));
    }
    connect(actionBtn, &QPushButton::clicked, this, [this, release] { onReleaseActionClicked(release); });
    m_actionButtons.append(actionBtn);
    actionRow->addWidget(actionBtn);

    layout->addLayout(actionRow);
    return card;
}

QString ModernUpdateDialog::actionButtonLabel(const ModernReleaseUpdateHelper::ReleaseInfo& release) const
{
    if (!m_identity.runningFromAppImage || !m_identity.appImageWritable) {
        return tr("Download Verified AppImage…");
    }
    switch (release.installState) {
    case ModernReleaseUpdateHelper::ReleaseInstallState::Installed:
        return tr("Reinstall");
    case ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild:
        return tr("Rollback && Restart");
    case ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel:
        return release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Stable ? tr("Return to Stable && Restart")
                                                                                    : tr("Install Preview && Restart");
    case ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable:
    case ModernReleaseUpdateHelper::ReleaseInstallState::SameBuildDifferentCommit:
        return tr("Install && Restart");
    }
    return tr("Install && Restart");
}

void ModernUpdateDialog::onReleaseActionClicked(const ModernReleaseUpdateHelper::ReleaseInfo& release)
{
    if (m_isBusy || !m_identity.canVerify(release.channel) || !release.hasSigningAssets) {
        return;
    }

    // Ask every time, also for a newer commit of the installed preview, because each one is new unreviewed code.
    if (release.channel == ModernReleaseUpdateHelper::ReleaseChannel::Preview) {
        const auto ans = MessageBox::warning(
            this,
            tr("Install Unreviewed Preview?"),
            tr("The preview of PR #%1 is code that nobody has reviewed yet. It can read every password in a database "
               "that you open with it. Its signature only shows that it was built in the KeePassWM repository.\n\n"
               "Use it with a copy of your database. To go back, install the latest version under Stable in this "
               "window. If the preview does not start, download the stable version from GitHub.")
                .arg(release.prNumber),
            MessageBox::Continue | MessageBox::Cancel,
            MessageBox::Cancel);
        if (ans != MessageBox::Continue) {
            return;
        }
    }

    QString savePath;
    if (!m_identity.runningFromAppImage || !m_identity.appImageWritable) {
        const QString suggested = QDir(defaultDownloadDirectory()).filePath(release.appImageAsset.name);
        savePath = QFileDialog::getSaveFileName(
            this, tr("Save Verified AppImage"), suggested, tr("AppImage (*.AppImage);;All Files (*)"));
        if (savePath.isEmpty()) {
            return;
        }
        const QFileInfo fi(savePath);
        config()->set(Config::GUI_ModernUpdateDownloadDir, fi.absolutePath());
        config()->sync();
    } else if (release.installState == ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild) {
        const auto ans = MessageBox::question(
            this,
            tr("Rollback Release?"),
            tr("Replace the current AppImage with older stable release %1 and restart?").arg(release.versionName),
            MessageBox::Yes | MessageBox::No,
            MessageBox::No);
        if (ans != MessageBox::Yes) {
            return;
        }
    }

    setBusyUi(true, tr("Starting verified download…"), 2, false);
    m_updater->startInstall(release, savePath);
}

void ModernUpdateDialog::setBusyUi(bool busy, const QString& statusText, int progressPercent, bool isError)
{
    m_isBusy = busy;
    if (m_refreshButton) {
        m_refreshButton->setEnabled(!busy);
    }
    for (const auto& btn : m_actionButtons) {
        if (btn) {
            const bool canInstall = btn->property("canInstall").toBool();
            btn->setEnabled(!busy && canInstall);
        }
    }

    const bool showCard = busy || !statusText.isEmpty();
    m_progressCard->setVisible(showCard);
    if (showCard) {
        m_statusLabel->setText(statusText);
        m_statusLabel->setProperty("statusKind", isError ? QStringLiteral("error") : QStringLiteral("normal"));
        repolish(m_statusLabel);
    }
    m_cancelButton->setVisible(busy);
    m_progressBar->setVisible(busy || progressPercent >= 100);
    if (progressPercent == 0 && busy) {
        m_progressBar->setRange(0, 0);
    } else if (progressPercent >= 0) {
        m_progressBar->setRange(0, 100);
        m_progressBar->setValue(progressPercent);
    }
}
