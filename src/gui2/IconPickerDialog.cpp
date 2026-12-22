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

#include "IconPickerDialog.h"

#include "config-keepassx.h"
#include "core/VaultSession.h"
#include "gui/DatabaseIcons.h"
#include "gui/Icons.h"
#ifdef KPXC_FEATURE_NETWORK
#include "gui/IconDownloader.h"
#endif
#include "gui2/ModernTheme.h"

#include <QButtonGroup>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPixmap>
#include <QPushButton>
#include <QStackedWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>

namespace
{
    void configureIconGrid(QListWidget* list)
    {
        list->setViewMode(QListView::IconMode);
        list->setResizeMode(QListView::Adjust);
        list->setMovement(QListView::Static);
        list->setFlow(QListView::LeftToRight);
        list->setWrapping(true);
        list->setUniformItemSizes(true);
        list->setIconSize(QSize(32, 32));
        list->setGridSize(QSize(54, 54));
        list->setSpacing(4);
        list->setSelectionMode(QAbstractItemView::SingleSelection);
        list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    }

    QString normalizeFaviconUrl(const QString& rawUrl)
    {
        const QUrl url(rawUrl.trimmed());
        if (url.isValid() && url.scheme().startsWith(QStringLiteral("http"), Qt::CaseInsensitive)) {
            return url.url(QUrl::RemovePath | QUrl::RemoveQuery | QUrl::RemoveFragment);
        }
        return {};
    }
} // namespace

IconPickerDialog::IconPickerDialog(VaultSession* session,
                                   int initialIconNumber,
                                   const QUuid& initialIconUuid,
                                   const QString& initialUrl,
                                   QWidget* parent)
    : QDialog(parent)
    , m_session(session)
    , m_iconNumber(std::clamp(initialIconNumber, 0, std::max(0, databaseIcons()->count() - 1)))
    , m_iconUuid(initialIconUuid)
{
    setObjectName(QStringLiteral("iconPickerDialog"));
    setProperty("modernDialog", true);
    setWindowTitle(tr("Choose Icon"));
    setMinimumSize(520, 460);
    setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(12);

    auto* previewHeader = new QHBoxLayout;
    previewHeader->setSpacing(12);

    auto* iconTile = new QFrame(this);
    iconTile->setObjectName(QStringLiteral("entryIconTile"));
    iconTile->setFixedSize(44, 44);
    auto* tileLayout = new QHBoxLayout(iconTile);
    tileLayout->setContentsMargins(4, 4, 4, 4);
    m_previewLabel = new QLabel(iconTile);
    m_previewLabel->setTextFormat(Qt::PlainText);
    m_previewLabel->setObjectName(QStringLiteral("iconPickerPreview"));
    m_previewLabel->setAlignment(Qt::AlignCenter);
    m_previewLabel->setFixedSize(36, 36);
    tileLayout->addWidget(m_previewLabel);
    previewHeader->addWidget(iconTile);

    auto* headingCol = new QVBoxLayout;
    headingCol->setSpacing(2);
    auto* titleLabel = new QLabel(tr("Choose Icon"), this);
    titleLabel->setTextFormat(Qt::PlainText);
    titleLabel->setProperty("role", QStringLiteral("entryTitle"));
    m_selectionLabel = new QLabel(this);
    m_selectionLabel->setObjectName(QStringLiteral("iconPickerSelection"));
    m_selectionLabel->setTextFormat(Qt::PlainText);
    m_selectionLabel->setProperty("role", QStringLiteral("infoText"));
    headingCol->addWidget(titleLabel);
    headingCol->addWidget(m_selectionLabel);
    previewHeader->addLayout(headingCol, 1);

    auto* tabRow = new QHBoxLayout;
    tabRow->setSpacing(6);
    m_standardTabButton = new QPushButton(tr("Standard"), this);
    m_standardTabButton->setObjectName(QStringLiteral("iconTabStandard"));
    m_standardTabButton->setProperty("role", QStringLiteral("filterChip"));
    m_standardTabButton->setCheckable(true);

    m_customTabButton = new QPushButton(tr("Custom"), this);
    m_customTabButton->setObjectName(QStringLiteral("iconTabCustom"));
    m_customTabButton->setProperty("role", QStringLiteral("filterChip"));
    m_customTabButton->setCheckable(true);

    auto* tabGroup = new QButtonGroup(this);
    tabGroup->setExclusive(true);
    tabGroup->addButton(m_standardTabButton);
    tabGroup->addButton(m_customTabButton);

    tabRow->addWidget(m_standardTabButton);
    tabRow->addWidget(m_customTabButton);
    previewHeader->addLayout(tabRow);
    root->addLayout(previewHeader);

    m_tabsStack = new QStackedWidget(this);
    m_tabsStack->setObjectName(QStringLiteral("iconPickerTabs"));

    auto* standardPage = new QWidget(m_tabsStack);
    auto* standardLayout = new QVBoxLayout(standardPage);
    standardLayout->setContentsMargins(0, 0, 0, 0);
    m_standardList = new QListWidget(standardPage);
    m_standardList->setObjectName(QStringLiteral("iconStandardList"));
    configureIconGrid(m_standardList);
    standardLayout->addWidget(m_standardList, 1);
    m_tabsStack->addWidget(standardPage);

    auto* customPage = new QWidget(m_tabsStack);
    auto* customLayout = new QVBoxLayout(customPage);
    customLayout->setContentsMargins(0, 0, 0, 0);
    customLayout->setSpacing(10);

    m_customList = new QListWidget(customPage);
    m_customList->setObjectName(QStringLiteral("iconCustomList"));
    configureIconGrid(m_customList);
    customLayout->addWidget(m_customList, 1);

    auto* customActionsCard = new QFrame(customPage);
    customActionsCard->setObjectName(QStringLiteral("fieldCard"));
    auto* customActionsLayout = new QVBoxLayout(customActionsCard);
    customActionsLayout->setContentsMargins(12, 10, 12, 10);
    customActionsLayout->setSpacing(8);

    auto* uploadRow = new QHBoxLayout;
    uploadRow->setSpacing(8);
    m_uploadButton = new QPushButton(tr("Upload image…"), customActionsCard);
    m_uploadButton->setObjectName(QStringLiteral("iconUploadButton"));
    m_uploadButton->setProperty("role", QStringLiteral("subtleAction"));
    m_uploadButton->setEnabled(m_session && m_session->isUnlocked() && m_session->canEdit());
    uploadRow->addWidget(m_uploadButton);
    uploadRow->addStretch();
    customActionsLayout->addLayout(uploadRow);

#ifdef KPXC_FEATURE_NETWORK
    auto* faviconRow = new QHBoxLayout;
    faviconRow->setSpacing(8);
    m_faviconUrlEdit = new QLineEdit(normalizeFaviconUrl(initialUrl), customActionsCard);
    m_faviconUrlEdit->setObjectName(QStringLiteral("iconFaviconUrl"));
    m_faviconUrlEdit->setPlaceholderText(tr("https://example.com"));
    m_downloadFaviconButton = new QPushButton(tr("Download Favicon"), customActionsCard);
    m_downloadFaviconButton->setObjectName(QStringLiteral("iconDownloadFaviconButton"));
    m_downloadFaviconButton->setProperty("role", QStringLiteral("subtleAction"));
    m_downloadFaviconButton->setEnabled(m_session && m_session->isUnlocked() && m_session->canEdit());
    faviconRow->addWidget(m_faviconUrlEdit, 1);
    faviconRow->addWidget(m_downloadFaviconButton);
    customActionsLayout->addLayout(faviconRow);

    m_downloader = new IconDownloader(this);
    connect(m_downloader, &IconDownloader::finished, this, [this](const QString& entryUrl, const QImage& image) {
        if (m_downloadFaviconButton) {
            m_downloadFaviconButton->setEnabled(m_session && m_session->isUnlocked() && m_session->canEdit());
        }
        if (image.isNull()) {
            m_statusLabel->setText(tr("Unable to fetch favicon."));
            m_statusLabel->setVisible(true);
            return;
        }
        QString err;
        const auto host = QUrl(entryUrl).host();
        if (!importCustomIconImage(image, host.isEmpty() ? tr("Favicon") : host, &err)) {
            m_statusLabel->setText(err);
            m_statusLabel->setVisible(true);
        }
    });
    connect(m_downloadFaviconButton, &QPushButton::clicked, this, &IconPickerDialog::downloadFavicon);
    connect(m_faviconUrlEdit, &QLineEdit::returnPressed, this, &IconPickerDialog::downloadFavicon);
    connect(this, &QDialog::finished, m_downloader, &IconDownloader::abortDownload);
#else
    Q_UNUSED(initialUrl);
#endif

    customLayout->addWidget(customActionsCard);
    m_tabsStack->addWidget(customPage);
    root->addWidget(m_tabsStack, 1);

    m_statusLabel = new QLabel(this);
    m_statusLabel->setObjectName(QStringLiteral("iconPickerStatus"));
    m_statusLabel->setTextFormat(Qt::PlainText);
    m_statusLabel->setProperty("role", QStringLiteral("infoText"));
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setVisible(false);
    root->addWidget(m_statusLabel);

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* cancelButton = new QPushButton(tr("Cancel"), this);
    cancelButton->setObjectName(QStringLiteral("iconPickerCancel"));
    cancelButton->setProperty("role", QStringLiteral("subtleAction"));
    auto* acceptButton = new QPushButton(tr("Choose Icon"), this);
    acceptButton->setObjectName(QStringLiteral("iconPickerAccept"));
    acceptButton->setProperty("role", QStringLiteral("primaryAction"));
    acceptButton->setDefault(true);
    buttons->addWidget(cancelButton);
    buttons->addWidget(acceptButton);
    root->addLayout(buttons);

    populateStandardIcons();
    populateCustomIcons(m_iconUuid);

    if (!m_iconUuid.isNull()) {
        showCustomTab();
    } else {
        showStandardTab();
    }
    updatePreview();

    connect(m_standardTabButton, &QPushButton::clicked, this, &IconPickerDialog::showStandardTab);
    connect(m_customTabButton, &QPushButton::clicked, this, &IconPickerDialog::showCustomTab);
    connect(m_uploadButton, &QPushButton::clicked, this, &IconPickerDialog::uploadFromFile);
    connect(cancelButton, &QPushButton::clicked, this, &QDialog::reject);
    connect(acceptButton, &QPushButton::clicked, this, &QDialog::accept);

    const auto selectStandardItem = [this](QListWidgetItem* item) {
        if (!item) {
            return;
        }
        m_iconNumber = item->data(Qt::UserRole).toInt();
        m_iconUuid = QUuid();
        updatePreview();
    };
    connect(m_standardList,
            &QListWidget::currentItemChanged,
            this,
            [selectStandardItem](QListWidgetItem* current, QListWidgetItem*) { selectStandardItem(current); });
    connect(m_standardList, &QListWidget::itemClicked, this, selectStandardItem);
    connect(m_standardList, &QListWidget::itemDoubleClicked, this, [this, selectStandardItem](QListWidgetItem* item) {
        if (item) {
            selectStandardItem(item);
            accept();
        }
    });

    const auto selectCustomItem = [this](QListWidgetItem* item) {
        if (!item) {
            return;
        }
        const auto uuid = item->data(Qt::UserRole).toUuid();
        if (!uuid.isNull()) {
            m_iconUuid = uuid;
            updatePreview();
        }
    };
    connect(m_customList,
            &QListWidget::currentItemChanged,
            this,
            [selectCustomItem](QListWidgetItem* current, QListWidgetItem*) { selectCustomItem(current); });
    connect(m_customList, &QListWidget::itemClicked, this, selectCustomItem);
    connect(m_customList, &QListWidget::itemDoubleClicked, this, [this, selectCustomItem](QListWidgetItem* item) {
        if (item && !item->data(Qt::UserRole).toUuid().isNull()) {
            selectCustomItem(item);
            accept();
        }
    });
}

IconPickerDialog::~IconPickerDialog()
{
#ifdef KPXC_FEATURE_NETWORK
    if (m_downloader) {
        m_downloader->abortDownload();
    }
#endif
}

bool IconPickerDialog::isCustomIcon() const
{
    return !m_iconUuid.isNull();
}

int IconPickerDialog::selectedIconNumber() const
{
    return m_iconNumber;
}

QUuid IconPickerDialog::selectedIconUuid() const
{
    return m_iconUuid;
}

bool IconPickerDialog::customIconsModified() const
{
    return m_customIconsModified;
}

bool IconPickerDialog::importCustomIconFromFile(const QString& filePath, QString* error)
{
    const QImage image(filePath);
    if (image.isNull()) {
        const auto msg = tr("Unable to read image file: %1").arg(QFileInfo(filePath).fileName());
        if (error) {
            *error = msg;
        }
        m_statusLabel->setText(msg);
        m_statusLabel->setVisible(true);
        return false;
    }
    return importCustomIconImage(image, QFileInfo(filePath).completeBaseName(), error);
}

bool IconPickerDialog::importCustomIconImage(const QImage& image, const QString& name, QString* error)
{
    if (!m_session || !m_session->isUnlocked() || !m_session->canEdit()) {
        const auto msg = tr("The vault is locked or read-only.");
        if (error) {
            *error = msg;
        }
        m_statusLabel->setText(msg);
        m_statusLabel->setVisible(true);
        return false;
    }
    if (image.isNull()) {
        const auto msg = tr("Invalid icon image.");
        if (error) {
            *error = msg;
        }
        m_statusLabel->setText(msg);
        m_statusLabel->setVisible(true);
        return false;
    }

    QImage scaled = image;
    if (scaled.width() > 128 || scaled.height() > 128) {
        scaled = scaled.scaled(128, 128, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    }
    const auto bytes = Icons::saveToBytes(scaled);
    if (bytes.isEmpty()) {
        const auto msg = tr("Unable to encode icon image.");
        if (error) {
            *error = msg;
        }
        m_statusLabel->setText(msg);
        m_statusLabel->setVisible(true);
        return false;
    }

    const int beforeCount = m_session->customIcons().size();
    const auto addedId = m_session->addCustomIcon(bytes, name, error);
    if (addedId.isNull()) {
        if (error && !error->isEmpty()) {
            m_statusLabel->setText(*error);
            m_statusLabel->setVisible(true);
        }
        return false;
    }

    const int afterCount = m_session->customIcons().size();
    if (afterCount > beforeCount) {
        m_customIconsModified = true;
        m_statusLabel->setText(tr("Added custom icon."));
    } else {
        m_statusLabel->setText(tr("Selected existing custom icon."));
    }
    m_statusLabel->setVisible(true);

    m_iconUuid = addedId;
    populateCustomIcons(addedId);
    showCustomTab();
    updatePreview();
    return true;
}

void IconPickerDialog::populateStandardIcons()
{
    const QSignalBlocker blocker(m_standardList);
    m_standardList->clear();
    const int count = databaseIcons()->count();
    for (int i = 0; i < count; ++i) {
        auto* item = new QListWidgetItem(QIcon(databaseIcons()->icon(i, IconSize::Large)), QString(), m_standardList);
        item->setData(Qt::UserRole, i);
        item->setToolTip(tr("Standard Icon #%1").arg(i));
    }
    if (m_iconNumber >= 0 && m_iconNumber < m_standardList->count()) {
        m_standardList->setCurrentRow(m_iconNumber);
    }
}

void IconPickerDialog::populateCustomIcons(const QUuid& selectUuid)
{
    const QSignalBlocker blocker(m_customList);
    m_customList->clear();
    if (!m_session || !m_session->isUnlocked()) {
        return;
    }
    const auto custom = m_session->customIcons();
    int selectRow = -1;
    for (int i = 0; i < custom.size(); ++i) {
        QPixmap pixmap;
        pixmap.loadFromData(custom.at(i).data);
        auto* item = new QListWidgetItem(QIcon(pixmap), QString(), m_customList);
        item->setData(Qt::UserRole, custom.at(i).id);
        item->setToolTip(ModernTheme::plainToolTip(
            custom.at(i).name.isEmpty() ? custom.at(i).id.toString(QUuid::WithoutBraces) : custom.at(i).name));
        if (!selectUuid.isNull() && custom.at(i).id == selectUuid) {
            selectRow = i;
        }
    }
    if (selectRow >= 0) {
        m_customList->setCurrentRow(selectRow);
    } else if (!selectUuid.isNull()) {
        m_iconUuid = QUuid();
    }
}

void IconPickerDialog::showStandardTab()
{
    m_standardTabButton->setChecked(true);
    m_tabsStack->setCurrentIndex(0);
}

void IconPickerDialog::showCustomTab()
{
    m_customTabButton->setChecked(true);
    m_tabsStack->setCurrentIndex(1);
}

void IconPickerDialog::updatePreview()
{
    QPixmap preview;
    if (!m_iconUuid.isNull() && m_session && m_session->isUnlocked()) {
        const auto data = m_session->customIconData(m_iconUuid);
        if (!data.isEmpty()) {
            preview.loadFromData(data);
        }
        m_selectionLabel->setText(tr("Custom icon"));
    }
    if (preview.isNull()) {
        const int idx = std::clamp(m_iconNumber, 0, std::max(0, databaseIcons()->count() - 1));
        preview = databaseIcons()->icon(idx, IconSize::Large);
        m_selectionLabel->setText(tr("Standard icon #%1").arg(idx));
    }
    m_previewLabel->setPixmap(preview.scaled(32, 32, Qt::KeepAspectRatio, Qt::SmoothTransformation));
}

void IconPickerDialog::uploadFromFile()
{
    const auto path = QFileDialog::getOpenFileName(this, tr("Select Icon Image"), {}, Icons::imageFormatsFilter());
    if (path.isEmpty()) {
        return;
    }
    QString err;
    importCustomIconFromFile(path, &err);
}

void IconPickerDialog::downloadFavicon()
{
#ifdef KPXC_FEATURE_NETWORK
    if (!m_downloader || !m_faviconUrlEdit) {
        return;
    }
    auto url = m_faviconUrlEdit->text().trimmed();
    if (url.isEmpty()) {
        m_statusLabel->setText(tr("Enter a website URL to fetch its favicon."));
        m_statusLabel->setVisible(true);
        return;
    }
    if (!url.contains(QStringLiteral("://"))) {
        url.prepend(QStringLiteral("https://"));
        m_faviconUrlEdit->setText(url);
    }
    m_statusLabel->setText(tr("Downloading favicon…"));
    m_statusLabel->setVisible(true);
    m_downloadFaviconButton->setEnabled(false);
    m_downloader->setUrl(url);
    m_downloader->download();
#endif
}
