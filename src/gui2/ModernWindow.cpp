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

#include "ModernWindow.h"

#include "AutoTypeQuickDialog.h"
#include "ClassicBridge.h"
#include "DateFieldEditors.h"
#include "EntryEditorWidget.h"
#include "FlowLayout.h"
#include "IconPickerDialog.h"
#include "ModernFrontend.h"
#include "ModernTheme.h"
#ifdef KPXC_FEATURE_UPDATES
#include "ModernAppUpdater.h"
#include "ModernUpdateDialog.h"
#endif
#include "PasswordGeneratorPanel.h"
#include "QuickUnlockDialog.h"
#include "TemplateEditorDialog.h"
#include "autotype/AutoType.h"
#ifdef KPXC_FEATURE_BROWSER
#include "browser/BrowserService.h"
#endif
#include "core/AsyncTask.h"
#include "core/Clock.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/DateFieldUtils.h"
#include "core/Entry.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/InactivityTimer.h"
#include "core/MergeShadowCheck.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "gui/Application.h"
#include "gui/Clipboard.h"
#include "gui/FileDialog.h"
#include "gui/GuiFrontend.h"
#include "gui/Icons.h"
#include "gui/MessageBox.h"
#include "gui/MessageWidget.h"
#include "gui/SquareSvgWidget.h"
#include "gui/osutils/OSUtils.h"
#include "gui/osutils/ScreenLockListener.h"
#include "keeshare/KeeShare.h"
#include "keeshare/group/EditGroupWidgetKeeShare.h"
#include "keys/ChallengeResponseKey.h"
#include "qrcode/QrCode.h"
#ifdef KPXC_FEATURE_FDOSECRETS
#include "fdosecrets/FdoSecretsPlugin.h"
#include "gui/DatabaseTabWidget.h"
#include "gui/DatabaseWidget.h"
#endif
#ifdef KPXC_FEATURE_SSHAGENT
#include "gui/remote/SyncServerSubscriber.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/OpenSSHKey.h"
#include "sshagent/SSHAgent.h"
#endif

#include <QAbstractSpinBox>
#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QBuffer>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTimeEdit>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QDragEnterEvent>
#include <QDragMoveEvent>
#include <QDropEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QImage>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QMetaEnum>
#include <QMimeData>
#include <QMouseEvent>
#include <QNetworkInformation>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QResizeEvent>
#include <QSaveFile>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QStringDecoder>
#include <QStyle>
#include <QStyleOption>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTextEdit>
#include <QTextLayout>
#include <QTextOption>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <QWidgetAction>
#include <QWindow>
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(QT_NO_DBUS)
#include <QDBusConnection>
#endif

#include <algorithm>
#include <cmath>
#include <functional>

namespace
{
    const auto MaskedPlaceholder = QStringLiteral("••••");
    constexpr int SessionBusyRetryMs = 50;
    constexpr int AutoSaveListPollMs = 10;
    constexpr int AutoSaveListWaitMs = 500;
    constexpr int WakeWatchIntervalMs = 10 * 1000;
    constexpr const char* EntryUuidMimeType = "application/x-keepassxc-entry-uuid";

    ContinuousSyncPolicy::SyncOutcome toPolicyOutcome(const ClassicBridge::RemoteSyncResult& result)
    {
        if (result.success) {
            return result.statUnchanged ? ContinuousSyncPolicy::SyncOutcome::SuccessStatUnchanged
                                        : ContinuousSyncPolicy::SyncOutcome::SuccessFullSync;
        }
        switch (result.problem) {
        case ClassicBridge::SyncProblem::Postponed:
            return ContinuousSyncPolicy::SyncOutcome::Postponed;
        case ClassicBridge::SyncProblem::ServerUnreachable:
            return ContinuousSyncPolicy::SyncOutcome::ServerUnreachable;
        case ClassicBridge::SyncProblem::AuthFailed:
            return ContinuousSyncPolicy::SyncOutcome::AuthFailed;
        case ClassicBridge::SyncProblem::NeedsUser:
            return ContinuousSyncPolicy::SyncOutcome::NeedsUser;
        case ClassicBridge::SyncProblem::ServerFileMissing:
            return ContinuousSyncPolicy::SyncOutcome::ServerFileMissing;
        case ClassicBridge::SyncProblem::ConcurrentChange:
            return ContinuousSyncPolicy::SyncOutcome::ConcurrentChange;
        case ClassicBridge::SyncProblem::None:
            return ContinuousSyncPolicy::SyncOutcome::OtherError;
        }
        return ContinuousSyncPolicy::SyncOutcome::OtherError;
    }

    int clampAutoSyncDelayMs(qint64 delayMs)
    {
        return static_cast<int>(std::clamp<qint64>(delayMs, 0, INT_MAX));
    }

    void repolishWidget(QWidget* widget)
    {
        if (!widget || !widget->style()) {
            return;
        }
        widget->style()->unpolish(widget);
        widget->style()->polish(widget);
        widget->update();
    }

    QString firstLineSummary(const QString& text)
    {
        const QString trimmed = text.trimmed();
        const int nl = trimmed.indexOf(QLatin1Char('\n'));
        if (nl < 0) {
            return trimmed;
        }
        return trimmed.left(nl).trimmed();
    }

    constexpr int MaxDisplayedSyncChanges = 8;
    constexpr int MaxSyncChangeLabelChars = 60;

    QString sanitizeSyncChangeLabel(const QString& text)
    {
        QString cleaned;
        cleaned.reserve(std::min<qsizetype>(text.size(), MaxSyncChangeLabelChars + 2));
        bool lastWasSpace = true;
        int codePoints = 0;
        const auto codePointList = text.toUcs4();
        for (const auto rawCp : codePointList) {
            const char32_t cp = static_cast<char32_t>(rawCp);
            const auto cat = QChar::category(cp);
            if (cat == QChar::Other_Format || cat == QChar::Other_Surrogate) {
                continue;
            }
            if (QChar::isSpace(cp) || cat == QChar::Other_Control || cp == static_cast<char32_t>(QChar::LineSeparator)
                || cp == static_cast<char32_t>(QChar::ParagraphSeparator)) {
                if (!lastWasSpace) {
                    cleaned.append(QLatin1Char(' '));
                    lastWasSpace = true;
                    ++codePoints;
                }
                continue;
            }
            if (codePoints >= MaxSyncChangeLabelChars) {
                cleaned = cleaned.trimmed();
                cleaned.append(QChar(0x2026));
                return cleaned;
            }
            cleaned.append(QString::fromUcs4(&cp, 1));
            lastWasSpace = false;
            ++codePoints;
        }
        return cleaned.trimmed();
    }

#ifdef KPXC_FEATURE_SSHAGENT
    // Look up an unprotected standard or template attribute value on EntryDetails::fields
    QString detailFieldText(const VaultSession::EntryDetails& details, const QString& key)
    {
        for (const auto& field : details.fields) {
            if (field.key == key && field.hasValue && !field.protectedValue) {
                return field.value;
            }
        }
        return {};
    }

    // Strip control characters and newlines so untrusted entry text cannot inject OpenSSH config directives
    QString sanitizeSshConfigToken(const QString& raw, bool allowSpaces = false)
    {
        QString cleaned;
        cleaned.reserve(raw.size());
        for (const QChar ch : raw) {
            const ushort code = ch.unicode();
            if (code < 0x20 || code == 0x7f || ch == QLatin1Char('"')) {
                continue;
            }
            if (!allowSpaces && ch.isSpace()) {
                continue;
            }
            cleaned.append(ch);
        }
        return cleaned.trimmed();
    }

    // Derive a safe base filename for exported .pub files and IdentityFile examples
    QString suggestedSshKeyStem(const VaultSession::EntryDetails& details, const QString& attachmentName)
    {
        QString base = QFileInfo(attachmentName).fileName();
        if (base.endsWith(QLatin1String(".pub"), Qt::CaseInsensitive)
            || base.endsWith(QLatin1String(".pem"), Qt::CaseInsensitive)) {
            base.chop(4);
        }
        if (base.isEmpty()) {
            base = detailFieldText(details, EntryAttributes::TitleKey).trimmed().toLower();
            base.replace(QLatin1Char(' '), QLatin1Char('_'));
        }
        base = Tools::cleanFilename(base);
        base.replace(QLatin1Char(' '), QLatin1Char('_'));
        if (base.isEmpty() || base == QLatin1String(".") || base == QLatin1String("..")) {
            return QStringLiteral("id_ssh");
        }
        return base;
    }

    // Build an OpenSSH ~/.ssh/config block referencing the public key stub and active agent socket
    QString buildSshConfigSnippet(const VaultSession::EntryDetails& details,
                                  const QString& stem,
                                  const QString& customSocketPath)
    {
        const QString rawUrl = detailFieldText(details, EntryAttributes::URLKey).trimmed();
        const QUrl url = rawUrl.isEmpty() ? QUrl() : QUrl::fromUserInput(rawUrl);
        const QString urlHost = sanitizeSshConfigToken(url.host());
        // The port of a website address says nothing about SSH, so only use it for ssh://, sftp:// or a bare host:port
        const bool isSshAddress = !rawUrl.contains(QLatin1String("://")) || url.scheme() == QLatin1String("ssh")
                                  || url.scheme() == QLatin1String("sftp");
        const QString safeStem = sanitizeSshConfigToken(stem);
        const QString alias =
            urlHost.isEmpty() ? (safeStem.isEmpty() ? QStringLiteral("ssh-host") : safeStem) : urlHost;

        QString user = sanitizeSshConfigToken(detailFieldText(details, EntryAttributes::UserNameKey));
        if (user.isEmpty()
            && (urlHost.compare(QLatin1String("github.com"), Qt::CaseInsensitive) == 0
                || urlHost.compare(QLatin1String("gitlab.com"), Qt::CaseInsensitive) == 0
                || urlHost.compare(QLatin1String("bitbucket.org"), Qt::CaseInsensitive) == 0)) {
            user = QStringLiteral("git");
        }

        QStringList lines;
        lines << QStringLiteral("Host %1").arg(alias);
        if (!urlHost.isEmpty() && urlHost != alias) {
            lines << QStringLiteral("    HostName %1").arg(urlHost);
        }
        if (isSshAddress && url.port() > 0) {
            lines << QStringLiteral("    Port %1").arg(url.port());
        }
        if (!user.isEmpty()) {
            lines << QStringLiteral("    User %1").arg(user);
        }
        lines << QStringLiteral("    IdentityFile ~/.ssh/%1.pub")
                     .arg(safeStem.isEmpty() ? QStringLiteral("id_ssh") : safeStem);
        lines << QStringLiteral("    IdentitiesOnly yes");
        const QString safeSocket = sanitizeSshConfigToken(customSocketPath, true);
        if (!safeSocket.isEmpty()) {
            lines << QStringLiteral("    IdentityAgent \"%1\"").arg(safeSocket);
        }
        return lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
    }
#endif

    bool decodeAttachmentPreview(const QByteArray& data, QImage* outImage, QString* outText)
    {
        if (data.isEmpty() || data.size() > 8 * 1024 * 1024) {
            return false;
        }
        QImage image;
        if (image.loadFromData(data) && !image.isNull()) {
            if (outImage) {
                *outImage = image;
            }
            return true;
        }
        if (data.size() <= 256 * 1024 && !data.contains('\0')) {
            QStringDecoder decoder(QStringDecoder::Utf8);
            const auto decoded = decoder.decode(data);
            if (!decoder.hasError()) {
                if (outText) {
                    *outText = decoded;
                }
                return true;
            }
        }
        return false;
    }

    int layoutWrappedLines(const QString& text,
                           const QFont& font,
                           int innerWidth,
                           QPainter* painter = nullptr,
                           const QPoint& origin = {})
    {
        const QFontMetrics fm(font);
        if (text.isEmpty()) {
            return fm.lineSpacing() + 2;
        }
        QTextOption option;
        option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        int totalHeight = 0;
        const int wrapWidth = std::max(1, innerWidth);
        const auto paragraphs = text.split(QLatin1Char('\n'));
        for (const auto& para : paragraphs) {
            if (para.isEmpty()) {
                totalHeight += fm.lineSpacing();
                continue;
            }
            QTextLayout textLayout(para, font);
            textLayout.setTextOption(option);
            textLayout.beginLayout();
            while (true) {
                QTextLine line = textLayout.createLine();
                if (!line.isValid()) {
                    break;
                }
                line.setLineWidth(wrapWidth);
                line.setPosition(QPointF(0, totalHeight));
                totalHeight += static_cast<int>(std::ceil(line.height()));
            }
            textLayout.endLayout();
            if (painter) {
                textLayout.draw(painter, origin);
            }
        }
        return std::max(fm.lineSpacing(), totalHeight) + 2;
    }

    class WrappingLabel final : public QLabel
    {
    public:
        explicit WrappingLabel(const QString& text, QWidget* parent = nullptr)
            : QLabel(text, parent)
        {
            setTextFormat(Qt::PlainText);
            setWordWrap(true);
            QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Minimum);
            policy.setHeightForWidth(true);
            setSizePolicy(policy);
        }

        bool hasHeightForWidth() const override
        {
            return true;
        }

        int heightForWidth(int width) const override
        {
            const auto margins = contentsMargins();
            const QRect cr = contentsRect();
            const int horizInset = rect().isValid() && !rect().isEmpty() ? std::max(0, rect().width() - cr.width())
                                                                         : (margins.left() + margins.right());
            const int vertInset = rect().isValid() && !rect().isEmpty() ? std::max(0, rect().height() - cr.height())
                                                                        : (margins.top() + margins.bottom());
            const int innerW = std::max(1, width - horizInset);
            return layoutWrappedLines(text(), font(), innerW) + vertInset;
        }

        QSize sizeHint() const override
        {
            const int targetW = width() > 0 ? width() : 320;
            return QSize(targetW, heightForWidth(targetW));
        }

        QSize minimumSizeHint() const override
        {
            const int targetW = width() > 0 ? width() : 320;
            return QSize(0, heightForWidth(targetW));
        }

    protected:
        void resizeEvent(QResizeEvent* event) override
        {
            QLabel::resizeEvent(event);
            if (event->oldSize().width() != event->size().width()) {
                updateGeometry();
            }
        }

        void changeEvent(QEvent* event) override
        {
            QLabel::changeEvent(event);
            if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange
                || event->type() == QEvent::Polish || event->type() == QEvent::ContentsRectChange) {
                updateGeometry();
            }
        }

        void paintEvent(QPaintEvent* event) override
        {
            Q_UNUSED(event);
            QPainter painter(this);
            QStyleOption opt;
            opt.initFrom(this);
            style()->drawPrimitive(QStyle::PE_Widget, &opt, &painter, this);
            painter.setFont(font());
            painter.setPen(opt.palette.color(isEnabled() ? QPalette::Active : QPalette::Disabled, foregroundRole()));
            const QRect cr = contentsRect();
            layoutWrappedLines(text(), font(), std::max(1, cr.width()), &painter, cr.topLeft());
        }
    };

    QLabel* label(const QString& text, QWidget* parent, const QString& role = {})
    {
        auto* widget = new QLabel(text, parent);
        widget->setTextFormat(Qt::PlainText);
        widget->setWordWrap(true);
        if (!role.isEmpty()) {
            widget->setProperty("role", role);
        }
        return widget;
    }

    WrappingLabel* wrapLabel(const QString& text, QWidget* parent, const QString& role = {})
    {
        auto* widget = new WrappingLabel(text, parent);
        if (!role.isEmpty()) {
            widget->setProperty("role", role);
        }
        return widget;
    }

    QFrame* makeDivider(QWidget* parent)
    {
        auto* line = new QFrame(parent);
        line->setObjectName(QStringLiteral("fieldDivider"));
        line->setFrameShape(QFrame::HLine);
        line->setFixedHeight(1);
        return line;
    }

    QString formatTotpForDisplay(const QString& code, bool steam)
    {
        if (!steam && code.size() >= 4 && code.size() % 2 == 0) {
            return code.left(code.size() / 2) + QLatin1Char(' ') + code.mid(code.size() / 2);
        }
        return code;
    }

    // QMessageBox::question() auto-detects rich text, so vault-controlled strings (entry/group names) containing
    // markup would be rendered as HTML. Use this for any prompt interpolating vault data.
    QMessageBox::StandardButton plainTextQuestion(QWidget* parent,
                                                  const QString& title,
                                                  const QString& text,
                                                  QMessageBox::StandardButtons buttons,
                                                  QMessageBox::StandardButton defaultButton,
                                                  QMessageBox::Icon icon = QMessageBox::Question)
    {
        QMessageBox box(icon, title, text, buttons, parent);
        box.setTextFormat(Qt::PlainText);
        box.setDefaultButton(defaultButton);
        return static_cast<QMessageBox::StandardButton>(box.exec());
    }

    QString entryDisplayTitle(const VaultSession::EntryDetails& details)
    {
        for (const auto& field : details.fields) {
            if (field.key == EntryAttributes::TitleKey) {
                if (field.protectedValue) {
                    return field.hasValue ? ModernWindow::tr("Protected") : ModernWindow::tr("Untitled entry");
                }
                return field.value.isEmpty() ? ModernWindow::tr("Untitled entry") : field.value;
            }
        }
        return ModernWindow::tr("Untitled entry");
    }

    QString fieldTypeBadgeText(VaultSession::FieldType type)
    {
        switch (type) {
        case VaultSession::FieldType::Inline:
            return ModernWindow::tr("Inline");
        case VaultSession::FieldType::ProtectedInline:
            return ModernWindow::tr("Protected");
        case VaultSession::FieldType::Multiline:
            return ModernWindow::tr("Multiline");
        case VaultSession::FieldType::ProtectedMultiline:
            return ModernWindow::tr("Protected multiline");
        case VaultSession::FieldType::Url:
            return ModernWindow::tr("URL");
        case VaultSession::FieldType::Date:
            return ModernWindow::tr("Date");
        case VaultSession::FieldType::YearMonth:
            return ModernWindow::tr("Card expiry");
        case VaultSession::FieldType::Divider:
            return ModernWindow::tr("Section divider");
        }
        return ModernWindow::tr("Inline");
    }

    bool fieldHasValue(const VaultSession::EntryDetails& details, const QString& key)
    {
        for (const auto& field : details.fields) {
            if (field.key == key) {
                return field.hasValue;
            }
        }
        return false;
    }

    QTreeWidgetItem* findSidebarTarget(QTreeWidget* tree,
                                       VaultSession::SmartFilter smart,
                                       const QUuid& groupId,
                                       const QString& tag,
                                       const QString& templateId = {})
    {
        for (int i = 0; i < tree->topLevelItemCount(); ++i) {
            QList<QTreeWidgetItem*> stack{tree->topLevelItem(i)};
            while (!stack.isEmpty()) {
                auto* current = stack.takeLast();
                const auto kind =
                    static_cast<ModernTheme::SidebarKind>(current->data(0, ModernTheme::KindRole).toInt());
                if (kind != ModernTheme::SidebarKind::SectionHeader && kind != ModernTheme::SidebarKind::Action) {
                    const auto itemSmart =
                        static_cast<VaultSession::SmartFilter>(current->data(0, ModernTheme::SmartFilterRole).toInt());
                    if (smart == VaultSession::SmartFilter::None) {
                        if (kind == ModernTheme::SidebarKind::Group && !groupId.isNull()
                            && current->data(0, Qt::UserRole).toUuid() == groupId) {
                            return current;
                        }
                    } else if (smart == VaultSession::SmartFilter::Tag) {
                        if (kind == ModernTheme::SidebarKind::Tag
                            && current->data(0, ModernTheme::TagNameRole).toString() == tag) {
                            return current;
                        }
                    } else if (smart == VaultSession::SmartFilter::Template) {
                        if (kind == ModernTheme::SidebarKind::Template && !templateId.isEmpty()
                            && current->data(0, ModernTheme::TemplateIdRole).toString() == templateId) {
                            return current;
                        }
                    } else if (itemSmart == smart) {
                        return current;
                    }
                }
                for (int child = 0; child < current->childCount(); ++child) {
                    stack.append(current->child(child));
                }
            }
        }
        return nullptr;
    }

    QListWidgetItem* findEntryItem(QListWidget* list, const QUuid& id)
    {
        if (id.isNull()) {
            return nullptr;
        }
        for (int row = 0; row < list->count(); ++row) {
            auto* item = list->item(row);
            if (item->data(Qt::UserRole).toUuid() == id) {
                return item;
            }
        }
        return nullptr;
    }

    QString entryListSubtitle(const VaultSession::EntryItem& entry)
    {
        if (!entry.username.isEmpty()) {
            return entry.username;
        }
        if (!entry.url.isEmpty()) {
            const QUrl parsed = QUrl::fromUserInput(entry.url);
            return !parsed.host().isEmpty() ? parsed.host() : entry.url;
        }
        if (!entry.templateName.isEmpty()) {
            return entry.templateName;
        }
        return entry.groupName;
    }

    QColor blendColor(const QColor& a, const QColor& b, qreal weightA)
    {
        const qreal t = std::clamp(weightA, 0.0, 1.0);
        return QColor::fromRgbF(a.redF() * t + b.redF() * (1.0 - t),
                                a.greenF() * t + b.greenF() * (1.0 - t),
                                a.blueF() * t + b.blueF() * (1.0 - t),
                                a.alphaF() * t + b.alphaF() * (1.0 - t));
    }

    QPixmap tintPixmapMonochrome(const QPixmap& src, const QColor& color)
    {
        if (src.isNull()) {
            return {};
        }
        QPixmap tinted(src.size());
        tinted.setDevicePixelRatio(src.devicePixelRatio());
        tinted.fill(Qt::transparent);
        QPainter painter(&tinted);
        painter.drawPixmap(0, 0, src);
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        painter.fillRect(tinted.rect(), color);
        return tinted;
    }

    QIcon makeSidebarIcon(const QUuid& iconUuid, const QPixmap& normalPixmap, bool hasOverlayBadge)
    {
        QIcon icon(normalPixmap);
        if (iconUuid.isNull() && !hasOverlayBadge && !normalPixmap.isNull()) {
            const auto colors = ModernTheme::colors(QApplication::palette());
            if (!colors.dark) {
                const auto selectedPixmap = tintPixmapMonochrome(normalPixmap, colors.accentText);
                if (!selectedPixmap.isNull()) {
                    icon.addPixmap(selectedPixmap, QIcon::Selected);
                }
            }
        }
        return icon;
    }

    class RecentDatabaseListDelegate final : public QStyledItemDelegate
    {
    public:
        explicit RecentDatabaseListDelegate(QObject* parent = nullptr)
            : QStyledItemDelegate(parent)
        {
        }

        void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
        {
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing, true);

            const auto c = ModernTheme::colors(QApplication::palette());
            const bool selected = option.state.testFlag(QStyle::State_Selected);
            const bool hovered = option.state.testFlag(QStyle::State_MouseOver);
            const QRect pillRect = option.rect.adjusted(2, 1, -2, -1);

            if (selected) {
                const auto fill =
                    option.state.testFlag(QStyle::State_Active) ? c.accent : blendColor(c.accent, c.paneBg, 0.72);
                painter->setPen(Qt::NoPen);
                painter->setBrush(fill);
                painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            } else if (hovered) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(c.hoverBg);
                painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            }

            const QRect contentRect = pillRect.adjusted(8, 5, -8, -5);
            int textLeft = contentRect.left();

            const auto icon = index.data(Qt::DecorationRole).value<QIcon>();
            if (!icon.isNull()) {
                const QSize iconSize(18, 18);
                const QRect iconRect(
                    textLeft, contentRect.center().y() - iconSize.height() / 2, iconSize.width(), iconSize.height());
                icon.paint(painter, iconRect, Qt::AlignCenter, selected ? QIcon::Selected : QIcon::Normal);
                textLeft += iconSize.width() + 8;
            }

            const QString display = index.data(Qt::DisplayRole).toString();
            const int nl = display.indexOf(QLatin1Char('\n'));
            const QString title = nl >= 0 ? display.left(nl) : display;
            const QString subtitle = nl >= 0 ? display.mid(nl + 1) : index.data(Qt::UserRole).toString();

            const int textWidth = std::max(0, contentRect.right() - textLeft);
            auto titleFont = option.font;
            titleFont.setWeight(QFont::DemiBold);
            auto subFont = option.font;
            subFont.setPointSizeF(std::max(7.5, subFont.pointSizeF() - 0.8));

            const QFontMetrics titleFm(titleFont);
            const QFontMetrics subFm(subFont);
            const int totalTextH = subtitle.isEmpty() ? titleFm.height() : (titleFm.height() + subFm.height() + 2);
            const int topY = contentRect.center().y() - totalTextH / 2;

            painter->setFont(titleFont);
            painter->setPen(selected ? c.accentText : c.primaryText);
            const QRect titleRect(textLeft, topY, textWidth, titleFm.height());
            painter->drawText(
                titleRect, Qt::AlignLeft | Qt::AlignVCenter, titleFm.elidedText(title, Qt::ElideRight, textWidth));

            if (!subtitle.isEmpty()) {
                painter->setFont(subFont);
                painter->setPen(selected ? blendColor(c.accentText, c.accent, 0.82) : c.infoText);
                const QRect subRect(textLeft, titleRect.bottom() + 2, textWidth, subFm.height());
                painter->drawText(
                    subRect, Qt::AlignLeft | Qt::AlignVCenter, subFm.elidedText(subtitle, Qt::ElideMiddle, textWidth));
            }

            painter->restore();
        }

        QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& /*index*/) const override
        {
            auto titleFont = option.font;
            titleFont.setWeight(QFont::DemiBold);
            auto subFont = option.font;
            subFont.setPointSizeF(std::max(7.5, subFont.pointSizeF() - 0.8));
            const int height = std::max(44, QFontMetrics(titleFont).height() + QFontMetrics(subFont).height() + 14);
            return QSize(option.rect.width(), height);
        }
    };

    class EntryDragListWidget final : public QListWidget
    {
    public:
        explicit EntryDragListWidget(QWidget* parent = nullptr)
            : QListWidget(parent)
        {
            setDragEnabled(true);
            setDragDropMode(QAbstractItemView::DragOnly);
            setDefaultDropAction(Qt::MoveAction);
        }

    protected:
        QStringList mimeTypes() const override
        {
            return {QLatin1String(EntryUuidMimeType)};
        }

        QMimeData* mimeData(const QList<QListWidgetItem*>& items) const override
        {
            if (items.isEmpty()) {
                return nullptr;
            }
            const auto id = items.first()->data(Qt::UserRole).toUuid();
            if (id.isNull()) {
                return nullptr;
            }
            auto* data = new QMimeData;
            data->setData(QLatin1String(EntryUuidMimeType), id.toString(QUuid::WithoutBraces).toUtf8());
            return data;
        }
    };

    enum class SidebarDropTarget
    {
        Group,
        RecycleBin,
        Favorites
    };

    class GroupDropTreeWidget final : public QTreeWidget
    {
    public:
        using DropCallback = std::function<void(const QUuid&, SidebarDropTarget, const QUuid&)>;

        explicit GroupDropTreeWidget(QWidget* parent = nullptr)
            : QTreeWidget(parent)
        {
            setAcceptDrops(true);
            setDragDropMode(QAbstractItemView::DropOnly);
            setDropIndicatorShown(true);
        }

        void setDropCallback(DropCallback callback)
        {
            m_onDrop = std::move(callback);
        }

    protected:
        QStringList mimeTypes() const override
        {
            return {QLatin1String(EntryUuidMimeType)};
        }

        Qt::DropActions supportedDropActions() const override
        {
            return Qt::MoveAction | Qt::CopyAction;
        }

        void dragEnterEvent(QDragEnterEvent* event) override
        {
            if (event->mimeData() && event->mimeData()->hasFormat(QLatin1String(EntryUuidMimeType))) {
                event->acceptProposedAction();
            } else {
                event->ignore();
            }
        }

        void dragMoveEvent(QDragMoveEvent* event) override
        {
            if (!event->mimeData() || !event->mimeData()->hasFormat(QLatin1String(EntryUuidMimeType))) {
                event->ignore();
                return;
            }
            auto* target = itemAt(event->position().toPoint());
            if (!canDropOnItem(target)) {
                event->ignore();
                return;
            }
            event->acceptProposedAction();
        }

        void dropEvent(QDropEvent* event) override
        {
            if (!event->mimeData() || !event->mimeData()->hasFormat(QLatin1String(EntryUuidMimeType))) {
                event->ignore();
                return;
            }
            auto* target = itemAt(event->position().toPoint());
            if (!canDropOnItem(target)) {
                event->ignore();
                return;
            }
            const auto entryId =
                QUuid::fromString(QString::fromUtf8(event->mimeData()->data(QLatin1String(EntryUuidMimeType))));
            if (entryId.isNull()) {
                event->ignore();
                return;
            }
            const auto smart =
                static_cast<VaultSession::SmartFilter>(target->data(0, ModernTheme::SmartFilterRole).toInt());
            SidebarDropTarget dropTarget = SidebarDropTarget::Group;
            QUuid targetGroupId;
            if (smart == VaultSession::SmartFilter::RecycleBin) {
                dropTarget = SidebarDropTarget::RecycleBin;
            } else if (smart == VaultSession::SmartFilter::Favorites) {
                dropTarget = SidebarDropTarget::Favorites;
            } else {
                targetGroupId = target->data(0, Qt::UserRole).toUuid();
            }
            event->acceptProposedAction();
            if (m_onDrop) {
                QPointer<QTreeWidget> guard(this);
                auto cb = m_onDrop;
                QTimer::singleShot(0, this, [guard, cb, entryId, dropTarget, targetGroupId]() {
                    if (guard) {
                        cb(entryId, dropTarget, targetGroupId);
                    }
                });
            }
        }

    private:
        bool canDropOnItem(const QTreeWidgetItem* item) const
        {
            if (!item) {
                return false;
            }
            const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
            if (kind == ModernTheme::SidebarKind::Group) {
                return !item->data(0, ModernTheme::RecycledRole).toBool()
                       && !item->data(0, Qt::UserRole).toUuid().isNull();
            }
            if (kind == ModernTheme::SidebarKind::SmartFilter) {
                const auto smart =
                    static_cast<VaultSession::SmartFilter>(item->data(0, ModernTheme::SmartFilterRole).toInt());
                return smart == VaultSession::SmartFilter::RecycleBin || smart == VaultSession::SmartFilter::Favorites;
            }
            return false;
        }

        DropCallback m_onDrop;
    };
} // namespace

ModernWindow::ModernWindow(bool allowScreenCapture)
    : m_allowScreenCapture(allowScreenCapture)
{
    registerModernFrontend();
    if (kpxcApp) {
        kpxcApp->setActiveGuiInterface(QStringLiteral("modern"));
    }
    m_startupTheme = config()->get(Config::GUI_ApplicationTheme).toString();
    setWindowTitle(tr("KeePassWM"));
    setWindowIcon(icons()->applicationIcon());
    resize(1140, 720);

    m_body = new QWidget(this);
    m_body->setObjectName(QStringLiteral("modernBody"));
    auto* layout = new QVBoxLayout(m_body);
    layout->setContentsMargins(16, 12, 16, 10);
    layout->setSpacing(10);

    auto* toolbar = new QHBoxLayout;
    toolbar->setSpacing(8);
    m_fileLabel = label(tr("KeePassWM"), m_body, QStringLiteral("paneTitle"));
    m_fileLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_fileLabel->setMinimumWidth(80);
    toolbar->addWidget(m_fileLabel, 1);

    m_vaultMenuButton = new QPushButton(tr("Vault"), m_body);
    m_vaultMenuButton->setObjectName(QStringLiteral("vaultMenuButton"));
    m_vaultMenuButton->setProperty("role", QStringLiteral("subtleAction"));
    m_vaultMenuButton->setProperty("hasMenu", true);
    buildVaultMenu();
    ModernTheme::attachButtonMenu(m_vaultMenuButton, m_vaultMenu, m_vaultMenuButton, false);

    m_syncButton = new QPushButton(tr("Sync"), m_body);
    m_syncButton->setObjectName(QStringLiteral("syncButton"));
    m_syncButton->setProperty("role", QStringLiteral("subtleAction"));
    m_syncButton->setProperty("hasMenu", true);
    m_syncButton->setProperty("syncState", QStringLiteral("none"));
    m_syncButton->setIconSize(QSize(16, 16));
    buildSyncMenu();
    ModernTheme::attachButtonMenu(m_syncButton, m_syncMenu, m_syncButton, true);

    m_generatorButton = new QPushButton(tr("Generator…"), m_body);
    m_generatorButton->setObjectName(QStringLiteral("generatorButton"));
    m_generatorButton->setProperty("role", QStringLiteral("subtleAction"));

    m_appMenuButton = new QPushButton(tr("Menu"), m_body);
    m_appMenuButton->setObjectName(QStringLiteral("appMenuButton"));
    m_appMenuButton->setProperty("role", QStringLiteral("subtleAction"));
    m_appMenuButton->setProperty("hasMenu", true);
    m_appMenuButton->setToolTip(tr("Menu"));
    m_appMenuButton->setAccessibleName(tr("Menu"));
    buildAppMenu();
    ModernTheme::attachButtonMenu(m_appMenuButton, m_appMenu, m_appMenuButton, true);

    toolbar->addWidget(m_vaultMenuButton);
    toolbar->addWidget(m_syncButton);
    toolbar->addWidget(m_generatorButton);
    toolbar->addWidget(m_appMenuButton);
    layout->addLayout(toolbar);

    m_syncBanner = new QFrame(m_body);
    m_syncBanner->setObjectName(QStringLiteral("syncStatusBanner"));
    m_syncBanner->setProperty("bannerState", QStringLiteral("syncing"));
    m_syncBanner->setAutoFillBackground(false);
    auto* bannerShadow = new QGraphicsDropShadowEffect(m_syncBanner);
    bannerShadow->setBlurRadius(18);
    bannerShadow->setOffset(0, 4);
    bannerShadow->setColor(QColor(0, 0, 0, 85));
    m_syncBanner->setGraphicsEffect(bannerShadow);
    auto* bannerLayout = new QHBoxLayout(m_syncBanner);
    bannerLayout->setContentsMargins(14, 8, 12, 8);
    bannerLayout->setSpacing(10);

    m_syncBannerTitle = new QLabel(m_syncBanner);
    m_syncBannerTitle->setObjectName(QStringLiteral("syncBannerTitle"));
    m_syncBannerTitle->setTextFormat(Qt::PlainText);

    m_syncBannerDetail = new QLabel(m_syncBanner);
    m_syncBannerDetail->setObjectName(QStringLiteral("syncBannerDetail"));
    m_syncBannerDetail->setTextFormat(Qt::PlainText);
    m_syncBannerDetail->setWordWrap(true);

    m_syncBannerProgress = new QProgressBar(m_syncBanner);
    m_syncBannerProgress->setObjectName(QStringLiteral("syncBannerProgress"));
    m_syncBannerProgress->setRange(0, 0);
    m_syncBannerProgress->setTextVisible(false);
    m_syncBannerProgress->setFixedSize(120, 6);

    m_syncBannerDetailsButton = new QPushButton(tr("Details…"), m_syncBanner);
    m_syncBannerDetailsButton->setObjectName(QStringLiteral("syncBannerDetailsButton"));

    m_syncBannerRetryButton = new QPushButton(tr("Retry"), m_syncBanner);
    m_syncBannerRetryButton->setObjectName(QStringLiteral("syncBannerRetryButton"));

    m_syncBannerDismissButton = new QPushButton(tr("Dismiss"), m_syncBanner);
    m_syncBannerDismissButton->setObjectName(QStringLiteral("syncBannerDismissButton"));

    bannerLayout->addWidget(m_syncBannerTitle);
    bannerLayout->addWidget(m_syncBannerDetail, 1);
    bannerLayout->addWidget(m_syncBannerProgress);
    bannerLayout->addWidget(m_syncBannerDetailsButton);
    bannerLayout->addWidget(m_syncBannerRetryButton);
    bannerLayout->addWidget(m_syncBannerDismissButton);
    m_syncBanner->setVisible(false);
    m_syncBanner->installEventFilter(this);

#ifdef KPXC_FEATURE_UPDATES
    m_updateBanner = new QFrame(m_body);
    m_updateBanner->setObjectName(QStringLiteral("updateAvailableBanner"));
    m_updateBanner->setAutoFillBackground(false);
    auto* updateBannerShadow = new QGraphicsDropShadowEffect(m_updateBanner);
    updateBannerShadow->setBlurRadius(18);
    updateBannerShadow->setOffset(0, 4);
    updateBannerShadow->setColor(QColor(0, 0, 0, 85));
    m_updateBanner->setGraphicsEffect(updateBannerShadow);
    auto* updateBannerLayout = new QHBoxLayout(m_updateBanner);
    updateBannerLayout->setContentsMargins(14, 10, 12, 10);
    updateBannerLayout->setSpacing(12);

    auto* updateBannerTextCol = new QVBoxLayout();
    updateBannerTextCol->setContentsMargins(0, 0, 0, 0);
    updateBannerTextCol->setSpacing(2);

    m_updateBannerTitle = new QLabel(m_updateBanner);
    m_updateBannerTitle->setObjectName(QStringLiteral("updateBannerTitle"));
    m_updateBannerTitle->setTextFormat(Qt::PlainText);

    m_updateBannerDetail = new QLabel(m_updateBanner);
    m_updateBannerDetail->setObjectName(QStringLiteral("updateBannerDetail"));
    m_updateBannerDetail->setTextFormat(Qt::PlainText);
    m_updateBannerDetail->setWordWrap(true);

    updateBannerTextCol->addWidget(m_updateBannerTitle);
    updateBannerTextCol->addWidget(m_updateBannerDetail);

    m_updateBannerOpenButton = new QPushButton(tr("Updates…"), m_updateBanner);
    m_updateBannerOpenButton->setObjectName(QStringLiteral("updateBannerOpenButton"));

    m_updateBannerDismissButton = new QPushButton(tr("Dismiss"), m_updateBanner);
    m_updateBannerDismissButton->setObjectName(QStringLiteral("updateBannerDismissButton"));

    updateBannerLayout->addLayout(updateBannerTextCol, 1);
    updateBannerLayout->addWidget(m_updateBannerOpenButton, 0, Qt::AlignVCenter);
    updateBannerLayout->addWidget(m_updateBannerDismissButton, 0, Qt::AlignVCenter);
    m_updateBanner->setVisible(false);

    connect(m_updateBannerOpenButton, &QPushButton::clicked, this, [this] {
        hideUpdateBanner();
        checkForUpdates();
    });
    connect(m_updateBannerDismissButton, &QPushButton::clicked, this, [this] {
        if (!m_pendingUpdateBannerTag.isEmpty()) {
            config()->set(Config::GUI_ModernUpdateDismissedTag, m_pendingUpdateBannerTag);
            config()->sync();
        }
        hideUpdateBanner();
    });
#endif

    m_pages = new QStackedWidget(m_body);
    m_pages->addWidget(createUnlockPage());
    m_pages->addWidget(createVaultPage());
    layout->addWidget(m_pages, 1);
    setCentralWidget(m_body);

    m_totpTimer.setInterval(250);
    connect(&m_totpTimer, &QTimer::timeout, this, &ModernWindow::updateLiveTotp);

    m_syncAgeTimer.setInterval(30000);
    connect(&m_syncAgeTimer, &QTimer::timeout, this, &ModernWindow::updateSyncUi);

    m_autoSyncClock.start();
    m_autoSyncTimer.setObjectName(QStringLiteral("autoSyncTimer"));
    m_autoSyncTimer.setParent(this);
    m_autoSyncTimer.setSingleShot(true);
    connect(&m_autoSyncTimer, &QTimer::timeout, this, &ModernWindow::runAutoSync);

    m_wakeWatchTimer.setObjectName(QStringLiteral("wakeWatchTimer"));
    m_wakeWatchTimer.setParent(this);
    m_wakeWatchTimer.setInterval(WakeWatchIntervalMs);
    connect(&m_wakeWatchTimer, &QTimer::timeout, this, &ModernWindow::checkWakeSleepGap);

#ifdef KPXC_FEATURE_SSHAGENT
    m_syncServerSubscriber = std::make_unique<SyncServerSubscriber>(this);
    connect(m_syncServerSubscriber.get(), &SyncServerSubscriber::subscribed, this, [this](const QString& profileName) {
        if (m_locking || !m_session.isUnlocked() || m_autoSync != AutoSync::On || profileName != m_mainSyncTarget) {
            return;
        }
        m_autoSyncPolicyState.pushSubscribed = true;
        if (!isLocalSyncDirty(m_mainSyncTarget) && !m_autoSyncPolicyState.deferredWhileBusy) {
            m_autoSyncTimer.stop();
        }
        updateSyncUi();
    });
    connect(m_syncServerSubscriber.get(),
            &SyncServerSubscriber::remoteVaultChanged,
            this,
            [this](const QString& profileName, const QString& newServerSha256Hex) {
                if (m_locking || !m_session.isUnlocked() || m_autoSync != AutoSync::On
                    || profileName != m_mainSyncTarget) {
                    return;
                }
                if (!newServerSha256Hex.isEmpty()) {
                    m_observedServerSha256.insert(profileName, newServerSha256Hex);
                    const QString lastSyncedSha = m_syncRecord.profiles.value(profileName).serverFileSha256;
                    if (newServerSha256Hex == lastSyncedSha && !isLocalSyncDirty(profileName)) {
                        return;
                    }
                }
                scheduleAutoSync(0, /*replaceExisting=*/true);
            });
    connect(m_syncServerSubscriber.get(),
            &SyncServerSubscriber::reconnecting,
            this,
            [this](const QString& profileName, int /*delayMs*/, const QString& /*errorMessage*/) {
                if (profileName == m_mainSyncTarget) {
                    m_autoSyncPolicyState.pushSubscribed = false;
                }
            });
    connect(m_syncServerSubscriber.get(),
            &SyncServerSubscriber::halted,
            this,
            [this](const QString& profileName, SyncServerSubscriber::HaltReason reason, const QString& errorMessage) {
                if (m_locking || !m_session.isUnlocked() || m_autoSync != AutoSync::On
                    || profileName != m_mainSyncTarget) {
                    return;
                }
                m_autoSyncPolicyState.pushSubscribed = false;
                m_lastSyncError = errorMessage;
                m_lastSyncErrorProfile = profileName;
                switch (reason) {
                case SyncServerSubscriber::HaltReason::AuthFailed:
                    m_lastSyncProblem = ClassicBridge::SyncProblem::AuthFailed;
                    break;
                case SyncServerSubscriber::HaltReason::NeedsConfirmation:
                    m_lastSyncProblem = ClassicBridge::SyncProblem::NeedsUser;
                    break;
                case SyncServerSubscriber::HaltReason::HostKeyMismatch:
                case SyncServerSubscriber::HaltReason::InvalidConfig:
                case SyncServerSubscriber::HaltReason::None:
                    m_lastSyncProblem = ClassicBridge::SyncProblem::None;
                    break;
                }
                updateSyncUi();
            });
#endif

    // Not every system reports this. Then the next attempt finds the server.
    if (QNetworkInformation::loadBackendByFeatures(QNetworkInformation::Feature::Reachability)) {
        connect(QNetworkInformation::instance(),
                &QNetworkInformation::reachabilityChanged,
                this,
                [this](QNetworkInformation::Reachability reachability) {
                    if (reachability >= QNetworkInformation::Reachability::Local && m_autoSync == AutoSync::On
                        && m_session.isUnlocked() && !m_locking) {
#ifdef KPXC_FEATURE_SSHAGENT
                        if (m_syncServerSubscriber) {
                            m_syncServerSubscriber->resetBackoffAndReconnect();
                        }
#endif
                        if (m_syncing) {
                            if (!m_pendingWakeEvent) {
                                m_pendingWakeEvent = ContinuousSyncPolicy::TriggerEvent::NetworkOnline;
                            }
                            return;
                        }
                        applyAutoSyncDecision(
                            ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                          mainSyncTargetKind(),
                                                          ContinuousSyncPolicy::TriggerEvent::NetworkOnline,
                                                          isLocalSyncDirty(m_mainSyncTarget),
                                                          monotonicNowMs(),
                                                          m_autoSyncPolicyConfig));
                    }
                });
    }
    if (qGuiApp) {
        connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
            if (state == Qt::ApplicationActive) {
                handleWindowActivated();
            }
        });
    }
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(QT_NO_DBUS)
    auto systemBus = QDBusConnection::systemBus();
    if (systemBus.isConnected()) {
        systemBus.connect(QStringLiteral("org.freedesktop.login1"),
                          QStringLiteral("/org/freedesktop/login1"),
                          QStringLiteral("org.freedesktop.login1.Manager"),
                          QStringLiteral("PrepareForSleep"),
                          this,
                          SLOT(onSystemPrepareForSleep(bool)));
    }
#endif

    m_syncBannerTimer.setSingleShot(true);
    connect(&m_syncBannerTimer, &QTimer::timeout, this, &ModernWindow::hideSyncBanner);

    connect(m_syncBannerDetailsButton, &QPushButton::clicked, this, &ModernWindow::showSyncErrorDetails);
    connect(m_syncBannerRetryButton, &QPushButton::clicked, this, [this] {
        if (!m_lastSyncErrorProfile.isEmpty()) {
            const QString profile = m_lastSyncErrorProfile;
            syncWithRemote(profile);
        }
    });
    connect(m_syncBannerDismissButton, &QPushButton::clicked, this, [this] {
        if (m_syncBanner && m_syncBanner->property("bannerState").toString() == QLatin1String("error")) {
            m_lastSyncError.clear();
            m_lastSyncErrorProfile.clear();
            m_lastSyncProblem = ClassicBridge::SyncProblem::None;
        }
        hideSyncBanner();
        updateSyncUi();
    });

    connect(m_generatorButton, &QPushButton::clicked, this, &ModernWindow::openGeneratorDialog);
    connect(m_openButton, &QPushButton::clicked, this, &ModernWindow::chooseDatabase);
    connect(m_newDatabaseButton, &QPushButton::clicked, this, &ModernWindow::createNewDatabase);
    connect(new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_S), this),
            &QShortcut::activated,
            this,
            &ModernWindow::triggerQuickSync);
    connect(&m_session, &VaultSession::unlockedChanged, this, &ModernWindow::updateSession);
    connect(kpxcApp, &Application::openFile, this, [this](const QString& path) { openDatabase(path); });
    connect(kpxcApp, &Application::lockRequested, this, &ModernWindow::lock);
    connect(kpxcApp, &Application::anotherInstanceStarted, this, &ModernWindow::bringToFront);
    connect(kpxcApp, &Application::applicationActivated, this, &ModernWindow::bringToFront);
    connect(kpxcApp, &Application::quitSignalReceived, this, &ModernWindow::quitApplication);

    GuiFrontendHost::Callbacks hostCallbacks;
    hostCallbacks.window = [this]() -> QWidget* { return this; };
    hostCallbacks.isMinimized = [this]() { return QMainWindow::isMinimized(); };
    hostCallbacks.isHidden = [this]() { return QMainWindow::isHidden(); };
    hostCallbacks.isMinimizedToSystemTray = [this]() { return m_minimizedToSystemTray; };
    hostCallbacks.bringToFront = [this]() { bringToFront(); };
    hostCallbacks.minimizeOrHide = [this]() { minimizeOrHide(); };
    hostCallbacks.showMinimized = [this]() { showMinimized(); };
    hostCallbacks.hideWindow = [this]() { hideWindow(); };
    hostCallbacks.lowerWindow = [this]() { lower(); };
    hostCallbacks.closeModalWindow = []() {
        if (qApp->modalWindow()) {
            qApp->modalWindow()->close();
        }
    };
    hostCallbacks.isDatabaseOpened = [this]() { return m_session.isUnlocked(); };
    hostCallbacks.activeDatabase = [this]() { return m_session.legacyDatabase(); };
    hostCallbacks.openDatabases = [this]() {
        QList<QSharedPointer<Database>> list;
        if (m_session.isUnlocked()) {
            if (auto db = m_session.legacyDatabase()) {
                list.append(db);
            }
        }
        return list;
    };
    hostCallbacks.lockDatabase = [this]() { lock(); };
    hostCallbacks.notifyDatabaseMutated = [this]() { scheduleExternalMutationRefresh(); };
    hostCallbacks.createAutoTypeDialog =
        [this](const QList<QPair<Entry*, QString>>& matches,
               const QList<QSharedPointer<Database>>& dbs,
               const QPair<Entry*, QString>& lastMatch,
               const QString& windowTitle,
               const QString& search,
               std::function<void(const QPair<Entry*, QString>&, bool)> onMatchActivated) -> QDialog* {
        auto* dialog = new AutoTypeQuickDialog();
        dialog->setTransientOwner(this);
        connect(this, &ModernWindow::vaultLocking, dialog, &AutoTypeQuickDialog::abortOnLock);
        dialog->setMatches(matches, dbs, lastMatch, windowTitle, search, std::move(onMatchActivated));
        return dialog;
    };

    m_frontendHost = new GuiFrontendHost(std::move(hostCallbacks), this);
    GuiFrontendHost::setActiveHost(m_frontendHost);

    m_externalMutationTimer.setSingleShot(true);
    m_externalMutationTimer.setInterval(100);
    connect(&m_externalMutationTimer, &QTimer::timeout, this, &ModernWindow::handleExternalDatabaseMutation);

    m_searchDebounceTimer.setSingleShot(true);
    m_searchDebounceTimer.setInterval(60);
    connect(&m_searchDebounceTimer, &QTimer::timeout, this, [this] { updateEntries({}, false); });

    m_clearSearchTimer.setObjectName(QStringLiteral("clearSearchTimer"));
    m_clearSearchTimer.setParent(this);
    m_clearSearchTimer.setSingleShot(true);
    connect(&m_clearSearchTimer, &QTimer::timeout, this, [this] { m_search->clear(); });

    m_entryBatchTimer.setSingleShot(true);
    m_entryBatchTimer.setInterval(0);
    connect(&m_entryBatchTimer, &QTimer::timeout, this, &ModernWindow::populateNextEntryBatch);

    m_detailRetryTimer.setSingleShot(true);
    m_detailRetryTimer.setInterval(SessionBusyRetryMs);
    connect(&m_detailRetryTimer, &QTimer::timeout, this, &ModernWindow::updateDetail);

    m_entriesBusyTimer.setSingleShot(true);
    m_entriesBusyTimer.setInterval(120);
    connect(&m_entriesBusyTimer, &QTimer::timeout, this, [this] {
        if (m_entriesCountLabel && m_session.isUnlocked()) {
            m_entriesCountLabel->setText(tr("Updating…"));
        }
    });

    static bool s_keeShareInitialized = false;
    if (!s_keeShareInitialized) {
        KeeShare::init(qApp);
        s_keeShareInitialized = true;
    }
    connect(KeeShare::instance(),
            &KeeShare::sharingMessage,
            this,
            [this](const QString& message, MessageWidget::MessageType) { statusBar()->showMessage(message, 6000); });
    connect(KeeShare::instance(), &KeeShare::activeChanged, this, [this] {
        if (m_session.isUnlocked() && !m_session.isBusy() && !m_editor) {
            refreshGroups(m_currentGroupId);
        }
    });

#ifdef KPXC_FEATURE_BROWSER
    browserService()->connectFrontendHost(m_frontendHost);
    connect(browserService(), &BrowserService::requestUnlock, this, &ModernWindow::performBrowserUnlock);
    connect(browserService(), &BrowserService::requestOpenEntry, this, &ModernWindow::performBrowserOpenEntry);
#endif

#ifdef KPXC_FEATURE_SSHAGENT
    connect(sshAgent(), &SSHAgent::error, this, [this](const QString& message) {
        statusBar()->showMessage(message, 6000);
    });
    connect(sshAgent(), &SSHAgent::enabledChanged, this, [this](bool enabled) {
        if (m_clearSshAgentSeparator) {
            m_clearSshAgentSeparator->setVisible(enabled);
        }
        if (m_clearSshAgentAction) {
            m_clearSshAgentAction->setVisible(enabled);
            m_clearSshAgentAction->setEnabled(enabled);
        }
        if (enabled && m_session.isUnlocked()) {
            if (auto db = m_session.legacyDatabase()) {
                sshAgent()->databaseUnlocked(db);
            }
        }
        if (m_session.isUnlocked() && !m_editor && !m_detailShowingMulti && !m_currentEntryId.isNull()) {
            updateDetail();
        }
    });
#ifndef Q_OS_WIN
    if (sshAgent()->isEnabled() && sshAgent()->useManagedAgent()) {
        sshAgent()->ensureManagedAgentRunning();
    }
#endif
#endif

    connect(autoType(), &AutoType::globalAutoTypeTriggered, this, &ModernWindow::performGlobalAutoType);
    connect(autoType(), &AutoType::autotypeFinished, this, [this] {
        const bool relockAutoType =
            std::exchange(m_relockAfterAutoType, false) && config()->get(Config::Security_RelockAutoType).toBool();
        const bool lockAfterMinimize =
            std::exchange(m_lockAfterAutoType, false) && config()->get(Config::Security_LockDatabaseMinimize).toBool();
        if ((relockAutoType || lockAfterMinimize) && m_session.isUnlocked() && !m_session.isBusy()) {
            lock();
        }
    });
    registerGlobalAutoTypeShortcut();

    connect(qApp, &QGuiApplication::focusWindowChanged, this, [this](QWindow* window) {
        if (!osUtils->setPreventScreenCapture(window, !m_allowScreenCapture) && !m_allowScreenCapture) {
            statusBar()->showMessage(tr("Failed to block screen capture."));
        }
    });

    auto* screenLock = new ScreenLockListener(this);
    connect(screenLock, &ScreenLockListener::screenLocked, this, [this] {
        if (config()->get(Config::Security_LockDatabaseScreenLock).toBool()) {
            lock();
        }
    });
    m_inactivityTimer = new InactivityTimer(this);
    connect(m_inactivityTimer, &InactivityTimer::inactivityDetected, this, &ModernWindow::lock);
    if (config()->get(Config::Security_LockDatabaseIdle).toBool()) {
        m_inactivityTimer->activate(config()->get(Config::Security_LockDatabaseIdleSeconds).toInt() * 1000);
    }

    connect(YubiKey::instance(),
            &YubiKey::detectComplete,
            this,
            &ModernWindow::onHardwareKeysDetected,
            Qt::QueuedConnection);
    connect(
        YubiKey::instance(),
        &YubiKey::userInteractionRequest,
        this,
        [this] {
            if (m_status && m_pages && m_pages->currentIndex() == 0) {
                m_showingTouchPrompt = true;
                setUnlockStatus(tr("Touch your hardware key to continue…"), false);
            }
            if (m_quickUnlockDialog && m_quickUnlockDialog->isVisible()) {
                m_showingTouchPrompt = true;
                m_quickUnlockDialog->setStatus(tr("Touch your hardware key to continue…"), false);
            }
        },
        Qt::QueuedConnection);
    connect(
        YubiKey::instance(),
        &YubiKey::challengeCompleted,
        this,
        [this] {
            if (m_showingTouchPrompt) {
                m_showingTouchPrompt = false;
                const QString msg = m_unlocking ? tr("Unlocking database…") : QString();
                if (m_status) {
                    setUnlockStatus(msg, false);
                }
                if (m_quickUnlockDialog && m_quickUnlockDialog->isVisible()) {
                    m_quickUnlockDialog->setStatus(msg, false);
                }
            }
        },
        Qt::QueuedConnection);

#ifdef KPXC_FEATURE_FDOSECRETS
    initFdoSecretsBridge();
#endif

    m_clipboardCountdownWidget = new QWidget(statusBar());
    m_clipboardCountdownWidget->setObjectName(QStringLiteral("clipboardCountdownWidget"));
    auto* clipLayout = new QHBoxLayout(m_clipboardCountdownWidget);
    clipLayout->setContentsMargins(8, 2, 6, 2);
    clipLayout->setSpacing(6);
    m_clipboardCountdownLabel = new QLabel(m_clipboardCountdownWidget);
    m_clipboardCountdownLabel->setObjectName(QStringLiteral("clipboardCountdownLabel"));
    m_clipboardCountdownLabel->setTextFormat(Qt::PlainText);
    m_clipboardCountdownBar = new QProgressBar(m_clipboardCountdownWidget);
    m_clipboardCountdownBar->setObjectName(QStringLiteral("clipboardCountdownBar"));
    m_clipboardCountdownBar->setRange(0, 100);
    m_clipboardCountdownBar->setTextVisible(false);
    m_clipboardCountdownBar->setFixedSize(110, 8);
    m_clipboardClearNowButton = new QPushButton(tr("Clear"), m_clipboardCountdownWidget);
    m_clipboardClearNowButton->setObjectName(QStringLiteral("clipboardClearNowButton"));
    clipLayout->addWidget(m_clipboardCountdownLabel);
    clipLayout->addWidget(m_clipboardCountdownBar);
    clipLayout->addWidget(m_clipboardClearNowButton);
    m_clipboardCountdownWidget->setVisible(false);
    statusBar()->addPermanentWidget(m_clipboardCountdownWidget);
    connect(m_clipboardClearNowButton, &QPushButton::clicked, this, [] { clipboard()->clearCopiedText(); });
    connect(clipboard(), &Clipboard::updateCountdown, this, &ModernWindow::updateClipboardCountdown);

    if (config()->get(Config::GUI_AlwaysOnTop).toBool()) {
        setWindowFlags(windowFlags() | Qt::WindowStaysOnTopHint);
    }
    setCompactMode(config()->get(Config::GUI_CompactMode).toBool());

    applyThemeStyles();
    updateThemeMenu();
    refreshRecentDatabases();
    updateSession(false);
    connect(osUtils, &OSUtilsBase::statusbarThemeChanged, this, &ModernWindow::updateTrayIcon);
    updateTrayIcon();
    const auto savedGeometry = config()->get(Config::GUI_MainWindowGeometry).toByteArray();
    if (!savedGeometry.isEmpty()) {
        restoreGeometry(savedGeometry);
    }
#ifdef KPXC_FEATURE_UPDATES
    QTimer::singleShot(4000, this, &ModernWindow::maybeRunStartupUpdateCheck);
#endif
}

ModernWindow::~ModernWindow()
{
    stopSyncServerSubscriber();
    closeQuickUnlockDialog();
#ifdef KPXC_FEATURE_BROWSER
    if (m_frontendHost) {
        browserService()->connectFrontendHost(nullptr);
    }
#endif
#ifdef KPXC_FEATURE_FDOSECRETS
    if (m_fdoSecretsPlugin) {
        delete m_fdoSecretsPlugin.data();
        m_fdoSecretsPlugin.clear();
    }
#endif
}

void ModernWindow::buildVaultMenu()
{
    m_vaultMenu = new QMenu(m_vaultMenuButton);
    m_vaultMenu->setObjectName(QStringLiteral("vaultMenu"));

    m_openAction = m_vaultMenu->addAction(tr("Open Vault…"), this, &ModernWindow::chooseDatabase);
    m_openAction->setObjectName(QStringLiteral("actionOpenDatabase"));
    m_openAction->setShortcut(QKeySequence::Open);
    m_openAction->setShortcutContext(Qt::WindowShortcut);
    addAction(m_openAction);
    m_recentMenu = m_vaultMenu->addMenu(tr("Recent Vaults"));
    m_recentMenu->setObjectName(QStringLiteral("recentDatabasesMenu"));
    connect(m_recentMenu, &QMenu::aboutToShow, this, &ModernWindow::rebuildRecentDatabasesMenu);
    m_newDatabaseAction = m_vaultMenu->addAction(tr("New Vault…"), this, &ModernWindow::createNewDatabase);
    m_newDatabaseAction->setObjectName(QStringLiteral("actionNewDatabase"));

    m_vaultMenu->addSeparator();
    m_saveAction = m_vaultMenu->addAction(tr("Save Vault"), this, &ModernWindow::save);
    m_saveAction->setObjectName(QStringLiteral("actionSaveDatabase"));
    m_saveAction->setShortcut(QKeySequence::Save);
    m_saveAction->setShortcutContext(Qt::WindowShortcut);
    addAction(m_saveAction);
    m_saveAsAction = m_vaultMenu->addAction(tr("Save Vault As…"), this, &ModernWindow::saveAs);
    m_saveAsAction->setObjectName(QStringLiteral("actionSaveDatabaseAs"));
    m_saveBackupAction = m_vaultMenu->addAction(tr("Save Backup Copy…"), this, &ModernWindow::saveBackup);
    m_saveBackupAction->setObjectName(QStringLiteral("actionSaveBackup"));

    m_vaultMenu->addSeparator();
    m_importMenu = m_vaultMenu->addMenu(tr("Import"));
    m_importMenu->setObjectName(QStringLiteral("importMenu"));
    m_importAction = m_importMenu->addAction(tr("From File…"), this, &ModernWindow::importDatabase);
    m_importAction->setObjectName(QStringLiteral("actionImportDatabase"));
#ifdef KPXC_FEATURE_BROWSER
    m_importPasskeyAction = m_importMenu->addAction(tr("Passkey…"), this, [this] { importPasskeyInteractive(); });
    m_importPasskeyAction->setObjectName(QStringLiteral("actionImportPasskey"));
#endif
    m_mergeAction = m_importMenu->addAction(tr("Merge from Database…"), this, &ModernWindow::mergeFromDatabase);
    m_mergeAction->setObjectName(QStringLiteral("actionMergeDatabase"));

    m_exportMenu = m_vaultMenu->addMenu(tr("Export"));
    m_exportMenu->setObjectName(QStringLiteral("exportMenu"));
    m_exportCsvAction = m_exportMenu->addAction(tr("CSV File…"), this, &ModernWindow::exportCsv);
    m_exportCsvAction->setObjectName(QStringLiteral("actionExportCsv"));
    m_exportHtmlAction = m_exportMenu->addAction(tr("HTML File…"), this, &ModernWindow::exportHtml);
    m_exportHtmlAction->setObjectName(QStringLiteral("actionExportHtml"));
    m_exportXmlAction = m_exportMenu->addAction(tr("XML File…"), this, &ModernWindow::exportXml);
    m_exportXmlAction->setObjectName(QStringLiteral("actionExportXml"));

    m_vaultMenu->addSeparator();
    m_reportsAction = m_vaultMenu->addAction(tr("Database Reports…"), this, &ModernWindow::openDatabaseReports);
    m_reportsAction->setObjectName(QStringLiteral("actionDatabaseReports"));

    m_vaultMenu->addSeparator();
    m_lockAction = m_vaultMenu->addAction(tr("Lock Vault"), this, &ModernWindow::lock);
    m_lockAction->setObjectName(QStringLiteral("actionLockDatabase"));
    m_lockAction->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_L));
    m_lockAction->setShortcutContext(Qt::WindowShortcut);
    addAction(m_lockAction);

    ModernTheme::configureMenu(m_vaultMenu);
}

void ModernWindow::buildSyncMenu()
{
    m_syncMenu = new QMenu(m_syncButton);
    m_syncMenu->setObjectName(QStringLiteral("syncMenu"));
    ModernTheme::configureMenu(m_syncMenu);
    connect(m_syncMenu, &QMenu::aboutToShow, this, &ModernWindow::rebuildSyncMenu);
}

void ModernWindow::rebuildSyncMenu()
{
    m_syncMenu->clear();
    if (!m_session.isUnlocked() || !m_session.canEdit()) {
        return;
    }

    updateSyncTargets();
    if (!m_lastAppliedStylesheet.isEmpty() && m_syncMenu->styleSheet() != m_lastAppliedStylesheet) {
        m_syncMenu->setStyleSheet(m_lastAppliedStylesheet);
    }

    const qint64 nowSec = Clock::currentDateTimeUtc().toSecsSinceEpoch();

    if (!m_remoteSyncProfiles.isEmpty() || !m_lastSyncError.isEmpty()) {
        const QString displayProfile = activeDisplaySyncTarget();
        const auto displayRec = m_syncRecord.profiles.value(displayProfile);
        const bool canCheckServer = m_remoteSyncCanDownload.value(displayProfile, true);
        const auto evaluated = evaluateSyncStatus(displayProfile);
        const QString stateProp = RemoteSyncState::statusStateProperty(evaluated.status);
        const QString stateTitle = RemoteSyncState::statusTitle(evaluated.status);

        QString lastSyncLine;
        if (displayRec.lastSyncEpochSec > 0) {
            lastSyncLine = tr("Last synced: %1 (%2)")
                               .arg(RemoteSyncState::formatRelativeTime(displayRec.lastSyncEpochSec, nowSec),
                                    RemoteSyncState::formatAbsoluteTime(displayRec.lastSyncEpochSec, nowSec));
        } else if (evaluated.status == RemoteSyncState::TargetStatus::Error
                   || evaluated.status == RemoteSyncState::TargetStatus::ServerUnreachable
                   || evaluated.status == RemoteSyncState::TargetStatus::ServerFileMissing
                   || evaluated.status == RemoteSyncState::TargetStatus::ConcurrentChange
                   || evaluated.status == RemoteSyncState::TargetStatus::NeedsUser) {
            lastSyncLine = tr("Last synced: Never succeeded (from this device)");
        } else {
            lastSyncLine = tr("Last synced: Never (from this device)");
        }

        QString detailLine;
        bool detailIsError = false;
        switch (evaluated.status) {
        case RemoteSyncState::TargetStatus::Syncing:
            detailLine = m_activeSyncStage.isEmpty() ? tr("Running remote sync…") : m_activeSyncStage;
            break;
        case RemoteSyncState::TargetStatus::NeedsApproval:
            detailLine = tr("Automatic sync is paused because the sync target changed since you allowed it. Review its "
                            "settings to allow it again.");
            break;
        case RemoteSyncState::TargetStatus::ServerUnreachable:
        case RemoteSyncState::TargetStatus::ConcurrentChange:
        case RemoteSyncState::TargetStatus::NeedsUser:
            detailLine = firstLineSummary(m_lastSyncError);
            break;
        case RemoteSyncState::TargetStatus::ServerFileMissing:
        case RemoteSyncState::TargetStatus::Error:
            detailLine = firstLineSummary(m_lastSyncError);
            detailIsError = true;
            break;
        case RemoteSyncState::TargetStatus::NeverSynced:
            detailLine = m_mainSyncTarget.isEmpty() ? tr("Choose a target below to sync.")
                                                    : tr("Click Sync Now to run the first sync.");
            break;
        case RemoteSyncState::TargetStatus::Synced: {
            if (!canCheckServer) {
                detailLine = tr("No local changes since last upload.");
            } else {
                const QString outcome = RemoteSyncState::formatOutcomeText(displayRec.lastOutcome);
                detailLine = outcome.isEmpty() ? tr("Up to date with last sync.") : outcome;
            }
            break;
        }
        case RemoteSyncState::TargetStatus::LocalChanged:
            detailLine = m_session.hasChanges() ? tr("Unsaved local changes — save & sync to upload.")
                                                : tr("Saved local changes not yet uploaded.");
            break;
        case RemoteSyncState::TargetStatus::ServerChanged:
            detailLine = tr("A newer version was found on the server and will be merged on the next sync.");
            break;
        case RemoteSyncState::TargetStatus::BothChanged:
            detailLine = m_session.hasChanges()
                             ? tr("Unsaved local changes and a newer version on the server will be merged.")
                             : tr("Saved local changes and a newer version on the server will be merged.");
            break;
        }

        auto* card = new QFrame(m_syncMenu);
        card->setObjectName(QStringLiteral("syncStatusCard"));
        card->setMinimumWidth(295);
        card->setMaximumWidth(350);

        auto* cardLayout = new QVBoxLayout(card);
        cardLayout->setContentsMargins(12, 10, 12, 10);
        cardLayout->setSpacing(5);

        auto* topRow = new QHBoxLayout();
        topRow->setContentsMargins(0, 0, 0, 0);
        topRow->setSpacing(8);

        auto* stateLabel = new QLabel(stateTitle, card);
        stateLabel->setObjectName(QStringLiteral("syncCardStateLabel"));
        stateLabel->setTextFormat(Qt::PlainText);
        stateLabel->setWordWrap(true);
        stateLabel->setProperty("syncState", stateProp);
        topRow->addWidget(stateLabel, 1);

        auto* profileBadge = new QLabel(displayProfile, card);
        profileBadge->setObjectName(QStringLiteral("syncCardProfileBadge"));
        profileBadge->setTextFormat(Qt::PlainText);
        profileBadge->setVisible(!displayProfile.isEmpty());
        topRow->addWidget(profileBadge, 0, Qt::AlignTop);
        cardLayout->addLayout(topRow);

        auto* lastSyncLabel = new QLabel(lastSyncLine, card);
        lastSyncLabel->setObjectName(QStringLiteral("syncCardLastSync"));
        lastSyncLabel->setTextFormat(Qt::PlainText);
        lastSyncLabel->setWordWrap(true);
        cardLayout->addWidget(lastSyncLabel);

        auto* detailLabel = new QLabel(detailLine, card);
        detailLabel->setObjectName(QStringLiteral("syncCardDetail"));
        detailLabel->setTextFormat(Qt::PlainText);
        detailLabel->setWordWrap(true);
        if (detailIsError) {
            detailLabel->setProperty("syncState", QStringLiteral("error"));
        }
        cardLayout->addWidget(detailLabel);

        auto* noteLabel = new QLabel(remoteSyncNote(displayProfile, displayRec), card);
        noteLabel->setObjectName(QStringLiteral("syncCardRemoteNote"));
        noteLabel->setTextFormat(Qt::PlainText);
        noteLabel->setWordWrap(true);
        cardLayout->addWidget(noteLabel);

        const auto mergeStats = MergeShadowCheck::loadStats();
        auto* mergeCheckLabel = new QLabel(MergeShadowCheck::formatMergeCheckLine(mergeStats), card);
        mergeCheckLabel->setObjectName(QStringLiteral("syncCardMergeCheck"));
        mergeCheckLabel->setTextFormat(Qt::PlainText);
        mergeCheckLabel->setWordWrap(true);
        if (mergeStats.differences > 0) {
            mergeCheckLabel->setProperty("hasDiffs", true);
        }
        cardLayout->addWidget(mergeCheckLabel);

        const QString trimmedLine = MergeShadowCheck::formatTrimmedEditsLine(mergeStats.losingEditsTrimmed);
        if (!trimmedLine.isEmpty()) {
            auto* trimmedLabel = new QLabel(trimmedLine, card);
            trimmedLabel->setObjectName(QStringLiteral("syncCardTrimmedEdits"));
            trimmedLabel->setTextFormat(Qt::PlainText);
            trimmedLabel->setWordWrap(true);
            cardLayout->addWidget(trimmedLabel);
        }

        const auto lastChanges = m_lastSyncChanges.value(displayProfile);
        if (!lastChanges.items.isEmpty() && displayRec.lastSyncEpochSec > 0
            && evaluated.status != RemoteSyncState::TargetStatus::Syncing) {
            int addedCount = 0;
            int changedCount = 0;
            int deletedCount = 0;
            QStringList lines;
            lines.reserve(std::min<qsizetype>(lastChanges.items.size(), MaxDisplayedSyncChanges) + 1);
            for (int i = 0; i < lastChanges.items.size(); ++i) {
                const auto& item = lastChanges.items.at(i);
                switch (item.action) {
                case ClassicBridge::SyncChange::Action::Added:
                    ++addedCount;
                    break;
                case ClassicBridge::SyncChange::Action::Changed:
                    ++changedCount;
                    break;
                case ClassicBridge::SyncChange::Action::Deleted:
                    ++deletedCount;
                    break;
                }
                if (i < MaxDisplayedSyncChanges) {
                    QString itemLabel = sanitizeSyncChangeLabel(item.label);
                    if (itemLabel.isEmpty()) {
                        itemLabel = item.isGroup ? tr("(Untitled group)") : tr("(Untitled entry)");
                    }
                    if (item.isGroup) {
                        itemLabel = tr("Group: %1").arg(itemLabel);
                    }
                    QString directionText;
                    switch (item.direction) {
                    case ClassicBridge::SyncChange::Direction::Pulled:
                        directionText = tr("received");
                        break;
                    case ClassicBridge::SyncChange::Direction::Pushed:
                        directionText = tr("sent");
                        break;
                    case ClassicBridge::SyncChange::Direction::Both:
                        directionText = tr("both");
                        break;
                    }
                    switch (item.action) {
                    case ClassicBridge::SyncChange::Action::Added:
                        lines << tr("Added (%1): %2").arg(directionText, itemLabel);
                        break;
                    case ClassicBridge::SyncChange::Action::Changed:
                        lines << tr("Changed (%1): %2").arg(directionText, itemLabel);
                        break;
                    case ClassicBridge::SyncChange::Action::Deleted:
                        lines << tr("Deleted (%1): %2").arg(directionText, itemLabel);
                        break;
                    }
                }
            }
            if (lastChanges.items.size() > MaxDisplayedSyncChanges) {
                lines << tr("… and %1 more").arg(lastChanges.items.size() - MaxDisplayedSyncChanges);
            }

            QStringList countParts;
            if (addedCount > 0) {
                countParts << tr("%1 added").arg(addedCount);
            }
            if (changedCount > 0) {
                countParts << tr("%1 changed").arg(changedCount);
            }
            if (deletedCount > 0) {
                countParts << tr("%1 deleted").arg(deletedCount);
            }

            auto* divider = new QFrame(card);
            divider->setObjectName(QStringLiteral("syncCardChangesDivider"));
            divider->setFrameShape(QFrame::NoFrame);
            cardLayout->addWidget(divider);

            const QString changesRel = RemoteSyncState::formatRelativeTime(lastChanges.epochSec, nowSec);
            const QString headerText =
                changesRel.isEmpty()
                    ? tr("Last sync changes · %1").arg(countParts.join(QStringLiteral(", ")))
                    : tr("Last sync changes (%1) · %2").arg(changesRel, countParts.join(QStringLiteral(", ")));
            auto* changesHeader = new QLabel(headerText, card);
            changesHeader->setObjectName(QStringLiteral("syncCardChangesHeader"));
            changesHeader->setTextFormat(Qt::PlainText);
            changesHeader->setWordWrap(true);
            cardLayout->addWidget(changesHeader);

            auto* changesList = new QLabel(lines.join(QLatin1Char('\n')), card);
            changesList->setObjectName(QStringLiteral("syncCardChangesList"));
            changesList->setTextFormat(Qt::PlainText);
            changesList->setWordWrap(true);
            cardLayout->addWidget(changesList);
        }

        if (!m_remoteSyncProfiles.isEmpty() && (!m_mainSyncTarget.isEmpty() || m_autoSync == AutoSync::Paused)) {
            const bool isNeedsApproval = (evaluated.status == RemoteSyncState::TargetStatus::NeedsApproval);
            const bool isErrorLike = (evaluated.status == RemoteSyncState::TargetStatus::Error
                                      || evaluated.status == RemoteSyncState::TargetStatus::ServerUnreachable
                                      || evaluated.status == RemoteSyncState::TargetStatus::ServerFileMissing
                                      || evaluated.status == RemoteSyncState::TargetStatus::ConcurrentChange
                                      || evaluated.status == RemoteSyncState::TargetStatus::NeedsUser);
            const bool isBusySyncing = (evaluated.status == RemoteSyncState::TargetStatus::Syncing)
                                       && (!m_autoSyncing || !m_queuedSyncProfile.isEmpty());

            QString actionButtonText;
            QString actionButtonTooltip;
            if (isBusySyncing) {
                actionButtonText = tr("Syncing…");
                actionButtonTooltip = tr("Remote sync is in progress");
            } else if (isNeedsApproval) {
                actionButtonText = tr("Review Settings…");
                actionButtonTooltip = tr("Review and approve remote sync settings");
            } else if (isErrorLike) {
                actionButtonText = tr("Retry Sync");
                actionButtonTooltip = tr("Retry remote sync (Ctrl+Shift+S)");
            } else {
                actionButtonText = tr("Sync Now");
                actionButtonTooltip = tr("Sync now (Ctrl+Shift+S)");
            }

            auto* syncActionBtn = new QPushButton(actionButtonText, card);
            syncActionBtn->setObjectName(QStringLiteral("syncPopoverActionButton"));
            syncActionBtn->setProperty("role", QStringLiteral("primaryAction"));
            syncActionBtn->setCursor(Qt::PointingHandCursor);
            syncActionBtn->setEnabled(!isBusySyncing && !m_session.isBusy());
            syncActionBtn->setAccessibleName(actionButtonText);
            syncActionBtn->setToolTip(ModernTheme::plainToolTip(actionButtonTooltip));
            connect(syncActionBtn, &QPushButton::clicked, this, [this, syncActionBtn] {
                syncActionBtn->setEnabled(false);
                if (m_syncMenu) {
                    m_syncMenu->close();
                }
                QTimer::singleShot(0, this, &ModernWindow::triggerQuickSync);
            });
            cardLayout->addSpacing(4);
            cardLayout->addWidget(syncActionBtn);
        }

        auto* cardAction = new QWidgetAction(m_syncMenu);
        cardAction->setDefaultWidget(card);
        m_syncMenu->addAction(cardAction);
        m_syncMenu->addSeparator();
    }

    if (m_remoteSyncProfiles.size() > 1) {
        ModernTheme::addMenuSectionHeader(m_syncMenu, tr("Remote Sync"), QStringLiteral("syncMenuSectionHeader"));
        for (const auto& profile : asConst(m_remoteSyncProfiles)) {
            const auto pRec = m_syncRecord.profiles.value(profile);
            const auto rowStatus = evaluateSyncStatus(profile, true);
            const QString rel = RemoteSyncState::formatRelativeTime(pRec.lastSyncEpochSec, nowSec);
            QString actionText;
            switch (rowStatus.status) {
            case RemoteSyncState::TargetStatus::NeedsApproval:
                actionText = tr("%1  ·  Needs approval").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::ServerUnreachable:
                actionText = tr("%1  ·  Server not reachable (Retry)").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::ServerFileMissing:
                actionText = tr("%1  ·  Server file missing (Retry)").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::ConcurrentChange:
                actionText = tr("%1  ·  Server busy (Retry)").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::NeedsUser:
                actionText = tr("%1  ·  Action needed").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::Error:
                actionText = tr("%1  ·  Failed (Retry)").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::NeverSynced:
                actionText = tr("%1  ·  Never synced").arg(profile);
                break;
            case RemoteSyncState::TargetStatus::LocalChanged:
                actionText = tr("%1  ·  Changes here to upload (%2)").arg(profile, rel);
                break;
            case RemoteSyncState::TargetStatus::ServerChanged:
                actionText = tr("%1  ·  Newer version on the server (%2)").arg(profile, rel);
                break;
            case RemoteSyncState::TargetStatus::BothChanged:
                actionText = tr("%1  ·  Changes on both sides (%2)").arg(profile, rel);
                break;
            case RemoteSyncState::TargetStatus::Synced:
            case RemoteSyncState::TargetStatus::Syncing:
                actionText = tr("%1  ·  Synced %2").arg(profile, rel);
                break;
            }
            auto* action = m_syncMenu->addAction(icons()->icon(QStringLiteral("remote-sync")),
                                                 ModernTheme::plainActionText(actionText));
            action->setObjectName(QStringLiteral("actionRemoteSync_%1").arg(profile));
            connect(action, &QAction::triggered, this, [this, profile] { syncWithRemote(profile); });
        }
        m_syncMenu->addSeparator();
    }

    const QString settingsText = m_remoteSyncProfiles.isEmpty() ? tr("Set Up Remote Sync…") : tr("Sync Settings…");
    auto* setupAction = m_syncMenu->addAction(
        icons()->icon(QStringLiteral("configure")), settingsText, this, [this] { openDatabaseSettings(2, 0); });
    setupAction->setObjectName(QStringLiteral("actionSetupRemoteSync"));
}

void ModernWindow::buildNewTemplateMenu()
{
    m_newTemplateMenu = new QMenu(m_newTemplateButton);
    m_newTemplateMenu->setObjectName(QStringLiteral("newTemplateMenu"));
    ModernTheme::configureMenu(m_newTemplateMenu);
    connect(m_newTemplateMenu, &QMenu::aboutToShow, this, &ModernWindow::rebuildNewTemplateMenu);
}

void ModernWindow::rebuildNewTemplateMenu()
{
    m_newTemplateMenu->clear();
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy()) {
        return;
    }

    auto* defaultAction =
        m_newTemplateMenu->addAction(icons()->icon(QStringLiteral("entry-new")), tr("Login (Standard)"), this, [this] {
            startNewEntryWithTemplate(QString());
        });
    defaultAction->setObjectName(QStringLiteral("actionNewTemplate_default"));

    const auto available = m_session.templates();
    QList<VaultSession::TemplateInfo> customTemplates;
    QList<VaultSession::TemplateInfo> builtIn;
    for (const auto& tmpl : available) {
        if (tmpl.builtIn) {
            builtIn.append(tmpl);
        } else {
            customTemplates.append(tmpl);
        }
    }

    if (!customTemplates.isEmpty()) {
        m_newTemplateMenu->addSeparator();
        ModernTheme::addMenuSectionHeader(m_newTemplateMenu, tr("Database Templates"));
        for (const auto& tmpl : customTemplates) {
            const auto icon = resolveIcon(tmpl.iconNumber, tmpl.iconUuid, false, IconSize::Default);
            auto* action = m_newTemplateMenu->addAction(QIcon(icon), ModernTheme::plainActionText(tmpl.name));
            action->setObjectName(QStringLiteral("actionNewTemplate_%1").arg(tmpl.name));
            connect(action, &QAction::triggered, this, [this, id = tmpl.id] { startNewEntryWithTemplate(id); });
        }
    }

    if (!builtIn.isEmpty()) {
        m_newTemplateMenu->addSeparator();
        ModernTheme::addMenuSectionHeader(m_newTemplateMenu, tr("Standard Templates"));
        for (const auto& tmpl : builtIn) {
            const auto icon = resolveIcon(tmpl.iconNumber, tmpl.iconUuid, false, IconSize::Default);
            auto* action = m_newTemplateMenu->addAction(QIcon(icon), ModernTheme::plainActionText(tmpl.name));
            action->setObjectName(QStringLiteral("actionNewTemplate_%1").arg(tmpl.name));
            connect(action, &QAction::triggered, this, [this, id = tmpl.id] { startNewEntryWithTemplate(id); });
        }
    }

    m_newTemplateMenu->addSeparator();
    auto* newTemplateAction =
        m_newTemplateMenu->addAction(icons()->icon(QStringLiteral("entry-new")), tr("New Template…"));
    newTemplateAction->setObjectName(QStringLiteral("actionNewTemplateDefinition"));
    connect(newTemplateAction, &QAction::triggered, this, [this] { createTemplateInteractive(); });

    auto* manageTemplatesAction =
        m_newTemplateMenu->addAction(icons()->icon(QStringLiteral("entry-edit")), tr("Manage Templates…"));
    manageTemplatesAction->setObjectName(QStringLiteral("actionManageTemplates"));
    connect(manageTemplatesAction, &QAction::triggered, this, &ModernWindow::openTemplateManager);
}

void ModernWindow::buildAppMenu()
{
    m_appMenu = new QMenu(m_appMenuButton);
    m_appMenu->setObjectName(QStringLiteral("appMenu"));

    m_appSettingsAction =
        m_appMenu->addAction(tr("Application Settings…"), this, &ModernWindow::openApplicationSettings);
    m_appSettingsAction->setObjectName(QStringLiteral("actionApplicationSettings"));
    m_appSettingsAction->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Comma));
    m_appSettingsAction->setShortcutContext(Qt::WindowShortcut);
    addAction(m_appSettingsAction);

    m_dbSettingsAction = m_appMenu->addAction(tr("Vault Settings…"), this, [this] { openDatabaseSettings(0, 0); });
    m_dbSettingsAction->setObjectName(QStringLiteral("actionDatabaseSettings"));

    m_appMenu->addSeparator();

    m_themeMenu = m_appMenu->addMenu(tr("Theme"));
    m_themeMenu->setObjectName(QStringLiteral("themeMenu"));

    m_themeActions = new QActionGroup(m_themeMenu);
    m_themeActions->setExclusive(true);
    const auto addThemeChoice = [&](const QString& title, const QString& id, const QString& objectName) {
        auto* action = m_themeMenu->addAction(title);
        action->setObjectName(objectName);
        action->setCheckable(true);
        action->setData(id);
        if (config()->isManaged(Config::GUI_ApplicationTheme)) {
            action->setEnabled(false);
        }
        m_themeActions->addAction(action);
        connect(action, &QAction::triggered, this, [this, id] { switchTheme(id); });
    };
    addThemeChoice(tr("Automatic"), QStringLiteral("auto"), QStringLiteral("actionThemeAuto"));
    addThemeChoice(tr("Light"), QStringLiteral("light"), QStringLiteral("actionThemeLight"));
    addThemeChoice(tr("Dark"), QStringLiteral("dark"), QStringLiteral("actionThemeDark"));
    addThemeChoice(tr("Classic (Platform-native)"), QStringLiteral("classic"), QStringLiteral("actionThemeClassic"));

    m_interfaceMenu = m_appMenu->addMenu(tr("Interface"));
    m_interfaceMenu->setObjectName(QStringLiteral("interfaceMenu"));
    m_interfaceMenu->menuAction()->setVisible(GuiFrontendRegistry::hasMultipleFrontends());

    m_interfaceActions = new QActionGroup(m_interfaceMenu);
    m_interfaceActions->setExclusive(true);
    const auto activeInterface = kpxcApp ? kpxcApp->activeGuiInterface() : QStringLiteral("modern");
    const auto frontends = GuiFrontendRegistry::frontends();
    for (const auto& frontend : frontends) {
        const auto title = frontend.id == activeInterface ? frontend.displayName
                                                          : tr("%1 (requires restart)").arg(frontend.displayName);
        auto* action = m_interfaceMenu->addAction(title);
        action->setObjectName(QStringLiteral("actionInterface_%1").arg(frontend.id));
        action->setCheckable(true);
        action->setData(frontend.id);
        if (config()->isManaged(Config::GUI_Interface)) {
            action->setEnabled(false);
        }
        m_interfaceActions->addAction(action);
        connect(action, &QAction::triggered, this, [this, id = frontend.id] { switchInterface(id); });
    }

    m_viewMenu = m_appMenu->addMenu(tr("View"));
    m_viewMenu->setObjectName(QStringLiteral("viewMenu"));

    m_alwaysOnTopAction = m_viewMenu->addAction(tr("Always on Top"));
    m_alwaysOnTopAction->setObjectName(QStringLiteral("actionAlwaysOnTop"));
    m_alwaysOnTopAction->setCheckable(true);
    connect(m_alwaysOnTopAction, &QAction::toggled, this, &ModernWindow::setAlwaysOnTop);

    m_allowScreenCaptureAction = m_viewMenu->addAction(tr("Allow Screen Capture"));
    m_allowScreenCaptureAction->setObjectName(QStringLiteral("actionAllowScreenCapture"));
    m_allowScreenCaptureAction->setCheckable(true);
    m_allowScreenCaptureAction->setChecked(m_allowScreenCapture);
    m_allowScreenCaptureAction->setVisible(osUtils->canPreventScreenCapture());
    connect(m_allowScreenCaptureAction, &QAction::toggled, this, &ModernWindow::setAllowScreenCapture);

    m_compactModeAction = m_viewMenu->addAction(tr("Compact Mode"));
    m_compactModeAction->setObjectName(QStringLiteral("actionCompactMode"));
    m_compactModeAction->setCheckable(true);
    connect(m_compactModeAction, &QAction::toggled, this, &ModernWindow::setCompactMode);

#ifdef KPXC_FEATURE_SSHAGENT
    m_clearSshAgentSeparator = m_appMenu->addSeparator();
    m_clearSshAgentSeparator->setVisible(sshAgent()->isEnabled());
    m_clearSshAgentAction = m_appMenu->addAction(tr("Unload SSH Keys from Agent"), this, &ModernWindow::clearSshAgent);
    m_clearSshAgentAction->setObjectName(QStringLiteral("actionClearSSHAgent"));
    m_clearSshAgentAction->setVisible(sshAgent()->isEnabled());
    m_clearSshAgentAction->setEnabled(sshAgent()->isEnabled());
#endif

    m_appMenu->addSeparator();
#ifdef KPXC_FEATURE_UPDATES
    m_checkUpdatesAction = m_appMenu->addAction(tr("Updates && Previews…"), this, &ModernWindow::checkForUpdates);
    m_checkUpdatesAction->setObjectName(QStringLiteral("actionCheckForUpdates"));
#endif
    m_aboutAction = m_appMenu->addAction(tr("About KeePassWM…"), this, &ModernWindow::openAboutDialog);
    m_aboutAction->setObjectName(QStringLiteral("actionAbout"));

    m_appMenu->addSeparator();
    m_quitAction = m_appMenu->addAction(tr("Quit"), this, &ModernWindow::quitApplication);
    m_quitAction->setObjectName(QStringLiteral("actionQuit"));
    m_quitAction->setShortcut(QKeySequence::Quit);
    m_quitAction->setShortcutContext(Qt::WindowShortcut);
    addAction(m_quitAction);

    ModernTheme::configureMenu(m_appMenu);
}

void ModernWindow::setNewEntrySplitEnabled(bool enabled)
{
    if (m_newEntrySplitGroup) {
        m_newEntrySplitGroup->setEnabled(enabled);
    }
    if (m_newEntryButton) {
        m_newEntryButton->setEnabled(enabled);
    }
    if (m_newTemplateButton) {
        m_newTemplateButton->setEnabled(enabled);
    }
}

void ModernWindow::updateFixedButtonMetrics()
{
    if (m_syncButton) {
        const QString sampleNow = QCoreApplication::translate("RemoteSyncState", "Now");
        const QString sampleMins = QCoreApplication::translate("RemoteSyncState", "%1m").arg(59);
        const QString sampleHours = QCoreApplication::translate("RemoteSyncState", "%1h").arg(23);
        const QString sampleDays = QCoreApplication::translate("RemoteSyncState", "%1d").arg(6);
        const QString sampleDateDec = QLocale().toString(QDate(2099, 12, 26), QStringLiteral("d MMM"));
        const QString sampleDateSep = QLocale().toString(QDate(2099, 9, 28), QStringLiteral("d MMM"));
        const QStringList syncCandidates = {
            tr("Sync"),
            QStringLiteral("--"),
            QStringLiteral("…"),
            sampleNow,
            sampleMins,
            sampleHours,
            sampleDays,
            sampleDateDec,
            sampleDateSep,
        };
        ModernTheme::lockButtonWidthForLabels(m_syncButton, syncCandidates, true, nullptr, 4);
    }

    if (m_unlockButton) {
        ModernTheme::lockButtonWidthForLabels(m_unlockButton, {tr("Unlock"), tr("Unlocking…")});
    }

    int topBarHeight = 0;
    for (auto* btn : {m_vaultMenuButton, m_syncButton, m_generatorButton, m_appMenuButton}) {
        if (btn) {
            btn->ensurePolished();
            topBarHeight = std::max(topBarHeight, btn->sizeHint().height());
        }
    }
    if (topBarHeight > 0) {
        for (auto* btn : {m_vaultMenuButton, m_syncButton, m_generatorButton, m_appMenuButton}) {
            if (btn) {
                btn->setFixedHeight(topBarHeight);
            }
        }
    }

    if (m_newEntryButton && m_newTemplateButton) {
        m_newEntryButton->ensurePolished();
        m_newTemplateButton->ensurePolished();
        const int innerSplitHeight =
            std::max(m_newEntryButton->sizeHint().height(), m_newTemplateButton->sizeHint().height());
        if (innerSplitHeight > 0) {
            m_newEntryButton->setFixedHeight(innerSplitHeight);
            m_newTemplateButton->setFixedHeight(innerSplitHeight);
            if (m_newEntrySplitGroup) {
                // Account for the 1px top and 1px bottom border owned by m_newEntrySplitGroup.
                m_newEntrySplitGroup->setFixedHeight(innerSplitHeight + 2);
            }
        }
    }
}

void ModernWindow::setSyncButtonText(const QString& text)
{
    if (!m_syncButton) {
        return;
    }
    const QFontMetrics fm(m_syncButton->font());
    const int iconAllowance = m_syncButton->icon().isNull() ? 0 : (m_syncButton->iconSize().width() + 4);
    const int targetWidth = m_syncButton->minimumWidth() > 0 ? m_syncButton->minimumWidth() : m_syncButton->width();
    const int availableTextWidth = std::max(24, targetWidth - iconAllowance - 34);
    const QString displayText = (fm.horizontalAdvance(text) > availableTextWidth)
                                    ? fm.elidedText(text, Qt::ElideRight, availableTextWidth)
                                    : text;
    if (m_syncButton->text() != displayText) {
        m_syncButton->setText(displayText);
    }
}

void ModernWindow::applyThemeStyles()
{
    const auto stylesheet = ModernTheme::buildStylesheet(ModernTheme::colors(palette()));
    if (stylesheet != m_lastAppliedStylesheet) {
        m_lastAppliedStylesheet = stylesheet;
        if (m_body) {
            m_body->setStyleSheet(stylesheet);
        }
        m_resolvedIconCache.clear();
        updateActionIcons();
    }
    updateFixedButtonMetrics();
    if (m_generatorDialog && m_generatorDialog->styleSheet() != stylesheet) {
        m_generatorDialog->setStyleSheet(stylesheet);
    }
    if (m_totpQrDialog && m_totpQrDialog->styleSheet() != stylesheet) {
        m_totpQrDialog->setStyleSheet(stylesheet);
    }
    if (m_syncMenu && m_syncMenu->styleSheet() != stylesheet) {
        m_syncMenu->setStyleSheet(stylesheet);
    }
    if (m_trayMenu && m_trayMenu->styleSheet() != stylesheet) {
        m_trayMenu->setStyleSheet(stylesheet);
    }
    if (m_searchHelpPopup && m_searchHelpPopup->styleSheet() != stylesheet) {
        m_searchHelpPopup->setStyleSheet(stylesheet);
    }
    if (m_clipboardCountdownWidget && m_clipboardCountdownWidget->styleSheet() != stylesheet) {
        m_clipboardCountdownWidget->setStyleSheet(stylesheet);
    }
    if (m_syncBanner) {
        if (auto* shadow = qobject_cast<QGraphicsDropShadowEffect*>(m_syncBanner->graphicsEffect())) {
            const bool dark = ModernTheme::colors(palette()).dark;
            shadow->setColor(QColor(0, 0, 0, dark ? 130 : 55));
        }
        if (m_syncBanner->isVisible()) {
            repositionSyncBanner();
        }
    }
#ifdef KPXC_FEATURE_UPDATES
    if (m_updateBanner) {
        if (auto* shadow = qobject_cast<QGraphicsDropShadowEffect*>(m_updateBanner->graphicsEffect())) {
            const bool dark = ModernTheme::colors(palette()).dark;
            shadow->setColor(QColor(0, 0, 0, dark ? 130 : 55));
        }
        if (m_updateBanner->isVisible()) {
            repositionUpdateBanner();
        }
    }
#endif
}

void ModernWindow::applySettingsChanges()
{
    if (m_inactivityTimer) {
        if (config()->get(Config::Security_LockDatabaseIdle).toBool()) {
            m_inactivityTimer->activate(config()->get(Config::Security_LockDatabaseIdleSeconds).toInt() * 1000);
        } else {
            m_inactivityTimer->deactivate();
        }
    }
    registerGlobalAutoTypeShortcut();
    kpxcApp->applyFontSize();
    setCompactMode(config()->get(Config::GUI_CompactMode).toBool());
    updateThemeMenu();
    applyThemeStyles();
    updateSaveAction();
    refreshRecentDatabases();
    updateTrayIcon();
    if (m_session.isUnlocked() && !m_editor) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        refreshGroups();
        updateEntries(m_currentEntryId);
    }
}

void ModernWindow::registerGlobalAutoTypeShortcut()
{
    if (!autoType()->isAvailable()) {
        return;
    }
    const auto key = static_cast<Qt::Key>(config()->get(Config::GlobalAutoTypeKey).toInt());
    const auto modifiers = static_cast<Qt::KeyboardModifiers>(config()->get(Config::GlobalAutoTypeModifiers).toInt());
    if (key > 0 && modifiers > 0) {
        autoType()->registerGlobalShortcut(key, modifiers);
    } else {
        autoType()->unregisterGlobalShortcut();
    }
}

void ModernWindow::performGlobalAutoType(const QString& search)
{
    if (!autoType()->isAvailable() || m_session.isBusy() || m_unlocking) {
        return;
    }
    if (m_session.isUnlocked()) {
        if (auto db = m_session.legacyDatabase()) {
            autoType()->performGlobalAutoType({db}, search);
        }
        return;
    }
    if (!m_path.isEmpty()) {
        m_pendingGlobalAutoType = true;
        m_pendingGlobalAutoTypeSearch = search;
        setUnlockStatus(tr("Unlock database to perform Auto-Type…"), false);
        showQuickUnlockDialog(tr("Unlock database to perform Auto-Type"));
    } else {
        bringToFront();
        setUnlockStatus(tr("Open a database to perform Auto-Type…"), false);
    }
}

void ModernWindow::showQuickUnlockDialog(const QString& subtitle)
{
    if (m_quickUnlockDialog) {
        m_quickUnlockDialog->show();
        m_quickUnlockDialog->raise();
        m_quickUnlockDialog->activateWindow();
        m_quickUnlockDialog->focusPasswordInput(true);
        return;
    }

    YubiKey::KeyMap keys;
    if (m_hardwareKeyCombo) {
        for (int i = 0; i < m_hardwareKeyCombo->count(); ++i) {
            const auto data = m_hardwareKeyCombo->itemData(i);
            if (data.canConvert<YubiKeySlot>()) {
                keys.insert(data.value<YubiKeySlot>(), m_hardwareKeyCombo->itemText(i));
            }
        }
    }
    const bool useHardwareKey = m_useHardwareKey && m_useHardwareKey->isChecked();
    std::optional<YubiKeySlot> selectedSlot;
    if (useHardwareKey) {
        if (m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
            selectedSlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
        } else {
            selectedSlot = desiredHardwareKeySlot();
        }
    } else if (keys.isEmpty()) {
        selectedSlot = desiredHardwareKeySlot();
    }

    auto* dlg = new QuickUnlockDialog(m_allowScreenCapture);
    m_quickUnlockDialog = dlg;
    dlg->configure(m_path, subtitle, m_keyFile ? m_keyFile->text() : QString(), keys, selectedSlot, useHardwareKey);

    connect(dlg,
            &QuickUnlockDialog::unlockRequested,
            this,
            [this](const QString& password, const QString& keyFile, const QSharedPointer<ChallengeResponseKey>& crKey) {
                unlockWithCredentials(password, keyFile, crKey, true);
            });
    connect(dlg, &QuickUnlockDialog::refreshHardwareKeysRequested, this, &ModernWindow::pollHardwareKeys);
    connect(dlg, &QuickUnlockDialog::openMainWindowRequested, this, [this] {
        bringToFront();
        closeQuickUnlockDialog();
        setUnlockStatus(tr("Unlock database to perform Auto-Type…"), false);
        if (m_password) {
            m_password->setFocus();
            m_password->selectAll();
        }
    });
    connect(dlg, &QDialog::rejected, this, [this] {
        if (!m_session.isUnlocked()) {
            cancelPendingGlobalAutoType();
        }
    });

#ifdef Q_OS_MACOS
    autoType()->raiseWindow();
    Tools::wait(50);
#endif
    dlg->show();
    dlg->raise();
    dlg->activateWindow();
    dlg->focusPasswordInput(false);

    if (keys.isEmpty() && !m_pollingHardwareKeys) {
        pollHardwareKeys();
    }
}

void ModernWindow::closeQuickUnlockDialog()
{
    if (!m_quickUnlockDialog) {
        return;
    }
    auto* dlg = m_quickUnlockDialog.data();
    m_quickUnlockDialog.clear();
    dlg->disconnect(this);
    dlg->clearSensitiveInputs();
    if (!dlg->close()) {
        dlg->deleteLater();
    }
}

void ModernWindow::cancelPendingGlobalAutoType()
{
    const bool hadPending = std::exchange(m_pendingGlobalAutoType, false);
    m_pendingGlobalAutoTypeSearch.clear();
    m_relockAfterAutoType = false;
    if (hadPending && m_status && !m_session.isUnlocked() && !m_unlocking && !m_pendingBrowserUnlock) {
        setUnlockStatus({}, false);
    }
}

void ModernWindow::performEntryAutoType(const QUuid& id, const QString& sequence)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || m_editor || id.isNull() || !autoType()->isAvailable()) {
        return;
    }
    auto* entry = m_session.legacyEntry(id);
    if (!entry || !entry->autoTypeEnabled() || !entry->groupAutoTypeEnabled()) {
        return;
    }

    const bool shouldAsk = config()->get(Config::Security_AutoTypeAsk).toBool();
    const bool skipMainWindowConfirmation = config()->get(Config::Security_AutoTypeSkipMainWindowConfirmation).toBool();
    if (shouldAsk && !skipMainWindowConfirmation) {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        if (MessageBox::question(
                this, tr("Confirm Auto-Type"), tr("Perform Auto-Type into the previously active window?"))
            != MessageBox::Yes) {
            return;
        }
    }

    if (sequence.isEmpty()) {
        autoType()->performAutoType(entry);
    } else {
        autoType()->performAutoTypeWithSequence(entry, sequence);
    }
}

void ModernWindow::populateAutoTypeMenu(QMenu* menu, const QUuid& id, const VaultSession::EntryDetails& details)
{
    if (!menu) {
        return;
    }
    const bool entryEnabled = details.autoTypeEnabled && details.groupAutoTypeEnabled;
    const auto autoTypeIcon = icons()->icon(QStringLiteral("auto-type"));

    const auto seqText = details.effectiveAutoTypeSequence.isEmpty()
                             ? tr("Default sequence")
                             : tr("Default (%1)").arg(details.effectiveAutoTypeSequence);
    auto* defaultAction = menu->addAction(autoTypeIcon, ModernTheme::plainActionText(seqText));
    defaultAction->setObjectName(QStringLiteral("actionAutoTypeDefault"));
    defaultAction->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_V));
    defaultAction->setShortcutContext(Qt::WidgetShortcut);
    defaultAction->setEnabled(entryEnabled);
    connect(defaultAction, &QAction::triggered, this, [this, id] { performEntryAutoType(id); });

    menu->addSeparator();

    const bool hasUser = fieldHasValue(details, EntryAttributes::UserNameKey);
    auto* userAction = menu->addAction(autoTypeIcon, tr("Username"));
    userAction->setObjectName(QStringLiteral("actionAutoTypeUsername"));
    userAction->setEnabled(entryEnabled && hasUser);
    connect(
        userAction, &QAction::triggered, this, [this, id] { performEntryAutoType(id, QStringLiteral("{USERNAME}")); });

    auto* userEnterAction = menu->addAction(autoTypeIcon, tr("Username + Enter"));
    userEnterAction->setObjectName(QStringLiteral("actionAutoTypeUsernameEnter"));
    userEnterAction->setEnabled(entryEnabled && hasUser);
    connect(userEnterAction, &QAction::triggered, this, [this, id] {
        performEntryAutoType(id, QStringLiteral("{USERNAME}{ENTER}"));
    });

    const bool hasPass = fieldHasValue(details, EntryAttributes::PasswordKey);
    auto* passAction = menu->addAction(autoTypeIcon, tr("Password"));
    passAction->setObjectName(QStringLiteral("actionAutoTypePassword"));
    passAction->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_V));
    passAction->setShortcutContext(Qt::WidgetShortcut);
    passAction->setEnabled(entryEnabled && hasPass);
    connect(
        passAction, &QAction::triggered, this, [this, id] { performEntryAutoType(id, QStringLiteral("{PASSWORD}")); });

    auto* passEnterAction = menu->addAction(autoTypeIcon, tr("Password + Enter"));
    passEnterAction->setObjectName(QStringLiteral("actionAutoTypePasswordEnter"));
    passEnterAction->setEnabled(entryEnabled && hasPass);
    connect(passEnterAction, &QAction::triggered, this, [this, id] {
        performEntryAutoType(id, QStringLiteral("{PASSWORD}{ENTER}"));
    });

    if (details.totp.valid) {
        auto* totpAction = menu->addAction(autoTypeIcon, tr("One-time password (TOTP)"));
        totpAction->setObjectName(QStringLiteral("actionAutoTypeTotp"));
        totpAction->setEnabled(entryEnabled);
        connect(
            totpAction, &QAction::triggered, this, [this, id] { performEntryAutoType(id, QStringLiteral("{TOTP}")); });
    }

    const bool hasUrl = fieldHasValue(details, EntryAttributes::URLKey);
    auto* urlAction = menu->addAction(autoTypeIcon, tr("URL"));
    urlAction->setObjectName(QStringLiteral("actionAutoTypeUrl"));
    urlAction->setEnabled(entryEnabled && hasUrl);
    connect(urlAction, &QAction::triggered, this, [this, id] { performEntryAutoType(id, QStringLiteral("{URL}")); });

    auto* urlEnterAction = menu->addAction(autoTypeIcon, tr("URL + Enter"));
    urlEnterAction->setObjectName(QStringLiteral("actionAutoTypeUrlEnter"));
    urlEnterAction->setEnabled(entryEnabled && hasUrl);
    connect(urlEnterAction, &QAction::triggered, this, [this, id] {
        performEntryAutoType(id, QStringLiteral("{URL}{ENTER}"));
    });
}

void ModernWindow::connectDatabaseSignals(const QSharedPointer<Database>& db)
{
    syncKeeShareDatabase(db);
#ifdef KPXC_FEATURE_FDOSECRETS
    syncFdoSecretsBridge();
#endif
    if (m_connectedDatabase == db.data()) {
        return;
    }
    if (m_connectedDatabase) {
        disconnect(m_connectedDatabase, nullptr, this, nullptr);
    }
    m_connectedDatabase = db.data();
    if (m_connectedDatabase) {
        connect(m_connectedDatabase, &Database::modified, this, &ModernWindow::updateSaveAction);
        connect(m_connectedDatabase, &Database::databaseSaved, this, [this] {
            if (!m_syncing) {
                refreshCurrentDbFileHash();
                updateSyncUi();
                scheduleAutoSyncAfterChange();
            }
        });
        connect(m_connectedDatabase, &Database::databaseFileChanged, this, &ModernWindow::handleDatabaseFileChanged);
    }
}

void ModernWindow::syncKeeShareDatabase(const QSharedPointer<Database>& db)
{
    if (m_keeShareDatabase == db) {
        return;
    }
    const auto oldDb = m_keeShareDatabase;
    m_keeShareDatabase = db;
    KeeShare::instance()->connectDatabase(m_keeShareDatabase, oldDb);
}

void ModernWindow::scheduleExternalMutationRefresh()
{
    if (!m_suppressExternalRefresh && m_session.isUnlocked()) {
        m_externalMutationTimer.start();
    }
}

void ModernWindow::handleExternalDatabaseMutation()
{
    if (m_autoSyncing && m_session.isUnlocked()) {
        // The user did not start this sync, so it must not swallow the change
        m_externalMutationTimer.start();
        return;
    }
    if (!m_session.isUnlocked() || m_session.isBusy() || m_editor || m_confirming || m_syncing) {
        return;
    }
    m_customIconCache.clear();
    m_resolvedIconCache.clear();
    m_session.invalidateSnapshot();
    refreshGroups(m_currentGroupId);
    updateEntries(m_currentEntryId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool() && m_session.hasChanges()
        && !m_session.filePath().isEmpty()) {
        QScopedValueRollback<bool> suppress(m_suppressExternalRefresh, true);
        save();
    }
}

#ifdef KPXC_FEATURE_BROWSER
void ModernWindow::performBrowserUnlock()
{
    if (m_session.isUnlocked()) {
        return;
    }
    if (m_unlocking) {
        m_pendingBrowserUnlock = true;
        return;
    }
    if (m_session.isBusy() || m_path.isEmpty()) {
        if (m_frontendHost) {
            m_frontendHost->emitDatabaseUnlockFinished(false);
        }
        return;
    }
    m_pendingBrowserUnlock = true;
    bringToFront();
    setUnlockStatus(tr("Unlock database for browser extension…"), false);
    if (m_password) {
        m_password->setFocus();
        m_password->selectAll();
    }
}

void ModernWindow::cancelPendingBrowserUnlock()
{
    if (!std::exchange(m_pendingBrowserUnlock, false)) {
        return;
    }
    if (m_status && !m_session.isUnlocked() && !m_unlocking) {
        setUnlockStatus({}, false);
    }
    if (m_frontendHost) {
        m_frontendHost->emitDatabaseUnlockFinished(false);
    }
}

void ModernWindow::performBrowserOpenEntry(const QUuid& entryUuid)
{
    bringToFront();
    if (!m_session.isUnlocked() || m_session.isBusy() || entryUuid.isNull() || m_editor) {
        return;
    }

    if (m_search && !m_search->text().isEmpty()) {
        const QSignalBlocker block(m_search);
        m_search->clear();
    }

    selectSidebarItem(VaultSession::SmartFilter::AllItems);
    updateEntries(entryUuid, true, false);
}
#endif

void ModernWindow::handleDatabaseFileChanged(bool triggeredBySave)
{
    if (m_autoSyncing && m_session.isUnlocked()) {
        // Handled when the automatic sync is done
        m_pendingReload = true;
        m_pendingReloadTriggeredBySave = m_pendingReloadTriggeredBySave || triggeredBySave;
        return;
    }
    if (!m_session.isUnlocked() || m_session.isBusy() || m_reloading || m_syncing || m_confirming) {
        return;
    }
    if (m_editor) {
        m_pendingReload = true;
        m_pendingReloadTriggeredBySave = m_pendingReloadTriggeredBySave || triggeredBySave;
        return;
    }
    auto db = m_session.legacyDatabase();
    if (!db || db->filePath().isEmpty()) {
        return;
    }

    bool shouldSaveAfter = false;
    bool overwroteDisk = false;
    {
        QScopedValueRollback<bool> reloading(m_reloading, true);

        const auto escapedFileName = QFileInfo(m_path).fileName().toHtmlEscaped();
        if (!triggeredBySave && !config()->get(Config::AutoReloadOnChange).toBool()) {
            QScopedValueRollback<bool> confirming(m_confirming, true);
            const auto choice =
                MessageBox::question(this,
                                     tr("File has changed"),
                                     QStringLiteral("%1.\n%2").arg(
                                         tr("The database file \"%1\" was modified externally").arg(escapedFileName),
                                         tr("Do you want to load the changes?")),
                                     MessageBox::Yes | MessageBox::No,
                                     MessageBox::Yes);
            if (!m_session.isUnlocked()) {
                return;
            }
            if (choice == MessageBox::No) {
                db->markAsModified();
                updateSaveAction();
                return;
            }
        }

        bool mergeLocalChanges = false;
        bool skipReload = false;
        if (triggeredBySave || m_session.hasChanges() || db->hasNonDataChanges()) {
            QScopedValueRollback<bool> confirming(m_confirming, true);
            auto message = tr("The database file \"%1\" was modified externally.<br>"
                              "How would you like to proceed?<br><br>"
                              "Merge all changes<br>"
                              "Ignore the changes on disk until save<br>"
                              "Discard unsaved changes")
                               .arg(escapedFileName);
            auto buttons = MessageBox::Merge | MessageBox::Discard | MessageBox::Ignore | MessageBox::Cancel;
            if (triggeredBySave) {
                message = tr("The database file \"%1\" was modified externally.<br>"
                             "How would you like to proceed?<br><br>"
                             "Merge all changes then save<br>"
                             "Overwrite the changes on disk<br>"
                             "Discard unsaved changes")
                              .arg(escapedFileName);
                buttons = MessageBox::Merge | MessageBox::Discard | MessageBox::Overwrite | MessageBox::Cancel;
            }

            const auto choice = MessageBox::question(this, tr("Reload database"), message, buttons, MessageBox::Merge);
            if (!m_session.isUnlocked()) {
                return;
            }
            if (choice == MessageBox::Cancel) {
                db->markAsModified();
                updateSaveAction();
                statusBar()->showMessage(tr("Reload canceled."), 4000);
                return;
            }
            if (choice == MessageBox::Ignore || choice == MessageBox::Overwrite) {
                db->setIgnoreFileChangesUntilSaved(true);
                skipReload = true;
                shouldSaveAfter = triggeredBySave;
                overwroteDisk = (choice == MessageBox::Overwrite);
            } else {
                mergeLocalChanges = (choice == MessageBox::Merge);
            }
        }

        if (!skipReload) {
            QString error;
            const auto status = m_session.reload(mergeLocalChanges, &error);
            if (status == VaultSession::ReloadStatus::Unchanged) {
                return;
            }
            if (status == VaultSession::ReloadStatus::Error) {
                updateSaveAction();
                statusBar()->showMessage(tr("Could not reload database: %1").arg(error), 6000);
                return;
            }
            const bool closedDialogs = closeStaleDatabaseDialogs();

            const auto prevGroup = m_currentGroupId;
            const auto prevEntry = m_currentEntryId;
            ++m_healthScanGeneration;
            m_healthScanActive = false;
            ++m_fileHashGeneration;
            cancelPendingEntryUpdates();
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            connectDatabaseSignals(m_session.legacyDatabase());
#ifdef KPXC_FEATURE_SSHAGENT
            if (auto newDb = m_session.legacyDatabase()) {
                sshAgent()->databaseUnlocked(newDb);
            }
#endif
            if (m_frontendHost) {
                m_frontendHost->emitActiveDatabaseChanged();
            }
            refreshGroups(prevGroup);
            updateEntries(prevEntry);
            updateSaveAction();
            refreshRemoteSyncContext();
            statusBar()->showMessage(closedDialogs
                                         ? tr("Database reloaded from disk. Open database dialogs were closed.")
                                         : tr("Database reloaded from disk."),
                                     closedDialogs ? 8000 : 4000);
            shouldSaveAfter = triggeredBySave;
        }
    }

    if (shouldSaveAfter) {
        if (save() && !m_session.hasChanges() && overwroteDisk) {
            statusBar()->showMessage(tr("Database file overwritten."), 4000);
        }
    }
}

bool ModernWindow::isTrayIconEnabled() const
{
    return m_trayIcon && m_trayIcon->isVisible();
}

void ModernWindow::updateTrayIcon()
{
    if (config()->get(Config::GUI_ShowTrayIcon).toBool()) {
        if (!m_trayIcon) {
            m_trayIcon = new QSystemTrayIcon(this);
            m_trayMenu = new QMenu(this);
            ModernTheme::configureMenu(m_trayMenu);
            m_trayMenu->setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

            auto* toggleAction = m_trayMenu->addAction(icons()->icon(QStringLiteral("keepassxc-monochrome-dark")),
                                                       tr("Toggle window"),
                                                       this,
                                                       &ModernWindow::toggleWindow);
            toggleAction->setObjectName(QStringLiteral("actionTrayToggle"));

            m_trayLockAction = m_trayMenu->addAction(tr("Lock Database"), this, &ModernWindow::lock);
            m_trayLockAction->setObjectName(QStringLiteral("actionTrayLock"));
            m_trayMenu->addSeparator();
#ifdef Q_OS_MACOS
            m_trayMenu->addAction(tr("Quit KeePassWM"), this, &ModernWindow::quitApplication);
#else
            m_trayMenu->addAction(m_quitAction);
#endif
            m_trayIcon->setContextMenu(m_trayMenu);
            connect(m_trayIcon, &QSystemTrayIcon::activated, this, &ModernWindow::trayIconTriggered);
        }

        const bool unlocked = m_session.isUnlocked();
        m_trayIcon->setIcon(icons()->trayIcon(unlocked));
        m_trayIcon->setToolTip(
            windowTitle().replace(QStringLiteral("[*]"), isWindowModified() ? QStringLiteral("*") : QString()));
        if (m_trayLockAction) {
            m_trayLockAction->setEnabled(unlocked);
        }
        m_trayIcon->show();

        if (isTrayIconEnabled() && QSystemTrayIcon::isSystemTrayAvailable()) {
            m_trayIconAttempts = 0;
        } else if (m_trayIconAttempts < 5) {
            ++m_trayIconAttempts;
            QTimer::singleShot(5000, this, &ModernWindow::updateTrayIcon);
        }
    } else {
        m_trayIconAttempts = 0;
        if (m_trayIcon) {
            m_trayIcon->hide();
            delete m_trayIcon;
        }
        if (m_trayMenu) {
            delete m_trayMenu;
            m_trayLockAction = nullptr;
        }
    }

    if (isTrayIconEnabled()) {
        if (QApplication::quitOnLastWindowClosed()) {
            m_managedQuitOnLastWindowClosed = true;
            QApplication::setQuitOnLastWindowClosed(false);
        }
    } else if (m_managedQuitOnLastWindowClosed) {
        m_managedQuitOnLastWindowClosed = false;
        QApplication::setQuitOnLastWindowClosed(true);
    }
}

void ModernWindow::toggleWindow()
{
    if (isVisible() && !isMinimized()) {
        hideWindow();
    } else {
        bringToFront();
    }
}

void ModernWindow::quitApplication()
{
    m_explicitQuit = true;
    close();
}

void ModernWindow::trayIconTriggered(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
#ifndef Q_OS_MACOS
    case QSystemTrayIcon::Trigger:
#endif
    case QSystemTrayIcon::MiddleClick:
        toggleWindow();
        break;
    default:
        break;
    }
}

void ModernWindow::minimizeOrHide()
{
    if (config()->get(Config::GUI_MinimizeToTray).toBool()) {
        hideWindow();
    } else {
        showMinimized();
    }
}

void ModernWindow::hideWindow()
{
    if (isTrayIconEnabled()) {
        if (QGuiApplication::platformName() != QLatin1String("xcb")
            && QGuiApplication::platformName() != QLatin1String("cocoa")) {
            setWindowState(windowState() | Qt::WindowMinimized);
        }
        m_minimizedToSystemTray = true;
        hide();
    } else {
        showMinimized();
    }

#ifdef KPXC_FEATURE_BROWSER
    if (!m_session.isUnlocked()) {
        cancelPendingBrowserUnlock();
    }
#endif

    if (config()->get(Config::Security_LockDatabaseMinimize).toBool() && m_session.isUnlocked()) {
        lockOrDeferForAutoType();
    }
}

#ifdef KPXC_FEATURE_SSHAGENT
void ModernWindow::clearSshAgent()
{
    if (!sshAgent()->isEnabled()) {
        return;
    }
    if (sshAgent()->clearAllAgentIdentities()) {
        statusBar()->showMessage(tr("Cleared all keys from SSH Agent."), 4000);
    } else {
        statusBar()->showMessage(sshAgent()->errorString(), 6000);
    }
}

void ModernWindow::addEntryToSshAgent(const QUuid& id)
{
    if (!sshAgent()->isEnabled() || !m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto* rawEntry = m_session.legacyEntry(id);
    const auto db = m_session.legacyDatabase();
    if (!rawEntry || !db) {
        return;
    }
    KeeAgentSettings settings;
    if (!settings.fromEntry(rawEntry) || !settings.keyConfigured()) {
        statusBar()->showMessage(tr("This entry has no SSH key configured."), 4000);
        return;
    }
    OpenSSHKey key;
    const auto keyGuard = qScopeGuard([&key] { key.clearPrivate(); });
    if (settings.toOpenSSHKey(rawEntry, key, true)) {
        if (sshAgent()->addIdentity(key, settings, db->uuid())) {
            statusBar()->showMessage(tr("Added SSH key to agent."), 3000);
            if (!m_editor && m_currentEntryId == id) {
                updateDetail();
            }
        } else {
            statusBar()->showMessage(sshAgent()->errorString(), 6000);
        }
    } else {
        statusBar()->showMessage(settings.errorString(), 6000);
    }
}

void ModernWindow::removeEntryFromSshAgent(const QUuid& id)
{
    if (!sshAgent()->isEnabled() || !m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto* rawEntry = m_session.legacyEntry(id);
    if (!rawEntry || !rawEntry->database()) {
        return;
    }
    KeeAgentSettings settings;
    if (!settings.fromEntry(rawEntry) || !settings.keyConfigured()) {
        statusBar()->showMessage(tr("This entry has no SSH key configured."), 4000);
        return;
    }
    OpenSSHKey key;
    const auto keyGuard = qScopeGuard([&key] { key.clearPrivate(); });
    if (settings.toOpenSSHKey(rawEntry, key, false)) {
        if (sshAgent()->removeIdentity(key)) {
            statusBar()->showMessage(tr("Removed SSH key from agent."), 3000);
            if (!m_editor && m_currentEntryId == id) {
                updateDetail();
            }
        } else {
            statusBar()->showMessage(sshAgent()->errorString(), 6000);
        }
    } else {
        statusBar()->showMessage(settings.errorString(), 6000);
    }
}
#endif

void ModernWindow::updateThemeMenu()
{
    if (m_themeActions) {
        const QSignalBlocker blocker(m_themeActions);
        const auto current = config()->get(Config::GUI_ApplicationTheme).toString();
        for (auto* action : m_themeActions->actions()) {
            const QSignalBlocker actionBlocker(action);
            action->setChecked(action->data().toString() == current);
        }
    }
    if (m_interfaceActions) {
        const QSignalBlocker blocker(m_interfaceActions);
        const auto active = kpxcApp ? kpxcApp->activeGuiInterface() : QStringLiteral("modern");
        const auto configured = config()->get(Config::GUI_Interface).toString().trimmed().toLower();
        const auto selected = GuiFrontendRegistry::isOverriddenByEnv() ? active : configured;
        for (auto* action : m_interfaceActions->actions()) {
            const QSignalBlocker actionBlocker(action);
            action->setChecked(action->data().toString() == selected);
        }
    }
    if (m_alwaysOnTopAction) {
        const QSignalBlocker blocker(m_alwaysOnTopAction);
        m_alwaysOnTopAction->setChecked(config()->get(Config::GUI_AlwaysOnTop).toBool());
    }
    if (m_allowScreenCaptureAction) {
        const QSignalBlocker blocker(m_allowScreenCaptureAction);
        m_allowScreenCaptureAction->setChecked(m_allowScreenCapture);
        m_allowScreenCaptureAction->setVisible(osUtils->canPreventScreenCapture());
    }
    if (m_compactModeAction) {
        const QSignalBlocker blocker(m_compactModeAction);
        m_compactModeAction->setChecked(config()->get(Config::GUI_CompactMode).toBool());
    }
}

void ModernWindow::updateActionIcons()
{
    const auto colors = ModernTheme::colors(palette());
    const bool isDark = colors.dark;
    if (m_vaultMenuButton) {
        m_vaultMenuButton->setIcon(QIcon(isDark ? QStringLiteral(":/modern/icons/vault-dark.svg")
                                                : QStringLiteral(":/modern/icons/vault-light.svg")));
    }
    if (m_syncButton) {
        m_syncButton->setIcon(ModernTheme::syncStatusIcon(m_syncButton->property("syncState").toString(), colors));
    }
    if (m_generatorButton) {
        m_generatorButton->setIcon(icons()->icon(QStringLiteral("password-generator")));
    }
    if (m_appMenuButton) {
        m_appMenuButton->setIcon(icons()->icon(QStringLiteral("configure")));
    }
    if (m_openButton) {
        m_openButton->setIcon(icons()->icon(QStringLiteral("document-open")));
    }
    if (m_newDatabaseButton) {
        m_newDatabaseButton->setIcon(icons()->icon(QStringLiteral("group-new")));
    }
    if (m_searchAction) {
        m_searchAction->setIcon(icons()->icon(QStringLiteral("system-search")));
    }
    if (m_openAction) {
        m_openAction->setIcon(icons()->icon(QStringLiteral("document-open")));
    }
    if (m_recentMenu) {
        m_recentMenu->setIcon(icons()->icon(QStringLiteral("document-open-recent")));
    }
    if (m_newDatabaseAction) {
        m_newDatabaseAction->setIcon(icons()->icon(QStringLiteral("group-new")));
    }
    if (m_saveAction) {
        m_saveAction->setIcon(icons()->icon(QStringLiteral("document-save")));
    }
    if (m_saveAsAction) {
        m_saveAsAction->setIcon(icons()->icon(QStringLiteral("document-save-as")));
    }
    if (m_saveBackupAction) {
        m_saveBackupAction->setIcon(icons()->icon(QStringLiteral("document-save-copy")));
    }
    if (m_lockAction) {
        m_lockAction->setIcon(icons()->icon(QStringLiteral("database-lock")));
    }
    if (m_importMenu) {
        m_importMenu->setIcon(icons()->icon(QStringLiteral("document-import")));
    }
    if (m_importAction) {
        m_importAction->setIcon(icons()->icon(QStringLiteral("document-import")));
    }
#ifdef KPXC_FEATURE_BROWSER
    if (m_importPasskeyAction) {
        m_importPasskeyAction->setIcon(icons()->icon(QStringLiteral("passkey")));
    }
#endif
    if (m_mergeAction) {
        m_mergeAction->setIcon(icons()->icon(QStringLiteral("database-merge")));
    }
    if (m_exportMenu) {
        m_exportMenu->setIcon(icons()->icon(QStringLiteral("document-export")));
    }
    if (m_exportCsvAction) {
        m_exportCsvAction->setIcon(icons()->icon(QStringLiteral("csv")));
    }
    if (m_exportHtmlAction) {
        m_exportHtmlAction->setIcon(icons()->icon(QStringLiteral("document-export")));
    }
    if (m_exportXmlAction) {
        m_exportXmlAction->setIcon(icons()->icon(QStringLiteral("document-export")));
    }
    if (m_reportsAction) {
        m_reportsAction->setIcon(icons()->icon(QStringLiteral("reports")));
    }
    if (m_themeMenu) {
        m_themeMenu->setIcon(QIcon(isDark ? QStringLiteral(":/modern/icons/theme-dark.svg")
                                          : QStringLiteral(":/modern/icons/theme-light.svg")));
    }
    if (m_interfaceMenu) {
        m_interfaceMenu->setIcon(QIcon(isDark ? QStringLiteral(":/modern/icons/interface-dark.svg")
                                              : QStringLiteral(":/modern/icons/interface-light.svg")));
    }
    if (m_viewMenu) {
        m_viewMenu->setIcon(icons()->icon(QStringLiteral("password-show-on")));
    }
#ifdef KPXC_FEATURE_UPDATES
    if (m_checkUpdatesAction) {
        m_checkUpdatesAction->setIcon(icons()->icon(QStringLiteral("system-software-update")));
    }
#endif
    if (m_aboutAction) {
        m_aboutAction->setIcon(icons()->icon(QStringLiteral("help-about")));
    }
    if (m_quitAction) {
        m_quitAction->setIcon(icons()->icon(QStringLiteral("application-exit")));
    }
#ifdef KPXC_FEATURE_SSHAGENT
    if (m_clearSshAgentAction) {
        m_clearSshAgentAction->setIcon(icons()->icon(QStringLiteral("utilities-terminal")));
    }
#endif
    if (m_appSettingsAction) {
        m_appSettingsAction->setIcon(icons()->icon(QStringLiteral("configure")));
    }
    if (m_dbSettingsAction) {
        m_dbSettingsAction->setIcon(icons()->icon(QStringLiteral("database-settings")));
    }
}

QPixmap ModernWindow::resolveIcon(int iconNumber, const QUuid& iconUuid, bool expired, IconSize size)
{
    if (!m_session.isUnlocked()) {
        return {};
    }
    const auto colors = ModernTheme::colors(QApplication::palette());
    const auto cacheKey = QStringLiteral("%1|%2|%3|%4|%5")
                              .arg(iconNumber)
                              .arg(iconUuid.toString(QUuid::WithoutBraces))
                              .arg(expired ? 1 : 0)
                              .arg(static_cast<int>(size))
                              .arg(colors.dark ? 1 : 0);
    const auto cached = m_resolvedIconCache.constFind(cacheKey);
    if (cached != m_resolvedIconCache.cend()) {
        return *cached;
    }

    QPixmap resolved;
    if (!iconUuid.isNull()) {
        if (!m_customIconCache.contains(iconUuid)) {
            QPixmap pixmap;
            const auto data = m_session.customIconData(iconUuid);
            if (!data.isEmpty()) {
                pixmap.loadFromData(data);
            }
            m_customIconCache.insert(iconUuid, pixmap);
        }
        if (auto custom = m_customIconCache.value(iconUuid); !custom.isNull()) {
            const int px = databaseIcons()->iconSize(size);
            custom = custom.scaled(px, px, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            resolved = expired ? databaseIcons()->applyBadge(custom, DatabaseIcons::Badges::Expired) : custom;
        }
    }
    if (resolved.isNull()) {
        auto builtin = databaseIcons()->icon(iconNumber, size);
        if (!colors.dark) {
            builtin = tintPixmapMonochrome(builtin, colors.labelText);
        }
        resolved = expired ? databaseIcons()->applyBadge(builtin, DatabaseIcons::Badges::Expired) : builtin;
    }
    m_resolvedIconCache.insert(cacheKey, resolved);
    return resolved;
}

QPixmap ModernWindow::resolveEntryListIcon(int iconNumber, const QUuid& iconUuid, bool expired)
{
    if (!m_session.isUnlocked()) {
        return {};
    }
    const auto colors = ModernTheme::colors(QApplication::palette());
    const int targetPx = (m_entryListDelegate && m_entryListDelegate->compactMode()) ? 16 : 20;
    const auto cacheKey = QStringLiteral("list|%1|%2|%3|%4|%5")
                              .arg(iconNumber)
                              .arg(iconUuid.toString(QUuid::WithoutBraces))
                              .arg(expired ? 1 : 0)
                              .arg(targetPx)
                              .arg(colors.dark ? 1 : 0);
    const auto cached = m_resolvedIconCache.constFind(cacheKey);
    if (cached != m_resolvedIconCache.cend()) {
        return *cached;
    }

    const auto base = resolveIcon(iconNumber, iconUuid, expired, IconSize::Medium);
    if (base.isNull()) {
        return {};
    }
    const bool exactFit = (base.width() == targetPx && base.height() <= targetPx)
                          || (base.height() == targetPx && base.width() <= targetPx);
    const auto scaled =
        exactFit ? base : base.scaled(targetPx, targetPx, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    m_resolvedIconCache.insert(cacheKey, scaled);
    return scaled;
}

QWidget* ModernWindow::createUnlockPage()
{
    auto* scroll = new QScrollArea(m_pages);
    scroll->setObjectName(QStringLiteral("unlockScroll"));
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* page = new QWidget(scroll);
    page->setObjectName(QStringLiteral("unlockViewport"));
    page->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(16, 12, 16, 12);
    layout->addStretch(1);

    auto* card = new QFrame(page);
    card->setObjectName(QStringLiteral("fieldCard"));
    card->setMaximumWidth(460);
    card->setMinimumWidth(400);
    card->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Minimum);
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(24, 24, 24, 24);
    cardLayout->setSpacing(12);

    cardLayout->addWidget(label(tr("Unlock database"), card, QStringLiteral("entryTitle")));
    cardLayout->addWidget(
        label(tr("Enter your master password or key file to unlock this vault."), card, QStringLiteral("infoText")));

    const auto addFieldGroup = [card, cardLayout](const QString& titleText, QWidget* fieldWidget) {
        auto* box = new QVBoxLayout;
        box->setSpacing(4);
        box->addWidget(label(titleText, card, QStringLiteral("fieldLabel")));
        box->addWidget(fieldWidget);
        cardLayout->addLayout(box);
    };
    const auto addFieldLayout = [card, cardLayout](const QString& titleText, QLayout* fieldLayout) {
        auto* box = new QVBoxLayout;
        box->setSpacing(4);
        box->addWidget(label(titleText, card, QStringLiteral("fieldLabel")));
        box->addLayout(fieldLayout);
        cardLayout->addLayout(box);
    };

    m_status = wrapLabel({}, card, QStringLiteral("infoText"));
    m_status->setObjectName(QStringLiteral("unlockStatusLabel"));
    m_status->setVisible(false);

    m_password = new QLineEdit(card);
    m_password->setEchoMode(QLineEdit::Password);
    m_password->setFixedHeight(34);
    m_password->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_keyFile = new QLineEdit(card);
    m_keyFile->setFixedHeight(34);
    m_keyFile->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_keyFileBrowseButton = new QPushButton(tr("Browse…"), card);
    m_keyFileBrowseButton->setProperty("role", QStringLiteral("subtleAction"));
    m_keyFileBrowseButton->setFixedHeight(34);
    m_keyFileBrowseButton->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    auto* keyRow = new QHBoxLayout;
    keyRow->setSpacing(6);
    keyRow->addWidget(m_keyFile, 1);
    keyRow->addWidget(m_keyFileBrowseButton);

    m_useHardwareKey = new QCheckBox(tr("Use hardware key (YubiKey)"), card);
    m_useHardwareKey->setObjectName(QStringLiteral("unlockUseHardwareKey"));
    m_useHardwareKey->setMinimumHeight(24);
    m_useHardwareKey->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_useHardwareKey->setEnabled(false);

    auto* hwRow = new QHBoxLayout;
    hwRow->setSpacing(6);
    m_hardwareKeyCombo = new QComboBox(card);
    m_hardwareKeyCombo->setObjectName(QStringLiteral("unlockHardwareKeyCombo"));
    m_hardwareKeyCombo->addItem(tr("No hardware keys detected"));
    m_hardwareKeyCombo->setFixedHeight(34);
    m_hardwareKeyCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_hardwareKeyCombo->setEnabled(false);
    m_refreshHardwareKeys = new QPushButton(tr("Refresh"), card);
    m_refreshHardwareKeys->setObjectName(QStringLiteral("unlockRefreshHardwareKeys"));
    m_refreshHardwareKeys->setProperty("role", QStringLiteral("subtleAction"));
    m_refreshHardwareKeys->setFixedHeight(34);
    m_refreshHardwareKeys->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    hwRow->addWidget(m_hardwareKeyCombo, 1);
    hwRow->addWidget(m_refreshHardwareKeys);

    auto* hwBox = new QVBoxLayout;
    hwBox->setSpacing(6);
    hwBox->addWidget(m_useHardwareKey);
    hwBox->addLayout(hwRow);

    m_unlockButton = new QPushButton(tr("Unlock"), card);
    m_unlockButton->setProperty("role", QStringLiteral("primaryAction"));
    m_unlockButton->setFixedHeight(38);
    m_unlockButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_unlockProgress = new QProgressBar(card);
    m_unlockProgress->setObjectName(QStringLiteral("unlockProgressBar"));
    m_unlockProgress->setRange(0, 0);
    m_unlockProgress->setTextVisible(false);
    m_unlockProgress->setFixedHeight(4);
    m_unlockProgress->setVisible(false);

    addFieldGroup(tr("Password"), m_password);
    addFieldLayout(tr("Key file"), keyRow);
    addFieldLayout(tr("Hardware key"), hwBox);
    cardLayout->addWidget(m_unlockButton);
    cardLayout->addWidget(m_unlockProgress);

    auto* cardActions = new QHBoxLayout;
    cardActions->setSpacing(8);
    m_openButton = new QPushButton(tr("Open database…"), card);
    m_openButton->setObjectName(QStringLiteral("openDatabaseButton"));
    m_openButton->setProperty("role", QStringLiteral("subtleAction"));
    m_openButton->setFixedHeight(34);
    m_openButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_newDatabaseButton = new QPushButton(tr("New database…"), card);
    m_newDatabaseButton->setObjectName(QStringLiteral("newDatabaseButton"));
    m_newDatabaseButton->setProperty("role", QStringLiteral("subtleAction"));
    m_newDatabaseButton->setFixedHeight(34);
    m_newDatabaseButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    cardActions->addWidget(m_openButton, 1);
    cardActions->addWidget(m_newDatabaseButton, 1);
    cardLayout->addLayout(cardActions);

    cardLayout->addWidget(m_status);

    m_recentSection = new QWidget(card);
    m_recentSection->setObjectName(QStringLiteral("unlockRecentSection"));
    auto* recentLayout = new QVBoxLayout(m_recentSection);
    recentLayout->setContentsMargins(0, 4, 0, 0);
    recentLayout->setSpacing(6);

    auto* recentHeader = new QHBoxLayout;
    recentHeader->addWidget(label(tr("RECENT DATABASES"), m_recentSection, QStringLiteral("sectionHeader")), 1);
    m_clearRecentButton = new QPushButton(tr("Clear"), m_recentSection);
    m_clearRecentButton->setObjectName(QStringLiteral("unlockClearRecentButton"));
    m_clearRecentButton->setProperty("role", QStringLiteral("subtleAction"));
    recentHeader->addWidget(m_clearRecentButton);
    recentLayout->addLayout(recentHeader);

    auto* recentFrame = new QFrame(m_recentSection);
    recentFrame->setObjectName(QStringLiteral("recentDatabasesFrame"));
    recentFrame->setMinimumHeight(88);
    recentFrame->setMaximumHeight(144);
    recentFrame->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto* recentFrameLayout = new QVBoxLayout(recentFrame);
    recentFrameLayout->setContentsMargins(4, 4, 4, 4);
    recentFrameLayout->setSpacing(0);

    m_recentList = new QListWidget(recentFrame);
    m_recentList->setObjectName(QStringLiteral("recentDatabasesList"));
    m_recentList->setFrameShape(QFrame::NoFrame);
    m_recentList->viewport()->setAutoFillBackground(false);
    m_recentList->setItemDelegate(new RecentDatabaseListDelegate(m_recentList));
    m_recentList->setUniformItemSizes(true);
    m_recentList->setSpacing(2);
    m_recentList->setMouseTracking(true);
    m_recentList->viewport()->setMouseTracking(true);
    m_recentList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_recentList->setTextElideMode(Qt::ElideMiddle);
    recentFrameLayout->addWidget(m_recentList);
    recentLayout->addWidget(recentFrame);
    m_recentSection->setVisible(false);
    cardLayout->addWidget(m_recentSection);

    layout->addWidget(card, 0, Qt::AlignHCenter);
    layout->addStretch(1);
    scroll->setWidget(page);

    connect(m_password, &QLineEdit::returnPressed, m_unlockButton, &QPushButton::click);
    connect(m_unlockButton, &QPushButton::clicked, this, [this] { unlock(m_password->text()); });
    connect(m_keyFileBrowseButton, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, tr("Select key file"));
        if (!path.isEmpty()) {
            m_keyFile->setText(path);
        }
    });
    connect(m_useHardwareKey, &QCheckBox::toggled, this, [this](bool checked) {
        m_hardwareKeyUserOverride = true;
        const bool hasValidKey = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();
        if (checked && hasValidKey) {
            m_overrideYubiKeySlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
        } else {
            m_overrideYubiKeySlot.reset();
        }
        if (m_hardwareKeyCombo) {
            m_hardwareKeyCombo->setEnabled(checked && hasValidKey && !m_path.isEmpty() && !m_session.isUnlocked()
                                           && !m_unlocking);
        }
    });
    connect(m_hardwareKeyCombo, &QComboBox::currentIndexChanged, this, [this] {
        if (m_useHardwareKey && m_useHardwareKey->isChecked() && m_hardwareKeyCombo
            && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
            m_hardwareKeyUserOverride = true;
            m_overrideYubiKeySlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
        }
    });
    connect(m_refreshHardwareKeys, &QPushButton::clicked, this, &ModernWindow::pollHardwareKeys);
    connect(m_clearRecentButton, &QPushButton::clicked, this, &ModernWindow::clearRecentDatabases);
    connect(m_recentList, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        if (!item || m_unlocking) {
            return;
        }
        const auto dbPath = item->data(Qt::UserRole).toString();
        if (!dbPath.isEmpty()) {
            openDatabase(dbPath);
        }
    });
    auto* escapeUnlockShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), scroll);
    escapeUnlockShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(escapeUnlockShortcut, &QShortcut::activated, this, [this] {
        if (!m_session.isUnlocked()) {
#ifdef KPXC_FEATURE_BROWSER
            if (m_pendingBrowserUnlock) {
                cancelPendingBrowserUnlock();
            }
#endif
            if (m_pendingGlobalAutoType) {
                cancelPendingGlobalAutoType();
            }
        }
    });
    return scroll;
}

QWidget* ModernWindow::createVaultPage()
{
    m_splitter = new QSplitter(m_pages);
    m_splitter->setObjectName(QStringLiteral("modernSplitter"));
    auto* navigation = new QWidget(m_splitter);
    auto* navLayout = new QVBoxLayout(navigation);
    navLayout->setContentsMargins(0, 0, 4, 0);
    navLayout->setSpacing(8);

    auto* navHeader = new QHBoxLayout;
    navHeader->setSpacing(8);
    navHeader->addWidget(label(tr("Vault"), navigation, QStringLiteral("paneTitle")), 1);
    m_newGroupButton = new QPushButton(tr("+ Group"), navigation);
    m_newGroupButton->setObjectName(QStringLiteral("newGroupButton"));
    m_newGroupButton->setProperty("role", QStringLiteral("subtleAction"));
    m_newGroupButton->setToolTip(tr("Create a new group"));
    navHeader->addWidget(m_newGroupButton);
    navLayout->addLayout(navHeader);

    auto* dropGroups = new GroupDropTreeWidget(navigation);
    m_groups = dropGroups;
    m_groups->setObjectName(QStringLiteral("groupTree"));
    m_groups->setHeaderHidden(true);
    m_groups->setTextElideMode(Qt::ElideRight);
    m_groups->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_groups->setContextMenuPolicy(Qt::CustomContextMenu);
    m_groups->setRootIsDecorated(false);
    m_groups->setIndentation(14);
    m_groups->setMouseTracking(true);
    m_groups->setItemDelegate(new SidebarDelegate(m_groups));
    m_groups->viewport()->installEventFilter(this);
    dropGroups->setDropCallback([this](const QUuid& entryId, SidebarDropTarget target, const QUuid& targetGroupId) {
        if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
            return;
        }
        switch (target) {
        case SidebarDropTarget::RecycleBin:
            deleteOrRecycleEntry(entryId);
            break;
        case SidebarDropTarget::Favorites:
            setEntriesFavorite({entryId}, true);
            break;
        case SidebarDropTarget::Group:
            moveEntryToGroup(entryId, targetGroupId);
            break;
        }
    });
    navLayout->addWidget(m_groups, 1);

    auto* listPane = new QWidget(m_splitter);
    auto* listLayout = new QVBoxLayout(listPane);
    listLayout->setContentsMargins(4, 0, 4, 0);
    listLayout->setSpacing(8);

    auto* listHeader = new QHBoxLayout;
    listHeader->setSpacing(8);
    listHeader->addWidget(label(tr("Items"), listPane, QStringLiteral("paneTitle")));
    m_entriesCountLabel = label({}, listPane, QStringLiteral("infoText"));
    m_entriesCountLabel->setObjectName(QStringLiteral("entriesCountLabel"));
    m_entriesCountLabel->setWordWrap(false);
    listHeader->addWidget(m_entriesCountLabel, 1);

    m_newEntrySplitGroup = new QFrame(listPane);
    m_newEntrySplitGroup->setObjectName(QStringLiteral("newEntrySplitGroup"));
    m_newEntrySplitGroup->setAttribute(Qt::WA_Hover, true);
    auto* splitLayout = new QHBoxLayout(m_newEntrySplitGroup);
    splitLayout->setContentsMargins(0, 0, 0, 0);
    splitLayout->setSpacing(0);

    m_newEntryButton = new QPushButton(tr("+ New"), m_newEntrySplitGroup);
    m_newEntryButton->setObjectName(QStringLiteral("newEntryButton"));
    m_newEntryButton->setProperty("role", QStringLiteral("splitPrimaryLeft"));

    auto* newEntryDivider = new QFrame(m_newEntrySplitGroup);
    newEntryDivider->setObjectName(QStringLiteral("newEntrySplitDivider"));
    newEntryDivider->setFixedWidth(1);
    newEntryDivider->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);

    m_newTemplateButton = new QPushButton(QString(), m_newEntrySplitGroup);
    m_newTemplateButton->setObjectName(QStringLiteral("newTemplateButton"));
    m_newTemplateButton->setProperty("role", QStringLiteral("splitPrimaryRight"));
    m_newTemplateButton->setProperty("hasMenu", true);
    m_newTemplateButton->setFixedWidth(26);
    m_newTemplateButton->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    m_newTemplateButton->setToolTip(tr("New entry from template"));
    m_newTemplateButton->setAccessibleName(tr("New entry from template"));
    buildNewTemplateMenu();
    ModernTheme::attachButtonMenu(m_newTemplateButton, m_newTemplateMenu, m_newEntrySplitGroup, false);

    splitLayout->addWidget(m_newEntryButton);
    splitLayout->addWidget(newEntryDivider);
    splitLayout->addWidget(m_newTemplateButton);
    listHeader->addWidget(m_newEntrySplitGroup);
    listLayout->addLayout(listHeader);

    m_search = new QLineEdit(listPane);
    m_search->setObjectName(QStringLiteral("searchLineEdit"));
    m_search->setPlaceholderText(tr("Search entries"));
    m_search->setAccessibleName(tr("Search entries"));
    m_search->setClearButtonEnabled(true);
    m_search->installEventFilter(this);
    m_searchAction = m_search->addAction(QIcon(), QLineEdit::LeadingPosition);

    m_searchHelpButton = new QToolButton(listPane);
    m_searchHelpButton->setObjectName(QStringLiteral("searchHelpButton"));
    m_searchHelpButton->setText(QStringLiteral("?"));
    m_searchHelpButton->setToolTip(tr("Search syntax help (F1)"));
    m_searchHelpButton->setAccessibleName(tr("Search syntax help"));
    m_searchHelpButton->setAutoRaise(false);

    auto* searchRow = new QHBoxLayout;
    searchRow->setSpacing(6);
    searchRow->addWidget(m_search, 1);
    searchRow->addWidget(m_searchHelpButton);
    listLayout->addLayout(searchRow);

    m_quickFilterScroll = new QScrollArea(listPane);
    m_quickFilterScroll->setObjectName(QStringLiteral("quickFilterChipScroll"));
    m_quickFilterScroll->setFrameShape(QFrame::NoFrame);
    m_quickFilterScroll->setWidgetResizable(true);
    m_quickFilterScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_quickFilterScroll->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_quickFilterScroll->setFixedHeight(32);

    m_quickFilterContainer = new QWidget(m_quickFilterScroll);
    m_quickFilterContainer->setObjectName(QStringLiteral("quickFilterChipContainer"));
    m_quickFilterLayout = new QHBoxLayout(m_quickFilterContainer);
    m_quickFilterLayout->setContentsMargins(0, 2, 0, 2);
    m_quickFilterLayout->setSpacing(6);
    m_quickFilterLayout->addStretch(1);
    m_quickFilterScroll->setWidget(m_quickFilterContainer);
    if (m_quickFilterScroll->viewport()) {
        m_quickFilterScroll->viewport()->installEventFilter(this);
    }
    listLayout->addWidget(m_quickFilterScroll);

    auto* sortRow = new QHBoxLayout;
    sortRow->setSpacing(6);
    m_clearFiltersButton = new QPushButton(tr("Reset"), listPane);
    m_clearFiltersButton->setObjectName(QStringLiteral("clearFiltersButton"));
    m_clearFiltersButton->setProperty("role", QStringLiteral("filterChip"));
    m_clearFiltersButton->setVisible(false);

    m_sortCombo = new QComboBox(listPane);
    m_sortCombo->setObjectName(QStringLiteral("entrySortCombo"));
    m_sortCombo->setAccessibleName(tr("Sort entries"));
    m_sortCombo->addItem(tr("Title (A–Z)"), static_cast<int>(VaultSession::SortOrder::TitleAsc));
    m_sortCombo->addItem(tr("Title (Z–A)"), static_cast<int>(VaultSession::SortOrder::TitleDesc));
    m_sortCombo->addItem(tr("Modified"), static_cast<int>(VaultSession::SortOrder::ModifiedDesc));
    m_sortCombo->addItem(tr("Created"), static_cast<int>(VaultSession::SortOrder::CreatedDesc));
    m_sortCombo->addItem(tr("Group order"), static_cast<int>(VaultSession::SortOrder::GroupOrder));

    restoreSortOrder();

    sortRow->addWidget(m_clearFiltersButton);
    sortRow->addStretch();
    sortRow->addWidget(m_sortCombo);
    listLayout->addLayout(sortRow);

    m_entries = new EntryDragListWidget(listPane);
    m_entries->setObjectName(QStringLiteral("entryList"));
    m_entries->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_entries->setUniformItemSizes(true);
    m_entries->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_entries->setContextMenuPolicy(Qt::CustomContextMenu);
    m_entries->setMouseTracking(true);
    m_entries->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_entryListDelegate = new EntryListDelegate(m_entries);
    m_entries->setItemDelegate(m_entryListDelegate);
    listLayout->addWidget(m_entries, 1);

    m_detailStack = new QStackedWidget(m_splitter);
    m_detail = new QScrollArea(m_detailStack);
    m_detail->setObjectName(QStringLiteral("detailScroll"));
    m_detail->setWidgetResizable(true);
    m_detail->setFrameShape(QFrame::NoFrame);
    m_detail->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    if (m_detail->viewport()) {
        m_detail->viewport()->setObjectName(QStringLiteral("detailViewport"));
    }
    m_editorContainer = new QWidget(m_detailStack);
    auto* editorLayout = new QVBoxLayout(m_editorContainer);
    editorLayout->setContentsMargins(0, 0, 0, 0);
    m_detailStack->addWidget(m_detail);
    m_detailStack->addWidget(m_editorContainer);

    m_splitter->addWidget(navigation);
    m_splitter->addWidget(listPane);
    m_splitter->addWidget(m_detailStack);
    m_splitter->setSizes({235, 325, 540});
    m_splitter->setChildrenCollapsible(false);
    const auto savedSplitter = config()->get(Config::GUI_ModernSplitterState).toByteArray();
    if (!savedSplitter.isEmpty()) {
        m_splitter->restoreState(savedSplitter);
    }

    connect(m_groups, &QTreeWidget::currentItemChanged, this, &ModernWindow::onGroupChanged);
    connect(m_groups, &QTreeWidget::itemClicked, this, &ModernWindow::onSidebarItemClicked);
    connect(m_groups, &QWidget::customContextMenuRequested, this, &ModernWindow::showGroupContextMenu);
    connect(m_newGroupButton, &QPushButton::clicked, this, [this] { createGroupInteractive(); });
    connect(m_search, &QLineEdit::textChanged, this, [this](const QString& text) {
        if (text.isEmpty()) {
            m_searchDebounceTimer.stop();
            updateEntries({}, false);
        } else if (!config()->get(Config::GUI_SearchWaitForEnter).toBool()) {
            m_searchDebounceTimer.start();
        }
    });
    connect(m_search, &QLineEdit::returnPressed, this, [this] {
        m_searchDebounceTimer.stop();
        updateEntries({}, false);
    });
    connect(m_clearFiltersButton, &QPushButton::clicked, this, [this] {
        const QSignalBlocker blockSearch(m_search);
        m_searchDebounceTimer.stop();
        m_search->clear();
        setQuickFilter(QuickFilterKind::All);
    });
    connect(m_sortCombo, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
        const auto* name =
            QMetaEnum::fromType<VaultSession::SortOrder>().valueToKey(m_sortCombo->currentData().toInt());
        config()->set(Config::GUI_ModernEntrySortOrder, QString::fromLatin1(name));
        updateEntries({}, false, true);
    });
    connect(m_searchHelpButton, &QToolButton::clicked, this, &ModernWindow::toggleSearchHelp);
    connect(m_entries, &QListWidget::currentItemChanged, this, &ModernWindow::onEntryChanged);
    connect(m_entries, &QListWidget::itemSelectionChanged, this, &ModernWindow::onEntrySelectionChanged);
    connect(m_entries, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem* item) {
        if (!item || m_editor || !m_session.isUnlocked() || m_session.isBusy()) {
            return;
        }
        const auto id = item->data(Qt::UserRole).toUuid();
        if (id.isNull()) {
            return;
        }
        if (config()->get(Config::Security_EnableCopyOnDoubleClick).toBool()) {
            auto secret = m_session.fieldValue(id, EntryAttributes::PasswordKey);
            QString status = tr("Password copied to clipboard.");
            if (secret.isEmpty()) {
                secret = m_session.fieldValue(id, EntryAttributes::UserNameKey);
                status = tr("Username copied to clipboard.");
            }
            if (!secret.isEmpty()) {
                copySecretToClipboard(secret, status);
            }
            return;
        }
        startEditEntry(id);
    });
    connect(m_entries, &QWidget::customContextMenuRequested, this, &ModernWindow::showEntryContextMenu);
    connect(m_newEntryButton, &QPushButton::clicked, this, &ModernWindow::startNewEntry);

    auto* find = new QShortcut(QKeySequence::Find, listPane);
    connect(find, &QShortcut::activated, this, [this] {
        if (!m_editor) {
            m_search->setFocus();
            m_search->selectAll();
        }
    });
    auto* findF3 = new QShortcut(QKeySequence(Qt::Key_F3), m_splitter);
    connect(findF3, &QShortcut::activated, this, [this] {
        if (m_session.isUnlocked() && !m_editor) {
            m_search->setFocus();
            m_search->selectAll();
        }
    });
    auto* helpF1 = new QShortcut(QKeySequence(Qt::Key_F1), m_splitter);
    connect(helpF1, &QShortcut::activated, this, [this] {
        if (m_session.isUnlocked() && !m_editor) {
            toggleSearchHelp();
        }
    });

    auto* newShortcut = new QShortcut(QKeySequence::New, this);
    connect(newShortcut, &QShortcut::activated, this, &ModernWindow::startNewEntry);

    auto* editShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_E), this);
    connect(editShortcut, &QShortcut::activated, this, [this] {
        if (!m_editor && !m_currentEntryId.isNull()) {
            startEditEntry(m_currentEntryId);
        }
    });

    auto* duplicateShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_D), this);
    connect(duplicateShortcut, &QShortcut::activated, this, [this] {
        if (!m_editor && !m_currentEntryId.isNull()) {
            duplicateEntry(m_currentEntryId);
        }
    });

    auto* copyUserShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_B), m_splitter);
    connect(copyUserShortcut, &QShortcut::activated, this, [this] {
        if (canTriggerEntryShortcut()) {
            const auto user = m_session.fieldValue(m_currentEntryId, EntryAttributes::UserNameKey);
            if (!user.isEmpty()) {
                copySecretToClipboard(user, tr("Username copied to clipboard."));
            }
        }
    });

    auto* copyPasswordShortcut = new QShortcut(QKeySequence::Copy, m_entries);
    copyPasswordShortcut->setContext(Qt::WidgetShortcut);
    connect(copyPasswordShortcut, &QShortcut::activated, this, [this] {
        if (m_session.isUnlocked() && !m_session.isBusy() && !m_editor && !m_currentEntryId.isNull()) {
            const auto pw = m_session.fieldValue(m_currentEntryId, EntryAttributes::PasswordKey);
            if (!pw.isEmpty()) {
                copySecretToClipboard(pw, tr("Password copied to clipboard."));
            }
        }
    });

    auto* copyTotpShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_T), m_splitter);
    connect(copyTotpShortcut, &QShortcut::activated, this, [this] {
        if (canTriggerEntryShortcut()) {
            const auto code = m_session.totpCode(m_currentEntryId);
            if (code.valid) {
                copySecretToClipboard(code.code, tr("One-time password copied to clipboard."));
            }
        }
    });

    auto* copyPasswordTotpShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_T), m_splitter);
    connect(copyPasswordTotpShortcut, &QShortcut::activated, this, [this] {
        if (canTriggerEntryShortcut()) {
            copyEntryPasswordTotp(m_currentEntryId);
        }
    });

    auto* openUrlShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_U), m_splitter);
    connect(openUrlShortcut, &QShortcut::activated, this, [this] {
        if (canTriggerEntryShortcut()) {
            openEntryUrl(m_currentEntryId);
        }
    });

    auto* copyUrlShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_U), m_splitter);
    connect(copyUrlShortcut, &QShortcut::activated, this, [this] {
        if (canTriggerEntryShortcut()) {
            const auto url = m_session.fieldValue(m_currentEntryId, EntryAttributes::URLKey);
            if (!url.isEmpty()) {
                copySecretToClipboard(url, tr("URL copied to clipboard."));
            }
        }
    });

    const auto bindEntryEditKey = [this](Qt::Key key) {
        auto* shortcut = new QShortcut(QKeySequence(key), m_entries);
        shortcut->setContext(Qt::WidgetShortcut);
        connect(shortcut, &QShortcut::activated, this, [this] {
            if (!m_editor && !m_currentEntryId.isNull()) {
                startEditEntry(m_currentEntryId);
            }
        });
    };
    bindEntryEditKey(Qt::Key_Return);
    bindEntryEditKey(Qt::Key_Enter);
    bindEntryEditKey(Qt::Key_F2);

    auto* deleteShortcut = new QShortcut(QKeySequence(Qt::Key_Delete), m_entries);
    deleteShortcut->setContext(Qt::WidgetShortcut);
    connect(deleteShortcut, &QShortcut::activated, this, [this] {
        if (!m_editor && !selectedEntryIds().isEmpty()) {
            deleteOrRecycleSelectedEntries();
        }
    });

    const auto bindAutoTypeShortcuts = [this](QWidget* scopeWidget) {
        auto* defaultShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_V), scopeWidget);
        defaultShortcut->setContext(Qt::WidgetWithChildrenShortcut);
        connect(defaultShortcut, &QShortcut::activated, this, [this] {
            if (!m_editor && !m_currentEntryId.isNull()) {
                performEntryAutoType(m_currentEntryId);
            }
        });

        auto* passwordShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_V), scopeWidget);
        passwordShortcut->setContext(Qt::WidgetWithChildrenShortcut);
        connect(passwordShortcut, &QShortcut::activated, this, [this] {
            if (!m_editor && !m_currentEntryId.isNull()) {
                performEntryAutoType(m_currentEntryId, QStringLiteral("{PASSWORD}"));
            }
        });
    };
    bindAutoTypeShortcuts(m_entries);
    bindAutoTypeShortcuts(m_detail);

    return m_splitter;
}

void ModernWindow::chooseDatabase()
{
    const auto path = QFileDialog::getOpenFileName(this, tr("Open database"), {}, tr("KeePass databases (*.kdbx)"));
    if (!path.isEmpty()) {
        openDatabase(path);
    }
}

void ModernWindow::createNewDatabase()
{
    if (m_session.isBusy() || m_confirming || isSyncBlockingDatabaseChange() || !confirmDiscardDraft()
        || !confirmChanges()) {
        return;
    }
    const auto db = ClassicBridge::runNewDatabaseWizard(this);
    if (db) {
        adoptNewDatabase(db, true);
    }
}

void ModernWindow::importDatabase()
{
    if (m_session.isBusy() || m_confirming || isSyncBlockingDatabaseChange() || !confirmDiscardDraft()
        || !confirmChanges()) {
        return;
    }
    const auto db = ClassicBridge::runImportWizard(this);
    if (db) {
        adoptNewDatabase(db, true);
    }
}

void ModernWindow::adoptNewDatabase(const QSharedPointer<Database>& database, bool promptSavePath)
{
    if (!database || m_session.isBusy() || m_confirming || isSyncBlockingDatabaseChange()) {
        return;
    }
    if (!confirmDiscardDraft() || !confirmChanges()) {
        return;
    }

    closeCurrentDatabase();

    QString targetPath;
    if (promptSavePath) {
        targetPath = QFileDialog::getSaveFileName(this, tr("Save database"), {}, tr("KeePass databases (*.kdbx)"));
        if (!targetPath.isEmpty() && !targetPath.endsWith(QLatin1String(".kdbx"), Qt::CaseInsensitive)) {
            targetPath += QLatin1String(".kdbx");
        }
    }

    m_path = targetPath;
    m_keyFile->clear();
    QString error;
    if (!m_session.adoptDatabase(database, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    if (!targetPath.isEmpty()) {
        if (!m_session.saveAs(targetPath, &error)) {
            statusBar()->showMessage(tr("Could not save database. %1").arg(error), 5000);
        } else {
            m_path = QFileInfo(targetPath).absoluteFilePath();
            recordRecentDatabase(m_path);
            updateSaveAction();
            statusBar()->showMessage(tr("Database saved."), 3000);
        }
    }
}

void ModernWindow::recordRecentDatabase(const QString& path)
{
    if (path.isEmpty()) {
        return;
    }
    if (!config()->get(Config::RememberLastDatabases).toBool()) {
        config()->remove(Config::LastDatabases);
        refreshRecentDatabases();
        return;
    }
    auto lastDatabases = config()->get(Config::LastDatabases).toStringList();
    lastDatabases.prepend(QDir::toNativeSeparators(QFileInfo(path).absoluteFilePath()));
    lastDatabases.removeDuplicates();
    while (lastDatabases.count() > config()->get(Config::NumberOfRememberedLastDatabases).toInt()) {
        lastDatabases.removeLast();
    }
    config()->set(Config::LastDatabases, lastDatabases);
    refreshRecentDatabases();
}

void ModernWindow::rebuildRecentDatabasesMenu()
{
    if (!m_recentMenu) {
        return;
    }
    m_recentMenu->clear();
    QStringList existing;
    if (config()->get(Config::RememberLastDatabases).toBool()) {
        const auto candidates = config()->get(Config::LastDatabases).toStringList();
        for (const auto& candidate : candidates) {
            if (!candidate.isEmpty() && QFileInfo::exists(candidate) && !existing.contains(candidate)) {
                existing.append(candidate);
            }
        }
    }
    if (existing.isEmpty()) {
        auto* emptyAction = m_recentMenu->addAction(tr("No Recent Vaults"));
        emptyAction->setEnabled(false);
        return;
    }

    for (int i = 0; i < existing.size(); ++i) {
        const auto& dbPath = existing.at(i);
        const QFileInfo fi(dbPath);
        auto* action =
            m_recentMenu->addAction(ModernTheme::plainActionText(QStringLiteral("%1 — %2").arg(fi.fileName(), dbPath)));
        action->setObjectName(QStringLiteral("actionRecentDatabase_%1").arg(i));
        action->setToolTip(ModernTheme::plainToolTip(dbPath));
        connect(action, &QAction::triggered, this, [this, dbPath] { openDatabase(dbPath); });
    }
    m_recentMenu->addSeparator();
    auto* clearAction = m_recentMenu->addAction(tr("Clear Recent"), this, &ModernWindow::clearRecentDatabases);
    clearAction->setObjectName(QStringLiteral("actionClearRecentDatabases"));
}

void ModernWindow::refreshRecentDatabases()
{
    if (!m_recentList || !m_recentSection) {
        return;
    }
    const QSignalBlocker blocker(m_recentList);
    m_recentList->clear();

    QStringList existing;
    if (config()->get(Config::RememberLastDatabases).toBool()) {
        const auto candidates = config()->get(Config::LastDatabases).toStringList();
        for (const auto& candidate : candidates) {
            if (!candidate.isEmpty() && QFileInfo::exists(candidate) && !existing.contains(candidate)) {
                existing.append(candidate);
            }
        }
    }

    for (const auto& dbPath : existing) {
        const QFileInfo fi(dbPath);
        auto* item = new QListWidgetItem(QStringLiteral("%1\n%2").arg(fi.fileName(), dbPath), m_recentList);
        item->setData(Qt::UserRole, dbPath);
        item->setToolTip(ModernTheme::plainToolTip(dbPath));
        item->setIcon(icons()->icon(QStringLiteral("database-lock")));
    }
    m_recentSection->setVisible(!existing.isEmpty());
}

void ModernWindow::clearRecentDatabases()
{
    config()->remove(Config::LastDatabases);
    refreshRecentDatabases();
    if (m_recentMenu) {
        rebuildRecentDatabasesMenu();
    }
}

void ModernWindow::pollHardwareKeys()
{
    if (m_pollingHardwareKeys) {
        return;
    }
    m_pollingHardwareKeys = true;
    if (m_refreshHardwareKeys) {
        m_refreshHardwareKeys->setEnabled(false);
    }
    if (m_hardwareKeyCombo && !m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
        const QSignalBlocker comboBlock(m_hardwareKeyCombo);
        m_hardwareKeyCombo->clear();
        m_hardwareKeyCombo->addItem(tr("Checking for hardware keys…"));
    }
    QTimer::singleShot(0, this, [] { YubiKey::instance()->findValidKeysAsync(); });
}

std::optional<YubiKeySlot> ModernWindow::desiredHardwareKeySlot() const
{
    return m_hardwareKeyUserOverride ? m_overrideYubiKeySlot : m_rememberedYubiKeySlot;
}

void ModernWindow::onHardwareKeysDetected(bool found)
{
    m_pollingHardwareKeys = false;
    if (m_refreshHardwareKeys) {
        m_refreshHardwareKeys->setEnabled(!m_unlocking);
    }
    applyDetectedHardwareKeys(found ? YubiKey::instance()->foundKeys() : YubiKey::KeyMap{});
}

void ModernWindow::applyDetectedHardwareKeys(const YubiKey::KeyMap& keys)
{
    const auto targetSlot = desiredHardwareKeySlot();
    if (!m_useHardwareKey || !m_hardwareKeyCombo) {
        if (m_quickUnlockDialog) {
            m_quickUnlockDialog->setHardwareKeys(keys, targetSlot);
        }
        return;
    }

    const QSignalBlocker comboBlock(m_hardwareKeyCombo);
    const QSignalBlocker checkBlock(m_useHardwareKey);
    m_hardwareKeyCombo->clear();

    if (keys.isEmpty()) {
        m_hardwareKeyCombo->addItem(tr("No hardware keys detected"));
        m_hardwareKeyCombo->setEnabled(false);
        m_useHardwareKey->setChecked(false);
        m_useHardwareKey->setEnabled(false);
        if (m_quickUnlockDialog) {
            m_quickUnlockDialog->setHardwareKeys({}, targetSlot);
        }
        return;
    }

    int selectedIndex = 0;
    bool matchedTarget = false;
    for (auto it = keys.cbegin(); it != keys.cend(); ++it) {
        m_hardwareKeyCombo->addItem(it.value(), QVariant::fromValue(it.key()));
        if (targetSlot && *targetSlot == it.key()) {
            selectedIndex = m_hardwareKeyCombo->count() - 1;
            matchedTarget = true;
        }
    }

    const bool allowSelect = !m_path.isEmpty() && !m_session.isUnlocked() && !m_unlocking;
    m_hardwareKeyCombo->setCurrentIndex(selectedIndex);
    m_useHardwareKey->setEnabled(allowSelect);
    m_useHardwareKey->setChecked(allowSelect && matchedTarget);
    m_hardwareKeyCombo->setEnabled(allowSelect && matchedTarget);
    if (m_quickUnlockDialog) {
        m_quickUnlockDialog->setHardwareKeys(keys, targetSlot);
    }
}

void ModernWindow::setUnlockStatus(const QString& text, bool isError)
{
    if (!m_status) {
        return;
    }
    const auto trimmed = text.trimmed();
    m_status->setText(trimmed);
    m_status->setProperty("role", isError ? QStringLiteral("errorText") : QStringLiteral("infoText"));
    m_status->style()->unpolish(m_status);
    m_status->style()->polish(m_status);
    m_status->setVisible(!trimmed.isEmpty());
    m_status->updateGeometry();
    if (auto* parent = m_status->parentWidget(); parent && parent->layout()) {
        parent->layout()->invalidate();
        parent->layout()->activate();
    }
}

void ModernWindow::setUnlockBusy(bool busy)
{
    const bool selected = !m_path.isEmpty();
    const bool unlocked = m_session.isUnlocked();
    const bool hasValidHardwareKey = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();
    const bool interactive = !busy && selected && !unlocked;

    if (m_password) {
        m_password->setEnabled(interactive);
    }
    if (m_keyFile) {
        m_keyFile->setEnabled(interactive);
    }
    if (m_keyFileBrowseButton) {
        m_keyFileBrowseButton->setEnabled(interactive);
    }
    if (m_useHardwareKey) {
        m_useHardwareKey->setEnabled(interactive && hasValidHardwareKey);
    }
    if (m_hardwareKeyCombo) {
        m_hardwareKeyCombo->setEnabled(interactive && hasValidHardwareKey && m_useHardwareKey
                                       && m_useHardwareKey->isChecked());
    }
    if (m_refreshHardwareKeys) {
        m_refreshHardwareKeys->setEnabled(!busy && !m_pollingHardwareKeys && !unlocked);
    }
    if (m_unlockButton) {
        m_unlockButton->setEnabled(interactive);
        m_unlockButton->setText(busy ? tr("Unlocking…") : tr("Unlock"));
    }
    if (m_openButton) {
        m_openButton->setEnabled(!busy);
    }
    if (m_newDatabaseButton) {
        m_newDatabaseButton->setEnabled(!busy);
    }
    if (m_recentList) {
        m_recentList->setEnabled(!busy);
    }
    if (m_clearRecentButton) {
        m_clearRecentButton->setEnabled(!busy);
    }
    if (m_unlockProgress) {
        m_unlockProgress->setVisible(busy);
    }
}

void ModernWindow::saveLastDatabase()
{
    if (config()->get(Config::OpenPreviousDatabasesOnStartup).toBool()) {
        if (!m_path.isEmpty()) {
            const auto nativePath = QDir::toNativeSeparators(QFileInfo(m_path).absoluteFilePath());
            config()->set(Config::LastActiveDatabase, nativePath);
            auto openDatabases = config()->get(Config::LastOpenedDatabases).toStringList();
            if (!openDatabases.contains(nativePath)) {
                openDatabases.append(nativePath);
                config()->set(Config::LastOpenedDatabases, openDatabases);
            }
        } else {
            config()->remove(Config::LastActiveDatabase);
        }
    } else {
        config()->remove(Config::LastActiveDatabase);
        config()->remove(Config::LastOpenedDatabases);
    }
}

void ModernWindow::restoreLastDatabase()
{
    if (!config()->get(Config::OpenPreviousDatabasesOnStartup).toBool()) {
        return;
    }
    auto lastActive = config()->get(Config::LastActiveDatabase).toString();
    if (lastActive.isEmpty() || !QFile::exists(lastActive)) {
        const auto openDatabases = config()->get(Config::LastOpenedDatabases).toStringList();
        for (const auto& candidate : openDatabases) {
            if (!candidate.isEmpty() && QFile::exists(candidate)) {
                lastActive = candidate;
                break;
            }
        }
    }
    if ((lastActive.isEmpty() || !QFile::exists(lastActive)) && config()->get(Config::RememberLastDatabases).toBool()) {
        const auto recent = config()->get(Config::LastDatabases).toStringList();
        for (const auto& candidate : recent) {
            if (!candidate.isEmpty() && QFile::exists(candidate)) {
                lastActive = candidate;
                break;
            }
        }
    }
    if (!lastActive.isEmpty() && QFile::exists(lastActive)) {
        openDatabase(lastActive);
    }
}

void ModernWindow::openDatabase(const QString& path, const QString& password, const QString& keyFile)
{
    if (m_session.isBusy() || m_unlocking || m_confirming) {
        return;
    }
    const auto absolutePath = QFileInfo(path).absoluteFilePath();
    if (m_session.isUnlocked() && m_path == absolutePath) {
        return;
    }
    if (isSyncBlockingDatabaseChange()) {
        return;
    }
    if (!confirmDiscardDraft() || !confirmChanges()) {
        return;
    }
    closeCurrentDatabase();
    m_path = absolutePath;
    recordRecentDatabase(m_path);
#ifdef KPXC_FEATURE_FDOSECRETS
    syncFdoSecretsBridge();
#endif

    QString effectiveKeyFile = keyFile;
    m_rememberedYubiKeySlot.reset();
    m_overrideYubiKeySlot.reset();
    m_hardwareKeyUserOverride = false;
    if (config()->get(Config::RememberLastKeyFiles).toBool()) {
        const auto dbKey = QDir::toNativeSeparators(m_path);
        if (effectiveKeyFile.isEmpty()) {
            const auto lastKeyFiles = config()->get(Config::LastKeyFiles).toHash();
            const auto remembered = lastKeyFiles.contains(dbKey) ? lastKeyFiles.value(dbKey).toString()
                                                                 : lastKeyFiles.value(m_path).toString();
            if (!remembered.isEmpty() && QFile::exists(remembered)) {
                effectiveKeyFile = remembered;
            }
        }
        const auto lastCr = config()->get(Config::LastChallengeResponse).toHash();
        const auto rawSlot = lastCr.contains(dbKey) ? lastCr.value(dbKey).toString() : lastCr.value(m_path).toString();
        const auto parts = rawSlot.split(QLatin1Char(':'));
        if (parts.size() > 1) {
            bool okSerial = false;
            bool okSlot = false;
            const uint serial = parts.at(0).toUInt(&okSerial);
            const int slot = parts.at(1).toInt(&okSlot);
            if (okSerial && okSlot) {
                m_rememberedYubiKeySlot = YubiKeySlot(serial, slot);
            }
        }
    }

    m_keyFile->setText(effectiveKeyFile);
    updateSession(false);
    m_password->setFocus();
    if (!password.isNull() || !keyFile.isEmpty()) {
        unlock(password);
    } else {
        QTimer::singleShot(0, this, &ModernWindow::pollHardwareKeys);
    }
}

void ModernWindow::unlock(const QString& password)
{
    QSharedPointer<ChallengeResponseKey> crKey;
    if (m_useHardwareKey && m_useHardwareKey->isChecked() && m_hardwareKeyCombo
        && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
        crKey = QSharedPointer<ChallengeResponseKey>::create(m_hardwareKeyCombo->currentData().value<YubiKeySlot>());
    }
    const auto keyFile = m_keyFile ? m_keyFile->text() : QString();
    unlockWithCredentials(password, keyFile, crKey, false);
}

bool ModernWindow::unlockWithCredentials(const QString& password,
                                         const QString& keyFile,
                                         const QSharedPointer<ChallengeResponseKey>& crKey,
                                         bool fromQuickDialog)
{
    if (m_session.isBusy() || m_unlocking) {
        return false;
    }
    const auto dbPath = m_path;
    QString error;

    m_unlocking = true;
    setUnlockBusy(true);
    setUnlockStatus(tr("Unlocking database…"), false);
    if (fromQuickDialog && m_quickUnlockDialog) {
        m_quickUnlockDialog->setBusy(true, tr("Unlocking database…"));
    }
    QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);

    const bool opened = m_session.unlock(dbPath, password, keyFile, &error, crKey);
    m_showingTouchPrompt = false;
    m_unlocking = false;
    setUnlockBusy(false);

    if (!opened) {
        setUnlockStatus(error, true);
        if (fromQuickDialog && m_quickUnlockDialog) {
            m_quickUnlockDialog->setError(error);
        } else if (m_password) {
            m_password->setFocus();
            m_password->selectAll();
        }
        return false;
    }

    if (m_password) {
        m_password->clear();
    }
    if (fromQuickDialog && m_keyFile) {
        m_keyFile->setText(keyFile);
    }
    if (crKey) {
        m_rememberedYubiKeySlot = crKey->slotData();
    } else {
        m_rememberedYubiKeySlot.reset();
    }
    m_overrideYubiKeySlot.reset();
    m_hardwareKeyUserOverride = false;
    if (fromQuickDialog && m_quickUnlockDialog) {
        m_quickUnlockDialog->setBusy(false);
    }
    closeQuickUnlockDialog();
    setUnlockStatus({}, false);
    if (!dbPath.isEmpty() && config()->get(Config::RememberLastKeyFiles).toBool()) {
        const auto dbKey = QDir::toNativeSeparators(QFileInfo(dbPath).absoluteFilePath());
        auto lastKeyFiles = config()->get(Config::LastKeyFiles).toHash();
        lastKeyFiles.remove(dbKey);
        lastKeyFiles.remove(dbPath);
        if (!keyFile.isEmpty()) {
            lastKeyFiles.insert(dbKey, QDir::toNativeSeparators(keyFile));
        }
        config()->set(Config::LastKeyFiles, lastKeyFiles);

        auto lastChallengeResponse = config()->get(Config::LastChallengeResponse).toHash();
        lastChallengeResponse.remove(dbKey);
        lastChallengeResponse.remove(dbPath);
        if (crKey) {
            const auto slot = crKey->slotData();
            lastChallengeResponse.insert(dbKey, QStringLiteral("%1:%2").arg(slot.first).arg(slot.second));
        }
        config()->set(Config::LastChallengeResponse, lastChallengeResponse);
    }

    const bool wasBrowserUnlock = std::exchange(m_pendingBrowserUnlock, false);
    if (wasBrowserUnlock && m_frontendHost) {
        m_frontendHost->emitDatabaseUnlockFinished(true);
    }

    const bool wasGlobalAutoType = m_pendingGlobalAutoType;
    if (m_pendingGlobalAutoType) {
        const auto search = m_pendingGlobalAutoTypeSearch;
        m_pendingGlobalAutoType = false;
        m_pendingGlobalAutoTypeSearch.clear();
        m_relockAfterAutoType = config()->get(Config::Security_RelockAutoType).toBool();
        QTimer::singleShot(0, this, [this, search] {
            if (m_session.isUnlocked()) {
                if (auto db = m_session.legacyDatabase()) {
                    autoType()->performGlobalAutoType({db}, search);
                } else {
                    m_relockAfterAutoType = false;
                }
            } else {
                m_relockAfterAutoType = false;
            }
        });
    }

    if (!wasBrowserUnlock && !wasGlobalAutoType && config()->get(Config::MinimizeAfterUnlock).toBool()) {
        minimizeOrHide();
    }
    return true;
}

void ModernWindow::lockOrDeferForAutoType()
{
    if (autoType()->isAutoTypeInProgress()) {
        m_lockAfterAutoType = true;
        return;
    }
    lock();
}

void ModernWindow::lock()
{
    QScopedValueRollback<bool> lockingGuard(m_locking, true);
    autoType()->abort();
    stopSyncServerSubscriber();
    m_externalMutationTimer.stop();
    m_searchDebounceTimer.stop();
    m_syncAgeTimer.stop();
    m_autoSyncTimer.stop();
    m_wakeWatchTimer.stop();
    m_queuedSyncProfile.clear();
    m_rootPopCandidate = nullptr;
    m_activeTemplateId.clear();
    m_foldersExpanded = false;
    m_quickFilter = QuickFilterKind::All;
    m_quickFilterTemplateId.clear();
    clearSyncRuntimeState();
    hideSyncBanner();
    m_autoSavePending = false;
    ++m_healthScanGeneration;
    m_healthScanActive = false;
    ++m_fileHashGeneration;
    cancelPendingEntryUpdates();
    m_pendingReload = false;
    m_pendingReloadTriggeredBySave = false;
    m_pendingGlobalAutoType = false;
    m_relockAfterAutoType = false;
    m_lockAfterAutoType = false;
    m_pendingGlobalAutoTypeSearch.clear();
    closeQuickUnlockDialog();
    AutoTypeQuickDialog::clearRecentState();
    if (std::exchange(m_pendingBrowserUnlock, false) && m_frontendHost) {
        m_frontendHost->emitDatabaseUnlockFinished(false);
    }
    dismissVaultDialogsOnLock();
    cancelEdit(true);
    m_totpTimer.stop();
    m_totpEntryId = QUuid();
    m_totpCodeLabel = nullptr;
    m_totpTimerLabel = nullptr;
    m_totpProgress = nullptr;
    m_customIconCache.clear();
    m_resolvedIconCache.clear();
    delete m_detail->takeWidget();

    m_password->clear();
    clipboard()->clearCopiedText();
    if (m_session.isBusy()) {
        updateSession(false);
    } else if (m_session.hasChanges() && !m_session.filePath().isEmpty()
               && config()->get(Config::AutoSaveOnExit).toBool()) {
        save();
    }
    const auto discarded = m_session.hasChanges() && !m_session.isBusy();
#ifdef KPXC_FEATURE_SSHAGENT
    if (auto db = m_session.legacyDatabase()) {
        sshAgent()->databaseLocked(db);
    }
#endif
    if (m_searchHelpPopup) {
        m_searchHelpPopup->hide();
    }
    syncKeeShareDatabase({});
    m_session.lock();
    if (discarded) {
        setUnlockStatus(tr("The database locked with unsaved changes. Those changes were discarded."), true);
    }
}

// Ends the current session before another database takes its place. Applies the same cleanup as lock().
void ModernWindow::closeCurrentDatabase()
{
    QScopedValueRollback<bool> lockingGuard(m_locking, true);
    autoType()->abort();
    stopSyncServerSubscriber();
    m_password->clear();
    clipboard()->clearCopiedText();
    m_externalMutationTimer.stop();
    m_searchDebounceTimer.stop();
    m_syncAgeTimer.stop();
    m_autoSyncTimer.stop();
    m_wakeWatchTimer.stop();
    m_queuedSyncProfile.clear();
    clearSyncRuntimeState();
    hideSyncBanner();
    m_autoSavePending = false;
    ++m_healthScanGeneration;
    m_healthScanActive = false;
    ++m_fileHashGeneration;
    cancelPendingEntryUpdates();
    m_pendingReload = false;
    m_pendingReloadTriggeredBySave = false;
    m_pendingGlobalAutoType = false;
    m_relockAfterAutoType = false;
    m_lockAfterAutoType = false;
    m_pendingGlobalAutoTypeSearch.clear();
    m_rememberedYubiKeySlot.reset();
    m_overrideYubiKeySlot.reset();
    m_hardwareKeyUserOverride = false;
    closeQuickUnlockDialog();
    AutoTypeQuickDialog::clearRecentState();
    if (std::exchange(m_pendingBrowserUnlock, false) && m_frontendHost) {
        m_frontendHost->emitDatabaseUnlockFinished(false);
    }
    if (m_session.isUnlocked()) {
        dismissVaultDialogsOnLock();
    }
#ifdef KPXC_FEATURE_SSHAGENT
    if (auto db = m_session.legacyDatabase()) {
        sshAgent()->databaseLocked(db);
    }
#endif
    if (m_searchHelpPopup) {
        m_searchHelpPopup->hide();
    }
    syncKeeShareDatabase({});
    m_session.lock();
}

// A reload replaces the Database object, so changes made in these dialogs would be lost without notice.
bool ModernWindow::closeStaleDatabaseDialogs()
{
    bool closedAny = false;
    for (const auto& dialog : {m_dbSettingsDialog, m_reportsDialog, m_htmlExportDialog}) {
        if (dialog) {
            closedAny = true;
            dialog->reject();
        }
        if (dialog) {
            dialog->close();
            dialog->deleteLater();
        }
    }
    m_dbSettingsDialog.clear();
    m_reportsDialog.clear();
    m_htmlExportDialog.clear();
    return closedAny;
}

bool ModernWindow::isSyncBlockingDatabaseChange()
{
    if (m_syncing) {
        statusBar()->showMessage(tr("Wait for the current sync or merge to finish."), 5000);
    }
    return m_syncing;
}

void ModernWindow::updateClearSearchTimer()
{
    const int minutes = config()->get(Config::Security_ClearSearchTimeout).toInt();
    if (config()->get(Config::Security_ClearSearch).toBool() && minutes > 0) {
        m_clearSearchTimer.start(minutes * 60000);
    } else {
        m_clearSearchTimer.stop();
    }
}

void ModernWindow::dismissVaultDialogsOnLock()
{
    for (auto* menu : findChildren<QMenu*>()) {
        if (menu && menu->isVisible()) {
            menu->close();
        }
    }

    if (m_generatorDialog) {
        if (auto* panel = m_generatorDialog->findChild<PasswordGeneratorPanel*>()) {
            panel->clearSecrets();
        }
        m_generatorDialog->reject();
    }

    emit vaultLocking();

    const auto isAppLevelDialog = [this](const QWidget* widget) {
        for (const QWidget* cur = widget; cur && cur != this; cur = cur->parentWidget()) {
            if (cur == m_appSettingsDialog || cur == m_aboutDialog || cur == m_updateCheckDialog) {
                return true;
            }
        }
        return false;
    };

    const auto rawDialogs = findChildren<QDialog*>();
    QList<QPointer<QDialog>> dialogGuards;
    dialogGuards.reserve(rawDialogs.size());
    for (auto* dlg : rawDialogs) {
        if (dlg && !isAppLevelDialog(dlg)) {
            dialogGuards.append(QPointer<QDialog>(dlg));
        }
    }

    // Unwind innermost nested modal dialogs first before closing outer dialogs.
    for (int i = dialogGuards.size() - 1; i >= 0; --i) {
        QDialog* dlg = dialogGuards.at(i).data();
        if (!dlg) {
            continue;
        }
        for (auto* edit : dlg->findChildren<QPlainTextEdit*>()) {
            edit->clear();
        }
        for (auto* line : dlg->findChildren<QLineEdit*>()) {
            if (line->echoMode() != QLineEdit::Normal) {
                line->clear();
            }
        }
        const bool deleteOnClose = dlg->testAttribute(Qt::WA_DeleteOnClose);
        QPointer<QDialog> stillAlive(dlg);
        dlg->reject();
        if (deleteOnClose && stillAlive) {
            stillAlive->close();
        }
    }

    const QWidget* activeModal = QApplication::activeModalWidget();
    const auto safeDeleteTracked = [activeModal](QPointer<QDialog>& tracked) {
        if (!tracked) {
            return;
        }
        bool modalInside = false;
        for (const QWidget* cur = activeModal; cur; cur = cur->parentWidget()) {
            if (cur == tracked.data()) {
                modalInside = true;
                break;
            }
        }
        if (modalInside) {
            tracked->close();
            tracked->deleteLater();
        } else {
            delete tracked.data();
        }
    };

    safeDeleteTracked(m_dbSettingsDialog);
    safeDeleteTracked(m_reportsDialog);
    safeDeleteTracked(m_totpQrDialog);
    safeDeleteTracked(m_htmlExportDialog);
}

bool ModernWindow::save()
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy()) {
        return false;
    }
    if (m_session.filePath().isEmpty()) {
        return saveAs();
    }
    if (!m_session.hasChanges()) {
        return false;
    }
    QString error;
    if (m_saveAction) {
        m_saveAction->setEnabled(false);
    }
    statusBar()->showMessage(tr("Saving database…"));
    QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
    const auto saved = m_session.save(&error);
    if (saved) {
        refreshCurrentDbFileHash();
    }
    updateSaveAction();
    if (saved) {
        statusBar()->showMessage(tr("Database saved."), 3000);
    } else {
        statusBar()->showMessage(tr("Could not save database. %1").arg(error));
    }
    return saved;
}

bool ModernWindow::saveAs()
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy()) {
        return false;
    }
    // A sync belongs to the current file. Without one, the sync itself asks for it here.
    if (!m_session.filePath().isEmpty() && isSyncBlockingDatabaseChange()) {
        return false;
    }
    auto path = QFileDialog::getSaveFileName(this, tr("Save database as"), m_path, tr("KeePass databases (*.kdbx)"));
    if (path.isEmpty()) {
        return false;
    }
    if (!path.endsWith(QLatin1String(".kdbx"), Qt::CaseInsensitive)) {
        path += QLatin1String(".kdbx");
    }

    QString error;
    const auto saved = m_session.saveAs(path, &error);
    if (saved) {
        m_path = QFileInfo(path).absoluteFilePath();
        recordRecentDatabase(m_path);
#ifdef KPXC_FEATURE_FDOSECRETS
        syncFdoSecretsBridge();
#endif
        const auto labelText = QFileInfo(m_path).fileName();
        setWindowTitle(tr("%1[*] — KeePassWM").arg(labelText));
        m_fileLabel->setText(labelText);
        updateSaveAction();
        refreshRemoteSyncContext();
        statusBar()->showMessage(tr("Database saved."), 3000);
    } else {
        statusBar()->showMessage(tr("Could not save database. %1").arg(error), 5000);
    }
    return saved;
}

void ModernWindow::scheduleAutoSave()
{
    if (!config()->get(Config::AutoSaveAfterEveryChange).toBool() || m_autoSavePending) {
        return;
    }
    m_autoSavePending = true;
    m_autoSaveListDeadline.setRemainingTime(AutoSaveListWaitMs);
    QTimer::singleShot(0, this, &ModernWindow::runAutoSave);
}

void ModernWindow::runAutoSave()
{
    // Entries cannot be read during a save. Let the list show the change first, but never hold the save back for long.
    if (m_entriesUpdating && !m_autoSaveListDeadline.hasExpired()) {
        QTimer::singleShot(AutoSaveListPollMs, this, &ModernWindow::runAutoSave);
        return;
    }
    m_autoSavePending = false;
    if (!m_session.isUnlocked() || m_session.isBusy() || m_confirming || !m_session.hasChanges()
        || m_session.filePath().isEmpty()) {
        return;
    }
    if (!config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        return;
    }
    save();
}

bool ModernWindow::confirmChanges()
{
    if (!m_session.hasChanges()) {
        return true;
    }
    QScopedValueRollback<bool> confirming(m_confirming, true);
    const auto choice = QMessageBox::question(this,
                                              tr("Unsaved changes"),
                                              tr("Save changes to the current database?"),
                                              QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel,
                                              QMessageBox::Save);
    return !m_session.hasChanges() || choice == QMessageBox::Discard || (choice == QMessageBox::Save && save());
}

bool ModernWindow::confirmDiscardDraft()
{
    if (!m_editor) {
        return true;
    }
    if (!m_editor->isDirty()) {
        cancelEdit(true);
        return true;
    }
    QScopedValueRollback<bool> confirming(m_confirming, true);
    const auto choice = QMessageBox::question(this,
                                              tr("Unsaved entry draft"),
                                              tr("Save changes to this entry?"),
                                              QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel,
                                              QMessageBox::Save);
    if (choice == QMessageBox::Save) {
        return commitEdit();
    }
    if (choice == QMessageBox::Discard) {
        cancelEdit(true);
        return true;
    }
    return false;
}

void ModernWindow::syncWithRemote(const QString& profileName)
{
    const QString targetProfile = profileName;
    if (m_autoSyncing && m_session.isUnlocked()) {
        m_queuedSyncProfile = targetProfile;
        showSyncBanner(
            QStringLiteral("syncing"), tr("Syncing '%1'…").arg(targetProfile), tr("Preparing…"), true, false);
        return;
    }
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_syncing) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    ClassicBridge::RemoteSyncResult result;
    const auto fileBefore = m_currentDbFileSha256;
    const auto shareDb = m_session.legacyDatabase();
    const auto isSessionValid = [this, shareDb] {
        return m_session.isUnlocked() && m_session.legacyDatabase() == shareDb;
    };
    {
        QScopedValueRollback<bool> syncGuard(m_syncing, true);
        m_lastSyncError.clear();
        m_lastSyncErrorProfile.clear();
        m_lastSyncProblem = ClassicBridge::SyncProblem::None;
        m_activeSyncProfile = targetProfile;
        m_activeSyncStage = tr("Syncing…");
        const auto clearActive = qScopeGuard([this] {
            m_activeSyncProfile.clear();
            m_activeSyncStage.clear();
        });

        m_syncButton->setEnabled(false);
        if (m_saveAction) {
            m_saveAction->setEnabled(false);
        }
        m_newGroupButton->setEnabled(false);
        setNewEntrySplitEnabled(false);
        updateSyncUi();
        showSyncBanner(
            QStringLiteral("syncing"), tr("Syncing '%1'…").arg(targetProfile), tr("Preparing…"), true, false);
        QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);

        const bool sharingPaused = KeeShare::instance()->setSharingEnabled(shareDb, false);
        const auto restoreSharing = qScopeGuard([shareDb, sharingPaused] {
            if (sharingPaused && shareDb) {
                KeeShare::instance()->setSharingEnabled(shareDb, true);
            }
        });

        result = ClassicBridge::syncWithRemote(
            this,
            shareDb,
            targetProfile,
            [this](QString* err) -> bool {
                if (m_session.filePath().isEmpty()) {
                    if (!saveAs()) {
                        if (err) {
                            *err = tr("Database save canceled.");
                        }
                        return false;
                    }
                    return true;
                }
                return m_session.save(err);
            },
            [this](const QString& progress) {
                m_activeSyncStage = progress;
                updateSyncUi();
                if (m_syncBannerDetail) {
                    m_syncBannerDetail->setText(progress);
                    repositionSyncBanner();
                }
                QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
            },
            isSessionValid);
    }

    updateSyncButtonsEnabled();
    if (!isSessionValid()) {
        flushPendingWakeEvent();
        hideSyncBanner();
        updateSyncUi();
        return;
    }

    if (m_session.isUnlocked()) {
        const bool editable = m_session.canEdit() && !m_session.isBusy();
        m_newGroupButton->setEnabled(editable);
        setNewEntrySplitEnabled(editable);
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        m_session.invalidateSnapshot();
        refreshGroups();
        updateEntries(m_currentEntryId);
        refreshCurrentDbFileHash(false);
    }

    m_lastSyncProblem = result.problem;
    if (result.success) {
        recordSync(targetProfile, result, fileBefore);
        const auto record = m_syncRecord.profiles.value(targetProfile);
        const qint64 nowSec = record.lastSyncEpochSec;
        const QString outcomeText = RemoteSyncState::formatOutcomeText(record.lastOutcome);
        const QString absTime = RemoteSyncState::formatAbsoluteTime(nowSec, nowSec);
        QString detail = outcomeText.isEmpty() ? absTime : QStringLiteral("%1 · %2").arg(outcomeText, absTime);
        if (result.localKeyUpdated) {
            const QString keyNote = tr("Local master key updated");
            detail = detail.isEmpty() ? keyNote : QStringLiteral("%1 · %2").arg(detail, keyNote);
        } else if (result.remoteKeyUpdated) {
            const QString keyNote = tr("Remote master key updated");
            detail = detail.isEmpty() ? keyNote : QStringLiteral("%1 · %2").arg(detail, keyNote);
        }
        showSyncBanner(
            QStringLiteral("success"), tr("Synced '%1'").arg(targetProfile), detail, false, false, {}, 15000);
    } else if (result.canceled) {
        if (!result.serverSha256.isEmpty()) {
            m_observedServerSha256.insert(targetProfile, result.serverSha256);
        }
        m_lastSyncErrorProfile = targetProfile;
        showSyncBanner(QStringLiteral("canceled"),
                       tr("Sync '%1' canceled").arg(targetProfile),
                       firstLineSummary(result.errorMessage),
                       false,
                       true,
                       {},
                       12000);
    } else {
        if (result.problem == ClassicBridge::SyncProblem::ServerFileMissing) {
            m_observedServerSha256.remove(targetProfile);
        } else if (!result.serverSha256.isEmpty()) {
            m_observedServerSha256.insert(targetProfile, result.serverSha256);
        }
        m_lastSyncError = result.errorMessage;
        m_lastSyncErrorProfile = targetProfile;
        showSyncBanner(QStringLiteral("error"),
                       tr("Sync '%1' failed").arg(targetProfile),
                       firstLineSummary(result.errorMessage),
                       false,
                       true,
                       result.errorMessage,
                       20000);
    }

    // Another target may have been synced, or the sync may have brought other settings for the main one
    updateSyncTargets();
    if (m_autoSync == AutoSync::On && targetProfile == m_mainSyncTarget && !result.canceled) {
#ifdef KPXC_FEATURE_SSHAGENT
        if (result.success && m_syncServerSubscriber) {
            m_syncServerSubscriber->resetBackoffAndReconnect(/*resumeFromHalt=*/true);
        }
#endif
        const auto decision = ContinuousSyncPolicy::onCheckFinished(m_autoSyncPolicyState,
                                                                    mainSyncTargetKind(),
                                                                    toPolicyOutcome(result),
                                                                    isLocalSyncDirty(m_mainSyncTarget),
                                                                    result.remoteStat,
                                                                    monotonicNowMs(),
                                                                    m_autoSyncPolicyConfig);
        applyAutoSyncDecision(decision, /*replaceExisting=*/true);
    } else if (m_autoSync == AutoSync::On) {
        const auto mainKind = mainSyncTargetKind();
        if (result.problem == ClassicBridge::SyncProblem::ConcurrentChange
            && !m_autoSyncPolicyState.hasRefusedOrUserError && m_autoSyncPolicyState.unreachableFailures == 0) {
            scheduleAutoSync(clampAutoSyncDelayMs(m_autoSyncPolicyConfig.concurrentChangeRetryMs));
        } else if (!m_autoSyncTimer.isActive()
                   && !(mainKind == ContinuousSyncPolicy::TargetKind::KeepasswmServer
                        && m_autoSyncPolicyState.pushSubscribed)) {
            const bool isSftp = (mainKind == ContinuousSyncPolicy::TargetKind::Sftp);
            const bool isKeepasswmServer = (mainKind == ContinuousSyncPolicy::TargetKind::KeepasswmServer);
            const qint64 fallbackDelay =
                (m_autoSyncPolicyState.hasRefusedOrUserError || (isSftp && !m_autoSyncPolicyState.lastRemoteStat.valid))
                    ? m_autoSyncPolicyConfig.fullCheckIntervalMs
                    : ((isSftp || isKeepasswmServer) ? m_autoSyncPolicyConfig.lightCheckIntervalMs
                                                     : m_autoSyncPolicyConfig.customCommandIntervalMs);
            scheduleAutoSync(clampAutoSyncDelayMs(fallbackDelay));
        }
    }
    flushPendingWakeEvent();
    updateSaveAction();
}

// fileBefore is the hash of the file that the open database was last known to match. It is recorded if the sync did not
// save, because another program can have replaced the file on disk with one that was never synced.
void ModernWindow::recordSync(const QString& profileName,
                              const ClassicBridge::RemoteSyncResult& result,
                              const QString& fileBefore)
{
    // Preserve local custom-command and SSH-agent approvals persisted during the sync or Test Download.
    const auto persisted = RemoteSyncState::loadForDatabase(m_session.filePath());
    m_syncRecord.approvedCommands = persisted.approvedCommands;
    m_syncRecord.sshAgentApprovals = persisted.sshAgentApprovals;
    m_syncRecord.lastProfile = profileName;
    RemoteSyncState::ProfileRecord record;
    record.lastSyncEpochSec = Clock::currentDateTimeUtc().toSecsSinceEpoch();
    record.syncedFileSha256 = result.savedLocalSha256.isEmpty() ? fileBefore : result.savedLocalSha256;
    record.serverFileSha256 = result.serverSha256;
    record.lastOutcome = RemoteSyncState::outcomeCode(result.localChanged,
                                                      result.downloaded ? result.remoteChanged
                                                                        : (result.remoteChanged || result.uploaded),
                                                      result.uploaded);
    m_syncRecord.profiles.insert(profileName, record);
    RemoteSyncState::saveForDatabase(m_session.filePath(), m_syncRecord);

    if (!result.serverSha256.isEmpty()) {
        m_observedServerSha256.insert(profileName, result.serverSha256);
#ifdef KPXC_FEATURE_SSHAGENT
        if (m_syncServerSubscriber && profileName == m_mainSyncTarget) {
            m_syncServerSubscriber->updateKnownServerSha256(result.serverSha256);
        }
#endif
    } else {
        m_observedServerSha256.remove(profileName);
    }
    if (!result.changes.isEmpty()) {
        m_lastSyncChanges.insert(profileName, {record.lastSyncEpochSec, result.changes});
    }

    if (!m_syncAgeTimer.isActive()) {
        m_syncAgeTimer.start();
    }
}

void ModernWindow::triggerQuickSync()
{
    if (!m_session.isUnlocked() || !m_session.canEdit()) {
        return;
    }
    if (!m_autoSyncing && (m_session.isBusy() || m_syncing)) {
        return;
    }
    updateSyncTargets();
    if (m_autoSync == AutoSync::Paused) {
        // The settings page shows the current settings and is the place to allow them again
        openDatabaseSettings(2, 0);
    } else if (!m_mainSyncTarget.isEmpty()) {
        syncWithRemote(m_mainSyncTarget);
    } else if (m_syncButton && m_syncButton->isEnabled()) {
        m_syncButton->showMenu();
    }
}

void ModernWindow::updateSyncButtonsEnabled()
{
    // A click during an automatic sync starts another one after it
    const bool enabled =
        m_session.isUnlocked() && m_session.canEdit() && !m_session.isBusy() && (!m_syncing || m_autoSyncing);
    m_syncButton->setEnabled(enabled);
}

void ModernWindow::updateSyncTargets()
{
    const auto db = m_session.legacyDatabase();
    const auto targets = ClassicBridge::remoteSyncTargets(db);
    const auto previousApprovals = m_remoteSyncApprovals;
    const QString previousMain = m_mainSyncTarget;
    const QString previousMainApproval = previousApprovals.value(previousMain);

    m_remoteSyncProfiles.clear();
    m_remoteSyncCanDownload.clear();
    m_remoteSyncIsSftp.clear();
    m_remoteSyncTransport.clear();
    m_remoteSyncApprovals.clear();
    m_remoteSyncProfiles.reserve(targets.size());
    for (const auto& target : targets) {
        m_remoteSyncProfiles.append(target.name);
        m_remoteSyncCanDownload.insert(target.name, target.canDownload);
        m_remoteSyncIsSftp.insert(target.name, target.useSftp);
        m_remoteSyncTransport.insert(target.name, target.transport);
        m_remoteSyncApprovals.insert(target.name, target.approval);
        if (!target.canDownload) {
            m_observedServerSha256.remove(target.name);
        }
        const auto prevIt = previousApprovals.constFind(target.name);
        if (prevIt != previousApprovals.constEnd() && prevIt.value() != target.approval) {
            m_observedServerSha256.remove(target.name);
            m_lastSyncChanges.remove(target.name);
        }
    }

    for (auto it = m_observedServerSha256.begin(); it != m_observedServerSha256.end();) {
        if (!m_remoteSyncCanDownload.value(it.key(), false)) {
            it = m_observedServerSha256.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_lastSyncChanges.begin(); it != m_lastSyncChanges.end();) {
        if (!m_remoteSyncApprovals.contains(it.key())) {
            it = m_lastSyncChanges.erase(it);
        } else {
            ++it;
        }
    }

    m_mainSyncTarget = RemoteSyncState::mainTarget(m_syncRecord, m_remoteSyncProfiles);
    if (m_mainSyncTarget != previousMain || m_remoteSyncApprovals.value(m_mainSyncTarget) != previousMainApproval) {
        m_autoSyncPolicyState = {};
    }
    if (m_syncRecord.autoSyncApproval.isEmpty() || m_remoteSyncProfiles.isEmpty()) {
        m_autoSync = AutoSync::Off;
    } else if (m_syncRecord.autoSyncApproval == m_remoteSyncApprovals.value(m_mainSyncTarget)) {
        m_autoSync = AutoSync::On;
    } else {
        m_autoSync = AutoSync::Paused;
    }
    if (m_autoSync != AutoSync::On) {
        m_autoSyncTimer.stop();
        m_wakeWatchTimer.stop();
    }
    syncServerSubscriberState();
}

QString ModernWindow::displayedSyncTarget() const
{
    if (!m_mainSyncTarget.isEmpty()) {
        return m_mainSyncTarget;
    }
    if (m_remoteSyncProfiles.isEmpty() || m_remoteSyncProfiles.contains(m_syncRecord.lastProfile)) {
        return m_remoteSyncProfiles.isEmpty() ? QString() : m_syncRecord.lastProfile;
    }
    return *std::max_element(
        m_remoteSyncProfiles.cbegin(), m_remoteSyncProfiles.cend(), [this](const QString& a, const QString& b) {
            return m_syncRecord.profiles.value(a).lastSyncEpochSec < m_syncRecord.profiles.value(b).lastSyncEpochSec;
        });
}

QString ModernWindow::activeDisplaySyncTarget() const
{
    if (m_syncing && !m_quietLightCheck && !m_activeSyncProfile.isEmpty()) {
        return m_activeSyncProfile;
    }
    if (m_autoSync == AutoSync::Paused) {
        return displayedSyncTarget();
    }
    if (!m_lastSyncError.isEmpty() && !m_lastSyncErrorProfile.isEmpty()) {
        return m_lastSyncErrorProfile;
    }
    return displayedSyncTarget();
}

RemoteSyncState::TargetStatusResult ModernWindow::evaluateSyncStatus(const QString& profileName,
                                                                     bool forTargetRow) const
{
    RemoteSyncState::TargetStatusInput input;
    input.record = m_syncRecord.profiles.value(profileName);
    input.currentLocalSha256 = m_currentDbFileSha256;
    input.canCheckServer = m_remoteSyncCanDownload.value(profileName, true);
    if (input.canCheckServer) {
        input.observedServerSha256 = m_observedServerSha256.value(profileName);
    }
    input.hasUnsavedChanges = m_session.hasChanges();
    input.isSyncing = !forTargetRow && m_syncing && !m_quietLightCheck
                      && (m_activeSyncProfile.isEmpty() || m_activeSyncProfile == profileName);
    input.needsApproval = (m_autoSync == AutoSync::Paused)
                          && (profileName == m_mainSyncTarget || (!forTargetRow && m_mainSyncTarget.isEmpty()));

    const bool errorMatches =
        !m_lastSyncError.isEmpty()
        && (m_lastSyncErrorProfile == profileName || (!forTargetRow && m_lastSyncErrorProfile.isEmpty()));
    input.hasError = errorMatches;
    if (errorMatches) {
        input.serverUnreachable = m_lastSyncProblem == ClassicBridge::SyncProblem::ServerUnreachable;
        input.serverFileMissing = m_lastSyncProblem == ClassicBridge::SyncProblem::ServerFileMissing;
        input.concurrentChange = m_lastSyncProblem == ClassicBridge::SyncProblem::ConcurrentChange;
        input.needsUser = m_lastSyncProblem == ClassicBridge::SyncProblem::NeedsUser;
    }
    return RemoteSyncState::evaluateTargetStatus(input);
}

QString ModernWindow::remoteSyncNote(const QString& profileName, const RemoteSyncState::ProfileRecord& record) const
{
    if (!m_remoteSyncCanDownload.value(profileName, true)) {
        return tr("This target only uploads.");
    }
    if (m_autoSync == AutoSync::On && profileName == m_mainSyncTarget) {
        if (m_remoteSyncTransport.value(profileName) == RemoteTransport::KeepasswmServer) {
            return tr("Syncs automatically with live server push while unlocked.");
        }
        return tr("Syncs automatically while unlocked.");
    }
    if (m_autoSync == AutoSync::Paused && (profileName == m_mainSyncTarget || m_mainSyncTarget.isEmpty())) {
        return tr("Automatic sync is paused until you approve the target settings.");
    }
    if (record.lastSyncEpochSec > 0 || !m_observedServerSha256.value(profileName).isEmpty()) {
        return tr("Server state is as of the last check. Automatic sync is off.");
    }
    return tr("Server state is checked when you sync. Automatic sync is off.");
}

void ModernWindow::clearSyncRuntimeState()
{
    m_lastSyncError.clear();
    m_lastSyncErrorProfile.clear();
    m_lastSyncProblem = ClassicBridge::SyncProblem::None;
    m_observedServerSha256.clear();
    m_lastSyncChanges.clear();
    m_autoSyncPolicyState = {};
    m_pendingWakeEvent.reset();
    m_quietLightCheck = false;
    m_lastWakeCheckMonoMs = -1;
    m_lastWakeCheckWallMs = 0;
    if (m_syncMenu) {
        m_syncMenu->clear();
    }
}

ContinuousSyncPolicy::TargetKind ModernWindow::mainSyncTargetKind() const
{
    switch (m_remoteSyncTransport.value(m_mainSyncTarget, RemoteTransport::CustomCommand)) {
    case RemoteTransport::KeepasswmServer:
        return ContinuousSyncPolicy::TargetKind::KeepasswmServer;
    case RemoteTransport::Sftp:
        return ContinuousSyncPolicy::TargetKind::Sftp;
    case RemoteTransport::CustomCommand:
        return ContinuousSyncPolicy::TargetKind::CustomCommand;
    }
    return ContinuousSyncPolicy::TargetKind::CustomCommand;
}

bool ModernWindow::isLocalSyncDirty(const QString& profileName) const
{
    if (m_session.hasChanges()) {
        return true;
    }
    const auto rec = m_syncRecord.profiles.value(profileName);
    if (rec.syncedFileSha256.isEmpty() || m_currentDbFileSha256.isEmpty()) {
        return true;
    }
    return m_currentDbFileSha256 != rec.syncedFileSha256;
}

qint64 ModernWindow::monotonicNowMs() const
{
    return m_autoSyncClock.isValid() ? m_autoSyncClock.elapsed() : 0;
}

// Starts the next automatic sync after this time, or earlier if one is already due earlier (unless replaceExisting)
void ModernWindow::scheduleAutoSync(int delayMs, bool replaceExisting)
{
    if (m_locking || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        m_autoSyncTimer.stop();
        m_wakeWatchTimer.stop();
        return;
    }
    if (!m_wakeWatchTimer.isActive()) {
        m_lastWakeCheckMonoMs = monotonicNowMs();
        m_lastWakeCheckWallMs = Clock::currentDateTimeUtc().toMSecsSinceEpoch();
        m_wakeWatchTimer.start();
    }
    const int clampedDelay = std::max(0, delayMs);
    if (replaceExisting || !m_autoSyncTimer.isActive() || m_autoSyncTimer.remainingTime() > clampedDelay) {
        m_autoSyncTimer.start(clampedDelay);
    }
}

void ModernWindow::applyAutoSyncDecision(const ContinuousSyncPolicy::ScheduleDecision& decision, bool replaceExisting)
{
    if (m_locking || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        m_autoSyncTimer.stop();
        m_wakeWatchTimer.stop();
        return;
    }
    if (decision.shouldSchedule) {
        scheduleAutoSync(clampAutoSyncDelayMs(decision.delayMs), replaceExisting);
    }
}

void ModernWindow::scheduleAutoSyncAfterChange()
{
    if (m_locking || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        return;
    }
    applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                        mainSyncTargetKind(),
                                                        ContinuousSyncPolicy::TriggerEvent::LocalSave,
                                                        isLocalSyncDirty(m_mainSyncTarget),
                                                        monotonicNowMs(),
                                                        m_autoSyncPolicyConfig));
}

void ModernWindow::handleWindowActivated()
{
    if (m_locking || m_syncing || m_autoSync != AutoSync::On || !m_session.isUnlocked() || !isVisible()
        || isMinimized()) {
        return;
    }
    applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                        mainSyncTargetKind(),
                                                        ContinuousSyncPolicy::TriggerEvent::WindowFocus,
                                                        isLocalSyncDirty(m_mainSyncTarget),
                                                        monotonicNowMs(),
                                                        m_autoSyncPolicyConfig));
}

void ModernWindow::onSystemPrepareForSleep(bool beforeSleep)
{
    if (!beforeSleep) {
        handleSystemWake();
    }
}

void ModernWindow::handleSystemWake()
{
    m_lastWakeCheckMonoMs = monotonicNowMs();
    m_lastWakeCheckWallMs = Clock::currentDateTimeUtc().toMSecsSinceEpoch();
    if (m_locking || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        return;
    }
#ifdef KPXC_FEATURE_SSHAGENT
    if (m_syncServerSubscriber) {
        m_syncServerSubscriber->resetBackoffAndReconnect();
    }
#endif
    if (m_syncing) {
        m_pendingWakeEvent = ContinuousSyncPolicy::TriggerEvent::SystemWake;
        return;
    }
    applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                        mainSyncTargetKind(),
                                                        ContinuousSyncPolicy::TriggerEvent::SystemWake,
                                                        isLocalSyncDirty(m_mainSyncTarget),
                                                        monotonicNowMs(),
                                                        m_autoSyncPolicyConfig));
}

void ModernWindow::flushPendingWakeEvent()
{
    const auto pending = std::exchange(m_pendingWakeEvent, std::nullopt);
    if (!pending || m_locking || m_syncing || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        return;
    }
    const bool hadUnreachable = m_autoSyncPolicyState.unreachableFailures > 0;
    applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                        mainSyncTargetKind(),
                                                        *pending,
                                                        isLocalSyncDirty(m_mainSyncTarget),
                                                        monotonicNowMs(),
                                                        m_autoSyncPolicyConfig),
                          /*replaceExisting=*/hadUnreachable);
}

void ModernWindow::checkWakeSleepGap()
{
    if (m_locking || m_autoSync != AutoSync::On || !m_session.isUnlocked()) {
        m_wakeWatchTimer.stop();
        return;
    }
    const qint64 nowMono = monotonicNowMs();
    const qint64 nowWall = Clock::currentDateTimeUtc().toMSecsSinceEpoch();
    const bool woke = ContinuousSyncPolicy::detectSleepGap(
        m_lastWakeCheckMonoMs, m_lastWakeCheckWallMs, nowMono, nowWall, WakeWatchIntervalMs, m_autoSyncPolicyConfig);
    m_lastWakeCheckMonoMs = nowMono;
    m_lastWakeCheckWallMs = nowWall;
    if (woke) {
        handleSystemWake();
    }
}

// True while a change of the database would get in the way of something the user is doing
bool ModernWindow::isUserOccupied() const
{
    if (m_editor || m_confirming || m_reloading || m_pendingReload || m_session.hasChanges()
        || QApplication::activeModalWidget() || QApplication::activePopupWidget()) {
        return true;
    }
    // Dialogs can hold pointers to entries, or settings that they write back later
    const auto windows = QApplication::topLevelWidgets();
    return std::any_of(windows.cbegin(), windows.cend(), [this](const QWidget* window) {
        return window->isVisible() && qobject_cast<const QDialog*>(window) && window != m_generatorDialog
               && window != m_appSettingsDialog && window != m_aboutDialog && window != m_updateCheckDialog;
    });
}

// A sync that nobody asked for right now: it changes nothing but the Sync button, unless the server has something new
void ModernWindow::runAutoSync()
{
    if (m_locking || !m_session.isUnlocked()) {
        return;
    }
    if (m_syncing) {
        scheduleAutoSync(clampAutoSyncDelayMs(m_autoSyncPolicyConfig.userBusyDeferMs));
        return;
    }
    if (m_session.isBusy() || !m_session.canEdit() || m_session.filePath().isEmpty() || isUserOccupied()) {
        m_autoSyncPolicyState.deferredWhileBusy = true;
        scheduleAutoSync(clampAutoSyncDelayMs(m_autoSyncPolicyConfig.userBusyDeferMs), /*replaceExisting=*/true);
        return;
    }
    updateSyncTargets();
    if (m_autoSync != AutoSync::On) {
        updateSyncUi();
        return;
    }

    const auto target = m_mainSyncTarget;
    const auto fileBefore = m_currentDbFileSha256;
    const auto db = m_session.legacyDatabase();
    // Automatic sync was allowed for this file only
    const auto isSessionValid = [this, db, path = m_session.filePath()] {
        return !m_locking && m_session.isUnlocked() && m_session.legacyDatabase() == db && m_session.filePath() == path;
    };
    bool sharingPaused = false;
    const auto resumeSharing = [&sharingPaused, db] {
        if (std::exchange(sharingPaused, false)) {
            KeeShare::instance()->setSharingEnabled(db, true);
        }
    };
    const auto selectedEntryTime = [this] {
        const auto* entry = m_session.legacyEntry(m_currentEntryId);
        return entry ? entry->timeInfo().lastModificationTime() : QDateTime();
    };
    QDateTime entryTimeBefore;

    const qint64 startedMs = monotonicNowMs();
    const auto targetKind = mainSyncTargetKind();
    const bool localDirtyBefore = isLocalSyncDirty(target);
    const auto checkKind = ContinuousSyncPolicy::decideCheckKind(
        targetKind, m_autoSyncPolicyState, localDirtyBefore, startedMs, m_autoSyncPolicyConfig);

    const auto lastSync = m_syncRecord.profiles.value(target);
    ClassicBridge::AutomaticSync automatic;
    automatic.localSha256 = lastSync.syncedFileSha256;
    automatic.serverSha256 = lastSync.serverFileSha256;
    automatic.allowStatSkip = (checkKind == ContinuousSyncPolicy::CheckKind::LightStat);
    automatic.cachedRemoteStat = m_autoSyncPolicyState.lastRemoteStat;
    automatic.lastFullSyncMs = m_autoSyncPolicyState.lastFullSyncMs;
    automatic.nowMs = startedMs;
    automatic.policyConfig = m_autoSyncPolicyConfig;
    automatic.mayMerge = [&] {
        if (!isSessionValid() || m_session.isBusy() || isUserOccupied()) {
            return false;
        }
        // Only now, so that a save by the user during the download is still shared
        sharingPaused = KeeShare::instance()->setSharingEnabled(db, false);
        entryTimeBefore = selectedEntryTime();
        return true;
    };

    ClassicBridge::RemoteSyncResult result;
    {
        QScopedValueRollback<bool> syncGuard(m_syncing, true);
        QScopedValueRollback<bool> autoGuard(m_autoSyncing, true);
        QScopedValueRollback<bool> quietGuard(m_quietLightCheck, automatic.allowStatSkip);
        m_activeSyncProfile = target;
        m_activeSyncStage = tr("Syncing…");
        if (!m_quietLightCheck) {
            updateSyncUi();
        }
        result = ClassicBridge::syncWithRemote(
            this,
            db,
            target,
            [&](QString* error) {
                // There were no unsaved changes before the merge
                const bool merged = m_session.hasChanges();
                const bool saved = m_session.save(error);
                resumeSharing();
                if (merged && isSessionValid()) {
                    // Now, because the user can start editing during the upload
                    m_customIconCache.clear();
                    m_resolvedIconCache.clear();
                    m_session.invalidateSnapshot();
                    refreshGroups(m_currentGroupId);
                    updateEntries(m_currentEntryId, selectedEntryTime() != entryTimeBefore);
                    updateSaveAction();
                }
                return saved;
            },
            [this](const QString& stage) {
                if (m_quietLightCheck) {
                    m_quietLightCheck = false;
                }
                m_activeSyncStage = stage;
                updateSyncUi();
            },
            isSessionValid,
            automatic);
        resumeSharing();
        m_activeSyncProfile.clear();
        m_activeSyncStage.clear();
    }

    // The user may have locked and unlocked meanwhile. What the new session wanted had to wait for this sync as well.
    updateSyncButtonsEnabled();
    const auto handleDeferred = qScopeGuard([this] {
        const auto queued = std::exchange(m_queuedSyncProfile, {});
        if (m_pendingReload && !m_editor) {
            m_pendingReload = false;
            handleDatabaseFileChanged(std::exchange(m_pendingReloadTriggeredBySave, false));
        }
        if (!queued.isEmpty()) {
            hideSyncBanner();
            syncWithRemote(queued);
        }
    });
    if (!isSessionValid()) {
        flushPendingWakeEvent();
        updateSyncUi();
        return;
    }

    refreshCurrentDbFileHash(false);
    const qint64 finishedMs = monotonicNowMs();
    if (result.problem == ClassicBridge::SyncProblem::Postponed) {
        if (!result.serverSha256.isEmpty()) {
            m_observedServerSha256.insert(target, result.serverSha256);
            if (m_lastSyncErrorProfile.isEmpty() || m_lastSyncErrorProfile == target) {
                m_lastSyncError.clear();
                m_lastSyncErrorProfile.clear();
                m_lastSyncProblem = ClassicBridge::SyncProblem::None;
                m_autoSyncPolicyState.unreachableFailures = 0;
                m_autoSyncPolicyState.authFailures = 0;
                m_autoSyncPolicyState.hasRefusedOrUserError = false;
            }
        }
    } else {
        m_lastSyncError = result.success ? QString() : result.errorMessage;
        m_lastSyncErrorProfile = result.success ? QString() : target;
        m_lastSyncProblem = result.problem;
        if (result.success) {
            if (result.statUnchanged) {
                // Keep quiet light checks in memory without rewriting config every 20 seconds or
                // disturbing the last-sync change summary.
                auto record = m_syncRecord.profiles.value(target);
                record.lastSyncEpochSec = Clock::currentDateTimeUtc().toSecsSinceEpoch();
                if (record.syncedFileSha256.isEmpty()) {
                    record.syncedFileSha256 = fileBefore;
                }
                if (record.serverFileSha256.isEmpty()) {
                    record.serverFileSha256 = result.serverSha256;
                }
                m_syncRecord.profiles.insert(target, record);
                if (!result.serverSha256.isEmpty()) {
                    m_observedServerSha256.insert(target, result.serverSha256);
                }
                if (!m_syncAgeTimer.isActive()) {
                    m_syncAgeTimer.start();
                }
            } else {
                recordSync(target, result, fileBefore);
            }
        } else if (result.problem == ClassicBridge::SyncProblem::ServerFileMissing) {
            m_observedServerSha256.remove(target);
        } else if (!result.serverSha256.isEmpty()) {
            m_observedServerSha256.insert(target, result.serverSha256);
        }
    }
    updateSyncTargets();
    if (m_autoSync == AutoSync::On && target == m_mainSyncTarget) {
        const auto decision = ContinuousSyncPolicy::onCheckFinished(m_autoSyncPolicyState,
                                                                    mainSyncTargetKind(),
                                                                    toPolicyOutcome(result),
                                                                    isLocalSyncDirty(target),
                                                                    result.remoteStat,
                                                                    finishedMs,
                                                                    m_autoSyncPolicyConfig);
        applyAutoSyncDecision(decision, /*replaceExisting=*/true);
    }
    flushPendingWakeEvent();
    updateSaveAction();
    updateSyncUi();
}

void ModernWindow::mergeFromDatabase()
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || isSyncBlockingDatabaseChange()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    bool changed = false;
    QString message;
    bool merged = false;
    {
        QScopedValueRollback<bool> syncGuard(m_syncing, true);
        m_syncButton->setEnabled(false);
        if (m_saveAction) {
            m_saveAction->setEnabled(false);
        }
        m_newGroupButton->setEnabled(false);
        setNewEntrySplitEnabled(false);

        const auto shareDb = m_session.legacyDatabase();
        const bool sharingPaused = KeeShare::instance()->setSharingEnabled(shareDb, false);
        const auto restoreSharing = qScopeGuard([shareDb, sharingPaused] {
            if (sharingPaused && shareDb) {
                KeeShare::instance()->setSharingEnabled(shareDb, true);
            }
        });

        merged = ClassicBridge::mergeDatabaseFromFile(this, shareDb, {}, &changed, &message);
    }

    if (m_session.isUnlocked()) {
        const bool editable = m_session.canEdit() && !m_session.isBusy();
        updateSyncButtonsEnabled();
        m_newGroupButton->setEnabled(editable);
        setNewEntrySplitEnabled(editable);
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        m_session.invalidateSnapshot();
        refreshGroups();
        updateEntries(m_currentEntryId);
        refreshCurrentDbFileHash();
        updateSaveAction();
        if (merged && changed && config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
            save();
        }
        flushPendingWakeEvent();
    }

    if (merged && !message.isEmpty()) {
        statusBar()->showMessage(message, 5000);
    } else if (!merged && !message.isEmpty()) {
        statusBar()->showMessage(message, 6000);
        MessageBox::warning(this, tr("Merge Failed"), message.toHtmlEscaped());
    }
}

void ModernWindow::refreshRemoteSyncContext()
{
    if (!m_session.isUnlocked()) {
        stopSyncServerSubscriber();
        m_remoteSyncProfiles.clear();
        m_remoteSyncCanDownload.clear();
        m_remoteSyncIsSftp.clear();
        m_remoteSyncTransport.clear();
        m_remoteSyncApprovals.clear();
        m_syncRecord = {};
        m_syncContextDbKey.clear();
        m_currentDbFileSha256.clear();
        clearSyncRuntimeState();
        m_syncAgeTimer.stop();
        m_autoSyncTimer.stop();
        m_wakeWatchTimer.stop();
        updateSyncTargets();
        updateSyncUi();
        return;
    }

    const QString dbKey = RemoteSyncState::normalizeDatabaseKey(m_session.filePath());
    if (dbKey != m_syncContextDbKey) {
        stopSyncServerSubscriber();
        clearSyncRuntimeState();
        m_syncContextDbKey = dbKey;
    }

    m_syncRecord = RemoteSyncState::loadForDatabase(m_session.filePath());
    updateSyncTargets();
    refreshCurrentDbFileHash();
    applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                        mainSyncTargetKind(),
                                                        ContinuousSyncPolicy::TriggerEvent::Unlock,
                                                        isLocalSyncDirty(m_mainSyncTarget),
                                                        monotonicNowMs(),
                                                        m_autoSyncPolicyConfig));
    syncServerSubscriberState();
    if (!m_remoteSyncProfiles.isEmpty()) {
        if (!m_syncAgeTimer.isActive()) {
            m_syncAgeTimer.start();
        }
    } else {
        m_syncAgeTimer.stop();
    }
    updateSyncUi();
}

void ModernWindow::stopSyncServerSubscriber()
{
    m_autoSyncPolicyState.pushSubscribed = false;
#ifdef KPXC_FEATURE_SSHAGENT
    if (m_syncServerSubscriber) {
        m_syncServerSubscriber->stop();
    }
#endif
}

void ModernWindow::syncServerSubscriberState()
{
#ifdef KPXC_FEATURE_SSHAGENT
    if (!m_syncServerSubscriber) {
        return;
    }
    if (m_locking || !m_session.isUnlocked() || m_autoSync != AutoSync::On || m_mainSyncTarget.isEmpty()
        || m_remoteSyncTransport.value(m_mainSyncTarget) != RemoteTransport::KeepasswmServer) {
        stopSyncServerSubscriber();
        return;
    }
    const auto db = m_session.legacyDatabase();
    const auto params = ClassicBridge::remoteSyncTargetParams(db, m_mainSyncTarget);
    if (!params || !params->usesKeepasswmServer()) {
        stopSyncServerSubscriber();
        return;
    }
    const QString approval = m_remoteSyncApprovals.value(m_mainSyncTarget);
    const QString knownServerSha = m_syncRecord.profiles.value(m_mainSyncTarget).serverFileSha256;
    const QString path = m_session.filePath();
    m_syncServerSubscriber->start(*params, db, m_mainSyncTarget, approval, knownServerSha, [this, db, path] {
        return !m_locking && m_session.isUnlocked() && m_autoSync == AutoSync::On && m_session.legacyDatabase() == db
               && m_session.filePath() == path;
    });
    m_autoSyncPolicyState.pushSubscribed = m_syncServerSubscriber->isHealthy();
#endif
}

void ModernWindow::refreshCurrentDbFileHash(bool allowAsync)
{
    const quint64 generation = ++m_fileHashGeneration;
    if (!m_session.isUnlocked() || m_session.filePath().isEmpty()) {
        m_currentDbFileSha256.clear();
        return;
    }

    const QString path = m_session.filePath();
    if (!allowAsync || QFileInfo(path).size() < 512 * 1024) {
        m_currentDbFileSha256 = RemoteSyncState::computeFileSha256(path);
        return;
    }

    AsyncTask::runThenCallback([path]() { return RemoteSyncState::computeFileSha256(path); },
                               this,
                               [this, generation, path](const QString& sha256) {
                                   if (generation != m_fileHashGeneration || !m_session.isUnlocked()
                                       || m_session.filePath() != path) {
                                       return;
                                   }
                                   m_currentDbFileSha256 = sha256;
                                   updateSyncUi();
                               });
}

void ModernWindow::updateSyncUi()
{
    if (!m_syncButton) {
        return;
    }

    const qint64 nowSec = Clock::currentDateTimeUtc().toSecsSinceEpoch();

    QString stateStr = QStringLiteral("none");
    QString buttonText = tr("Sync");
    QString accessibleSummary = tr("Sync");
    QString tooltip;

    if (!m_syncing && !m_session.isUnlocked()) {
        tooltip = tr("Unlock a database to use Remote Sync (Ctrl+Shift+S)");
    } else if (!m_syncing && m_remoteSyncProfiles.isEmpty() && m_lastSyncError.isEmpty()) {
        tooltip = tr("Set up Remote Sync (Ctrl+Shift+S)");
    } else {
        const QString profile = activeDisplaySyncTarget();
        const auto rec = m_syncRecord.profiles.value(profile);
        const auto evaluated = evaluateSyncStatus(profile);
        stateStr = RemoteSyncState::statusStateProperty(evaluated.status);

        const QString rel = RemoteSyncState::formatRelativeTime(rec.lastSyncEpochSec, nowSec);
        const QString compactRel = RemoteSyncState::formatCompactRelativeTime(rec.lastSyncEpochSec, nowSec);
        const QString compactFallback = compactRel.isEmpty() ? QStringLiteral("--") : compactRel;
        const QString abs = RemoteSyncState::formatAbsoluteTime(rec.lastSyncEpochSec, nowSec);
        const QString title = RemoteSyncState::statusTitle(evaluated.status);
        const QString note = remoteSyncNote(profile, rec);
        const bool canCheckServer = m_remoteSyncCanDownload.value(profile, true);

        QStringList lines;
        switch (evaluated.status) {
        case RemoteSyncState::TargetStatus::Syncing: {
            buttonText = QStringLiteral("…");
            const QString stage = m_activeSyncStage.isEmpty() ? tr("Syncing…") : m_activeSyncStage;
            accessibleSummary = stage;
            lines << (profile.isEmpty() ? stage : tr("Syncing '%1' (%2)").arg(profile, stage));
            break;
        }
        case RemoteSyncState::TargetStatus::NeedsApproval:
            buttonText = compactFallback;
            accessibleSummary = title;
            lines << tr("Automatic sync is paused because the sync target changed since you allowed it.");
            lines << tr("Open Sync to review its settings and allow it again.");
            break;
        case RemoteSyncState::TargetStatus::ServerUnreachable:
        case RemoteSyncState::TargetStatus::ServerFileMissing:
        case RemoteSyncState::TargetStatus::ConcurrentChange:
        case RemoteSyncState::TargetStatus::NeedsUser:
        case RemoteSyncState::TargetStatus::Error:
            buttonText = compactFallback;
            accessibleSummary = title;
            lines << (profile.isEmpty() ? title : tr("Remote Sync '%1': %2").arg(profile, title));
            lines << firstLineSummary(m_lastSyncError);
            if (rec.lastSyncEpochSec > 0) {
                lines << tr("Last successful sync: %1 (%2)").arg(rel, abs);
            }
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        case RemoteSyncState::TargetStatus::NeverSynced:
            buttonText = QStringLiteral("--");
            accessibleSummary = title;
            lines << tr("Remote Sync profile: %1").arg(profile);
            lines << tr("Not synced yet from this device");
            lines << note;
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        case RemoteSyncState::TargetStatus::Synced: {
            buttonText = compactFallback;
            accessibleSummary = tr("Synced · %1").arg(rel);
            const QString outcome = canCheckServer ? RemoteSyncState::formatOutcomeText(rec.lastOutcome) : QString();
            lines << tr("Remote Sync profile: %1").arg(profile);
            lines
                << tr("Status: %1%2").arg(title, outcome.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(outcome));
            lines << tr("Last synced: %1 (%2)").arg(rel, abs);
            lines << note;
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        }
        case RemoteSyncState::TargetStatus::LocalChanged:
            buttonText = compactFallback;
            accessibleSummary = tr("%1 · %2").arg(title, rel);
            lines << tr("Remote Sync profile: %1").arg(profile);
            lines << tr("Status: %1").arg(title);
            lines << (m_session.hasChanges() ? tr("Unsaved local changes pending")
                                             : tr("Saved local changes not yet uploaded"));
            lines << tr("Last synced: %1 (%2)").arg(rel, abs);
            lines << note;
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        case RemoteSyncState::TargetStatus::ServerChanged:
            buttonText = compactFallback;
            accessibleSummary = tr("%1 · %2").arg(title, rel);
            lines << tr("Remote Sync profile: %1").arg(profile);
            lines << tr("Status: %1").arg(title);
            lines << tr("Last synced: %1 (%2)").arg(rel, abs);
            lines << note;
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        case RemoteSyncState::TargetStatus::BothChanged:
            buttonText = compactFallback;
            accessibleSummary = tr("%1 · %2").arg(title, rel);
            lines << tr("Remote Sync profile: %1").arg(profile);
            lines << tr("Status: %1").arg(title);
            lines << (m_session.hasChanges() ? tr("Unsaved local changes will be merged with the server")
                                             : tr("Saved local changes will be merged with the server"));
            lines << tr("Last synced: %1 (%2)").arg(rel, abs);
            lines << note;
            lines << tr("Shortcut: Ctrl+Shift+S");
            break;
        }
        tooltip = lines.join(QLatin1Char('\n'));
    }

    setSyncButtonText(buttonText);
    if (m_syncButton->accessibleName() != accessibleSummary) {
        m_syncButton->setAccessibleName(accessibleSummary);
    }
    const auto safeTooltip = ModernTheme::plainToolTip(tooltip);
    if (m_syncButton->toolTip() != safeTooltip) {
        m_syncButton->setToolTip(safeTooltip);
    }
    const bool stateChanged = m_syncButton->property("syncState").toString() != stateStr;
    if (stateChanged) {
        m_syncButton->setProperty("syncState", stateStr);
        repolishWidget(m_syncButton);
    }
    if (stateChanged || m_syncButton->icon().isNull()) {
        m_syncButton->setIcon(ModernTheme::syncStatusIcon(stateStr, ModernTheme::colors(palette())));
    }
    if (m_syncBanner && m_syncBanner->isVisible()) {
        repositionSyncBanner();
    }
}

void ModernWindow::showSyncBanner(const QString& state,
                                  const QString& title,
                                  const QString& detail,
                                  bool showProgress,
                                  bool showRetry,
                                  const QString& fullError,
                                  int autoHideMs)
{
    if (!m_syncBanner) {
        return;
    }
    m_syncBannerTimer.stop();
    m_bannerFullError = fullError;
    if (m_syncBanner->property("bannerState").toString() != state) {
        m_syncBanner->setProperty("bannerState", state);
        repolishWidget(m_syncBanner);
    }
    m_syncBannerTitle->setText(title);
    m_syncBannerDetail->setText(detail);
    m_syncBannerProgress->setVisible(showProgress);
    m_syncBannerRetryButton->setVisible(showRetry && !m_lastSyncErrorProfile.isEmpty());
    const bool hasExtraDetails =
        !fullError.isEmpty() && (fullError.contains(QLatin1Char('\n')) || fullError.length() > 110);
    m_syncBannerDetailsButton->setVisible(hasExtraDetails);
    m_syncBannerDismissButton->setVisible(!showProgress);
    m_syncBannerAutoHideMs = autoHideMs;
    m_syncBanner->setProperty("autoHideActive", autoHideMs > 0);
    m_syncBanner->setVisible(true);
    repositionSyncBanner();
    if (autoHideMs > 0) {
        m_syncBannerTimer.start(autoHideMs);
    } else {
        m_syncBannerTimer.stop();
    }
}

void ModernWindow::hideSyncBanner()
{
    m_syncBannerTimer.stop();
    m_syncBannerAutoHideMs = 0;
    m_bannerFullError.clear();
    if (m_syncBanner) {
        m_syncBanner->setProperty("autoHideActive", false);
        m_syncBanner->setVisible(false);
    }
#ifdef KPXC_FEATURE_UPDATES
    repositionUpdateBanner();
#endif
}

void ModernWindow::repositionSyncBanner()
{
    if (!m_syncBanner || !m_body || !m_syncBanner->isVisible()) {
        return;
    }

    constexpr int Margin = 16;
    const int availW = std::max(240, m_body->width() - Margin * 2);
    const int maxW = std::min(availW, 540);

    m_syncBanner->ensurePolished();
    m_syncBanner->setMaximumWidth(maxW);
    if (auto* bl = m_syncBanner->layout()) {
        bl->activate();
    }

    const QSize hint = m_syncBanner->sizeHint();
    const int targetW = std::min(maxW, std::max(280, hint.width()));
    const int targetH = m_syncBanner->hasHeightForWidth()
                            ? std::max(hint.height(), m_syncBanner->heightForWidth(targetW))
                            : hint.height();
    m_syncBanner->resize(targetW, targetH);

    const int x = std::max(Margin, m_body->width() - targetW - Margin);
    const int y = std::max(Margin, m_body->height() - targetH - 14);
    m_syncBanner->move(x, y);
    m_syncBanner->raise();
#ifdef KPXC_FEATURE_UPDATES
    repositionUpdateBanner();
#endif
}

void ModernWindow::showSyncErrorDetails()
{
    if (m_bannerFullError.isEmpty()) {
        return;
    }
    const QString profile = m_lastSyncErrorProfile.isEmpty() ? m_activeSyncProfile : m_lastSyncErrorProfile;
    const QString msg =
        profile.isEmpty() ? m_bannerFullError : tr("Remote sync '%1' failed:\n%2").arg(profile, m_bannerFullError);
    MessageBox::warning(this, tr("Remote Sync Failed"), msg.toHtmlEscaped());
}

void ModernWindow::openGeneratorDialog()
{
    if (m_generatorDialog) {
        m_generatorDialog->showNormal();
        m_generatorDialog->raise();
        m_generatorDialog->activateWindow();
        return;
    }

    auto* dialog = new QDialog(this);
    m_generatorDialog = dialog;
    dialog->setObjectName(QStringLiteral("modernDialog"));
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(tr("Password generator"));
    dialog->resize(480, 320);
    dialog->setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(dialog);
    layout->setContentsMargins(16, 16, 16, 16);
    auto* panel = new PasswordGeneratorPanel(PasswordGeneratorPanel::Mode::Standalone, dialog);
    layout->addWidget(panel);

    connect(panel, &PasswordGeneratorPanel::closeRequested, dialog, &QDialog::accept);
    connect(dialog, &QDialog::finished, panel, &PasswordGeneratorPanel::clearSecrets);
    dialog->show();
}

void ModernWindow::openApplicationSettings()
{
    if (m_appSettingsDialog) {
        m_appSettingsDialog->showNormal();
        m_appSettingsDialog->raise();
        m_appSettingsDialog->activateWindow();
        return;
    }

    m_appSettingsDialog = ClassicBridge::createApplicationSettingsDialog(
        this,
        [this] { applySettingsChanges(); },
        [this](const QString& message) { restartApp(message); }
#ifdef KPXC_FEATURE_FDOSECRETS
        ,
        m_fdoSecretsPlugin.data()
#endif
    );
    if (m_appSettingsDialog) {
        m_appSettingsDialog->show();
    }
}

void ModernWindow::openDatabaseSettings(int initialPage, int securityTab)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || m_confirming || !confirmDiscardDraft()) {
        return;
    }
    if (m_dbSettingsDialog) {
        m_dbSettingsDialog->showNormal();
        m_dbSettingsDialog->raise();
        m_dbSettingsDialog->activateWindow();
        return;
    }

    m_dbSettingsDialog = ClassicBridge::createDatabaseSettingsDialog(
        this, m_session.legacyDatabase(), initialPage, securityTab, [this](bool accepted) {
            if (!m_session.isUnlocked()) {
                return;
            }
            if (!accepted) {
                if (m_session.hasChanges()) {
                    updateSaveAction();
                    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
                        save();
                    }
                }
                return;
            }
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            m_session.invalidateSnapshot();
            updateSaveAction();
            if (config()->get(Config::AutoSaveAfterEveryChange).toBool() && m_session.hasChanges()) {
                save();
            }
            refreshGroups();
            updateEntries(m_currentEntryId);
            refreshRemoteSyncContext();
        });
    if (m_dbSettingsDialog) {
        m_dbSettingsDialog->show();
    }
}

void ModernWindow::openDatabaseReports()
{
    if (!m_session.isUnlocked() || m_session.isBusy() || m_confirming || !confirmDiscardDraft()) {
        return;
    }
    if (m_reportsDialog) {
        m_reportsDialog->showNormal();
        m_reportsDialog->raise();
        m_reportsDialog->activateWindow();
        return;
    }

    m_reportsDialog = ClassicBridge::createReportsDialog(this, m_session.legacyDatabase(), [this] {
        if (!m_session.isUnlocked() || m_session.isBusy()) {
            return;
        }
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        m_session.invalidateSnapshot();
        updateSaveAction();
        if (config()->get(Config::AutoSaveAfterEveryChange).toBool() && m_session.hasChanges()) {
            save();
        }
        refreshGroups();
        updateEntries(m_currentEntryId);
    });
    if (m_reportsDialog) {
        m_reportsDialog->show();
    }
}

void ModernWindow::exportCsv()
{
    if (!m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    QString error;
    if (ClassicBridge::exportDatabaseCsv(this, m_session.legacyDatabase(), &error)) {
        statusBar()->showMessage(tr("Exported database to CSV."), 3000);
    } else if (!error.isEmpty()) {
        statusBar()->showMessage(error, 5000);
    }
}

void ModernWindow::exportHtml()
{
    if (!m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    if (m_htmlExportDialog) {
        m_htmlExportDialog->showNormal();
        m_htmlExportDialog->raise();
        m_htmlExportDialog->activateWindow();
        return;
    }
    m_htmlExportDialog =
        ClassicBridge::exportDatabaseHtml(this, m_session.legacyDatabase(), [this](const QString& error) {
            statusBar()->showMessage(tr("Export failed: %1").arg(error), 5000);
        });
}

void ModernWindow::exportXml()
{
    if (!m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    QString error;
    if (ClassicBridge::exportDatabaseXml(this, m_session.legacyDatabase(), &error)) {
        statusBar()->showMessage(tr("Exported database to XML."), 3000);
    } else if (!error.isEmpty()) {
        statusBar()->showMessage(error, 5000);
    }
}

void ModernWindow::openAboutDialog()
{
    if (m_aboutDialog) {
        m_aboutDialog->showNormal();
        m_aboutDialog->raise();
        m_aboutDialog->activateWindow();
        return;
    }
    m_aboutDialog = ClassicBridge::createAboutDialog(this);
    if (m_aboutDialog) {
        m_aboutDialog->show();
    }
}

void ModernWindow::switchTheme(const QString& theme)
{
    config()->set(Config::GUI_ApplicationTheme, theme);
    config()->sync();
    if ((theme == QLatin1String("classic") || m_startupTheme == QLatin1String("classic")) && theme != m_startupTheme) {
        updateThemeMenu();
        restartApp(tr("You must restart the application to apply this theme. Would you like to restart now?"));
    } else {
        kpxcApp->applyTheme();
        applySettingsChanges();
    }
}

void ModernWindow::switchInterface(const QString& interfaceName)
{
    const auto active = kpxcApp ? kpxcApp->activeGuiInterface() : QStringLiteral("modern");
    GuiFrontendRegistry::persistId(interfaceName);
    updateThemeMenu();
    const auto* desc = GuiFrontendRegistry::find(interfaceName);
    const auto label = desc ? desc->displayName : interfaceName;
    if (interfaceName != active) {
        restartApp(tr("You must restart the application to switch to the %1 interface. Would you like to restart now?")
                       .arg(label));
    } else {
        statusBar()->showMessage(tr("%1 interface saved as default.").arg(label), 3000);
    }
}

void ModernWindow::restartApp(const QString& message)
{
    const auto ans = MessageBox::question(
        this, tr("Restart Application?"), message, MessageBox::Yes | MessageBox::No, MessageBox::Yes);
    if (ans == MessageBox::Yes) {
        m_restartRequested = true;
        close();
    } else {
        m_restartRequested = false;
    }
}

void ModernWindow::updateSaveAction()
{
    const bool needsSave = m_session.hasChanges() || (m_session.isUnlocked() && m_session.filePath().isEmpty());
    if (m_saveAction) {
        m_saveAction->setEnabled(needsSave && m_session.canEdit() && !m_session.isBusy());
    }
    setWindowModified(m_session.hasChanges());
    updateSyncUi();
}

void ModernWindow::refreshGroups(const QUuid& selectGroupId)
{
    m_rootPopCandidate = nullptr;
    if (!selectGroupId.isNull()) {
        m_activeSmartFilter = VaultSession::SmartFilter::None;
        m_currentGroupId = selectGroupId;
        m_activeTag.clear();
        m_activeTemplateId.clear();
        m_foldersExpanded = true;
    } else if (m_activeSmartFilter == VaultSession::SmartFilter::None && !m_currentGroupId.isNull()) {
        m_foldersExpanded = true;
    }

    const QSignalBlocker blocker(m_groups);
    m_groups->setUpdatesEnabled(false);
    const auto restoreGroupUpdates = qScopeGuard([this] { m_groups->setUpdatesEnabled(true); });
    m_groups->clear();

    const auto addSection = [&](const QString& title, bool collapsible = false, bool expanded = false) {
        auto* header = new QTreeWidgetItem(QStringList{title});
        header->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::SectionHeader));
        header->setData(0, ModernTheme::CollapsibleRole, collapsible);
        header->setData(0, ModernTheme::ExpandedRole, expanded);
        header->setFlags(collapsible ? Qt::ItemIsEnabled : Qt::NoItemFlags);
        m_groups->addTopLevelItem(header);
        return header;
    };

    const auto addSmartItem = [&](const QString& title, VaultSession::SmartFilter smart, const QIcon& icon, int count) {
        auto* item = new QTreeWidgetItem(QStringList{title});
        item->setIcon(0, icon);
        item->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::SmartFilter));
        item->setData(0, ModernTheme::SmartFilterRole, static_cast<int>(smart));
        item->setData(0, ModernTheme::CountRole, count);
        m_groups->addTopLevelItem(item);
        return item;
    };

    bool weakCountComplete = true;
    const auto stats = m_session.summaryFast(&weakCountComplete);
    const auto allGroups = m_session.groups();
    bool hasRecycledGroups = false;
    for (const auto& group : allGroups) {
        if (group.isRecycled) {
            hasRecycledGroups = true;
            break;
        }
    }

    const bool isDark = ModernTheme::colors(QApplication::palette()).dark;
    const auto favIcon = stats.favoriteEntries > 0
                             ? QIcon(QStringLiteral(":/modern/icons/star-filled.svg"))
                             : QIcon(isDark ? QStringLiteral(":/modern/icons/star-outline-dark.svg")
                                            : QStringLiteral(":/modern/icons/star-outline-light.svg"));

    // 1. Top items
    addSmartItem(tr("All Items"),
                 VaultSession::SmartFilter::AllItems,
                 icons()->icon(QStringLiteral("database-search")),
                 stats.totalEntries);
    addSmartItem(tr("Favorites"), VaultSession::SmartFilter::Favorites, favIcon, stats.favoriteEntries);

    // 2. Item Types & Templates
    addSection(tr("Item Types & Templates"));
    addSmartItem(tr("Logins"),
                 VaultSession::SmartFilter::Logins,
                 makeSidebarIcon({}, resolveIcon(0, {}, false, IconSize::Default), false),
                 stats.loginEntries);
    addSmartItem(tr("Two-Factor (2FA)"),
                 VaultSession::SmartFilter::WithTotp,
                 icons()->icon(QStringLiteral("totp")),
                 stats.totpEntries);
    addSmartItem(tr("Passkeys"),
                 VaultSession::SmartFilter::Passkeys,
                 icons()->icon(QStringLiteral("passkey")),
                 stats.passkeyEntries);

    const auto availableTemplates = m_session.templates();
    for (const auto& tmpl : availableTemplates) {
        auto* item = new QTreeWidgetItem(QStringList{tmpl.name});
        item->setIcon(0,
                      makeSidebarIcon(
                          tmpl.iconUuid, resolveIcon(tmpl.iconNumber, tmpl.iconUuid, false, IconSize::Default), false));
        item->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Template));
        item->setData(0, ModernTheme::SmartFilterRole, static_cast<int>(VaultSession::SmartFilter::Template));
        item->setData(0, ModernTheme::TemplateIdRole, tmpl.id);
        item->setData(0, ModernTheme::CountRole, stats.templateCounts.value(tmpl.id, 0));
        m_groups->addTopLevelItem(item);
    }

    auto* manageTemplatesItem = new QTreeWidgetItem(QStringList{tr("Manage Templates…")});
    manageTemplatesItem->setIcon(0, icons()->icon(QStringLiteral("entry-edit")));
    manageTemplatesItem->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Action));
    manageTemplatesItem->setData(0, ModernTheme::ActionIdRole, QStringLiteral("manage_templates"));
    manageTemplatesItem->setFlags(Qt::ItemIsEnabled);
    m_groups->addTopLevelItem(manageTemplatesItem);

    // 3. Collapsible Folders (system Templates group and Recycle Bin hidden)
    auto* foldersHeader = addSection(tr("Folders"), true, m_foldersExpanded);
    const auto legacyDb = m_session.legacyDatabase();
    QHash<QUuid, QTreeWidgetItem*> items;
    QSet<QUuid> skippedSystemGroups;
    QList<VaultSession::GroupItem> recycledGroups;
    int visibleUserFolders = 0;

    for (const auto& group : allGroups) {
        if (group.isRecycleBin) {
            continue;
        }
        if (group.isRecycled) {
            recycledGroups.append(group);
            continue;
        }
        if (group.isTemplatesGroup || skippedSystemGroups.contains(group.parent)) {
            skippedSystemGroups.insert(group.id);
            continue;
        }

        auto* item = new QTreeWidgetItem(QStringList{group.name});
        auto iconPixmap = resolveIcon(group.iconNumber, group.iconUuid, false, IconSize::Default);
        bool hasOverlayBadge = false;
        if (const auto* rawGroup = legacyDb ? legacyDb->rootGroup()->findGroupByUuid(group.id) : nullptr) {
            if (KeeShare::isShared(rawGroup)) {
                iconPixmap = KeeShare::indicatorBadge(rawGroup, iconPixmap);
                hasOverlayBadge = true;
                const auto shareLabel = KeeShare::sharingLabel(rawGroup);
                if (!shareLabel.isEmpty()) {
                    item->setToolTip(0, ModernTheme::plainToolTip(shareLabel));
                }
            }
        }
        item->setIcon(0, makeSidebarIcon(group.iconUuid, iconPixmap, hasOverlayBadge));
        item->setData(0, Qt::UserRole, group.id);
        item->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Group));
        item->setData(0, ModernTheme::SmartFilterRole, static_cast<int>(VaultSession::SmartFilter::None));
        item->setData(0, ModernTheme::CountRole, group.entryCount);
        item->setData(0, ModernTheme::RecycledRole, false);

        if (auto* parent = items.value(group.parent)) {
            parent->addChild(item);
        } else {
            item->setData(0, ModernTheme::FolderSectionItemRole, true);
            m_groups->addTopLevelItem(item);
            item->setHidden(!m_foldersExpanded);
        }
        if (!group.isRoot) {
            ++visibleUserFolders;
        }
        items.insert(group.id, item);
    }
    foldersHeader->setData(0, ModernTheme::CountRole, visibleUserFolders);

    auto* newFolderItem = new QTreeWidgetItem(QStringList{tr("+ New Folder…")});
    newFolderItem->setIcon(0, icons()->icon(QStringLiteral("group-new")));
    newFolderItem->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Action));
    newFolderItem->setData(0, ModernTheme::ActionIdRole, QStringLiteral("new_folder"));
    newFolderItem->setData(0, ModernTheme::FolderSectionItemRole, true);
    newFolderItem->setFlags(Qt::ItemIsEnabled);
    m_groups->addTopLevelItem(newFolderItem);
    newFolderItem->setHidden(!m_foldersExpanded);

    // 4. Tags (Favorite already excluded in VaultSession::tagItems)
    const auto tagList = m_session.tagItems();
    if (!tagList.isEmpty()) {
        addSection(tr("Tags"));
        for (const auto& tag : tagList) {
            auto* item = new QTreeWidgetItem(QStringList{tag.name});
            item->setIcon(0, icons()->icon(QStringLiteral("tag")));
            item->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Tag));
            item->setData(0, ModernTheme::SmartFilterRole, static_cast<int>(VaultSession::SmartFilter::Tag));
            item->setData(0, ModernTheme::TagNameRole, tag.name);
            item->setData(0, ModernTheme::CountRole, tag.count);
            m_groups->addTopLevelItem(item);
        }
    }

    // 5. Watchtower & Trash
    addSection(tr("Watchtower & Trash"));
    auto* weakItem = addSmartItem(tr("Weak Passwords"),
                                  VaultSession::SmartFilter::Weak,
                                  icons()->icon(QStringLiteral("health")),
                                  stats.weakEntries);
    weakItem->setData(0, ModernTheme::WarnCountRole, true);

    auto* reusedItem = addSmartItem(tr("Reused Passwords"),
                                    VaultSession::SmartFilter::Reused,
                                    icons()->icon(QStringLiteral("entry-clone")),
                                    stats.reusedEntries);
    reusedItem->setData(0, ModernTheme::DangerCountRole, true);

    auto* expiredItem = addSmartItem(tr("Expired"),
                                     VaultSession::SmartFilter::Expired,
                                     icons()->icon(QStringLiteral("entry-expire")),
                                     stats.expiredEntries);
    expiredItem->setData(0, ModernTheme::DangerCountRole, true);

    auto* expiringSoonItem = addSmartItem(tr("Expiring Within 30 Days"),
                                          VaultSession::SmartFilter::ExpiringSoon,
                                          icons()->icon(QStringLiteral("dialog-warning")),
                                          stats.expiringSoonEntries);
    expiringSoonItem->setData(0, ModernTheme::WarnCountRole, true);

    QTreeWidgetItem* recycleBinItem = nullptr;
    if (m_session.recycleBinEnabled() || stats.recycledEntries > 0 || hasRecycledGroups) {
        recycleBinItem = addSmartItem(tr("Recycle Bin"),
                                      VaultSession::SmartFilter::RecycleBin,
                                      icons()->icon(QStringLiteral("trash")),
                                      stats.recycledEntries);
    }

    for (const auto& group : recycledGroups) {
        auto* item = new QTreeWidgetItem(QStringList{group.name});
        auto iconPixmap = resolveIcon(group.iconNumber, group.iconUuid, false, IconSize::Default);
        item->setIcon(0, makeSidebarIcon(group.iconUuid, iconPixmap, false));
        item->setData(0, Qt::UserRole, group.id);
        item->setData(0, ModernTheme::KindRole, static_cast<int>(ModernTheme::SidebarKind::Group));
        item->setData(0, ModernTheme::SmartFilterRole, static_cast<int>(VaultSession::SmartFilter::None));
        item->setData(0, ModernTheme::CountRole, group.entryCount);
        item->setData(0, ModernTheme::RecycledRole, true);
        if (auto* parent = items.value(group.parent)) {
            parent->addChild(item);
        } else if (recycleBinItem) {
            recycleBinItem->addChild(item);
        } else {
            m_groups->addTopLevelItem(item);
        }
        items.insert(group.id, item);
    }

    m_groups->expandToDepth(1);

    auto* target = findSidebarTarget(m_groups, m_activeSmartFilter, m_currentGroupId, m_activeTag, m_activeTemplateId);
    if (!target) {
        m_activeSmartFilter = VaultSession::SmartFilter::AllItems;
        m_currentGroupId = QUuid();
        m_activeTag.clear();
        m_activeTemplateId.clear();
        target = findSidebarTarget(m_groups, m_activeSmartFilter, {}, {});
    }
    if (target) {
        if (static_cast<ModernTheme::SidebarKind>(target->data(0, ModernTheme::KindRole).toInt())
                == ModernTheme::SidebarKind::Group
            && !target->data(0, ModernTheme::RecycledRole).toBool() && !m_foldersExpanded) {
            setFoldersSectionExpanded(true);
        }
        for (auto* p = target->parent(); p; p = p->parent()) {
            m_groups->expandItem(p);
        }
        m_groups->setCurrentItem(target);
    }
    updateSearchPlaceholder();
    rebuildQuickFilterChips();
    updateNewEntryButtonContext();
    if (!weakCountComplete) {
        scheduleAsyncWeakPasswordScan();
    }
}

void ModernWindow::setFoldersSectionExpanded(bool expanded)
{
    m_foldersExpanded = expanded;
    if (!m_groups) {
        return;
    }
    const QSignalBlocker blocker(m_groups);
    m_groups->setUpdatesEnabled(false);
    const auto restoreUpdates = qScopeGuard([this] { m_groups->setUpdatesEnabled(true); });
    for (int i = 0; i < m_groups->topLevelItemCount(); ++i) {
        auto* item = m_groups->topLevelItem(i);
        if (!item) {
            continue;
        }
        const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
        if (kind == ModernTheme::SidebarKind::SectionHeader && item->data(0, ModernTheme::CollapsibleRole).toBool()) {
            item->setData(0, ModernTheme::ExpandedRole, expanded);
        }
        if (item->data(0, ModernTheme::FolderSectionItemRole).toBool()) {
            item->setHidden(!expanded);
            if (expanded && kind == ModernTheme::SidebarKind::Group) {
                m_groups->expandItem(item);
            }
        }
    }
    m_groups->doItemsLayout();
    m_groups->viewport()->update();
}

void ModernWindow::scheduleAsyncWeakPasswordScan()
{
    if (!m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    auto tasks = m_session.uncachedPasswordTasks();
    if (tasks.isEmpty()) {
        return;
    }

    const quint64 generation = ++m_healthScanGeneration;
    m_healthScanActive = true;
    AsyncTask::runThenCallback(
        [tasks = std::move(tasks)]() mutable { return VaultSession::evaluatePasswordBatch(std::move(tasks)); },
        this,
        [this, generation](const QVector<VaultSession::PasswordHealthResult>& results) {
            if (generation != m_healthScanGeneration) {
                return;
            }
            m_healthScanActive = false;
            if (!m_session.isUnlocked() || m_session.isBusy()) {
                return;
            }
            m_session.applyPasswordHealthResults(results);
            const auto stats = m_session.summaryFast();
            for (int i = 0; i < m_groups->topLevelItemCount(); ++i) {
                auto* item = m_groups->topLevelItem(i);
                if (!item) {
                    continue;
                }
                const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
                const auto smart =
                    static_cast<VaultSession::SmartFilter>(item->data(0, ModernTheme::SmartFilterRole).toInt());
                if (kind == ModernTheme::SidebarKind::SmartFilter && smart == VaultSession::SmartFilter::Weak) {
                    item->setData(0, ModernTheme::CountRole, stats.weakEntries);
                    m_groups->viewport()->update();
                    break;
                }
            }
            const bool showingWeakQuery =
                m_search && m_search->text().contains(QLatin1String("is:weak"), Qt::CaseInsensitive);
            if ((m_activeSmartFilter == VaultSession::SmartFilter::Weak || showingWeakQuery) && !m_editor) {
                updateEntries(m_currentEntryId, false);
            }
        });
}

void ModernWindow::selectSidebarItem(VaultSession::SmartFilter smart,
                                     const QUuid& groupId,
                                     const QString& tag,
                                     const QString& templateId)
{
    m_activeSmartFilter = smart;
    m_currentGroupId = (smart == VaultSession::SmartFilter::None) ? groupId : QUuid();
    m_activeTag = (smart == VaultSession::SmartFilter::Tag) ? tag : QString();
    m_activeTemplateId = (smart == VaultSession::SmartFilter::Template) ? templateId : QString();
    if (auto* target =
            findSidebarTarget(m_groups, m_activeSmartFilter, m_currentGroupId, m_activeTag, m_activeTemplateId)) {
        if (static_cast<ModernTheme::SidebarKind>(target->data(0, ModernTheme::KindRole).toInt())
                == ModernTheme::SidebarKind::Group
            && !target->data(0, ModernTheme::RecycledRole).toBool() && !m_foldersExpanded) {
            setFoldersSectionExpanded(true);
        }
        const QSignalBlocker block(m_groups);
        m_groups->setCurrentItem(target);
    }
    m_quickFilter = QuickFilterKind::All;
    m_quickFilterTemplateId.clear();
    rebuildQuickFilterChips();
    updateNewEntryButtonContext();
    updateSearchPlaceholder();
}

void ModernWindow::onSidebarItemClicked(QTreeWidgetItem* item, int /*column*/)
{
    auto* rootPopItem = std::exchange(m_rootPopCandidate, nullptr);
    if (!item || !m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }

    const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
    if (kind == ModernTheme::SidebarKind::SectionHeader) {
        if (item->data(0, ModernTheme::CollapsibleRole).toBool()) {
            setFoldersSectionExpanded(!m_foldersExpanded);
        }
        return;
    }
    if (kind == ModernTheme::SidebarKind::Action) {
        const auto actionId = item->data(0, ModernTheme::ActionIdRole).toString();
        if (actionId == QLatin1String("manage_templates")) {
            openTemplateManager();
        } else if (actionId == QLatin1String("new_folder")) {
            createGroupInteractive();
        }
        return;
    }

    if (item == rootPopItem && !m_editor) {
        if (m_search) {
            const QSignalBlocker blockSearch(m_search);
            m_searchDebounceTimer.stop();
            m_search->clear();
        }
        m_quickFilter = QuickFilterKind::All;
        m_quickFilterTemplateId.clear();
        rebuildQuickFilterChips();
        updateNewEntryButtonContext();
        updateEntries({}, false);
        if (m_entries) {
            m_entries->scrollToTop();
        }
    }
}

void ModernWindow::onGroupChanged(QTreeWidgetItem* current, QTreeWidgetItem* previous)
{
    if (current) {
        const auto kind = static_cast<ModernTheme::SidebarKind>(current->data(0, ModernTheme::KindRole).toInt());
        if (kind == ModernTheme::SidebarKind::SectionHeader || kind == ModernTheme::SidebarKind::Action) {
            if (previous) {
                const QSignalBlocker blocker(m_groups);
                m_groups->setCurrentItem(previous);
            }
            return;
        }
    }

    const auto nextSmart =
        current ? static_cast<VaultSession::SmartFilter>(current->data(0, ModernTheme::SmartFilterRole).toInt())
                : VaultSession::SmartFilter::AllItems;
    const auto nextGroupId = current ? current->data(0, Qt::UserRole).toUuid() : QUuid();
    const auto nextTag = current ? current->data(0, ModernTheme::TagNameRole).toString() : QString();
    const auto nextTemplateId = current ? current->data(0, ModernTheme::TemplateIdRole).toString() : QString();

    const auto prevSmart = m_activeSmartFilter;
    const auto prevGroupId = m_currentGroupId;
    const auto prevTag = m_activeTag;
    const auto prevTemplateId = m_activeTemplateId;

    if (m_editor) {
        if (!confirmDiscardDraft()) {
            const QSignalBlocker blocker(m_groups);
            if (auto* prevItem = findSidebarTarget(m_groups, prevSmart, prevGroupId, prevTag, prevTemplateId)) {
                m_groups->setCurrentItem(prevItem);
            }
            return;
        }
        if (auto* nextItem = findSidebarTarget(m_groups, nextSmart, nextGroupId, nextTag, nextTemplateId)) {
            const QSignalBlocker blocker(m_groups);
            m_groups->setCurrentItem(nextItem);
        }
    }

    const auto* selected = m_groups->currentItem();
    m_activeSmartFilter =
        selected ? static_cast<VaultSession::SmartFilter>(selected->data(0, ModernTheme::SmartFilterRole).toInt())
                 : nextSmart;
    m_currentGroupId = (m_activeSmartFilter == VaultSession::SmartFilter::None && selected)
                           ? selected->data(0, Qt::UserRole).toUuid()
                           : QUuid();
    m_activeTag = (m_activeSmartFilter == VaultSession::SmartFilter::Tag && selected)
                      ? selected->data(0, ModernTheme::TagNameRole).toString()
                      : QString();
    m_activeTemplateId = (m_activeSmartFilter == VaultSession::SmartFilter::Template && selected)
                             ? selected->data(0, ModernTheme::TemplateIdRole).toString()
                             : QString();
    if (m_activeSmartFilter == VaultSession::SmartFilter::None && !m_currentGroupId.isNull() && !m_foldersExpanded
        && selected && !selected->data(0, ModernTheme::RecycledRole).toBool()) {
        setFoldersSectionExpanded(true);
    }
    m_quickFilter = QuickFilterKind::All;
    m_quickFilterTemplateId.clear();
    rebuildQuickFilterChips();
    updateNewEntryButtonContext();
    updateSearchPlaceholder();
    updateEntries({}, false);
}

void ModernWindow::setEntriesFavorite(const QList<QUuid>& entryIds, bool favorite)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || entryIds.isEmpty()) {
        return;
    }
    QString error;
    if (!m_session.setFavorites(entryIds, favorite, &error)) {
        if (!error.isEmpty()) {
            statusBar()->showMessage(error, 5000);
        }
        return;
    }
    refreshGroups();
    updateEntries(m_currentEntryId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
    if (entryIds.size() == 1) {
        statusBar()->showMessage(favorite ? tr("Added to Favorites.") : tr("Removed from Favorites."), 3000);
    } else {
        statusBar()->showMessage(favorite ? tr("Added %n item(s) to Favorites.", "", entryIds.size())
                                          : tr("Removed %n item(s) from Favorites.", "", entryIds.size()),
                                 3000);
    }
}

void ModernWindow::onEntryChanged(QListWidgetItem* current, QListWidgetItem* previous)
{
    const auto nextEntryId = current ? current->data(Qt::UserRole).toUuid() : QUuid();
    const auto prevEntryId = previous ? previous->data(Qt::UserRole).toUuid() : QUuid();
    if (m_editor) {
        if (!confirmDiscardDraft()) {
            const QSignalBlocker blocker(m_entries);
            if (auto* prevItem = findEntryItem(m_entries, prevEntryId)) {
                m_entries->setCurrentItem(prevItem);
            }
            return;
        }
        if (auto* nextItem = findEntryItem(m_entries, nextEntryId)) {
            const QSignalBlocker blocker(m_entries);
            m_entries->setCurrentItem(nextItem);
        }
    }
    const auto* selected = m_entries->currentItem();
    m_currentEntryId = selected ? selected->data(Qt::UserRole).toUuid() : QUuid();
    if (m_entryBatchTimer.isActive()) {
        m_pendingEntrySelectedFound = true;
        m_pendingEntryForceDetail = false;
        m_pendingEntryPrevId = m_currentEntryId;
    }
    updateDetail();
}

QList<QUuid> ModernWindow::selectedEntryIds() const
{
    QList<QUuid> ids;
    if (!m_entries) {
        return ids;
    }
    for (int i = 0; i < m_entries->count(); ++i) {
        const auto* item = m_entries->item(i);
        if (item && item->isSelected()) {
            const auto id = item->data(Qt::UserRole).toUuid();
            if (!id.isNull()) {
                ids.append(id);
            }
        }
    }
    return ids;
}

void ModernWindow::onEntrySelectionChanged()
{
    if (m_editor || !m_session.isUnlocked()) {
        return;
    }
    const auto sel = selectedEntryIds();
    if (sel.size() > 1) {
        if (m_entries && m_entries->currentItem()) {
            m_currentEntryId = m_entries->currentItem()->data(Qt::UserRole).toUuid();
        }
        updateDetail();
    } else if (m_detailShowingMulti || (sel.isEmpty() && !m_currentEntryId.isNull())) {
        m_currentEntryId = sel.size() == 1 ? sel.first() : QUuid();
        updateDetail();
    } else if (sel.size() == 1 && sel.first() != m_currentEntryId) {
        m_currentEntryId = sel.first();
        updateDetail();
    }
}

void ModernWindow::updateSearchPlaceholder()
{
    if (!m_search) {
        return;
    }
    switch (m_activeSmartFilter) {
    case VaultSession::SmartFilter::AllItems:
        m_search->setPlaceholderText(tr("Search all items…"));
        break;
    case VaultSession::SmartFilter::Favorites:
        m_search->setPlaceholderText(tr("Search Favorites…"));
        break;
    case VaultSession::SmartFilter::Logins:
        m_search->setPlaceholderText(tr("Search logins…"));
        break;
    case VaultSession::SmartFilter::WithTotp:
        m_search->setPlaceholderText(tr("Search 2FA items…"));
        break;
    case VaultSession::SmartFilter::Passkeys:
        m_search->setPlaceholderText(tr("Search passkeys…"));
        break;
    case VaultSession::SmartFilter::Template:
        if (const auto* item = m_groups ? m_groups->currentItem() : nullptr) {
            m_search->setPlaceholderText(tr("Search %1…").arg(item->text(0)));
        } else {
            m_search->setPlaceholderText(tr("Search template items…"));
        }
        break;
    case VaultSession::SmartFilter::Weak:
        m_search->setPlaceholderText(tr("Search weak passwords…"));
        break;
    case VaultSession::SmartFilter::Reused:
        m_search->setPlaceholderText(tr("Search reused passwords…"));
        break;
    case VaultSession::SmartFilter::Expired:
        m_search->setPlaceholderText(tr("Search expired items…"));
        break;
    case VaultSession::SmartFilter::ExpiringSoon:
        m_search->setPlaceholderText(tr("Search expiring items…"));
        break;
    case VaultSession::SmartFilter::RecycleBin:
        m_search->setPlaceholderText(tr("Search Recycle Bin…"));
        break;
    case VaultSession::SmartFilter::Tag:
        m_search->setPlaceholderText(tr("Search #%1…").arg(m_activeTag));
        break;
    case VaultSession::SmartFilter::None:
        if (const auto* item = m_groups ? m_groups->currentItem() : nullptr) {
            m_search->setPlaceholderText(tr("Search %1…").arg(item->text(0)));
        } else {
            m_search->setPlaceholderText(tr("Search group…"));
        }
        break;
    }
}

void ModernWindow::toggleSearchHelp()
{
    if (m_searchHelpPopup && m_searchHelpPopup->isVisible()) {
        m_searchHelpPopup->hide();
        return;
    }
    if (!m_searchHelpPopup) {
        m_searchHelpPopup = new QFrame(this, Qt::Popup);
        m_searchHelpPopup->setObjectName(QStringLiteral("searchHelpPopup"));
        m_searchHelpPopup->setMinimumWidth(360);
        m_searchHelpPopup->setMaximumWidth(420);

        auto* layout = new QVBoxLayout(m_searchHelpPopup);
        layout->setContentsMargins(14, 12, 14, 12);
        layout->setSpacing(8);
        layout->addWidget(label(tr("Search Syntax"), m_searchHelpPopup, QStringLiteral("paneTitle")));
        layout->addWidget(wrapLabel(tr("Space-separated terms match with AND. Qualifiers narrow fields:"),
                                    m_searchHelpPopup,
                                    QStringLiteral("infoText")));

        auto* grid = new QGridLayout;
        grid->setHorizontalSpacing(14);
        grid->setVerticalSpacing(5);
        const QList<QPair<QString, QString>> rows = {
            {QStringLiteral("title:  username:  url:  notes:"), tr("Match specific standard entry fields")},
            {QStringLiteral("tag:  group:  attr:  attach:"), tr("Match tags, group hierarchy, attributes, or files")},
            {QStringLiteral("is:favorite  is:totp  is:passkey"), tr("Filter favorites, 2FA, or passkey items")},
            {QStringLiteral("is:weak  is:reused  is:expired  is:expiring"),
             tr("Filter Watchtower security & expiry items")},
            {QStringLiteral("\"exact phrase\"  =exact  !exclude"), tr("Exact phrases, full matches, or negated terms")},
            {QStringLiteral("+case  *regex  ?single  a | b"), tr("Case-sensitive, wildcards/regex, or logical OR")},
        };
        const auto mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        for (int i = 0; i < rows.size(); ++i) {
            auto* syntax = label(rows.at(i).first, m_searchHelpPopup, QStringLiteral("fieldLabel"));
            syntax->setFont(mono);
            syntax->setWordWrap(true);
            auto* desc = wrapLabel(rows.at(i).second, m_searchHelpPopup, QStringLiteral("infoText"));
            grid->addWidget(syntax, i, 0, Qt::AlignTop);
            grid->addWidget(desc, i, 1, Qt::AlignTop);
        }
        grid->setColumnStretch(1, 1);
        layout->addLayout(grid);
    }

    if (!m_lastAppliedStylesheet.isEmpty()) {
        m_searchHelpPopup->setStyleSheet(m_lastAppliedStylesheet);
    }
    m_searchHelpPopup->ensurePolished();
    m_searchHelpPopup->adjustSize();
    if (m_searchHelpButton) {
        auto pos = m_searchHelpButton->mapToGlobal(QPoint(0, m_searchHelpButton->height() + 4));
        const auto winRect = frameGeometry();
        if (pos.x() + m_searchHelpPopup->width() > winRect.right() - 8) {
            pos.setX(std::max(winRect.left() + 8, winRect.right() - m_searchHelpPopup->width() - 8));
        }
        if (pos.y() + m_searchHelpPopup->height() > winRect.bottom() - 8) {
            pos.setY(std::max(winRect.top() + 8,
                              m_searchHelpButton->mapToGlobal(QPoint(0, -m_searchHelpPopup->height() - 4)).y()));
        }
        m_searchHelpPopup->move(pos);
    }
    m_searchHelpPopup->show();
}

void ModernWindow::copySecretToClipboard(const QString& text, const QString& statusMessage)
{
    clipboard()->setText(text);
    if (!statusMessage.isEmpty()) {
        statusBar()->showMessage(statusMessage, 2500);
    }
    if (config()->get(Config::HideWindowOnCopy).toBool()) {
        if (config()->get(Config::MinimizeOnCopy).toBool()) {
            minimizeOrHide();
        } else if (config()->get(Config::DropToBackgroundOnCopy).toBool()) {
            lower();
        }
    }
}

bool ModernWindow::isTextInputFocused() const
{
    auto* fw = QApplication::focusWidget();
    return qobject_cast<QLineEdit*>(fw) || qobject_cast<QTextEdit*>(fw) || qobject_cast<QPlainTextEdit*>(fw)
           || qobject_cast<QAbstractSpinBox*>(fw);
}

bool ModernWindow::canTriggerEntryShortcut() const
{
    return m_session.isUnlocked() && !m_session.isBusy() && !m_editor && !m_currentEntryId.isNull()
           && !isTextInputFocused();
}

void ModernWindow::updateSession(bool unlocked)
{
    if (!unlocked) {
        m_syncAgeTimer.stop();
        AutoTypeQuickDialog::clearRecentState();
        if (m_searchHelpPopup) {
            m_searchHelpPopup->hide();
        }
    }
    clearSyncRuntimeState();
    hideSyncBanner();
    cancelEdit(true);
    const auto selected = !m_path.isEmpty();
    const auto dbTitle = selected ? QFileInfo(m_path).fileName() : tr("New vault");
    setWindowTitle(unlocked ? tr("%1[*] — KeePassWM").arg(dbTitle)
                            : (selected ? tr("%1[*] — KeePassWM").arg(dbTitle) : tr("KeePassWM")));
    m_fileLabel->setText((unlocked || selected) ? dbTitle : tr("KeePassWM"));
    if (m_lockAction) {
        m_lockAction->setEnabled(unlocked);
    }
    const bool canEdit = unlocked && m_session.canEdit() && !m_session.isBusy();
    updateSyncButtonsEnabled();
    m_newGroupButton->setEnabled(canEdit);
    setNewEntrySplitEnabled(canEdit);
    if (m_saveAsAction) {
        m_saveAsAction->setEnabled(unlocked && m_session.canEdit() && !m_session.isBusy());
    }
    if (m_saveBackupAction) {
        m_saveBackupAction->setEnabled(unlocked && !m_session.isBusy());
    }
#ifdef KPXC_FEATURE_BROWSER
    if (m_importPasskeyAction) {
        m_importPasskeyAction->setEnabled(unlocked && m_session.canEdit() && !m_session.isBusy());
    }
#endif
    if (m_mergeAction) {
        m_mergeAction->setEnabled(unlocked && m_session.canEdit() && !m_session.isBusy());
    }
    if (m_dbSettingsAction) {
        m_dbSettingsAction->setEnabled(unlocked && m_session.canEdit());
    }
    if (m_reportsAction) {
        m_reportsAction->setEnabled(unlocked);
    }
    if (m_exportMenu) {
        m_exportMenu->setEnabled(unlocked);
    }
    updateSaveAction();
    refreshRemoteSyncContext();
    m_pages->setCurrentIndex(unlocked ? 1 : 0);
    setUnlockStatus(selected ? QString() : tr("Choose a database to continue."), false);

    const bool hasValidHardwareKey = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();
    if (m_useHardwareKey) {
        const QSignalBlocker checkBlock(m_useHardwareKey);
        if (!selected || unlocked || !hasValidHardwareKey) {
            m_useHardwareKey->setChecked(false);
        } else if (m_rememberedYubiKeySlot) {
            bool matched = false;
            for (int i = 0; i < m_hardwareKeyCombo->count(); ++i) {
                if (m_hardwareKeyCombo->itemData(i).canConvert<YubiKeySlot>()
                    && m_hardwareKeyCombo->itemData(i).value<YubiKeySlot>() == *m_rememberedYubiKeySlot) {
                    const QSignalBlocker comboBlock(m_hardwareKeyCombo);
                    m_hardwareKeyCombo->setCurrentIndex(i);
                    matched = true;
                    break;
                }
            }
            m_useHardwareKey->setChecked(matched);
        } else {
            m_useHardwareKey->setChecked(false);
        }
    }
    setUnlockBusy(m_unlocking);
    if (!unlocked) {
        refreshRecentDatabases();
    }

    {
        cancelPendingEntryUpdates();
        ++m_fileHashGeneration;
        m_healthScanActive = false;
        const QSignalBlocker groupBlock(m_groups);
        const QSignalBlocker searchBlock(m_search);
        const QSignalBlocker sortBlock(m_sortCombo);
        const QSignalBlocker entryBlock(m_entries);
        m_groups->clear();
        m_searchDebounceTimer.stop();
        m_search->clear();
        restoreSortOrder();
        m_entries->clear();
    }
    m_rootPopCandidate = nullptr;
    m_activeSmartFilter = VaultSession::SmartFilter::AllItems;
    m_currentGroupId = QUuid();
    m_activeTag.clear();
    m_activeTemplateId.clear();
    m_foldersExpanded = false;
    m_quickFilter = QuickFilterKind::All;
    m_quickFilterTemplateId.clear();
    m_currentEntryId = QUuid();
    m_customIconCache.clear();
    m_resolvedIconCache.clear();
    m_clearFiltersButton->setVisible(false);
    m_entriesCountLabel->clear();
    applyThemeStyles();
    updateDetail();

    if (unlocked) {
        if (!m_session.canEdit()) {
            statusBar()->showMessage(tr("This database uses a newer KDBX version. Editing is disabled."));
        }
#ifdef KPXC_FEATURE_SSHAGENT
        if (!m_wasUnlocked) {
            if (auto db = m_session.legacyDatabase()) {
                sshAgent()->databaseUnlocked(db);
            }
        }
#endif
        refreshGroups();
        updateEntries();
    } else {
        rebuildQuickFilterChips();
        updateNewEntryButtonContext();
        if (selected) {
            m_password->setFocus();
        }
    }

    connectDatabaseSignals(unlocked ? m_session.legacyDatabase() : QSharedPointer<Database>{});

    if (m_trayIcon) {
        m_trayIcon->setIcon(icons()->trayIcon(unlocked));
        m_trayIcon->setToolTip(
            windowTitle().replace(QStringLiteral("[*]"), isWindowModified() ? QStringLiteral("*") : QString()));
    }
    if (m_trayLockAction) {
        m_trayLockAction->setEnabled(unlocked);
    }

    if (m_frontendHost) {
        if (unlocked && !m_wasUnlocked) {
            m_frontendHost->emitDatabaseUnlocked();
        } else if (!unlocked && m_wasUnlocked) {
            m_frontendHost->emitDatabaseLocked();
            AutoTypeQuickDialog::clearRecentState();
        }
    }
    m_wasUnlocked = unlocked;
}

void ModernWindow::rebuildQuickFilterChips()
{
    if (!m_quickFilterScroll || !m_quickFilterContainer || !m_quickFilterLayout) {
        return;
    }

    while (auto* item = m_quickFilterLayout->takeAt(0)) {
        if (auto* w = item->widget()) {
            w->hide();
            w->setParent(nullptr);
            w->deleteLater();
        }
        delete item;
    }

    const bool showChips = m_session.isUnlocked() && m_activeSmartFilter == VaultSession::SmartFilter::AllItems;
    m_quickFilterScroll->setVisible(showChips);
    if (!showChips) {
        m_quickFilter = QuickFilterKind::All;
        m_quickFilterTemplateId.clear();
        m_quickFilterLayout->addStretch(1);
        return;
    }

    const auto stats = m_session.summaryFast();
    const auto templates = m_session.templates();
    bool templateStillActive = false;

    const auto addChip =
        [this](const QString& text, const QString& objectName, QuickFilterKind kind, const QString& templateId = {}) {
            auto* chip = new QPushButton(ModernTheme::plainActionText(text), m_quickFilterContainer);
            chip->setObjectName(objectName);
            chip->setCheckable(true);
            chip->setProperty("role", QStringLiteral("filterChip"));
            chip->setProperty("quickFilterKind", static_cast<int>(kind));
            chip->setProperty("quickFilterTemplateId", templateId);
            chip->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
            const bool active =
                (m_quickFilter == kind) && (kind != QuickFilterKind::Template || m_quickFilterTemplateId == templateId);
            chip->setChecked(active);
            connect(chip, &QPushButton::clicked, this, [this, kind, templateId](bool checked) {
                if (kind != QuickFilterKind::All && !checked) {
                    setQuickFilter(QuickFilterKind::All);
                } else {
                    setQuickFilter(kind, templateId);
                }
            });
            m_quickFilterLayout->addWidget(chip);
        };

    addChip(tr("All"), QStringLiteral("quickChip_all"), QuickFilterKind::All);
    addChip(tr("Favorites"), QStringLiteral("quickChip_favorites"), QuickFilterKind::Favorites);
    addChip(tr("Logins"), QStringLiteral("quickChip_logins"), QuickFilterKind::Logins);
    addChip(tr("2FA"), QStringLiteral("quickChip_totp"), QuickFilterKind::Totp);
    addChip(tr("Passkeys"), QStringLiteral("quickChip_passkeys"), QuickFilterKind::Passkeys);

    for (const auto& tmpl : templates) {
        if (stats.templateCounts.value(tmpl.id, 0) > 0) {
            if (m_quickFilter == QuickFilterKind::Template && m_quickFilterTemplateId == tmpl.id) {
                templateStillActive = true;
            }
            addChip(
                tmpl.name, QStringLiteral("quickChip_template_%1").arg(tmpl.id), QuickFilterKind::Template, tmpl.id);
        }
    }

    if (m_quickFilter == QuickFilterKind::Template && !templateStillActive) {
        m_quickFilter = QuickFilterKind::All;
        m_quickFilterTemplateId.clear();
        if (auto* allBtn = m_quickFilterContainer->findChild<QPushButton*>(QStringLiteral("quickChip_all"))) {
            const QSignalBlocker b(allBtn);
            allBtn->setChecked(true);
        }
    }
    m_quickFilterLayout->addStretch(1);
}

void ModernWindow::setQuickFilter(QuickFilterKind kind, const QString& templateId)
{
    m_quickFilter = kind;
    m_quickFilterTemplateId = (kind == QuickFilterKind::Template) ? templateId : QString();
    if (m_quickFilterContainer) {
        const auto chips = m_quickFilterContainer->findChildren<QPushButton*>();
        for (auto* chip : chips) {
            const auto chipKind = static_cast<QuickFilterKind>(chip->property("quickFilterKind").toInt());
            const auto chipTmpl = chip->property("quickFilterTemplateId").toString();
            const bool active = (chipKind == m_quickFilter)
                                && (m_quickFilter != QuickFilterKind::Template || chipTmpl == m_quickFilterTemplateId);
            const QSignalBlocker blocker(chip);
            chip->setChecked(active);
        }
    }
    updateNewEntryButtonContext();
    updateEntries({}, false);
}

void ModernWindow::updateNewEntryButtonContext()
{
    if (!m_newEntryButton) {
        return;
    }
    if (!m_session.isUnlocked()) {
        m_newEntryButton->setToolTip(tr("Create a new entry"));
        return;
    }

    QString activeTemplateId;
    if (m_activeSmartFilter == VaultSession::SmartFilter::Template && !m_activeTemplateId.isEmpty()) {
        activeTemplateId = m_activeTemplateId;
    } else if (m_activeSmartFilter == VaultSession::SmartFilter::AllItems && m_quickFilter == QuickFilterKind::Template
               && !m_quickFilterTemplateId.isEmpty()) {
        activeTemplateId = m_quickFilterTemplateId;
    }

    if (!activeTemplateId.isEmpty()) {
        for (const auto& tmpl : m_session.templates()) {
            if (tmpl.id == activeTemplateId) {
                m_newEntryButton->setToolTip(tr("New %1 entry").arg(tmpl.name));
                return;
            }
        }
    }

    if (m_activeSmartFilter == VaultSession::SmartFilter::None && !m_currentGroupId.isNull()) {
        if (const auto* rawGroup = m_session.legacyGroup(m_currentGroupId); rawGroup && !rawGroup->isRecycled()) {
            m_newEntryButton->setToolTip(tr("New Login entry in %1").arg(rawGroup->name()));
            return;
        }
    }

    m_newEntryButton->setToolTip(tr("New Login entry"));
}

void ModernWindow::cancelPendingEntryUpdates()
{
    ++m_entriesQueryGeneration;
    m_entriesUpdating = false;
    m_entryBatchTimer.stop();
    m_entriesBusyTimer.stop();
    m_pendingEntryMatches.clear();
    m_pendingEntryNextIndex = 0;
    m_pendingEntryTargetId = QUuid();
    m_pendingEntryPrevId = QUuid();
    m_pendingEntryForceDetail = false;
    m_pendingEntryTargetExists = false;
    m_pendingEntrySelectedFound = false;
    m_pendingEntryMatchCount = 0;
}

void ModernWindow::restoreSortOrder()
{
    // Stored by name, so that changing the list later does not change the meaning of saved values
    const auto name = config()->get(Config::GUI_ModernEntrySortOrder).toString().toLatin1();
    bool known = false;
    const int order = QMetaEnum::fromType<VaultSession::SortOrder>().keyToValue(name.constData(), &known);
    const int index = known ? m_sortCombo->findData(order) : -1;
    m_sortCombo->setCurrentIndex(std::max(0, index));
}

void ModernWindow::updateEntries(const QUuid& selectEntryId, bool forceDetailRefresh, bool preferAsync)
{
    const bool hasQuickFilter =
        (m_activeSmartFilter == VaultSession::SmartFilter::AllItems && m_quickFilter != QuickFilterKind::All);
    const bool hasActiveFilters = !m_search->text().trimmed().isEmpty() || hasQuickFilter;
    m_clearFiltersButton->setVisible(hasActiveFilters);

    cancelPendingEntryUpdates();
    m_entriesUpdating = m_session.isUnlocked();
    const quint64 generation = m_entriesQueryGeneration;
    const auto prevEntryId = m_currentEntryId;
    const auto targetId = !selectEntryId.isNull() ? selectEntryId : m_currentEntryId;

    if (!m_session.isUnlocked()) {
        {
            QSignalBlocker blocker(m_entries);
            m_entries->clear();
        }
        m_currentEntryId = QUuid();
        m_entriesCountLabel->clear();
        updateDetail();
        return;
    }

    if (m_session.isBusy()) {
        // The session returns no entries during a save, which runs a nested event loop. Keep the list until it is done.
        QTimer::singleShot(
            SessionBusyRetryMs, this, [this, generation, selectEntryId, forceDetailRefresh, preferAsync] {
                if (generation == m_entriesQueryGeneration) {
                    updateEntries(selectEntryId, forceDetailRefresh, preferAsync);
                }
            });
        return;
    }

    VaultSession::EntryFilter filter;
    filter.smart = m_activeSmartFilter;
    filter.groupId = m_currentGroupId;
    filter.tag = m_activeTag;
    filter.templateId = m_activeTemplateId;
    if (m_activeSmartFilter == VaultSession::SmartFilter::AllItems) {
        switch (m_quickFilter) {
        case QuickFilterKind::All:
            break;
        case QuickFilterKind::Favorites:
            filter.smart = VaultSession::SmartFilter::Favorites;
            break;
        case QuickFilterKind::Logins:
            filter.smart = VaultSession::SmartFilter::Logins;
            break;
        case QuickFilterKind::Totp:
            filter.smart = VaultSession::SmartFilter::WithTotp;
            break;
        case QuickFilterKind::Passkeys:
            filter.smart = VaultSession::SmartFilter::Passkeys;
            break;
        case QuickFilterKind::Template:
            filter.smart = VaultSession::SmartFilter::Template;
            filter.templateId = m_quickFilterTemplateId;
            break;
        }
    }
    filter.query = m_search->text();
    if (!m_keptEntryId.isNull()) {
        if (!m_keptEntryView) {
            m_keptEntryView = filter;
        }
        const auto& view = *m_keptEntryView;
        if (view.smart == filter.smart && view.groupId == filter.groupId && view.tag == filter.tag
            && view.templateId == filter.templateId && view.query == filter.query) {
            filter.alwaysIncludeId = m_keptEntryId;
        } else {
            m_keptEntryId = QUuid();
        }
    }
    filter.sort = static_cast<VaultSession::SortOrder>(m_sortCombo->currentData().toInt());

    const auto snap = m_session.snapshot();
    if (snap && !snap->weakCountComplete && !m_healthScanActive
        && (filter.smart == VaultSession::SmartFilter::Weak
            || filter.query.contains(QLatin1String("is:weak"), Qt::CaseInsensitive))) {
        scheduleAsyncWeakPasswordScan();
    }

    std::optional<QSet<QUuid>> textMatches;
    if (!VaultSession::extractTextSearchQuery(filter.query).isEmpty()) {
        textMatches = m_session.searchCandidateIds(filter);
    }

    const QDateTime nowUtc = Clock::currentDateTimeUtc();
    const bool runAsync = snap && (preferAsync || snap->records.size() >= 100);
    if (runAsync) {
        m_entriesBusyTimer.start();
        AsyncTask::runThenCallback(
            [snap, filter, textMatches = std::move(textMatches), nowUtc]() {
                return VaultSession::querySnapshot(snap, filter, textMatches, nowUtc);
            },
            this,
            [this, generation, targetId, prevEntryId, forceDetailRefresh](QList<VaultSession::EntryItem> matches) {
                beginPopulateEntries(generation, std::move(matches), targetId, prevEntryId, forceDetailRefresh);
            });
    } else {
        auto matches = VaultSession::querySnapshot(snap, filter, textMatches, nowUtc);
        beginPopulateEntries(generation, std::move(matches), targetId, prevEntryId, forceDetailRefresh);
    }
}

void ModernWindow::beginPopulateEntries(quint64 generation,
                                        QList<VaultSession::EntryItem> matches,
                                        const QUuid& targetId,
                                        const QUuid& prevEntryId,
                                        bool forceDetailRefresh)
{
    if (generation != m_entriesQueryGeneration || !m_session.isUnlocked()) {
        return;
    }
    if (m_session.isBusy()) {
        // A save started while the query was running
        QTimer::singleShot(
            SessionBusyRetryMs, this, [this, generation, matches, targetId, prevEntryId, forceDetailRefresh] {
                beginPopulateEntries(generation, matches, targetId, prevEntryId, forceDetailRefresh);
            });
        return;
    }
    m_entriesBusyTimer.stop();

    m_pendingEntryMatches = std::move(matches);
    m_pendingEntryNextIndex = 0;
    m_pendingEntryTargetId = targetId;
    m_pendingEntryPrevId = prevEntryId;
    m_pendingEntryForceDetail = forceDetailRefresh;
    m_pendingEntryMatchCount = m_pendingEntryMatches.size();
    m_pendingEntrySelectedFound = false;
    m_pendingEntryTargetExists = false;

    if (!targetId.isNull()) {
        for (const auto& entry : asConst(m_pendingEntryMatches)) {
            if (entry.id == targetId) {
                m_pendingEntryTargetExists = true;
                break;
            }
        }
    }

    {
        QSignalBlocker blocker(m_entries);
        m_entries->setUpdatesEnabled(false);
        const auto restoreEntriesUpdates = qScopeGuard([this] { m_entries->setUpdatesEnabled(true); });
        m_entries->clear();
    }

    m_entriesCountLabel->setText(m_session.isUnlocked() ? tr("%n item(s)", "", m_pendingEntryMatchCount) : QString());

    if (m_pendingEntryMatches.isEmpty()) {
        m_entriesUpdating = false;
        m_currentEntryId = QUuid();
        if (forceDetailRefresh || !prevEntryId.isNull() || m_detailShowingMulti) {
            updateDetail();
        }
        return;
    }

    populateNextEntryBatch();
}

void ModernWindow::populateNextEntryBatch()
{
    if (!m_session.isUnlocked() || m_pendingEntryNextIndex >= m_pendingEntryMatches.size()) {
        return;
    }
    if (m_session.isBusy()) {
        m_entryBatchTimer.start(SessionBusyRetryMs);
        return;
    }

    const int batchSize = (m_pendingEntryNextIndex == 0) ? 80 : 120;
    const int end = std::min(m_pendingEntryNextIndex + batchSize, static_cast<int>(m_pendingEntryMatches.size()));

    {
        QSignalBlocker blocker(m_entries);
        m_entries->setUpdatesEnabled(false);
        const auto restoreEntriesUpdates = qScopeGuard([this] { m_entries->setUpdatesEnabled(true); });

        for (int i = m_pendingEntryNextIndex; i < end; ++i) {
            const auto& entry = m_pendingEntryMatches.at(i);
            const auto displayTitle = entry.title.isEmpty() ? tr("Untitled entry") : entry.title;
            auto* item = new QListWidgetItem(displayTitle);
            item->setData(Qt::UserRole, entry.id);
            item->setData(ModernTheme::TitleRole, displayTitle);
            item->setData(ModernTheme::SubtitleRole,
                          !entry.subtitle.isEmpty() ? entry.subtitle : entryListSubtitle(entry));
            item->setData(ModernTheme::HasTotpRole, entry.hasTotp);
            item->setData(ModernTheme::ExpiredRole, entry.expired);
            item->setData(ModernTheme::IsFavoriteRole, entry.isFavorite);
            item->setData(ModernTheme::IconPixmapRole,
                          resolveEntryListIcon(entry.iconNumber, entry.iconUuid, entry.expired));
            m_entries->addItem(item);
            if (!m_pendingEntrySelectedFound && !m_pendingEntryTargetId.isNull()
                && entry.id == m_pendingEntryTargetId) {
                m_entries->setCurrentItem(item);
                m_currentEntryId = entry.id;
                m_pendingEntrySelectedFound = true;
            }
        }
        m_pendingEntryNextIndex = end;

        if (!m_pendingEntrySelectedFound && !m_pendingEntryTargetExists && m_entries->count() > 0) {
            m_entries->setCurrentRow(0);
            const auto* current = m_entries->currentItem();
            m_currentEntryId = current ? current->data(Qt::UserRole).toUuid() : QUuid();
            m_pendingEntrySelectedFound = true;
        }
    }

    if (m_pendingEntryNextIndex < m_pendingEntryMatches.size()) {
        if (m_pendingEntrySelectedFound
            && (m_pendingEntryForceDetail || m_currentEntryId != m_pendingEntryPrevId || m_detailShowingMulti)) {
            updateDetail();
            m_pendingEntryPrevId = m_currentEntryId;
            m_pendingEntryForceDetail = false;
        }
        m_entryBatchTimer.start(0);
    } else {
        if (!m_pendingEntrySelectedFound && m_entries->count() > 0) {
            QSignalBlocker blocker(m_entries);
            m_entries->setCurrentRow(0);
            const auto* current = m_entries->currentItem();
            m_currentEntryId = current ? current->data(Qt::UserRole).toUuid() : QUuid();
        }
        const bool needDetail =
            m_pendingEntryForceDetail || m_currentEntryId != m_pendingEntryPrevId || m_detailShowingMulti;
        m_pendingEntryMatches.clear();
        m_pendingEntryNextIndex = 0;
        m_entriesUpdating = false;
        if (needDetail) {
            updateDetail();
        }
    }
}

void ModernWindow::updateDetail()
{
    m_detailRetryTimer.stop();
    m_totpTimer.stop();
    m_totpEntryId = QUuid();
    m_totpCodeLabel = nullptr;
    m_totpTimerLabel = nullptr;
    m_totpProgress = nullptr;
    delete m_detail->takeWidget();

    if (m_session.isUnlocked() && m_session.isBusy()) {
        // Entries cannot be read during a save, which runs a nested event loop. Fill the pane when it is done.
        m_detailRetryTimer.start();
        return;
    }

    auto* panel = new QWidget();
    panel->setObjectName(QStringLiteral("entryDetails"));
    panel->setMinimumWidth(0);
    auto* layout = new QVBoxLayout(panel);
    layout->setContentsMargins(4, 0, 2, 12);
    layout->setSpacing(12);

    const auto selectedIds = selectedEntryIds();
    m_detailShowingMulti = (selectedIds.size() > 1);
    auto* item = m_entries->currentItem();
    if (selectedIds.size() > 1) {
        const bool editable = m_session.canEdit() && !m_session.isBusy();
        bool allRecycled = true;
        bool anyRecycled = false;
        QUuid commonGroupId;
        bool firstGroup = true;
        QStringList previewTitles;

        for (int i = 0; i < selectedIds.size(); ++i) {
            const auto& entryId = selectedIds.at(i);
            const auto* raw = m_session.legacyEntry(entryId);
            const bool rec = raw && raw->isRecycled();
            allRecycled &= rec;
            anyRecycled |= rec;
            const auto gId = raw && raw->group() ? raw->group()->uuid() : QUuid();
            if (firstGroup) {
                commonGroupId = gId;
                firstGroup = false;
            } else if (commonGroupId != gId) {
                commonGroupId = QUuid();
            }
            if (i < 4) {
                const auto title = raw ? raw->title().trimmed() : QString();
                previewTitles.append(title.isEmpty() ? tr("Untitled entry") : title);
            }
        }

        auto* batchCard = new QFrame(panel);
        batchCard->setObjectName(QStringLiteral("batchSelectionCard"));
        auto* batchLayout = new QVBoxLayout(batchCard);
        batchLayout->setContentsMargins(18, 16, 18, 16);
        batchLayout->setSpacing(12);

        auto* topRow = new QHBoxLayout;
        topRow->setSpacing(8);
        topRow->addWidget(
            wrapLabel(tr("%n entries selected", "", selectedIds.size()), batchCard, QStringLiteral("paneTitle")), 1);

        auto* clearBtn = new QPushButton(tr("Clear selection"), batchCard);
        clearBtn->setObjectName(QStringLiteral("batchClearSelectionButton"));
        clearBtn->setProperty("role", QStringLiteral("subtleAction"));
        topRow->addWidget(clearBtn, 0, Qt::AlignTop);
        connect(clearBtn, &QPushButton::clicked, this, [this] {
            if (m_entries) {
                const QSignalBlocker b(m_entries);
                m_entries->clearSelection();
                m_entries->setCurrentItem(nullptr);
            }
            m_currentEntryId = QUuid();
            updateDetail();
        });
        batchLayout->addLayout(topRow);

        auto* previewList = new QVBoxLayout;
        previewList->setSpacing(4);
        for (const auto& t : previewTitles) {
            previewList->addWidget(wrapLabel(QStringLiteral("• %1").arg(t), batchCard, QStringLiteral("fieldValue")));
        }
        if (selectedIds.size() > 4) {
            previewList->addWidget(
                wrapLabel(tr("… and %n more", "", selectedIds.size() - 4), batchCard, QStringLiteral("infoText")));
        }
        batchLayout->addLayout(previewList);

        auto* actionRow = new QHBoxLayout;
        actionRow->setSpacing(8);

        auto* moveBtn = new QPushButton(tr("Move to Group"), batchCard);
        moveBtn->setObjectName(QStringLiteral("batchMoveButton"));
        moveBtn->setProperty("role", QStringLiteral("subtleAction"));
        moveBtn->setProperty("hasMenu", true);
        moveBtn->setIcon(icons()->icon(QStringLiteral("folder")));
        moveBtn->setEnabled(editable && !anyRecycled);
        auto* moveMenu = new QMenu(moveBtn);
        if (editable && !anyRecycled) {
            connect(moveMenu, &QMenu::aboutToShow, this, [this, moveMenu, selectedIds, commonGroupId] {
                if (moveMenu->isEmpty()) {
                    populateMoveEntriesMenu(moveMenu, selectedIds, commonGroupId);
                }
            });
        }
        ModernTheme::attachButtonMenu(moveBtn, moveMenu, moveBtn, false);
        actionRow->addWidget(moveBtn);

        if (allRecycled) {
            auto* restoreBtn = new QPushButton(tr("Restore"), batchCard);
            restoreBtn->setObjectName(QStringLiteral("batchRestoreButton"));
            restoreBtn->setProperty("role", QStringLiteral("subtleAction"));
            restoreBtn->setIcon(icons()->icon(QStringLiteral("entry-restore")));
            restoreBtn->setEnabled(editable);
            actionRow->addWidget(restoreBtn);
            connect(restoreBtn, &QPushButton::clicked, this, [this, selectedIds] { restoreEntries(selectedIds); });
        }

        const bool permanent = allRecycled || !m_session.recycleBinEnabled();
        auto* deleteBtn = new QPushButton(permanent ? tr("Delete permanently…") : tr("Move to Recycle Bin"), batchCard);
        deleteBtn->setObjectName(QStringLiteral("batchDeleteButton"));
        deleteBtn->setProperty("role", QStringLiteral("dangerAction"));
        deleteBtn->setIcon(icons()->icon(permanent ? QStringLiteral("trash") : QStringLiteral("entry-delete")));
        deleteBtn->setEnabled(editable);
        actionRow->addWidget(deleteBtn);
        connect(deleteBtn, &QPushButton::clicked, this, [this] { deleteOrRecycleSelectedEntries(); });

        actionRow->addStretch();
        batchLayout->addLayout(actionRow);
        layout->addWidget(batchCard);
    } else if (item && !m_currentEntryId.isNull()) {
        const auto id = item->data(Qt::UserRole).toUuid();
        auto details = m_session.details(id);
        if (config()->get(Config::Security_HideNotes).toBool()) {
            for (auto& field : details.fields) {
                field.protectedValue |= !field.custom && field.key == EntryAttributes::NotesKey;
            }
        }
        const auto editable = m_session.canEdit() && !m_session.isBusy();

        auto* header = new QHBoxLayout;
        header->setSpacing(12);

        auto* iconTile = new QFrame(panel);
        iconTile->setObjectName(QStringLiteral("entryIconTile"));
        iconTile->setFixedSize(44, 44);
        auto* iconTileLayout = new QHBoxLayout(iconTile);
        iconTileLayout->setContentsMargins(0, 0, 0, 0);
        auto* iconLabel = new QLabel(iconTile);
        iconLabel->setAlignment(Qt::AlignCenter);
        iconLabel->setPixmap(resolveIcon(details.iconNumber, details.iconUuid, details.expired, IconSize::Large)
                                 .scaled(28, 28, Qt::KeepAspectRatio, Qt::SmoothTransformation));
        iconTileLayout->addWidget(iconLabel);
        header->addWidget(iconTile, 0, Qt::AlignTop);

        auto* titleBlock = new QVBoxLayout;
        titleBlock->setSpacing(2);
        auto* titleLabel = wrapLabel(entryDisplayTitle(details), panel, QStringLiteral("entryTitle"));
        titleLabel->setObjectName(QStringLiteral("viewEntryTitle"));
        titleBlock->addWidget(titleLabel);

        QStringList metaParts;
        if (!details.groupName.isEmpty()) {
            metaParts.append(details.groupName);
        }
        if (!details.isTemplateDefinition && !details.templateName.isEmpty()) {
            metaParts.append(tr("Template · %1").arg(details.templateName));
        }
        if (!metaParts.isEmpty()) {
            titleBlock->addWidget(wrapLabel(metaParts.join(QStringLiteral(" · ")), panel, QStringLiteral("infoText")));
        }
        header->addLayout(titleBlock, 1);

        if (details.isTemplateDefinition) {
            auto* useButton = new QPushButton(tr("Use this template"), panel);
            useButton->setObjectName(QStringLiteral("viewUseTemplateButton"));
            useButton->setProperty("role", QStringLiteral("primaryAction"));
            useButton->setIcon(icons()->icon(QStringLiteral("entry-new")));
            useButton->setEnabled(editable);
            header->addWidget(useButton, 0, Qt::AlignTop);
            connect(useButton, &QPushButton::clicked, this, [this, id] {
                startNewEntryWithTemplate(Tools::uuidToHex(id).toUpper());
            });
        } else if (details.recycled) {
            auto* restoreButton = new QPushButton(tr("Restore"), panel);
            restoreButton->setObjectName(QStringLiteral("viewRestoreButton"));
            restoreButton->setProperty("role", QStringLiteral("subtleAction"));
            restoreButton->setIcon(icons()->icon(QStringLiteral("entry-restore")));
            restoreButton->setEnabled(editable);
            header->addWidget(restoreButton, 0, Qt::AlignTop);
            connect(restoreButton, &QPushButton::clicked, this, [this, id] { restoreEntry(id); });
        }

        if (!details.isTemplateDefinition && !details.recycled) {
            const bool isDark = ModernTheme::colors(QApplication::palette()).dark;
            auto* favButton = new QPushButton(panel);
            favButton->setObjectName(QStringLiteral("viewFavoriteButton"));
            favButton->setProperty("role", QStringLiteral("subtleAction"));
            favButton->setProperty("favorite", details.isFavorite);
            favButton->setCheckable(true);
            favButton->setChecked(details.isFavorite);
            favButton->setIcon(QIcon(details.isFavorite
                                         ? QStringLiteral(":/modern/icons/star-filled.svg")
                                         : (isDark ? QStringLiteral(":/modern/icons/star-outline-dark.svg")
                                                   : QStringLiteral(":/modern/icons/star-outline-light.svg"))));
            favButton->setToolTip(details.isFavorite ? tr("Remove from Favorites") : tr("Add to Favorites"));
            favButton->setAccessibleName(favButton->toolTip());
            favButton->setEnabled(editable);
            header->addWidget(favButton, 0, Qt::AlignTop);
            connect(favButton, &QPushButton::clicked, this, [this, id, fav = details.isFavorite] {
                setEntriesFavorite({id}, !fav);
            });
        }

        if (!details.isTemplateDefinition && !details.recycled && autoType()->isAvailable()) {
            auto* autoTypeButton = new QPushButton(tr("Auto-Type"), panel);
            autoTypeButton->setObjectName(QStringLiteral("detailAutoTypeButton"));
            autoTypeButton->setProperty("role", QStringLiteral("subtleAction"));
            autoTypeButton->setProperty("hasMenu", true);
            autoTypeButton->setIcon(icons()->icon(QStringLiteral("auto-type")));
            const bool canAutoType = details.autoTypeEnabled && details.groupAutoTypeEnabled;
            autoTypeButton->setEnabled(canAutoType);
            autoTypeButton->setToolTip(canAutoType ? tr("Auto-Type")
                                                   : tr("Auto-Type is disabled for this entry or group"));
            auto* autoTypeMenu = new QMenu(autoTypeButton);
            autoTypeMenu->setObjectName(QStringLiteral("detailAutoTypeMenu"));
            populateAutoTypeMenu(autoTypeMenu, id, details);
            ModernTheme::attachButtonMenu(autoTypeButton, autoTypeMenu, autoTypeButton, false);
            header->addWidget(autoTypeButton, 0, Qt::AlignTop);
        }

        auto* editButton = new QPushButton(details.isTemplateDefinition ? tr("Edit template") : tr("Edit"), panel);
        editButton->setObjectName(QStringLiteral("viewEditButton"));
        editButton->setProperty("role", QStringLiteral("subtleAction"));
        editButton->setIcon(icons()->icon(QStringLiteral("entry-edit")));
        editButton->setEnabled(editable);
        header->addWidget(editButton, 0, Qt::AlignTop);
        connect(editButton, &QPushButton::clicked, this, [this, id] { startEditEntry(id, false); });

        auto* moreButton = new QPushButton(tr("More"), panel);
        moreButton->setObjectName(QStringLiteral("viewMoreButton"));
        moreButton->setProperty("role", QStringLiteral("subtleAction"));
        moreButton->setProperty("hasMenu", true);
        moreButton->setEnabled(editable);
        auto* moreMenu = new QMenu(moreButton);
        auto* copyPasswordTotpAction =
            moreMenu->addAction(icons()->icon(QStringLiteral("totp-copy")), tr("Copy Password + TOTP"));
        copyPasswordTotpAction->setObjectName(QStringLiteral("actionCopyPasswordTotp"));
        copyPasswordTotpAction->setEnabled(details.totp.valid);
        connect(copyPasswordTotpAction, &QAction::triggered, this, [this, id] { copyEntryPasswordTotp(id); });
        moreMenu->addSeparator();

        auto* duplicateAction = moreMenu->addAction(icons()->icon(QStringLiteral("entry-clone")), tr("Duplicate"));
        duplicateAction->setEnabled(editable && !details.recycled);
        connect(duplicateAction, &QAction::triggered, this, [this, id] { duplicateEntry(id); });

        auto* cloneOptionsAction =
            moreMenu->addAction(icons()->icon(QStringLiteral("entry-clone")), tr("Clone with options…"));
        cloneOptionsAction->setObjectName(QStringLiteral("actionCloneWithOptions"));
        cloneOptionsAction->setEnabled(editable && !details.recycled);
        connect(cloneOptionsAction, &QAction::triggered, this, [this, id] { cloneEntryInteractive(id); });

        auto* moveMenu = moreMenu->addMenu(icons()->icon(QStringLiteral("folder")), tr("Move to Group"));
        moveMenu->setEnabled(editable && !details.recycled);
        if (editable && !details.recycled) {
            const auto entryGroupId = details.groupId;
            connect(moveMenu, &QMenu::aboutToShow, this, [this, moveMenu, id, entryGroupId] {
                if (moveMenu->isEmpty()) {
                    populateMoveEntryMenu(moveMenu, id, entryGroupId);
                }
            });
        }

        auto* tagsMenu = moreMenu->addMenu(icons()->icon(QStringLiteral("tag")), tr("Tags"));
        tagsMenu->setObjectName(QStringLiteral("menuEntryTags"));
        tagsMenu->setEnabled(editable && !details.recycled);
        if (editable && !details.recycled) {
            populateTagsMenu(tagsMenu, {id});
        }
        ModernTheme::configureMenu(moreMenu);
        auto* attachAction = moreMenu->addAction(icons()->icon(QStringLiteral("document-open")), tr("Attach file…"));
        attachAction->setObjectName(QStringLiteral("actionAttachFile"));
        attachAction->setEnabled(editable && !details.recycled);
        connect(attachAction, &QAction::triggered, this, [this, id] { attachFileToEntry(id); });
        if (details.recycled) {
            auto* restoreAction = moreMenu->addAction(icons()->icon(QStringLiteral("entry-restore")), tr("Restore"));
            connect(restoreAction, &QAction::triggered, this, [this, id] { restoreEntry(id); });
        }
#ifdef KPXC_FEATURE_BROWSER
        auto* importPasskeyAction =
            moreMenu->addAction(icons()->icon(QStringLiteral("document-import")), tr("Import Passkey…"));
        importPasskeyAction->setObjectName(QStringLiteral("actionEntryImportPasskey"));
        importPasskeyAction->setEnabled(editable && !details.recycled);
        connect(importPasskeyAction, &QAction::triggered, this, [this, id] { importPasskeyInteractive(id); });
        if (details.passkey.present) {
            auto* removePasskeyAction =
                moreMenu->addAction(icons()->icon(QStringLiteral("entry-delete")), tr("Remove Passkey…"));
            removePasskeyAction->setObjectName(QStringLiteral("actionEntryRemovePasskey"));
            removePasskeyAction->setEnabled(editable && !details.recycled);
            connect(removePasskeyAction, &QAction::triggered, this, [this, id] { removePasskeyInteractive(id); });
        }
#endif
        if (!details.isTemplateDefinition && !details.recycled) {
            moreMenu->addSeparator();
            auto* saveAsTemplateAction =
                moreMenu->addAction(icons()->icon(QStringLiteral("entry-new")), tr("Save as Template…"));
            saveAsTemplateAction->setObjectName(QStringLiteral("actionSaveAsTemplate"));
            saveAsTemplateAction->setEnabled(editable);
            connect(
                saveAsTemplateAction, &QAction::triggered, this, [this, id] { saveEntryAsTemplateInteractive(id); });
        }
        moreMenu->addSeparator();
        const bool permanent = details.recycled || !m_session.recycleBinEnabled();
        auto* deleteAction =
            moreMenu->addAction(icons()->icon(permanent ? QStringLiteral("trash") : QStringLiteral("entry-delete")),
                                permanent ? tr("Delete permanently…") : tr("Move to Recycle Bin"));
        connect(deleteAction, &QAction::triggered, this, [this, id] { deleteOrRecycleEntry(id); });
        ModernTheme::attachButtonMenu(moreButton, moreMenu, moreButton, true);
        header->addWidget(moreButton, 0, Qt::AlignTop);
        layout->addLayout(header);

        if (details.isTemplateDefinition || details.passkey.present || details.expired
            || (details.expires && details.expiryTime.isValid()) || details.recycled || !details.tags.isEmpty()) {
            auto* badges = new QHBoxLayout;
            badges->setSpacing(6);
            if (details.isTemplateDefinition) {
                auto* pill = label(tr("Template"), panel);
                pill->setObjectName(QStringLiteral("badgePill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            }
            if (details.passkey.present) {
                auto* pill = label(tr("Passkey"), panel);
                pill->setObjectName(QStringLiteral("badgePill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            }
            if (details.expired) {
                auto* pill = label(tr("Expired"), panel);
                pill->setObjectName(QStringLiteral("expiredPill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            } else if (details.expires && details.expiryTime.isValid()) {
                const QDate localExpDate = details.expiryTime.toLocalTime().date();
                const QString expText = DateFieldUtils::formatDisplayDate(localExpDate).isEmpty()
                                            ? localExpDate.toString(Qt::ISODate)
                                            : DateFieldUtils::formatDisplayDate(localExpDate);
                auto* pill = label(tr("Expires %1").arg(expText), panel);
                pill->setObjectName(QStringLiteral("viewExpiryPill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            }
            if (details.recycled) {
                auto* pill = label(tr("In Recycle Bin"), panel);
                pill->setObjectName(QStringLiteral("badgePill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            }
            for (const auto& tag : details.tags) {
                auto* pill = label(QStringLiteral("#%1").arg(tag), panel);
                pill->setObjectName(QStringLiteral("tagPill"));
                pill->setWordWrap(false);
                badges->addWidget(pill);
            }
            badges->addStretch();
            layout->addLayout(badges);
        }

        const auto copyIconForKey = [](const QString& key, bool custom) {
            if (key == EntryAttributes::UserNameKey) {
                return QStringLiteral("username-copy");
            }
            if (key == EntryAttributes::PasswordKey) {
                return QStringLiteral("password-copy");
            }
            if (key == EntryAttributes::URLKey) {
                return QStringLiteral("url-copy");
            }
            if (key == EntryAttributes::NotesKey) {
                return QStringLiteral("clipboard-text");
            }
            return custom ? QStringLiteral("attributes-copy") : QStringLiteral("clipboard-text");
        };

        const auto addCardField =
            [&](QWidget* card, QVBoxLayout* cardLayout, bool addDividerBefore, const VaultSession::Field& field) {
                if (addDividerBefore) {
                    cardLayout->addWidget(makeDivider(card));
                }
                auto* rowBox = new QVBoxLayout;
                rowBox->setContentsMargins(14, 10, 14, 10);
                rowBox->setSpacing(4);

                QString displayText = field.value;
                bool fieldExpired = false;
                bool fieldLegacyUnparsed = false;
                if (!field.protectedValue && field.hasValue) {
                    if (field.fieldType == VaultSession::FieldType::YearMonth) {
                        if (const auto parsed = DateFieldUtils::parseLegacyYearMonth(field.value)) {
                            displayText = DateFieldUtils::formatDisplayYearMonth(*parsed);
                            fieldExpired =
                                DateFieldUtils::isExpiryFieldSemantic(field.key, field.label)
                                && DateFieldUtils::isYearMonthExpired(*parsed, Clock::currentDateTime().date());
                        } else {
                            fieldLegacyUnparsed = true;
                        }
                    } else if (field.fieldType == VaultSession::FieldType::Date) {
                        if (const auto parsed = DateFieldUtils::parseLegacyDate(field.value)) {
                            displayText = DateFieldUtils::hasIsoTimeComponent(field.value)
                                              ? field.value.trimmed()
                                              : DateFieldUtils::formatDisplayDate(*parsed);
                        } else {
                            fieldLegacyUnparsed = true;
                        }
                    }
                }

                auto* labelRow = new QHBoxLayout;
                labelRow->setSpacing(6);
                labelRow->addWidget(label(field.label, card, QStringLiteral("fieldLabel")));
                if (field.key == EntryAttributes::PasswordKey && field.hasValue) {
                    auto* strength = label(PasswordGeneratorPanel::strengthText(details.passwordStrength), card);
                    strength->setObjectName(QStringLiteral("viewPasswordStrength"));
                    strength->setProperty("strengthQuality",
                                          ModernTheme::strengthQualityName(details.passwordStrength.quality));
                    strength->setWordWrap(false);
                    labelRow->addWidget(strength);
                }
                if (fieldExpired) {
                    auto* expiredPill = label(tr("Expired"), card);
                    expiredPill->setObjectName(QStringLiteral("viewFieldExpiredPill_%1").arg(field.key));
                    expiredPill->setProperty("role", QStringLiteral("expiredFieldPill"));
                    expiredPill->setWordWrap(false);
                    labelRow->addWidget(expiredPill);
                } else if (fieldLegacyUnparsed) {
                    auto* legacyPill = label(tr("Unformatted"), card);
                    legacyPill->setObjectName(QStringLiteral("viewFieldLegacyPill_%1").arg(field.key));
                    legacyPill->setProperty("role", QStringLiteral("legacyDatePill"));
                    legacyPill->setWordWrap(false);
                    labelRow->addWidget(legacyPill);
                }
                labelRow->addStretch();
                rowBox->addLayout(labelRow);

                auto* row = new QHBoxLayout;
                row->setSpacing(6);
                const auto valueRole = (field.key == EntryAttributes::URLKey && !field.protectedValue && field.hasValue)
                                           ? QStringLiteral("urlValue")
                                           : QStringLiteral("fieldValue");
                auto* value = wrapLabel(field.protectedValue ? (field.hasValue ? MaskedPlaceholder : QString())
                                                             : (field.hasValue ? displayText : tr("Empty")),
                                        card,
                                        field.hasValue ? valueRole : QStringLiteral("infoText"));
                value->setTextInteractionFlags(field.protectedValue ? Qt::NoTextInteraction
                                                                    : Qt::TextSelectableByMouse);
                if (field.key == EntryAttributes::PasswordKey) {
                    value->setObjectName(QStringLiteral("viewPasswordValue"));
                } else if (!field.custom && field.key == EntryAttributes::NotesKey) {
                    value->setObjectName(QStringLiteral("viewNotesValue"));
                } else if (field.custom) {
                    value->setObjectName(QStringLiteral("viewCustomField_%1").arg(field.key));
                }
                if (field.hasValue && !field.protectedValue
                    && (field.key == QLatin1String("Key Type") || field.key == QLatin1String("Fingerprint")
                        || field.key == QLatin1String("Public Key"))) {
                    value->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                }
                row->addWidget(value, 1);

                if (field.protectedValue && field.hasValue) {
                    auto* reveal = new QPushButton(tr("Reveal"), card);
                    reveal->setProperty("role", QStringLiteral("subtleAction"));
                    reveal->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                    reveal->setCheckable(true);
                    reveal->setAccessibleName(tr("Reveal %1").arg(field.label));
                    ModernTheme::lockButtonWidthForLabels(reveal, {tr("Reveal"), tr("Hide")});
                    if (field.key == EntryAttributes::PasswordKey) {
                        reveal->setObjectName(QStringLiteral("viewPasswordReveal"));
                    } else if (!field.custom && field.key == EntryAttributes::NotesKey) {
                        reveal->setObjectName(QStringLiteral("viewNotesReveal"));
                    } else if (field.custom) {
                        reveal->setObjectName(QStringLiteral("viewCustomReveal_%1").arg(field.key));
                    }
                    row->addWidget(reveal, 0, Qt::AlignTop);
                    const auto normalFont = value->font();
                    const QPointer<QWidget> panelPtr(panel);
                    connect(reveal,
                            &QPushButton::toggled,
                            this,
                            [this, id, key = field.key, value, reveal, normalFont, panelPtr](bool show) {
                                if (show && m_session.isUnlocked() && !m_session.isBusy()) {
                                    value->setTextInteractionFlags(Qt::TextSelectableByMouse);
                                    value->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                                    value->setText(m_session.fieldValue(id, key));
                                    reveal->setText(tr("Hide"));
                                    reveal->setIcon(icons()->icon(QStringLiteral("password-show-off")));
                                } else {
                                    value->setTextInteractionFlags(Qt::NoTextInteraction);
                                    value->setFont(normalFont);
                                    value->setText(MaskedPlaceholder);
                                    reveal->setText(tr("Reveal"));
                                    reveal->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                                }
                                value->updateGeometry();
                                if (panelPtr && panelPtr->layout()) {
                                    panelPtr->layout()->invalidate();
                                    panelPtr->layout()->activate();
                                    panelPtr->adjustSize();
                                }
                            });
                }

                if (field.key == EntryAttributes::URLKey && field.hasValue && !field.protectedValue
                    && !VaultSession::parseLink(field.value).app) {
                    auto* openUrl = new QPushButton(tr("Open"), card);
                    openUrl->setObjectName(QStringLiteral("viewOpenUrlButton"));
                    openUrl->setProperty("role", QStringLiteral("subtleAction"));
                    openUrl->setIcon(icons()->icon(QStringLiteral("web")));
                    openUrl->setAccessibleName(tr("Open %1").arg(field.label));
                    row->addWidget(openUrl, 0, Qt::AlignTop);
                    connect(openUrl, &QPushButton::clicked, this, [this, id] { openEntryUrl(id); });
                }

                auto* copy = new QPushButton(tr("Copy"), card);
                copy->setProperty("role", QStringLiteral("subtleAction"));
                copy->setIcon(icons()->icon(copyIconForKey(field.key, field.custom)));
                copy->setAccessibleName(tr("Copy %1").arg(field.label));
                copy->setEnabled(field.hasValue);
                if (field.key == EntryAttributes::PasswordKey) {
                    copy->setObjectName(QStringLiteral("viewPasswordCopy"));
                } else if (field.key == EntryAttributes::UserNameKey) {
                    copy->setObjectName(QStringLiteral("viewUsernameCopy"));
                } else if (field.key == EntryAttributes::URLKey) {
                    copy->setObjectName(QStringLiteral("viewUrlCopy"));
                }
                row->addWidget(copy, 0, Qt::AlignTop);
                connect(copy, &QPushButton::clicked, this, [this, id, key = field.key, labelText = field.label] {
                    if (m_session.isUnlocked() && !m_session.isBusy()) {
                        copySecretToClipboard(m_session.fieldValue(id, key),
                                              tr("%1 copied to clipboard.").arg(labelText));
                    }
                });

                rowBox->addLayout(row);
                cardLayout->addLayout(rowBox);
            };

        const auto addTotpRow = [&](QWidget* card, QVBoxLayout* cardLayout, bool addDividerBefore) {
            if (addDividerBefore) {
                cardLayout->addWidget(makeDivider(card));
            }
            auto* totpBox = new QVBoxLayout;
            totpBox->setContentsMargins(14, 10, 14, 10);
            totpBox->setSpacing(6);
            totpBox->addWidget(label(tr("One-time password"), card, QStringLiteral("fieldLabel")));

            if (details.totp.valid) {
                auto* totpRow = new QHBoxLayout;
                totpRow->setSpacing(8);
                m_totpCodeLabel = label({}, card, QStringLiteral("totpCode"));
                m_totpCodeLabel->setObjectName(QStringLiteral("viewTotpCode"));
                m_totpCodeLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                m_totpTimerLabel = label({}, card, QStringLiteral("infoText"));
                m_totpTimerLabel->setObjectName(QStringLiteral("viewTotpTimer"));
                m_totpTimerLabel->setWordWrap(false);
                m_totpTimerLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
                const int maxTimerSample = details.totp.step >= 100 ? 999 : 99;
                m_totpTimerLabel->setMinimumWidth(
                    m_totpTimerLabel->fontMetrics().horizontalAdvance(tr("%1s").arg(maxTimerSample)) + 2);

                auto* qrTotp = new QPushButton(tr("QR"), card);
                qrTotp->setObjectName(QStringLiteral("viewTotpQrButton"));
                qrTotp->setProperty("role", QStringLiteral("subtleAction"));
                qrTotp->setToolTip(tr("Show QR code"));
                qrTotp->setAccessibleName(tr("Show TOTP QR code"));

                auto* copyTotp = new QPushButton(tr("Copy"), card);
                copyTotp->setObjectName(QStringLiteral("viewTotpCopy"));
                copyTotp->setProperty("role", QStringLiteral("subtleAction"));
                copyTotp->setIcon(icons()->icon(QStringLiteral("totp-copy")));
                copyTotp->setAccessibleName(tr("Copy One-time password"));

                totpRow->addWidget(m_totpCodeLabel, 1);
                totpRow->addWidget(m_totpTimerLabel);
                if (config()->get(Config::Security_HideTotpPreviewPanel).toBool()) {
                    m_totpCodeLabel->setProperty("concealed", true);
                    auto* reveal = new QPushButton(tr("Reveal"), card);
                    reveal->setObjectName(QStringLiteral("viewTotpReveal"));
                    reveal->setProperty("role", QStringLiteral("subtleAction"));
                    reveal->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                    reveal->setCheckable(true);
                    reveal->setAccessibleName(tr("Reveal one-time password"));
                    ModernTheme::lockButtonWidthForLabels(reveal, {tr("Reveal"), tr("Hide")});
                    totpRow->addWidget(reveal);
                    connect(reveal, &QPushButton::toggled, this, [this, reveal](bool show) {
                        reveal->setText(show ? tr("Hide") : tr("Reveal"));
                        reveal->setIcon(icons()->icon(show ? QStringLiteral("password-show-off")
                                                           : QStringLiteral("password-show-on")));
                        if (m_totpCodeLabel) {
                            m_totpCodeLabel->setProperty("concealed", !show);
                            updateLiveTotp();
                        }
                    });
                }
                totpRow->addWidget(qrTotp);
                totpRow->addWidget(copyTotp);
                totpBox->addLayout(totpRow);

                m_totpProgress = new QProgressBar(card);
                m_totpProgress->setObjectName(QStringLiteral("totpProgressBar"));
                m_totpProgress->setRange(0, static_cast<int>(details.totp.step));
                m_totpProgress->setTextVisible(false);
                m_totpProgress->setMaximumHeight(4);
                totpBox->addWidget(m_totpProgress);

                connect(qrTotp, &QPushButton::clicked, this, [this, id] { showTotpQrDialog(id); });
                connect(copyTotp, &QPushButton::clicked, this, [this, id] {
                    if (m_session.isUnlocked() && !m_session.isBusy()) {
                        const auto current = m_session.totpCode(id);
                        if (current.valid) {
                            copySecretToClipboard(current.code, tr("One-time password copied to clipboard."));
                        }
                    }
                });

                m_totpEntryId = id;
                updateLiveTotp();
                m_totpTimer.start();
            } else {
                totpBox->addWidget(
                    wrapLabel(tr("Invalid one-time password configuration"), card, QStringLiteral("infoText")));
            }
            cardLayout->addLayout(totpBox);
        };

        std::optional<VaultSession::Field> notesField;
        for (const auto& field : details.fields) {
            if (!field.custom && field.key == EntryAttributes::NotesKey && field.hasValue) {
                notesField = field;
                break;
            }
        }

#ifdef KPXC_FEATURE_SSHAGENT
        bool sshCardRendered = false;
#endif
        if (details.isTemplateDefinition) {
            auto* tmplDefCard = new QFrame(panel);
            tmplDefCard->setObjectName(QStringLiteral("fieldCard"));
            auto* tmplDefLayout = new QVBoxLayout(tmplDefCard);
            tmplDefLayout->setContentsMargins(0, 0, 0, 0);
            tmplDefLayout->setSpacing(0);

            auto* tmplHeader = new QHBoxLayout;
            tmplHeader->setContentsMargins(14, 10, 14, 10);
            tmplHeader->addWidget(label(tr("TEMPLATE FIELDS"), tmplDefCard, QStringLiteral("sectionHeader")), 1);
            auto* editFieldsBtn = new QPushButton(tr("Edit fields"), tmplDefCard);
            editFieldsBtn->setObjectName(QStringLiteral("viewEditTemplateFieldsButton"));
            editFieldsBtn->setProperty("role", QStringLiteral("subtleAction"));
            editFieldsBtn->setEnabled(editable && !details.recycled);
            connect(editFieldsBtn, &QPushButton::clicked, this, [this, id] {
                editTemplateInteractive(Tools::uuidToHex(id).toUpper());
            });
            tmplHeader->addWidget(editFieldsBtn);
            tmplDefLayout->addLayout(tmplHeader);

            if (details.templateSchemaFields.isEmpty()) {
                tmplDefLayout->addWidget(makeDivider(tmplDefCard));
                auto* emptyBox = new QHBoxLayout;
                emptyBox->setContentsMargins(14, 10, 14, 10);
                emptyBox->addWidget(
                    wrapLabel(tr("No template fields defined."), tmplDefCard, QStringLiteral("infoText")));
                tmplDefLayout->addLayout(emptyBox);
            } else {
                for (const auto& sf : details.templateSchemaFields) {
                    tmplDefLayout->addWidget(makeDivider(tmplDefCard));
                    auto* row = new QHBoxLayout;
                    row->setContentsMargins(14, 10, 14, 10);
                    row->setSpacing(8);
                    row->addWidget(wrapLabel(sf.label, tmplDefCard, QStringLiteral("fieldValue")), 1);
                    auto* badge = label(fieldTypeBadgeText(sf.type), tmplDefCard);
                    badge->setObjectName(QStringLiteral("badgePill"));
                    badge->setWordWrap(false);
                    row->addWidget(badge);
                    tmplDefLayout->addLayout(row);
                }
            }
            layout->addWidget(tmplDefCard);

            if (notesField.has_value()) {
                auto* notesCard = new QFrame(panel);
                notesCard->setObjectName(QStringLiteral("fieldCard"));
                auto* notesLayout = new QVBoxLayout(notesCard);
                notesLayout->setContentsMargins(0, 0, 0, 0);
                notesLayout->setSpacing(0);
                addCardField(notesCard, notesLayout, false, *notesField);
                layout->addWidget(notesCard);
            }
        } else if (details.hasTemplateSchema) {
            QHash<QString, VaultSession::Field> templateFieldByKey;
            bool hasNonTemplateStandardCreds = false;
            QList<VaultSession::Field> extraCustomFields;

            for (const auto& field : details.fields) {
                if (field.fromTemplate) {
                    templateFieldByKey.insert(field.key, field);
                } else if (!field.custom && field.key != EntryAttributes::TitleKey
                           && field.key != EntryAttributes::NotesKey && field.hasValue) {
                    hasNonTemplateStandardCreds = true;
                } else if (field.custom) {
                    extraCustomFields.append(field);
                }
            }

            QSet<QString> renderedKeys;
            auto* tmplCard = new QFrame(panel);
            tmplCard->setObjectName(QStringLiteral("fieldCard"));
            auto* tmplLayout = new QVBoxLayout(tmplCard);
            tmplLayout->setContentsMargins(0, 0, 0, 0);
            tmplLayout->setSpacing(0);

            auto* tmplHeader = new QHBoxLayout;
            tmplHeader->setContentsMargins(14, 10, 14, 10);
            const auto tmplHeading = details.templateName.isEmpty() ? tr("FIELDS") : details.templateName.toUpper();
            tmplHeader->addWidget(label(tmplHeading, tmplCard, QStringLiteral("sectionHeader")), 1);
            auto* editFields = new QPushButton(tr("Edit fields"), tmplCard);
            editFields->setObjectName(QStringLiteral("viewEditFieldsButton"));
            editFields->setProperty("role", QStringLiteral("subtleAction"));
            editFields->setIcon(icons()->icon(QStringLiteral("entry-edit")));
            editFields->setEnabled(editable);
            tmplHeader->addWidget(editFields);
            tmplLayout->addLayout(tmplHeader);
            connect(editFields, &QPushButton::clicked, this, [this, id] { startEditEntry(id, true); });

            bool tmplHasRows = false;
            QString pendingSectionLabel;
            for (const auto& sf : details.templateSchemaFields) {
                if (sf.type == VaultSession::FieldType::Divider) {
                    pendingSectionLabel = sf.label;
                    continue;
                }
                const auto it = templateFieldByKey.constFind(sf.key);
                if (it == templateFieldByKey.constEnd() || !it->hasValue) {
                    continue;
                }
                if (!pendingSectionLabel.isEmpty()) {
                    tmplLayout->addWidget(makeDivider(tmplCard));
                    auto* secRow = new QHBoxLayout;
                    secRow->setContentsMargins(14, 8, 14, 4);
                    secRow->addWidget(label(pendingSectionLabel.toUpper(), tmplCard, QStringLiteral("sectionHeader")));
                    tmplLayout->addLayout(secRow);
                    pendingSectionLabel.clear();
                    tmplHasRows = true;
                }
                addCardField(tmplCard, tmplLayout, true, *it);
                renderedKeys.insert(sf.key);
                tmplHasRows = true;
            }

            bool totpRendered = false;
            if (details.totp.configured && !hasNonTemplateStandardCreds) {
                addTotpRow(tmplCard, tmplLayout, true);
                totpRendered = true;
                tmplHasRows = true;
            }

            if (!tmplHasRows) {
                tmplLayout->addWidget(makeDivider(tmplCard));
                auto* emptyRow = new QHBoxLayout;
                emptyRow->setContentsMargins(14, 10, 14, 10);
                emptyRow->addWidget(
                    wrapLabel(tr("No template fields populated yet."), tmplCard, QStringLiteral("infoText")));
                tmplLayout->addLayout(emptyRow);
            }
            layout->addWidget(tmplCard);
#ifdef KPXC_FEATURE_SSHAGENT
            if (details.templateName.compare(QLatin1String("SSH Key"), Qt::CaseInsensitive) == 0) {
                buildDetailSshKeyCard(panel, layout, id, details);
                sshCardRendered = true;
            }
#endif

            // Populated non-template Credentials card
            auto* credCard = new QFrame(panel);
            credCard->setObjectName(QStringLiteral("fieldCard"));
            auto* credLayout = new QVBoxLayout(credCard);
            credLayout->setContentsMargins(0, 0, 0, 0);
            credLayout->setSpacing(0);
            bool credHasRows = false;
            for (const auto& field : details.fields) {
                if (field.custom || field.key == EntryAttributes::TitleKey || field.key == EntryAttributes::NotesKey
                    || !field.hasValue || renderedKeys.contains(field.key)) {
                    continue;
                }
                addCardField(credCard, credLayout, credHasRows, field);
                renderedKeys.insert(field.key);
                credHasRows = true;
            }
            if (details.totp.configured && !totpRendered) {
                addTotpRow(credCard, credLayout, credHasRows);
                credHasRows = true;
            }
            if (credHasRows) {
                layout->addWidget(credCard);
            } else {
                credCard->deleteLater();
            }

            // Notes card (only when populated and not already rendered in template card)
            if (notesField.has_value() && !renderedKeys.contains(EntryAttributes::NotesKey)) {
                auto* notesCard = new QFrame(panel);
                notesCard->setObjectName(QStringLiteral("fieldCard"));
                auto* notesLayout = new QVBoxLayout(notesCard);
                notesLayout->setContentsMargins(0, 0, 0, 0);
                notesLayout->setSpacing(0);
                addCardField(notesCard, notesLayout, false, *notesField);
                layout->addWidget(notesCard);
            }

            // Extra custom fields not belonging to template schema
            if (!extraCustomFields.isEmpty()) {
                auto* customCard = new QFrame(panel);
                customCard->setObjectName(QStringLiteral("fieldCard"));
                auto* customLayout = new QVBoxLayout(customCard);
                customLayout->setContentsMargins(0, 0, 0, 0);
                customLayout->setSpacing(0);

                auto* customHeader = new QHBoxLayout;
                customHeader->setContentsMargins(14, 10, 14, 10);
                customHeader->addWidget(label(tr("ADDITIONAL FIELDS"), customCard, QStringLiteral("sectionHeader")), 1);
                customLayout->addLayout(customHeader);

                for (const auto& field : extraCustomFields) {
                    addCardField(customCard, customLayout, true, field);
                }
                layout->addWidget(customCard);
            }
        } else {
            // Credentials card (only populated Username, Password, URL + configured TOTP)
            auto* credCard = new QFrame(panel);
            credCard->setObjectName(QStringLiteral("fieldCard"));
            auto* credLayout = new QVBoxLayout(credCard);
            credLayout->setContentsMargins(0, 0, 0, 0);
            credLayout->setSpacing(0);
            bool credHasRows = false;

            for (const auto& field : details.fields) {
                if (field.custom || field.key == EntryAttributes::TitleKey || field.key == EntryAttributes::NotesKey
                    || !field.hasValue) {
                    continue;
                }
                addCardField(credCard, credLayout, credHasRows, field);
                credHasRows = true;
            }
            if (details.totp.configured) {
                addTotpRow(credCard, credLayout, credHasRows);
                credHasRows = true;
            }
            if (credHasRows) {
                layout->addWidget(credCard);
            } else {
                credCard->deleteLater();
            }

            // Notes card
            if (notesField.has_value()) {
                auto* notesCard = new QFrame(panel);
                notesCard->setObjectName(QStringLiteral("fieldCard"));
                auto* notesLayout = new QVBoxLayout(notesCard);
                notesLayout->setContentsMargins(0, 0, 0, 0);
                notesLayout->setSpacing(0);
                addCardField(notesCard, notesLayout, false, *notesField);
                layout->addWidget(notesCard);
            }

            // Custom fields card
            auto* customCard = new QFrame(panel);
            customCard->setObjectName(QStringLiteral("fieldCard"));
            auto* customLayout = new QVBoxLayout(customCard);
            customLayout->setContentsMargins(0, 0, 0, 0);
            customLayout->setSpacing(0);

            auto* customHeader = new QHBoxLayout;
            customHeader->setContentsMargins(14, 10, 14, 10);
            customHeader->addWidget(
                label(credHasRows ? tr("CUSTOM FIELDS") : tr("FIELDS"), customCard, QStringLiteral("sectionHeader")),
                1);
            auto* editFields = new QPushButton(tr("Edit fields"), customCard);
            editFields->setObjectName(QStringLiteral("viewEditFieldsButton"));
            editFields->setProperty("role", QStringLiteral("subtleAction"));
            editFields->setIcon(icons()->icon(QStringLiteral("entry-edit")));
            editFields->setEnabled(editable);
            customHeader->addWidget(editFields);
            customLayout->addLayout(customHeader);
            connect(editFields, &QPushButton::clicked, this, [this, id] { startEditEntry(id, true); });

            bool hasCustom = false;
            for (const auto& field : details.fields) {
                if (!field.custom) {
                    continue;
                }
                hasCustom = true;
                addCardField(customCard, customLayout, true, field);
            }
            if (!hasCustom) {
                customLayout->addWidget(makeDivider(customCard));
                auto* emptyCustom = new QHBoxLayout;
                emptyCustom->setContentsMargins(14, 10, 14, 10);
                emptyCustom->addWidget(
                    wrapLabel((!credHasRows && !notesField.has_value())
                                  ? tr("No fields populated yet. Click Edit to add credentials or fields.")
                                  : tr("No custom fields."),
                              customCard,
                              QStringLiteral("infoText")));
                customLayout->addLayout(emptyCustom);
            }
            layout->addWidget(customCard);
        }

        if (!details.links.isEmpty()) {
            auto* linksCard = new QFrame(panel);
            linksCard->setObjectName(QStringLiteral("fieldCard"));
            auto* linksLayout = new QVBoxLayout(linksCard);
            linksLayout->setContentsMargins(0, 0, 0, 0);
            linksLayout->setSpacing(0);

            auto* linksHeader = new QHBoxLayout;
            linksHeader->setContentsMargins(14, 10, 14, 10);
            linksHeader->addWidget(label(tr("WEBSITES & APPS"), linksCard, QStringLiteral("sectionHeader")), 1);
            linksLayout->addLayout(linksHeader);

            for (const auto& link : details.links) {
                linksLayout->addWidget(makeDivider(linksCard));
                auto* rowBox = new QVBoxLayout;
                rowBox->setContentsMargins(14, 10, 14, 10);
                rowBox->setSpacing(4);
                const auto kind = !link.app       ? tr("Website")
                                  : link.verified ? tr("Android app · verified for passkeys")
                                                  : tr("Android app");
                rowBox->addWidget(label(kind, linksCard, QStringLiteral("fieldLabel")));

                auto* row = new QHBoxLayout;
                row->setSpacing(6);
                auto* value = wrapLabel(link.value, linksCard, QStringLiteral("fieldValue"));
                value->setObjectName(QStringLiteral("viewLinkValue"));
                value->setTextInteractionFlags(Qt::TextSelectableByMouse);
                row->addWidget(value, 1);

                auto* copyBtn = new QPushButton(tr("Copy"), linksCard);
                copyBtn->setProperty("role", QStringLiteral("subtleAction"));
                copyBtn->setIcon(icons()->icon(QStringLiteral("clipboard-text")));
                copyBtn->setAccessibleName(tr("Copy %1").arg(link.value));
                row->addWidget(copyBtn, 0, Qt::AlignTop);
                connect(copyBtn, &QPushButton::clicked, this, [this, text = link.value] {
                    copySecretToClipboard(text, tr("Copied to clipboard."));
                });

                rowBox->addLayout(row);
                linksLayout->addLayout(rowBox);
            }
            layout->addWidget(linksCard);
        }

        // Passkey card (read-only metadata; never displays private key material)
        if (details.passkey.present) {
            auto* passkeyFrame = new QFrame(panel);
            passkeyFrame->setObjectName(QStringLiteral("fieldCard"));
            auto* passkeyFrameLayout = new QVBoxLayout(passkeyFrame);
            passkeyFrameLayout->setContentsMargins(0, 0, 0, 0);
            passkeyFrameLayout->setSpacing(0);

            auto* passkeyCard = new QWidget(passkeyFrame);
            passkeyCard->setObjectName(QStringLiteral("detailPasskeyCard"));
            auto* pkLayout = new QVBoxLayout(passkeyCard);
            pkLayout->setContentsMargins(0, 0, 0, 0);
            pkLayout->setSpacing(0);

            auto* pkHeader = new QHBoxLayout;
            pkHeader->setContentsMargins(14, 10, 14, 10);
            pkHeader->addWidget(label(tr("PASSKEY"), passkeyCard, QStringLiteral("sectionHeader")), 1);
#ifdef KPXC_FEATURE_BROWSER
            auto* removePasskeyBtn = new QPushButton(tr("Remove"), passkeyCard);
            removePasskeyBtn->setObjectName(QStringLiteral("viewPasskeyRemoveButton"));
            removePasskeyBtn->setProperty("role", QStringLiteral("subtleAction"));
            removePasskeyBtn->setEnabled(editable && !details.recycled);
            pkHeader->addWidget(removePasskeyBtn);
            connect(removePasskeyBtn, &QPushButton::clicked, this, [this, id] { removePasskeyInteractive(id); });
#endif
            pkLayout->addLayout(pkHeader);

            const auto addPasskeyRow =
                [&](const QString& titleText, const QString& val, const QString& objName, bool mono) {
                    if (val.isEmpty()) {
                        return;
                    }
                    pkLayout->addWidget(makeDivider(passkeyCard));
                    auto* rowBox = new QVBoxLayout;
                    rowBox->setContentsMargins(14, 10, 14, 10);
                    rowBox->setSpacing(4);
                    rowBox->addWidget(label(titleText, passkeyCard, QStringLiteral("fieldLabel")));

                    auto* row = new QHBoxLayout;
                    row->setSpacing(6);
                    auto* valueLabel = wrapLabel(val, passkeyCard, QStringLiteral("fieldValue"));
                    valueLabel->setObjectName(objName);
                    valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
                    if (mono) {
                        valueLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    }
                    row->addWidget(valueLabel, 1);

                    auto* copyBtn = new QPushButton(tr("Copy"), passkeyCard);
                    copyBtn->setObjectName(QStringLiteral("copy_%1").arg(objName));
                    copyBtn->setProperty("role", QStringLiteral("subtleAction"));
                    copyBtn->setIcon(icons()->icon(QStringLiteral("clipboard-text")));
                    copyBtn->setAccessibleName(tr("Copy %1").arg(titleText));
                    row->addWidget(copyBtn, 0, Qt::AlignTop);
                    connect(copyBtn, &QPushButton::clicked, this, [this, titleText, val] {
                        copySecretToClipboard(val, tr("%1 copied to clipboard.").arg(titleText));
                    });

                    rowBox->addLayout(row);
                    pkLayout->addLayout(rowBox);
                };

            addPasskeyRow(
                tr("Relying Party"), details.passkey.relyingParty, QStringLiteral("viewPasskeyRelyingParty"), false);
            addPasskeyRow(
                tr("Passkey Username"), details.passkey.username, QStringLiteral("viewPasskeyUsername"), false);
            addPasskeyRow(
                tr("Credential ID"), details.passkey.credentialId, QStringLiteral("viewPasskeyCredentialId"), true);

            passkeyFrameLayout->addWidget(passkeyCard);
            layout->addWidget(passkeyFrame);
        }

        // Attachments card (hide internal KeeAgent XML and managed SSH key attachment shown in SSH card)
        QString managedSshAttachment;
#ifdef KPXC_FEATURE_SSHAGENT
        if (const auto* rawAttEntry = m_session.legacyEntry(id)) {
            KeeAgentSettings sshAtt;
            if (sshAtt.fromEntry(rawAttEntry) && sshAtt.selectedType() == QLatin1String("attachment")) {
                managedSshAttachment = sshAtt.attachmentName();
            }
        }
#endif
        QList<VaultSession::AttachmentInfo> visibleAttachments;
        visibleAttachments.reserve(details.attachments.size());
        for (const auto& att : details.attachments) {
            if (att.key == QLatin1String("KeeAgent.settings")) {
                continue;
            }
            if (!managedSshAttachment.isEmpty() && att.key == managedSshAttachment) {
                continue;
            }
            visibleAttachments.append(att);
        }
        if (!visibleAttachments.isEmpty()) {
            auto* attFrame = new QFrame(panel);
            attFrame->setObjectName(QStringLiteral("fieldCard"));
            auto* attFrameLayout = new QVBoxLayout(attFrame);
            attFrameLayout->setContentsMargins(0, 0, 0, 0);
            attFrameLayout->setSpacing(0);

            auto* attCard = new QWidget(attFrame);
            attCard->setObjectName(QStringLiteral("viewAttachmentsCard"));
            auto* attLayout = new QVBoxLayout(attCard);
            attLayout->setContentsMargins(0, 0, 0, 0);
            attLayout->setSpacing(0);

            auto* attHeader = new QHBoxLayout;
            attHeader->setContentsMargins(14, 10, 14, 10);
            attHeader->addWidget(label(tr("ATTACHMENTS"), attCard, QStringLiteral("sectionHeader")), 1);
            auto* attachBtn = new QPushButton(tr("Attach file…"), attCard);
            attachBtn->setObjectName(QStringLiteral("viewAttachFileButton"));
            attachBtn->setProperty("role", QStringLiteral("subtleAction"));
            attachBtn->setEnabled(editable && !details.recycled);
            attHeader->addWidget(attachBtn);
            attLayout->addLayout(attHeader);
            connect(attachBtn, &QPushButton::clicked, this, [this, id] { attachFileToEntry(id); });

            const auto locale = QLocale::system();
            for (const auto& att : visibleAttachments) {
                attLayout->addWidget(makeDivider(attCard));
                auto* row = new QHBoxLayout;
                row->setContentsMargins(14, 10, 14, 10);
                row->setSpacing(8);

                auto* infoCol = new QVBoxLayout;
                infoCol->setSpacing(2);
                infoCol->addWidget(wrapLabel(att.key, attCard, QStringLiteral("fieldValue")));
                infoCol->addWidget(label(locale.formattedDataSize(att.size), attCard, QStringLiteral("infoText")));
                row->addLayout(infoCol, 1);

                bool canPreview = false;
                if (att.size > 0 && att.size <= 8 * 1024 * 1024) {
                    const auto data = m_session.attachmentData(id, att.key);
                    canPreview = decodeAttachmentPreview(data, nullptr, nullptr);
                }

                auto* previewBtn = new QPushButton(tr("Preview"), attCard);
                previewBtn->setObjectName(QStringLiteral("viewAttachmentPreview_%1").arg(att.key));
                previewBtn->setProperty("role", QStringLiteral("subtleAction"));
                previewBtn->setEnabled(canPreview);
                row->addWidget(previewBtn, 0, Qt::AlignVCenter);
                connect(
                    previewBtn, &QPushButton::clicked, this, [this, id, key = att.key] { previewAttachment(id, key); });

                auto* saveAttBtn = new QPushButton(tr("Save…"), attCard);
                saveAttBtn->setObjectName(QStringLiteral("viewAttachmentSave_%1").arg(att.key));
                saveAttBtn->setProperty("role", QStringLiteral("subtleAction"));
                saveAttBtn->setIcon(icons()->icon(QStringLiteral("document-save")));
                row->addWidget(saveAttBtn, 0, Qt::AlignVCenter);
                connect(saveAttBtn, &QPushButton::clicked, this, [this, id, key = att.key] {
                    saveAttachmentToFile(id, key);
                });

                attLayout->addLayout(row);
            }

            attFrameLayout->addWidget(attCard);
            layout->addWidget(attFrame);
        }

        // History card
        if (!details.history.isEmpty()) {
            auto* histFrame = new QFrame(panel);
            histFrame->setObjectName(QStringLiteral("fieldCard"));
            auto* histFrameLayout = new QVBoxLayout(histFrame);
            histFrameLayout->setContentsMargins(0, 0, 0, 0);
            histFrameLayout->setSpacing(0);

            auto* histCard = new QWidget(histFrame);
            histCard->setObjectName(QStringLiteral("viewHistoryCard"));
            auto* histLayout = new QVBoxLayout(histCard);
            histLayout->setContentsMargins(0, 0, 0, 0);
            histLayout->setSpacing(0);

            auto* histHeader = new QHBoxLayout;
            histHeader->setContentsMargins(14, 10, 14, 10);
            histHeader->addWidget(label(tr("HISTORY"), histCard, QStringLiteral("sectionHeader")), 1);
            auto* clearBtn = new QPushButton(tr("Clear"), histCard);
            clearBtn->setObjectName(QStringLiteral("viewHistoryClearAll"));
            clearBtn->setProperty("role", QStringLiteral("subtleAction"));
            clearBtn->setEnabled(editable && !details.recycled);
            histHeader->addWidget(clearBtn);
            histLayout->addLayout(histHeader);
            connect(clearBtn, &QPushButton::clicked, this, [this, id] { clearEntryHistory(id); });

            const auto locale = QLocale::system();
            for (const auto& rev : details.history) {
                histLayout->addWidget(makeDivider(histCard));
                auto* row = new QHBoxLayout;
                row->setContentsMargins(14, 10, 14, 10);
                row->setSpacing(6);

                auto* infoCol = new QVBoxLayout;
                infoCol->setSpacing(2);
                const auto stamp = rev.lastModificationTime.isValid()
                                       ? locale.toString(rev.lastModificationTime, QLocale::ShortFormat)
                                       : tr("Unknown time");
                const auto headline = rev.title.isEmpty() ? stamp : QStringLiteral("%1 · %2").arg(stamp, rev.title);
                infoCol->addWidget(wrapLabel(headline, histCard, QStringLiteral("fieldValue")));

                QStringList revisionMeta;
                if (!rev.changedFields.isEmpty()) {
                    revisionMeta.append(rev.changedFields.join(QStringLiteral(", ")));
                }
                revisionMeta.append(locale.formattedDataSize(rev.size));
                infoCol->addWidget(
                    wrapLabel(revisionMeta.join(QStringLiteral(" · ")), histCard, QStringLiteral("infoText")));
                row->addLayout(infoCol, 1);

                auto* viewBtn = new QPushButton(tr("View"), histCard);
                viewBtn->setObjectName(QStringLiteral("viewHistoryView_%1").arg(rev.index));
                viewBtn->setProperty("role", QStringLiteral("subtleAction"));
                row->addWidget(viewBtn, 0, Qt::AlignVCenter);
                connect(viewBtn, &QPushButton::clicked, this, [this, id, idx = rev.index] {
                    viewHistorySnapshot(id, idx);
                });

                auto* restoreBtn = new QPushButton(tr("Restore"), histCard);
                restoreBtn->setObjectName(QStringLiteral("viewHistoryRestore_%1").arg(rev.index));
                restoreBtn->setProperty("role", QStringLiteral("subtleAction"));
                restoreBtn->setEnabled(editable && !details.recycled);
                row->addWidget(restoreBtn, 0, Qt::AlignVCenter);
                connect(restoreBtn, &QPushButton::clicked, this, [this, id, idx = rev.index] {
                    restoreHistoryRevision(id, idx);
                });

                auto* deleteBtn = new QPushButton(tr("Delete"), histCard);
                deleteBtn->setObjectName(QStringLiteral("viewHistoryDelete_%1").arg(rev.index));
                deleteBtn->setProperty("role", QStringLiteral("subtleAction"));
                deleteBtn->setEnabled(editable && !details.recycled);
                row->addWidget(deleteBtn, 0, Qt::AlignVCenter);
                connect(deleteBtn, &QPushButton::clicked, this, [this, id, idx = rev.index] {
                    deleteHistoryRevision(id, idx);
                });

                histLayout->addLayout(row);
            }

            histFrameLayout->addWidget(histCard);
            layout->addWidget(histFrame);
        }

#ifdef KPXC_FEATURE_SSHAGENT
        if (!sshCardRendered) {
            buildDetailSshKeyCard(panel, layout, id, details);
        }
#endif

        // Footer metadata
        if (details.creationTime.isValid() && details.lastModificationTime.isValid()) {
            const auto locale = QLocale::system();
            QString footer = tr("Modified %1 · Created %2")
                                 .arg(locale.toString(details.lastModificationTime, QLocale::ShortFormat),
                                      locale.toString(details.creationTime, QLocale::ShortFormat));
            if (details.expires && details.expiryTime.isValid()) {
                const QDate localExpDate = details.expiryTime.toLocalTime().date();
                const QString expText = DateFieldUtils::formatDisplayDate(localExpDate).isEmpty()
                                            ? localExpDate.toString(Qt::ISODate)
                                            : DateFieldUtils::formatDisplayDate(localExpDate);
                footer += QStringLiteral(" · ") + tr("Expires %1").arg(expText);
            }
            auto* footerLabel = wrapLabel(footer, panel, QStringLiteral("infoText"));
            footerLabel->setContentsMargins(4, 2, 4, 0);
            layout->addWidget(footerLabel);
        }
    } else {
        auto* emptyCard = new QFrame(panel);
        emptyCard->setObjectName(QStringLiteral("fieldCard"));
        auto* emptyLayout = new QVBoxLayout(emptyCard);
        emptyLayout->setContentsMargins(18, 16, 18, 16);
        emptyLayout->setSpacing(10);

        const bool hasFilters =
            !m_search->text().trimmed().isEmpty()
            || (m_activeSmartFilter == VaultSession::SmartFilter::AllItems && m_quickFilter != QuickFilterKind::All);
        emptyLayout->addWidget(wrapLabel(
            hasFilters ? tr("No matching entries") : tr("Select an entry"), emptyCard, QStringLiteral("paneTitle")));
        emptyLayout->addWidget(wrapLabel(hasFilters
                                             ? tr("Clear the search box or filter chips to view more items.")
                                             : tr("Choose an entry from the middle column, or create a new one."),
                                         emptyCard,
                                         QStringLiteral("infoText")));
        if (m_session.isUnlocked() && m_session.canEdit() && !m_session.isBusy() && !hasFilters) {
            auto* newButton = new QPushButton(tr("New entry"), emptyCard);
            newButton->setObjectName(QStringLiteral("emptyNewEntryButton"));
            newButton->setIcon(icons()->icon(QStringLiteral("entry-new")));
            emptyLayout->addWidget(newButton, 0, Qt::AlignLeft);
            connect(newButton, &QPushButton::clicked, this, &ModernWindow::startNewEntry);
        }
        layout->addWidget(emptyCard);
    }
    layout->addStretch();
    m_detail->setUpdatesEnabled(false);
    const auto restoreDetailUpdates = qScopeGuard([this] { m_detail->setUpdatesEnabled(true); });
    m_detail->setWidget(panel);
}

#ifdef KPXC_FEATURE_SSHAGENT
void ModernWindow::buildDetailSshKeyCard(QWidget* panel,
                                         QVBoxLayout* layout,
                                         const QUuid& id,
                                         const VaultSession::EntryDetails& details)
{
    const auto* rawEntry = m_session.legacyEntry(id);
    if (!rawEntry || !rawEntry->database()) {
        return;
    }
    const bool isSshKeyTemplate = (details.templateName.compare(QLatin1String("SSH Key"), Qt::CaseInsensitive) == 0)
                                  || (rawEntry->attributes()
                                          ->value(QStringLiteral("KP2A_TemplateId"))
                                          .compare(QLatin1String("builtin:ssh-key"), Qt::CaseInsensitive)
                                      == 0);

    // Show card on SSH Key template entries (even before a key is attached) or entries with KeeAgent config
    KeeAgentSettings sshSettings;
    const bool hasSshSettings = sshSettings.fromEntry(rawEntry);
    if (!isSshKeyTemplate && (!hasSshSettings || (!sshSettings.keyConfigured() && !sshSettings.allowUseOfSshKey()))) {
        return;
    }

    OpenSSHKey openSshKey;
    const auto openKeyGuard = qScopeGuard([&openSshKey] { openSshKey.clearPrivate(); });
    const bool keyParsed =
        hasSshSettings && sshSettings.keyConfigured() && sshSettings.toOpenSSHKey(rawEntry, openSshKey, false);

    // Check live agent status for header pill without touching or decrypting the private key
    const bool agentEnabled = sshAgent()->isEnabled();
    const bool canOperateKey = agentEnabled && sshSettings.keyConfigured();
    bool isLoaded = false;
    if (agentEnabled && keyParsed && sshAgent()->isAgentRunning()) {
        sshAgent()->checkIdentity(openSshKey, isLoaded);
    }

    auto* sshCard = new QFrame(panel);
    sshCard->setObjectName(QStringLiteral("detailSshKeyCard"));
    auto* sshLayout = new QVBoxLayout(sshCard);
    sshLayout->setContentsMargins(0, 0, 0, 0);
    sshLayout->setSpacing(0);

    auto* sshHeader = new QHBoxLayout;
    sshHeader->setContentsMargins(14, 10, 14, 10);
    sshHeader->setSpacing(8);
    sshHeader->addWidget(label(isSshKeyTemplate ? tr("SSH AGENT & PRIVATE KEY") : tr("SSH KEY"),
                               sshCard,
                               QStringLiteral("sectionHeader")),
                         1);

    auto* statusPill =
        label(!agentEnabled ? tr("Agent disabled") : (isLoaded ? tr("Loaded in Agent") : tr("Not in Agent")), sshCard);
    statusPill->setObjectName(QStringLiteral("detailSshAgentStatusPill"));
    statusPill->setProperty("agentState",
                            !agentEnabled ? QStringLiteral("disabled")
                                          : (isLoaded ? QStringLiteral("loaded") : QStringLiteral("idle")));
    statusPill->setWordWrap(false);
    sshHeader->addWidget(statusPill);
    sshLayout->addLayout(sshHeader);
    sshLayout->addWidget(makeDivider(sshCard));

    auto* body = new QVBoxLayout;
    body->setContentsMargins(14, 10, 14, 10);
    body->setSpacing(8);

    const QString attName =
        (sshSettings.selectedType() == QLatin1String("attachment")) ? sshSettings.attachmentName() : QString();
    bool hasAttachment = false;
    for (const auto& att : details.attachments) {
        if (!attName.isEmpty() && att.key == attName) {
            hasAttachment = true;
            break;
        }
    }
    buildSshPrivateKeySection(panel, sshCard, body, id, attName, hasAttachment, sshSettings.fileName());

    // Avoid duplicating Fingerprint when the SSH Key template already displays it above
    bool hasTemplateFingerprint = false;
    QString fallbackPublicKey;
    for (const auto& field : details.fields) {
        if (field.key == QLatin1String("Fingerprint") && field.hasValue && !field.value.trimmed().isEmpty()) {
            hasTemplateFingerprint = true;
        } else if (field.key == QLatin1String("Public Key") && field.hasValue && !field.value.trimmed().isEmpty()) {
            fallbackPublicKey = field.value.trimmed();
        }
    }

    if (keyParsed && !openSshKey.fingerprint().isEmpty() && (!isSshKeyTemplate || !hasTemplateFingerprint)) {
        body->addWidget(label(tr("Fingerprint"), sshCard, QStringLiteral("fieldLabel")));
        const auto typeName = openSshKey.type();
        const auto fpLine = typeName.isEmpty() ? openSshKey.fingerprint()
                                               : QStringLiteral("%1 · %2").arg(typeName, openSshKey.fingerprint());
        auto* fpLabel = wrapLabel(fpLine, sshCard, QStringLiteral("fieldValue"));
        fpLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        fpLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        body->addWidget(fpLabel);
    }
    if (keyParsed && !openSshKey.comment().isEmpty()) {
        body->addWidget(wrapLabel(tr("Comment · %1").arg(openSshKey.comment()), sshCard, QStringLiteral("infoText")));
    }

    // Wrapping action bar stays clean across narrow and wide detail panes without horizontal scrolling
    auto* actionsHost = new QWidget(sshCard);
    auto* actionsLayout = new FlowLayout(6, 6, actionsHost);
    actionsLayout->setContentsMargins(0, 2, 0, 2);

    auto* addBtn = new QPushButton(tr("Add to Agent"), actionsHost);
    addBtn->setObjectName(QStringLiteral("detailSshAddButton"));
    addBtn->setProperty("role", QStringLiteral("subtleAction"));
    addBtn->setEnabled(canOperateKey);
    actionsLayout->addWidget(addBtn);
    connect(addBtn, &QPushButton::clicked, this, [this, id] { addEntryToSshAgent(id); });

    auto* removeBtn = new QPushButton(tr("Remove from Agent"), actionsHost);
    removeBtn->setObjectName(QStringLiteral("detailSshRemoveButton"));
    removeBtn->setProperty("role", QStringLiteral("subtleAction"));
    removeBtn->setEnabled(canOperateKey);
    actionsLayout->addWidget(removeBtn);
    connect(removeBtn, &QPushButton::clicked, this, [this, id] { removeEntryFromSshAgent(id); });

    // Expose one-click public key export and ~/.ssh/config snippet helpers whenever public material exists
    const QString publicKey = (keyParsed && !openSshKey.publicKey().trimmed().isEmpty())
                                  ? openSshKey.publicKey().trimmed()
                                  : fallbackPublicKey;
    if (!publicKey.isEmpty()) {
        const QString stem = suggestedSshKeyStem(details, attName);
#ifndef Q_OS_WIN
        const QString customSocket = sshAgent()->useManagedAgent() ? sshAgent()->managedIdentityAgentConfigValue()
                                                                   : sshAgent()->authSockOverride().trimmed();
#else
        const QString customSocket = sshAgent()->authSockOverride().trimmed();
#endif
        const QString configSnippet = buildSshConfigSnippet(details, stem, customSocket);

        auto* copyPubBtn = new QPushButton(tr("Copy Public Key"), actionsHost);
        copyPubBtn->setObjectName(QStringLiteral("detailSshCopyPublicKeyButton"));
        copyPubBtn->setProperty("role", QStringLiteral("subtleAction"));
        copyPubBtn->setIcon(icons()->icon(QStringLiteral("clipboard-text")));
        actionsLayout->addWidget(copyPubBtn);
        connect(copyPubBtn, &QPushButton::clicked, this, [this, publicKey] {
            clipboard()->setText(publicKey);
            statusBar()->showMessage(tr("Copied public key to clipboard."), 3000);
        });

        auto* savePubBtn = new QPushButton(tr("Save .pub…"), actionsHost);
        savePubBtn->setObjectName(QStringLiteral("detailSshSavePublicKeyButton"));
        savePubBtn->setProperty("role", QStringLiteral("subtleAction"));
        savePubBtn->setIcon(icons()->icon(QStringLiteral("document-save")));
        actionsLayout->addWidget(savePubBtn);
        connect(savePubBtn, &QPushButton::clicked, this, [this, publicKey, stem] {
            saveSshPublicKeyToFile(publicKey, stem);
        });

        auto* copyCfgBtn = new QPushButton(tr("Copy ~/.ssh/config"), actionsHost);
        copyCfgBtn->setObjectName(QStringLiteral("detailSshCopyConfigButton"));
        copyCfgBtn->setProperty("role", QStringLiteral("subtleAction"));
        copyCfgBtn->setIcon(icons()->icon(QStringLiteral("clipboard-text")));
        actionsLayout->addWidget(copyCfgBtn);
        connect(copyCfgBtn, &QPushButton::clicked, this, [this, configSnippet] {
            clipboard()->setText(configSnippet);
            statusBar()->showMessage(tr("Copied ~/.ssh/config snippet to clipboard."), 3000);
        });
    }
    body->addWidget(actionsHost);

    // Summarize active KeeAgent unlock/lock/confirmation/lifetime policies as wrapping pills
    const bool hasLifetime =
        sshSettings.useLifetimeConstraintWhenAdding() && sshSettings.lifetimeConstraintDuration() > 0;
    if (sshSettings.addAtDatabaseOpen() || sshSettings.removeAtDatabaseClose()
        || sshSettings.useConfirmConstraintWhenAdding() || hasLifetime) {
        auto* pillsHost = new QWidget(sshCard);
        auto* pillsLayout = new FlowLayout(6, 6, pillsHost);
        pillsLayout->setContentsMargins(0, 0, 0, 0);
        auto addPill = [pillsHost, pillsLayout](const QString& text) {
            auto* p = label(text, pillsHost);
            p->setObjectName(QStringLiteral("badgePill"));
            p->setWordWrap(false);
            pillsLayout->addWidget(p);
        };
        if (sshSettings.addAtDatabaseOpen()) {
            addPill(tr("Add at unlock"));
        }
        if (sshSettings.removeAtDatabaseClose()) {
            addPill(tr("Remove at lock"));
        }
        if (sshSettings.useConfirmConstraintWhenAdding()) {
            addPill(tr("Confirm on use"));
        }
        if (hasLifetime) {
            addPill(tr("Lifetime %1s").arg(sshSettings.lifetimeConstraintDuration()));
        }
        body->addWidget(pillsHost);
    }

    // Provide direct link to Application Settings when global SSH Agent integration is off or managed agent failed
#ifndef Q_OS_WIN
    const bool managedUnavailable = agentEnabled && sshAgent()->useManagedAgent()
                                    && !sshAgent()->isManagedAgentRunning() && !sshAgent()->errorString().isEmpty();
#else
    const bool managedUnavailable = false;
#endif
    if (!agentEnabled || managedUnavailable) {
        const QString statusMsg = !agentEnabled ? tr("SSH Agent integration is disabled in Application Settings.")
                                                : sshAgent()->errorString();
        auto* disabledRow = new QHBoxLayout;
        disabledRow->setSpacing(8);
        disabledRow->addWidget(wrapLabel(statusMsg, sshCard, QStringLiteral("infoText")), 1);
        auto* openSettingsBtn = new QPushButton(tr("SSH Agent Settings…"), sshCard);
        openSettingsBtn->setObjectName(QStringLiteral("detailSshOpenSettingsButton"));
        openSettingsBtn->setProperty("role", QStringLiteral("subtleAction"));
        disabledRow->addWidget(openSettingsBtn);
        connect(openSettingsBtn, &QPushButton::clicked, this, &ModernWindow::openApplicationSettings);
        body->addLayout(disabledRow);
    }

    sshLayout->addLayout(body);
    layout->addWidget(sshCard);
}

namespace
{
    // Fetch a private-key attachment, decode UTF-8 if textual, invoke callback, and zero-fill temporary buffers.
    template <typename Callback>
    void withDecodedPrivateKeyAttachment(const VaultSession& session,
                                         const QUuid& id,
                                         const QString& attName,
                                         Callback&& callback)
    {
        QByteArray raw = session.attachmentData(id, attName);
        const auto rawGuard = qScopeGuard([&raw] { VaultSession::scrubSecret(raw); });
        QStringDecoder decoder(QStringDecoder::Utf8);
        QString pem = decoder.decode(raw);
        const auto pemGuard = qScopeGuard([&pem] { VaultSession::scrubSecret(pem); });
        const bool isValidText = !decoder.hasError() && !raw.contains('\0') && !pem.trimmed().isEmpty();
        callback(pem, isValidText, raw.size());
    }
} // namespace

void ModernWindow::buildSshPrivateKeySection(QWidget* panel,
                                             QWidget* sshCard,
                                             QVBoxLayout* body,
                                             const QUuid& id,
                                             const QString& attName,
                                             bool hasAttachment,
                                             const QString& externalFileName)
{
    if (!attName.isEmpty()) {
        // Render masked private-key attachment row with Reveal, Copy, and Save actions
        auto* privHdr = new QHBoxLayout;
        privHdr->setSpacing(6);
        privHdr->addWidget(label(tr("Private Key"), sshCard, QStringLiteral("fieldLabel")));
        privHdr->addWidget(label(tr("Attachment · %1").arg(attName), sshCard, QStringLiteral("infoText")), 1);
        body->addLayout(privHdr);

        auto* privRow = new QHBoxLayout;
        privRow->setSpacing(6);
        auto* privValue = wrapLabel(hasAttachment ? MaskedPlaceholder : tr("Missing attachment (%1)").arg(attName),
                                    sshCard,
                                    hasAttachment ? QStringLiteral("fieldValue") : QStringLiteral("infoText"));
        privValue->setObjectName(QStringLiteral("detailSshPrivateKeyValue"));
        privValue->setTextInteractionFlags(Qt::NoTextInteraction);
        privRow->addWidget(privValue, 1);

        auto* revealBtn = new QPushButton(tr("Reveal"), sshCard);
        revealBtn->setObjectName(QStringLiteral("detailSshRevealPrivateKeyButton"));
        revealBtn->setProperty("role", QStringLiteral("subtleAction"));
        revealBtn->setIcon(icons()->icon(QStringLiteral("password-show-on")));
        revealBtn->setCheckable(true);
        revealBtn->setEnabled(hasAttachment);
        ModernTheme::lockButtonWidthForLabels(revealBtn, {tr("Reveal"), tr("Hide")});
        privRow->addWidget(revealBtn, 0, Qt::AlignTop);

        auto* copyPrivBtn = new QPushButton(tr("Copy"), sshCard);
        copyPrivBtn->setObjectName(QStringLiteral("detailSshCopyPrivateKeyButton"));
        copyPrivBtn->setProperty("role", QStringLiteral("subtleAction"));
        copyPrivBtn->setIcon(icons()->icon(QStringLiteral("password-copy")));
        copyPrivBtn->setEnabled(hasAttachment);
        privRow->addWidget(copyPrivBtn, 0, Qt::AlignTop);

        auto* savePrivBtn = new QPushButton(tr("Save…"), sshCard);
        savePrivBtn->setObjectName(QStringLiteral("detailSshSavePrivateKeyButton"));
        savePrivBtn->setProperty("role", QStringLiteral("subtleAction"));
        savePrivBtn->setIcon(icons()->icon(QStringLiteral("document-save")));
        savePrivBtn->setEnabled(hasAttachment);
        privRow->addWidget(savePrivBtn, 0, Qt::AlignTop);
        body->addLayout(privRow);
        connect(savePrivBtn, &QPushButton::clicked, this, [this, id, attName] { saveAttachmentToFile(id, attName); });

        // Fetch private key attachment on demand for inline reveal and wipe temporary buffers immediately
        const auto normalFont = privValue->font();
        const QPointer<QWidget> panelPtr(panel);
        connect(revealBtn,
                &QPushButton::toggled,
                this,
                [this, id, attName, privValue, revealBtn, normalFont, panelPtr](bool show) {
                    if (!panelPtr) {
                        return;
                    }
                    if (show && m_session.isUnlocked() && !m_session.isBusy()) {
                        withDecodedPrivateKeyAttachment(
                            m_session,
                            id,
                            attName,
                            [privValue, revealBtn](const QString& pem, bool isValidText, qsizetype rawSize) {
                                privValue->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                                privValue->setTextInteractionFlags(Qt::TextSelectableByMouse);
                                privValue->setText(isValidText ? pem.trimmed()
                                                               : tr("Binary private key (%1 bytes)").arg(rawSize));
                                revealBtn->setText(tr("Hide"));
                                revealBtn->setIcon(icons()->icon(QStringLiteral("password-show-off")));
                            });
                    } else {
                        privValue->setTextInteractionFlags(Qt::NoTextInteraction);
                        privValue->setFont(normalFont);
                        privValue->setText(MaskedPlaceholder);
                        revealBtn->setText(tr("Reveal"));
                        revealBtn->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                    }
                });

        // Copy UTF-8 private key to auto-clearing clipboard without retaining decrypted plaintext
        connect(copyPrivBtn, &QPushButton::clicked, this, [this, id, attName] {
            if (!m_session.isUnlocked() || m_session.isBusy()) {
                return;
            }
            withDecodedPrivateKeyAttachment(
                m_session, id, attName, [this](const QString& pem, bool isValidText, qsizetype) {
                    if (isValidText) {
                        clipboard()->setText(pem);
                        statusBar()->showMessage(tr("Copied private key to clipboard."), 3000);
                    } else {
                        statusBar()->showMessage(tr("Private key attachment could not be copied as text."), 4000);
                    }
                });
        });

        // Re-mask any revealed private key immediately when vault locking begins
        connect(this, &ModernWindow::vaultLocking, sshCard, [privValue, revealBtn, normalFont] {
            const QSignalBlocker blockReveal(revealBtn);
            revealBtn->setChecked(false);
            revealBtn->setText(tr("Reveal"));
            privValue->setTextInteractionFlags(Qt::NoTextInteraction);
            privValue->setFont(normalFont);
            privValue->setText(MaskedPlaceholder);
        });
    } else if (!externalFileName.isEmpty()) {
        // Fallback summary when KeeAgent points to an external key file on disk
        body->addWidget(label(tr("Key Source"), sshCard, QStringLiteral("fieldLabel")));
        body->addWidget(
            wrapLabel(tr("External file · %1").arg(externalFileName), sshCard, QStringLiteral("fieldValue")));
    } else {
        // Empty-state guidance for SSH Key entries that have no private key attached yet
        body->addWidget(
            wrapLabel(tr("No private key attached yet. Edit this entry to generate, import, or paste an SSH key."),
                      sshCard,
                      QStringLiteral("infoText")));
    }
}

void ModernWindow::saveSshPublicKeyToFile(const QString& publicKey, const QString& suggestedBaseName)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || publicKey.trimmed().isEmpty()) {
        return;
    }
    QString stem = Tools::cleanFilename(suggestedBaseName);
    if (stem.endsWith(QLatin1String(".pub"), Qt::CaseInsensitive)) {
        stem.chop(4);
    }
    if (stem.isEmpty() || stem == QLatin1String(".") || stem == QLatin1String("..")) {
        stem = QStringLiteral("id_ssh");
    }

    QString dir = FileDialog::getLastDir(QStringLiteral("ssh_public_key"));
    if (dir.isEmpty()) {
        const QString sshDir = QDir::home().filePath(QStringLiteral(".ssh"));
        dir = QFileInfo(sshDir).isDir() ? sshDir : QDir::homePath();
    }
    const QString defaultPath = QDir(dir).filePath(stem + QStringLiteral(".pub"));
    const auto destPath = fileDialog()->getSaveFileName(
        this, tr("Save SSH Public Key"), defaultPath, tr("SSH Public Key (*.pub);;All files (*)"));
    if (destPath.isEmpty() || !m_session.isUnlocked()) {
        return;
    }
    FileDialog::saveLastDir(QStringLiteral("ssh_public_key"), destPath, true);

    const QByteArray payload = (publicKey.trimmed() + QLatin1Char('\n')).toUtf8();
    QSaveFile out(destPath);
    out.setDirectWriteFallback(!config()->get(Config::UseAtomicSaves).toBool());
    if (!out.open(QIODevice::WriteOnly)) {
        statusBar()->showMessage(tr("Could not write file: %1").arg(out.errorString()), 5000);
        return;
    }
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    if (out.write(payload) != payload.size() || !out.commit()) {
        const QString err = out.errorString();
        out.cancelWriting();
        statusBar()->showMessage(tr("Could not write file: %1").arg(err), 5000);
        return;
    }
    QFile::setPermissions(destPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    statusBar()->showMessage(tr("Saved \"%1\".").arg(QFileInfo(destPath).fileName()), 3000);
}
#endif

void ModernWindow::updateLiveTotp()
{
    if (!m_totpCodeLabel || m_totpEntryId.isNull() || !m_session.isUnlocked() || m_session.isBusy()) {
        m_totpTimer.stop();
        return;
    }

    const auto code = m_session.totpCode(m_totpEntryId);
    if (!code.valid) {
        m_totpCodeLabel->setText(tr("Invalid configuration"));
        m_totpTimerLabel->clear();
        m_totpProgress->setValue(0);
        m_totpTimer.stop();
        return;
    }

    m_totpCodeLabel->setText(m_totpCodeLabel->property("concealed").toBool()
                                 ? MaskedPlaceholder
                                 : formatTotpForDisplay(code.code, code.steam));
    m_totpTimerLabel->setText(tr("%1s").arg(code.remainingSeconds));
    m_totpProgress->setMaximum(static_cast<int>(code.stepSeconds));
    m_totpProgress->setValue(static_cast<int>(code.remainingSeconds));
}

void ModernWindow::startNewEntry()
{
    if (m_activeSmartFilter == VaultSession::SmartFilter::Template && !m_activeTemplateId.isEmpty()) {
        startNewEntryWithTemplate(m_activeTemplateId);
        return;
    }
    if (m_activeSmartFilter == VaultSession::SmartFilter::AllItems && m_quickFilter == QuickFilterKind::Template
        && !m_quickFilterTemplateId.isEmpty()) {
        startNewEntryWithTemplate(m_quickFilterTemplateId);
        return;
    }
    startNewEntryWithTemplate(QString());
}

void ModernWindow::startNewEntryWithTemplate(const QString& templateId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    const auto targetGroupId = m_session.defaultCreateGroup(m_currentGroupId);
    if (targetGroupId.isNull()) {
        return;
    }

    const auto allGroups = m_session.groups();
    QString targetGroupName;
    for (const auto& group : allGroups) {
        if (group.id == targetGroupId) {
            targetGroupName = group.name;
            break;
        }
    }

    m_totpTimer.stop();
    m_editingEntryId = QUuid();
    m_editingTargetGroupId = targetGroupId;

    const auto autoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    auto* editor = new EntryEditorWidget(targetGroupId,
                                         targetGroupName,
                                         allGroups,
                                         m_session.defaultUserName(),
                                         m_session.tags(),
                                         m_session.templates(),
                                         templateId,
                                         autoSave,
                                         m_editorContainer);
    m_editor = editor;
    m_editorContainer->layout()->addWidget(editor);
    editor->setSelectedIcon(
        editor->selectedIconNumber(),
        editor->selectedIconUuid(),
        resolveIcon(editor->selectedIconNumber(), editor->selectedIconUuid(), false, IconSize::Large),
        false);
    connect(editor, &EntryEditorWidget::saveRequested, this, &ModernWindow::commitEdit);
    connect(editor, &EntryEditorWidget::cancelRequested, this, [this] { cancelEdit(false); });
    connect(editor, &EntryEditorWidget::iconPickRequested, this, &ModernWindow::openEditorIconPicker);

    m_search->setEnabled(false);
    m_quickFilterScroll->setEnabled(false);
    m_clearFiltersButton->setEnabled(false);
    m_sortCombo->setEnabled(false);
    m_detailStack->setCurrentWidget(m_editorContainer);
    editor->focusTitle();
}

void ModernWindow::startEditEntry(const QUuid& id, bool focusCustomFields)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || id.isNull()) {
        return;
    }
    if (m_editor && !m_editor->isNewEntry() && m_editingEntryId == id) {
        if (focusCustomFields) {
            m_editor->focusCustomFields();
        }
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    const auto details = m_session.details(id);
    if (details.groupId.isNull()) {
        return;
    }
    if (details.isTemplateDefinition && !details.recycled) {
        editTemplateInteractive(Tools::uuidToHex(id).toUpper());
        return;
    }

    m_totpTimer.stop();
    m_editingEntryId = id;
    m_editingTargetGroupId = details.groupId;

    const auto autoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    QHash<QString, QString> initialSecrets;
    for (const auto& field : details.fields) {
        if (field.protectedValue && field.hasValue) {
            initialSecrets.insert(field.key, m_session.fieldValue(id, field.key));
        }
    }
    auto* editor = new EntryEditorWidget(details,
                                         m_session.groups(),
                                         m_session.tags(),
                                         m_session.templates(),
                                         autoSave,
                                         m_editorContainer,
                                         initialSecrets);
    for (auto it = initialSecrets.begin(); it != initialSecrets.end(); ++it) {
        VaultSession::scrubSecret(it.value());
    }
    initialSecrets.clear();
    m_editor = editor;
    m_editorContainer->layout()->addWidget(editor);
    editor->setSelectedIcon(details.iconNumber,
                            details.iconUuid,
                            resolveIcon(details.iconNumber, details.iconUuid, false, IconSize::Large),
                            false);
#ifdef KPXC_FEATURE_SSHAGENT
    if (const auto* rawEntry = m_session.legacyEntry(id)) {
        KeeAgentSettings ssh;
        ssh.fromEntry(rawEntry);
        EntryEditorWidget::SshAgentDraft draft;
        draft.presentOnEntry = ssh.allowUseOfSshKey() || ssh.keyConfigured();
        draft.allowUse = ssh.allowUseOfSshKey();
        draft.addAtOpen = ssh.addAtDatabaseOpen();
        draft.removeAtClose = ssh.removeAtDatabaseClose();
        draft.confirmUse = ssh.useConfirmConstraintWhenAdding();
        draft.useLifetime = ssh.useLifetimeConstraintWhenAdding();
        draft.lifetimeSeconds = ssh.lifetimeConstraintDuration() > 0 ? ssh.lifetimeConstraintDuration() : 600;
        draft.selectedType = ssh.selectedType().isEmpty() ? QStringLiteral("attachment") : ssh.selectedType();
        draft.attachmentName = ssh.attachmentName();
        draft.fileName = ssh.fileName();
        OpenSSHKey metaKey;
        if (ssh.keyConfigured() && ssh.toOpenSSHKey(rawEntry, metaKey, false)) {
            draft.keyType = metaKey.type();
            draft.keyFingerprint = metaKey.fingerprint();
            draft.keyEncrypted = metaKey.encrypted();
        }
        editor->setSshAgentDraft(draft);
    }
#endif
    connect(editor, &EntryEditorWidget::saveRequested, this, &ModernWindow::commitEdit);
    connect(editor, &EntryEditorWidget::cancelRequested, this, [this] { cancelEdit(false); });
    connect(editor, &EntryEditorWidget::iconPickRequested, this, &ModernWindow::openEditorIconPicker);

    m_search->setEnabled(false);
    m_quickFilterScroll->setEnabled(false);
    m_clearFiltersButton->setEnabled(false);
    m_sortCombo->setEnabled(false);
    m_detailStack->setCurrentWidget(m_editorContainer);
    if (focusCustomFields) {
        editor->focusCustomFields();
    } else {
        editor->focusTitle();
    }
}

bool ModernWindow::commitEdit()
{
    if (!m_editor || !m_session.canEdit() || m_session.isBusy()) {
        return false;
    }

    QString validationError;
    if (!m_editor->validate(&validationError)) {
        m_editor->setError(validationError);
        return false;
    }

    const auto edit = m_editor->buildEdit();
    if (edit.defaultAutoTypeSequence.has_value() && !edit.defaultAutoTypeSequence->isEmpty()) {
        Entry tempEntry;
        const Entry* validationEntry = m_editor->isNewEntry() ? nullptr : m_session.legacyEntry(m_editingEntryId);
        if (!validationEntry) {
            for (auto it = edit.standardFields.cbegin(); it != edit.standardFields.cend(); ++it) {
                tempEntry.attributes()->set(it.key(), it.value(), false);
            }
            for (const auto& cf : edit.customFields) {
                if (cf.value) {
                    tempEntry.attributes()->set(cf.key, *cf.value, cf.protect);
                }
            }
            validationEntry = &tempEntry;
        }
        QString syntaxError;
        if (!AutoType::verifyAutoTypeSyntax(*edit.defaultAutoTypeSequence, validationEntry, syntaxError)) {
            m_editor->setError(tr("Invalid Auto-Type sequence: %1").arg(syntaxError));
            return false;
        }
    }

#ifdef KPXC_FEATURE_SSHAGENT
    const auto sshDraft = m_editor->sshAgentDraft();
    KeeAgentSettings oldSsh;
    OpenSSHKey oldSshKey;
    const auto oldKeyGuard = qScopeGuard([&oldSshKey] { oldSshKey.clearPrivate(); });
    bool hadOldSshKey = false;
    bool oldSshLoaded = false;
    if (!m_editor->isNewEntry() && !m_editingEntryId.isNull()) {
        if (const auto* preEntry = m_session.legacyEntry(m_editingEntryId)) {
            if (oldSsh.fromEntry(preEntry) && oldSsh.allowUseOfSshKey() && oldSsh.keyConfigured()) {
                hadOldSshKey = oldSsh.toOpenSSHKey(preEntry, oldSshKey, false);
                if (hadOldSshKey && sshAgent()->isEnabled() && sshAgent()->isAgentRunning()) {
                    sshAgent()->checkIdentity(oldSshKey, oldSshLoaded);
                }
            }
        }
    }
    const bool sshContentChanged = sshDraft.modified || !edit.attachmentsToAdd.isEmpty()
                                   || !edit.attachmentsToRemove.isEmpty()
                                   || edit.standardFields.contains(EntryAttributes::PasswordKey);
#endif

    QString error;
    if (m_editor->isNewEntry()) {
        const auto targetGroup =
            m_editor->selectedGroupId().isNull() ? m_editingTargetGroupId : m_editor->selectedGroupId();
        const auto createdId = m_session.createEntry(targetGroup, edit, &error);
        if (createdId.isNull()) {
            m_editor->setError(error);
            return false;
        }
#ifdef KPXC_FEATURE_SSHAGENT
        applySshDraftAndSyncAgent(createdId, sshContentChanged, oldSsh, oldSshKey, hadOldSshKey, oldSshLoaded);
#endif
        cancelEdit(true);
        const bool staysInFolder =
            m_activeSmartFilter == VaultSession::SmartFilter::None && m_currentGroupId == targetGroup;
        const bool hasTemplate = edit.templateId.has_value() && !edit.templateId->isEmpty();
        QString resolvedCreatedTemplateId;
        if (hasTemplate) {
            const auto createdDetails = m_session.details(createdId);
            if (!createdDetails.templateName.isEmpty()) {
                for (const auto& tmpl : m_session.templates()) {
                    if (tmpl.name.compare(createdDetails.templateName, Qt::CaseInsensitive) == 0) {
                        resolvedCreatedTemplateId = tmpl.id;
                        break;
                    }
                }
            }
            if (resolvedCreatedTemplateId.isEmpty()) {
                resolvedCreatedTemplateId = *edit.templateId;
            }
        }
        const bool staysInTemplate =
            m_activeSmartFilter == VaultSession::SmartFilter::Template && !m_activeTemplateId.isEmpty() && hasTemplate
            && (*edit.templateId == m_activeTemplateId || resolvedCreatedTemplateId == m_activeTemplateId);
        const bool staysInLogins = m_activeSmartFilter == VaultSession::SmartFilter::Logins && !hasTemplate;
        if (staysInTemplate && !resolvedCreatedTemplateId.isEmpty()) {
            m_activeTemplateId = resolvedCreatedTemplateId;
        }
        if (m_activeSmartFilter != VaultSession::SmartFilter::AllItems && !staysInFolder && !staysInTemplate
            && !staysInLogins) {
            m_activeSmartFilter = VaultSession::SmartFilter::AllItems;
            m_currentGroupId = QUuid();
            m_activeTag.clear();
            m_activeTemplateId.clear();
        }
        if (m_activeSmartFilter == VaultSession::SmartFilter::AllItems && m_quickFilter != QuickFilterKind::All) {
            if (m_quickFilter == QuickFilterKind::Template && hasTemplate
                && (*edit.templateId == m_quickFilterTemplateId
                    || resolvedCreatedTemplateId == m_quickFilterTemplateId)) {
                if (!resolvedCreatedTemplateId.isEmpty()) {
                    m_quickFilterTemplateId = resolvedCreatedTemplateId;
                }
            } else if (m_quickFilter != QuickFilterKind::Logins || hasTemplate) {
                m_quickFilter = QuickFilterKind::All;
                m_quickFilterTemplateId.clear();
            }
        }
        if (!m_search->text().isEmpty()) {
            const QSignalBlocker blockSearch(m_search);
            m_searchDebounceTimer.stop();
            m_search->clear();
        }
        refreshGroups();
        updateEntries(createdId);
        updateSaveAction();
        if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
            scheduleAutoSave();
        }
        return true;
    }

    const auto editedId = m_editingEntryId;
    if (!m_session.updateEntry(editedId, edit, &error)) {
        m_editor->setError(error);
        return false;
    }
#ifdef KPXC_FEATURE_SSHAGENT
    applySshDraftAndSyncAgent(editedId, sshContentChanged, oldSsh, oldSshKey, hadOldSshKey, oldSshLoaded);
#endif
    cancelEdit(true);
    m_keptEntryId = editedId;
    m_keptEntryView.reset();
    refreshGroups();
    updateEntries(editedId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
    return true;
}

#ifdef KPXC_FEATURE_SSHAGENT
void ModernWindow::applySshDraftAndSyncAgent(const QUuid& targetEntryId,
                                             bool sshContentChanged,
                                             const KeeAgentSettings& oldSsh,
                                             OpenSSHKey& oldSshKey,
                                             bool hadOldSshKey,
                                             bool oldSshLoaded)
{
    if (!m_editor || targetEntryId.isNull()) {
        return;
    }
    auto* rawEntry = m_session.legacyEntry(targetEntryId);
    if (!rawEntry) {
        return;
    }

    // Persist draft KeeAgent settings into the entry's KeeAgent.settings XML attachment
    const auto sshDraft = m_editor->sshAgentDraft();
    KeeAgentSettings ssh;
    ssh.fromEntry(rawEntry);
    if (sshDraft.modified) {
        if (!sshDraft.allowUse) {
            ssh.reset();
        } else {
            ssh.setAllowUseOfSshKey(true);
            ssh.setAddAtDatabaseOpen(sshDraft.addAtOpen);
            ssh.setRemoveAtDatabaseClose(sshDraft.removeAtClose);
            ssh.setUseConfirmConstraintWhenAdding(sshDraft.confirmUse);
            ssh.setUseLifetimeConstraintWhenAdding(sshDraft.useLifetime);
            ssh.setLifetimeConstraintDuration(sshDraft.lifetimeSeconds > 0 ? sshDraft.lifetimeSeconds : 600);
            ssh.setSelectedType(sshDraft.selectedType.isEmpty() ? QStringLiteral("attachment") : sshDraft.selectedType);
            ssh.setAttachmentName(sshDraft.attachmentName);
            ssh.setFileName(sshDraft.fileName);
        }
        ssh.toEntry(rawEntry);
        if (auto db = m_session.legacyDatabase()) {
            db->markAsModified();
        }
        m_session.invalidateSnapshot();
    }

    if (!sshContentChanged || !sshAgent()->isEnabled()) {
        return;
    }
#ifndef Q_OS_WIN
    if (sshAgent()->useManagedAgent() && !sshAgent()->ensureManagedAgentRunning()) {
        if (!sshAgent()->errorString().isEmpty()) {
            statusBar()->showMessage(sshAgent()->errorString(), 6000);
        }
        return;
    }
#endif
    if (!sshAgent()->isAgentRunning()) {
        return;
    }

    // Load newly attached/enabled keys or remove replaced/disabled keys from the running agent
    const auto db = m_session.legacyDatabase();
    const bool shouldLoad = ssh.allowUseOfSshKey() && ssh.addAtDatabaseOpen() && ssh.keyConfigured();
    if (!shouldLoad) {
        if (hadOldSshKey && oldSshLoaded) {
            sshAgent()->removeIdentity(oldSshKey);
        }
        return;
    }

    OpenSSHKey newKey;
    const auto newKeyGuard = qScopeGuard([&newKey] { newKey.clearPrivate(); });
    if (!ssh.toOpenSSHKey(rawEntry, newKey, true)) {
        statusBar()->showMessage(ssh.errorString(), 6000);
        return;
    }
    if (hadOldSshKey && oldSshLoaded && !(oldSshKey == newKey)) {
        sshAgent()->removeIdentity(oldSshKey);
    }

    bool newLoaded = false;
    sshAgent()->checkIdentity(newKey, newLoaded);
    const bool constraintsChanged =
        (oldSsh.useConfirmConstraintWhenAdding() != ssh.useConfirmConstraintWhenAdding())
        || (oldSsh.useLifetimeConstraintWhenAdding() != ssh.useLifetimeConstraintWhenAdding())
        || (oldSsh.lifetimeConstraintDuration() != ssh.lifetimeConstraintDuration());
    if (newLoaded && constraintsChanged) {
        sshAgent()->removeIdentity(newKey);
        newLoaded = false;
    }
    if (!newLoaded) {
        if (db && sshAgent()->addIdentity(newKey, ssh, db->uuid())) {
            statusBar()->showMessage(tr("SSH key loaded into agent."), 3000);
        } else if (!sshAgent()->errorString().isEmpty()) {
            statusBar()->showMessage(sshAgent()->errorString(), 6000);
        }
    } else {
        sshAgent()->setAutoRemoveOnLock(newKey, ssh.removeAtDatabaseClose());
    }
}
#endif

void ModernWindow::cancelEdit(bool force)
{
    const auto restoreListControls = [this] {
        m_search->setEnabled(true);
        m_quickFilterScroll->setEnabled(true);
        m_clearFiltersButton->setEnabled(true);
        m_sortCombo->setEnabled(true);
    };
    if (!m_editor) {
        m_detailStack->setCurrentWidget(m_detail);
        restoreListControls();
        return;
    }
    if (!force) {
        if (confirmDiscardDraft() && !m_editor && m_session.isUnlocked()) {
            updateDetail();
        }
        return;
    }
    auto* editor = m_editor.data();
    m_editor = nullptr;
    editor->clearSecrets();
    editor->hide();
    m_editorContainer->layout()->removeWidget(editor);
    editor->setParent(nullptr);
    editor->deleteLater();
    m_editingEntryId = QUuid();
    m_editingTargetGroupId = QUuid();
    restoreListControls();
    m_detailStack->setCurrentWidget(m_detail);

    const bool pendingReload = std::exchange(m_pendingReload, false);
    const bool triggeredBySave = std::exchange(m_pendingReloadTriggeredBySave, false);
    if (pendingReload && m_session.isUnlocked() && !m_reloading) {
        QTimer::singleShot(0, this, [this, triggeredBySave] { handleDatabaseFileChanged(triggeredBySave); });
    }
    if (!m_locking && !m_syncing && m_session.isUnlocked() && m_autoSync == AutoSync::On) {
        applyAutoSyncDecision(ContinuousSyncPolicy::onEvent(m_autoSyncPolicyState,
                                                            mainSyncTargetKind(),
                                                            ContinuousSyncPolicy::TriggerEvent::EditingFinished,
                                                            isLocalSyncDirty(m_mainSyncTarget),
                                                            monotonicNowMs(),
                                                            m_autoSyncPolicyConfig));
    }
}

void ModernWindow::duplicateEntry(const QUuid& id)
{
    if (!m_session.canEdit() || m_session.isBusy() || id.isNull()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    QString error;
    const auto clonedId = m_session.duplicateEntry(id, &error);
    if (clonedId.isNull()) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries(clonedId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

#ifdef KPXC_FEATURE_BROWSER
void ModernWindow::importPasskeyInteractive(const QUuid& entryId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    auto* targetEntry = entryId.isNull() ? nullptr : m_session.legacyEntry(entryId);
    ClassicBridge::importPasskey(this, m_session.legacyDatabase(), targetEntry);
    m_session.invalidateSnapshot();
    refreshGroups();
    updateEntries(entryId);
    updateDetail();
    updateSaveAction();
    if (auto db = m_session.legacyDatabase();
        db && db->isModified() && config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::removePasskeyInteractive(const QUuid& entryId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || entryId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }

    const auto answer = MessageBox::question(this,
                                             tr("Remove Passkey"),
                                             tr("Remove the passkey stored in this entry?"),
                                             MessageBox::Yes | MessageBox::No,
                                             MessageBox::No);
    if (answer != MessageBox::Yes) {
        return;
    }

    QString error;
    if (!m_session.removePasskey(entryId, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    updateEntries(entryId);
    updateDetail();
    updateSaveAction();
    statusBar()->showMessage(tr("Passkey removed."), 3000);
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}
#endif

void ModernWindow::restoreEntry(const QUuid& id)
{
    if (!m_session.canEdit() || m_session.isBusy() || id.isNull()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    QString error;
    if (!m_session.restoreEntry(id, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::restoreEntries(const QList<QUuid>& entryIds)
{
    if (!m_session.canEdit() || m_session.isBusy() || entryIds.isEmpty()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }
    QString error;
    const int restored = m_session.restoreEntries(entryIds, &error);
    if (restored <= 0) {
        if (!error.isEmpty()) {
            statusBar()->showMessage(error, 5000);
        }
        return;
    }
    refreshGroups();
    updateEntries();
    updateSaveAction();
    statusBar()->showMessage(tr("Restored %n entry(s).", "", restored), 3000);
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::deleteOrRecycleEntry(const QUuid& id)
{
    if (!m_session.canEdit() || m_session.isBusy() || id.isNull()) {
        return;
    }
    if (!confirmDiscardDraft()) {
        return;
    }

    const auto details = m_session.details(id);
    if (details.groupId.isNull()) {
        return;
    }

    const auto title = entryDisplayTitle(details);
    const bool permanent = details.recycled || !m_session.recycleBinEnabled();
    QString error;

    if (!permanent) {
        if (!config()->get(Config::Security_NoConfirmMoveEntryToRecycleBin).toBool()) {
            QScopedValueRollback<bool> confirming(m_confirming, true);
            const auto choice = plainTextQuestion(this,
                                                  tr("Move to Recycle Bin"),
                                                  tr("Move \"%1\" to the Recycle Bin?").arg(title),
                                                  QMessageBox::Yes | QMessageBox::Cancel,
                                                  QMessageBox::Yes);
            if (choice != QMessageBox::Yes || !m_session.isUnlocked()) {
                return;
            }
        }
        if (!m_session.recycleEntry(id, &error)) {
            statusBar()->showMessage(error, 5000);
            return;
        }
        refreshGroups();
        updateEntries();
        updateSaveAction();
        if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
            scheduleAutoSave();
        }
        return;
    }

    const auto refs = m_session.referenceCount(id);
    auto handling = VaultSession::ReferenceHandling::Keep;
    {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        if (refs > 0) {
            QMessageBox box(
                QMessageBox::Warning,
                tr("Delete permanently"),
                tr("Permanently delete \"%1\"?\n\n%n other entry(s) reference this entry.", "", refs).arg(title),
                QMessageBox::Cancel,
                this);
            box.setTextFormat(Qt::PlainText);
            auto* overwriteButton = box.addButton(tr("Overwrite references && delete"), QMessageBox::AcceptRole);
            auto* keepButton = box.addButton(tr("Delete anyway"), QMessageBox::DestructiveRole);
            box.setDefaultButton(QMessageBox::Cancel);
            box.exec();
            if (box.clickedButton() == overwriteButton) {
                handling = VaultSession::ReferenceHandling::Overwrite;
            } else if (box.clickedButton() == keepButton) {
                handling = VaultSession::ReferenceHandling::Keep;
            } else {
                return;
            }
        } else {
            const auto choice = plainTextQuestion(this,
                                                  tr("Delete permanently"),
                                                  tr("Permanently delete \"%1\"? This cannot be undone.").arg(title),
                                                  QMessageBox::Yes | QMessageBox::Cancel,
                                                  QMessageBox::Cancel);
            if (choice != QMessageBox::Yes) {
                return;
            }
        }
    }

    if (!m_session.deleteEntryPermanently(id, handling, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::deleteOrRecycleSelectedEntries()
{
    const auto selectedIds = selectedEntryIds();
    if (selectedIds.isEmpty()) {
        return;
    }
    if (selectedIds.size() == 1) {
        deleteOrRecycleEntry(selectedIds.first());
        return;
    }
    if (!m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    QList<QUuid> activeIds;
    QList<QUuid> recycledIds;
    for (const auto& id : selectedIds) {
        if (const auto* raw = m_session.legacyEntry(id)) {
            if (raw->isRecycled()) {
                recycledIds.append(id);
            } else {
                activeIds.append(id);
            }
        }
    }

    const bool recycleSupported = m_session.recycleBinEnabled();
    const bool allPermanent = !recycleSupported || activeIds.isEmpty();
    QList<QUuid> permanentIds = !recycleSupported ? selectedIds : recycledIds;
    QList<QUuid> recycleIds = recycleSupported ? activeIds : QList<QUuid>{};

    QString error;
    if (!allPermanent && permanentIds.isEmpty()) {
        if (!config()->get(Config::Security_NoConfirmMoveEntryToRecycleBin).toBool()) {
            QScopedValueRollback<bool> confirming(m_confirming, true);
            const auto choice =
                QMessageBox::question(this,
                                      tr("Move to Recycle Bin"),
                                      tr("Move %n selected entry(s) to the Recycle Bin?", "", recycleIds.size()),
                                      QMessageBox::Yes | QMessageBox::Cancel,
                                      QMessageBox::Yes);
            if (choice != QMessageBox::Yes) {
                return;
            }
        }
        const int moved = m_session.recycleEntries(recycleIds, &error);
        if (moved <= 0) {
            if (!error.isEmpty()) {
                statusBar()->showMessage(error, 5000);
            }
            return;
        }
        statusBar()->showMessage(tr("Moved %n entry(s) to Recycle Bin.", "", moved), 3000);
    } else {
        auto handling = VaultSession::ReferenceHandling::Keep;
        const bool hasRefs = m_session.anyEntryHasReferences(permanentIds);
        {
            QScopedValueRollback<bool> confirming(m_confirming, true);
            if (hasRefs) {
                QMessageBox box(QMessageBox::Warning,
                                tr("Delete permanently"),
                                tr("Permanently delete %n selected entry(s)?\n\nOne or more entries are referenced by "
                                   "other entries.",
                                   "",
                                   selectedIds.size()),
                                QMessageBox::Cancel,
                                this);
                auto* overwriteButton = box.addButton(tr("Overwrite references && delete"), QMessageBox::AcceptRole);
                auto* keepButton = box.addButton(tr("Delete anyway"), QMessageBox::DestructiveRole);
                box.setDefaultButton(QMessageBox::Cancel);
                box.exec();
                if (box.clickedButton() == overwriteButton) {
                    handling = VaultSession::ReferenceHandling::Overwrite;
                } else if (box.clickedButton() == keepButton) {
                    handling = VaultSession::ReferenceHandling::Keep;
                } else {
                    return;
                }
            } else {
                const auto choice = QMessageBox::question(
                    this,
                    tr("Delete permanently"),
                    tr("Permanently delete %n selected entry(s)? This cannot be undone.", "", selectedIds.size()),
                    QMessageBox::Yes | QMessageBox::Cancel,
                    QMessageBox::Cancel);
                if (choice != QMessageBox::Yes) {
                    return;
                }
            }
        }
        int affected = 0;
        if (!permanentIds.isEmpty()) {
            affected += m_session.deleteEntriesPermanently(permanentIds, handling, &error);
        }
        if (!recycleIds.isEmpty()) {
            affected += m_session.recycleEntries(recycleIds, &error);
        }
        if (affected <= 0) {
            if (!error.isEmpty()) {
                statusBar()->showMessage(error, 5000);
            }
            return;
        }
        statusBar()->showMessage(tr("Updated %n entry(s).", "", affected), 3000);
    }

    refreshGroups();
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::openEntryUrl(const QUuid& id)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }

    QString error;
    const auto url = m_session.launchUrl(id, &error);
    if (!url.isValid()) {
        statusBar()->showMessage(error, 5000);
        return;
    }

#ifdef KEEPASSXC_DIST_APPIMAGE
    QProcess::execute(QStringLiteral("xdg-open"), {url.toString(QUrl::FullyEncoded)});
#else
    QDesktopServices::openUrl(url);
#endif

    if (config()->get(Config::MinimizeOnOpenUrl).toBool()) {
        minimizeOrHide();
    }
}

void ModernWindow::moveEntryToGroup(const QUuid& entryId, const QUuid& targetGroupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || entryId.isNull()
        || targetGroupId.isNull() || !confirmDiscardDraft()) {
        return;
    }
    QString error;
    if (!m_session.moveEntry(entryId, targetGroupId, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries(entryId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::moveEntriesToGroup(const QList<QUuid>& entryIds, const QUuid& targetGroupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || entryIds.isEmpty()
        || targetGroupId.isNull() || !confirmDiscardDraft()) {
        return;
    }
    QString error;
    const int moved = m_session.moveEntries(entryIds, targetGroupId, &error);
    if (moved <= 0) {
        if (!error.isEmpty()) {
            statusBar()->showMessage(error, 5000);
        }
        return;
    }
    refreshGroups();
    updateEntries(m_currentEntryId);
    updateSaveAction();
    statusBar()->showMessage(tr("Moved %n entry(s).", "", moved), 3000);
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::populateMoveEntryMenu(QMenu* menu, const QUuid& entryId, const QUuid& currentGroupId)
{
    populateMoveEntriesMenu(menu, {entryId}, currentGroupId);
}

void ModernWindow::populateMoveEntriesMenu(QMenu* menu, const QList<QUuid>& entryIds, const QUuid& commonGroupId)
{
    if (!menu || entryIds.isEmpty()) {
        return;
    }
    QHash<QUuid, QString> pathById;
    for (const auto& group : m_session.groups()) {
        if (group.isRecycleBin || group.isRecycled) {
            continue;
        }
        const auto parentPath = pathById.value(group.parent);
        const auto fullPath = parentPath.isEmpty() ? group.name : QStringLiteral("%1 / %2").arg(parentPath, group.name);
        pathById.insert(group.id, fullPath);

        const auto icon = resolveIcon(group.iconNumber, group.iconUuid, false, IconSize::Default);
        auto* action = menu->addAction(QIcon(icon), ModernTheme::plainActionText(fullPath));
        action->setEnabled(group.id != commonGroupId);
        connect(action, &QAction::triggered, this, [this, entryIds, groupId = group.id] {
            if (entryIds.size() == 1) {
                moveEntryToGroup(entryIds.first(), groupId);
            } else {
                moveEntriesToGroup(entryIds, groupId);
            }
        });
    }
}

void ModernWindow::showEntryContextMenu(const QPoint& pos)
{
    auto* item = m_entries->itemAt(pos);
    if (!item || !m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }

    const auto clickedId = item->data(Qt::UserRole).toUuid();
    auto selectedIds = selectedEntryIds();
    if (selectedIds.size() > 1 && selectedIds.contains(clickedId)) {
        const auto editable = m_session.canEdit();
        bool allRecycled = true;
        bool anyRecycled = false;
        bool allFavorite = !selectedIds.isEmpty();
        for (const auto& entryId : selectedIds) {
            const auto* raw = m_session.legacyEntry(entryId);
            const bool rec = raw && raw->isRecycled();
            allRecycled &= rec;
            anyRecycled |= rec;
            bool hasFav = false;
            if (raw) {
                for (const auto& tag : raw->tagList()) {
                    if (tag.compare(VaultSession::favoriteTagName(), Qt::CaseInsensitive) == 0) {
                        hasFav = true;
                        break;
                    }
                }
            }
            allFavorite &= hasFav;
        }

        auto* menu = new QMenu(m_entries);
        menu->setObjectName(QStringLiteral("entryContextMenu"));
        menu->setAttribute(Qt::WA_DeleteOnClose);

        ModernTheme::addMenuSectionHeader(menu, tr("%n entries selected", "", selectedIds.size()));
        menu->addSeparator();

        const bool isDark = ModernTheme::colors(QApplication::palette()).dark;
        auto* favAction =
            menu->addAction(QIcon(allFavorite ? (isDark ? QStringLiteral(":/modern/icons/star-outline-dark.svg")
                                                        : QStringLiteral(":/modern/icons/star-outline-light.svg"))
                                              : QStringLiteral(":/modern/icons/star-filled.svg")),
                            allFavorite ? tr("Remove %n entry(s) from Favorites", "", selectedIds.size())
                                        : tr("Add %n entry(s) to Favorites", "", selectedIds.size()));
        favAction->setObjectName(QStringLiteral("actionToggleFavorite"));
        favAction->setEnabled(editable && !anyRecycled);
        connect(favAction, &QAction::triggered, this, [this, selectedIds, nextFav = !allFavorite] {
            setEntriesFavorite(selectedIds, nextFav);
        });

        auto* moveMenu = menu->addMenu(icons()->icon(QStringLiteral("folder")),
                                       tr("Move %n entry(s) to Group", "", selectedIds.size()));
        moveMenu->setObjectName(QStringLiteral("batchMoveGroupMenu"));
        moveMenu->setEnabled(editable && !anyRecycled);
        if (editable && !anyRecycled) {
            connect(moveMenu, &QMenu::aboutToShow, this, [this, moveMenu, selectedIds] {
                if (moveMenu->isEmpty()) {
                    populateMoveEntriesMenu(moveMenu, selectedIds);
                }
            });
        }

        auto* tagsMenu = menu->addMenu(icons()->icon(QStringLiteral("tag")), tr("Tags"));
        tagsMenu->setObjectName(QStringLiteral("menuEntryTags"));
        tagsMenu->setEnabled(editable && !anyRecycled);
        if (editable && !anyRecycled) {
            populateTagsMenu(tagsMenu, selectedIds);
        }

        if (allRecycled) {
            auto* restoreAction = menu->addAction(icons()->icon(QStringLiteral("entry-restore")),
                                                  tr("Restore %n entry(s)", "", selectedIds.size()));
            restoreAction->setEnabled(editable);
            connect(restoreAction, &QAction::triggered, this, [this, selectedIds] { restoreEntries(selectedIds); });
        }

        const bool permanent = allRecycled || !m_session.recycleBinEnabled();
        auto* deleteAction =
            menu->addAction(icons()->icon(permanent ? QStringLiteral("trash") : QStringLiteral("entry-delete")),
                            permanent ? tr("Delete %n entry(s) permanently…", "", selectedIds.size())
                                      : tr("Move %n entry(s) to Recycle Bin", "", selectedIds.size()));
        deleteAction->setEnabled(editable);
        connect(deleteAction, &QAction::triggered, this, [this] { deleteOrRecycleSelectedEntries(); });

        ModernTheme::configureMenu(menu);
        menu->popup(m_entries->viewport()->mapToGlobal(pos));
        return;
    }

    if (item != m_entries->currentItem()) {
        m_entries->setCurrentItem(item);
        if (m_entries->currentItem() != item) {
            return;
        }
    }

    const auto id = clickedId;
    const auto details = m_session.details(id);
    const auto editable = m_session.canEdit();

    auto* menu = new QMenu(m_entries);
    menu->setObjectName(QStringLiteral("entryContextMenu"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    ModernTheme::configureMenu(menu);

    auto* copyUser = menu->addAction(icons()->icon(QStringLiteral("username-copy")), tr("Copy username"));
    copyUser->setEnabled(fieldHasValue(details, EntryAttributes::UserNameKey));
    connect(copyUser, &QAction::triggered, this, [this, id] {
        copySecretToClipboard(m_session.fieldValue(id, EntryAttributes::UserNameKey),
                              tr("Username copied to clipboard."));
    });

    auto* copyPassword = menu->addAction(icons()->icon(QStringLiteral("password-copy")), tr("Copy password"));
    copyPassword->setEnabled(fieldHasValue(details, EntryAttributes::PasswordKey));
    connect(copyPassword, &QAction::triggered, this, [this, id] {
        copySecretToClipboard(m_session.fieldValue(id, EntryAttributes::PasswordKey),
                              tr("Password copied to clipboard."));
    });

    if (details.totp.valid) {
        auto* copyTotp = menu->addAction(icons()->icon(QStringLiteral("totp-copy")), tr("Copy one-time password"));
        connect(copyTotp, &QAction::triggered, this, [this, id] {
            const auto code = m_session.totpCode(id);
            if (code.valid) {
                copySecretToClipboard(code.code, tr("One-time password copied to clipboard."));
            }
        });
    }

    auto* copyPasswordTotpAction =
        menu->addAction(icons()->icon(QStringLiteral("totp-copy")), tr("Copy Password + TOTP"));
    copyPasswordTotpAction->setObjectName(QStringLiteral("actionCopyPasswordTotp"));
    copyPasswordTotpAction->setEnabled(details.totp.valid);
    connect(copyPasswordTotpAction, &QAction::triggered, this, [this, id] { copyEntryPasswordTotp(id); });

    if (fieldHasValue(details, EntryAttributes::URLKey)) {
        auto* openUrl = menu->addAction(icons()->icon(QStringLiteral("web")), tr("Open URL"));
        connect(openUrl, &QAction::triggered, this, [this, id] { openEntryUrl(id); });
    }

    if (autoType()->isAvailable() && !details.isTemplateDefinition && !details.recycled) {
        auto* autoTypeMenu = menu->addMenu(icons()->icon(QStringLiteral("auto-type")), tr("Auto-Type"));
        autoTypeMenu->setObjectName(QStringLiteral("menuEntryAutoType"));
        const bool canAutoType = details.autoTypeEnabled && details.groupAutoTypeEnabled;
        autoTypeMenu->setEnabled(canAutoType);
        populateAutoTypeMenu(autoTypeMenu, id, details);
    }

    menu->addSeparator();
    if (!details.isTemplateDefinition && !details.recycled) {
        const bool isDark = ModernTheme::colors(QApplication::palette()).dark;
        auto* favAction = menu->addAction(QIcon(details.isFavorite
                                                    ? (isDark ? QStringLiteral(":/modern/icons/star-outline-dark.svg")
                                                              : QStringLiteral(":/modern/icons/star-outline-light.svg"))
                                                    : QStringLiteral(":/modern/icons/star-filled.svg")),
                                          details.isFavorite ? tr("Remove from Favorites") : tr("Add to Favorites"));
        favAction->setObjectName(QStringLiteral("actionToggleFavorite"));
        favAction->setEnabled(editable);
        connect(favAction, &QAction::triggered, this, [this, id, nextFav = !details.isFavorite] {
            setEntriesFavorite({id}, nextFav);
        });
    }

    auto* editAction = menu->addAction(icons()->icon(QStringLiteral("entry-edit")), tr("Edit"));
    editAction->setEnabled(editable);
    connect(editAction, &QAction::triggered, this, [this, id] { startEditEntry(id, false); });

    auto* duplicateAction = menu->addAction(icons()->icon(QStringLiteral("entry-clone")), tr("Duplicate"));
    duplicateAction->setEnabled(editable && !details.recycled);
    connect(duplicateAction, &QAction::triggered, this, [this, id] { duplicateEntry(id); });

    auto* cloneOptionsAction = menu->addAction(icons()->icon(QStringLiteral("entry-clone")), tr("Clone with options…"));
    cloneOptionsAction->setObjectName(QStringLiteral("actionCloneWithOptions"));
    cloneOptionsAction->setEnabled(editable && !details.recycled);
    connect(cloneOptionsAction, &QAction::triggered, this, [this, id] { cloneEntryInteractive(id); });

    auto* moveMenu = menu->addMenu(icons()->icon(QStringLiteral("folder")), tr("Move to Group"));
    moveMenu->setEnabled(editable && !details.recycled);
    if (editable && !details.recycled) {
        populateMoveEntryMenu(moveMenu, id, details.groupId);
    }

    if (editable && !details.recycled && canReorderInCurrentView()) {
        auto* grp = m_session.legacyGroup(m_currentGroupId);
        auto* ent = m_session.legacyEntry(id);
        const int idx = (grp && ent) ? grp->entries().indexOf(ent) : -1;
        if (idx >= 0) {
            auto* moveUpAction = menu->addAction(icons()->icon(QStringLiteral("move-up")), tr("Move Up"));
            moveUpAction->setObjectName(QStringLiteral("actionMoveEntryUp"));
            moveUpAction->setEnabled(idx > 0);
            connect(moveUpAction, &QAction::triggered, this, [this, id] { moveEntryOrder(id, true); });

            auto* moveDownAction = menu->addAction(icons()->icon(QStringLiteral("move-down")), tr("Move Down"));
            moveDownAction->setObjectName(QStringLiteral("actionMoveEntryDown"));
            moveDownAction->setEnabled(idx + 1 < grp->entries().size());
            connect(moveDownAction, &QAction::triggered, this, [this, id] { moveEntryOrder(id, false); });
        }
    }

    auto* tagsMenu = menu->addMenu(icons()->icon(QStringLiteral("tag")), tr("Tags"));
    tagsMenu->setObjectName(QStringLiteral("menuEntryTags"));
    tagsMenu->setEnabled(editable && !details.recycled);
    if (editable && !details.recycled) {
        populateTagsMenu(tagsMenu, {id});
    }

#ifdef KPXC_FEATURE_BROWSER
    auto* importPasskeyAction =
        menu->addAction(icons()->icon(QStringLiteral("document-import")), tr("Import Passkey…"));
    importPasskeyAction->setObjectName(QStringLiteral("actionEntryImportPasskey"));
    importPasskeyAction->setEnabled(editable && !details.recycled);
    connect(importPasskeyAction, &QAction::triggered, this, [this, id] { importPasskeyInteractive(id); });
    if (details.passkey.present) {
        auto* removePasskeyAction =
            menu->addAction(icons()->icon(QStringLiteral("entry-delete")), tr("Remove Passkey…"));
        removePasskeyAction->setObjectName(QStringLiteral("actionEntryRemovePasskey"));
        removePasskeyAction->setEnabled(editable && !details.recycled);
        connect(removePasskeyAction, &QAction::triggered, this, [this, id] { removePasskeyInteractive(id); });
    }
#endif

    if (!details.isTemplateDefinition && !details.recycled) {
        auto* saveTemplateAction = menu->addAction(icons()->icon(QStringLiteral("entry-new")), tr("Save as Template…"));
        saveTemplateAction->setObjectName(QStringLiteral("actionSaveAsTemplate"));
        saveTemplateAction->setEnabled(editable);
        connect(saveTemplateAction, &QAction::triggered, this, [this, id] { saveEntryAsTemplateInteractive(id); });
    }

    if (details.recycled) {
        auto* restoreAction = menu->addAction(icons()->icon(QStringLiteral("entry-restore")), tr("Restore"));
        restoreAction->setEnabled(editable);
        connect(restoreAction, &QAction::triggered, this, [this, id] { restoreEntry(id); });
    }

    const bool permanent = details.recycled || !m_session.recycleBinEnabled();
    auto* deleteAction =
        menu->addAction(icons()->icon(permanent ? QStringLiteral("trash") : QStringLiteral("entry-delete")),
                        permanent ? tr("Delete permanently…") : tr("Move to Recycle Bin"));
    deleteAction->setEnabled(editable);
    connect(deleteAction, &QAction::triggered, this, [this, id] { deleteOrRecycleEntry(id); });

    ModernTheme::configureMenu(menu);
    menu->popup(m_entries->viewport()->mapToGlobal(pos));
}

void ModernWindow::openEditorIconPicker()
{
    if (!m_editor || !m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    IconPickerDialog dlg(
        &m_session, m_editor->selectedIconNumber(), m_editor->selectedIconUuid(), m_editor->currentUrl(), this);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    const auto accepted = (dlg.exec() == QDialog::Accepted);
    if (!m_session.isUnlocked()) {
        return;
    }
    if (dlg.customIconsModified()) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        updateSaveAction();
    }
    if (accepted && m_editor) {
        const int number = dlg.selectedIconNumber();
        const auto uuid = dlg.selectedIconUuid();
        m_editor->setSelectedIcon(number, uuid, resolveIcon(number, uuid, false, IconSize::Large), true);
    }
}

void ModernWindow::showTotpQrDialog(const QUuid& id)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto uri = m_session.totpUri(id);
    if (uri.isEmpty()) {
        return;
    }
    const QrCode qrc(uri);
    if (!qrc.isValid()) {
        statusBar()->showMessage(tr("There was an error creating the QR code."), 4000);
        return;
    }

    QBuffer svgBuffer;
    svgBuffer.open(QIODevice::WriteOnly);
    qrc.writeSvg(&svgBuffer, logicalDpiX());

    delete m_totpQrDialog;
    const auto details = m_session.details(id);

    auto* dlg = new QDialog(this);
    dlg->setObjectName(QStringLiteral("totpQrDialog"));
    dlg->setProperty("modernDialog", true);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(tr("TOTP QR Code"));
    dlg->setMinimumWidth(360);
    dlg->setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));
    m_totpQrDialog = dlg;

    auto* root = new QVBoxLayout(dlg);
    root->setContentsMargins(16, 16, 16, 16);
    root->setSpacing(12);

    const auto titleField =
        std::find_if(details.fields.cbegin(), details.fields.cend(), [](const VaultSession::Field& f) {
            return !f.custom && f.key == EntryAttributes::TitleKey && f.hasValue;
        });
    const auto titleText = titleField != details.fields.cend() ? titleField->value : tr("One-time password");
    root->addWidget(label(titleText, dlg, QStringLiteral("entryTitle")));

    if (details.totp.valid
        && (details.totp.steam || details.totp.digits != 6 || details.totp.step != 30 || details.totp.algorithm != 0)) {
        root->addWidget(
            wrapLabel(tr("NOTE: These TOTP settings are custom and may not work with other authenticators."),
                      dlg,
                      QStringLiteral("infoText")));
    }

    auto* qrFrame = new QFrame(dlg);
    qrFrame->setObjectName(QStringLiteral("qrFrame"));
    auto* qrLayout = new QVBoxLayout(qrFrame);
    qrLayout->setContentsMargins(16, 16, 16, 16);
    auto* svg = new SquareSvgWidget(qrFrame);
    svg->setObjectName(QStringLiteral("totpQrSvg"));
    const int minSize = std::max(220, static_cast<int>(logicalDpiX() * 2.4));
    svg->setMinimumSize(minSize, minSize);
    svg->load(svgBuffer.data());
    qrLayout->addWidget(svg, 0, Qt::AlignCenter);
    root->addWidget(qrFrame, 0, Qt::AlignCenter);

    auto* uriCard = new QFrame(dlg);
    uriCard->setObjectName(QStringLiteral("fieldCard"));
    auto* uriLayout = new QVBoxLayout(uriCard);
    uriLayout->setContentsMargins(12, 10, 12, 10);
    uriLayout->setSpacing(6);
    uriLayout->addWidget(label(tr("otpauth:// URI"), uriCard, QStringLiteral("fieldLabel")));

    const auto maskedUri = QStringLiteral("••••••••••••");
    auto* uriLabel = wrapLabel(maskedUri, uriCard, QStringLiteral("fieldMono"));
    uriLabel->setObjectName(QStringLiteral("totpQrUriLabel"));
    uriLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    uriLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    uriLayout->addWidget(uriLabel);

    auto* uriActions = new QHBoxLayout;
    uriActions->setSpacing(8);
    auto* revealBtn = new QPushButton(tr("Reveal"), uriCard);
    revealBtn->setObjectName(QStringLiteral("totpQrRevealButton"));
    revealBtn->setProperty("role", QStringLiteral("subtleAction"));
    revealBtn->setCheckable(true);
    revealBtn->setIcon(icons()->icon(QStringLiteral("password-show-on")));
    ModernTheme::lockButtonWidthForLabels(revealBtn, {tr("Reveal"), tr("Hide")});

    auto* copyBtn = new QPushButton(tr("Copy URI"), uriCard);
    copyBtn->setObjectName(QStringLiteral("totpQrCopyUriButton"));
    copyBtn->setProperty("role", QStringLiteral("subtleAction"));
    copyBtn->setIcon(icons()->icon(QStringLiteral("totp-copy")));

    uriActions->addWidget(revealBtn);
    uriActions->addWidget(copyBtn);
    uriActions->addStretch();
    uriLayout->addLayout(uriActions);
    root->addWidget(uriCard);

    auto* footer = new QHBoxLayout;
    footer->addStretch();
    auto* closeBtn = new QPushButton(tr("Close"), dlg);
    closeBtn->setObjectName(QStringLiteral("totpQrCloseButton"));
    closeBtn->setProperty("role", QStringLiteral("primaryAction"));
    closeBtn->setDefault(true);
    footer->addWidget(closeBtn);
    root->addLayout(footer);

    connect(revealBtn, &QPushButton::toggled, dlg, [uriLabel, revealBtn, uri, maskedUri](bool show) {
        uriLabel->setText(show ? uri : maskedUri);
        revealBtn->setText(show ? tr("Hide") : tr("Reveal"));
        revealBtn->setIcon(
            icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
    });
    connect(copyBtn, &QPushButton::clicked, dlg, [uri] { clipboard()->setText(uri); });
    connect(closeBtn, &QPushButton::clicked, dlg, &QDialog::accept);
    connect(this, &ModernWindow::vaultLocking, dlg, [dlg, uriLabel] {
        if (uriLabel) {
            uriLabel->clear();
        }
        dlg->reject();
        dlg->close();
    });

    dlg->show();
}

void ModernWindow::createGroupInteractive(const QUuid& parentGroupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    const auto preferredParent =
        !parentGroupId.isNull() ? parentGroupId
                                : (m_activeSmartFilter == VaultSession::SmartFilter::None ? m_currentGroupId : QUuid());
    const auto targetParentId = m_session.defaultCreateGroup(preferredParent);
    if (targetParentId.isNull()) {
        return;
    }

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("groupEditDialog"));
    dlg.setWindowTitle(tr("New Group"));
    dlg.setMinimumWidth(380);
    dlg.setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);
    layout->addWidget(label(tr("New Group"), &dlg, QStringLiteral("entryTitle")));

    auto* form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::WrapAllRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    auto* nameEdit = new QLineEdit(&dlg);
    nameEdit->setObjectName(QStringLiteral("groupNameEdit"));
    nameEdit->setPlaceholderText(tr("Group name"));
    form->addRow(label(tr("Name"), &dlg, QStringLiteral("fieldLabel")), nameEdit);

    int selectedIconNumber = Group::DefaultIconNumber;
    QUuid selectedIconUuid;
    auto* iconRow = new QHBoxLayout;
    iconRow->setSpacing(8);
    auto* iconPreview = new QLabel(&dlg);
    iconPreview->setObjectName(QStringLiteral("groupIconPreview"));
    iconPreview->setFixedSize(28, 28);
    iconPreview->setAlignment(Qt::AlignCenter);
    auto* iconPickButton = new QPushButton(tr("Choose Icon…"), &dlg);
    iconPickButton->setObjectName(QStringLiteral("groupIconPickerButton"));
    iconPickButton->setProperty("role", QStringLiteral("subtleAction"));
    const auto updateIconPreview = [&]() {
        iconPreview->setPixmap(resolveIcon(selectedIconNumber, selectedIconUuid, false, IconSize::Large)
                                   .scaled(24, 24, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    };
    updateIconPreview();
    connect(iconPickButton, &QPushButton::clicked, &dlg, [&] {
        IconPickerDialog picker(&m_session, selectedIconNumber, selectedIconUuid, {}, &dlg);
        connect(this, &ModernWindow::vaultLocking, &picker, &QDialog::reject);
        if (picker.exec() == QDialog::Accepted && m_session.isUnlocked()) {
            selectedIconNumber = picker.selectedIconNumber();
            selectedIconUuid = picker.selectedIconUuid();
            updateIconPreview();
        }
        if (m_session.isUnlocked() && picker.customIconsModified()) {
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            updateSaveAction();
        }
    });
    iconRow->addWidget(iconPreview);
    iconRow->addWidget(iconPickButton);
    iconRow->addStretch();
    form->addRow(label(tr("Icon"), &dlg, QStringLiteral("fieldLabel")), iconRow);

    auto* notesEdit = new QPlainTextEdit(&dlg);
    notesEdit->setObjectName(QStringLiteral("groupNotesEdit"));
    notesEdit->setFixedHeight(84);
    form->addRow(label(tr("Notes"), &dlg, QStringLiteral("fieldLabel")), notesEdit);
    layout->addLayout(form);

    auto* errorLabel = label({}, &dlg, QStringLiteral("infoText"));
    errorLabel->setObjectName(QStringLiteral("groupDialogError"));
    errorLabel->setVisible(false);
    layout->addWidget(errorLabel);

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* cancelBtn = new QPushButton(tr("Cancel"), &dlg);
    cancelBtn->setObjectName(QStringLiteral("groupCancelButton"));
    cancelBtn->setProperty("role", QStringLiteral("subtleAction"));
    auto* okBtn = new QPushButton(tr("Create"), &dlg);
    okBtn->setObjectName(QStringLiteral("groupSaveButton"));
    okBtn->setProperty("role", QStringLiteral("primaryAction"));
    okBtn->setDefault(true);
    buttons->addWidget(cancelBtn);
    buttons->addWidget(okBtn);
    layout->addLayout(buttons);

    connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    connect(okBtn, &QPushButton::clicked, &dlg, [&] {
        if (nameEdit->text().trimmed().isEmpty()) {
            errorLabel->setText(tr("Group name cannot be empty."));
            errorLabel->setVisible(true);
            nameEdit->setFocus();
            return;
        }
        dlg.accept();
    });

    nameEdit->setFocus();
    if (dlg.exec() != QDialog::Accepted || !m_session.isUnlocked()) {
        return;
    }

    VaultSession::GroupEdit edit;
    edit.name = nameEdit->text();
    edit.notes = notesEdit->toPlainText();
    if (!selectedIconUuid.isNull()) {
        edit.iconUuid = selectedIconUuid;
    } else {
        edit.iconNumber = selectedIconNumber;
    }

    QString error;
    const auto createdId = m_session.createGroup(targetParentId, edit, &error);
    if (createdId.isNull()) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(createdId);
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::editGroupInteractive(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }

    const auto group = m_session.groupDetails(groupId);
    if (group.id.isNull() || group.isRecycleBin) {
        return;
    }

    QScopedPointer<Group> keeShareTempGroup;
    auto* rawGroup = m_session.legacyGroup(groupId);
    if (rawGroup) {
        keeShareTempGroup.reset(rawGroup->clone(Entry::CloneNoFlags, Group::CloneNoFlags));
    }

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("groupEditDialog"));
    dlg.setWindowTitle(tr("Edit Group"));
    dlg.setMinimumWidth(460);
    dlg.setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);
    layout->addWidget(label(tr("Edit Group"), &dlg, QStringLiteral("entryTitle")));

    auto* tabs = new QTabWidget(&dlg);
    tabs->setObjectName(QStringLiteral("groupEditTabs"));
    layout->addWidget(tabs, 1);

    const auto populateTriStateCombo = [](QComboBox* combo, bool parentResolved) {
        const QString inheritChoice = parentResolved ? tr("Enable") : tr("Disable");
        combo->addItem(tr("Inherit from parent group (%1)").arg(inheritChoice));
        combo->addItem(tr("Enable"));
        combo->addItem(tr("Disable"));
    };

    // Tab 1: General (Name, Icon, Notes, Expiry, Search, Auto-Type overrides)
    auto* generalTab = new QWidget(tabs);
    auto* generalForm = new QFormLayout(generalTab);
    generalForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    generalForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    generalForm->setSpacing(8);

    auto* nameEdit = new QLineEdit(group.name, generalTab);
    nameEdit->setObjectName(QStringLiteral("groupNameEdit"));
    generalForm->addRow(label(tr("Name"), generalTab, QStringLiteral("fieldLabel")), nameEdit);

    bool iconModified = false;
    int selectedIconNumber = group.iconNumber;
    QUuid selectedIconUuid = group.iconUuid;
    auto* iconRow = new QHBoxLayout;
    iconRow->setSpacing(8);
    auto* iconPreview = new QLabel(generalTab);
    iconPreview->setObjectName(QStringLiteral("groupIconPreview"));
    iconPreview->setFixedSize(28, 28);
    iconPreview->setAlignment(Qt::AlignCenter);
    auto* iconPickButton = new QPushButton(tr("Choose Icon…"), generalTab);
    iconPickButton->setObjectName(QStringLiteral("groupIconPickerButton"));
    iconPickButton->setProperty("role", QStringLiteral("subtleAction"));
    const auto updateIconPreview = [&]() {
        iconPreview->setPixmap(resolveIcon(selectedIconNumber, selectedIconUuid, false, IconSize::Large)
                                   .scaled(24, 24, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    };
    updateIconPreview();
    connect(iconPickButton, &QPushButton::clicked, &dlg, [&] {
        IconPickerDialog picker(&m_session, selectedIconNumber, selectedIconUuid, {}, &dlg);
        connect(this, &ModernWindow::vaultLocking, &picker, &QDialog::reject);
        if (picker.exec() == QDialog::Accepted && m_session.isUnlocked()) {
            selectedIconNumber = picker.selectedIconNumber();
            selectedIconUuid = picker.selectedIconUuid();
            iconModified = true;
            updateIconPreview();
        }
        if (m_session.isUnlocked() && picker.customIconsModified()) {
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            updateSaveAction();
        }
    });
    iconRow->addWidget(iconPreview);
    iconRow->addWidget(iconPickButton);
    iconRow->addStretch();
    generalForm->addRow(label(tr("Icon"), generalTab, QStringLiteral("fieldLabel")), iconRow);

    auto* notesEdit = new QPlainTextEdit(group.notes, generalTab);
    notesEdit->setObjectName(QStringLiteral("groupNotesEdit"));
    notesEdit->setFixedHeight(72);
    generalForm->addRow(label(tr("Notes"), generalTab, QStringLiteral("fieldLabel")), notesEdit);

    auto* expireRow = new QHBoxLayout;
    expireRow->setSpacing(8);
    auto* expireCheck = new QCheckBox(tr("Expires"), generalTab);
    expireCheck->setObjectName(QStringLiteral("groupExpireCheck"));
    expireCheck->setChecked(group.expires);
    const QDate minExpiryDate(DateFieldUtils::MinYear, 1, 1);
    const QDate maxExpiryDate(DateFieldUtils::MaxYear, 12, 31);
    const QDate defaultExpiryDate =
        std::clamp(Clock::currentDateTime().date().addYears(1), minExpiryDate, maxExpiryDate);
    const QDate localStoredDate = group.expiryTime.isValid() ? group.expiryTime.toLocalTime().date() : QDate();
    const bool hasUsableStoredExpiry = group.expires && localStoredDate.isValid() && localStoredDate >= minExpiryDate
                                       && localStoredDate <= maxExpiryDate;
    const QDate initialExpiryDate = hasUsableStoredExpiry ? localStoredDate : defaultExpiryDate;
    auto* expiryEdit = new QDateEdit(initialExpiryDate, generalTab);
    expiryEdit->setObjectName(QStringLiteral("groupExpiryEdit"));
    expiryEdit->setCalendarPopup(true);
    expiryEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    expiryEdit->setMinimumDate(minExpiryDate);
    expiryEdit->setMaximumDate(maxExpiryDate);
    ModernTheme::configureDateEditCalendar(expiryEdit);
    DateFieldEditors::installUnfocusedWheelGuard(expiryEdit);
    expiryEdit->setEnabled(group.expires);
    bool expiryDateChanged = false;
    bool expiryToggled = false;
    connect(expireCheck, &QCheckBox::toggled, generalTab, [&](bool checked) {
        expiryEdit->setEnabled(checked);
        expiryToggled = true;
    });
    connect(expiryEdit, &QDateEdit::dateChanged, generalTab, [&](const QDate&) { expiryDateChanged = true; });
    expireRow->addWidget(expireCheck);
    expireRow->addWidget(expiryEdit, 1);
    generalForm->addRow(label(tr("Expiry"), generalTab, QStringLiteral("fieldLabel")), expireRow);

    auto* searchCombo = new QComboBox(generalTab);
    searchCombo->setObjectName(QStringLiteral("groupSearchCombo"));
    populateTriStateCombo(searchCombo, group.parentSearchingResolved);
    searchCombo->setCurrentIndex(qBound(0, group.searchingEnabled, 2));
    generalForm->addRow(label(tr("Searching"), generalTab, QStringLiteral("fieldLabel")), searchCombo);

    auto* autoTypeCombo = new QComboBox(generalTab);
    autoTypeCombo->setObjectName(QStringLiteral("groupAutoTypeCombo"));
    populateTriStateCombo(autoTypeCombo, group.parentAutoTypeResolved);
    autoTypeCombo->setCurrentIndex(qBound(0, group.autoTypeEnabled, 2));
    generalForm->addRow(label(tr("Auto-Type"), generalTab, QStringLiteral("fieldLabel")), autoTypeCombo);

    auto* autoTypeSeqCustomCheck = new QCheckBox(tr("Override default Auto-Type sequence"), generalTab);
    autoTypeSeqCustomCheck->setObjectName(QStringLiteral("groupAutoTypeSeqCustomCheck"));
    const bool hasCustomSeq = !group.defaultAutoTypeSequence.isEmpty();
    autoTypeSeqCustomCheck->setChecked(hasCustomSeq);

    auto* autoTypeSeqEdit =
        new QLineEdit(hasCustomSeq ? group.defaultAutoTypeSequence : group.effectiveAutoTypeSequence, generalTab);
    autoTypeSeqEdit->setObjectName(QStringLiteral("groupAutoTypeSeqEdit"));
    autoTypeSeqEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    autoTypeSeqEdit->setEnabled(hasCustomSeq);
    connect(autoTypeSeqCustomCheck, &QCheckBox::toggled, generalTab, [&](bool checked) {
        autoTypeSeqEdit->setEnabled(checked);
        if (!checked) {
            autoTypeSeqEdit->setText(group.parentEffectiveAutoTypeSequence);
        }
    });
    generalForm->addRow(autoTypeSeqCustomCheck);
    generalForm->addRow(autoTypeSeqEdit);

    tabs->addTab(generalTab, icons()->icon(QStringLiteral("document-edit")), tr("General"));

#ifdef KPXC_FEATURE_BROWSER
    // Tab 2: Browser Integration overrides
    auto* browserTab = new QWidget(tabs);
    auto* browserForm = new QFormLayout(browserTab);
    browserForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    browserForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    browserForm->setSpacing(8);

    auto* browserHideCombo = new QComboBox(browserTab);
    browserHideCombo->setObjectName(QStringLiteral("groupBrowserHideCombo"));
    populateTriStateCombo(browserHideCombo, group.parentBrowserHideResolved);
    browserHideCombo->setCurrentIndex(qBound(0, group.browserHideEntries, 2));
    browserForm->addRow(label(tr("Hide entries in browser"), browserTab, QStringLiteral("fieldLabel")),
                        browserHideCombo);

    auto* browserSkipCombo = new QComboBox(browserTab);
    browserSkipCombo->setObjectName(QStringLiteral("groupBrowserSkipAutoSubmitCombo"));
    populateTriStateCombo(browserSkipCombo, group.parentBrowserSkipAutoSubmitResolved);
    browserSkipCombo->setCurrentIndex(qBound(0, group.browserSkipAutoSubmit, 2));
    browserForm->addRow(label(tr("Skip auto-submit for entries"), browserTab, QStringLiteral("fieldLabel")),
                        browserSkipCombo);

    auto* browserOnlyHttpCombo = new QComboBox(browserTab);
    browserOnlyHttpCombo->setObjectName(QStringLiteral("groupBrowserOnlyHttpAuthCombo"));
    populateTriStateCombo(browserOnlyHttpCombo, group.parentBrowserOnlyHttpAuthResolved);
    browserOnlyHttpCombo->setCurrentIndex(qBound(0, group.browserOnlyHttpAuth, 2));
    browserForm->addRow(label(tr("Only return entries for HTTP Auth"), browserTab, QStringLiteral("fieldLabel")),
                        browserOnlyHttpCombo);

    auto* browserNotHttpCombo = new QComboBox(browserTab);
    browserNotHttpCombo->setObjectName(QStringLiteral("groupBrowserNotHttpAuthCombo"));
    populateTriStateCombo(browserNotHttpCombo, group.parentBrowserNotHttpAuthResolved);
    browserNotHttpCombo->setCurrentIndex(qBound(0, group.browserNotHttpAuth, 2));
    browserForm->addRow(label(tr("Exclude entries from HTTP Auth"), browserTab, QStringLiteral("fieldLabel")),
                        browserNotHttpCombo);

    auto* browserOmitWwwCombo = new QComboBox(browserTab);
    browserOmitWwwCombo->setObjectName(QStringLiteral("groupBrowserOmitWwwCombo"));
    populateTriStateCombo(browserOmitWwwCombo, group.parentBrowserOmitWwwResolved);
    browserOmitWwwCombo->setCurrentIndex(qBound(0, group.browserOmitWww, 2));
    browserForm->addRow(label(tr("Omit www. subdomain"), browserTab, QStringLiteral("fieldLabel")),
                        browserOmitWwwCombo);

    auto* browserRestrictKeyCombo = new QComboBox(browserTab);
    browserRestrictKeyCombo->setObjectName(QStringLiteral("groupBrowserRestrictKeyCombo"));
    const QString inheritedKeyText =
        group.parentBrowserRestrictKey.isEmpty() ? tr("Disable") : group.parentBrowserRestrictKey;
    browserRestrictKeyCombo->addItem(tr("Inherit from parent group (%1)").arg(inheritedKeyText));
    browserRestrictKeyCombo->addItem(tr("Disable"));
    browserRestrictKeyCombo->insertSeparator(2);
    for (const auto& keyName : m_session.browserKeys()) {
        browserRestrictKeyCombo->addItem(keyName);
    }
    if (!group.browserRestrictKey.has_value()) {
        browserRestrictKeyCombo->setCurrentIndex(0);
    } else if (group.browserRestrictKey->isEmpty()) {
        browserRestrictKeyCombo->setCurrentIndex(1);
    } else {
        const int idx = browserRestrictKeyCombo->findText(*group.browserRestrictKey);
        browserRestrictKeyCombo->setCurrentIndex(idx >= 0 ? idx : 0);
    }
    browserForm->addRow(label(tr("Restrict access to browser key"), browserTab, QStringLiteral("fieldLabel")),
                        browserRestrictKeyCombo);

    tabs->addTab(browserTab, icons()->icon(QStringLiteral("internet-web-browser")), tr("Browser"));
#endif

    // Tab 3: KeeShare setup widget
    if (keeShareTempGroup) {
        auto* keeShareWidget = new EditGroupWidgetKeeShare(tabs);
        keeShareWidget->setObjectName(QStringLiteral("groupEditKeeShareWidget"));
        keeShareWidget->setGroup(keeShareTempGroup.data(), m_session.legacyDatabase());
        tabs->addTab(
            keeShareWidget, icons()->icon(QStringLiteral("preferences-system-network-sharing")), tr("KeeShare"));
    }

    auto* errorLabel = label({}, &dlg, QStringLiteral("infoText"));
    errorLabel->setObjectName(QStringLiteral("groupDialogError"));
    errorLabel->setVisible(false);
    layout->addWidget(errorLabel);

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* cancelBtn = new QPushButton(tr("Cancel"), &dlg);
    cancelBtn->setObjectName(QStringLiteral("groupCancelButton"));
    cancelBtn->setProperty("role", QStringLiteral("subtleAction"));
    auto* okBtn = new QPushButton(tr("Save"), &dlg);
    okBtn->setObjectName(QStringLiteral("groupSaveButton"));
    okBtn->setProperty("role", QStringLiteral("primaryAction"));
    okBtn->setDefault(true);
    buttons->addWidget(cancelBtn);
    buttons->addWidget(okBtn);
    layout->addLayout(buttons);

    connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    connect(okBtn, &QPushButton::clicked, &dlg, [&] {
        if (nameEdit->text().trimmed().isEmpty()) {
            tabs->setCurrentIndex(0);
            errorLabel->setText(tr("Group name cannot be empty."));
            errorLabel->setVisible(true);
            nameEdit->setFocus();
            return;
        }
        if (autoTypeSeqCustomCheck->isChecked() && !autoTypeSeqEdit->text().isEmpty()) {
            Entry tempEntry;
            const Entry* validationEntry =
                (rawGroup && !rawGroup->entries().isEmpty()) ? rawGroup->entries().first() : &tempEntry;
            QString syntaxError;
            if (!AutoType::verifyAutoTypeSyntax(autoTypeSeqEdit->text(), validationEntry, syntaxError)) {
                tabs->setCurrentIndex(0);
                errorLabel->setText(tr("Invalid Auto-Type sequence: %1").arg(syntaxError));
                errorLabel->setVisible(true);
                autoTypeSeqEdit->setFocus();
                return;
            }
        }
        dlg.accept();
    });

    nameEdit->setFocus();
    nameEdit->selectAll();
    if (dlg.exec() != QDialog::Accepted || !m_session.isUnlocked()) {
        return;
    }

    VaultSession::GroupEdit edit;
    edit.name = nameEdit->text();
    edit.notes = notesEdit->toPlainText();
    if (iconModified) {
        if (!selectedIconUuid.isNull()) {
            edit.iconUuid = selectedIconUuid;
        } else {
            edit.iconNumber = selectedIconNumber;
        }
    }
    if (expiryToggled || expiryDateChanged) {
        const bool expires = expireCheck->isChecked();
        edit.expires = expires;
        if (expires && (expiryDateChanged || !group.expires || !group.expiryTime.isValid())) {
            edit.expiryTime = QDateTime(expiryEdit->date(), QTime(23, 59, 59)).toUTC();
        }
    }
    edit.searchingEnabled = searchCombo->currentIndex();
    edit.autoTypeEnabled = autoTypeCombo->currentIndex();
    edit.defaultAutoTypeSequence = autoTypeSeqCustomCheck->isChecked() ? autoTypeSeqEdit->text() : QString();

#ifdef KPXC_FEATURE_BROWSER
    edit.browserHideEntries = browserHideCombo->currentIndex();
    edit.browserSkipAutoSubmit = browserSkipCombo->currentIndex();
    edit.browserOnlyHttpAuth = browserOnlyHttpCombo->currentIndex();
    edit.browserNotHttpAuth = browserNotHttpCombo->currentIndex();
    edit.browserOmitWww = browserOmitWwwCombo->currentIndex();
    edit.updateBrowserRestrictKey = true;
    const int restrictIdx = browserRestrictKeyCombo->currentIndex();
    if (restrictIdx <= 0) {
        edit.browserRestrictKey = std::nullopt;
    } else if (restrictIdx == 1) {
        edit.browserRestrictKey = QString();
    } else {
        edit.browserRestrictKey = browserRestrictKeyCombo->currentText();
    }
#endif

    QString error;
    if (!m_session.updateGroup(groupId, edit, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }

    if (keeShareTempGroup && rawGroup) {
        bool keeShareChanged = false;
        auto* targetCustom = rawGroup->customData();
        const auto* sourceCustom = keeShareTempGroup->customData();
        for (const auto& key : targetCustom->keys()) {
            if (key.startsWith(QStringLiteral("KeeShare")) && !sourceCustom->contains(key)) {
                targetCustom->remove(key);
                keeShareChanged = true;
            }
        }
        for (const auto& key : sourceCustom->keys()) {
            if (key.startsWith(QStringLiteral("KeeShare"))
                && (!targetCustom->contains(key) || targetCustom->value(key) != sourceCustom->value(key))) {
                targetCustom->set(key, sourceCustom->value(key));
                keeShareChanged = true;
            }
        }
        if (keeShareChanged) {
            if (auto db = m_session.legacyDatabase()) {
                db->markAsModified();
            }
        }
    }

    refreshGroups();
    updateEntries(m_currentEntryId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::cloneGroupInteractive(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    QString error;
    const auto clonedId = m_session.cloneGroup(groupId, &error);
    if (clonedId.isNull()) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(clonedId);
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::sortSubgroupsInteractive(const QUuid& groupId, bool reverse)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    QString error;
    if (!m_session.sortSubgroups(groupId, reverse, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(groupId);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

#ifdef KPXC_FEATURE_NETWORK
void ModernWindow::downloadGroupFavicons(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    const auto* rawGroup = m_session.legacyGroup(groupId);
    if (!rawGroup || rawGroup->entries().isEmpty()) {
        return;
    }
    const bool started = ClassicBridge::downloadFaviconsForEntries(
        this,
        m_session.legacyDatabase(),
        rawGroup->entries(),
        [this] {
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            m_session.invalidateSnapshot();
            refreshGroups();
            updateEntries();
            updateDetail();
            updateSaveAction();
            if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
                scheduleAutoSave();
            }
        },
        false);
    if (!started) {
        statusBar()->showMessage(tr("No entries eligible for favicon download in this group."), 4000);
    }
}
#endif

void ModernWindow::moveGroupInteractive(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }

    const auto group = m_session.groupDetails(groupId);
    if (!group.canDelete || group.isRecycled) {
        return;
    }

    QSet<QUuid> excluded{groupId};
    const auto allGroups = m_session.groups();
    for (const auto& candidate : allGroups) {
        if (excluded.contains(candidate.parent)) {
            excluded.insert(candidate.id);
        }
    }

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("groupMoveDialog"));
    dlg.setWindowTitle(tr("Move Group"));
    dlg.setMinimumWidth(360);
    dlg.setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);
    layout->addWidget(label(tr("Move \"%1\"").arg(group.name), &dlg, QStringLiteral("entryTitle")));

    auto* form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::WrapAllRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    auto* targetCombo = new QComboBox(&dlg);
    targetCombo->setObjectName(QStringLiteral("groupMoveCombo"));
    QHash<QUuid, QString> pathById;
    for (const auto& candidate : allGroups) {
        if (candidate.isRecycleBin || candidate.isRecycled) {
            continue;
        }
        const auto parentPath = pathById.value(candidate.parent);
        const auto fullPath =
            parentPath.isEmpty() ? candidate.name : QStringLiteral("%1 / %2").arg(parentPath, candidate.name);
        pathById.insert(candidate.id, fullPath);
        if (!excluded.contains(candidate.id)) {
            targetCombo->addItem(fullPath, candidate.id);
        }
    }
    if (const int idx = targetCombo->findData(group.parent); idx >= 0) {
        targetCombo->setCurrentIndex(idx);
    }
    form->addRow(label(tr("Destination parent"), &dlg, QStringLiteral("fieldLabel")), targetCombo);
    layout->addLayout(form);

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* cancelBtn = new QPushButton(tr("Cancel"), &dlg);
    cancelBtn->setObjectName(QStringLiteral("groupMoveCancel"));
    cancelBtn->setProperty("role", QStringLiteral("subtleAction"));
    auto* moveBtn = new QPushButton(tr("Move"), &dlg);
    moveBtn->setObjectName(QStringLiteral("groupMoveConfirm"));
    moveBtn->setProperty("role", QStringLiteral("primaryAction"));
    moveBtn->setEnabled(targetCombo->count() > 0);
    moveBtn->setDefault(true);
    buttons->addWidget(cancelBtn);
    buttons->addWidget(moveBtn);
    layout->addLayout(buttons);

    connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(moveBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    if (dlg.exec() != QDialog::Accepted || !m_session.isUnlocked() || targetCombo->count() == 0) {
        return;
    }

    QString error;
    if (!m_session.moveGroup(groupId, targetCombo->currentData().toUuid(), &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(groupId);
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::restoreGroup(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    QString error;
    if (!m_session.restoreGroup(groupId, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(groupId);
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::deleteOrRecycleGroup(const QUuid& groupId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_confirming || groupId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    const auto group = m_session.groupDetails(groupId);
    if (!group.canDelete) {
        return;
    }

    const bool permanent = group.isRecycled || !m_session.recycleBinEnabled();
    QString error;
    if (!permanent) {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice =
            plainTextQuestion(this,
                              tr("Move Group to Recycle Bin"),
                              tr("Move \"%1\" and all its contents to the Recycle Bin?").arg(group.name),
                              QMessageBox::Yes | QMessageBox::Cancel,
                              QMessageBox::Cancel);
        if (choice != QMessageBox::Yes || !m_session.isUnlocked()) {
            return;
        }
        if (m_activeSmartFilter == VaultSession::SmartFilter::None && m_currentGroupId == groupId) {
            m_currentGroupId = group.parent;
        }
        if (!m_session.recycleGroup(groupId, &error)) {
            statusBar()->showMessage(error, 5000);
            return;
        }
    } else {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice = plainTextQuestion(
            this,
            tr("Delete Group Permanently"),
            tr("Permanently delete \"%1\" and all its entries? This cannot be undone.").arg(group.name),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel,
            QMessageBox::Warning);
        if (choice != QMessageBox::Yes || !m_session.isUnlocked()) {
            return;
        }
        if (m_activeSmartFilter == VaultSession::SmartFilter::None && m_currentGroupId == groupId) {
            m_currentGroupId = group.parent;
        }
        if (!m_session.deleteGroupPermanently(groupId, &error)) {
            statusBar()->showMessage(error, 5000);
            return;
        }
    }

    refreshGroups();
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::emptyRecycleBin()
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_confirming
        || !confirmDiscardDraft()) {
        return;
    }
    {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice =
            QMessageBox::warning(this,
                                 tr("Empty Recycle Bin"),
                                 tr("Permanently delete everything in the Recycle Bin? This cannot be undone."),
                                 QMessageBox::Yes | QMessageBox::Cancel,
                                 QMessageBox::Cancel);
        if (choice != QMessageBox::Yes) {
            return;
        }
    }
    QString error;
    if (!m_session.emptyRecycleBin(&error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::showGroupContextMenu(const QPoint& pos)
{
    auto* item = m_groups->itemAt(pos);
    if (!item || !m_session.isUnlocked() || m_session.isBusy()) {
        return;
    }
    const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
    if (kind == ModernTheme::SidebarKind::SectionHeader) {
        return;
    }
    const auto editable = m_session.canEdit();

    if (kind == ModernTheme::SidebarKind::SmartFilter) {
        const auto smart = static_cast<VaultSession::SmartFilter>(item->data(0, ModernTheme::SmartFilterRole).toInt());
        if (smart != VaultSession::SmartFilter::RecycleBin) {
            return;
        }
        bool hasBinItems = m_session.summary().recycledEntries > 0;
        if (!hasBinItems) {
            for (const auto& group : m_session.groups()) {
                if (group.isRecycled) {
                    hasBinItems = true;
                    break;
                }
            }
        }
        auto* menu = new QMenu(m_groups);
        menu->setObjectName(QStringLiteral("groupContextMenu"));
        menu->setAttribute(Qt::WA_DeleteOnClose);
        ModernTheme::configureMenu(menu);
        auto* emptyAction = menu->addAction(icons()->icon(QStringLiteral("trash")), tr("Empty Recycle Bin…"));
        emptyAction->setObjectName(QStringLiteral("actionEmptyRecycleBin"));
        emptyAction->setEnabled(editable && m_session.recycleBinEnabled() && hasBinItems);
        connect(emptyAction, &QAction::triggered, this, &ModernWindow::emptyRecycleBin);
        menu->popup(m_groups->viewport()->mapToGlobal(pos));
        return;
    }

    if (kind != ModernTheme::SidebarKind::Group) {
        return;
    }
    const auto groupId = item->data(0, Qt::UserRole).toUuid();
    const auto group = m_session.groupDetails(groupId);
    if (group.id.isNull()) {
        return;
    }

    auto* menu = new QMenu(m_groups);
    menu->setObjectName(QStringLiteral("groupContextMenu"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    ModernTheme::configureMenu(menu);
    if (group.isRecycled) {
        auto* restoreAction = menu->addAction(icons()->icon(QStringLiteral("entry-restore")), tr("Restore Group"));
        restoreAction->setObjectName(QStringLiteral("actionRestoreGroup"));
        restoreAction->setEnabled(editable);
        connect(restoreAction, &QAction::triggered, this, [this, groupId] { restoreGroup(groupId); });

        auto* deleteAction = menu->addAction(icons()->icon(QStringLiteral("trash")), tr("Delete Permanently…"));
        deleteAction->setObjectName(QStringLiteral("actionDeleteGroup"));
        deleteAction->setEnabled(editable);
        connect(deleteAction, &QAction::triggered, this, [this, groupId] { deleteOrRecycleGroup(groupId); });
    } else {
        if (group.isTemplatesGroup) {
            auto* newTemplateAction = menu->addAction(icons()->icon(QStringLiteral("entry-new")), tr("New Template…"));
            newTemplateAction->setObjectName(QStringLiteral("actionGroupNewTemplate"));
            newTemplateAction->setEnabled(editable);
            connect(newTemplateAction, &QAction::triggered, this, [this] { createTemplateInteractive(); });

            auto* manageTemplatesAction =
                menu->addAction(icons()->icon(QStringLiteral("entry-edit")), tr("Manage Templates…"));
            manageTemplatesAction->setObjectName(QStringLiteral("actionGroupManageTemplates"));
            manageTemplatesAction->setEnabled(editable);
            connect(manageTemplatesAction, &QAction::triggered, this, &ModernWindow::openTemplateManager);

            menu->addSeparator();
        }

        auto* newSubAction = menu->addAction(icons()->icon(QStringLiteral("folder")), tr("New Subgroup…"));
        newSubAction->setObjectName(QStringLiteral("actionNewSubgroup"));
        newSubAction->setEnabled(editable);
        connect(newSubAction, &QAction::triggered, this, [this, groupId] { createGroupInteractive(groupId); });

        auto* editAction = menu->addAction(icons()->icon(QStringLiteral("entry-edit")), tr("Edit Group…"));
        editAction->setObjectName(QStringLiteral("actionEditGroup"));
        editAction->setEnabled(editable);
        connect(editAction, &QAction::triggered, this, [this, groupId] { editGroupInteractive(groupId); });

        const auto* rawGroup = m_session.legacyGroup(groupId);
        if (group.canDelete) {
            auto* cloneAction = menu->addAction(icons()->icon(QStringLiteral("entry-clone")), tr("Clone Group"));
            cloneAction->setObjectName(QStringLiteral("actionCloneGroup"));
            cloneAction->setEnabled(editable);
            connect(cloneAction, &QAction::triggered, this, [this, groupId] { cloneGroupInteractive(groupId); });

            auto* moveAction = menu->addAction(icons()->icon(QStringLiteral("folder")), tr("Move Group…"));
            moveAction->setObjectName(QStringLiteral("actionMoveGroup"));
            moveAction->setEnabled(editable);
            connect(moveAction, &QAction::triggered, this, [this, groupId] { moveGroupInteractive(groupId); });
        }

        const bool hasSubgroups = rawGroup && !rawGroup->children().isEmpty();
        menu->addSeparator();
        auto* sortAscAction = menu->addAction(tr("Sort Subgroups (A–Z)"));
        sortAscAction->setObjectName(QStringLiteral("actionSortSubgroupsAsc"));
        sortAscAction->setEnabled(editable && hasSubgroups);
        connect(
            sortAscAction, &QAction::triggered, this, [this, groupId] { sortSubgroupsInteractive(groupId, false); });

        auto* sortDescAction = menu->addAction(tr("Sort Subgroups (Z–A)"));
        sortDescAction->setObjectName(QStringLiteral("actionSortSubgroupsDesc"));
        sortDescAction->setEnabled(editable && hasSubgroups);
        connect(
            sortDescAction, &QAction::triggered, this, [this, groupId] { sortSubgroupsInteractive(groupId, true); });

#ifdef KPXC_FEATURE_NETWORK
        const bool hasEntries = rawGroup && !rawGroup->entries().isEmpty();
        auto* faviconsAction =
            menu->addAction(icons()->icon(QStringLiteral("favicon-download")), tr("Download All Favicons…"));
        faviconsAction->setObjectName(QStringLiteral("actionGroupDownloadFavicons"));
        faviconsAction->setEnabled(editable && hasEntries);
        connect(faviconsAction, &QAction::triggered, this, [this, groupId] { downloadGroupFavicons(groupId); });
#endif

        if (group.canDelete) {
            menu->addSeparator();
            const bool permanent = !m_session.recycleBinEnabled();
            auto* deleteAction =
                menu->addAction(icons()->icon(permanent ? QStringLiteral("trash") : QStringLiteral("entry-delete")),
                                permanent ? tr("Delete Permanently…") : tr("Move to Recycle Bin"));
            deleteAction->setObjectName(QStringLiteral("actionDeleteGroup"));
            deleteAction->setEnabled(editable);
            connect(deleteAction, &QAction::triggered, this, [this, groupId] { deleteOrRecycleGroup(groupId); });
        }
    }
    menu->popup(m_groups->viewport()->mapToGlobal(pos));
}

void ModernWindow::createTemplateInteractive(QWidget* dialogParent)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    VaultSession::TemplateDefinitionEdit initial;
    initial.iconNumber = 0;
    TemplateEditorDialog dlg(&m_session,
                             initial,
                             tr("New Template"),
                             tr("Stored in your database's Templates group"),
                             tr("Create Template"),
                             dialogParent ? dialogParent : this);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    const int rc = dlg.exec();
    if (!m_session.isUnlocked()) {
        return;
    }
    if (dlg.customIconsModified()) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        updateSaveAction();
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    const auto createdId = m_session.createTemplate(dlg.templateEdit(), &error);
    if (createdId.isNull()) {
        MessageBox::warning(this, tr("Unable to Create Template"), error.toHtmlEscaped());
        return;
    }

    rebuildNewTemplateMenu();
    refreshGroups();
    updateEntries(m_currentEntryId);
    updateDetail();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
    statusBar()->showMessage(tr("Created template \"%1\".").arg(dlg.templateEdit().name), 4000);
}

void ModernWindow::editTemplateInteractive(const QString& templateId, QWidget* dialogParent)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    const auto initial = m_session.templateDetails(templateId);
    if (!initial) {
        return;
    }

    std::optional<VaultSession::TemplateInfo> matched;
    for (const auto& tmpl : m_session.templates()) {
        if (tmpl.id == templateId || (!tmpl.entryUuid.isNull() && tmpl.entryUuid == QUuid(templateId))) {
            matched = tmpl;
            break;
        }
    }
    if (!matched) {
        return;
    }

    const QString heading =
        matched->builtIn ? tr("Customize %1 Template").arg(matched->name) : tr("Edit %1").arg(matched->name);
    const QString subtitle = matched->builtIn ? tr("Creates an editable copy inside your database's Templates group")
                                              : tr("Updates all entries linked to this template");
    TemplateEditorDialog dlg(
        &m_session, *initial, heading, subtitle, tr("Save Template"), dialogParent ? dialogParent : this);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    const int rc = dlg.exec();
    if (!m_session.isUnlocked()) {
        return;
    }
    if (dlg.customIconsModified()) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        updateSaveAction();
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    QUuid targetUuid = matched->entryUuid;
    if (matched->builtIn || targetUuid.isNull()) {
        targetUuid = m_session.materializeBuiltInTemplate(matched->id, &error);
        if (targetUuid.isNull()) {
            MessageBox::warning(this, tr("Unable to Customize Template"), error.toHtmlEscaped());
            return;
        }
    }

    if (!m_session.updateTemplate(targetUuid, dlg.templateEdit(), &error)) {
        MessageBox::warning(this, tr("Unable to Update Template"), error.toHtmlEscaped());
        return;
    }

    rebuildNewTemplateMenu();
    refreshGroups();
    updateEntries(m_currentEntryId);
    updateDetail();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
    statusBar()->showMessage(tr("Updated template \"%1\".").arg(dlg.templateEdit().name), 4000);
}

void ModernWindow::saveEntryAsTemplateInteractive(const QUuid& entryId)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || entryId.isNull()
        || !confirmDiscardDraft()) {
        return;
    }

    const auto initial = m_session.templateEditFromEntry(entryId);
    if (!initial) {
        return;
    }

    TemplateEditorDialog dlg(&m_session,
                             *initial,
                             tr("Save as Template"),
                             tr("Copies the entry's structure while omitting passwords, secrets, and notes"),
                             tr("Create Template"),
                             this);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    const int rc = dlg.exec();
    if (!m_session.isUnlocked()) {
        return;
    }
    if (dlg.customIconsModified()) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        updateSaveAction();
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    const auto createdId = m_session.createTemplate(dlg.templateEdit(), &error);
    if (createdId.isNull()) {
        MessageBox::warning(this, tr("Unable to Save Template"), error.toHtmlEscaped());
        return;
    }

    rebuildNewTemplateMenu();
    refreshGroups();
    updateEntries(m_currentEntryId);
    updateDetail();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
    statusBar()->showMessage(tr("Saved template \"%1\".").arg(dlg.templateEdit().name), 4000);
}

void ModernWindow::openTemplateManager()
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || !confirmDiscardDraft()) {
        return;
    }

    TemplateManagerDialog dlg(&m_session, this);
    bool changed = false;
    QString requestedTemplateId;
    connect(&dlg, &TemplateManagerDialog::templatesChanged, this, [&changed] { changed = true; });
    connect(&dlg, &TemplateManagerDialog::useTemplateRequested, this, [&requestedTemplateId](const QString& id) {
        requestedTemplateId = id;
    });
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);

    dlg.exec();
    if (!m_session.isUnlocked()) {
        return;
    }

    if (dlg.customIconsModified()) {
        m_customIconCache.clear();
        m_resolvedIconCache.clear();
        updateSaveAction();
    }

    if (changed) {
        rebuildNewTemplateMenu();
        refreshGroups();
        updateEntries(m_currentEntryId);
        updateDetail();
        updateSaveAction();
        if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
            scheduleAutoSave();
        }
    }

    if (!requestedTemplateId.isEmpty()) {
        startNewEntryWithTemplate(requestedTemplateId);
    }
}

void ModernWindow::attachFileToEntry(const QUuid& id)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || id.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    const auto path = QFileDialog::getOpenFileName(this, tr("Attach file"));
    if (path.isEmpty()) {
        return;
    }
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        statusBar()->showMessage(tr("Failed to read file: %1").arg(file.errorString()), 5000);
        return;
    }
    QString error;
    if (!m_session.addAttachment(id, QFileInfo(path).fileName(), file.readAll(), &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    updateEntries(id);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

QString ModernWindow::suggestedAttachmentSavePath(const QString& key, const QString& baseDir)
{
    QString normalized = key;
    normalized.replace(QLatin1Char('\\'), QLatin1Char('/'));
    normalized.remove(QChar::Null);
    normalized.remove(QLatin1Char('\r'));
    normalized.remove(QLatin1Char('\n'));

    while (normalized.endsWith(QLatin1Char('/'))) {
        normalized.chop(1);
    }

    QString safeName = Tools::cleanFilename(QFileInfo(normalized).fileName());
    if (safeName.isEmpty() || safeName == QLatin1String(".") || safeName == QLatin1String("..")) {
        safeName = QStringLiteral("attachment");
    }

    const QString resolvedDir = baseDir.isEmpty() ? FileDialog::getLastDir(QStringLiteral("attachments")) : baseDir;
    if (resolvedDir.isEmpty()) {
        return safeName;
    }
    return QDir(resolvedDir).filePath(safeName);
}

void ModernWindow::saveAttachmentToFile(const QUuid& id, const QString& key)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull() || key.isEmpty()) {
        return;
    }
    const auto data = m_session.attachmentData(id, key);
    const auto destPath = fileDialog()->getSaveFileName(this, tr("Save attachment"), suggestedAttachmentSavePath(key));
    if (destPath.isEmpty() || !m_session.isUnlocked()) {
        return;
    }
    FileDialog::saveLastDir(QStringLiteral("attachments"), destPath, true);

    QSaveFile out(destPath);
    out.setDirectWriteFallback(!config()->get(Config::UseAtomicSaves).toBool());
    if (!out.open(QIODevice::WriteOnly)) {
        statusBar()->showMessage(tr("Could not write file: %1").arg(out.errorString()), 5000);
        return;
    }
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    if (out.write(data) != data.size()) {
        const QString err = out.errorString();
        out.cancelWriting();
        statusBar()->showMessage(tr("Could not write file: %1").arg(err), 5000);
        return;
    }
    if (!out.commit()) {
        statusBar()->showMessage(tr("Could not write file: %1").arg(out.errorString()), 5000);
        return;
    }
    QFile::setPermissions(destPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    statusBar()->showMessage(tr("Saved \"%1\".").arg(QFileInfo(destPath).fileName()), 3000);
}

void ModernWindow::previewAttachment(const QUuid& id, const QString& key)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull() || key.isEmpty()) {
        return;
    }
    const auto data = m_session.attachmentData(id, key);
    QImage image;
    QString text;
    if (!decodeAttachmentPreview(data, &image, &text)) {
        statusBar()->showMessage(tr("Preview is unavailable for binary attachments."), 4000);
        return;
    }

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("attachmentPreviewDialog"));
    dlg.setWindowTitle(tr("Attachment — %1").arg(key));
    dlg.resize(560, 440);
    dlg.setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);
    layout->addWidget(wrapLabel(key, &dlg, QStringLiteral("paneTitle")));

    QLabel* previewImgLabel = nullptr;
    QPlainTextEdit* previewEditor = nullptr;
    if (!image.isNull()) {
        auto* scroll = new QScrollArea(&dlg);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        previewImgLabel = new QLabel(scroll);
        previewImgLabel->setAlignment(Qt::AlignCenter);
        auto pix = QPixmap::fromImage(image);
        image = QImage();
        if (pix.width() > 500 || pix.height() > 320) {
            pix = pix.scaled(500, 320, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        }
        previewImgLabel->setPixmap(pix);
        scroll->setWidget(previewImgLabel);
        layout->addWidget(scroll, 1);
    } else {
        previewEditor = new QPlainTextEdit(&dlg);
        previewEditor->setObjectName(QStringLiteral("attachmentPreviewText"));
        previewEditor->setReadOnly(true);
        previewEditor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        previewEditor->setPlainText(text);
        VaultSession::scrubSecret(text);
        layout->addWidget(previewEditor, 1);
    }

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* saveBtn = new QPushButton(tr("Save…"), &dlg);
    saveBtn->setObjectName(QStringLiteral("attachmentPreviewSaveButton"));
    saveBtn->setProperty("role", QStringLiteral("subtleAction"));
    saveBtn->setIcon(icons()->icon(QStringLiteral("document-save")));
    auto* closeBtn = new QPushButton(tr("Close"), &dlg);
    closeBtn->setObjectName(QStringLiteral("attachmentPreviewCloseButton"));
    closeBtn->setProperty("role", QStringLiteral("primaryAction"));
    buttons->addWidget(saveBtn);
    buttons->addWidget(closeBtn);
    layout->addLayout(buttons);

    connect(saveBtn, &QPushButton::clicked, &dlg, [this, id, key] { saveAttachmentToFile(id, key); });
    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    connect(this, &ModernWindow::vaultLocking, &dlg, [&dlg, previewImgLabel, previewEditor] {
        if (previewEditor) {
            previewEditor->clear();
        }
        if (previewImgLabel) {
            previewImgLabel->clear();
        }
        dlg.reject();
    });
    dlg.exec();
}

void ModernWindow::viewHistorySnapshot(const QUuid& id, int historyIndex)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto snapshot = m_session.historyEntryDetails(id, historyIndex);
    if (snapshot.fields.isEmpty()) {
        return;
    }
    const auto current = m_session.details(id);
    const bool canRestoreHere = m_session.canEdit() && !current.recycled;

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("historySnapshotDialog"));
    dlg.setWindowTitle(tr("History Revision"));
    dlg.resize(560, 500);
    dlg.setStyleSheet(ModernTheme::buildStylesheet(ModernTheme::colors(palette())));

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);

    layout->addWidget(wrapLabel(entryDisplayTitle(snapshot), &dlg, QStringLiteral("entryTitle")));
    const auto stamp = snapshot.lastModificationTime.isValid()
                           ? QLocale::system().toString(snapshot.lastModificationTime, QLocale::ShortFormat)
                           : tr("Unknown time");
    layout->addWidget(wrapLabel(tr("Revision from %1").arg(stamp), &dlg, QStringLiteral("infoText")));

    auto* scroll = new QScrollArea(&dlg);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* content = new QWidget(scroll);
    auto* contentLayout = new QVBoxLayout(content);
    contentLayout->setContentsMargins(0, 0, 4, 0);
    contentLayout->setSpacing(10);

    auto* card = new QFrame(content);
    card->setObjectName(QStringLiteral("fieldCard"));
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(0, 0, 0, 0);
    cardLayout->setSpacing(0);
    bool anyRows = false;
    for (const auto& field : snapshot.fields) {
        if (field.key == EntryAttributes::TitleKey || !field.hasValue) {
            continue;
        }
        if (anyRows) {
            cardLayout->addWidget(makeDivider(card));
        }
        anyRows = true;

        auto* rowBox = new QVBoxLayout;
        rowBox->setContentsMargins(14, 10, 14, 10);
        rowBox->setSpacing(4);
        rowBox->addWidget(label(field.label, card, QStringLiteral("fieldLabel")));

        auto* valRow = new QHBoxLayout;
        valRow->setSpacing(6);
        auto* valLabel =
            wrapLabel(field.protectedValue ? MaskedPlaceholder : field.value, card, QStringLiteral("fieldValue"));
        valLabel->setObjectName(QStringLiteral("historyField_%1").arg(field.key));
        valLabel->setTextInteractionFlags(field.protectedValue ? Qt::NoTextInteraction : Qt::TextSelectableByMouse);
        valRow->addWidget(valLabel, 1);

        if (field.protectedValue) {
            auto* revealBtn = new QPushButton(tr("Reveal"), card);
            revealBtn->setObjectName(QStringLiteral("historyReveal_%1").arg(field.key));
            revealBtn->setProperty("role", QStringLiteral("subtleAction"));
            revealBtn->setCheckable(true);
            ModernTheme::lockButtonWidthForLabels(revealBtn, {tr("Reveal"), tr("Hide")});
            valRow->addWidget(revealBtn, 0, Qt::AlignTop);
            const auto normalFont = valLabel->font();
            connect(revealBtn,
                    &QPushButton::toggled,
                    &dlg,
                    [this, id, historyIndex, key = field.key, valLabel, revealBtn, normalFont](bool show) {
                        if (show) {
                            valLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
                            valLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                            valLabel->setText(m_session.historyFieldValue(id, historyIndex, key));
                            revealBtn->setText(tr("Hide"));
                        } else {
                            valLabel->setTextInteractionFlags(Qt::NoTextInteraction);
                            valLabel->setFont(normalFont);
                            valLabel->setText(MaskedPlaceholder);
                            revealBtn->setText(tr("Reveal"));
                        }
                        valLabel->updateGeometry();
                    });
        }

        auto* copyBtn = new QPushButton(tr("Copy"), card);
        copyBtn->setProperty("role", QStringLiteral("subtleAction"));
        valRow->addWidget(copyBtn, 0, Qt::AlignTop);
        connect(copyBtn, &QPushButton::clicked, &dlg, [this, id, historyIndex, key = field.key] {
            clipboard()->setText(m_session.historyFieldValue(id, historyIndex, key));
        });

        rowBox->addLayout(valRow);
        cardLayout->addLayout(rowBox);
    }
    if (anyRows) {
        contentLayout->addWidget(card);
    } else {
        card->deleteLater();
    }

    if (!snapshot.attachments.isEmpty()) {
        auto* attCard = new QFrame(content);
        attCard->setObjectName(QStringLiteral("fieldCard"));
        auto* attLayout = new QVBoxLayout(attCard);
        attLayout->setContentsMargins(14, 10, 14, 10);
        attLayout->setSpacing(6);
        attLayout->addWidget(label(tr("ATTACHMENTS"), attCard, QStringLiteral("sectionHeader")));
        const auto locale = QLocale::system();
        for (const auto& att : snapshot.attachments) {
            attLayout->addWidget(wrapLabel(
                tr("%1 (%2)").arg(att.key, locale.formattedDataSize(att.size)), attCard, QStringLiteral("infoText")));
        }
        contentLayout->addWidget(attCard);
    }
    contentLayout->addStretch();

    scroll->setWidget(content);
    layout->addWidget(scroll, 1);

    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    auto* closeBtn = new QPushButton(tr("Close"), &dlg);
    closeBtn->setObjectName(QStringLiteral("historySnapshotClose"));
    closeBtn->setProperty("role", QStringLiteral("subtleAction"));
    auto* restoreBtn = new QPushButton(tr("Restore this revision"), &dlg);
    restoreBtn->setObjectName(QStringLiteral("historySnapshotRestoreButton"));
    restoreBtn->setProperty("role", QStringLiteral("primaryAction"));
    restoreBtn->setEnabled(canRestoreHere);
    buttons->addWidget(closeBtn);
    buttons->addWidget(restoreBtn);
    layout->addLayout(buttons);

    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(restoreBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    connect(this, &ModernWindow::vaultLocking, &dlg, [&dlg] {
        for (auto* lbl : dlg.findChildren<QLabel*>()) {
            lbl->clear();
        }
        dlg.reject();
    });
    if (dlg.exec() == QDialog::Accepted && canRestoreHere && m_session.isUnlocked()) {
        restoreHistoryRevision(id, historyIndex);
    }
}

void ModernWindow::restoreHistoryRevision(const QUuid& id, int historyIndex)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_confirming || id.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice = QMessageBox::question(
            this,
            tr("Restore History Revision"),
            tr("Restore this entry to the selected revision? The current version will be saved in history."),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Yes);
        if (choice != QMessageBox::Yes) {
            return;
        }
    }
    QString error;
    if (!m_session.restoreHistoryItem(id, historyIndex, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups();
    updateEntries(id);
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::deleteHistoryRevision(const QUuid& id, int historyIndex)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_confirming || id.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice = QMessageBox::question(this,
                                                  tr("Delete History Revision"),
                                                  tr("Delete the selected revision from entry history?"),
                                                  QMessageBox::Yes | QMessageBox::Cancel,
                                                  QMessageBox::Cancel);
        if (choice != QMessageBox::Yes) {
            return;
        }
    }
    QString error;
    if (!m_session.deleteHistoryItem(id, historyIndex, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    updateDetail();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::clearEntryHistory(const QUuid& id)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_confirming || id.isNull()
        || !confirmDiscardDraft()) {
        return;
    }
    {
        QScopedValueRollback<bool> confirming(m_confirming, true);
        const auto choice = QMessageBox::warning(this,
                                                 tr("Clear Entry History"),
                                                 tr("Permanently remove all history revisions for this entry?"),
                                                 QMessageBox::Yes | QMessageBox::Cancel,
                                                 QMessageBox::Cancel);
        if (choice != QMessageBox::Yes) {
            return;
        }
    }
    QString error;
    if (!m_session.clearHistory(id, &error)) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    updateDetail();
    updateSaveAction();
    if (config()->get(Config::AutoSaveAfterEveryChange).toBool()) {
        scheduleAutoSave();
    }
}

void ModernWindow::bringToFront()
{
    m_minimizedToSystemTray = false;
    ensurePolished();
    setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
    show();
    raise();
    activateWindow();
}

void ModernWindow::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::ApplicationPaletteChange) {
        applyThemeStyles();
        if (m_session.isUnlocked() && !m_editor) {
            m_customIconCache.clear();
            m_resolvedIconCache.clear();
            refreshGroups();
            updateEntries(m_currentEntryId);
        }
    } else if (event->type() == QEvent::FontChange || event->type() == QEvent::ApplicationFontChange
               || event->type() == QEvent::StyleChange) {
        updateFixedButtonMetrics();
        updateSyncUi();
    } else if (event->type() == QEvent::WindowStateChange && isMinimized()) {
#ifdef KPXC_FEATURE_BROWSER
        if (!m_session.isUnlocked()) {
            cancelPendingBrowserUnlock();
        }
#endif
        if (isTrayIconEnabled() && config()->get(Config::GUI_MinimizeToTray).toBool()) {
            event->ignore();
            m_minimizedToSystemTray = true;
            hide();
        }
        if (config()->get(Config::Security_LockDatabaseMinimize).toBool() && m_session.isUnlocked()) {
            lockOrDeferForAutoType();
        }
    } else if (event->type() == QEvent::ActivationChange && isActiveWindow()) {
        handleWindowActivated();
    }
}

bool ModernWindow::eventFilter(QObject* obj, QEvent* event)
{
    if (m_quickFilterScroll && obj == m_quickFilterScroll->viewport() && event && event->type() == QEvent::Wheel) {
        auto* wheel = static_cast<QWheelEvent*>(event);
        if (auto* hbar = m_quickFilterScroll->horizontalScrollBar()) {
            const int delta = wheel->angleDelta().x() != 0 ? wheel->angleDelta().x() : wheel->angleDelta().y();
            if (delta != 0) {
                hbar->setValue(hbar->value() - delta / 2);
                return true;
            }
        }
    }
    if (m_groups && obj == m_groups->viewport() && event && event->type() == QEvent::MouseButtonPress) {
        auto* mouseEvent = static_cast<QMouseEvent*>(event);
        if (mouseEvent->button() == Qt::LeftButton) {
            auto* pressed = m_groups->itemAt(mouseEvent->pos());
            if (pressed && pressed == m_groups->currentItem()) {
                const auto kind =
                    static_cast<ModernTheme::SidebarKind>(pressed->data(0, ModernTheme::KindRole).toInt());
                if (kind != ModernTheme::SidebarKind::SectionHeader && kind != ModernTheme::SidebarKind::Action) {
                    m_rootPopCandidate = pressed;
                } else {
                    m_rootPopCandidate = nullptr;
                }
            } else {
                m_rootPopCandidate = nullptr;
            }
        } else {
            m_rootPopCandidate = nullptr;
        }
    }
    if (obj == m_search && event) {
        // Never clear the search while it has focus
        if (event->type() == QEvent::FocusOut) {
            updateClearSearchTimer();
        } else if (event->type() == QEvent::FocusIn) {
            m_clearSearchTimer.stop();
        }
    }
    if (obj == m_syncBanner && event && m_syncBannerAutoHideMs > 0) {
        if (event->type() == QEvent::Enter) {
            m_syncBannerTimer.stop();
            m_syncBanner->setProperty("autoHideActive", false);
        } else if (event->type() == QEvent::Leave && m_syncBanner->isVisible()) {
            m_syncBanner->setProperty("autoHideActive", true);
            m_syncBannerTimer.start(std::min(m_syncBannerAutoHideMs, 5000));
        }
    }
    return QMainWindow::eventFilter(obj, event);
}

void ModernWindow::resizeEvent(QResizeEvent* event)
{
    QMainWindow::resizeEvent(event);
    repositionSyncBanner();
#ifdef KPXC_FEATURE_UPDATES
    repositionUpdateBanner();
#endif
}

void ModernWindow::closeEvent(QCloseEvent* event)
{
    if (config()->get(Config::GUI_MinimizeOnClose).toBool() && !m_explicitQuit && !m_restartRequested && !isHidden()
        && !qApp->isSavingSession()) {
        event->ignore();
        hideWindow();
        return;
    }
    if (m_session.isBusy() || m_confirming || !confirmDiscardDraft() || !confirmChanges()) {
        m_explicitQuit = false;
        m_restartRequested = false;
        event->ignore();
        return;
    }

    const bool wasHidden = isHidden();
    const bool wasExplicitQuit = std::exchange(m_explicitQuit, false);
    m_pendingReload = false;
    m_pendingReloadTriggeredBySave = false;
    m_externalMutationTimer.stop();
    m_searchDebounceTimer.stop();
    m_autoSavePending = false;
    ++m_healthScanGeneration;
    m_healthScanActive = false;
    ++m_fileHashGeneration;
    cancelPendingEntryUpdates();
    m_pendingGlobalAutoType = false;
    m_relockAfterAutoType = false;
    m_lockAfterAutoType = false;
    m_pendingGlobalAutoTypeSearch.clear();
    closeQuickUnlockDialog();
    if (std::exchange(m_pendingBrowserUnlock, false) && m_frontendHost) {
        m_frontendHost->emitDatabaseUnlockFinished(false);
    }
#ifdef KPXC_FEATURE_FDOSECRETS
    if (!m_pendingFdoUnlockWidget.isNull() && m_fdoBridgeTabs) {
        auto pending = m_pendingFdoUnlockWidget;
        m_pendingFdoUnlockWidget.clear();
        m_fdoBridgeTabs->notifyBridgeUnlockFinished(false, pending);
    }
#endif
    if (m_searchHelpPopup) {
        m_searchHelpPopup->hide();
    }
    config()->set(Config::GUI_MainWindowGeometry, saveGeometry());
    if (m_splitter) {
        config()->set(Config::GUI_ModernSplitterState, m_splitter->saveState());
    }
    saveLastDatabase();
    dismissVaultDialogsOnLock();
    delete m_appSettingsDialog;
    delete m_aboutDialog;
    delete m_updateCheckDialog;
#ifdef KPXC_FEATURE_UPDATES
    if (m_startupUpdater) {
        m_startupUpdater->cancel();
    }
#endif
    autoType()->abort();
    cancelEdit(true);
    m_totpTimer.stop();
    clipboard()->clearCopiedText();
#ifdef KPXC_FEATURE_SSHAGENT
    if (auto db = m_session.legacyDatabase()) {
        sshAgent()->databaseLocked(db);
    }
    sshAgent()->removeAllIdentities();
#ifndef Q_OS_WIN
    sshAgent()->stopManagedAgent();
#endif
#endif
    syncKeeShareDatabase({});
    m_session.lock();
#ifdef KPXC_FEATURE_FDOSECRETS
    syncFdoSecretsBridge();
#endif
    if (m_trayIcon) {
        m_trayIcon->hide();
        delete m_trayIcon;
    }
    if (m_trayMenu) {
        delete m_trayMenu;
        m_trayLockAction = nullptr;
    }
    if (m_managedQuitOnLastWindowClosed) {
        m_managedQuitOnLastWindowClosed = false;
        QApplication::setQuitOnLastWindowClosed(true);
    }
    QMainWindow::closeEvent(event);
    if (m_restartRequested) {
        config()->sync();
        if (kpxcApp) {
            kpxcApp->restart();
        }
    } else if (wasHidden && wasExplicitQuit && QApplication::quitOnLastWindowClosed()) {
        QApplication::quit();
    }
}

#ifdef KPXC_FEATURE_FDOSECRETS
void ModernWindow::initFdoSecretsBridge()
{
    DatabaseTabWidget::BridgeHandlers tabHandlers;
    tabHandlers.onUnlockRequested = [this](DatabaseWidget* dbWidget, const QString& filePath) {
        handleFdoBridgeUnlockRequested(dbWidget, filePath);
    };
    m_fdoBridgeTabs = DatabaseTabWidget::createHeadlessBridge(std::move(tabHandlers), this);
    m_fdoBridgeTabs->hide();

    m_fdoSecretsPlugin = new FdoSecretsPlugin(m_fdoBridgeTabs);
    connect(m_fdoSecretsPlugin, &FdoSecretsPlugin::error, this, [this](const QString& message) {
        statusBar()->showMessage(message, 6000);
    });
    connect(m_fdoSecretsPlugin, &FdoSecretsPlugin::requestSwitchToDatabases, this, &ModernWindow::bringToFront);
    connect(m_fdoSecretsPlugin,
            &FdoSecretsPlugin::requestShowNotification,
            this,
            [this](const QString& msg, const QString& title, int msTimeoutHint) {
                if (m_trayIcon && m_trayIcon->isVisible()) {
                    m_trayIcon->showMessage(title.isEmpty() ? QStringLiteral("KeePassWM") : title,
                                            msg,
                                            QSystemTrayIcon::Information,
                                            msTimeoutHint > 0 ? msTimeoutHint : 5000);
                } else {
                    statusBar()->showMessage(title.isEmpty() ? msg : QStringLiteral("%1: %2").arg(title, msg),
                                             msTimeoutHint > 0 ? msTimeoutHint : 5000);
                }
            });
    m_fdoSecretsPlugin->updateServiceState();
}

void ModernWindow::syncFdoSecretsBridge()
{
    if (!m_fdoBridgeTabs) {
        return;
    }

    const bool unlocked = m_session.isUnlocked();
    const auto db = unlocked ? m_session.legacyDatabase() : QSharedPointer<Database>{};
    const QString effectivePath = unlocked && db && !db->filePath().isEmpty() ? db->filePath() : m_path;

    if (effectivePath.isEmpty() && !unlocked) {
        if (m_fdoBridgeWidget) {
            if (m_pendingFdoUnlockWidget == m_fdoBridgeWidget) {
                m_fdoBridgeTabs->notifyBridgeUnlockFinished(false, m_pendingFdoUnlockWidget);
                m_pendingFdoUnlockWidget.clear();
            }
            m_fdoBridgeTabs->closeDatabaseTab(m_fdoBridgeWidget);
            m_fdoBridgeWidget.clear();
        }
        m_fdoBridgePath.clear();
        return;
    }

    const bool pathChanged =
        m_fdoBridgeWidget && !m_fdoBridgePath.isEmpty() && !effectivePath.isEmpty() && m_fdoBridgePath != effectivePath;
    if (pathChanged) {
        if (m_pendingFdoUnlockWidget == m_fdoBridgeWidget) {
            m_fdoBridgeTabs->notifyBridgeUnlockFinished(false, m_pendingFdoUnlockWidget);
            m_pendingFdoUnlockWidget.clear();
        }
        m_fdoBridgeTabs->closeDatabaseTab(m_fdoBridgeWidget);
        m_fdoBridgeWidget.clear();
    }

    if (!m_fdoBridgeWidget) {
        DatabaseWidget::BridgeHandlers handlers;
        handlers.onLock = [this]() -> bool {
            if (!m_session.isUnlocked()) {
                return true;
            }
            lock();
            return !m_session.isUnlocked();
        };
        handlers.onOpenSettings = [this]() {
            bringToFront();
            openDatabaseSettings(0, 0);
        };
        handlers.onSave = [this]() -> bool {
            if (!m_session.isUnlocked()) {
                return true;
            }
            QString error;
            if (!m_session.save(&error)) {
                statusBar()->showMessage(error, 5000);
                return false;
            }
            updateSaveAction();
            return true;
        };
        m_fdoBridgeWidget = DatabaseWidget::createHeadlessBridge(effectivePath, std::move(handlers), m_fdoBridgeTabs);
        m_fdoBridgeTabs->addDatabaseTab(m_fdoBridgeWidget, false);
    }
    m_fdoBridgePath = effectivePath;

    if (unlocked && db) {
        if (!m_pendingFdoUnlockWidget.isNull()) {
            auto pending = m_pendingFdoUnlockWidget;
            m_pendingFdoUnlockWidget.clear();
            m_fdoBridgeTabs->notifyBridgeUnlockFinished(true, pending);
        }
        m_fdoBridgeWidget->syncBridgeState(db, true, effectivePath);
    } else {
        m_fdoBridgeWidget->syncBridgeState({}, false, effectivePath);
    }
}

void ModernWindow::handleFdoBridgeUnlockRequested(DatabaseWidget* dbWidget, const QString& filePath)
{
    if (!m_fdoBridgeTabs) {
        return;
    }
    if (m_session.isUnlocked()) {
        syncFdoSecretsBridge();
        m_fdoBridgeTabs->notifyBridgeUnlockFinished(true, dbWidget);
        return;
    }
    m_pendingFdoUnlockWidget = dbWidget;
    if (!filePath.isEmpty() && m_path != filePath) {
        openDatabase(filePath);
    }
    bringToFront();
    if (m_password) {
        m_password->setFocus();
    }
}
#endif

bool ModernWindow::saveBackup()
{
    if (!m_session.isUnlocked() || m_session.isBusy()) {
        return false;
    }

    QString defaultPath = m_path;
    if (!QFileInfo::exists(defaultPath)) {
        const QString defaultFileName = config()->get(Config::DefaultDatabaseFileName).toString();
        defaultPath = QDir::toNativeSeparators(
            FileDialog::getLastDir(QStringLiteral("db")) + QLatin1Char('/')
            + (defaultFileName.isEmpty() ? tr("Passwords").append(QStringLiteral(".kdbx")) : defaultFileName));
    }

    auto path = fileDialog()->getSaveFileName(this,
                                              tr("Save Database Backup"),
                                              FileDialog::getLastDir(QStringLiteral("backup"), defaultPath),
                                              tr("KeePass 2 Database").append(QStringLiteral(" (*.kdbx)")));
    if (path.isEmpty()) {
        return false;
    }
    if (!path.endsWith(QLatin1String(".kdbx"), Qt::CaseInsensitive)) {
        path += QLatin1String(".kdbx");
    }

    QString error;
    if (!m_session.saveBackup(path, &error)) {
        statusBar()->showMessage(tr("Failed to save backup database: %1").arg(error), 5000);
        return false;
    }
    FileDialog::saveLastDir(QStringLiteral("backup"), path, true);
    updateSaveAction();
    statusBar()->showMessage(tr("Backup saved to %1.").arg(QFileInfo(path).fileName()), 4000);
    return true;
}

#ifdef KPXC_FEATURE_UPDATES
void ModernWindow::checkForUpdates()
{
    if (m_updateCheckDialog) {
        m_updateCheckDialog->showNormal();
        m_updateCheckDialog->raise();
        m_updateCheckDialog->activateWindow();
        return;
    }
    const bool autoFetch = !qEnvironmentVariableIsSet("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK");
    auto* dlg = new ModernUpdateDialog(this, autoFetch);
    dlg->setAttribute(Qt::WA_DeleteOnClose, true);
    // Queue restart so ModernUpdateDialog::accept() finishes before closeEvent() deletes m_updateCheckDialog.
    connect(
        dlg,
        &ModernUpdateDialog::restartRequested,
        this,
        [this](const QString&) {
            m_restartRequested = true;
            close();
        },
        Qt::QueuedConnection);
    m_updateCheckDialog = dlg;
    dlg->show();
}

void ModernWindow::maybeRunStartupUpdateCheck()
{
    if (qEnvironmentVariableIsSet("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK")
        || QGuiApplication::platformName() == QLatin1String("offscreen")) {
        return;
    }
    const bool enabled = config()->get(Config::GUI_ModernUpdateAutoCheck).toBool();
    const qint64 lastCheckMs = config()->get(Config::GUI_ModernUpdateLastCheckUtc).toLongLong();
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    if (!ModernReleaseUpdateHelper::shouldRunAutoCheck(enabled, lastCheckMs, nowMs)) {
        return;
    }
    if (!m_startupUpdater) {
        m_startupUpdater = new ModernAppUpdater(this);
        connect(m_startupUpdater,
                &ModernAppUpdater::releasesFetched,
                this,
                [this](const ModernReleaseUpdateHelper::ReleaseCatalog& catalog, bool) {
                    config()->set(Config::GUI_ModernUpdateLastCheckUtc, QDateTime::currentMSecsSinceEpoch());
                    config()->sync();
                    const QString dismissed = config()->get(Config::GUI_ModernUpdateDismissedTag).toString();
                    if (ModernReleaseUpdateHelper::shouldShowUpdateBanner(catalog, dismissed)
                        && catalog.latestStable.has_value()) {
                        const auto& rel = *catalog.latestStable;
                        showUpdateBanner(rel.tagName,
                                         rel.versionName,
                                         rel.bodyPlainSummary.isEmpty()
                                             ? tr("A signed stable AppImage update is available.")
                                             : rel.bodyPlainSummary);
                    }
                });
    }
    m_startupUpdater->fetchReleases(true);
}

void ModernWindow::showUpdateBanner(const QString& tagName, const QString& versionLabel, const QString& detail)
{
    if (!m_updateBanner) {
        return;
    }
    m_pendingUpdateBannerTag = tagName;
    m_updateBannerTitle->setText(tr("Update %1 available").arg(versionLabel));
    m_updateBannerDetail->setText(detail);
    m_updateBanner->setVisible(true);
    repositionUpdateBanner();
}

void ModernWindow::hideUpdateBanner()
{
    if (m_updateBanner) {
        m_updateBanner->setVisible(false);
    }
}

void ModernWindow::repositionUpdateBanner()
{
    if (!m_updateBanner || !m_body || !m_updateBanner->isVisible()) {
        return;
    }

    constexpr int Margin = 16;
    const int availW = std::max(240, m_body->width() - Margin * 2);
    const int maxW = std::min(availW, 540);

    m_updateBanner->ensurePolished();
    m_updateBanner->setMaximumWidth(maxW);
    if (auto* bl = m_updateBanner->layout()) {
        bl->activate();
    }

    const QSize hint = m_updateBanner->sizeHint();
    const int targetW = std::min(maxW, std::max(280, hint.width()));
    const int targetH = m_updateBanner->hasHeightForWidth()
                            ? std::max(hint.height(), m_updateBanner->heightForWidth(targetW))
                            : hint.height();
    m_updateBanner->resize(targetW, targetH);

    const int bottomOffset = (m_syncBanner && m_syncBanner->isVisible()) ? (m_syncBanner->height() + 24) : 14;
    const int x = std::max(Margin, m_body->width() - targetW - Margin);
    const int y = std::max(Margin, m_body->height() - targetH - bottomOffset);
    m_updateBanner->move(x, y);
    m_updateBanner->raise();
}
#endif

void ModernWindow::setAlwaysOnTop(bool alwaysOnTop)
{
    if (config()->get(Config::GUI_AlwaysOnTop).toBool() != alwaysOnTop) {
        config()->set(Config::GUI_AlwaysOnTop, alwaysOnTop);
        config()->sync();
    }
    const bool wasVisible = isVisible();
    setWindowFlag(Qt::WindowStaysOnTopHint, alwaysOnTop);
    if (wasVisible) {
        show();
    }
    if (m_alwaysOnTopAction) {
        const QSignalBlocker blocker(m_alwaysOnTopAction);
        m_alwaysOnTopAction->setChecked(alwaysOnTop);
    }
}

void ModernWindow::setAllowScreenCapture(bool allow)
{
    m_allowScreenCapture = allow;
    for (auto* window : qApp->topLevelWindows()) {
        if (window && window->isVisible()) {
            osUtils->setPreventScreenCapture(window, !m_allowScreenCapture);
        }
    }
    if (m_allowScreenCaptureAction) {
        const QSignalBlocker blocker(m_allowScreenCaptureAction);
        m_allowScreenCaptureAction->setChecked(m_allowScreenCapture);
    }
}

void ModernWindow::setCompactMode(bool compact)
{
    if (config()->get(Config::GUI_CompactMode).toBool() != compact) {
        config()->set(Config::GUI_CompactMode, compact);
        config()->sync();
    }
    if (m_entryListDelegate) {
        m_entryListDelegate->setCompactMode(compact);
    }
    if (m_entries) {
        m_entries->setSpacing(compact ? 1 : 2);
        if (m_session.isUnlocked() && m_entries->count() > 0) {
            if (const auto snap = m_session.snapshot()) {
                const QDateTime nowUtc = Clock::currentDateTimeUtc();
                const QSignalBlocker entryBlocker(m_entries);
                m_entries->setUpdatesEnabled(false);
                const auto restoreUpdates = qScopeGuard([this] { m_entries->setUpdatesEnabled(true); });
                for (int i = 0; i < m_entries->count(); ++i) {
                    auto* item = m_entries->item(i);
                    if (!item) {
                        continue;
                    }
                    const auto entryId = item->data(Qt::UserRole).toUuid();
                    const int recIdx = snap->recordIndexById.value(entryId, -1);
                    if (recIdx >= 0 && recIdx < snap->records.size()) {
                        const auto& rec = snap->records.at(recIdx);
                        const bool expired = rec.hasExpiry ? (rec.expiryTimeUtc < nowUtc) : rec.item.expired;
                        item->setData(ModernTheme::IconPixmapRole,
                                      resolveEntryListIcon(rec.item.iconNumber, rec.item.iconUuid, expired));
                    }
                }
            }
        }
        if (m_entryListDelegate && m_entries->count() > 0 && m_entries->model()) {
            emit m_entryListDelegate->sizeHintChanged(m_entries->model()->index(0, 0));
        }
        m_entries->doItemsLayout();
        m_entries->viewport()->update();
    }
    if (m_compactModeAction) {
        const QSignalBlocker blocker(m_compactModeAction);
        m_compactModeAction->setChecked(compact);
    }
}

void ModernWindow::updateClipboardCountdown(int percentage, const QString& message)
{
    if (!m_clipboardCountdownWidget) {
        return;
    }
    if (percentage < 0) {
        m_clipboardCountdownWidget->setVisible(false);
        if (m_clipboardCountdownLabel) {
            m_clipboardCountdownLabel->clear();
        }
        return;
    }
    if (m_clipboardCountdownLabel) {
        m_clipboardCountdownLabel->setText(message);
    }
    if (m_clipboardCountdownBar) {
        m_clipboardCountdownBar->setValue(std::clamp(percentage, 0, 100));
    }
    m_clipboardCountdownWidget->setVisible(true);
}

void ModernWindow::copyEntryPasswordTotp(const QUuid& id)
{
    if (!m_session.isUnlocked() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto* entry = m_session.legacyEntry(id);
    if (!entry || !entry->hasValidTotp()) {
        return;
    }
    const auto combined = entry->resolveMultiplePlaceholders(entry->password()) + entry->totp();
    copySecretToClipboard(combined, tr("Password + TOTP copied to clipboard."));
}

void ModernWindow::cloneEntryInteractive(const QUuid& id)
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || id.isNull()) {
        return;
    }
    const auto* entry = m_session.legacyEntry(id);
    if (!entry || entry->isRecycled()) {
        return;
    }
    const QString entryTitle = entry->title().isEmpty() ? tr("Untitled Entry") : entry->title();

    QDialog dlg(this);
    dlg.setObjectName(QStringLiteral("cloneEntryDialog"));
    dlg.setWindowTitle(tr("Clone Entry"));
    dlg.setModal(true);
    dlg.setStyleSheet(m_lastAppliedStylesheet);

    auto* layout = new QVBoxLayout(&dlg);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);

    auto* subtitle = new QLabel(tr("Choose options for cloning \"%1\":").arg(entryTitle), &dlg);
    subtitle->setObjectName(QStringLiteral("cloneDialogSubtitle"));
    subtitle->setTextFormat(Qt::PlainText);
    subtitle->setWordWrap(true);
    layout->addWidget(subtitle);

    auto* renameCheck = new QCheckBox(tr("Append \"- Clone\" to title"), &dlg);
    renameCheck->setObjectName(QStringLiteral("cloneRenameTitleCheck"));
    renameCheck->setChecked(true);
    layout->addWidget(renameCheck);

    auto* refCheck = new QCheckBox(tr("Reference username and password from original entry"), &dlg);
    refCheck->setObjectName(QStringLiteral("cloneRefCredentialsCheck"));
    refCheck->setChecked(false);
    layout->addWidget(refCheck);

    auto* historyCheck = new QCheckBox(tr("Include entry history"), &dlg);
    historyCheck->setObjectName(QStringLiteral("cloneIncludeHistoryCheck"));
    historyCheck->setChecked(false);
    layout->addWidget(historyCheck);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(this, &ModernWindow::vaultLocking, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted || !m_session.isUnlocked()) {
        return;
    }

    VaultSession::CloneOptions options;
    options.renameTitle = renameCheck->isChecked();
    options.referenceCredentials = refCheck->isChecked();
    options.includeHistory = historyCheck->isChecked();

    QString error;
    const auto clonedId = m_session.cloneEntry(id, options, &error);
    if (clonedId.isNull()) {
        statusBar()->showMessage(error, 5000);
        return;
    }
    refreshGroups(m_currentGroupId);
    updateEntries(clonedId);
    updateSaveAction();
    statusBar()->showMessage(tr("Cloned entry."), 3000);
}

bool ModernWindow::canReorderInCurrentView() const
{
    if (!m_session.isUnlocked() || !m_session.canEdit() || m_session.isBusy() || m_editor
        || m_activeSmartFilter != VaultSession::SmartFilter::None || !m_activeTag.isEmpty()
        || !m_activeTemplateId.isEmpty() || m_currentGroupId.isNull() || !m_search
        || !m_search->text().trimmed().isEmpty() || m_quickFilter != QuickFilterKind::All) {
        return false;
    }
    const auto db = m_session.legacyDatabase();
    const auto* grp = m_session.legacyGroup(m_currentGroupId);
    return db && grp && grp != db->metadata()->recycleBin() && !grp->isRecycled();
}

void ModernWindow::moveEntryOrder(const QUuid& id, bool moveUp)
{
    if (!canReorderInCurrentView() || id.isNull()) {
        return;
    }
    QString error;
    if (!m_session.moveEntryOrder(id, moveUp, &error)) {
        if (!error.isEmpty()) {
            statusBar()->showMessage(error, 5000);
        }
        return;
    }
    if (m_sortCombo) {
        const int idx = m_sortCombo->findData(static_cast<int>(VaultSession::SortOrder::GroupOrder));
        if (idx >= 0) {
            // Not picked by the user, so it is not saved as the preferred order
            const QSignalBlocker blocker(m_sortCombo);
            m_sortCombo->setCurrentIndex(idx);
        }
    }
    updateEntries(id);
    updateSaveAction();
}

void ModernWindow::populateTagsMenu(QMenu* menu, const QList<QUuid>& entryIds)
{
    if (!menu || entryIds.isEmpty() || !m_session.isUnlocked()) {
        return;
    }

    auto allTags = m_session.tags();
    allTags.erase(std::remove_if(allTags.begin(),
                                 allTags.end(),
                                 [](const QString& tag) {
                                     return tag.compare(VaultSession::favoriteTagName(), Qt::CaseInsensitive) == 0;
                                 }),
                  allTags.end());
    std::sort(allTags.begin(), allTags.end(), [](const QString& a, const QString& b) {
        return QString::compare(a, b, Qt::CaseInsensitive) < 0;
    });

    for (const auto& tag : allTags) {
        bool allHave = true;
        bool anyEligible = false;
        for (const auto& id : entryIds) {
            const auto* raw = m_session.legacyEntry(id);
            if (!raw || raw->isRecycled()) {
                continue;
            }
            anyEligible = true;
            if (!raw->tagList().contains(tag)) {
                allHave = false;
                break;
            }
        }
        auto* tagAction = menu->addAction(ModernTheme::plainActionText(tag));
        tagAction->setObjectName(QStringLiteral("actionTag_%1").arg(tag));
        tagAction->setCheckable(true);
        tagAction->setChecked(anyEligible && allHave);
        connect(tagAction, &QAction::toggled, this, [this, entryIds, tag](bool checked) {
            applyTagToEntries(entryIds, tag, checked);
        });
    }

    if (!allTags.isEmpty()) {
        menu->addSeparator();
    }
    auto* newTagAction = menu->addAction(icons()->icon(QStringLiteral("tag")), tr("New Tag…"));
    newTagAction->setObjectName(QStringLiteral("actionEntryNewTag"));
    connect(newTagAction, &QAction::triggered, this, [this, entryIds] {
        bool ok = false;
        const auto tag =
            QInputDialog::getText(this, tr("New Tag"), tr("Tag name:"), QLineEdit::Normal, {}, &ok).trimmed();
        if (ok && !tag.isEmpty()) {
            applyTagToEntries(entryIds, tag, true);
        }
    });
}

void ModernWindow::applyTagToEntries(const QList<QUuid>& entryIds, const QString& tag, bool enabled)
{
    QString error;
    if (!m_session.setTagForEntries(entryIds, tag, enabled, &error)) {
        if (!error.isEmpty()) {
            statusBar()->showMessage(error, 5000);
        }
        return;
    }
    refreshGroups(m_currentGroupId);
    updateEntries(m_currentEntryId);
    updateDetail();
    updateSaveAction();
    statusBar()->showMessage(enabled ? tr("Added tag \"%1\".").arg(tag) : tr("Removed tag \"%1\".").arg(tag), 3000);
}
