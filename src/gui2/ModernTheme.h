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

#ifndef KEEPASSXC_MODERNTHEME_H
#define KEEPASSXC_MODERNTHEME_H

#include "core/VaultSession.h"

#include <QColor>
#include <QPalette>
#include <QStringList>
#include <QStyledItemDelegate>

class QCalendarWidget;
class QDateTimeEdit;
class QFont;
class QIcon;
class QMenu;
class QPushButton;
class QWidget;
class QWidgetAction;

struct ModernColors
{
    bool dark = false;
    QColor windowBg;
    QColor paneBg;
    QColor cardBg;
    QColor cardBorder;
    QColor divider;
    QColor pillBg;
    QColor hoverBg;
    QColor primaryText;
    QColor labelText;
    QColor infoText;
    QColor linkText;
    QColor accent;
    QColor accentText;
    QColor strengthBad;
    QColor strengthWeak;
    QColor strengthGood;
    QColor strengthExcellent;
    QColor dangerText;
    QColor dangerBg;
};

namespace ModernTheme
{
    enum SidebarRole
    {
        KindRole = Qt::UserRole + 10,
        CountRole,
        SmartFilterRole,
        TagNameRole,
        RecycledRole,
        TemplateIdRole,
        CollapsibleRole,
        ExpandedRole,
        FolderSectionItemRole,
        DangerCountRole,
        WarnCountRole,
        ActionIdRole
    };

    enum class SidebarKind
    {
        SectionHeader,
        SmartFilter,
        Template,
        Group,
        Tag,
        Action
    };

    enum EntryListRole
    {
        TitleRole = Qt::UserRole + 10,
        SubtitleRole,
        HasTotpRole,
        ExpiredRole,
        IconPixmapRole,
        IsFavoriteRole
    };

    inline constexpr int RadiusContainer = 10;
    inline constexpr int RadiusSubContainer = 8;
    inline constexpr int RadiusControl = 6;
    inline constexpr int RadiusItem = 5;
    inline constexpr int RadiusTrack = 3;

    ModernColors colors(const QPalette& palette);
    QString strengthQualityName(VaultSession::PasswordStrength::Quality quality);
    QColor strengthColor(const ModernColors& c, VaultSession::PasswordStrength::Quality quality);
    QString strengthPillStylesheet(const ModernColors& c, VaultSession::PasswordStrength::Quality quality);
    QString strengthProgressBarStylesheet(const ModernColors& c, VaultSession::PasswordStrength::Quality quality);
    QString buildStylesheet(const ModernColors& c);
    // QToolTip auto-detects rich text. Wrap vault/file-derived strings with this so markup is shown literally.
    QString plainToolTip(const QString& text);
    // Menus and buttons use "&" to mark a shortcut key and hide it. Pass vault/file-derived names through this so
    // they are shown as they are. Labels, window titles and item views show "&" already.
    QString plainActionText(QString text);
    // Compute the button width needed to fit the widest label in candidateLabels without clipping.
    int computeButtonWidthForLabels(QPushButton* button,
                                    const QStringList& candidateLabels,
                                    const QFont* overrideFont = nullptr,
                                    int extraPadding = 0);
    // Lock a dynamic-text button's width so changing its text never shifts neighboring widgets.
    void lockButtonWidthForLabels(QPushButton* button,
                                  const QStringList& candidateLabels,
                                  bool fixed = true,
                                  const QFont* overrideFont = nullptr,
                                  int extraPadding = 0);
    // Configure a QMenu (and its existing submenus) for clean rounded corners and non-overlapping submenu gaps.
    void configureMenu(QMenu* menu);
    // Attach a QMenu to a QPushButton with a crisp 4px popup gap and window/screen clamping.
    void attachButtonMenu(QPushButton* button, QMenu* menu, QWidget* anchor = nullptr, bool rightAlign = false);
    // Add a non-interactive section header widget to a QMenu without relying on disabled QAction styling.
    QWidgetAction* addMenuSectionHeader(QMenu* menu, const QString& title, const QString& objectName = {});
    // Render a crisp 2x HiDPI color-coded cloud status icon for the compact top-bar Sync button.
    QIcon syncStatusIcon(const QString& syncState, const ModernColors& c);
    // Apply cohesive Light/Dark ModernTheme QSS, palette, and weekday/header QTextCharFormat to a QCalendarWidget.
    void styleCalendarWidget(QCalendarWidget* calendar, const ModernColors& c);
    // Configure a calendar-popup QDateEdit / QDateTimeEdit so its popup stays styled across theme switches.
    void configureDateEditCalendar(QDateTimeEdit* dateEdit);
} // namespace ModernTheme

class SidebarDelegate : public QStyledItemDelegate
{
    Q_OBJECT

public:
    explicit SidebarDelegate(QObject* parent = nullptr);
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
};

class EntryListDelegate : public QStyledItemDelegate
{
    Q_OBJECT

public:
    explicit EntryListDelegate(QObject* parent = nullptr);
    void setCompactMode(bool compact);
    bool compactMode() const;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;

private:
    bool m_compact = false;
};

#endif // KEEPASSXC_MODERNTHEME_H
