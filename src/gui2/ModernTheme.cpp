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

#include "ModernTheme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QCalendarWidget>
#include <QDateTimeEdit>
#include <QEvent>
#include <QFontMetrics>
#include <QGuiApplication>
#include <QIcon>
#include <QLabel>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QScopedValueRollback>
#include <QScreen>
#include <QStyle>
#include <QStyleOptionButton>
#include <QTextCharFormat>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>
#include <QWidgetAction>

#include <algorithm>
#include <cmath>

static void ensureModernResources()
{
    Q_INIT_RESOURCE(modern);
}

namespace
{
    QColor blend(const QColor& a, const QColor& b, qreal weightA)
    {
        const qreal t = std::clamp(weightA, 0.0, 1.0);
        return QColor::fromRgbF(a.redF() * t + b.redF() * (1.0 - t),
                                a.greenF() * t + b.greenF() * (1.0 - t),
                                a.blueF() * t + b.blueF() * (1.0 - t),
                                a.alphaF() * t + b.alphaF() * (1.0 - t));
    }

    QString rgbaCss(const QColor& color, qreal alpha)
    {
        return QStringLiteral("rgba(%1, %2, %3, %4)")
            .arg(color.red())
            .arg(color.green())
            .arg(color.blue())
            .arg(QString::number(std::clamp(alpha, 0.0, 1.0), 'f', 3));
    }

    class ButtonMenuPositioner final : public QObject
    {
    public:
        ButtonMenuPositioner(QMenu* menu, QWidget* anchor, bool rightAlign)
            : QObject(menu)
            , m_menu(menu)
            , m_anchor(anchor)
            , m_rightAlign(rightAlign)
        {
            setObjectName(QStringLiteral("modernButtonMenuPositioner"));
        }

        void updateTarget(QWidget* anchor, bool rightAlign)
        {
            m_anchor = anchor;
            m_rightAlign = rightAlign;
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_menu && event && (event->type() == QEvent::Move || event->type() == QEvent::Show)) {
                reposition();
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        void reposition()
        {
            if (!m_menu || !m_anchor || !m_anchor->isVisible() || m_adjusting) {
                return;
            }
            constexpr int popupGapPx = 4;
            constexpr int windowEdgeInsetPx = 8;

            const QPoint anchorTopLeft = m_anchor->mapToGlobal(QPoint(0, 0));
            const QPoint anchorBottomLeft = m_anchor->mapToGlobal(QPoint(0, m_anchor->height()));
            const QSize menuSize = m_menu->sizeHint().isValid() ? m_menu->sizeHint() : m_menu->size();

            int targetX = m_rightAlign ? (anchorTopLeft.x() + m_anchor->width() - menuSize.width()) : anchorTopLeft.x();
            int targetY = (m_menu->pos().y() < anchorTopLeft.y()) ? (anchorTopLeft.y() - menuSize.height() - popupGapPx)
                                                                  : (anchorBottomLeft.y() + popupGapPx);

            if (QWidget* topWin = m_anchor->window(); topWin && topWin->isVisible()) {
                const QRect winRect(topWin->mapToGlobal(QPoint(0, 0)), topWin->size());
                const int minWinX = winRect.left() + windowEdgeInsetPx;
                const int maxWinX = winRect.right() + 1 - windowEdgeInsetPx - menuSize.width();
                if (maxWinX >= minWinX) {
                    targetX = std::clamp(targetX, minWinX, maxWinX);
                }
            }

            QScreen* scr = QGuiApplication::screenAt(anchorBottomLeft);
            if (!scr && m_anchor->window()) {
                scr = m_anchor->window()->screen();
            }
            if (scr) {
                const QRect avail = scr->availableGeometry();
                if (targetY + menuSize.height() > avail.bottom() + 1
                    && anchorTopLeft.y() - menuSize.height() - popupGapPx >= avail.top()) {
                    targetY = anchorTopLeft.y() - menuSize.height() - popupGapPx;
                }
                targetX =
                    std::clamp(targetX, avail.left(), std::max(avail.left(), avail.right() + 1 - menuSize.width()));
                targetY =
                    std::clamp(targetY, avail.top(), std::max(avail.top(), avail.bottom() + 1 - menuSize.height()));
            }

            const QPoint targetPos(targetX, targetY);
            if (m_menu->pos() != targetPos) {
                QScopedValueRollback<bool> guard(m_adjusting, true);
                m_menu->move(targetPos);
            }
        }

        QPointer<QMenu> m_menu;
        QPointer<QWidget> m_anchor;
        bool m_rightAlign = false;
        bool m_adjusting = false;
    };

    class SubMenuPositioner final : public QObject
    {
    public:
        SubMenuPositioner(QMenu* subMenu, QMenu* parentMenu)
            : QObject(subMenu)
            , m_subMenu(subMenu)
            , m_parentMenu(parentMenu)
        {
            setObjectName(QStringLiteral("modernSubMenuPositioner"));
        }

        void updateParentMenu(QMenu* parentMenu)
        {
            m_parentMenu = parentMenu;
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_subMenu && event
                && (event->type() == QEvent::Move || event->type() == QEvent::Resize
                    || event->type() == QEvent::Show)) {
                reposition();
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        void reposition()
        {
            if (!m_subMenu || !m_parentMenu || !m_parentMenu->isVisible() || m_adjusting) {
                return;
            }
            constexpr int submenuGapPx = 4;

            const QRect parentGeo = m_parentMenu->geometry();
            const QSize subSize =
                (m_subMenu->width() > 0 && m_subMenu->height() > 0) ? m_subMenu->size() : m_subMenu->sizeHint();
            if (!parentGeo.isValid() || !subSize.isValid() || subSize.width() <= 0) {
                return;
            }

            const int rightX = parentGeo.right() + 1 + submenuGapPx;
            const int leftX = parentGeo.left() - submenuGapPx - subSize.width();

            QScreen* scr = QGuiApplication::screenAt(parentGeo.center());
            if (!scr && m_parentMenu->window()) {
                scr = m_parentMenu->window()->screen();
            }
            const QRect avail = scr ? scr->availableGeometry() : QRect();

            QWidget* ownerWidget = m_parentMenu;
            while (auto* ownerMenu = qobject_cast<QMenu*>(ownerWidget)) {
                ownerWidget = ownerMenu->parentWidget();
            }
            QRect winRect;
            if (QWidget* topWin = ownerWidget ? ownerWidget->window() : nullptr; topWin && topWin->isVisible()) {
                winRect = QRect(topWin->mapToGlobal(QPoint(0, 0)), topWin->size());
            }

            const auto fitsIn = [&](int x, const QRect& bounds) {
                return !bounds.isValid() || (x >= bounds.left() && x + subSize.width() <= bounds.right() + 1);
            };

            const bool rtl = m_parentMenu->isRightToLeft();
            const int preferredX = rtl ? leftX : rightX;
            const int alternateX = rtl ? rightX : leftX;

            int targetX = preferredX;
            if (!fitsIn(preferredX, avail)) {
                if (fitsIn(alternateX, avail)) {
                    targetX = alternateX;
                } else if (avail.isValid()) {
                    const int rightRoom = avail.right() + 1 - rightX;
                    const int leftRoom = (parentGeo.left() - submenuGapPx) - avail.left();
                    targetX = (rightRoom >= leftRoom) ? rightX : leftX;
                }
            } else if (winRect.isValid() && !fitsIn(preferredX, winRect) && fitsIn(alternateX, winRect)
                       && fitsIn(alternateX, avail)) {
                // Keep submenus of edge-aligned menus (e.g., Menu -> Theme) inside the window so Wayland
                // compositors do not slide an overflowing submenu back on top of its parent menu.
                targetX = alternateX;
            }

            const QPoint targetPos(targetX, m_subMenu->pos().y());
            if (m_subMenu->pos() != targetPos) {
                QScopedValueRollback<bool> guard(m_adjusting, true);
                m_subMenu->move(targetPos);
            }
        }

        QPointer<QMenu> m_subMenu;
        QPointer<QMenu> m_parentMenu;
        bool m_adjusting = false;
    };

    // Popup-scoped QSS template applied directly to QCalendarWidget instances created by
    // QDateEdit::setCalendarPopup(true). Calendar popups live in top-level Qt::Popup windows that
    // do not inherit all ModernWindow rules reliably across Qt styles/themes.
    // Placeholders: %1 surface, %2 border, %3 subtle border, %4 primary text, %5 hover bg,
    // %6 pressed bg, %7 input bg, %8 accent bg, %9 text on accent, %10 muted label text,
    // %11 theme-matched down-chevron SVG, %12 theme-matched up-chevron SVG.
    constexpr const char* CalendarQssTemplate = R"(
            QCalendarWidget {
                background-color: %1;
                border: 1px solid %2;
                border-radius: 0px;
            }
            QCalendarWidget QWidget#qt_calendar_navigationbar {
                background-color: %1;
                border-bottom: 1px solid %3;
                border-radius: 0px;
                padding: 4px 6px;
            }
            QCalendarWidget QToolButton {
                color: %4;
                background-color: transparent;
                border: 1px solid transparent;
                border-radius: 6px;
                padding: 4px 8px;
                font-weight: 600;
            }
            QCalendarWidget QToolButton#qt_calendar_monthbutton {
                padding-right: 20px;
            }
            QCalendarWidget QToolButton#qt_calendar_monthbutton::menu-indicator {
                image: url(%11);
                subcontrol-origin: padding;
                subcontrol-position: right center;
                width: 10px;
                height: 10px;
                right: 5px;
            }
            QCalendarWidget QToolButton#qt_calendar_prevmonth,
            QCalendarWidget QToolButton#qt_calendar_nextmonth {
                padding: 4px;
                min-width: 24px;
                min-height: 24px;
            }
            QCalendarWidget QToolButton:hover {
                background-color: %5;
                border: 1px solid %2;
            }
            QCalendarWidget QToolButton:pressed,
            QCalendarWidget QToolButton:open {
                background-color: %6;
                border: 1px solid %2;
            }
            QCalendarWidget QSpinBox {
                background-color: %7;
                color: %4;
                border: 1px solid %2;
                border-radius: 6px;
                padding: 2px 22px 2px 6px;
                selection-background-color: %8;
                selection-color: %9;
            }
            QCalendarWidget QSpinBox::up-button {
                subcontrol-origin: border;
                subcontrol-position: top right;
                width: 18px;
                border: none;
                border-left: 1px solid %3;
                border-top-right-radius: 5px;
                background: transparent;
            }
            QCalendarWidget QSpinBox::down-button {
                subcontrol-origin: border;
                subcontrol-position: bottom right;
                width: 18px;
                border: none;
                border-left: 1px solid %3;
                border-bottom-right-radius: 5px;
                background: transparent;
            }
            QCalendarWidget QSpinBox::up-button:hover,
            QCalendarWidget QSpinBox::down-button:hover {
                background-color: %5;
            }
            QCalendarWidget QSpinBox::up-arrow {
                image: url(%12);
                width: 9px;
                height: 9px;
            }
            QCalendarWidget QSpinBox::down-arrow {
                image: url(%11);
                width: 9px;
                height: 9px;
            }
            QCalendarWidget QMenu {
                background-color: %1;
                color: %4;
                border: 1px solid %2;
                border-radius: 8px;
                padding: 4px;
            }
            QCalendarWidget QMenu::item {
                padding: 5px 14px;
                border-radius: 5px;
                background: transparent;
            }
            QCalendarWidget QMenu::item:selected {
                background-color: %5;
                color: %4;
            }
            QCalendarWidget QAbstractItemView#qt_calendar_calendarview:enabled {
                background-color: %7;
                alternate-background-color: %1;
                color: %4;
                selection-background-color: %8;
                selection-color: %9;
                outline: 0;
                border: none;
                gridline-color: transparent;
            }
            QCalendarWidget QAbstractItemView#qt_calendar_calendarview:disabled {
                color: %10;
            }
        )";

    QString buildCalendarStylesheet(const ModernColors& c)
    {
        ensureModernResources();
        // Resolve Light/Dark SVG chevrons for the month dropdown menu and year spinbox arrows.
        const QString chevronDown = c.dark ? QStringLiteral(":/modern/icons/chevron-down-dark.svg")
                                           : QStringLiteral(":/modern/icons/chevron-down-light.svg");
        const QString chevronUp = c.dark ? QStringLiteral(":/modern/icons/chevron-up-dark.svg")
                                         : QStringLiteral(":/modern/icons/chevron-up-light.svg");

        return QString::fromLatin1(CalendarQssTemplate)
            .arg(c.cardBg.name(),
                 c.cardBorder.name(),
                 c.divider.name(),
                 c.primaryText.name(),
                 c.hoverBg.name(),
                 c.pillBg.name(),
                 c.paneBg.name(),
                 c.accent.name(),
                 c.accentText.name(),
                 c.infoText.name(),
                 chevronDown,
                 chevronUp);
    }

    class CalendarThemeWatcher final : public QObject
    {
    public:
        explicit CalendarThemeWatcher(QDateTimeEdit* edit)
            : QObject(edit)
            , m_edit(edit)
        {
            setObjectName(QStringLiteral("modernCalendarThemeWatcher"));
            if (edit) {
                edit->installEventFilter(this);
                attachCalendar();
            }
        }

        void refresh()
        {
            m_refreshScheduled = false;
            if (!m_edit || m_refreshing) {
                return;
            }
            QScopedValueRollback<bool> guard(m_refreshing, true);
            attachCalendar();
            if (m_calendar) {
                ModernTheme::styleCalendarWidget(m_calendar, ModernTheme::colors(QApplication::palette()));
            }
        }

        void scheduleRefresh()
        {
            if (m_refreshScheduled || !m_edit) {
                return;
            }
            m_refreshScheduled = true;
            QTimer::singleShot(0, this, &CalendarThemeWatcher::refresh);
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (!event || m_refreshing) {
                return QObject::eventFilter(watched, event);
            }
            const auto type = event->type();
            if (watched == m_edit
                && (type == QEvent::PaletteChange || type == QEvent::ApplicationPaletteChange
                    || type == QEvent::StyleChange)) {
                scheduleRefresh();
            } else if (watched == m_calendar) {
                if (type == QEvent::Show) {
                    refresh();
                } else if (type == QEvent::PaletteChange || type == QEvent::ApplicationPaletteChange) {
                    scheduleRefresh();
                }
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        void attachCalendar()
        {
            if (!m_edit || !m_edit->calendarPopup()) {
                return;
            }
            QCalendarWidget* cal = m_edit->calendarWidget();
            if (cal && cal != m_calendar) {
                if (m_calendar) {
                    m_calendar->removeEventFilter(this);
                }
                m_calendar = cal;
                m_calendar->installEventFilter(this);
            }
        }

        QPointer<QDateTimeEdit> m_edit;
        QPointer<QCalendarWidget> m_calendar;
        bool m_refreshing = false;
        bool m_refreshScheduled = false;
    };
} // namespace

namespace ModernTheme
{
    QString plainToolTip(const QString& text)
    {
        return Qt::mightBeRichText(text) ? Qt::convertFromPlainText(text, Qt::WhiteSpaceNormal) : text;
    }

    QString plainActionText(QString text)
    {
        return text.replace(QLatin1Char('&'), QLatin1String("&&"));
    }

    int computeButtonWidthForLabels(QPushButton* button,
                                    const QStringList& candidateLabels,
                                    const QFont* overrideFont,
                                    int extraPadding)
    {
        if (!button) {
            return 0;
        }
        button->ensurePolished();
        const QFont font = overrideFont ? *overrideFont : button->font();
        const QFontMetrics fm(font);
        const QSize iconSize = button->icon().isNull() ? QSize(0, 0) : button->iconSize();
        int maxWidth = button->sizeHint().width();
        for (const auto& text : candidateLabels) {
            QStyleOptionButton opt;
            opt.initFrom(button);
            opt.text = text;
            opt.icon = button->icon();
            opt.iconSize = iconSize;
            opt.fontMetrics = fm;
            if (button->menu()) {
                opt.features |= QStyleOptionButton::HasMenu;
            }
            QSize contentSize = fm.size(Qt::TextShowMnemonic, text);
            if (!iconSize.isEmpty()) {
                contentSize.setWidth(contentSize.width() + iconSize.width() + 4);
                contentSize.setHeight(std::max(contentSize.height(), iconSize.height()));
            }
            const QSize sz = button->style()->sizeFromContents(QStyle::CT_PushButton, &opt, contentSize, button);
            maxWidth = std::max(maxWidth, sz.width());
        }
        if (maxWidth > 0) {
            maxWidth += extraPadding;
        }
        return maxWidth;
    }

    void lockButtonWidthForLabels(QPushButton* button,
                                  const QStringList& candidateLabels,
                                  bool fixed,
                                  const QFont* overrideFont,
                                  int extraPadding)
    {
        if (!button) {
            return;
        }
        const int width = computeButtonWidthForLabels(button, candidateLabels, overrideFont, extraPadding);
        if (width <= 0) {
            return;
        }
        if (fixed) {
            button->setFixedWidth(width);
        } else {
            button->setMinimumWidth(width);
        }
    }

    void configureMenu(QMenu* menu)
    {
        if (!menu) {
            return;
        }
        menu->setWindowFlag(Qt::FramelessWindowHint, true);
        menu->setWindowFlag(Qt::NoDropShadowWindowHint, true);
        menu->setAttribute(Qt::WA_TranslucentBackground, true);
        for (auto* action : menu->actions()) {
            if (auto* subMenu = action->menu()) {
                configureMenu(subMenu);
                if (auto* existing = subMenu->findChild<SubMenuPositioner*>(QStringLiteral("modernSubMenuPositioner"),
                                                                            Qt::FindDirectChildrenOnly)) {
                    existing->updateParentMenu(menu);
                } else {
                    auto* positioner = new SubMenuPositioner(subMenu, menu);
                    subMenu->installEventFilter(positioner);
                }
            }
        }
    }

    void attachButtonMenu(QPushButton* button, QMenu* menu, QWidget* anchor, bool rightAlign)
    {
        if (!button || !menu) {
            return;
        }
        configureMenu(menu);
        QWidget* effectiveAnchor = anchor ? anchor : button;
        if (auto* existing = menu->findChild<ButtonMenuPositioner*>(QStringLiteral("modernButtonMenuPositioner"),
                                                                    Qt::FindDirectChildrenOnly)) {
            existing->updateTarget(effectiveAnchor, rightAlign);
        } else {
            auto* positioner = new ButtonMenuPositioner(menu, effectiveAnchor, rightAlign);
            menu->installEventFilter(positioner);
        }
        if (button->menu() != menu) {
            button->setMenu(menu);
        }
    }

    QWidgetAction* addMenuSectionHeader(QMenu* menu, const QString& title, const QString& objectName)
    {
        if (!menu) {
            return nullptr;
        }
        auto* label = new QLabel(title, menu);
        label->setTextFormat(Qt::PlainText);
        label->setProperty("role", QStringLiteral("menuSectionHeader"));
        if (!objectName.isEmpty()) {
            label->setObjectName(objectName);
        }
        auto* action = new QWidgetAction(menu);
        action->setDefaultWidget(label);
        menu->addAction(action);
        return action;
    }

    QIcon syncStatusIcon(const QString& syncState, const ModernColors& c)
    {
        constexpr int logicalSize = 16;
        constexpr qreal dpr = 2.0;
        QPixmap pm(static_cast<int>(logicalSize * dpr), static_cast<int>(logicalSize * dpr));
        pm.setDevicePixelRatio(dpr);
        pm.fill(Qt::transparent);

        QColor strokeColor = c.labelText;
        if (syncState == QLatin1String("synced")) {
            strokeColor = c.strengthGood;
        } else if (syncState == QLatin1String("syncing")) {
            strokeColor = c.linkText;
        } else if (syncState == QLatin1String("pending") || syncState == QLatin1String("attention")) {
            strokeColor = c.strengthWeak;
        } else if (syncState == QLatin1String("error")) {
            strokeColor = c.dangerText;
        } else if (syncState == QLatin1String("offline") || syncState == QLatin1String("never")) {
            strokeColor = c.infoText;
        }

        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing, true);

        // Clean 16x16 cloud silhouette
        QPainterPath cloud;
        cloud.moveTo(4.2, 12.2);
        cloud.lineTo(11.7, 12.2);
        cloud.cubicTo(13.5, 12.2, 14.7, 11.0, 14.7, 9.4);
        cloud.cubicTo(14.7, 8.0, 13.7, 6.9, 12.3, 6.7);
        cloud.cubicTo(12.0, 4.5, 10.2, 3.0, 8.0, 3.0);
        cloud.cubicTo(6.0, 3.0, 4.4, 4.3, 3.9, 6.2);
        cloud.cubicTo(2.4, 6.5, 1.3, 7.7, 1.3, 9.3);
        cloud.cubicTo(1.3, 11.0, 2.5, 12.2, 4.2, 12.2);
        cloud.closeSubpath();

        QPen cloudPen(strokeColor, 1.45, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(cloudPen);
        p.setBrush(Qt::NoBrush);
        p.drawPath(cloud);

        if (syncState == QLatin1String("synced")) {
            // Green cloud with crisp inner checkmark
            QPainterPath check;
            check.moveTo(5.6, 8.4);
            check.lineTo(7.3, 10.1);
            check.lineTo(10.6, 6.6);
            p.setPen(QPen(strokeColor, 1.55, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawPath(check);
        } else if (syncState == QLatin1String("syncing")) {
            // Blue cloud with crisp circular sync arrows inside
            const QRectF arcRect(5.5, 5.9, 5.0, 5.0);
            p.setPen(QPen(strokeColor, 1.35, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawArc(arcRect, 35 * 16, 130 * 16);
            p.drawArc(arcRect, 215 * 16, 130 * 16);
            // Tiny arrowheads
            QPainterPath topHead;
            topHead.moveTo(9.8, 5.7);
            topHead.lineTo(10.6, 6.8);
            topHead.lineTo(9.3, 7.1);
            p.drawPath(topHead);
            QPainterPath botHead;
            botHead.moveTo(6.2, 11.1);
            botHead.lineTo(5.4, 10.0);
            botHead.lineTo(6.7, 9.7);
            p.drawPath(botHead);
        } else if (syncState == QLatin1String("pending") || syncState == QLatin1String("attention")) {
            // Amber cloud with bold bottom-right status dot (clear cutout halo)
            p.setCompositionMode(QPainter::CompositionMode_Clear);
            p.setPen(Qt::NoPen);
            p.setBrush(Qt::transparent);
            p.drawEllipse(QPointF(12.5, 11.6), 3.1, 3.1);
            p.setCompositionMode(QPainter::CompositionMode_SourceOver);
            p.setBrush(strokeColor);
            p.drawEllipse(QPointF(12.5, 11.6), 2.2, 2.2);
        } else if (syncState == QLatin1String("offline")) {
            // Muted grey cloud with diagonal slash (clear cutout halo)
            p.setCompositionMode(QPainter::CompositionMode_Clear);
            p.setPen(QPen(Qt::transparent, 3.0, Qt::SolidLine, Qt::RoundCap));
            p.drawLine(QPointF(2.6, 2.6), QPointF(13.4, 13.4));
            p.setCompositionMode(QPainter::CompositionMode_SourceOver);
            p.setPen(QPen(strokeColor, 1.45, Qt::SolidLine, Qt::RoundCap));
            p.drawLine(QPointF(2.6, 2.6), QPointF(13.4, 13.4));
        } else if (syncState == QLatin1String("error")) {
            // Red cloud with bold exclamation mark inside
            p.setPen(QPen(strokeColor, 1.65, Qt::SolidLine, Qt::RoundCap));
            p.drawLine(QPointF(8.0, 5.6), QPointF(8.0, 8.6));
            p.setPen(Qt::NoPen);
            p.setBrush(strokeColor);
            p.drawEllipse(QPointF(8.0, 10.35), 0.9, 0.9);
        }

        p.end();
        return QIcon(pm);
    }

    ModernColors colors(const QPalette& palette)
    {
        ModernColors c;
        const auto window = palette.color(QPalette::Window);
        const auto base = palette.color(QPalette::Base);
        const auto text = palette.color(QPalette::Text);
        const auto highlight = palette.color(QPalette::Highlight);
        const auto highlightedText = palette.color(QPalette::HighlightedText);

        c.dark = window.lightness() < 128;
        c.windowBg = window;
        c.paneBg = base;
        c.cardBg = c.dark ? blend(base, window, 0.45).lighter(120) : base;
        c.cardBorder = blend(text, base, c.dark ? 0.16 : 0.14);
        c.divider = blend(text, base, c.dark ? 0.10 : 0.09);
        c.pillBg = c.dark ? blend(text, c.cardBg, 0.10) : blend(text, window, 0.06);
        c.hoverBg = blend(highlight, base, c.dark ? 0.18 : 0.12);
        c.primaryText = text;
        c.labelText = blend(text, c.cardBg, c.dark ? 0.70 : 0.64);
        c.infoText = blend(text, window, c.dark ? 0.50 : 0.46);
        c.linkText = c.dark ? QColor(QStringLiteral("#6db4ff")) : QColor(QStringLiteral("#135fd0"));
        c.accent = highlight;
        c.accentText = highlightedText;

        c.strengthBad = c.dark ? QColor(QStringLiteral("#f27474")) : QColor(QStringLiteral("#c93737"));
        c.strengthWeak = c.dark ? QColor(QStringLiteral("#f0a44b")) : QColor(QStringLiteral("#b86614"));
        c.strengthGood = c.dark ? QColor(QStringLiteral("#56c27f")) : QColor(QStringLiteral("#277e4b"));
        c.strengthExcellent = c.dark ? QColor(QStringLiteral("#5ed18f")) : QColor(QStringLiteral("#1a6b3d"));
        c.dangerText = c.dark ? QColor(QStringLiteral("#ff8a8a")) : QColor(QStringLiteral("#b92b2b"));
        c.dangerBg = rgbaCss(c.dangerText, c.dark ? 0.18 : 0.12).isEmpty() ? c.pillBg : c.dangerText;
        c.dangerBg.setAlphaF(c.dark ? 0.18 : 0.12);
        return c;
    }

    QString strengthQualityName(VaultSession::PasswordStrength::Quality quality)
    {
        switch (quality) {
        case VaultSession::PasswordStrength::Quality::Bad:
            return QStringLiteral("bad");
        case VaultSession::PasswordStrength::Quality::Poor:
            return QStringLiteral("poor");
        case VaultSession::PasswordStrength::Quality::Weak:
            return QStringLiteral("weak");
        case VaultSession::PasswordStrength::Quality::Good:
            return QStringLiteral("good");
        case VaultSession::PasswordStrength::Quality::Excellent:
            return QStringLiteral("excellent");
        case VaultSession::PasswordStrength::Quality::Empty:
            return QStringLiteral("empty");
        }
        return QStringLiteral("empty");
    }

    QColor strengthColor(const ModernColors& c, VaultSession::PasswordStrength::Quality quality)
    {
        switch (quality) {
        case VaultSession::PasswordStrength::Quality::Empty:
            return c.infoText;
        case VaultSession::PasswordStrength::Quality::Bad:
        case VaultSession::PasswordStrength::Quality::Poor:
            return c.strengthBad;
        case VaultSession::PasswordStrength::Quality::Weak:
            return c.strengthWeak;
        case VaultSession::PasswordStrength::Quality::Good:
            return c.strengthGood;
        case VaultSession::PasswordStrength::Quality::Excellent:
            return c.strengthExcellent;
        }
        return c.infoText;
    }

    QString strengthPillStylesheet(const ModernColors& c, VaultSession::PasswordStrength::Quality quality)
    {
        return QStringLiteral("background: %1; color: %2; border: 1px solid %3; border-radius: %4px; "
                              "padding: 2px 8px; font-size: 8.5pt; font-weight: 600;")
            .arg(c.pillBg.name(), strengthColor(c, quality).name(), c.cardBorder.name())
            .arg(RadiusControl);
    }

    QString strengthProgressBarStylesheet(const ModernColors& c, VaultSession::PasswordStrength::Quality quality)
    {
        return QStringLiteral("QProgressBar { background: %1; border: none; border-radius: %3px; }"
                              "QProgressBar::chunk { background: %2; border-radius: %3px; }")
            .arg(c.divider.name(), strengthColor(c, quality).name())
            .arg(RadiusTrack);
    }

    QString buildStylesheet(const ModernColors& c)
    {
        ensureModernResources();
        const QString chevronDown = c.dark ? QStringLiteral(":/modern/icons/chevron-down-dark.svg")
                                           : QStringLiteral(":/modern/icons/chevron-down-light.svg");
        const QString chevronRight = c.dark ? QStringLiteral(":/modern/icons/chevron-right-dark.svg")
                                            : QStringLiteral(":/modern/icons/chevron-right-light.svg");
        const QString chevronUp = c.dark ? QStringLiteral(":/modern/icons/chevron-up-dark.svg")
                                         : QStringLiteral(":/modern/icons/chevron-up-light.svg");

        const auto baseCss =
            QStringLiteral(R"(
            QWidget#modernBody, QDialog#modernDialog, QDialog[modernDialog="true"] {
                background: %1;
                color: %2;
            }
            QLabel[role="paneTitle"] {
                color: %2;
                font-weight: 700;
                font-size: 13pt;
            }
            QLabel[role="entryTitle"] {
                color: %2;
                font-weight: 700;
                font-size: 15pt;
            }
            QLabel[role="sectionHeader"] {
                color: %3;
                font-weight: 700;
                font-size: 9pt;
            }
            QLabel[role="fieldLabel"] {
                color: %3;
                font-weight: 600;
                font-size: 8.5pt;
            }
            QLabel[role="fieldValue"] {
                color: %2;
                font-size: 10.5pt;
            }
            QLabel[role="fieldMono"] {
                color: %2;
                font-size: 10.5pt;
            }
            QLabel[role="totpCode"] {
                color: %2;
                font-weight: 700;
                font-size: 16pt;
            }
            QLabel[role="urlValue"] {
                color: %5;
                font-size: 10.5pt;
            }
            QLabel[role="infoText"] {
                color: %4;
                font-size: 9pt;
            }
            QLabel[role="errorText"], QLabel#editorError {
                color: %11;
                font-size: 9pt;
                font-weight: 600;
            }
            QTreeWidget#groupTree, QListWidget#entryList {
                background: %6;
                border: 1px solid %7;
                border-radius: 10px;
                padding: 6px;
                outline: 0;
            }
            QFrame#customFieldsListFrame, QFrame#recentDatabasesFrame {
                background: %6;
                border: 1px solid %7;
                border-radius: 8px;
            }
            QListWidget#customFieldsList, QListWidget#recentDatabasesList {
                background: transparent;
                color: %2;
                border: none;
                padding: 0px;
                outline: 0;
            }
            QListWidget#iconStandardList, QListWidget#iconCustomList {
                background: %6;
                color: %2;
                border: 1px solid %7;
                border-radius: 8px;
                padding: 4px;
                outline: 0;
            }
            QListWidget#iconStandardList::item, QListWidget#iconCustomList::item {
                border-radius: 8px;
                padding: 4px;
            }
            QListWidget#iconStandardList::item:hover, QListWidget#iconCustomList::item:hover {
                background: %14;
            }
            QListWidget#iconStandardList::item:selected, QListWidget#iconCustomList::item:selected {
                background: %12;
                color: %15;
            }
            QScrollArea#detailScroll, QWidget#detailViewport, QWidget#entryDetails,
            QScrollArea#unlockScroll, QWidget#unlockViewport {
                background: transparent;
                border: none;
            }
            QSplitter::handle {
                background: transparent;
            }
            QSplitter::handle:horizontal {
                width: 8px;
            }
            QSplitter::handle:hover {
                background: %14;
                border-radius: 3px;
            }
            QScrollBar:vertical {
                background: transparent;
                border: none;
                width: 8px;
                margin: 0px 2px 0px 0px;
            }
            QScrollBar::handle:vertical {
                background: %7;
                border-radius: 3px;
                min-height: 28px;
            }
            QScrollBar::handle:vertical:hover {
                background: %4;
            }
            QScrollBar:horizontal {
                background: transparent;
                border: none;
                height: 8px;
                margin: 0px 0px 2px 0px;
            }
            QScrollBar::handle:horizontal {
                background: %7;
                border-radius: 3px;
                min-width: 28px;
            }
            QScrollBar::handle:horizontal:hover {
                background: %4;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
                border: none;
                background: transparent;
                height: 0px;
                width: 0px;
                subcontrol-origin: margin;
            }
            QScrollBar::up-arrow:vertical, QScrollBar::down-arrow:vertical,
            QScrollBar::left-arrow:horizontal, QScrollBar::right-arrow:horizontal {
                border: none;
                background: transparent;
                height: 0px;
                width: 0px;
            }
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical,
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
                background: transparent;
            }
            QFrame#fieldCard, QFrame#batchSelectionCard, QFrame#detailSshKeyCard {
                background: %8;
                border: 1px solid %7;
                border-radius: 10px;
            }
            QFrame#qrFrame {
                background: #ffffff;
                border: 1px solid %7;
                border-radius: 10px;
            }
            QFrame#fieldDivider {
                background: %9;
                border: none;
                min-height: 1px;
                max-height: 1px;
            }
            QFrame#entryIconTile {
                background: %10;
                border: 1px solid %7;
                border-radius: 8px;
            }
            QPushButton#editorIconButton {
                background: %10;
                border: 1px solid %7;
                border-radius: 8px;
                padding: 4px;
            }
            QPushButton#editorIconButton:hover {
                background: %14;
                border: 1px solid %12;
            }
            QWidget[role="generatorDrawer"] {
                background: %6;
                border: 1px solid %7;
                border-radius: 8px;
            }
            QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QDateTimeEdit {
                background: %6;
                color: %2;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 5px 8px;
            }
            QPlainTextEdit {
                background-color: %6;
                padding: 6px 8px;
            }
            QLineEdit:disabled, QPlainTextEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QDateTimeEdit:disabled {
                color: %4;
                border: 1px solid %9;
            }
            QComboBox QAbstractItemView {
                background: %8;
                color: %2;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 4px;
                outline: 0;
                selection-background-color: %12;
                selection-color: %15;
            }
            QComboBox QAbstractItemView::item {
                padding: 4px 8px;
                min-height: 22px;
                border-radius: 4px;
            }
            QComboBox QAbstractItemView::item:hover {
                background: %14;
                color: %2;
            }
            QComboBox QAbstractItemView::item:selected {
                background: %12;
                color: %15;
            }
            QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDateTimeEdit:focus {
                border: 1px solid %12;
            }
            QLabel#badgePill, QLabel#tagPill, QLabel#viewExpiryPill {
                background: %10;
                color: %3;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 8.5pt;
            }
            QLabel#expiredPill {
                background: %13;
                color: %11;
                border: 1px solid %11;
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QLabel#strengthPill {
                background: %10;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QPushButton {
                background: %10;
                color: %2;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 4px 10px;
            }
            QPushButton:hover {
                background: %14;
                border: 1px solid %12;
            }
            QPushButton:disabled {
                background: transparent;
                color: %4;
                border: 1px solid %9;
            }
            QPushButton[role="primaryAction"] {
                background: %12;
                color: %15;
                border: 1px solid %12;
                border-radius: 6px;
                padding: 5px 12px;
                font-weight: 600;
            }
            QPushButton:default {
                background: %12;
                color: %15;
                border: 1px solid %12;
            }
            QPushButton[role="primaryAction"]:hover, QPushButton:default:hover {
                background: %16;
                border: 1px solid %16;
            }
            QPushButton[role="primaryAction"]:disabled, QPushButton:default:disabled {
                background: %10;
                color: %4;
                border: 1px solid %9;
            }
            QMessageBox QPushButton, QDialogButtonBox QPushButton {
                min-width: 56px;
                padding: 5px 16px;
                font-weight: 600;
            }
            QPushButton[role="subtleAction"] {
                background: %10;
                color: %2;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 4px 10px;
            }
            QPushButton[role="subtleAction"]:hover {
                background: %14;
                border: 1px solid %12;
            }
            QPushButton[role="subtleAction"]:checked {
                background: %12;
                color: %15;
                border: 1px solid %12;
            }
            QPushButton[role="subtleAction"]:disabled {
                background: transparent;
                color: %4;
                border: 1px solid %9;
            }
            QPushButton[role="dangerAction"] {
                background: %13;
                color: %11;
                border: 1px solid %13;
                border-radius: 6px;
                padding: 4px 10px;
                font-weight: 600;
            }
            QPushButton[role="dangerAction"]:hover {
                background: %13;
                border: 1px solid %11;
            }
            QPushButton[role="dangerAction"]:disabled {
                background: transparent;
                color: %4;
                border: 1px solid %9;
            }
            QPushButton[role="filterChip"] {
                background: %10;
                color: %3;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 3px 11px;
                min-height: 20px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QPushButton[role="filterChip"]:hover {
                background: %14;
                color: %2;
            }
            QPushButton[role="filterChip"]:checked {
                background: %12;
                color: %15;
                border: 1px solid %12;
                font-weight: 600;
            }
            QScrollArea#quickFilterChipScroll, QWidget#quickFilterChipContainer {
                background: transparent;
                border: none;
            }
            QFrame#newEntrySplitGroup {
                background: %12;
                border: 1px solid %12;
                border-radius: 6px;
                padding: 0px;
            }
            QFrame#newEntrySplitGroup:hover {
                border: 1px solid %16;
            }
            QFrame#newEntrySplitGroup:disabled {
                background: %10;
                border: 1px solid %9;
            }
            QFrame#newEntrySplitDivider {
                background: %19;
                border: none;
                margin: 5px 0px;
                min-width: 1px;
                max-width: 1px;
            }
            QFrame#newEntrySplitGroup:hover QFrame#newEntrySplitDivider {
                background: %20;
            }
            QFrame#newEntrySplitGroup:disabled QFrame#newEntrySplitDivider {
                background: %9;
            }
            QPushButton[role="splitPrimaryLeft"] {
                background: transparent;
                color: %15;
                border: none;
                border-top-left-radius: 5px;
                border-bottom-left-radius: 5px;
                border-top-right-radius: 0px;
                border-bottom-right-radius: 0px;
                padding: 4px 10px 4px 12px;
                font-weight: 600;
            }
            QPushButton[role="splitPrimaryLeft"]:hover {
                background: %16;
                border: none;
            }
            QPushButton[role="splitPrimaryLeft"]:disabled {
                background: transparent;
                color: %4;
                border: none;
            }
            QPushButton[role="splitPrimaryRight"] {
                background: transparent;
                color: %15;
                border: none;
                border-top-left-radius: 0px;
                border-bottom-left-radius: 0px;
                border-top-right-radius: 5px;
                border-bottom-right-radius: 5px;
                padding: 4px 0px;
                font-weight: 600;
            }
            QPushButton[role="splitPrimaryRight"]:hover,
            QPushButton[role="splitPrimaryRight"]:open,
            QPushButton[role="splitPrimaryRight"]:open:hover {
                background: %16;
                border: none;
            }
            QPushButton[role="splitPrimaryRight"]:disabled {
                background: transparent;
                color: %4;
                border: none;
            }
            QPushButton#viewFavoriteButton {
                padding: 4px 8px;
            }
            QPushButton#viewFavoriteButton[favorite="true"] {
                background: %17;
                border: 1px solid %18;
            }
            QPushButton#viewFavoriteButton[favorite="true"]:hover {
                background: %17;
                border: 1px solid %18;
            }
            QProgressBar#totpProgressBar, QProgressBar#strengthProgressBar, QProgressBar#unlockProgressBar,
            QProgressBar#quickUnlockProgressBar {
                background: %9;
                border: none;
                border-radius: 3px;
            }
            QProgressBar#totpProgressBar::chunk, QProgressBar#strengthProgressBar::chunk,
            QProgressBar#unlockProgressBar::chunk, QProgressBar#quickUnlockProgressBar::chunk {
                background: %12;
                border-radius: 3px;
            }
            QSlider::groove:horizontal {
                height: 4px;
                background: %9;
                border: none;
                border-radius: 2px;
            }
            QSlider::sub-page:horizontal {
                height: 4px;
                background: %12;
                border: none;
                border-radius: 2px;
            }
            QSlider::handle:horizontal {
                width: 14px;
                height: 14px;
                margin: -5px 0;
                background: %8;
                border: 2px solid %12;
                border-radius: 7px;
            }
            QSlider::handle:horizontal:hover {
                background: %12;
            }
        )")
                .arg(c.windowBg.name(),
                     c.primaryText.name(),
                     c.labelText.name(),
                     c.infoText.name(),
                     c.linkText.name(),
                     c.paneBg.name(),
                     c.cardBorder.name(),
                     c.cardBg.name(),
                     c.divider.name(),
                     c.pillBg.name(),
                     c.dangerText.name(),
                     c.accent.name(),
                     rgbaCss(c.dangerText, c.dark ? 0.18 : 0.10),
                     c.hoverBg.name(),
                     c.accentText.name(),
                     (c.dark ? c.accent.lighter(114) : c.accent.darker(108)).name(),
                     rgbaCss(QColor(QStringLiteral("#f59e0b")), c.dark ? 0.18 : 0.14),
                     c.dark ? QStringLiteral("#f59e0b") : QStringLiteral("#d97706"),
                     blend(c.accentText, c.accent, c.dark ? 0.20 : 0.26).name(),
                     blend(c.accentText, c.dark ? c.accent.lighter(114) : c.accent.darker(108), c.dark ? 0.26 : 0.32)
                         .name());

        const auto menuCss =
            QStringLiteral(R"(
            QPushButton[role="subtleAction"]:open,
            QPushButton[role="subtleAction"]:open:hover,
            QToolButton:open,
            QToolButton:open:hover {
                background: %10;
                color: %2;
                border: 1px solid %11;
            }
            QMenu {
                background: %1;
                color: %2;
                border: 1px solid %3;
                border-radius: 8px;
                padding: 6px;
            }
            QMenu::item {
                padding: 6px 28px 6px 10px;
                margin: 1px 0px;
                border-radius: 6px;
                background: transparent;
            }
            QMenu::item:selected {
                background: %4;
                color: %2;
            }
            QMenu::item:disabled {
                color: %5;
                background: transparent;
            }
            QMenu::icon {
                padding-left: 10px;
            }
            QMenu::indicator {
                width: 14px;
                height: 14px;
                margin-left: 8px;
            }
            QMenu::indicator:non-exclusive:unchecked {
                border: 1px solid %8;
                border-radius: 4px;
                background: %9;
            }
            QMenu::indicator:non-exclusive:checked {
                border: 1px solid %12;
                border-radius: 4px;
                background: %12;
                image: url(:/modern/icons/checkmark-light.svg);
            }
            QMenu::indicator:exclusive:unchecked {
                border: 1px solid %8;
                border-radius: 7px;
                background: %9;
            }
            QMenu::indicator:exclusive:checked {
                width: 6px;
                height: 6px;
                border: 4px solid %12;
                border-radius: 7px;
                background: %13;
            }
            QMenu::right-arrow {
                image: url(%7);
                width: 10px;
                height: 10px;
                right: 10px;
            }
            QMenu::separator {
                height: 1px;
                background: %6;
                margin: 5px 8px;
            }
            QLabel#syncMenuSectionHeader,
            QLabel[role="menuSectionHeader"] {
                color: %14;
                font-weight: 700;
                font-size: 8pt;
                padding: 4px 10px 2px 10px;
                background: transparent;
            }
        )")
                .arg(c.cardBg.name(),
                     c.primaryText.name(),
                     blend(c.primaryText, c.cardBg, c.dark ? 0.18 : 0.16).name(),
                     blend(c.primaryText, c.cardBg, c.dark ? 0.10 : 0.08).name(),
                     blend(c.primaryText, c.cardBg, c.dark ? 0.42 : 0.40).name(),
                     blend(c.primaryText, c.cardBg, c.dark ? 0.14 : 0.12).name(),
                     chevronRight,
                     (c.dark ? blend(c.primaryText, c.cardBg, 0.38) : blend(c.primaryText, c.cardBg, 0.34)).name(),
                     c.paneBg.name(),
                     blend(c.primaryText, c.pillBg, c.dark ? 0.12 : 0.08).name(),
                     blend(c.primaryText, c.cardBg, c.dark ? 0.24 : 0.22).name(),
                     c.accent.name(),
                     c.accentText.name(),
                     c.infoText.name());

        const auto controlsCss =
            QStringLiteral(R"(
            QComboBox {
                combobox-popup: 0;
                padding: 5px 26px 5px 8px;
            }
            QComboBox#entrySortCombo {
                border-radius: 6px;
                padding: 3px 22px 3px 8px;
                font-size: 8.5pt;
                min-height: 20px;
            }
            QComboBox::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: top right;
                width: 22px;
                border: none;
                border-top-right-radius: 6px;
                border-bottom-right-radius: 6px;
                background: transparent;
            }
            QComboBox::down-arrow {
                image: url(%1);
                width: 10px;
                height: 10px;
            }
            QDateTimeEdit {
                padding: 5px 26px 5px 8px;
            }
            QDateTimeEdit::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: top right;
                width: 22px;
                border: none;
                border-top-right-radius: 6px;
                border-bottom-right-radius: 6px;
                background: transparent;
            }
            QDateTimeEdit::down-arrow {
                image: url(%1);
                width: 10px;
                height: 10px;
            }
            QSpinBox {
                padding: 4px 22px 4px 8px;
            }
            QSpinBox::up-button {
                subcontrol-origin: border;
                subcontrol-position: top right;
                width: 20px;
                border: none;
                border-left: 1px solid %4;
                border-top-right-radius: 5px;
                background: transparent;
            }
            QSpinBox::down-button {
                subcontrol-origin: border;
                subcontrol-position: bottom right;
                width: 20px;
                border: none;
                border-left: 1px solid %4;
                border-bottom-right-radius: 5px;
                background: transparent;
            }
            QSpinBox::up-button:hover, QSpinBox::down-button:hover {
                background: %8;
            }
            QSpinBox::up-arrow {
                image: url(%2);
                width: 9px;
                height: 9px;
            }
            QSpinBox::down-arrow {
                image: url(%1);
                width: 9px;
                height: 9px;
            }
            QCheckBox {
                spacing: 7px;
                color: %3;
            }
            QCheckBox:disabled {
                color: %9;
            }
            QCheckBox::indicator {
                width: 16px;
                height: 16px;
                border: 1px solid %5;
                border-radius: 4px;
                background: %6;
            }
            QCheckBox::indicator:hover {
                border: 1px solid %7;
            }
            QCheckBox::indicator:checked {
                background: %7;
                border: 1px solid %7;
                image: url(:/modern/icons/checkmark-light.svg);
            }
            QCheckBox::indicator:disabled {
                background: %11;
                border: 1px solid %12;
            }
            QRadioButton {
                spacing: 7px;
                color: %3;
            }
            QRadioButton:disabled {
                color: %9;
            }
            QRadioButton::indicator {
                width: 16px;
                height: 16px;
                border: 1px solid %5;
                border-radius: 8px;
                background: %6;
            }
            QRadioButton::indicator:hover {
                border: 1px solid %7;
            }
            QRadioButton::indicator:checked {
                width: 6px;
                height: 6px;
                border: 5px solid %7;
                border-radius: 8px;
                background: %10;
            }
            QRadioButton::indicator:disabled {
                background: %11;
                border: 1px solid %12;
            }
            QPushButton[hasMenu="true"] {
                padding-right: 22px;
            }
            QPushButton::menu-indicator {
                image: url(%1);
                subcontrol-origin: padding;
                subcontrol-position: right center;
                width: 10px;
                height: 10px;
                right: 6px;
            }
            QPushButton[role="splitPrimaryRight"][hasMenu="true"] {
                padding: 4px 0px;
            }
            QPushButton[role="splitPrimaryRight"]::menu-indicator {
                image: url(:/modern/icons/chevron-down-white.svg);
                subcontrol-origin: padding;
                subcontrol-position: center;
                width: 10px;
                height: 10px;
                right: 0px;
            }
        )")
                .arg(chevronDown,
                     chevronUp,
                     c.primaryText.name(),
                     c.divider.name(),
                     (c.dark ? blend(c.primaryText, c.cardBg, 0.38) : blend(c.primaryText, c.cardBg, 0.34)).name(),
                     c.paneBg.name(),
                     c.accent.name(),
                     c.hoverBg.name(),
                     (c.dark ? blend(c.primaryText, c.cardBg, 0.58) : blend(c.primaryText, c.cardBg, 0.50)).name(),
                     c.accentText.name(),
                     c.cardBg.name(),
                     (c.dark ? blend(c.primaryText, c.cardBg, 0.28) : blend(c.primaryText, c.cardBg, 0.24)).name());

        const auto strengthCss = QStringLiteral(R"(
            QLabel#viewPasswordStrength,
            QLabel#detailSshAgentStatusPill {
                background: %1;
                color: %3;
                border: 1px solid %2;
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QLabel#detailSshAgentStatusPill[agentState="loaded"] {
                color: %6;
                border-color: %6;
            }
            QLabel#viewPasswordStrength[strengthQuality="empty"] {
                color: %3;
            }
            QLabel#viewPasswordStrength[strengthQuality="bad"],
            QLabel#viewPasswordStrength[strengthQuality="poor"] {
                color: %4;
            }
            QLabel#viewPasswordStrength[strengthQuality="weak"] {
                color: %5;
            }
            QLabel#viewPasswordStrength[strengthQuality="good"] {
                color: %6;
            }
            QLabel#viewPasswordStrength[strengthQuality="excellent"] {
                color: %7;
            }
            QProgressBar#strengthProgressBar[strengthQuality="empty"]::chunk {
                background: %3;
            }
            QProgressBar#strengthProgressBar[strengthQuality="bad"]::chunk,
            QProgressBar#strengthProgressBar[strengthQuality="poor"]::chunk {
                background: %4;
            }
            QProgressBar#strengthProgressBar[strengthQuality="weak"]::chunk {
                background: %5;
            }
            QProgressBar#strengthProgressBar[strengthQuality="good"]::chunk {
                background: %6;
            }
            QProgressBar#strengthProgressBar[strengthQuality="excellent"]::chunk {
                background: %7;
            }
        )")
                                     .arg(c.pillBg.name(),
                                          c.cardBorder.name(),
                                          c.infoText.name(),
                                          c.strengthBad.name(),
                                          c.strengthWeak.name(),
                                          c.strengthGood.name(),
                                          c.strengthExcellent.name());

        const auto phase3Css = QStringLiteral(R"(
            QToolButton#searchHelpButton {
                background: %1;
                color: %3;
                border: 1px solid %2;
                border-radius: 6px;
                min-width: 24px;
                min-height: 24px;
                font-weight: 600;
            }
            QToolButton#searchHelpButton:hover {
                background: %4;
                color: %5;
            }
            QToolButton#searchHelpButton:pressed {
                background: %6;
                color: %7;
                border: 1px solid %6;
            }
            QFrame#searchHelpPopup {
                background: %8;
                border: 1px solid %2;
                border-radius: 10px;
            }
        )")
                                   .arg(c.pillBg.name(),
                                        c.cardBorder.name(),
                                        c.labelText.name(),
                                        c.hoverBg.name(),
                                        c.primaryText.name(),
                                        c.accent.name(),
                                        c.accentText.name(),
                                        c.cardBg.name());

        const auto autoTypeCss = QStringLiteral(R"(
            QDialog#modernAutoTypeDialog {
                background: %1;
            }
            QFrame#autoTypeCard {
                background: %2;
                border: 1px solid %3;
                border-radius: 10px;
            }
            QLabel#autoTypeWindowContextLabel {
                color: %4;
                font-size: 8.5pt;
            }
            QLineEdit#autoTypeSearchInput {
                background: %5;
                border: 1px solid %3;
                border-radius: 8px;
                padding: 8px 10px 8px 30px;
                font-size: 10.5pt;
                color: %6;
            }
            QLineEdit#autoTypeSearchInput:focus {
                border: 1px solid %7;
            }
            QPushButton#autoTypeAllEntriesButton {
                background: %8;
                color: %9;
                border: 1px solid %3;
                border-radius: 8px;
                padding: 7px 12px;
                font-weight: 600;
            }
            QPushButton#autoTypeAllEntriesButton:checked {
                background: %7;
                color: %10;
                border: 1px solid %7;
            }
            QListWidget#autoTypeEntryList {
                background: %5;
                border: 1px solid %3;
                border-radius: 8px;
                padding: 4px;
                outline: none;
            }
            QFrame#autoTypeActionBar {
                background: %5;
                border: 1px solid %3;
                border-radius: 8px;
            }
            QFrame#autoTypeActionBar QPushButton {
                padding: 5px 10px;
                border-radius: 6px;
                font-size: 8.5pt;
            }
            QPushButton#autoTypePrimaryButton {
                background: %7;
                color: %10;
                border: 1px solid %7;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: 600;
            }
            QPushButton#autoTypePrimaryButton:hover {
                background: %11;
                border: 1px solid %11;
            }
            QPushButton#autoTypePrimaryButton:disabled {
                background: %8;
                color: %4;
                border: 1px solid %3;
            }
            QLabel#autoTypeHintLabel {
                color: %4;
                font-size: 8pt;
            }
            QDialog#modernQuickUnlockDialog {
                background: %1;
            }
            QFrame#quickUnlockCard {
                background: %2;
                border: 1px solid %3;
                border-radius: 10px;
            }
            QLabel#quickUnlockTitle {
                color: %6;
                font-size: 12pt;
                font-weight: 700;
            }
            QLabel#quickUnlockDbLabel, QLabel#quickUnlockSubtitleLabel, QLabel#quickUnlockAuthSummaryLabel {
                color: %4;
                font-size: 8.5pt;
            }
            QLineEdit#quickUnlockPasswordInput {
                background: %5;
                border: 1px solid %3;
                border-radius: 8px;
                padding: 6px 10px;
                font-size: 10.5pt;
                color: %6;
            }
            QLineEdit#quickUnlockPasswordInput:focus {
                border: 1px solid %7;
            }
            QLabel#quickUnlockHintLabel {
                color: %4;
                font-size: 8pt;
            }
        )")
                                     .arg(c.windowBg.name(),
                                          c.cardBg.name(),
                                          c.cardBorder.name(),
                                          c.infoText.name(),
                                          c.paneBg.name(),
                                          c.primaryText.name(),
                                          c.accent.name(),
                                          c.pillBg.name(),
                                          c.labelText.name(),
                                          c.accentText.name(),
                                          (c.dark ? c.accent.lighter(114) : c.accent.darker(108)).name());

        const auto tabCss = QStringLiteral(R"(
            QTabWidget#groupEditTabs::pane {
                background: %1;
                border: 1px solid %2;
                border-radius: 8px;
                top: -1px;
                padding: 8px;
            }
            QTabWidget#groupEditTabs QTabBar::tab {
                background: %3;
                color: %4;
                border: 1px solid %2;
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                padding: 6px 14px;
                margin-right: 4px;
                font-weight: 500;
            }
            QTabWidget#groupEditTabs QTabBar::tab:selected {
                background: %1;
                color: %5;
                font-weight: 600;
            }
            QTabWidget#groupEditTabs QTabBar::tab:hover:!selected {
                background: %6;
            }
        )")
                                .arg(c.cardBg.name(),
                                     c.cardBorder.name(),
                                     c.pillBg.name(),
                                     c.labelText.name(),
                                     c.primaryText.name(),
                                     c.hoverBg.name());

        const auto clipboardCss = QStringLiteral(R"(
            QWidget#clipboardCountdownWidget {
                background: %1;
                border: 1px solid %2;
                border-radius: 6px;
            }
            QLabel#clipboardCountdownLabel {
                color: %3;
                font-size: 8.5pt;
                padding-right: 4px;
            }
            QProgressBar#clipboardCountdownBar {
                background: %2;
                border: none;
                border-radius: 4px;
            }
            QProgressBar#clipboardCountdownBar::chunk {
                background: %4;
                border-radius: 4px;
            }
            QPushButton#clipboardClearNowButton {
                background: transparent;
                color: %5;
                border: 1px solid %2;
                border-radius: 5px;
                padding: 2px 8px;
                font-size: 8pt;
                font-weight: 600;
            }
            QPushButton#clipboardClearNowButton:hover {
                background: %6;
                color: %7;
            }
        )")
                                      .arg(c.pillBg.name(),
                                           c.cardBorder.name(),
                                           c.infoText.name(),
                                           c.accent.name(),
                                           c.labelText.name(),
                                           c.hoverBg.name(),
                                           c.primaryText.name());

        const auto syncCss = QStringLiteral(R"(
            QPushButton#syncButton {
                background: %6;
                color: %3;
                border: 1px solid %2;
                border-radius: 6px;
                padding: 4px 22px 4px 10px;
            }
            QPushButton#syncButton:hover {
                background: %20;
                color: %3;
                border: 1px solid %26;
            }
            QPushButton#syncButton:disabled {
                background: transparent;
                color: %5;
                border: 1px solid %21;
            }
            QPushButton#syncButton[syncState="synced"] {
                background: %11;
                color: %3;
                border: 1px solid %13;
            }
            QPushButton#syncButton[syncState="synced"]:hover {
                background: %12;
                border: 1px solid %8;
            }
            QPushButton#syncButton[syncState="pending"],
            QPushButton#syncButton[syncState="attention"] {
                background: %14;
                color: %3;
                border: 1px solid %16;
            }
            QPushButton#syncButton[syncState="pending"]:hover,
            QPushButton#syncButton[syncState="attention"]:hover {
                background: %15;
                border: 1px solid %9;
            }
            QPushButton#syncButton[syncState="never"],
            QPushButton#syncButton[syncState="offline"] {
                background: %6;
                color: %4;
                border: 1px solid %2;
            }
            QPushButton#syncButton[syncState="never"]:hover,
            QPushButton#syncButton[syncState="offline"]:hover {
                background: %20;
                color: %3;
                border: 1px solid %26;
            }
            QPushButton#syncButton[syncState="syncing"],
            QPushButton#syncButton[syncState="syncing"]:disabled {
                background: %17;
                color: %3;
                border: 1px solid %27;
            }
            QPushButton#syncButton[syncState="error"] {
                background: %18;
                color: %10;
                border: 1px solid %28;
            }
            QPushButton#syncButton[syncState="error"]:hover {
                background: %19;
                border: 1px solid %10;
            }
            QPushButton#syncButton:open,
            QPushButton#syncButton:open:hover,
            QPushButton#syncButton[syncState]:open,
            QPushButton#syncButton[syncState]:open:hover {
                background: %29;
                color: %3;
                border: 1px solid %30;
            }
            QFrame#syncStatusBanner {
                background: %1;
                border: 1px solid %2;
                border-radius: 10px;
                padding: 0px;
            }
            QFrame#syncStatusBanner[bannerState="syncing"] {
                background: %22;
                border: 1px solid %7;
            }
            QFrame#syncStatusBanner[bannerState="success"] {
                background: %23;
                border: 1px solid %24;
            }
            QFrame#syncStatusBanner[bannerState="error"] {
                background: %25;
                border: 1px solid %10;
            }
            QFrame#syncStatusBanner[bannerState="canceled"] {
                background: %1;
                border: 1px solid %2;
            }
            QLabel#syncBannerTitle {
                color: %3;
                font-weight: 600;
                font-size: 9pt;
            }
            QFrame#syncStatusBanner[bannerState="success"] QLabel#syncBannerTitle {
                color: %8;
            }
            QFrame#syncStatusBanner[bannerState="error"] QLabel#syncBannerTitle {
                color: %10;
            }
            QLabel#syncBannerDetail {
                color: %3;
                font-size: 8.5pt;
            }
            QFrame#syncStatusBanner[bannerState="syncing"] QLabel#syncBannerDetail,
            QFrame#syncStatusBanner[bannerState="canceled"] QLabel#syncBannerDetail {
                color: %4;
            }
            QProgressBar#syncBannerProgress {
                background: %21;
                border: none;
                border-radius: 3px;
            }
            QProgressBar#syncBannerProgress::chunk {
                background: %7;
                border-radius: 3px;
            }
            QFrame#syncStatusBanner QPushButton {
                background: %1;
                color: %3;
                border: 1px solid %2;
                border-radius: 5px;
                padding: 3px 10px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QFrame#syncStatusBanner QPushButton:hover {
                background: %20;
                border: 1px solid %7;
            }
            QFrame#syncStatusCard {
                background: %6;
                border: 1px solid %2;
                border-radius: 8px;
            }
            QPushButton#syncPopoverActionButton {
                padding: 6px 12px;
                font-size: 9pt;
                font-weight: 600;
            }
            QPushButton#syncPopoverActionButton:disabled {
                background: %1;
                color: %5;
                border: 1px solid %21;
            }
            QLabel#syncCardStateLabel {
                color: %3;
                font-weight: 700;
                font-size: 9.5pt;
            }
            QLabel#syncCardStateLabel[syncState="synced"] {
                color: %8;
            }
            QLabel#syncCardStateLabel[syncState="pending"],
            QLabel#syncCardStateLabel[syncState="attention"] {
                color: %9;
            }
            QLabel#syncCardStateLabel[syncState="offline"] {
                color: %4;
            }
            QLabel#syncCardStateLabel[syncState="syncing"] {
                color: %31;
            }
            QLabel#syncCardStateLabel[syncState="error"] {
                color: %10;
            }
            QLabel#syncCardProfileBadge {
                background: %1;
                color: %4;
                border: 1px solid %2;
                border-radius: 5px;
                padding: 1px 7px;
                font-size: 8pt;
                font-weight: 600;
            }
            QLabel#syncCardLastSync {
                color: %3;
                font-size: 8.5pt;
            }
            QLabel#syncCardDetail {
                color: %4;
                font-size: 8.5pt;
            }
            QLabel#syncCardDetail[syncState="error"] {
                color: %10;
            }
            QLabel#syncCardRemoteNote {
                color: %5;
                font-size: 8pt;
            }
            QLabel#syncCardMergeCheck {
                color: %5;
                font-size: 8pt;
            }
            QLabel#syncCardMergeCheck[hasDiffs="true"] {
                color: %9;
                font-weight: 600;
            }
            QLabel#syncCardTrimmedEdits {
                color: %9;
                font-size: 8pt;
            }
            QFrame#syncCardChangesDivider {
                background: %2;
                border: none;
                min-height: 1px;
                max-height: 1px;
            }
            QLabel#syncCardChangesHeader {
                color: %4;
                font-size: 8pt;
                font-weight: 600;
            }
            QLabel#syncCardChangesList {
                color: %3;
                font-size: 8.5pt;
            }
        )")
                                 .arg(c.cardBg.name(),
                                      c.cardBorder.name(),
                                      c.primaryText.name(),
                                      c.labelText.name(),
                                      c.infoText.name(),
                                      c.pillBg.name(),
                                      c.accent.name(),
                                      c.strengthGood.name(),
                                      c.strengthWeak.name(),
                                      c.dangerText.name(),
                                      blend(c.strengthGood, c.pillBg, c.dark ? 0.05 : 0.03).name(),
                                      blend(c.strengthGood, c.pillBg, c.dark ? 0.13 : 0.09).name(),
                                      blend(c.strengthGood, c.cardBorder, c.dark ? 0.35 : 0.30).name(),
                                      blend(c.strengthWeak, c.pillBg, c.dark ? 0.08 : 0.05).name(),
                                      blend(c.strengthWeak, c.pillBg, c.dark ? 0.16 : 0.11).name(),
                                      blend(c.strengthWeak, c.cardBorder, c.dark ? 0.55 : 0.45).name(),
                                      blend(c.linkText, c.pillBg, c.dark ? 0.09 : 0.05).name(),
                                      blend(c.dangerText, c.pillBg, c.dark ? 0.10 : 0.06).name(),
                                      blend(c.dangerText, c.pillBg, c.dark ? 0.18 : 0.12).name(),
                                      c.hoverBg.name(),
                                      c.divider.name(),
                                      blend(c.accent, c.cardBg, c.dark ? 0.24 : 0.13).name(),
                                      blend(c.strengthGood, c.cardBg, c.dark ? 0.22 : 0.12).name(),
                                      blend(c.strengthGood, c.cardBorder, 0.72).name(),
                                      blend(c.dangerText, c.cardBg, c.dark ? 0.24 : 0.12).name(),
                                      blend(c.primaryText, c.cardBg, c.dark ? 0.24 : 0.22).name(),
                                      blend(c.linkText, c.cardBorder, c.dark ? 0.55 : 0.45).name(),
                                      blend(c.dangerText, c.cardBorder, c.dark ? 0.62 : 0.52).name(),
                                      blend(c.primaryText, c.pillBg, c.dark ? 0.12 : 0.08).name(),
                                      blend(c.primaryText, c.cardBg, c.dark ? 0.30 : 0.26).name(),
                                      c.linkText.name());

        const QString templateCss =
            QStringLiteral(
                "QFrame#templateFieldRow { background: %1; border: 1px solid %2; border-radius: 6px; }"
                "QToolButton[role=\"templateRowIconBtn\"] { background: transparent; border: 1px solid transparent; "
                "border-radius: 4px; color: %3; font-weight: 600; padding: 0px; }"
                "QToolButton[role=\"templateRowIconBtn\"]:hover { background: %4; border-color: %2; }"
                "QToolButton[role=\"templateRowIconBtn\"]:disabled { color: %5; }"
                "QListWidget#templateManagerList { background: %6; border: none; outline: 0; }")
                .arg(c.paneBg.name(),
                     c.cardBorder.name(),
                     c.primaryText.name(),
                     c.hoverBg.name(),
                     c.infoText.name(),
                     c.cardBg.name());

        const QString updateCss = QStringLiteral(R"(
            QFrame#updateIdentityCard, QFrame#updateProgressCard, QFrame#updateReleaseCard {
                background: %1;
                border: 1px solid %2;
                border-radius: 10px;
            }
            QLabel#updateIdentityVersionLabel, QLabel#updateReleaseTitle {
                color: %3;
                font-size: 10pt;
                font-weight: 700;
            }
            QLabel#updateIdentityKeyLabel[keyState="ok"] {
                color: %4;
                font-size: 8.5pt;
            }
            QLabel#updateIdentityKeyLabel[keyState="missing"] {
                color: %8;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QLabel#updateStatusLabel[statusKind="error"] {
                color: %9;
                font-weight: 600;
            }
            QProgressBar#updateProgressBar {
                background: %10;
                border: none;
                border-radius: 3px;
            }
            QProgressBar#updateProgressBar::chunk {
                background: %6;
                border-radius: 3px;
            }
            QTabWidget#updateChannelTabs::pane {
                background: %11;
                border: 1px solid %2;
                border-radius: 8px;
                top: -1px;
                padding: 4px;
            }
            QTabWidget#updateChannelTabs QTabBar::tab {
                background: %5;
                color: %4;
                border: 1px solid %2;
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                padding: 6px 14px;
                margin-right: 4px;
                font-weight: 500;
            }
            QTabWidget#updateChannelTabs QTabBar::tab:selected {
                background: %1;
                color: %3;
                font-weight: 600;
            }
            QTabWidget#updateChannelTabs QTabBar::tab:hover:!selected {
                background: %12;
            }
            QScrollArea#updateStableScroll, QScrollArea#updatePreviewScroll,
            QWidget#updateStableContent, QWidget#updatePreviewContent {
                background: transparent;
                border: none;
            }
            QLabel#updateReleaseBadge {
                background: %5;
                color: %4;
                border: 1px solid %2;
                border-radius: 6px;
                padding: 1px 7px;
                font-size: 8pt;
                font-weight: 600;
            }
            QLabel#updateReleaseBadge[badgeKind="latest"],
            QLabel#updateReleaseBadge[badgeKind="update"] {
                background: %13;
                color: %17;
                border: 1px solid %17;
            }
            QLabel#updateReleaseBadge[badgeKind="installed"] {
                background: %14;
                color: %7;
                border: 1px solid %7;
            }
            QLabel#updateReleaseBadge[badgeKind="rollback"],
            QLabel#updateReleaseBadge[badgeKind="preview"],
            QLabel#updateReleaseBadge[badgeKind="warning"] {
                background: %15;
                color: %8;
                border: 1px solid %8;
            }
            QFrame#updateAvailableBanner {
                background: %16;
                border: 1px solid %6;
                border-radius: 10px;
                padding: 0px;
            }
            QLabel#updateBannerTitle {
                color: %17;
                font-weight: 700;
                font-size: 9pt;
            }
            QLabel#updateBannerDetail {
                color: %3;
                font-size: 8.5pt;
            }
            QFrame#updateAvailableBanner QPushButton {
                background: %1;
                color: %3;
                border: 1px solid %2;
                border-radius: 5px;
                padding: 3px 10px;
                font-size: 8.5pt;
                font-weight: 600;
            }
            QFrame#updateAvailableBanner QPushButton:hover {
                background: %12;
                border: 1px solid %6;
            }
        )")
                                      .arg(c.cardBg.name(),
                                           c.cardBorder.name(),
                                           c.primaryText.name(),
                                           c.labelText.name(),
                                           c.pillBg.name(),
                                           c.accent.name(),
                                           c.strengthGood.name(),
                                           c.strengthWeak.name(),
                                           c.dangerText.name(),
                                           c.divider.name(),
                                           c.paneBg.name(),
                                           c.hoverBg.name(),
                                           rgbaCss(c.accent, c.dark ? 0.22 : 0.12),
                                           rgbaCss(c.strengthGood, c.dark ? 0.20 : 0.12),
                                           rgbaCss(c.strengthWeak, c.dark ? 0.20 : 0.12),
                                           blend(c.accent, c.cardBg, c.dark ? 0.20 : 0.10).name(),
                                           (c.dark ? c.strengthExcellent : c.accent.darker(115)).name());

        const auto dateFieldsCss = QStringLiteral(R"(
            QPushButton[role="datePlaceholder"] {
                background: %1;
                color: %2;
                border: 1px solid %3;
                border-radius: 6px;
                padding: 5px 8px;
                text-align: left;
                font-weight: 400;
            }
            QPushButton[role="datePlaceholder"]:hover,
            QPushButton[role="datePlaceholder"]:focus {
                background: %4;
                color: %5;
                border: 1px solid %6;
            }
            QLabel[role="dateLegacyNotice"] {
                background: %7;
                color: %8;
                border: 1px solid %8;
                border-radius: 6px;
                padding: 5px 8px;
                font-size: 8.5pt;
            }
            QLabel[role="expiredFieldPill"] {
                background: %9;
                color: %10;
                border: 1px solid %10;
                border-radius: 6px;
                padding: 1px 7px;
                font-size: 8pt;
                font-weight: 600;
            }
            QLabel[role="legacyDatePill"] {
                background: %7;
                color: %8;
                border: 1px solid %8;
                border-radius: 6px;
                padding: 1px 7px;
                font-size: 8pt;
                font-weight: 600;
            }
        )")
                                       .arg(c.paneBg.name(),
                                            c.infoText.name(),
                                            c.cardBorder.name(),
                                            c.hoverBg.name(),
                                            c.primaryText.name(),
                                            c.accent.name(),
                                            rgbaCss(c.strengthWeak, c.dark ? 0.20 : 0.12),
                                            c.strengthWeak.name(),
                                            rgbaCss(c.dangerText, c.dark ? 0.18 : 0.12),
                                            c.dangerText.name());

        return baseCss + menuCss + controlsCss + strengthCss + phase3Css + autoTypeCss + tabCss + clipboardCss + syncCss
               + templateCss + updateCss + dateFieldsCss + buildCalendarStylesheet(c);
    }

    void styleCalendarWidget(QCalendarWidget* calendar, const ModernColors& c)
    {
        if (!calendar) {
            return;
        }
        ensureModernResources();

        calendar->setVerticalHeaderFormat(QCalendarWidget::NoVerticalHeader);
        calendar->setGridVisible(false);

        QTextCharFormat headerFmt;
        headerFmt.setForeground(c.labelText);
        headerFmt.setBackground(c.cardBg);
        headerFmt.setFontWeight(QFont::DemiBold);
        calendar->setHeaderTextFormat(headerFmt);

        QTextCharFormat weekdayFmt;
        weekdayFmt.setForeground(c.primaryText);
        weekdayFmt.setBackground(c.paneBg);
        for (const Qt::DayOfWeek day : {Qt::Monday, Qt::Tuesday, Qt::Wednesday, Qt::Thursday, Qt::Friday}) {
            calendar->setWeekdayTextFormat(day, weekdayFmt);
        }

        // Override Qt's hardcoded red/orange weekend formatting with cohesive muted labelText
        QTextCharFormat weekendFmt;
        weekendFmt.setForeground(c.labelText);
        weekendFmt.setBackground(c.paneBg);
        calendar->setWeekdayTextFormat(Qt::Saturday, weekendFmt);
        calendar->setWeekdayTextFormat(Qt::Sunday, weekendFmt);

        QPalette pal = calendar->palette();
        pal.setColor(QPalette::Window, c.cardBg);
        pal.setColor(QPalette::Base, c.paneBg);
        pal.setColor(QPalette::AlternateBase, c.cardBg);
        pal.setColor(QPalette::Button, c.cardBg);
        pal.setColor(QPalette::WindowText, c.primaryText);
        pal.setColor(QPalette::Text, c.primaryText);
        pal.setColor(QPalette::ButtonText, c.primaryText);
        pal.setColor(QPalette::Disabled, QPalette::Text, c.infoText);
        pal.setColor(QPalette::Disabled, QPalette::WindowText, c.infoText);
        pal.setColor(QPalette::Active, QPalette::Highlight, c.accent);
        pal.setColor(QPalette::Active, QPalette::HighlightedText, c.accentText);
        pal.setColor(QPalette::Inactive, QPalette::Highlight, c.accent);
        pal.setColor(QPalette::Inactive, QPalette::HighlightedText, c.accentText);
        calendar->setPalette(pal);

        if (auto* navBar = calendar->findChild<QWidget*>(QStringLiteral("qt_calendar_navigationbar"))) {
            navBar->setAutoFillBackground(true);
            navBar->setPalette(pal);
        }
        if (auto* view = calendar->findChild<QAbstractItemView*>(QStringLiteral("qt_calendar_calendarview"))) {
            view->setPalette(pal);
        }

        const QString chevronLeft = c.dark ? QStringLiteral(":/modern/icons/chevron-left-dark.svg")
                                           : QStringLiteral(":/modern/icons/chevron-left-light.svg");
        const QString chevronRight = c.dark ? QStringLiteral(":/modern/icons/chevron-right-dark.svg")
                                            : QStringLiteral(":/modern/icons/chevron-right-light.svg");
        if (auto* prevBtn = calendar->findChild<QToolButton*>(QStringLiteral("qt_calendar_prevmonth"))) {
            prevBtn->setIcon(QIcon(chevronLeft));
            prevBtn->setIconSize(QSize(12, 12));
        }
        if (auto* nextBtn = calendar->findChild<QToolButton*>(QStringLiteral("qt_calendar_nextmonth"))) {
            nextBtn->setIcon(QIcon(chevronRight));
            nextBtn->setIconSize(QSize(12, 12));
        }

        QWidget* target =
            (calendar->parentWidget() && calendar->parentWidget()->isWindow()) ? calendar->parentWidget() : calendar;
        const QString css = (target != calendar) ? QStringLiteral("QWidget { background-color: %1; }\n"
                                                                  "QCalendarWidget { border: 1px solid %2; }\n")
                                                           .arg(c.cardBg.name(), c.cardBorder.name())
                                                       + buildCalendarStylesheet(c)
                                                 : buildCalendarStylesheet(c);
        if (target->styleSheet() != css) {
            target->setStyleSheet(css);
        }
        if (target != calendar && !calendar->styleSheet().isEmpty()) {
            calendar->setStyleSheet({});
        }
    }

    void configureDateEditCalendar(QDateTimeEdit* dateEdit)
    {
        if (!dateEdit || !dateEdit->calendarPopup()) {
            return;
        }
        auto* watcher = dateEdit->findChild<CalendarThemeWatcher*>(QStringLiteral("modernCalendarThemeWatcher"),
                                                                   Qt::FindDirectChildrenOnly);
        if (!watcher) {
            watcher = new CalendarThemeWatcher(dateEdit);
        }
        watcher->refresh();
    }
} // namespace ModernTheme

SidebarDelegate::SidebarDelegate(QObject* parent)
    : QStyledItemDelegate(parent)
{
}

void SidebarDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing, true);

    const auto c = ModernTheme::colors(option.palette);
    const auto kind = static_cast<ModernTheme::SidebarKind>(index.data(ModernTheme::KindRole).toInt());
    const bool selected = option.state.testFlag(QStyle::State_Selected);
    const bool hovered = option.state.testFlag(QStyle::State_MouseOver);

    if (kind == ModernTheme::SidebarKind::SectionHeader) {
        const bool collapsible = index.data(ModernTheme::CollapsibleRole).toBool();
        const bool expanded = index.data(ModernTheme::ExpandedRole).toBool();
        const auto headerRect = option.rect.adjusted(2, 4, -2, -1);
        if (collapsible && hovered) {
            painter->setPen(Qt::NoPen);
            painter->setBrush(c.hoverBg);
            painter->drawRoundedRect(headerRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
        }

        const auto contentRect = option.rect.adjusted(10, 6, -10, -2);
        int leftOffset = contentRect.left();
        int rightLimit = contentRect.right();

        if (collapsible) {
            const int cy = contentRect.center().y();
            const int cx = leftOffset + 4;
            QPolygonF chevron;
            if (expanded) {
                chevron << QPointF(cx - 3.5, cy - 2.0) << QPointF(cx + 3.5, cy - 2.0) << QPointF(cx, cy + 2.5);
            } else {
                chevron << QPointF(cx - 2.0, cy - 3.5) << QPointF(cx + 2.5, cy) << QPointF(cx - 2.0, cy + 3.5);
            }
            painter->setPen(Qt::NoPen);
            painter->setBrush(hovered ? c.primaryText : c.infoText);
            painter->drawPolygon(chevron);
            leftOffset += 13;

            const auto countVar = index.data(ModernTheme::CountRole);
            if (countVar.isValid() && countVar.toInt() > 0) {
                const auto countText = QString::number(countVar.toInt());
                auto countFont = option.font;
                countFont.setPointSizeF(std::max(8.0, countFont.pointSizeF() - 1.0));
                painter->setFont(countFont);
                const int countWidth = QFontMetrics(countFont).horizontalAdvance(countText);
                const QRect countRect(rightLimit - countWidth, contentRect.top(), countWidth, contentRect.height());
                painter->setPen(c.infoText);
                painter->drawText(countRect, Qt::AlignRight | Qt::AlignVCenter, countText);
                rightLimit -= countWidth + 6;
            }
        }

        auto font = option.font;
        font.setPointSizeF(std::max(8.0, font.pointSizeF() - 1.0));
        font.setBold(true);
        painter->setFont(font);
        painter->setPen((collapsible && hovered) ? c.primaryText : c.infoText);
        const QRect textRect(leftOffset, contentRect.top(), std::max(0, rightLimit - leftOffset), contentRect.height());
        const auto elided = QFontMetrics(font).elidedText(
            index.data(Qt::DisplayRole).toString().toUpper(), Qt::ElideRight, textRect.width());
        painter->drawText(textRect, Qt::AlignLeft | (collapsible ? Qt::AlignVCenter : Qt::AlignBottom), elided);
        painter->restore();
        return;
    }

    const auto pillRect = option.rect.adjusted(2, 1, -2, -1);
    const bool isAction = (kind == ModernTheme::SidebarKind::Action);

    if (selected && !isAction) {
        const auto fill = option.state.testFlag(QStyle::State_Active) ? c.accent : blend(c.accent, c.paneBg, 0.72);
        painter->setPen(Qt::NoPen);
        painter->setBrush(fill);
        painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
    } else if (hovered) {
        painter->setPen(Qt::NoPen);
        painter->setBrush(c.hoverBg);
        painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
    }

    const auto contentRect = pillRect.adjusted(8, 0, -8, 0);
    int leftOffset = contentRect.left();

    const auto icon = index.data(Qt::DecorationRole).value<QIcon>();
    if (!icon.isNull()) {
        const QSize iconSize(16, 16);
        const QRect iconRect(
            leftOffset, contentRect.center().y() - iconSize.height() / 2, iconSize.width(), iconSize.height());
        icon.paint(painter, iconRect, Qt::AlignCenter, (selected && !isAction) ? QIcon::Selected : QIcon::Normal);
        leftOffset += iconSize.width() + 7;
    }

    int rightLimit = contentRect.right();
    const auto countVar = index.data(ModernTheme::CountRole);
    if (!isAction && countVar.isValid()) {
        const int count = countVar.toInt();
        const auto countText = QString::number(count);
        auto countFont = option.font;
        countFont.setPointSizeF(std::max(8.0, countFont.pointSizeF() - 0.8));
        const bool dangerCount = index.data(ModernTheme::DangerCountRole).toBool() && count > 0;
        const bool warnCount = index.data(ModernTheme::WarnCountRole).toBool() && count > 0;
        if (!selected && (dangerCount || warnCount)) {
            countFont.setWeight(QFont::DemiBold);
        }
        painter->setFont(countFont);
        const QFontMetrics countFm(countFont);
        const int countWidth = countFm.horizontalAdvance(countText);
        const QRect countRect(rightLimit - countWidth, contentRect.top(), countWidth, contentRect.height());
        if (selected) {
            painter->setPen(blend(c.accentText, c.accent, 0.82));
        } else if (dangerCount) {
            painter->setPen(c.dangerText);
        } else if (warnCount) {
            painter->setPen(c.strengthWeak);
        } else {
            painter->setPen(c.infoText);
        }
        painter->drawText(countRect, Qt::AlignRight | Qt::AlignVCenter, countText);
        rightLimit -= countWidth + 8;
    }

    auto textFont = option.font;
    if (isAction) {
        textFont.setPointSizeF(std::max(8.5, textFont.pointSizeF() - 0.3));
        textFont.setWeight(QFont::Medium);
    } else if (selected) {
        textFont.setWeight(QFont::DemiBold);
    }
    painter->setFont(textFont);
    if (isAction) {
        painter->setPen(hovered ? c.accent : c.labelText);
    } else {
        painter->setPen(selected ? c.accentText : c.primaryText);
    }
    const QRect textRect(leftOffset, contentRect.top(), std::max(0, rightLimit - leftOffset), contentRect.height());
    const auto elided =
        QFontMetrics(textFont).elidedText(index.data(Qt::DisplayRole).toString(), Qt::ElideRight, textRect.width());
    painter->drawText(textRect, Qt::AlignLeft | Qt::AlignVCenter, elided);

    painter->restore();
}

QSize SidebarDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    const auto kind = static_cast<ModernTheme::SidebarKind>(index.data(ModernTheme::KindRole).toInt());
    const bool collapsible = index.data(ModernTheme::CollapsibleRole).toBool();
    const int height = (kind == ModernTheme::SidebarKind::SectionHeader) ? (collapsible ? 28 : 26) : 30;
    return QSize(option.rect.width(), height);
}

EntryListDelegate::EntryListDelegate(QObject* parent)
    : QStyledItemDelegate(parent)
{
}

void EntryListDelegate::setCompactMode(bool compact)
{
    m_compact = compact;
}

bool EntryListDelegate::compactMode() const
{
    return m_compact;
}

void EntryListDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing, true);

    const auto c = ModernTheme::colors(option.palette);
    const bool selected = option.state.testFlag(QStyle::State_Selected);
    const bool hovered = option.state.testFlag(QStyle::State_MouseOver);
    const auto itemRect = option.rect.adjusted(2, m_compact ? 1 : 2, -2, m_compact ? -1 : -2);

    if (selected) {
        const auto fill = option.state.testFlag(QStyle::State_Active) ? c.accent : blend(c.accent, c.paneBg, 0.72);
        painter->setPen(Qt::NoPen);
        painter->setBrush(fill);
        painter->drawRoundedRect(itemRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
    } else if (hovered) {
        painter->setPen(Qt::NoPen);
        painter->setBrush(c.hoverBg);
        painter->drawRoundedRect(itemRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
    }

    const auto contentRect = m_compact ? itemRect.adjusted(6, 2, -6, -2) : itemRect.adjusted(8, 6, -8, -6);

    const int tileSize = m_compact ? 26 : 32;
    const QRect tileRect(contentRect.left(), contentRect.center().y() - tileSize / 2, tileSize, tileSize);
    painter->setPen(selected ? blend(c.accentText, c.accent, 0.25) : c.cardBorder);
    painter->setBrush(selected ? blend(c.accentText, c.accent, 0.16) : c.pillBg);
    painter->drawRoundedRect(tileRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);

    const auto pixmap = index.data(ModernTheme::IconPixmapRole).value<QPixmap>();
    if (!pixmap.isNull()) {
        const int pixmapSize = m_compact ? 16 : 20;
        const bool exactFit = (pixmap.width() == pixmapSize && pixmap.height() <= pixmapSize)
                              || (pixmap.height() == pixmapSize && pixmap.width() <= pixmapSize);
        const auto scaled =
            exactFit ? pixmap : pixmap.scaled(pixmapSize, pixmapSize, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        const QPoint topLeft(tileRect.center().x() - scaled.width() / 2, tileRect.center().y() - scaled.height() / 2);
        painter->drawPixmap(topLeft, scaled);
    }

    // Right-aligned compact badges (Favorite star, EXP, 2FA)
    int rightEdge = contentRect.right();
    if (index.data(ModernTheme::IsFavoriteRole).toBool()) {
        constexpr double pi = 3.14159265358979323846;
        const qreal rOuter = m_compact ? 5.2 : 6.0;
        const qreal rInner = rOuter * 0.44;
        const qreal cx = rightEdge - rOuter - 1.0;
        const qreal cy = contentRect.center().y();
        QPolygonF star;
        star.reserve(10);
        for (int i = 0; i < 10; ++i) {
            const qreal angle = -pi / 2.0 + i * (pi / 5.0);
            const qreal r = (i % 2 == 0) ? rOuter : rInner;
            star << QPointF(cx + r * std::cos(angle), cy + r * std::sin(angle));
        }
        painter->setPen(selected ? blend(c.accentText, c.accent, 0.20) : QColor(QStringLiteral("#d97706")));
        painter->setBrush(selected ? c.accentText : QColor(QStringLiteral("#f59e0b")));
        painter->drawPolygon(star);
        rightEdge -= qRound(rOuter * 2.0) + 6;
    }

    auto badgeFont = option.font;
    badgeFont.setPointSizeF(std::max(7.5, badgeFont.pointSizeF() - 1.5));
    badgeFont.setWeight(QFont::DemiBold);
    const QFontMetrics badgeFm(badgeFont);

    const auto drawBadge = [&](const QString& text, const QColor& fg, const QColor& bg, const QColor& border) {
        const int w = badgeFm.horizontalAdvance(text) + 12;
        const int h = badgeFm.height() + 4;
        const QRect badgeRect(rightEdge - w, contentRect.center().y() - h / 2, w, h);
        painter->setPen(border);
        painter->setBrush(bg);
        painter->drawRoundedRect(badgeRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
        painter->setFont(badgeFont);
        painter->setPen(fg);
        painter->drawText(badgeRect, Qt::AlignCenter, text);
        rightEdge -= w + 5;
    };

    if (index.data(ModernTheme::HasTotpRole).toBool()) {
        drawBadge(QStringLiteral("2FA"),
                  selected ? c.accentText : c.labelText,
                  selected ? blend(c.accentText, c.accent, 0.18) : c.pillBg,
                  selected ? blend(c.accentText, c.accent, 0.35) : c.cardBorder);
    }
    if (index.data(ModernTheme::ExpiredRole).toBool()) {
        drawBadge(QStringLiteral("EXP"),
                  selected ? c.accentText : c.dangerText,
                  selected ? blend(c.accentText, c.accent, 0.18) : c.dangerBg,
                  selected ? blend(c.accentText, c.accent, 0.35) : c.dangerText);
    }

    const int textLeft = tileRect.right() + (m_compact ? 8 : 10);
    const int textWidth = std::max(0, rightEdge - textLeft);

    auto titleFont = option.font;
    titleFont.setWeight(QFont::DemiBold);
    if (m_compact) {
        titleFont.setPointSizeF(std::max(8.5, titleFont.pointSizeF() - 0.5));
    }
    auto subFont = option.font;
    subFont.setPointSizeF(std::max(7.5, subFont.pointSizeF() - (m_compact ? 1.2 : 0.8)));

    const int halfH = contentRect.height() / 2;
    const QRect titleRect(textLeft, contentRect.top(), textWidth, halfH);
    const QRect subRect(textLeft, contentRect.top() + halfH, textWidth, contentRect.height() - halfH);

    painter->setFont(titleFont);
    painter->setPen(selected ? c.accentText : c.primaryText);
    const auto title = index.data(ModernTheme::TitleRole).toString();
    painter->drawText(titleRect,
                      Qt::AlignLeft | Qt::AlignBottom,
                      QFontMetrics(titleFont).elidedText(title, Qt::ElideRight, textWidth));

    const auto subtitle = index.data(ModernTheme::SubtitleRole).toString();
    if (!subtitle.isEmpty()) {
        painter->setFont(subFont);
        painter->setPen(selected ? blend(c.accentText, c.accent, 0.82) : c.infoText);
        painter->drawText(subRect,
                          Qt::AlignLeft | Qt::AlignTop,
                          QFontMetrics(subFont).elidedText(subtitle, Qt::ElideRight, textWidth));
    }

    painter->restore();
}

QSize EntryListDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& /*index*/) const
{
    return QSize(option.rect.width(), m_compact ? 40 : 54);
}
