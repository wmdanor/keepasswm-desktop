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

#ifndef KEEPASSXC_GUI2_FLOWLAYOUT_H
#define KEEPASSXC_GUI2_FLOWLAYOUT_H

#include <QLayout>
#include <QList>
#include <QRect>
#include <QSize>
#include <QWidget>

#include <algorithm>

/**
 * Wrapping horizontal flow layout used by Modern UI tags, action bars, and policy pills
 * so buttons wrap gracefully across narrow panes without introducing horizontal scrollbars.
 */
class FlowLayout final : public QLayout
{
public:
    explicit FlowLayout(int hSpacing = 6, int vSpacing = 6, QWidget* parent = nullptr)
        : QLayout(parent)
        , m_hSpace(hSpacing)
        , m_vSpace(vSpacing)
    {
    }

    ~FlowLayout() override
    {
        QLayoutItem* item = nullptr;
        while ((item = takeAt(0)) != nullptr) {
            delete item;
        }
    }

    void addItem(QLayoutItem* item) override
    {
        m_items.append(item);
    }

    int count() const override
    {
        return m_items.size();
    }

    QLayoutItem* itemAt(int index) const override
    {
        return m_items.value(index);
    }

    QLayoutItem* takeAt(int index) override
    {
        if (index >= 0 && index < m_items.size()) {
            return m_items.takeAt(index);
        }
        return nullptr;
    }

    Qt::Orientations expandingDirections() const override
    {
        return {};
    }

    bool hasHeightForWidth() const override
    {
        return true;
    }

    int heightForWidth(int width) const override
    {
        return doLayout(QRect(0, 0, width, 0), true);
    }

    void setGeometry(const QRect& rect) override
    {
        QLayout::setGeometry(rect);
        doLayout(rect, false);
    }

    QSize sizeHint() const override
    {
        return minimumSize();
    }

    QSize minimumSize() const override
    {
        QSize size;
        for (const auto* item : m_items) {
            size = size.expandedTo(item->minimumSize());
        }
        const auto margins = contentsMargins();
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
        return size;
    }

private:
    int doLayout(const QRect& rect, bool testOnly) const
    {
        int left = 0;
        int top = 0;
        int right = 0;
        int bottom = 0;
        getContentsMargins(&left, &top, &right, &bottom);
        const auto effectiveRect = rect.adjusted(left, top, -right, -bottom);
        int x = effectiveRect.x();
        int y = effectiveRect.y();
        int lineHeight = 0;

        for (auto* item : m_items) {
            // Skip hidden children so invisible widgets do not occupy spacing slots
            if (auto* w = item->widget(); w && w->isHidden()) {
                continue;
            }
            const auto itemSize = item->sizeHint();
            int nextX = x + itemSize.width() + m_hSpace;
            if (nextX - m_hSpace > effectiveRect.right() && lineHeight > 0) {
                x = effectiveRect.x();
                y += lineHeight + m_vSpace;
                nextX = x + itemSize.width() + m_hSpace;
                lineHeight = 0;
            }
            if (!testOnly) {
                item->setGeometry(QRect(QPoint(x, y), itemSize));
            }
            x = nextX;
            lineHeight = std::max(lineHeight, itemSize.height());
        }
        return y + lineHeight - rect.y() + bottom;
    }

    QList<QLayoutItem*> m_items;
    int m_hSpace;
    int m_vSpace;
};

#endif // KEEPASSXC_GUI2_FLOWLAYOUT_H
