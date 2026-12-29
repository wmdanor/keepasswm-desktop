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
    enum class SingleRowMode
    {
        LeftAligned,
        StretchFirst,
        RightAlignLast,
    };

    explicit FlowLayout(int hSpacing = 6, int vSpacing = 6, QWidget* parent = nullptr)
        : QLayout(parent)
        , m_hSpace(hSpacing)
        , m_vSpace(vSpacing)
    {
    }

    void setSingleRowMode(SingleRowMode mode)
    {
        m_singleRowMode = mode;
        invalidate();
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
            if (const auto* w = item->widget(); w && w->isHidden()) {
                continue;
            }
            size = size.expandedTo(item->minimumSize());
        }
        const auto margins = contentsMargins();
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
        return size;
    }

private:
    struct PlacedItem
    {
        QLayoutItem* item = nullptr;
        QRect geom;
        int row = 0;
    };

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
        int currentRow = 0;

        QList<PlacedItem> placed;
        QList<int> rowHeights;
        if (!testOnly) {
            placed.reserve(m_items.size());
        }

        for (auto* item : m_items) {
            // Skip hidden children so invisible widgets do not occupy spacing slots
            if (auto* w = item->widget(); w && w->isHidden()) {
                continue;
            }
            QSize itemSize = item->sizeHint();
            if (effectiveRect.width() > 0 && itemSize.width() > effectiveRect.width()) {
                itemSize.setWidth(std::max(item->minimumSize().width(), effectiveRect.width()));
            }
            int nextX = x + itemSize.width() + m_hSpace;
            if (nextX - m_hSpace > effectiveRect.right() + 1 && lineHeight > 0) {
                rowHeights.append(lineHeight);
                ++currentRow;
                x = effectiveRect.x();
                y += lineHeight + m_vSpace;
                nextX = x + itemSize.width() + m_hSpace;
                lineHeight = 0;
            }
            if (!testOnly) {
                placed.append({item, QRect(QPoint(x, y), itemSize), currentRow});
            }
            x = nextX;
            lineHeight = std::max(lineHeight, itemSize.height());
        }

        if (lineHeight > 0) {
            rowHeights.append(lineHeight);
        }

        if (!testOnly && !placed.isEmpty()) {
            const bool singleRow = (rowHeights.size() == 1);
            if (singleRow && placed.size() >= 2) {
                const int extra = effectiveRect.right() - placed.last().geom.right();
                if (extra > 0) {
                    if (m_singleRowMode == SingleRowMode::StretchFirst) {
                        placed[0].geom.setWidth(placed[0].geom.width() + extra);
                        for (int i = 1; i < placed.size(); ++i) {
                            placed[i].geom.translate(extra, 0);
                        }
                    } else if (m_singleRowMode == SingleRowMode::RightAlignLast) {
                        placed.last().geom.translate(extra, 0);
                    }
                }
            } else if (!singleRow && m_singleRowMode == SingleRowMode::StretchFirst && placed.size() >= 2
                       && placed[1].row > 0 && effectiveRect.width() > placed[0].geom.width()) {
                placed[0].geom.setWidth(effectiveRect.width());
            }

            for (auto& entry : placed) {
                const int rowH = rowHeights.value(entry.row, entry.geom.height());
                const int dy = std::max(0, (rowH - entry.geom.height()) / 2);
                entry.geom.translate(0, dy);
                entry.item->setGeometry(entry.geom);
            }
        }
        return y + lineHeight - rect.y() + bottom;
    }

    QList<QLayoutItem*> m_items;
    int m_hSpace;
    int m_vSpace;
    SingleRowMode m_singleRowMode = SingleRowMode::LeftAligned;
};

#endif // KEEPASSXC_GUI2_FLOWLAYOUT_H
