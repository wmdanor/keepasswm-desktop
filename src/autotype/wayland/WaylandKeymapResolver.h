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

#ifndef KEEPASSXC_WAYLANDKEYMAPRESOLVER_H
#define KEEPASSXC_WAYLANDKEYMAPRESOLVER_H

#include <QChar>
#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>
#include <Qt>

#include <memory>
#include <optional>

struct xkb_context;
struct xkb_keymap;

/**
 * Resolves XKB keysyms and characters to evdev keycodes and physical modifier
 * keycodes for the active KWin Wayland keyboard layout.
 *
 * Using NotifyKeyboardKeycode instead of NotifyKeyboardKeysym bypasses KWin's
 * processKeySym() XKB-mask snapshot/restore path, which otherwise races with
 * grabbed Wayland input methods (e.g. virtual keyboards) and leaves Shift
 * latched ON.
 */
class WaylandKeymapResolver
{
public:
    struct XkbRuleConfig
    {
        QString model;
        QString layout;
        QString variant;
        QString options;

        bool operator==(const XkbRuleConfig& other) const
        {
            return model == other.model && layout == other.layout && variant == other.variant
                   && options == other.options;
        }

        bool operator!=(const XkbRuleConfig& other) const
        {
            return !(*this == other);
        }
    };

    struct ResolvedKey
    {
        int evdevKeycode = -1;
        QVector<int> modifierKeycodes;
    };

    WaylandKeymapResolver();
    ~WaylandKeymapResolver();

    WaylandKeymapResolver(const WaylandKeymapResolver&) = delete;
    WaylandKeymapResolver& operator=(const WaylandKeymapResolver&) = delete;

    bool refreshFromKWin();
    bool loadFromRules(const XkbRuleConfig& rules, quint32 activeLayout, const QStringList& expectedShortNames = {});
    void clear();

    bool isActive() const;
    quint32 activeLayout() const;

    std::optional<ResolvedKey> resolveChar(QChar ch, Qt::KeyboardModifiers extraModifiers = Qt::NoModifier) const;
    std::optional<ResolvedKey> resolveKeysym(quint32 keysym,
                                             Qt::KeyboardModifiers extraModifiers = Qt::NoModifier) const;

    static XkbRuleConfig parseKxkbrcContent(const QString& content);

private:
    struct XkbContextDeleter
    {
        void operator()(xkb_context* ctx) const noexcept;
    };

    struct XkbKeymapDeleter
    {
        void operator()(xkb_keymap* keymap) const noexcept;
    };

    bool compileKeymapIfNeeded(const XkbRuleConfig& rules);
    bool validateExpectedLayouts(const XkbRuleConfig& rules,
                                 quint32 activeLayout,
                                 const QStringList& expectedShortNames) const;
    void cacheModifierIndices();
    void discoverModifierKeycodes(quint32 activeLayout);
    quint32 extraModifiersMask(Qt::KeyboardModifiers extraModifiers) const;

    std::unique_ptr<xkb_context, XkbContextDeleter> m_context;
    std::unique_ptr<xkb_keymap, XkbKeymapDeleter> m_keymap;
    XkbRuleConfig m_cachedRules;
    quint32 m_activeLayout = 0;
    bool m_active = false;

    quint32 m_shiftMod = UINT32_MAX;
    quint32 m_lockMod = UINT32_MAX;
    quint32 m_ctrlMod = UINT32_MAX;
    quint32 m_altMod = UINT32_MAX;
    quint32 m_mod2Mod = UINT32_MAX;
    quint32 m_logoMod = UINT32_MAX;

    QHash<quint32, int> m_modBitToEvdevKeycode;
};

#endif // KEEPASSXC_WAYLANDKEYMAPRESOLVER_H
