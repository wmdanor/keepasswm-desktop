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

#include "WaylandKeymapResolver.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusReply>
#include <QFile>
#include <QSet>
#include <QStandardPaths>
#include <QVariantMap>

#include <array>
#include <xkbcommon/xkbcommon.h>

namespace
{
    constexpr xkb_keycode_t s_evdevOffset = 8;
    constexpr int s_maxModMasks = 16;

    // Prefer canonical left/right physical modifier keys before scanning the rest of the keymap
    // (for example, so ctrl:swapcaps maps Control to KEY_RIGHTCTRL instead of KEY_CAPSLOCK).
    constexpr std::array<int, 9> s_preferredModifierEvdevs = {
        42, // KEY_LEFTSHIFT
        54, // KEY_RIGHTSHIFT
        29, // KEY_LEFTCTRL
        97, // KEY_RIGHTCTRL
        56, // KEY_LEFTALT
        100, // KEY_RIGHTALT (AltGr on ISO layouts)
        125, // KEY_LEFTMETA
        126, // KEY_RIGHTMETA
        58, // KEY_CAPSLOCK
    };

    const auto s_kwinKeyboardService = QStringLiteral("org.kde.keyboard");
    const auto s_kwinLayoutsPath = QStringLiteral("/Layouts");
    const auto s_kwinLayoutsInterface = QStringLiteral("org.kde.KeyboardLayouts");

    struct XkbStateDeleter
    {
        void operator()(xkb_state* state) const noexcept
        {
            if (state) {
                xkb_state_unref(state);
            }
        }
    };

    using XkbStatePtr = std::unique_ptr<xkb_state, XkbStateDeleter>;

    int countBits(quint32 value)
    {
        int count = 0;
        while (value != 0) {
            value &= (value - 1);
            ++count;
        }
        return count;
    }

    quint32 modBit(xkb_mod_index_t index)
    {
        if (index == XKB_MOD_INVALID || index >= 32) {
            return 0;
        }
        return 1u << index;
    }

    bool isTruthyIniValue(const QString& value)
    {
        const QString normalized = value.trimmed().toLower();
        return normalized == QLatin1String("true") || normalized == QLatin1String("1");
    }

    void applyEnvFallbacks(WaylandKeymapResolver::XkbRuleConfig& rules)
    {
        if (rules.model.isEmpty()) {
            rules.model = qEnvironmentVariable("XKB_DEFAULT_MODEL");
        }
        if (rules.layout.isEmpty()) {
            rules.layout = qEnvironmentVariable("XKB_DEFAULT_LAYOUT");
            if (rules.variant.isEmpty()) {
                rules.variant = qEnvironmentVariable("XKB_DEFAULT_VARIANT");
            }
        }
        if (rules.options.isEmpty()) {
            rules.options = qEnvironmentVariable("XKB_DEFAULT_OPTIONS");
        }
    }

    WaylandKeymapResolver::XkbRuleConfig loadRulesFromKxkbrc()
    {
        const QString path =
            QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + QStringLiteral("/kxkbrc");
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            return {};
        }
        const QString content = QString::fromUtf8(file.readAll());
        return WaylandKeymapResolver::parseKxkbrcContent(content);
    }

    bool loadRulesFromLocale1(WaylandKeymapResolver::XkbRuleConfig& rules)
    {
        auto systemBus = QDBusConnection::systemBus();
        if (!systemBus.isConnected()) {
            return false;
        }

        QDBusMessage msg = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.locale1"),
                                                          QStringLiteral("/org/freedesktop/locale1"),
                                                          QStringLiteral("org.freedesktop.DBus.Properties"),
                                                          QStringLiteral("GetAll"));
        msg << QStringLiteral("org.freedesktop.locale1");

        QDBusReply<QVariantMap> reply = systemBus.call(msg);
        if (!reply.isValid()) {
            return false;
        }

        const QVariantMap props = reply.value();
        const QString model = props.value(QStringLiteral("X11Model")).toString().trimmed();
        if (!model.isEmpty()) {
            rules.model = model;
        }
        rules.layout = props.value(QStringLiteral("X11Layout")).toString().trimmed();
        rules.variant = props.value(QStringLiteral("X11Variant")).toString().trimmed();
        rules.options = props.value(QStringLiteral("X11Options")).toString().trimmed();
        return !rules.layout.isEmpty();
    }

    bool queryKWinActiveLayout(QDBusConnection& bus, quint32& activeLayout)
    {
        QDBusMessage msg = QDBusMessage::createMethodCall(
            s_kwinKeyboardService, s_kwinLayoutsPath, s_kwinLayoutsInterface, QStringLiteral("getLayout"));
        QDBusReply<uint> reply = bus.call(msg);
        if (!reply.isValid()) {
            return false;
        }
        activeLayout = reply.value();
        return true;
    }

    QStringList queryKWinLayoutShortNames(QDBusConnection& bus)
    {
        QDBusMessage msg = QDBusMessage::createMethodCall(
            s_kwinKeyboardService, s_kwinLayoutsPath, s_kwinLayoutsInterface, QStringLiteral("getLayoutsList"));
        QDBusMessage reply = bus.call(msg);
        if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
            return {};
        }

        const QVariant firstArg = reply.arguments().first();
        if (!firstArg.canConvert<QDBusArgument>()) {
            return {};
        }

        QStringList shortNames;
        const auto listArg = firstArg.value<QDBusArgument>();
        if (listArg.currentType() != QDBusArgument::ArrayType) {
            return {};
        }

        listArg.beginArray();
        while (!listArg.atEnd()) {
            if (listArg.currentType() != QDBusArgument::StructureType) {
                return {};
            }
            QString shortName;
            QString displayName;
            QString longName;
            listArg.beginStructure();
            listArg >> shortName >> displayName >> longName;
            listArg.endStructure();
            shortNames.append(shortName.trimmed());
        }
        listArg.endArray();
        return shortNames;
    }

    bool hasNonEmptyEntry(const QStringList& list)
    {
        for (const QString& item : list) {
            if (!item.trimmed().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    bool probeModifierBit(xkb_keymap* keymap, quint32 activeLayout, xkb_keycode_t keycode, quint32& bitIndexOut)
    {
        XkbStatePtr state(xkb_state_new(keymap));
        if (!state) {
            return false;
        }
        xkb_state_update_mask(state.get(), 0, 0, 0, 0, 0, activeLayout);
        xkb_state_update_key(state.get(), keycode, XKB_KEY_DOWN);

        const xkb_mod_mask_t depressed = xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_DEPRESSED);
        const xkb_mod_mask_t locked = xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_LOCKED);
        if (locked != 0 || depressed == 0 || (depressed & (depressed - 1)) != 0) {
            return false;
        }

        quint32 mask = depressed;
        quint32 bitIndex = 0;
        while ((mask & 1u) == 0u && bitIndex < 32) {
            mask >>= 1u;
            ++bitIndex;
        }
        if (bitIndex >= 32) {
            return false;
        }
        bitIndexOut = bitIndex;
        return true;
    }

    struct KeyCandidate
    {
        int modCount = 0;
        xkb_level_index_t level = 0;
        int evdevKeycode = -1;
        quint32 modMask = 0;
    };

    bool isBetterCandidate(const KeyCandidate& candidate, const std::optional<KeyCandidate>& currentBest)
    {
        if (!currentBest.has_value()) {
            return true;
        }
        if (candidate.modCount != currentBest->modCount) {
            return candidate.modCount < currentBest->modCount;
        }
        if (candidate.level != currentBest->level) {
            return candidate.level < currentBest->level;
        }
        return candidate.evdevKeycode < currentBest->evdevKeycode;
    }

    bool levelContainsKeysym(xkb_keymap* keymap,
                             xkb_keycode_t keycode,
                             xkb_layout_index_t layout,
                             xkb_level_index_t level,
                             xkb_keysym_t targetSym)
    {
        const xkb_keysym_t* syms = nullptr;
        const int numSyms = xkb_keymap_key_get_syms_by_level(keymap, keycode, layout, level, &syms);
        for (int i = 0; i < numSyms; ++i) {
            if (syms[i] == targetSym) {
                return true;
            }
        }
        return false;
    }

    std::optional<quint32> pickMinimalModMask(xkb_keymap* keymap,
                                              xkb_keycode_t keycode,
                                              xkb_layout_index_t layout,
                                              xkb_level_index_t level,
                                              quint32 disallowedMask)
    {
        xkb_mod_mask_t masks[s_maxModMasks];
        const size_t numMasks = xkb_keymap_key_get_mods_for_level(keymap, keycode, layout, level, masks, s_maxModMasks);
        std::optional<quint32> bestMask;
        int bestCount = 0;

        for (size_t i = 0; i < numMasks; ++i) {
            const quint32 mask = masks[i];
            if ((mask & disallowedMask) != 0) {
                continue;
            }
            const int bits = countBits(mask);
            if (!bestMask.has_value() || bits < bestCount) {
                bestMask = mask;
                bestCount = bits;
            }
        }
        return bestMask;
    }
} // namespace

void WaylandKeymapResolver::XkbContextDeleter::operator()(xkb_context* ctx) const noexcept
{
    if (ctx) {
        xkb_context_unref(ctx);
    }
}

void WaylandKeymapResolver::XkbKeymapDeleter::operator()(xkb_keymap* keymap) const noexcept
{
    if (keymap) {
        xkb_keymap_unref(keymap);
    }
}

WaylandKeymapResolver::WaylandKeymapResolver() = default;
WaylandKeymapResolver::~WaylandKeymapResolver() = default;

WaylandKeymapResolver::XkbRuleConfig WaylandKeymapResolver::parseKxkbrcContent(const QString& content)
{
    XkbRuleConfig rules;
    bool inLayoutSection = false;
    bool resetOldOptions = false;
    QString rawOptions;

    const QStringList lines = content.split(QLatin1Char('\n'));
    for (const QString& rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.startsWith(QLatin1Char(';'))) {
            continue;
        }
        if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
            const QString section = line.mid(1, line.size() - 2).trimmed();
            inLayoutSection = (section == QLatin1String("Layout"));
            continue;
        }
        if (!inLayoutSection) {
            continue;
        }

        const int eqPos = line.indexOf(QLatin1Char('='));
        if (eqPos <= 0) {
            continue;
        }
        const QString key = line.left(eqPos).trimmed();
        const QString value = line.mid(eqPos + 1).trimmed();

        if (key == QLatin1String("Model")) {
            rules.model = value;
        } else if (key == QLatin1String("LayoutList")) {
            rules.layout = value;
        } else if (key == QLatin1String("VariantList")) {
            rules.variant = value;
        } else if (key == QLatin1String("Options")) {
            rawOptions = value;
        } else if (key == QLatin1String("ResetOldOptions")) {
            resetOldOptions = isTruthyIniValue(value);
        }
    }

    if (rules.model.isEmpty()) {
        rules.model = QStringLiteral("pc104");
    }
    if (resetOldOptions) {
        rules.options = rawOptions;
    }
    return rules;
}

bool WaylandKeymapResolver::refreshFromKWin()
{
    auto bus = QDBusConnection::sessionBus();
    auto* iface = bus.isConnected() ? bus.interface() : nullptr;
    if (!iface || !iface->isServiceRegistered(s_kwinKeyboardService)) {
        clear();
        return false;
    }

    quint32 activeLayout = 0;
    if (!queryKWinActiveLayout(bus, activeLayout)) {
        clear();
        return false;
    }
    const QStringList kwinShortNames = queryKWinLayoutShortNames(bus);

    XkbRuleConfig rules = loadRulesFromKxkbrc();
    applyEnvFallbacks(rules);
    if (rules.layout.isEmpty()) {
        loadRulesFromLocale1(rules);
        applyEnvFallbacks(rules);
    }

    if (loadFromRules(rules, activeLayout, kwinShortNames)) {
        return true;
    }

    // Retry once using KWin's reported short layout names if kxkbrc/locale1 failed to match.
    if (hasNonEmptyEntry(kwinShortNames)) {
        XkbRuleConfig fallbackRules;
        fallbackRules.model = QStringLiteral("pc104");
        fallbackRules.layout = kwinShortNames.join(QLatin1Char(','));
        if (loadFromRules(fallbackRules, activeLayout, kwinShortNames)) {
            return true;
        }
    }

    clear();
    return false;
}

bool WaylandKeymapResolver::compileKeymapIfNeeded(const XkbRuleConfig& rules)
{
    if (!m_context) {
        m_context.reset(xkb_context_new(XKB_CONTEXT_NO_FLAGS));
        if (!m_context) {
            return false;
        }
        xkb_context_set_log_level(m_context.get(), XKB_LOG_LEVEL_CRITICAL);
    }

    if (m_keymap && rules == m_cachedRules) {
        return true;
    }

    const QByteArray modelBytes = rules.model.trimmed().toUtf8();
    const QByteArray layoutBytes = rules.layout.trimmed().toUtf8();
    const QByteArray variantBytes = rules.variant.trimmed().toUtf8();
    const QByteArray optionsBytes = rules.options.trimmed().toUtf8();

    xkb_rule_names names = {};
    names.model = modelBytes.isEmpty() ? nullptr : modelBytes.constData();
    names.layout = layoutBytes.isEmpty() ? nullptr : layoutBytes.constData();
    names.variant = variantBytes.isEmpty() ? nullptr : variantBytes.constData();
    names.options = optionsBytes.isEmpty() ? nullptr : optionsBytes.constData();

    m_keymap.reset(xkb_keymap_new_from_names(m_context.get(), &names, XKB_KEYMAP_COMPILE_NO_FLAGS));
    if (!m_keymap) {
        return false;
    }

    m_cachedRules = rules;
    cacheModifierIndices();
    return true;
}

bool WaylandKeymapResolver::validateExpectedLayouts(const XkbRuleConfig& rules,
                                                    quint32 activeLayout,
                                                    const QStringList& expectedShortNames) const
{
    if (expectedShortNames.isEmpty()) {
        return true;
    }

    const quint32 numLayouts = xkb_keymap_num_layouts(m_keymap.get());
    if (expectedShortNames.size() != static_cast<int>(numLayouts)) {
        return false;
    }

    const QString expected = expectedShortNames.at(static_cast<int>(activeLayout)).trimmed();
    if (expected.isEmpty()) {
        // KWin splits an empty LayoutList into [""] while loading the default "us" keymap.
        return true;
    }

    const QString trimmedLayout = rules.layout.trimmed();
    const QStringList compiledNames =
        trimmedLayout.isEmpty() ? QStringList{QStringLiteral("us")} : trimmedLayout.split(QLatin1Char(','));
    if (static_cast<int>(activeLayout) >= compiledNames.size()) {
        return false;
    }
    return compiledNames.at(static_cast<int>(activeLayout)).trimmed().compare(expected, Qt::CaseInsensitive) == 0;
}

void WaylandKeymapResolver::cacheModifierIndices()
{
    m_shiftMod = xkb_keymap_mod_get_index(m_keymap.get(), XKB_MOD_NAME_SHIFT);
    m_lockMod = xkb_keymap_mod_get_index(m_keymap.get(), XKB_MOD_NAME_CAPS);
    m_ctrlMod = xkb_keymap_mod_get_index(m_keymap.get(), XKB_MOD_NAME_CTRL);
    m_altMod = xkb_keymap_mod_get_index(m_keymap.get(), XKB_MOD_NAME_ALT);
    if (m_altMod == XKB_MOD_INVALID) {
        m_altMod = xkb_keymap_mod_get_index(m_keymap.get(), "Mod1");
    }
    m_mod2Mod = xkb_keymap_mod_get_index(m_keymap.get(), "Mod2");
    m_logoMod = xkb_keymap_mod_get_index(m_keymap.get(), XKB_MOD_NAME_LOGO);
    if (m_logoMod == XKB_MOD_INVALID) {
        m_logoMod = xkb_keymap_mod_get_index(m_keymap.get(), "Mod4");
    }
}

void WaylandKeymapResolver::discoverModifierKeycodes(quint32 activeLayout)
{
    m_modBitToEvdevKeycode.clear();
    const xkb_keycode_t minKeycode = xkb_keymap_min_keycode(m_keymap.get());
    const xkb_keycode_t maxKeycode = xkb_keymap_max_keycode(m_keymap.get());
    QSet<int> visited;

    auto probeEvdev = [&](int evdev) {
        if (evdev < 0 || visited.contains(evdev)) {
            return;
        }
        const xkb_keycode_t kc = static_cast<xkb_keycode_t>(evdev) + s_evdevOffset;
        if (kc < minKeycode || kc > maxKeycode) {
            return;
        }
        visited.insert(evdev);

        quint32 bitIndex = 0;
        if (probeModifierBit(m_keymap.get(), activeLayout, kc, bitIndex)
            && !m_modBitToEvdevKeycode.contains(bitIndex)) {
            m_modBitToEvdevKeycode.insert(bitIndex, evdev);
        }
    };

    for (int evdev : s_preferredModifierEvdevs) {
        probeEvdev(evdev);
    }
    for (xkb_keycode_t kc = minKeycode; kc <= maxKeycode; ++kc) {
        if (kc >= s_evdevOffset) {
            probeEvdev(static_cast<int>(kc - s_evdevOffset));
        }
    }
}

bool WaylandKeymapResolver::loadFromRules(const XkbRuleConfig& rules,
                                          quint32 activeLayout,
                                          const QStringList& expectedShortNames)
{
    if (!compileKeymapIfNeeded(rules)) {
        clear();
        return false;
    }

    const quint32 numLayouts = xkb_keymap_num_layouts(m_keymap.get());
    if (activeLayout >= numLayouts || !validateExpectedLayouts(rules, activeLayout, expectedShortNames)) {
        clear();
        return false;
    }

    discoverModifierKeycodes(activeLayout);
    m_activeLayout = activeLayout;
    m_active = true;
    return true;
}

void WaylandKeymapResolver::clear()
{
    m_active = false;
    m_activeLayout = 0;
    m_modBitToEvdevKeycode.clear();
}

bool WaylandKeymapResolver::isActive() const
{
    return m_active && m_keymap != nullptr;
}

quint32 WaylandKeymapResolver::activeLayout() const
{
    return m_activeLayout;
}

quint32 WaylandKeymapResolver::extraModifiersMask(Qt::KeyboardModifiers extraModifiers) const
{
    quint32 mask = 0;
    if (extraModifiers & Qt::ShiftModifier) {
        mask |= modBit(m_shiftMod);
    }
    if (extraModifiers & Qt::ControlModifier) {
        mask |= modBit(m_ctrlMod);
    }
    if (extraModifiers & Qt::AltModifier) {
        mask |= modBit(m_altMod);
    }
    if (extraModifiers & Qt::MetaModifier) {
        mask |= modBit(m_logoMod);
    }
    return mask;
}

std::optional<WaylandKeymapResolver::ResolvedKey>
WaylandKeymapResolver::resolveChar(QChar ch, Qt::KeyboardModifiers extraModifiers) const
{
    const xkb_keysym_t keysym = xkb_utf32_to_keysym(ch.unicode());
    return resolveKeysym(static_cast<quint32>(keysym), extraModifiers);
}

std::optional<WaylandKeymapResolver::ResolvedKey>
WaylandKeymapResolver::resolveKeysym(quint32 keysym, Qt::KeyboardModifiers extraModifiers) const
{
    if (!isActive() || keysym == XKB_KEY_NoSymbol) {
        return std::nullopt;
    }

    const quint32 disallowedMask = modBit(m_lockMod) | modBit(m_mod2Mod);
    const xkb_keycode_t minKeycode = xkb_keymap_min_keycode(m_keymap.get());
    const xkb_keycode_t maxKeycode = xkb_keymap_max_keycode(m_keymap.get());
    std::optional<KeyCandidate> best;

    for (xkb_keycode_t kc = minKeycode; kc <= maxKeycode; ++kc) {
        if (kc < s_evdevOffset) {
            continue;
        }
        const xkb_level_index_t numLevels = xkb_keymap_num_levels_for_key(m_keymap.get(), kc, m_activeLayout);
        for (xkb_level_index_t level = 0; level < numLevels; ++level) {
            if (!levelContainsKeysym(m_keymap.get(), kc, m_activeLayout, level, keysym)) {
                continue;
            }
            const auto maskOpt = pickMinimalModMask(m_keymap.get(), kc, m_activeLayout, level, disallowedMask);
            if (!maskOpt.has_value()) {
                continue;
            }
            const KeyCandidate candidate{
                countBits(*maskOpt),
                level,
                static_cast<int>(kc - s_evdevOffset),
                *maskOpt,
            };
            if (isBetterCandidate(candidate, best)) {
                best = candidate;
            }
        }
    }

    if (!best.has_value()) {
        return std::nullopt;
    }

    const quint32 combinedMask = best->modMask | extraModifiersMask(extraModifiers);
    QVector<int> modifierKeycodes;
    for (quint32 bit = 0; bit < 32; ++bit) {
        if ((combinedMask & (1u << bit)) == 0) {
            continue;
        }
        if (!m_modBitToEvdevKeycode.contains(bit)) {
            // Fail closed if any required modifier cannot be pressed via a real keycode.
            return std::nullopt;
        }
        const int modEvdev = m_modBitToEvdevKeycode.value(bit);
        if (modEvdev != best->evdevKeycode && !modifierKeycodes.contains(modEvdev)) {
            modifierKeycodes.append(modEvdev);
        }
    }

    return ResolvedKey{best->evdevKeycode, modifierKeycodes};
}
