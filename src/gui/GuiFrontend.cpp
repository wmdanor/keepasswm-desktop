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

#include "GuiFrontend.h"

#include "core/Config.h"
#include "core/Database.h"

#include <QCoreApplication>
#include <QPointer>
#include <QWidget>

namespace
{
    QPointer<GuiFrontendHost>& activeHostStorage()
    {
        static QPointer<GuiFrontendHost> host;
        return host;
    }

    QString normalizeId(const QString& id)
    {
        return id.trimmed().toLower();
    }

    QVector<GuiFrontendDescriptor>& registryStorage()
    {
        static QVector<GuiFrontendDescriptor> registry;
        return registry;
    }

    void ensureClassicEntry(QVector<GuiFrontendDescriptor>& registry)
    {
        const auto classic = GuiFrontendRegistry::classicId();
        for (const auto& entry : registry) {
            if (entry.id == classic) {
                return;
            }
        }
        registry.prepend({classic, QCoreApplication::translate("GuiFrontend", "Classic"), {}});
    }
} // namespace

QString GuiFrontendRegistry::classicId()
{
    return QStringLiteral("classic");
}

void GuiFrontendRegistry::registerFrontend(GuiFrontendDescriptor descriptor)
{
    descriptor.id = normalizeId(descriptor.id);
    if (descriptor.id.isEmpty()) {
        return;
    }
    if (descriptor.displayName.trimmed().isEmpty()) {
        descriptor.displayName = descriptor.id;
    }

    auto& registry = registryStorage();
    ensureClassicEntry(registry);
    for (auto& existing : registry) {
        if (existing.id == descriptor.id) {
            existing = std::move(descriptor);
            return;
        }
    }
    registry.append(std::move(descriptor));
}

void GuiFrontendRegistry::unregisterFrontend(const QString& id)
{
    const auto normalized = normalizeId(id);
    if (normalized.isEmpty()) {
        return;
    }
    auto& registry = registryStorage();
    for (int i = 0; i < registry.size(); ++i) {
        if (registry.at(i).id == normalized) {
            registry.removeAt(i);
            return;
        }
    }
}

QVector<GuiFrontendDescriptor> GuiFrontendRegistry::frontends()
{
    auto& registry = registryStorage();
    ensureClassicEntry(registry);
    return registry;
}

const GuiFrontendDescriptor* GuiFrontendRegistry::find(const QString& id)
{
    const auto normalized = normalizeId(id);
    if (normalized.isEmpty()) {
        return nullptr;
    }
    auto& registry = registryStorage();
    ensureClassicEntry(registry);
    for (const auto& entry : registry) {
        if (entry.id == normalized) {
            return &entry;
        }
    }
    return nullptr;
}

bool GuiFrontendRegistry::hasMultipleFrontends()
{
    return frontends().size() > 1;
}

QString GuiFrontendRegistry::resolveId(const QString& envOverride, const QString& configuredId)
{
    const auto env = normalizeId(envOverride);
    if (!env.isEmpty() && find(env)) {
        return env;
    }
    const auto configured = normalizeId(configuredId);
    if (!configured.isEmpty() && find(configured)) {
        return configured;
    }
    if (find(classicId())) {
        return classicId();
    }
    const auto list = frontends();
    return !list.isEmpty() ? list.constFirst().id : classicId();
}

QString GuiFrontendRegistry::resolveId()
{
    const auto configured = config() ? config()->get(Config::GUI_Interface).toString() : QString();
    return resolveId(qEnvironmentVariable("KEEPASSXC_GUI"), configured);
}

bool GuiFrontendRegistry::isOverriddenByEnv()
{
    const auto env = normalizeId(qEnvironmentVariable("KEEPASSXC_GUI"));
    return !env.isEmpty() && find(env) != nullptr;
}

void GuiFrontendRegistry::persistId(const QString& id)
{
    const auto normalized = normalizeId(id);
    const auto resolved = (!normalized.isEmpty() && find(normalized)) ? normalized : classicId();
    if (config()) {
        config()->set(Config::GUI_Interface, resolved);
        config()->sync();
    }
    qunsetenv("KEEPASSXC_GUI");
}

QString GuiFrontendRegistry::defaultAppId()
{
    return QStringLiteral("org.keepassxc.KeePassXC");
}

QString GuiFrontendRegistry::sanitizeAppId(const QString& candidate)
{
    const QString fallback = defaultAppId();
    const QString trimmed = candidate.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 64) {
        return fallback;
    }

    const QStringList segments = trimmed.split(QLatin1Char('.'));
    if (segments.size() < 2) {
        return fallback;
    }

    for (const QString& segment : segments) {
        if (segment.isEmpty()) {
            return fallback;
        }
        const ushort first = segment.front().unicode();
        const bool firstIsAsciiAlpha = (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z');
        if (!firstIsAsciiAlpha || segment.back() == QLatin1Char('-')) {
            return fallback;
        }
        for (const QChar ch : segment) {
            const ushort u = ch.unicode();
            const bool isAsciiAlpha = (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z');
            const bool isAsciiDigit = (u >= '0' && u <= '9');
            if (!isAsciiAlpha && !isAsciiDigit && u != '_' && u != '-') {
                return fallback;
            }
        }
    }

    return trimmed;
}

GuiFrontendHost::GuiFrontendHost(Callbacks callbacks, QObject* parent)
    : QObject(parent)
    , m_callbacks(std::move(callbacks))
{
}

GuiFrontendHost::~GuiFrontendHost()
{
    if (activeHostStorage() == this) {
        activeHostStorage() = nullptr;
    }
}

GuiFrontendHost* GuiFrontendHost::activeHost()
{
    return activeHostStorage();
}

void GuiFrontendHost::setActiveHost(GuiFrontendHost* host)
{
    activeHostStorage() = host;
}

QWidget* GuiFrontendHost::window() const
{
    return m_callbacks.window ? m_callbacks.window() : nullptr;
}

bool GuiFrontendHost::isMinimized() const
{
    return m_callbacks.isMinimized ? m_callbacks.isMinimized() : false;
}

bool GuiFrontendHost::isHidden() const
{
    return m_callbacks.isHidden ? m_callbacks.isHidden() : false;
}

bool GuiFrontendHost::isMinimizedToSystemTray() const
{
    return m_callbacks.isMinimizedToSystemTray ? m_callbacks.isMinimizedToSystemTray() : false;
}

void GuiFrontendHost::bringToFront()
{
    if (m_callbacks.bringToFront) {
        m_callbacks.bringToFront();
    }
}

void GuiFrontendHost::minimizeOrHide()
{
    if (m_callbacks.minimizeOrHide) {
        m_callbacks.minimizeOrHide();
    }
}

void GuiFrontendHost::showMinimized()
{
    if (m_callbacks.showMinimized) {
        m_callbacks.showMinimized();
    }
}

void GuiFrontendHost::hideWindow()
{
    if (m_callbacks.hideWindow) {
        m_callbacks.hideWindow();
    }
}

void GuiFrontendHost::lowerWindow()
{
    if (m_callbacks.lowerWindow) {
        m_callbacks.lowerWindow();
    }
}

void GuiFrontendHost::closeModalWindow()
{
    if (m_callbacks.closeModalWindow) {
        m_callbacks.closeModalWindow();
    }
}

bool GuiFrontendHost::isDatabaseOpened() const
{
    return m_callbacks.isDatabaseOpened ? m_callbacks.isDatabaseOpened() : false;
}

QSharedPointer<Database> GuiFrontendHost::activeDatabase() const
{
    return m_callbacks.activeDatabase ? m_callbacks.activeDatabase() : QSharedPointer<Database>{};
}

QList<QSharedPointer<Database>> GuiFrontendHost::openDatabases() const
{
    return m_callbacks.openDatabases ? m_callbacks.openDatabases() : QList<QSharedPointer<Database>>{};
}

void GuiFrontendHost::lockDatabase()
{
    if (m_callbacks.lockDatabase) {
        m_callbacks.lockDatabase();
    }
}

void GuiFrontendHost::notifyDatabaseMutated()
{
    if (m_callbacks.notifyDatabaseMutated) {
        m_callbacks.notifyDatabaseMutated();
    }
}

bool GuiFrontendHost::hasAutoTypeDialogFactory() const
{
    return static_cast<bool>(m_callbacks.createAutoTypeDialog);
}

QDialog*
GuiFrontendHost::createAutoTypeDialog(const QList<QPair<Entry*, QString>>& matches,
                                      const QList<QSharedPointer<Database>>& dbs,
                                      const QPair<Entry*, QString>& lastMatch,
                                      const QString& windowTitle,
                                      const QString& search,
                                      std::function<void(const QPair<Entry*, QString>&, bool)> onMatchActivated)
{
    if (!m_callbacks.createAutoTypeDialog) {
        return nullptr;
    }
    return m_callbacks.createAutoTypeDialog(matches, dbs, lastMatch, windowTitle, search, std::move(onMatchActivated));
}

void GuiFrontendHost::emitDatabaseUnlocked()
{
    emit databaseUnlocked();
}

void GuiFrontendHost::emitDatabaseLocked()
{
    emit databaseLocked();
}

void GuiFrontendHost::emitActiveDatabaseChanged()
{
    emit activeDatabaseChanged();
}

void GuiFrontendHost::emitDatabaseUnlockFinished(bool accepted)
{
    emit databaseUnlockFinished(accepted);
}
