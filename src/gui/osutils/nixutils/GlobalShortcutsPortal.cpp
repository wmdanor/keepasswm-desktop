/*
 * Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 or (at your option)
 * version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "GlobalShortcutsPortal.h"

#include "core/Config.h"
#include "gui/GuiFrontend.h"
#include "gui/MainWindow.h"
#include "gui/MessageBox.h"
#include "xdp_globalshortcuts.h"

#include <QDBusServiceWatcher>
#include <QDebug>
#include <QGuiApplication>
#include <QTimer>

Q_GLOBAL_STATIC_WITH_ARGS(OrgFreedesktopPortalGlobalShortcutsInterface,
                          s_shortcutsInterface,
                          ("org.freedesktop.portal.Desktop",
                           "/org/freedesktop/portal/desktop",
                           QDBusConnection::sessionBus()));

using XdpShortcut = QPair<QString, QVariantMap>;
using XdpShortcuts = QList<XdpShortcut>;

GlobalShortcutsPortal::GlobalShortcutsPortal(QObject* parent)
    : DesktopPortal(parent)
{
    m_portalWatcher = new QDBusServiceWatcher(QStringLiteral("org.freedesktop.portal.Desktop"),
                                              QDBusConnection::sessionBus(),
                                              QDBusServiceWatcher::WatchForRegistration,
                                              this);
    connect(m_portalWatcher, &QDBusServiceWatcher::serviceRegistered, this, [this] {
        DesktopPortal::registerHostAppId(QGuiApplication::desktopFileName(), true);
        closeSession();
        m_shortcutsBound = false;
        createSession();
    });

    if (!isAvailable()) {
        return;
    }

    qDBusRegisterMetaType<XdpShortcut>();
    qDBusRegisterMetaType<XdpShortcuts>();

    connect(s_shortcutsInterface,
            &OrgFreedesktopPortalGlobalShortcutsInterface::Activated,
            this,
            [this](const QDBusObjectPath& sessionHandle,
                   const QString& shortcutId,
                   qulonglong timestamp,
                   const QVariantMap& options) {
                Q_UNUSED(timestamp)

                if (!hasSession()) {
                    qWarning() << "Global shortcut activated without session";
                } else if (!isCurrentSession(sessionHandle)) {
                    qWarning() << "Global shortcut activated for wrong session:" << sessionHandle.path()
                               << "!=" << sessionPath().path();
                } else if (shortcutId == "autotype") {
                    const QByteArray activationToken = sanitizeActivationToken(options);
                    if (!activationToken.isEmpty()) {
                        qputenv("XDG_ACTIVATION_TOKEN", activationToken);
                        QTimer::singleShot(1000, this, [activationToken] {
                            if (qgetenv("XDG_ACTIVATION_TOKEN") == activationToken) {
                                qunsetenv("XDG_ACTIVATION_TOKEN");
                            }
                        });
                    }
                    emit globalShortcutTriggered(shortcutId);
                } else {
                    qWarning() << "Unknown global shortcut activated:" << shortcutId;
                }
            });

    connect(s_shortcutsInterface,
            &OrgFreedesktopPortalGlobalShortcutsInterface::ShortcutsChanged,
            this,
            [this](const QDBusObjectPath& sessionHandle, const XdpShortcuts& shortcuts) {
                if (!isCurrentSession(sessionHandle)) {
                    return;
                }
                for (const auto& [id, map] : shortcuts) {
                    const QString desc = map.value(QStringLiteral("trigger_description")).toString();
                    m_shortcutDescriptions.insert(id, desc);
                    emit globalShortcutChanged(id, desc);
                }
            });

    DesktopPortal::registerHostAppId(QGuiApplication::desktopFileName());
    createSession();
}

QByteArray GlobalShortcutsPortal::sanitizeActivationToken(const QVariantMap& options)
{
    const QString raw = options.value(QStringLiteral("activation_token")).toString().trimmed();
    if (raw.isEmpty() || raw.size() > 1024) {
        return {};
    }
    const QByteArray bytes = raw.toUtf8();
    for (const unsigned char ch : bytes) {
        if (ch < 0x20 || ch == 0x7f) {
            return {};
        }
    }
    return bytes;
}

QString GlobalShortcutsPortal::unavailableMessage(bool portalAvailable, const QString& error, const QString& appId)
{
    if (!portalAvailable) {
        return tr("The XDG Desktop Portal for global shortcuts is not available on this system.");
    }
    // The portal looks up host apps by the file name of their desktop entry
    return tr("The XDG Desktop Portal refused to set up global shortcuts: %1\n\n"
              "It only accepts apps with a menu entry file named after their app ID. "
              "Check that %2 exists in ~/.local/share/applications, then restart KeePassXC.")
        .arg(error.toHtmlEscaped(), QStringLiteral("%1.desktop").arg(appId).toHtmlEscaped());
}

bool GlobalShortcutsPortal::isAvailable() const
{
    return s_shortcutsInterface->version() > 0;
}

QString GlobalShortcutsPortal::shortcutDescription(const QString& name) const
{
    return m_shortcutDescriptions.value(name);
}

void GlobalShortcutsPortal::configureShortcuts()
{
    auto* parentWidget = getMainWindow()
                             ? static_cast<QWidget*>(getMainWindow())
                             : (GuiFrontendHost::activeHost() ? GuiFrontendHost::activeHost()->window() : nullptr);

    if (!hasSession() && isAvailable()) {
        DesktopPortal::registerHostAppId(QGuiApplication::desktopFileName(), true);
        createSession();
    }

    if (!isAvailable() || !hasSession()) {
        MessageBox::warning(parentWidget,
                            tr("KeePassXC - Global Shortcuts"),
                            unavailableMessage(isAvailable(), m_sessionError, QGuiApplication::desktopFileName()));
        return;
    }

    // Use the config flag + confirmed portal binding to determine if shortcuts have already been bound
    // for this desktop app ID. If switching to a new app ID (e.g. a side-by-side Modern build) or a
    // previous BindShortcuts call failed before app-ID registration, bind directly first.
    if (config()->get(Config::GUI_XDPGlobalShortcutsConfigured).toBool() && m_shortcutsBound) {
        // Already configured: portal v2+ can open a reconfiguration dialog directly
        if (s_shortcutsInterface->version() >= 2) {
            auto handleToken = portalRequest([](uint response, const QVariantMap&) { Q_UNUSED(response); });
            auto reply = s_shortcutsInterface->ConfigureShortcuts(
                sessionPath(), "", {{QLatin1String("handle_token"), handleToken}});
            reply.waitForFinished();
            if (!reply.isError()) {
                return;
            }

            // Additionally, the frontend portal may expose v2 but the backend implementation doesn't support it so the
            // method call can fail anyway
            qWarning() << "GlobalShortcutsPortal::configureShortcut ConfigureShortcuts failed, falling through to "
                          "dialog:"
                       << reply.error().message();
        }

        // Portal v1 (e.g. GNOME): no reconfiguration API, direct the user to system settings
        const QString appId = QGuiApplication::desktopFileName().isEmpty() ? QStringLiteral("org.keepassxc.KeePassXC")
                                                                           : QGuiApplication::desktopFileName();
        MessageBox::information(
            parentWidget,
            tr("KeePassXC - Global Shortcuts"),
            tr("Global Auto-Type shortcut is managed by your desktop portal (%1). "
               "To change it, open your system settings and navigate to keyboard or application shortcuts.")
                .arg(appId));
        return;
    }

    // First-time setup (or unbound session): present the portal shortcut binding dialog.
    callBindShortcuts();
}

void GlobalShortcutsPortal::onSessionClosed(const QVariantMap& details)
{
    Q_UNUSED(details)
    m_shortcutsBound = false;
    QTimer::singleShot(1000, this, &GlobalShortcutsPortal::createSession);
}

void GlobalShortcutsPortal::createSession()
{
    if (!isAvailable() || hasSession()) {
        return;
    }

    DesktopPortal::registerHostAppId(QGuiApplication::desktopFileName());

    auto sessionHandleToken = DesktopPortal::prepareSession();
    auto expectedSessionPath = sessionPath();
    auto handleToken = portalRequest([this, expectedSessionPath](uint createSessionResponse,
                                                                 const QVariantMap& results) {
        if (!isCurrentSession(expectedSessionPath)) {
            return;
        }

        if (createSessionResponse != 0) {
            qWarning() << "GlobalShortcutsPortal::createSession CreateSession got unexpected response from portal:"
                       << createSessionResponse;
            m_sessionError = tr("unexpected response %1").arg(createSessionResponse);
            closeSession();
            return;
        }

        auto sessionHandle = results.value("session_handle").toString();
        if (!sessionHandle.isEmpty() && sessionHandle != expectedSessionPath.path()) {
            qWarning() << "GlobalShortcutsPortal::createSession returned session handle does not match expected path:"
                       << sessionHandle << "!=" << expectedSessionPath.path();
            closeSession();
            return;
        }

        bindShortcutsToCurrentSession();
    });

    auto reply = s_shortcutsInterface->CreateSession({
        {QLatin1String("session_handle_token"), sessionHandleToken},
        {QLatin1String("handle_token"), handleToken},
    });
    reply.waitForFinished();
    if (reply.isError()) {
        m_sessionError = reply.error().message();
        qWarning() << "Failed to create Global Shortcuts session" << m_sessionError;
        if (isCurrentSession(expectedSessionPath)) {
            closeSession();
        }
    }
}

void GlobalShortcutsPortal::bindShortcutsToCurrentSession()
{
    // Only attempt to restore bindings if previously configured
    if (!config()->get(Config::GUI_XDPGlobalShortcutsConfigured).toBool()) {
        return;
    }

    // Use ListShortcuts to check if shortcuts are already active (e.g. KDE session restoration), on GNOME we need to
    // rebind them every time
    auto listToken = portalRequest([this](uint listResponse, const QVariantMap& listResults) {
        if (listResponse != 0) {
            qWarning() << "GlobalShortcutsPortal::bindShortcutsToCurrentSession ListShortcuts failed with response:"
                       << listResponse;
            return;
        }

        auto existing = qdbus_cast<XdpShortcuts>(listResults.value("shortcuts"));
        if (!existing.isEmpty()) {
            m_shortcutsBound = true;
            for (const auto& [id, map] : existing) {
                const QString desc = map.value(QStringLiteral("trigger_description")).toString();
                m_shortcutDescriptions.insert(id, desc);
                emit globalShortcutChanged(id, desc);
            }
        }

        if (!hasSession()) {
            qWarning() << "GlobalShortcutsPortal::bindShortcutsToCurrentSession: session was closed, aborting bind";
            return;
        }

        callBindShortcuts();
    });

    auto listReply = s_shortcutsInterface->ListShortcuts(sessionPath(), {{QLatin1String("handle_token"), listToken}});
    listReply.waitForFinished();
    if (listReply.isError()) {
        qWarning() << "GlobalShortcutsPortal::bindShortcutsToCurrentSession ListShortcuts failed:"
                   << listReply.error().message();
    }
}

void GlobalShortcutsPortal::callBindShortcuts()
{
    XdpShortcuts shortcuts = {
        {QLatin1String("autotype"), {{QStringLiteral("description"), tr("Trigger global Auto-Type")}}}};

    auto timedOut = std::make_shared<bool>(false);
    auto bindToken = portalRequest(
        [this, timedOut](uint bindResponse, const QVariantMap& bindResults) {
            if (bindResponse != 0) {
                qWarning() << "GlobalShortcutsPortal: BindShortcuts returned response" << bindResponse
                           << "(shortcut may still be active; known GNOME/KDE desktop portal quirk in older versions)";
            } else {
                m_shortcutsBound = true;
                auto bound = qdbus_cast<XdpShortcuts>(bindResults.value("shortcuts"));
                if (!bound.isEmpty()) {
                    for (const auto& [id, map] : bound) {
                        const QString desc = map.value(QStringLiteral("trigger_description")).toString();
                        m_shortcutDescriptions.insert(id, desc);
                        emit globalShortcutChanged(id, desc);
                    }
                }
            }

            // Setting this unconditionally (except on local timeout) ensures out-of-sync bindings rebind on startup.
            if (!*timedOut) {
                config()->set(Config::GUI_XDPGlobalShortcutsConfigured, true);
            }
        },
        [timedOut]() { *timedOut = true; });

    auto reply =
        s_shortcutsInterface->BindShortcuts(sessionPath(), shortcuts, "", {{QLatin1String("handle_token"), bindToken}});
    reply.waitForFinished();
    if (reply.isError()) {
        qWarning() << "GlobalShortcutsPortal::callBindShortcuts BindShortcuts failed:" << reply.error().message();
    }
}
