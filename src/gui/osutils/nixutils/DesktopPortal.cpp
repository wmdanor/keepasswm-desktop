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

#include "DesktopPortal.h"

#include "xdp_request.h"
#include "xdp_session.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDebug>
#include <QFile>
#include <QPointer>
#include <QRandomGenerator>
#include <QTimer>

#include <memory>

bool DesktopPortal::registerHostAppId(const QString& appId, bool force)
{
    const QString trimmed = appId.trimmed();
    if (trimmed.isEmpty() || QFile::exists(QStringLiteral("/.flatpak-info")) || !qEnvironmentVariableIsEmpty("SNAP")) {
        return false;
    }

    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        return false;
    }

    static QString s_lastBusService;
    static QString s_lastRegisteredAppId;
    const QString service = bus.baseService();
    if (!force && s_lastBusService == service && s_lastRegisteredAppId == trimmed) {
        return true;
    }

    auto msg = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.portal.Desktop"),
                                              QStringLiteral("/org/freedesktop/portal/desktop"),
                                              QStringLiteral("org.freedesktop.host.portal.Registry"),
                                              QStringLiteral("Register"));
    msg << trimmed << QVariantMap{};

    const QDBusMessage reply = bus.call(msg, QDBus::Block, 1000);
    s_lastBusService = service;
    s_lastRegisteredAppId = trimmed;

    if (reply.type() == QDBusMessage::ErrorMessage) {
        const QString errName = reply.errorName();
        const QString errMsg = reply.errorMessage();
        const bool benign = errName == QLatin1String("org.freedesktop.DBus.Error.ServiceUnknown")
                            || errName == QLatin1String("org.freedesktop.DBus.Error.UnknownObject")
                            || errName == QLatin1String("org.freedesktop.DBus.Error.UnknownInterface")
                            || errName == QLatin1String("org.freedesktop.DBus.Error.UnknownMethod")
                            || errMsg.contains(QLatin1String("already"), Qt::CaseInsensitive);
        if (!benign) {
            qWarning() << "DesktopPortal::registerHostAppId failed for" << trimmed << ":" << errName << errMsg;
        }
        return false;
    }
    return true;
}

DesktopPortal::DesktopPortal(QObject* parent)
    : QObject(parent)
{
}

DesktopPortal::~DesktopPortal()
{
    closeSession();
}

void DesktopPortal::closeSession()
{
    cancelActiveRequests();
    if (!m_session) {
        return;
    }

    disconnect(m_session, nullptr, this, nullptr);
    m_session->Close();
    m_session->deleteLater();
    m_session = nullptr;
}

void DesktopPortal::cancelActiveRequests()
{
    auto pending = std::move(m_activeRequests);
    m_activeRequests.clear();
    for (auto& entry : pending) {
        if (entry.completed && !*entry.completed) {
            *entry.completed = true;
            if (entry.iface) {
                entry.iface->Close();
            }
        }
        if (entry.iface) {
            entry.iface->deleteLater();
        }
    }
}

bool DesktopPortal::hasSession() const
{
    return m_session != nullptr;
}

QDBusObjectPath DesktopPortal::sessionPath() const
{
    return QDBusObjectPath(m_session ? m_session->path() : QString());
}

bool DesktopPortal::isCurrentSession(const QDBusObjectPath& sessionHandle) const
{
    return m_session && sessionHandle.path() == m_session->path();
}

int DesktopPortal::requestTimeoutMs() const
{
    return m_requestTimeoutMs;
}

void DesktopPortal::setRequestTimeoutMs(int timeoutMs)
{
    m_requestTimeoutMs = qMax(1, timeoutMs);
}

// Implements only 0.9+ requests where the path is known before making the call
QString DesktopPortal::portalRequest(const std::function<void(uint, const QVariantMap&)>& handler,
                                     const std::function<void()>& onTimeout)
{
    static uint next;
    auto bus = QDBusConnection::sessionBus();
    auto token = QString("request_%1_%2").arg(++next).arg(QRandomGenerator::system()->generate());
    auto sender = bus.baseService().remove(0, 1).replace(".", "_");

    QStringList path;
    path << "" << "org" << "freedesktop" << "portal" << "desktop" << "request" << sender << token;

    // Prune previously completed or destroyed request entries before tracking a new one.
    m_activeRequests.removeIf(
        [](const ActiveRequest& entry) { return !entry.iface || (entry.completed && *entry.completed); });

    auto req = new OrgFreedesktopPortalRequestInterface("org.freedesktop.portal.Desktop", path.join('/'), bus, this);
    const QPointer<OrgFreedesktopPortalRequestInterface> reqGuard(req);
    auto completed = std::make_shared<bool>(false);
    m_activeRequests.append({reqGuard, completed});

    auto timer = new QTimer(req);
    timer->setSingleShot(true);

    connect(req,
            &OrgFreedesktopPortalRequestInterface::Response,
            req,
            [reqGuard, timer, handler, completed](uint response, const QVariantMap& results) {
                if (*completed) {
                    return;
                }
                *completed = true;
                timer->stop();
                handler(response, results);
                if (reqGuard) {
                    reqGuard->deleteLater();
                }
            });
    connect(timer, &QTimer::timeout, req, [reqGuard, handler, onTimeout, completed]() {
        if (*completed) {
            return;
        }
        *completed = true;
        qWarning() << "DesktopPortal::portalRequest: timed out waiting for portal response, closing request";
        if (reqGuard) {
            reqGuard->Close();
        }
        if (onTimeout) {
            onTimeout();
        }
        // Portal response code 2 signals cancellation/timeout to callers awaiting completion.
        handler(2, {});
        if (reqGuard) {
            reqGuard->deleteLater();
        }
    });
    timer->start(m_requestTimeoutMs);

    return token;
}

QString DesktopPortal::prepareSession()
{
    closeSession();

    auto bus = QDBusConnection::sessionBus();
    auto token = "keepassxc_" + QString::number(QRandomGenerator::system()->generate());
    auto sender = bus.baseService().remove(0, 1).replace(".", "_");

    QStringList path;
    path << "" << "org" << "freedesktop" << "portal" << "desktop" << "session" << sender << token;

    auto* session =
        new OrgFreedesktopPortalSessionInterface("org.freedesktop.portal.Desktop", path.join('/'), bus, this);
    m_session = session;

    connect(session, &OrgFreedesktopPortalSessionInterface::Closed, this, [this, session](const QVariantMap& details) {
        if (m_session == session) {
            m_session = nullptr;
        }
        onSessionClosed(details);
    });
    connect(session, &OrgFreedesktopPortalSessionInterface::Closed, session, &QObject::deleteLater);

    return token;
}

void DesktopPortal::onSessionClosed(const QVariantMap& details)
{
    Q_UNUSED(details)
}
