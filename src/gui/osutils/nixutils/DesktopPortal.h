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

#ifndef KEEPASSXC_DESKTOPPORTAL_H
#define KEEPASSXC_DESKTOPPORTAL_H

#include <QDBusObjectPath>
#include <QList>
#include <QObject>
#include <QPointer>
#include <QVariant>
#include <functional>
#include <memory>

class OrgFreedesktopPortalRequestInterface;
class OrgFreedesktopPortalSessionInterface;

class DesktopPortal : public QObject
{
    Q_OBJECT

public:
    static bool registerHostAppId(const QString& appId, bool force = false);

    void closeSession();
    bool hasSession() const;
    QDBusObjectPath sessionPath() const;
    bool isCurrentSession(const QDBusObjectPath& sessionHandle) const;

protected:
    static constexpr int DefaultRequestTimeoutMs = 30000;

    explicit DesktopPortal(QObject* parent = nullptr);
    ~DesktopPortal() override;

    QString portalRequest(const std::function<void(uint, const QVariantMap&)>& handler,
                          const std::function<void()>& onTimeout = {});
    QString prepareSession();
    int requestTimeoutMs() const;
    void setRequestTimeoutMs(int timeoutMs);
    void cancelActiveRequests();

    virtual void onSessionClosed(const QVariantMap& details);

private:
    struct ActiveRequest
    {
        QPointer<OrgFreedesktopPortalRequestInterface> iface;
        std::shared_ptr<bool> completed;
    };

    OrgFreedesktopPortalSessionInterface* m_session = nullptr;
    int m_requestTimeoutMs = DefaultRequestTimeoutMs;
    QList<ActiveRequest> m_activeRequests;
};

#endif // KEEPASSXC_DESKTOPPORTAL_H
