/*
 *  Copyright (C) 2023 KeePassXC Team <team@keepassxc.org>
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

#ifndef KEEPASSX_DATABASESETTINGSWIDGETREMOTE_H
#define KEEPASSX_DATABASESETTINGSWIDGETREMOTE_H

#include "gui/dbsettings/DatabaseSettingsWidget.h"

#include <QListWidgetItem>
#include <QMap>
#include <QPointer>
#include <QSet>

class Database;
class RemoteSettings;
enum class RemoteTransport;
struct RemoteParams;

namespace Ui
{
    class DatabaseSettingsWidgetRemote;
}

class DatabaseSettingsWidgetRemote : public DatabaseSettingsWidget
{
    Q_OBJECT

public:
    explicit DatabaseSettingsWidgetRemote(QWidget* parent = nullptr);
    Q_DISABLE_COPY(DatabaseSettingsWidgetRemote);
    ~DatabaseSettingsWidgetRemote() override;

    void enableSftp();
    void enableAutoSync();

public slots:
    void initialize() override;
    void uninitialize() override;
    bool saveSettings() override;

private slots:
    void saveCurrentSettings();
    void removeCurrentSettings();
    void editCurrentSettings();
    void testDownload();
    void testSftp();
    void updateConnectionType();
    void updateAutoSyncFields();

private:
    void updateSettingsList();
    void chooseMainTarget(const QString& name);
    QListWidgetItem* findItemByName(const QString& name);
    void clearFields();
    void finishSaving(const QString& name);
    RemoteTransport selectedTransport() const;
    bool usesDirectSsh() const;
    RemoteParams* sftpParams() const;
    void loadSftpFields(const RemoteParams& params);

    QScopedPointer<RemoteSettings> m_remoteSettings;
    const QScopedPointer<Ui::DatabaseSettingsWidgetRemote> m_ui;
    bool m_modified = false;
    bool m_sftpEnabled = false;

    // Stored on this computer, not in the database
    bool m_autoSyncEnabled = false;
    QString m_mainTarget;
    QString m_autoSyncApproval;
    QSet<QString> m_locallySavedCommands;
    QMap<QString, QString> m_sshAgentApprovals;
    QMap<QString, bool> m_pendingSshAgentChoice;
    // The name field holds the name of a saved target
    bool m_autoSyncFieldsKnown = false;
};

#endif // KEEPASSX_DATABASESETTINGSWIDGETREMOTE_H
