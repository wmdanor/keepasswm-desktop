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

#ifndef KEEPASSXC_MODERNUPDATEDIALOG_H
#define KEEPASSXC_MODERNUPDATEDIALOG_H

#include "ModernReleaseUpdateHelper.h"

#include <QDialog>
#include <QList>
#include <QPointer>

class ModernAppUpdater;
class QCheckBox;
class QFrame;
class QHBoxLayout;
class QLabel;
class QProgressBar;
class QPushButton;
class QTabWidget;
class QVBoxLayout;

class ModernUpdateDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ModernUpdateDialog(QWidget* parent = nullptr, bool autoFetch = true);
    ~ModernUpdateDialog() override;

    void refreshReleases();
    void setCatalogForTesting(const ModernReleaseUpdateHelper::ReleaseCatalog& catalog,
                              const ModernReleaseUpdateHelper::CurrentAppIdentity& identity);
    void setProgressForTesting(int percent, const QString& stageText);

signals:
    void restartRequested(const QString& versionLabel);

protected:
    void changeEvent(QEvent* event) override;

private:
    void applyTheme();
    void updateIdentityCard();
    void populateCatalog(const ModernReleaseUpdateHelper::ReleaseCatalog& catalog);
    void populateChannelList(QVBoxLayout* layout,
                             const QList<ModernReleaseUpdateHelper::ReleaseInfo>& releases,
                             const QString& emptyMessage);
    QWidget* createReleaseCard(const ModernReleaseUpdateHelper::ReleaseInfo& release);
    void setBusyUi(bool busy, const QString& statusText = {}, int progressPercent = -1, bool isError = false);
    void onReleaseActionClicked(const ModernReleaseUpdateHelper::ReleaseInfo& release);
    QString actionButtonLabel(const ModernReleaseUpdateHelper::ReleaseInfo& release) const;
    void addBadge(QHBoxLayout* row, const QString& text, const QString& kind);

    ModernAppUpdater* m_updater = nullptr;
    ModernReleaseUpdateHelper::CurrentAppIdentity m_identity;
    ModernReleaseUpdateHelper::ReleaseCatalog m_catalog;
    bool m_isBusy = false;
    bool m_applyingTheme = false;

    QPushButton* m_refreshButton = nullptr;
    QLabel* m_identityVersionLabel = nullptr;
    QLabel* m_identityChannelPill = nullptr;
    QLabel* m_identityModeLabel = nullptr;
    QLabel* m_identityKeyLabel = nullptr;
    QCheckBox* m_autoCheckBox = nullptr;

    QFrame* m_progressCard = nullptr;
    QLabel* m_statusLabel = nullptr;
    QProgressBar* m_progressBar = nullptr;
    QPushButton* m_cancelButton = nullptr;

    QTabWidget* m_tabs = nullptr;
    QWidget* m_stableContent = nullptr;
    QVBoxLayout* m_stableLayout = nullptr;
    QWidget* m_previewContent = nullptr;
    QVBoxLayout* m_previewLayout = nullptr;
    QList<QPointer<QPushButton>> m_actionButtons;
};

#endif // KEEPASSXC_MODERNUPDATEDIALOG_H
