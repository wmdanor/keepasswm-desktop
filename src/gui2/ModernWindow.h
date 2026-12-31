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

#ifndef KEEPASSXC_MODERNWINDOW_H
#define KEEPASSXC_MODERNWINDOW_H

#include <QDeadlineTimer>
#include <QElapsedTimer>
#include <QHash>
#include <QMainWindow>
#include <QPixmap>
#include <QPointer>
#include <QSharedPointer>
#include <QSystemTrayIcon>
#include <QTimer>

#include "ClassicBridge.h"
#include "config-keepassx.h"
#include "core/ContinuousSyncPolicy.h"
#include "core/VaultSession.h"
#include "gui/DatabaseIcons.h"
#include "gui/remote/RemoteSyncState.h"
#include "keys/drivers/YubiKey.h"

#include <optional>

class ChallengeResponseKey;
class Database;
#ifdef KPXC_FEATURE_FDOSECRETS
class DatabaseTabWidget;
class DatabaseWidget;
class FdoSecretsPlugin;
#endif
class EntryEditorWidget;
class EntryListDelegate;
class GuiFrontendHost;
class InactivityTimer;
class ModernAppUpdater;
#ifdef KPXC_FEATURE_SSHAGENT
class KeeAgentSettings;
class OpenSSHKey;
#endif
class QAction;
class QActionGroup;
class QCheckBox;
class QComboBox;
class QDialog;
class QFrame;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QMenu;
class QProgressBar;
class QPushButton;
class QScrollArea;
class QSplitter;
class QStackedWidget;
class QToolButton;
class QVBoxLayout;
class QTreeWidget;
class QTreeWidgetItem;
class QuickUnlockDialog;
#ifdef KPXC_FEATURE_SSHAGENT
class SyncServerSubscriber;
#endif

class ModernWindow : public QMainWindow
{
    Q_OBJECT
    friend class TestModernGui;
    friend class TestSyncServerIntegration;

public:
    explicit ModernWindow(bool allowScreenCapture);
    ~ModernWindow() override;
    void openDatabase(const QString& path, const QString& password = {}, const QString& keyFile = {});
    void restoreLastDatabase();
    void bringToFront();
    void minimizeOrHide();
    void hideWindow();
    static QString suggestedAttachmentSavePath(const QString& key, const QString& baseDir = {});

signals:
    void vaultLocking();

protected:
    bool eventFilter(QObject* obj, QEvent* event) override;
    void changeEvent(QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;

private slots:
    void onSystemPrepareForSleep(bool beforeSleep);

private:
    QWidget* createUnlockPage();
    QWidget* createVaultPage();
    void buildVaultMenu();
    void rebuildRecentDatabasesMenu();
    void refreshRecentDatabases();
    void clearRecentDatabases();
    void pollHardwareKeys();
    void onHardwareKeysDetected(bool found);
    void applyDetectedHardwareKeys(const YubiKey::KeyMap& keys);
    std::optional<YubiKeySlot> desiredHardwareKeySlot() const;
    void setUnlockStatus(const QString& text, bool isError = false);
    void setUnlockBusy(bool busy);
    void buildSyncMenu();
    void rebuildSyncMenu();
    void buildNewTemplateMenu();
    void rebuildNewTemplateMenu();
    void buildAppMenu();
    void setNewEntrySplitEnabled(bool enabled);
    void updateFixedButtonMetrics();
    void setSyncButtonText(const QString& text);
    void applyThemeStyles();
    void applySettingsChanges();
    void registerGlobalAutoTypeShortcut();
    void performGlobalAutoType(const QString& search);
    void showQuickUnlockDialog(const QString& subtitle);
    void closeQuickUnlockDialog();
    void cancelPendingGlobalAutoType();
    void performEntryAutoType(const QUuid& id, const QString& sequence = {});
    void populateAutoTypeMenu(QMenu* menu, const QUuid& id, const VaultSession::EntryDetails& details);
    void connectDatabaseSignals(const QSharedPointer<Database>& db);
    void syncKeeShareDatabase(const QSharedPointer<Database>& db);
    void scheduleExternalMutationRefresh();
    void handleExternalDatabaseMutation();
    void handleDatabaseFileChanged(bool triggeredBySave);
    bool isTrayIconEnabled() const;
    Q_INVOKABLE void updateTrayIcon();
    void toggleWindow();
    void quitApplication();
    void trayIconTriggered(QSystemTrayIcon::ActivationReason reason);
#ifdef KPXC_FEATURE_BROWSER
    void performBrowserUnlock();
    void cancelPendingBrowserUnlock();
    void performBrowserOpenEntry(const QUuid& entryUuid);
#endif
#ifdef KPXC_FEATURE_SSHAGENT
    void clearSshAgent();
    void addEntryToSshAgent(const QUuid& id);
    void removeEntryFromSshAgent(const QUuid& id);
    void buildDetailSshKeyCard(QWidget* panel,
                               QVBoxLayout* layout,
                               const QUuid& id,
                               const VaultSession::EntryDetails& details);
    void buildSshPrivateKeySection(QWidget* panel,
                                   QWidget* sshCard,
                                   QVBoxLayout* body,
                                   const QUuid& id,
                                   const QString& attName,
                                   bool hasAttachment,
                                   const QString& externalFileName);
    void saveSshPublicKeyToFile(const QString& publicKey, const QString& suggestedBaseName);
    void applySshDraftAndSyncAgent(const QUuid& targetEntryId,
                                   bool sshContentChanged,
                                   const KeeAgentSettings& oldSsh,
                                   OpenSSHKey& oldSshKey,
                                   bool hadOldSshKey,
                                   bool oldSshLoaded);
#endif
    void updateActionIcons();
    void updateThemeMenu();
    QPixmap resolveIcon(int iconNumber, const QUuid& iconUuid, bool expired, IconSize size = IconSize::Default);
    void chooseDatabase();
    void createNewDatabase();
    void importDatabase();
    Q_INVOKABLE void adoptNewDatabase(const QSharedPointer<Database>& database, bool promptSavePath);
    void recordRecentDatabase(const QString& path);
    void saveLastDatabase();
    void unlock(const QString& password);
    bool unlockWithCredentials(const QString& password,
                               const QString& keyFile,
                               const QSharedPointer<ChallengeResponseKey>& crKey,
                               bool fromQuickDialog = false);
    void lock();
    void lockOrDeferForAutoType();
    void dismissVaultDialogsOnLock();
    void closeCurrentDatabase();
    bool closeStaleDatabaseDialogs();
    bool isSyncBlockingDatabaseChange();
    void updateClearSearchTimer();
    bool save();
    bool saveAs();
    bool saveBackup();
    void scheduleAutoSave();
    void runAutoSave();
    bool confirmChanges();
    bool confirmDiscardDraft();
    void syncWithRemote(const QString& profileName);
    void triggerQuickSync();
    void
    recordSync(const QString& profileName, const ClassicBridge::RemoteSyncResult& result, const QString& fileBefore);
    void updateSyncButtonsEnabled();
    void updateSyncTargets();
    QString displayedSyncTarget() const;
    QString activeDisplaySyncTarget() const;
    RemoteSyncState::TargetStatusResult evaluateSyncStatus(const QString& profileName, bool forTargetRow = false) const;
    QString remoteSyncNote(const QString& profileName, const RemoteSyncState::ProfileRecord& record) const;
    void clearSyncRuntimeState();
    void scheduleAutoSync(int delayMs, bool replaceExisting = false);
    void applyAutoSyncDecision(const ContinuousSyncPolicy::ScheduleDecision& decision, bool replaceExisting = false);
    void scheduleAutoSyncAfterChange();
    void handleWindowActivated();
    void handleSystemWake();
    void flushPendingWakeEvent();
    void checkWakeSleepGap();
    ContinuousSyncPolicy::TargetKind mainSyncTargetKind() const;
    bool isLocalSyncDirty(const QString& profileName) const;
    qint64 monotonicNowMs() const;
    void runAutoSync();
    bool isUserOccupied() const;
    void mergeFromDatabase();
    void refreshRemoteSyncContext();
    void syncServerSubscriberState();
    void stopSyncServerSubscriber();
    void refreshCurrentDbFileHash(bool allowAsync = true);
    Q_INVOKABLE void updateSyncUi();
    void showSyncBanner(const QString& state,
                        const QString& title,
                        const QString& detail,
                        bool showProgress,
                        bool showRetry,
                        const QString& fullError = {},
                        int autoHideMs = 0);
    void hideSyncBanner();
    void repositionSyncBanner();
    void showSyncErrorDetails();
    void openGeneratorDialog();
    void openApplicationSettings();
    void openDatabaseSettings(int initialPage = 0, int securityTab = 0);
    void openDatabaseReports();
    void exportCsv();
    void exportHtml();
    void exportXml();
    void openAboutDialog();
#ifdef KPXC_FEATURE_UPDATES
    void checkForUpdates();
    void maybeRunStartupUpdateCheck();
    Q_INVOKABLE void showUpdateBanner(const QString& tagName, const QString& versionLabel, const QString& detail);
    void hideUpdateBanner();
    void repositionUpdateBanner();
#endif
    void setAlwaysOnTop(bool alwaysOnTop);
    void setAllowScreenCapture(bool allow);
    void setCompactMode(bool compact);
    void updateClipboardCountdown(int percentage, const QString& message);
    void switchTheme(const QString& theme);
    void switchInterface(const QString& interfaceName);
    void restartApp(const QString& message);

    void refreshGroups(const QUuid& selectGroupId = {});
    void scheduleAsyncWeakPasswordScan();
    void selectSidebarItem(VaultSession::SmartFilter smart,
                           const QUuid& groupId = {},
                           const QString& tag = {},
                           const QString& templateId = {});
    void setFoldersSectionExpanded(bool expanded);
    void onSidebarItemClicked(QTreeWidgetItem* item, int column);
    void onGroupChanged(QTreeWidgetItem* current, QTreeWidgetItem* previous);
    void setEntriesFavorite(const QList<QUuid>& entryIds, bool favorite);
    void onEntryChanged(QListWidgetItem* current, QListWidgetItem* previous);
    void onEntrySelectionChanged();
    QList<QUuid> selectedEntryIds() const;
    void updateSearchPlaceholder();
    void toggleSearchHelp();
    void copySecretToClipboard(const QString& text, const QString& statusMessage = {});
    void copyEntryPasswordTotp(const QUuid& id);
    bool isTextInputFocused() const;
    bool canTriggerEntryShortcut() const;
    enum class QuickFilterKind
    {
        All,
        Favorites,
        Logins,
        Totp,
        Passkeys,
        Template
    };

    void rebuildQuickFilterChips();
    void setQuickFilter(QuickFilterKind kind, const QString& templateId = {});
    void updateNewEntryButtonContext();
    void restoreSortOrder();
    void updateEntries(const QUuid& selectEntryId = {}, bool forceDetailRefresh = true, bool preferAsync = false);
    QPixmap resolveEntryListIcon(int iconNumber, const QUuid& iconUuid, bool expired);
    void cancelPendingEntryUpdates();
    void beginPopulateEntries(quint64 generation,
                              QList<VaultSession::EntryItem> matches,
                              const QUuid& targetId,
                              const QUuid& prevEntryId,
                              bool forceDetailRefresh);
    void populateNextEntryBatch();
    void updateDetail();
    void updateLiveTotp();
    void updateSaveAction();
    void updateSession(bool unlocked);

    void startNewEntry();
    void startNewEntryWithTemplate(const QString& templateId);
    void startEditEntry(const QUuid& id, bool focusCustomFields = false);
    void openEditorIconPicker();
    bool commitEdit();
    void cancelEdit(bool force = false);
    void duplicateEntry(const QUuid& id);
    void cloneEntryInteractive(const QUuid& id);
    bool canReorderInCurrentView() const;
    void moveEntryOrder(const QUuid& id, bool moveUp);
    void populateTagsMenu(QMenu* menu, const QList<QUuid>& entryIds);
    void applyTagToEntries(const QList<QUuid>& entryIds, const QString& tag, bool enabled);
#ifdef KPXC_FEATURE_BROWSER
    void importPasskeyInteractive(const QUuid& entryId = {});
    void removePasskeyInteractive(const QUuid& entryId);
#endif
    void restoreEntry(const QUuid& id);
    void restoreEntries(const QList<QUuid>& entryIds);
    void deleteOrRecycleEntry(const QUuid& id);
    void deleteOrRecycleSelectedEntries();
    void openEntryUrl(const QUuid& id);
    void showTotpQrDialog(const QUuid& id);
    void moveEntryToGroup(const QUuid& entryId, const QUuid& targetGroupId);
    void moveEntriesToGroup(const QList<QUuid>& entryIds, const QUuid& targetGroupId);
    void populateMoveEntryMenu(QMenu* menu, const QUuid& entryId, const QUuid& currentGroupId);
    void populateMoveEntriesMenu(QMenu* menu, const QList<QUuid>& entryIds, const QUuid& commonGroupId = {});
    void showEntryContextMenu(const QPoint& pos);

    void attachFileToEntry(const QUuid& id);
    void saveAttachmentToFile(const QUuid& id, const QString& key);
    void previewAttachment(const QUuid& id, const QString& key);
    void viewHistorySnapshot(const QUuid& id, int historyIndex);
    void restoreHistoryRevision(const QUuid& id, int historyIndex);
    void deleteHistoryRevision(const QUuid& id, int historyIndex);
    void clearEntryHistory(const QUuid& id);

    void createGroupInteractive(const QUuid& parentGroupId = {});
    void editGroupInteractive(const QUuid& groupId);
    void moveGroupInteractive(const QUuid& groupId);
    void cloneGroupInteractive(const QUuid& groupId);
    void sortSubgroupsInteractive(const QUuid& groupId, bool reverse);
#ifdef KPXC_FEATURE_NETWORK
    void downloadGroupFavicons(const QUuid& groupId);
#endif
    void restoreGroup(const QUuid& groupId);
    void deleteOrRecycleGroup(const QUuid& groupId);
    void emptyRecycleBin();
    void showGroupContextMenu(const QPoint& pos);
#ifdef KPXC_FEATURE_FDOSECRETS
    void initFdoSecretsBridge();
    void syncFdoSecretsBridge();
    void handleFdoBridgeUnlockRequested(DatabaseWidget* dbWidget, const QString& filePath);
#endif

    VaultSession m_session;
    QString m_path;
    QString m_startupTheme;
    VaultSession::SmartFilter m_activeSmartFilter = VaultSession::SmartFilter::AllItems;
    QUuid m_currentGroupId;
    QString m_activeTag;
    QString m_activeTemplateId;
    bool m_foldersExpanded = false;
    QTreeWidgetItem* m_rootPopCandidate = nullptr;
    QUuid m_currentEntryId;
    QUuid m_editingEntryId;
    QUuid m_editingTargetGroupId;
    QUuid m_totpEntryId;
    bool m_confirming = false;
    bool m_syncing = false;
    bool m_reloading = false;
    bool m_pendingReload = false;
    bool m_pendingReloadTriggeredBySave = false;
    bool m_restartRequested = false;
    bool m_pollingHardwareKeys = false;
    bool m_showingTouchPrompt = false;
    bool m_unlocking = false;
    bool m_wasUnlocked = false;
    bool m_pendingGlobalAutoType = false;
    bool m_relockAfterAutoType = false;
    bool m_lockAfterAutoType = false;
    QString m_pendingGlobalAutoTypeSearch;
    bool m_pendingBrowserUnlock = false;
    bool m_suppressExternalRefresh = false;
    bool m_minimizedToSystemTray = false;
    bool m_explicitQuit = false;
    bool m_managedQuitOnLastWindowClosed = false;
    bool m_allowScreenCapture = false;
    int m_trayIconAttempts = 0;
    std::optional<YubiKeySlot> m_rememberedYubiKeySlot;
    std::optional<YubiKeySlot> m_overrideYubiKeySlot;
    bool m_hardwareKeyUserOverride = false;
    QHash<QUuid, QPixmap> m_customIconCache;
    QHash<QString, QPixmap> m_resolvedIconCache;
    QString m_lastAppliedStylesheet;
    quint64 m_healthScanGeneration = 0;
    quint64 m_entriesQueryGeneration = 0;
    quint64 m_fileHashGeneration = 0;
    bool m_healthScanActive = false;
    QTimer m_searchDebounceTimer;
    QTimer m_clearSearchTimer;
    QTimer m_entryBatchTimer;
    QTimer m_entriesBusyTimer;
    QTimer m_detailRetryTimer;
    QList<VaultSession::EntryItem> m_pendingEntryMatches;
    int m_pendingEntryNextIndex = 0;
    QUuid m_pendingEntryTargetId;
    QUuid m_pendingEntryPrevId;
    bool m_pendingEntryForceDetail = false;
    bool m_pendingEntryTargetExists = false;
    bool m_pendingEntrySelectedFound = false;
    int m_pendingEntryMatchCount = 0;
    bool m_entriesUpdating = false;
    // The last edited entry stays listed until the search or filter it was edited in (m_keptEntryView) changes
    QUuid m_keptEntryId;
    std::optional<VaultSession::EntryFilter> m_keptEntryView;
    bool m_autoSavePending = false;
    QDeadlineTimer m_autoSaveListDeadline;
    bool m_detailShowingMulti = false;
    GuiFrontendHost* m_frontendHost = nullptr;
    QPointer<Database> m_connectedDatabase;
    QSharedPointer<Database> m_keeShareDatabase;
#ifdef KPXC_FEATURE_FDOSECRETS
    QPointer<DatabaseTabWidget> m_fdoBridgeTabs;
    QPointer<DatabaseWidget> m_fdoBridgeWidget;
    QPointer<DatabaseWidget> m_pendingFdoUnlockWidget;
    QPointer<FdoSecretsPlugin> m_fdoSecretsPlugin;
    QString m_fdoBridgePath;
#endif
    InactivityTimer* m_inactivityTimer = nullptr;
    QPointer<QSystemTrayIcon> m_trayIcon;
    QPointer<QMenu> m_trayMenu;
    QPointer<QAction> m_trayLockAction;
    QPointer<QAction> m_quitAction;
    QPointer<QAction> m_clearSshAgentSeparator;
    QPointer<QAction> m_clearSshAgentAction;
#ifdef KPXC_FEATURE_BROWSER
    QPointer<QAction> m_importPasskeyAction;
#endif
    QPointer<EntryEditorWidget> m_editor;
    QPointer<QDialog> m_generatorDialog;
    QPointer<QDialog> m_appSettingsDialog;
    QPointer<QDialog> m_dbSettingsDialog;
    QPointer<QDialog> m_reportsDialog;
    QPointer<QDialog> m_aboutDialog;
    QPointer<QDialog> m_updateCheckDialog;
    QPointer<QDialog> m_totpQrDialog;
    QPointer<QDialog> m_htmlExportDialog;
    QPointer<QuickUnlockDialog> m_quickUnlockDialog;
    QTimer m_totpTimer;
    QTimer m_externalMutationTimer;

    QWidget* m_body = nullptr;
    QStackedWidget* m_pages = nullptr;
    QLabel* m_fileLabel = nullptr;
    QLabel* m_status = nullptr;
    QProgressBar* m_unlockProgress = nullptr;
    QLineEdit* m_password = nullptr;
    QLineEdit* m_keyFile = nullptr;
    QPushButton* m_keyFileBrowseButton = nullptr;
    QCheckBox* m_useHardwareKey = nullptr;
    QComboBox* m_hardwareKeyCombo = nullptr;
    QPushButton* m_refreshHardwareKeys = nullptr;
    QWidget* m_recentSection = nullptr;
    QPushButton* m_clearRecentButton = nullptr;
    QListWidget* m_recentList = nullptr;
    QPushButton* m_vaultMenuButton = nullptr;
    QMenu* m_vaultMenu = nullptr;
    QMenu* m_recentMenu = nullptr;
    QMenu* m_importMenu = nullptr;
    QMenu* m_exportMenu = nullptr;
    QStringList m_remoteSyncProfiles;
    QMap<QString, bool> m_remoteSyncCanDownload;
    QMap<QString, bool> m_remoteSyncIsSftp;
    QMap<QString, RemoteTransport> m_remoteSyncTransport;
    QMap<QString, QString> m_remoteSyncApprovals;
    RemoteSyncState::DatabaseRecord m_syncRecord;
    QString m_syncContextDbKey;
    QString m_currentDbFileSha256;
    /// In-memory only (cleared on lock/close/switch): latest server hash observed per target during this session
    QMap<QString, QString> m_observedServerSha256;
    struct LastSyncChanges
    {
        qint64 epochSec = 0;
        QList<ClassicBridge::SyncChange> items;
    };
    /// In-memory only (cleared on lock/close/switch): safe plain-text summary of the last sync that changed items
    QMap<QString, LastSyncChanges> m_lastSyncChanges;
    QString m_activeSyncProfile;
    QString m_activeSyncStage;
    QString m_lastSyncError;
    QString m_lastSyncErrorProfile;
    ClassicBridge::SyncProblem m_lastSyncProblem = ClassicBridge::SyncProblem::None;
    enum class AutoSync
    {
        Off,
        On,
        // The target is not the one that was allowed on this computer
        Paused
    };
    AutoSync m_autoSync = AutoSync::Off;
    bool m_autoSyncing = false;
    bool m_quietLightCheck = false;
    bool m_locking = false;
    ContinuousSyncPolicy::Config m_autoSyncPolicyConfig;
    ContinuousSyncPolicy::State m_autoSyncPolicyState;
    std::optional<ContinuousSyncPolicy::TriggerEvent> m_pendingWakeEvent;
    QElapsedTimer m_autoSyncClock;
    QTimer m_wakeWatchTimer;
    qint64 m_lastWakeCheckMonoMs = -1;
    qint64 m_lastWakeCheckWallMs = 0;
    QString m_mainSyncTarget;
    // Requested by the user during an automatic sync
    QString m_queuedSyncProfile;
    QString m_bannerFullError;
    QTimer m_syncAgeTimer;
    QTimer m_autoSyncTimer;
    QTimer m_syncBannerTimer;
    int m_syncBannerAutoHideMs = 0;
#ifdef KPXC_FEATURE_SSHAGENT
    std::unique_ptr<SyncServerSubscriber> m_syncServerSubscriber;
#endif

    QPushButton* m_syncButton = nullptr;
    QMenu* m_syncMenu = nullptr;
    QFrame* m_syncBanner = nullptr;

    void createTemplateInteractive(QWidget* dialogParent = nullptr);
    void editTemplateInteractive(const QString& templateId, QWidget* dialogParent = nullptr);
    void saveEntryAsTemplateInteractive(const QUuid& entryId);
    void openTemplateManager();
    QLabel* m_syncBannerTitle = nullptr;
    QLabel* m_syncBannerDetail = nullptr;
    QProgressBar* m_syncBannerProgress = nullptr;
    QPushButton* m_syncBannerRetryButton = nullptr;
    QPushButton* m_syncBannerDetailsButton = nullptr;
    QPushButton* m_syncBannerDismissButton = nullptr;
#ifdef KPXC_FEATURE_UPDATES
    QPointer<ModernAppUpdater> m_startupUpdater;
    QFrame* m_updateBanner = nullptr;
    QLabel* m_updateBannerTitle = nullptr;
    QLabel* m_updateBannerDetail = nullptr;
    QPushButton* m_updateBannerOpenButton = nullptr;
    QPushButton* m_updateBannerDismissButton = nullptr;
    QString m_pendingUpdateBannerTag;
#endif
    QPushButton* m_generatorButton = nullptr;
    QPushButton* m_appMenuButton = nullptr;
    QMenu* m_appMenu = nullptr;
    QMenu* m_themeMenu = nullptr;
    QMenu* m_interfaceMenu = nullptr;
    QMenu* m_viewMenu = nullptr;
    QActionGroup* m_interfaceActions = nullptr;
    QActionGroup* m_themeActions = nullptr;
    QAction* m_alwaysOnTopAction = nullptr;
    QAction* m_allowScreenCaptureAction = nullptr;
    QAction* m_compactModeAction = nullptr;
    QAction* m_openAction = nullptr;
    QAction* m_newDatabaseAction = nullptr;
    QAction* m_importAction = nullptr;
    QAction* m_mergeAction = nullptr;
    QAction* m_saveAction = nullptr;
    QAction* m_saveAsAction = nullptr;
    QAction* m_saveBackupAction = nullptr;
    QAction* m_exportCsvAction = nullptr;
    QAction* m_exportHtmlAction = nullptr;
    QAction* m_exportXmlAction = nullptr;
    QAction* m_lockAction = nullptr;
    QAction* m_appSettingsAction = nullptr;
    QAction* m_dbSettingsAction = nullptr;
    QAction* m_reportsAction = nullptr;
    QAction* m_checkUpdatesAction = nullptr;
    QAction* m_aboutAction = nullptr;
    QPushButton* m_openButton = nullptr;
    QPushButton* m_newDatabaseButton = nullptr;
    QPushButton* m_unlockButton = nullptr;
    QPushButton* m_newGroupButton = nullptr;
    QFrame* m_newEntrySplitGroup = nullptr;
    QPushButton* m_newEntryButton = nullptr;
    QPushButton* m_newTemplateButton = nullptr;
    QMenu* m_newTemplateMenu = nullptr;
    QSplitter* m_splitter = nullptr;
    QTreeWidget* m_groups = nullptr;
    QLineEdit* m_search = nullptr;
    QAction* m_searchAction = nullptr;
    QToolButton* m_searchHelpButton = nullptr;
    QFrame* m_searchHelpPopup = nullptr;
    QuickFilterKind m_quickFilter = QuickFilterKind::All;
    QString m_quickFilterTemplateId;
    QScrollArea* m_quickFilterScroll = nullptr;
    QWidget* m_quickFilterContainer = nullptr;
    QHBoxLayout* m_quickFilterLayout = nullptr;
    QPushButton* m_clearFiltersButton = nullptr;
    QComboBox* m_sortCombo = nullptr;
    QLabel* m_entriesCountLabel = nullptr;
    QListWidget* m_entries = nullptr;
    EntryListDelegate* m_entryListDelegate = nullptr;
    QStackedWidget* m_detailStack = nullptr;
    QScrollArea* m_detail = nullptr;
    QWidget* m_editorContainer = nullptr;
    QWidget* m_clipboardCountdownWidget = nullptr;
    QLabel* m_clipboardCountdownLabel = nullptr;
    QProgressBar* m_clipboardCountdownBar = nullptr;
    QPushButton* m_clipboardClearNowButton = nullptr;

    QLabel* m_totpCodeLabel = nullptr;
    QLabel* m_totpTimerLabel = nullptr;
    QProgressBar* m_totpProgress = nullptr;
};

#endif // KEEPASSXC_MODERNWINDOW_H
