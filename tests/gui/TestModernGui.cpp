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

#include "autotype/AutoType.h"
#include "autotype/AutoTypeSelectDialog.h"
#include "autotype/test/AutoTypeTest.h"
#include "config-keepassx-tests.h"
#ifdef KPXC_FEATURE_BROWSER
#include "browser/BrowserService.h"
#include "browser/BrowserSettings.h"
#include "gui/passkeys/PasskeyImportDialog.h"
#endif
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/MergeShadowCheck.h"
#include "core/Merger.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "crypto/Crypto.h"
#include "crypto/Random.h"
#include "gui/Application.h"
#include "gui/ApplicationSettingsWidget.h"
#include "gui/Clipboard.h"
#include "gui/FileDialog.h"
#include "gui/GuiFrontend.h"
#include "gui/Icons.h"
#include "gui/MergeDialog.h"
#include "gui/MessageBox.h"
#include "gui/MessageWidget.h"
#include "gui/SquareSvgWidget.h"
#include "gui/dbsettings/DatabaseSettingsDialog.h"
#include "gui/osutils/OSUtils.h"
#include "gui/remote/DatabaseSettingsWidgetRemote.h"
#ifdef KPXC_FEATURE_BROWSER
#include "gui/passkeys/PasskeyExporter.h"
#endif
#include "gui/remote/RemoteHandler.h"
#include "gui/remote/RemoteProcess.h"
#include "gui/remote/RemoteSettings.h"
#include "gui/remote/RemoteSyncState.h"
#include "gui/reports/ReportsDialog.h"
#include "gui/wizard/ImportWizard.h"
#include "gui2/AutoTypeQuickDialog.h"
#include "gui2/ClassicBridge.h"
#include "gui2/CustomFieldsEditor.h"
#include "gui2/DateFieldEditors.h"
#include "gui2/EntryEditorWidget.h"
#include "gui2/IconPickerDialog.h"
#include "gui2/ModernReleaseUpdateHelper.h"
#include "gui2/ModernTheme.h"
#include "gui2/ModernUpdateDialog.h"
#include "gui2/ModernWindow.h"
#include "gui2/PasswordGeneratorPanel.h"
#include "gui2/QuickUnlockDialog.h"
#ifdef KPXC_FEATURE_SSHAGENT
#include "gui/remote/SftpConnection.h"
#endif
#include "gui2/TemplateEditorDialog.h"
#include <QTabWidget>
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(Q_OS_HAIKU)
#include "gui/osutils/nixutils/GlobalShortcutsPortal.h"
#endif
#include "keeshare/KeeShare.h"
#include "keeshare/KeeShareSettings.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"
#include "mock/MockClock.h"
#ifdef KPXC_FEATURE_FDOSECRETS
#include "fdosecrets/FdoSecretsPlugin.h"
#include "gui/ApplicationSettingsWidget.h"
#include "gui/DatabaseTabWidget.h"
#include "gui/DatabaseWidget.h"
#endif
#ifdef KPXC_FEATURE_SSHAGENT
#include "sshagent/AgentSettingsWidget.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/ManagedSSHAgent.h"
#include "sshagent/OpenSSHKey.h"
#include "sshagent/OpenSSHKeyGen.h"
#include "sshagent/SSHAgent.h"

#include <botan/rsa.h>
#include <botan/system_rng.h>
#endif
#include "util/TemporaryFile.h"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QBuffer>
#include <QCalendarWidget>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QScrollArea>
#include <QScrollBar>
#include <QSemaphore>
#include <QShortcut>
#include <QSignalSpy>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStyle>
#include <QStyleOptionSlider>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTableWidget>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QTextCharFormat>
#include <QTextDocument>
#include <QTextStream>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QWheelEvent>
#include <QWindow>

#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <typeinfo>
#ifdef Q_OS_UNIX
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace
{
    struct ClockResetGuard
    {
        ~ClockResetGuard()
        {
            MockClock::teardown();
        }
    };

    class FakeRemoteProcess final : public RemoteProcess
    {
    public:
        FakeRemoteProcess(QObject* parent, QString downloadSourcePath, QString uploadTargetPath)
            : RemoteProcess(parent)
            , m_downloadSourcePath(std::move(downloadSourcePath))
            , m_uploadTargetPath(std::move(uploadTargetPath))
        {
        }

        void start(const QString& command) override
        {
            m_exitCode = 1;
            m_errorOutput.clear();
            if (command.contains(QLatin1String("download"))) {
                QFile::remove(m_tempFileLocation);
                if (QFile::copy(m_downloadSourcePath, m_tempFileLocation)) {
                    m_exitCode = 0;
                } else {
                    m_errorOutput = QStringLiteral("Fake download copy failed");
                }
            } else if (command.contains(QLatin1String("upload"))) {
                QFile::remove(m_uploadTargetPath);
                if (QFile::copy(m_tempFileLocation, m_uploadTargetPath)) {
                    m_exitCode = 0;
                } else {
                    m_errorOutput = QStringLiteral("Fake upload copy failed");
                }
            } else {
                m_errorOutput = QStringLiteral("Unknown command: %1").arg(command);
            }
        }

        qint64 write(const QString& input) override
        {
            return input.toUtf8().size();
        }

        bool waitForBytesWritten() override
        {
            return true;
        }

        void closeWriteChannel() override
        {
        }

        bool waitForFinished(int) override
        {
            return true;
        }

        QString readOutput() override
        {
            return {};
        }

        QString readError() override
        {
            return m_errorOutput;
        }

        int exitCode() const override
        {
            return m_exitCode;
        }

    private:
        QString m_downloadSourcePath;
        QString m_uploadTargetPath;
        int m_exitCode = 0;
        QString m_errorOutput;
    };

    template <typename Handler> void handleNextMessageBox(Handler&& handler)
    {
        auto* timer = new QTimer();
        timer->setInterval(20);
        QObject::connect(timer, &QTimer::timeout, timer, [timer, handler = std::forward<Handler>(handler)]() mutable {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                timer->stop();
                timer->deleteLater();
                handler(box);
            }
        });
        timer->start();
    }

    void triggerSyncPopoverAction(QWidget* window)
    {
        auto* syncMenu = window ? window->findChild<QMenu*>(QStringLiteral("syncMenu")) : nullptr;
        QVERIFY(syncMenu);
        QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
        auto* actionBtn = syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"));
        QVERIFY(actionBtn);
        QVERIFY(actionBtn->isEnabled());
        actionBtn->click();
        QApplication::processEvents();
    }

    template <typename Handler> void handleNextModalDialog(Handler&& handler)
    {
        auto* timer = new QTimer();
        timer->setInterval(20);
        QObject::connect(timer, &QTimer::timeout, timer, [timer, handler = std::forward<Handler>(handler)]() mutable {
            if (auto* dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
                if (qobject_cast<QMessageBox*>(dlg)) {
                    return;
                }
                timer->stop();
                timer->deleteLater();
                handler(dlg);
            }
        });
        timer->start();
    }

    template <typename Handler> void handleModalDialogByName(const QString& objectName, Handler&& handler)
    {
        auto* timer = new QTimer();
        timer->setInterval(20);
        QObject::connect(
            timer, &QTimer::timeout, timer, [timer, objectName, handler = std::forward<Handler>(handler)]() mutable {
                if (auto* dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
                    if (dlg->objectName() != objectName) {
                        return;
                    }
                    timer->stop();
                    timer->deleteLater();
                    handler(dlg);
                }
            });
        timer->start();
    }

    QTreeWidgetItem* findSidebarItem(QTreeWidget* tree, const QString& text)
    {
        if (!tree) {
            return nullptr;
        }
        QList<QTreeWidgetItem*> stack;
        for (int i = 0; i < tree->topLevelItemCount(); ++i) {
            stack.append(tree->topLevelItem(i));
        }
        while (!stack.isEmpty()) {
            auto* item = stack.takeFirst();
            if (item->text(0) == text) {
                return item;
            }
            for (int i = 0; i < item->childCount(); ++i) {
                stack.append(item->child(i));
            }
        }
        return nullptr;
    }
} // namespace

class TestModernGui : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();
    void cleanupTestCase();

    void testRevealHideAndMasking();
    void testLiveTotpAndLockClearsClipboard();
    void testInPaneNewEntryWithGeneratorAndReopen();
    void testInPaneEditDiscardAndSave();
    void testLockDuringUnsavedDraftIsImmediate();
    void testDuplicateRecycleRestoreAndDelete();
    void testSidebarFiltersQuickFiltersAndSort();
    void testClassicBridgeSettingsDatabaseSettingsAndReports();
    void testInterfaceAndThemeSwitcher();
    void testSyncButtonRemoteSyncAndMerge();
    void testRemoteSyncStatusPersistenceAndBanner();
    void testCreditCardEmptyFieldsAndTemplates();
    void testGroupManagementAndMoveEntry();
    void testAttachmentsAndHistory();
    void testMetadataIconsExpiryAndTotpQr();
    void testUnlockRecentDatabasesAndHardwareKeyUi();
    void testUnlockErrorLayoutAndBusyState();
    void testPassphraseCustomWordList();
    void testAutoTypeActionsAndGlobalTrigger();
    void testBrowserServiceIntegration();
    void testExternalReloadAndSshAgentAndTrayBehavior();
    void testAsyncWeakCountAndResponsiveInteractions();
    void testPhase3ShortcutsGeometryAndKeeShare();
    void testBatchSelectionAndPerEntrySshKeyCard();
    void testModernAutoTypeQuickDialog();
    void testEntryAdvancedEditorsAndPasskeyActions();
    void testGroupAdvancedDialogAndActions();
    void testFdoSecretsBridgeAndSettingsPage();
    void testConvenienceParityActions();
    void testAutoTypeQuickDialogRecentStatePersistence();
    void testTemplateCreateEditCustomizeAndSaveFromEntry();
    void testRemoteSyncStateUnitAndCorruptConfig();
    void testSecurityPlainTextLockAndLockedShortcuts();
    void testBrowserReliabilityTrayCloseAndTemplateListLayout();
    void testExportAndAttachmentPermissionsAndPathSanitization();
    void testLockClosesAndScrubsAllOpenModalVaultDialogs();
    void testHtmlExportIsOwnerOnlyAndStopsOnFailure();
#ifdef KPXC_FEATURE_BROWSER
    void testPasskeyExportIsOwnerOnly();
#endif
    void testDatabaseSwitchClosesVaultDialogs();
    void testReloadClosesStaleDatabaseDialogs();
    void testRemoteSyncStopsWhenVaultLocks();
    void testPrivacySettingsForNotesTotpAndSearch();
    void testTier2PlainTextEscapingAndAutoTypeLockPurge();
    void testAutoTypeLockedQuickUnlockDialog();
    void testCustomFieldsAndRecentListsDelegateLayout();
    void testRedesignedTypeTemplateSidebarAndWatchtower();
    void testQuickFilterChipsFavoritesAndContextAwareNew();
    void testLightModeMonochromeBuiltInIconTinting();
    void testSidebarSymmetryAndPaneMargins();
    void testAsyncSortFilterAndRapidCancellationOnLargeVault();
    void testEditableProtectedPasswordTemplateAndCustomFields();
    void testRemoteProcessPropagatesSshAuthSock();
    void testSshKeyTemplateWorkflow();
    void testMalformedPemKeysAreRejected();
    void testRemoteDownloadUsesPrivateFolder();
    void testBrowserPromptsShowNamesLiterally();
    void testProxyForwardsNonAsciiText();
    void testProxyExitsWhenAppCloses();
    void testFirefoxHostFilesFollowTheApp();
    void testChromiumHostFilesFollowTheApp();
    void testManagedSshAgentSettingsAndIntegration();
    void testEditorClearSecretsScrubsDraftsAndStagedAttachments();
    void testModernUpdateDialogAndBanner();
    void testNewEntryDetailsShownWhileAutoSaving_data();
    void testNewEntryDetailsShownWhileAutoSaving();
    void testSelectingEntryWhileSavingShowsDetails();
    void testListRefreshDuringSaveIsNotLost();
    void testEditedEntryStaysInFilteredList();
    void testSortOrderIsRemembered_data();
    void testSortOrderIsRemembered();
    void testUnknownSortOrderFallsBackToTitle();
    void testAutoTypeQuickDialogKeepsLayoutWithoutMatches();
    void testAmpersandsInMenusAndButtons();
    void testSyncUploadsOnlyWhenNeeded_data();
    void testSyncUploadsOnlyWhenNeeded();
    void testSyncKeepsChangeMadeDuringSync_data();
    void testSyncKeepsChangeMadeDuringSync();
    void testInterruptedUploadKeepsServerCopy();
    void testSyncFollowsSymbolicLinkOnServer();
    void testSyncChecksServerIdentity();
    void testSyncExplainsSetupProblems();
    void testLockStopsSignIn_data();
    void testLockStopsSignIn();
    void testClosingSettingsDuringDownloadTest();
    void testSyncStopsWhenDownloadIsUnreadable();
    void testSyncTargetSettings();
    void testSyncTargetNamesStayUnique();
    void testMainSyncTarget();
    void testAutomaticSync_data();
    void testAutomaticSync();
    void testAutomaticSyncNeedsApproval();
    void testAutomaticSyncNeverAsks();
    void testAutomaticSyncWaitsForUser();
    void testAutomaticSyncAcrossSessions();
    void testQuitDuringStalledSync();
    void testSharingResumesAfterSync();
    void testClosingSettingsDuringConnectionTest_data();
    void testClosingSettingsDuringConnectionTest();
    void testServerTextIsNotShownAsHtml();
    void testSyncDetailedStatusEvaluation();
    void testSyncDetailedStatusStates();
    void testSyncServerFileMissing();
    void testSyncChangeListPrivacyAndSafety();
    void testSyncChangeListRecycledIsDeleted();
    void testSyncChangeListPersistsAcrossNoOpAutoSync();
    void testSyncChangeListDownloadOnlyTarget();
    void testSyncChangeListSanitizesFormatAndSurrogates();
    void testSyncSameSecondConcurrentEditsConverge();
    void testSpecModernSyncFixedPointNoPingPong();
    void testTopBarAndMenuCleanup();
    void testTopBarAndDynamicButtonsNeverShiftLayout();
    void testSplitButtonsMenusScrollbarsAndMessageBoxPolish();
    void testSyncPopoverMergeShadowCheckDisplayAndPrivacy();
    void testContinuousAutoSyncLightStatSkipsDownloadAndDetectsChange();
    void testContinuousAutoSyncAuthRefusedAndUnreachableBackoff();
    void testContinuousAutoSyncFocusWakeEditingAndSaveThenLock();
    void testContinuousAutoSyncRearmsAfterBusyAndReplaysWake();
    void testSftpSyncPermanentDeletionNoResurrectionAndNoBounce();
    void testSftpSyncRemoteNewRecycleBinAdoptionAndNoBounce();
    void testCompactEntryEditorLayoutNoOverflow();
    void testQuickUnlockHardwareKeySync();
    void testAutoTypeQuickDialogStackingAndTransientParent();
    void testStandardizedDateAndCardExpiryPickers();
    void testManualCustomCommandRequiresLocalApproval();
    void testLockingDuringCustomCommandApprovalPrompt();
    void testCustomCommandSshAgentOptIn();
    void testRemoteImportWizardSshAgentOptIn();
    void testAutoTypeLockOnMinimize();
    void testDisconnectAllBrowsersCleansCreatedKeysAndMarksDirtyOnCancel();
    void testMasterKeySyncConfirmationAndReporting();

private:
    bool startSshServer();
    void addSyncTarget(const QSharedPointer<Database>& db, const QString& serverPath, bool direct);
    void allowAutomaticSync(const QString& path);
    QSharedPointer<Database> createSyncDatabase(const QString& path, const QString& entryTitle);
    bool addEntryToFile(const QString& path, const QString& entryTitle);
    QStringList entryTitlesInFile(const QString& path);
    QString createSlowSavingVault(const QString& filename, int entryCount);
    QString createDisposableVault(const QString& filename, QUuid* entryUuid = nullptr);
    void lockWindow();

    QTemporaryDir m_dir;
    QSharedPointer<CompositeKey> m_key;
    std::unique_ptr<ModernWindow> m_window;
    std::unique_ptr<QProcess> m_sshServer;
    int m_sshPort = 0;
#ifdef KPXC_FEATURE_SSHAGENT
    OpenSSHKey m_sshKey;
#endif
};

int main(int argc, char* argv[])
{
    qputenv("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK", "1");
    Application app(argc, argv);
    app.setApplicationName(QStringLiteral("KeePassXC"));
    app.setApplicationVersion(KEEPASSXC_VERSION);
    app.setQuitOnLastWindowClosed(false);
    app.setAttribute(Qt::AA_Use96Dpi, true);
    app.applyTheme();
    TestModernGui tc;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&tc, argc, argv);
}

void TestModernGui::initTestCase()
{
    QVERIFY(Crypto::init());
    const auto configFile = TemporaryFile::createTempConfigFile();
    Config::createConfigFromFile(configFile, configFile);
    QLocale::setDefault(QLocale::c());
    Application::bootstrap();
    AutoType::createTestInstance();
    QVERIFY(m_dir.isValid());
    m_key = QSharedPointer<CompositeKey>::create();
    m_key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
}

void TestModernGui::init()
{
    config()->resetToDefaults();
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->set(Config::AutoSaveOnExit, false);
    config()->set(Config::UseAtomicSaves, false);
    config()->set(Config::Security_ClearClipboard, true);
    config()->set(Config::Security_ClearClipboardTimeout, 10);
    config()->set(Config::Security_NoConfirmMoveEntryToRecycleBin, true);

    m_window = std::make_unique<ModernWindow>(true);
    m_window->show();
    m_window->resize(1080, 680);
    m_window->activateWindow();
    QVERIFY(QTest::qWaitForWindowActive(m_window.get()));
    QApplication::processEvents();
}

void TestModernGui::cleanup()
{
    lockWindow();
    m_window.reset();
    QApplication::processEvents();
}

void TestModernGui::cleanupTestCase()
{
    clipboard()->clearCopiedText();
}

QString TestModernGui::createDisposableVault(const QString& filename, QUuid* entryUuid)
{
    const auto path = m_dir.filePath(filename);
    Database db;
    if (!db.setKey(m_key)) {
        return {};
    }
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Starter Entry"));
    entry->setUsername(QStringLiteral("alice"));
    entry->setPassword(QStringLiteral("SuperSecret!99"));
    entry->setUrl(QStringLiteral("https://example.com"));
    entry->attributes()->set(QStringLiteral("PIN"), QStringLiteral("4321"), true);
    entry->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
    entry->setGroup(db.rootGroup());
    if (entryUuid) {
        *entryUuid = entry->uuid();
    }
    QString error;
    if (!db.saveAs(path, Database::Atomic, {}, &error)) {
        qWarning("Failed to save disposable vault: %s", qPrintable(error));
        return {};
    }
    return path;
}

// A slow key derivation keeps the session busy long enough for list updates to run during a save.
QString TestModernGui::createSlowSavingVault(const QString& filename, int entryCount)
{
    const auto path = m_dir.filePath(filename);
    Database db;
    if (!db.setKey(m_key)) {
        return {};
    }
    const auto kdf = db.kdf()->clone();
    if (!kdf->setRounds(kdf->benchmark(400)) || !db.changeKdf(kdf)) {
        return {};
    }
    for (int i = 0; i < entryCount; ++i) {
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Entry %1").arg(i, 3, 10, QLatin1Char('0')));
        entry->setUsername(QStringLiteral("user_%1").arg(i));
        entry->setGroup(db.rootGroup());
    }
    QString error;
    if (!db.saveAs(path, Database::Atomic, {}, &error)) {
        qWarning("Failed to save slow vault: %s", qPrintable(error));
        return {};
    }
    return path;
}

void TestModernGui::lockWindow()
{
    if (!m_window) {
        return;
    }
    if (auto* lockButton = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
        lockButton && lockButton->isEnabled()) {
        lockButton->trigger();
        QApplication::processEvents();
    }
}

void TestModernGui::testRevealHideAndMasking()
{
    QVERIFY(!ModernTheme::buildStylesheet(ModernTheme::colors(m_window->palette())).isEmpty());
    for (const auto& iconName : {QStringLiteral("chevron-down-dark.svg"),
                                 QStringLiteral("chevron-down-light.svg"),
                                 QStringLiteral("chevron-up-dark.svg"),
                                 QStringLiteral("chevron-up-light.svg"),
                                 QStringLiteral("checkmark-light.svg")}) {
        QVERIFY2(QFile::exists(QStringLiteral(":/modern/icons/%1").arg(iconName)), qPrintable(iconName));
    }

    const auto path = createDisposableVault(QStringLiteral("reveal.kdbx"));
    QVERIFY(!path.isEmpty());

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* detailScroll = m_window->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
    QVERIFY(groups && entries && detailScroll);
    QCOMPARE(groups->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
    QCOMPARE(entries->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
    QCOMPARE(detailScroll->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);

    auto* pwValue = m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue"));
    auto* pwReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"));
    auto* pinValue = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_PIN"));
    auto* pinReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewCustomReveal_PIN"));
    QVERIFY(pwValue && pwReveal && pinValue && pinReveal);

    QCOMPARE(pwValue->text(), QStringLiteral("••••"));
    QCOMPARE(pinValue->text(), QStringLiteral("••••"));

    pwReveal->click();
    QCOMPARE(pwValue->text(), QStringLiteral("SuperSecret!99"));
    pwReveal->click();
    QCOMPARE(pwValue->text(), QStringLiteral("••••"));

    pinReveal->click();
    QCOMPARE(pinValue->text(), QStringLiteral("4321"));
    pinReveal->click();
    QCOMPARE(pinValue->text(), QStringLiteral("••••"));

    // Long 80-char unbroken password wraps cleanly without horizontal overflow or button clipping
    const auto longPassword =
        QStringLiteral("X9#kP2$mN7!qL4@vR8zT1wB5^yH3&cJ6*pD0(fG9)sA2_xE7+nM4=uK8/rV5?bC3~hW6!Z4&qY8%tM1@");
    QCOMPARE(longPassword.size(), 80);
    const auto longPath = m_dir.filePath(QStringLiteral("reveal-long.kdbx"));
    {
        Database longDb;
        QVERIFY(longDb.setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Long Secret"));
        entry->setPassword(longPassword);
        entry->setGroup(longDb.rootGroup());
        QString err;
        QVERIFY2(longDb.saveAs(longPath, Database::Atomic, {}, &err), qPrintable(err));
    }
    m_window->openDatabase(longPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    pwValue = m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue"));
    pwReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"));
    auto* pwCopy = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordCopy"));
    detailScroll = m_window->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
    QVERIFY(pwValue && pwReveal && pwCopy && detailScroll && detailScroll->widget() && detailScroll->viewport());

    pwReveal->click();
    QApplication::processEvents();
    QCOMPARE(pwValue->text(), longPassword);
    QTRY_VERIFY(pwValue->height() > pwValue->fontMetrics().lineSpacing() * 1.5);
    QVERIFY(detailScroll->widget()->width() <= detailScroll->viewport()->width());
    const int copyRight = pwCopy->mapTo(detailScroll->viewport(), QPoint(pwCopy->width(), 0)).x();
    QVERIFY(copyRight <= detailScroll->viewport()->width());
}

void TestModernGui::testLiveTotpAndLockClearsClipboard()
{
    ClockResetGuard clockGuard;
    MockClock::setup(new MockClock(QDateTime::fromSecsSinceEpoch(45, Qt::UTC)));

    const auto path = createDisposableVault(QStringLiteral("totp-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* totpCode = m_window->findChild<QLabel*>(QStringLiteral("viewTotpCode"));
    auto* totpCopy = m_window->findChild<QPushButton*>(QStringLiteral("viewTotpCopy"));
    auto* lockButton = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
    QVERIFY(totpCode && totpCopy && lockButton);

    QCOMPARE(totpCode->text(), QStringLiteral("287 082"));
    totpCopy->click();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("287082"));

    lockButton->trigger();
    QApplication::processEvents();
    QVERIFY(QApplication::clipboard()->text().isEmpty());
}

void TestModernGui::testInPaneNewEntryWithGeneratorAndReopen()
{
    const auto path = createDisposableVault(QStringLiteral("create-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* newButton = m_window->findChild<QPushButton*>(QStringLiteral("newEntryButton"));
    QVERIFY(newButton);
    newButton->click();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);

    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* userEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    auto* pwEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorPassword"));
    auto* genToggle = editor->findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"));
    auto* genPanel = editor->findChild<PasswordGeneratorPanel*>(QStringLiteral("editorPasswordGenerator"));
    auto* addTotp = editor->findChild<QCheckBox*>(QStringLiteral("editorAddTotp"));
    auto* totpSecret = editor->findChild<QLineEdit*>(QStringLiteral("editorTotpSecret"));
    auto* tagsEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTags"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(titleEdit && userEdit && pwEdit && genToggle && genPanel && addTotp && totpSecret && tagsEdit
            && saveEditor);

    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral("Generated Account"));
    userEdit->setFocus();
    QTest::keyClicks(userEdit, QStringLiteral("bob@example.com"));

    genToggle->click();
    QVERIFY(genPanel->isVisible());
    const auto generated = genPanel->currentPassword();
    QVERIFY(!generated.isEmpty());
    auto* useGenerated = genPanel->findChild<QPushButton*>(QStringLiteral("generatorUsePassword"));
    QVERIFY(useGenerated);
    useGenerated->click();
    QCOMPARE(pwEdit->text(), generated);

    addTotp->click();
    totpSecret->setFocus();
    QTest::keyClicks(totpSecret, QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));

    tagsEdit->setFocus();
    QTest::keyClicks(tagsEdit, QStringLiteral("work, dev"));

    saveEditor->click();
    QApplication::processEvents();
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());

    auto* viewTitle = m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"));
    QVERIFY(viewTitle);
    QCOMPARE(viewTitle->text(), QStringLiteral("Generated Account"));

    auto* saveDbButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDbButton && saveDbButton->isEnabled());
    saveDbButton->trigger();
    QApplication::processEvents();
    QVERIFY(!saveDbButton->isEnabled());

    Database reopened;
    QString error;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* created = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Generated Account"));
    QVERIFY(created);
    QCOMPARE(created->username(), QStringLiteral("bob@example.com"));
    QCOMPARE(created->password(), generated);
    QVERIFY(created->hasValidTotp());
    QCOMPARE(created->tagList(), (QStringList{QStringLiteral("dev"), QStringLiteral("work")}));
}

void TestModernGui::testInPaneEditDiscardAndSave()
{
    const auto path = createDisposableVault(QStringLiteral("edit-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* editFieldsButton = m_window->findChild<QPushButton*>(QStringLiteral("viewEditFieldsButton"));
    QVERIFY(editFieldsButton);
    editFieldsButton->click();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* cancelButton = editor->findChild<QPushButton*>(QStringLiteral("editorCancel"));
    QVERIFY(titleEdit && cancelButton);

    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral(" Temp"));
    QVERIFY(editor->isDirty());

    handleNextMessageBox([](QMessageBox* box) {
        auto* discard = box->button(QMessageBox::Discard);
        QVERIFY(discard);
        discard->click();
    });
    cancelButton->click();
    QApplication::processEvents();

    QVERIFY(!m_window->findChild<EntryEditorWidget*>());
    auto* saveDbButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDbButton && !saveDbButton->isEnabled());
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Starter Entry"));

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    QVERIFY(titleEdit);
    titleEdit->selectAll();
    QTest::keyClicks(titleEdit, QStringLiteral("Saved Entry"));
    editor->findChild<QPushButton*>(QStringLiteral("editorSave"))->click();
    QApplication::processEvents();

    QVERIFY(!m_window->findChild<EntryEditorWidget*>());
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Saved Entry"));
    QVERIFY(saveDbButton->isEnabled());
}

void TestModernGui::testLockDuringUnsavedDraftIsImmediate()
{
    const auto path = createDisposableVault(QStringLiteral("lock-draft.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordCopy"))->click();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("SuperSecret!99"));

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    QVERIFY(titleEdit);
    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral(" Draft"));
    QVERIFY(editor->isDirty());

    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QApplication::processEvents();

    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QCOMPARE(pages->currentIndex(), 0);
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());
    QVERIFY(QApplication::clipboard()->text().isEmpty());
}

void TestModernGui::testDuplicateRecycleRestoreAndDelete()
{
    const auto path = createDisposableVault(QStringLiteral("lifecycle-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(entries && groups);
    QCOMPARE(entries->count(), 1);

    // Duplicate via Ctrl+D shortcut
    entries->setFocus();
    QTest::keyClick(entries, Qt::Key_D, Qt::ControlModifier);
    QTRY_COMPARE(entries->count(), 2);
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(),
             QStringLiteral("Starter Entry - Clone"));

    // Recycle via Delete shortcut (confirm disabled by Security_NoConfirmMoveEntryToRecycleBin=true)
    entries->setFocus();
    QTest::keyClick(entries, Qt::Key_Delete);
    QTRY_COMPARE(entries->count(), 1);
    QVERIFY(groups->topLevelItemCount() >= 1);

    // Select Recycle Bin filter and restore
    auto* recycleBinItem = findSidebarItem(groups, QStringLiteral("Recycle Bin"));
    QVERIFY(recycleBinItem);
    groups->setCurrentItem(recycleBinItem);
    QTRY_COMPARE(entries->count(), 1);

    auto* restoreButton = m_window->findChild<QPushButton*>(QStringLiteral("viewRestoreButton"));
    QVERIFY(restoreButton);
    restoreButton->click();
    QTRY_COMPARE(entries->count(), 0);

    // Switch back to All Items and verify 2 entries exist, then permanently delete one via Recycle Bin
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    groups->setCurrentItem(allItems);
    QTRY_COMPARE(entries->count(), 2);

    entries->setFocus();
    QTest::keyClick(entries, Qt::Key_Delete);
    QTRY_COMPARE(entries->count(), 1);

    recycleBinItem = findSidebarItem(groups, QStringLiteral("Recycle Bin"));
    QVERIFY(recycleBinItem);
    groups->setCurrentItem(recycleBinItem);
    QTRY_COMPARE(entries->count(), 1);
    entries->setFocus();
    handleNextMessageBox([](QMessageBox* box) {
        auto* yes = box->button(QMessageBox::Yes);
        QVERIFY(yes);
        yes->click();
    });
    QTest::keyClick(entries, Qt::Key_Delete);
    QTRY_COMPARE(entries->count(), 0);
}

void TestModernGui::testSidebarFiltersQuickFiltersAndSort()
{
    const auto path = m_dir.filePath(QStringLiteral("filters-gui.kdbx"));
    Database db;
    QVERIFY(db.setKey(m_key));

    auto* work = new Group;
    work->setUuid(QUuid::createUuid());
    work->setName(QStringLiteral("Work"));
    work->setParent(db.rootGroup());

    auto* personal = new Group;
    personal->setUuid(QUuid::createUuid());
    personal->setName(QStringLiteral("Personal"));
    personal->setParent(db.rootGroup());

    auto* zeta = new Entry;
    zeta->setUuid(QUuid::createUuid());
    zeta->setTitle(QStringLiteral("Zeta Vault"));
    zeta->setUsername(QStringLiteral("dev@example.com"));
    zeta->setPassword(QStringLiteral("V9!k2#mQ7@pL4$xR8zT1"));
    zeta->setUrl(QStringLiteral("https://zeta.example.com"));
    zeta->setTags(QStringLiteral("work, dev"));
    zeta->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
    zeta->setGroup(work);

    auto* alpha = new Entry;
    alpha->setUuid(QUuid::createUuid());
    alpha->setTitle(QStringLiteral("Alpha Mail"));
    alpha->setUsername(QStringLiteral("alex@example.net"));
    alpha->setPassword(QStringLiteral("P4@sW8!rT2#mN6$vB9xQ"));
    alpha->setUrl(QStringLiteral("https://mail.example.net"));
    alpha->setTags(QStringLiteral("personal"));
    alpha->setGroup(personal);

    auto* beta = new Entry;
    beta->setUuid(QUuid::createUuid());
    beta->setTitle(QStringLiteral("Beta Legacy"));
    beta->setUsername(QStringLiteral("legacy"));
    beta->setPassword(QStringLiteral("password123"));
    beta->setTags(QStringLiteral("work, legacy"));
    beta->setGroup(work);

    QString error;
    QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* chipScroll = m_window->findChild<QScrollArea*>(QStringLiteral("quickFilterChipScroll"));
    auto* chipAll = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_all"));
    auto* chipLogins = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_logins"));
    auto* chipTotp = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_totp"));
    auto* clearFilters = m_window->findChild<QPushButton*>(QStringLiteral("clearFiltersButton"));
    auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
    QVERIFY(groups && entries && chipScroll && chipAll && chipLogins && chipTotp && clearFilters && sortCombo);
    QVERIFY(chipScroll->isVisibleTo(m_window.get()));
    QVERIFY(chipAll->isChecked());

    // Default All Items sorted A-Z
    QCOMPARE(entries->count(), 3);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Alpha Mail"));
    QCOMPARE(entries->item(1)->text(), QStringLiteral("Beta Legacy"));
    QCOMPARE(entries->item(2)->text(), QStringLiteral("Zeta Vault"));

    // Sidebar smart filter: Two-Factor (2FA) hides quick filter chip bar
    auto* totpSidebar = findSidebarItem(groups, QStringLiteral("Two-Factor (2FA)"));
    QVERIFY(totpSidebar);
    groups->setCurrentItem(totpSidebar);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Zeta Vault"));
    QVERIFY(!chipScroll->isVisibleTo(m_window.get()));

    // Sidebar smart filter: Weak Passwords
    auto* weakSidebar = findSidebarItem(groups, QStringLiteral("Weak Passwords"));
    QVERIFY(weakSidebar);
    groups->setCurrentItem(weakSidebar);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Beta Legacy"));

    // Sidebar tag filter: dev
    auto* devTag = findSidebarItem(groups, QStringLiteral("dev"));
    QVERIFY(devTag);
    groups->setCurrentItem(devTag);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Zeta Vault"));

    // Back to All Items reveals quick filter chip bar again
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    groups->setCurrentItem(allItems);
    QTRY_COMPARE(entries->count(), 3);
    QVERIFY(chipScroll->isVisibleTo(m_window.get()));

    // Quick filter chips (single-select)
    chipTotp = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_totp"));
    chipAll = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_all"));
    QVERIFY(chipTotp && chipAll);
    chipTotp->click();
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Zeta Vault"));
    QVERIFY(chipTotp->isChecked());
    QVERIFY(!chipAll->isChecked());
    QVERIFY(clearFilters->isVisible());

    clearFilters->click();
    QTRY_COMPARE(entries->count(), 3);
    QVERIFY(!chipTotp->isChecked());
    QVERIFY(chipAll->isChecked());
    QVERIFY(!clearFilters->isVisible());

    // Sort descending (Z-A)
    const int descIdx = sortCombo->findData(static_cast<int>(VaultSession::SortOrder::TitleDesc));
    QVERIFY(descIdx >= 0);
    sortCombo->setCurrentIndex(descIdx);
    QTRY_VERIFY(entries->count() == 3 && entries->item(0) && entries->item(0)->text() == QStringLiteral("Zeta Vault")
                && entries->item(2));
    QCOMPARE(entries->item(2)->text(), QStringLiteral("Alpha Mail"));
}

void TestModernGui::testClassicBridgeSettingsDatabaseSettingsAndReports()
{
    // 1. Dark-mode AdaptiveIconEngine must recolor using QApplication::palette() without MainWindow
    {
        const auto savedPalette = QApplication::palette();
        QPalette darkPalette = savedPalette;
        darkPalette.setColor(QPalette::WindowText, QColor(240, 240, 240));
        darkPalette.setColor(QPalette::ButtonText, QColor(240, 240, 240));
        QApplication::setPalette(darkPalette);

        const QImage iconImage = icons()->icon(QStringLiteral("configure")).pixmap(QSize(16, 16)).toImage();
        int brightPixels = 0;
        for (int y = 0; y < iconImage.height(); ++y) {
            for (int x = 0; x < iconImage.width(); ++x) {
                const QRgb px = iconImage.pixel(x, y);
                if (qAlpha(px) > 128 && qGray(px) >= 180) {
                    ++brightPixels;
                }
            }
        }
        QApplication::setPalette(savedPalette);
        QVERIFY(brightPixels > 0);
    }

    // 2. Classic ApplicationSettingsWidget opens via App menu and closes cleanly
    auto* appMenuButton = m_window->findChild<QPushButton*>(QStringLiteral("appMenuButton"));
    auto* appSettingsAction = m_window->findChild<QAction*>(QStringLiteral("actionApplicationSettings"));
    QVERIFY(appMenuButton && appMenuButton->menu() && appSettingsAction);
    appSettingsAction->trigger();
    QTRY_VERIFY(m_window->findChild<ApplicationSettingsWidget*>() != nullptr);
    QPointer<QDialog> appSettingsDialog =
        qobject_cast<QDialog*>(m_window->findChild<ApplicationSettingsWidget*>()->window());
    QVERIFY(appSettingsDialog && appSettingsDialog->isVisible());
    appSettingsDialog->reject();
    QTRY_VERIFY(appSettingsDialog.isNull());

    // 3. Classic DatabaseSettingsDialog opens for unlocked vault and closes automatically on lock
    const auto path = createDisposableVault(QStringLiteral("bridge-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* dbSettingsAction = m_window->findChild<QAction*>(QStringLiteral("actionDatabaseSettings"));
    QVERIFY(dbSettingsAction && dbSettingsAction->isEnabled());
    dbSettingsAction->trigger();
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>() != nullptr);
    QPointer<QDialog> dbSettingsDlg = qobject_cast<QDialog*>(m_window->findChild<DatabaseSettingsDialog*>()->window());
    QVERIFY(dbSettingsDlg && dbSettingsDlg->isVisible());

    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_VERIFY(dbSettingsDlg.isNull());

    // 4. Classic ReportsDialog opens for unlocked vault and closes automatically on lock
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* reportsAction = m_window->findChild<QAction*>(QStringLiteral("actionDatabaseReports"));
    QVERIFY(reportsAction && reportsAction->isEnabled());
    reportsAction->trigger();
    QTRY_VERIFY(m_window->findChild<ReportsDialog*>() != nullptr);
    QPointer<QDialog> reportsDlg = qobject_cast<QDialog*>(m_window->findChild<ReportsDialog*>()->window());
    QVERIFY(reportsDlg && reportsDlg->isVisible());

    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_VERIFY(reportsDlg.isNull());
}

void TestModernGui::testInterfaceAndThemeSwitcher()
{
    qunsetenv("KEEPASSXC_GUI");

    // 1. Precedence matrix for GuiFrontendRegistry::resolveId(env, cfg)
    QCOMPARE(GuiFrontendRegistry::resolveId({}, {}), QStringLiteral("classic"));
    QCOMPARE(GuiFrontendRegistry::resolveId({}, QStringLiteral("classic")), QStringLiteral("classic"));
    QCOMPARE(GuiFrontendRegistry::resolveId({}, QStringLiteral("modern")), QStringLiteral("modern"));
    QCOMPARE(GuiFrontendRegistry::resolveId({}, QStringLiteral("  MODERN  ")), QStringLiteral("modern"));
    QCOMPARE(GuiFrontendRegistry::resolveId({}, QStringLiteral("invalid")), QStringLiteral("classic"));
    QCOMPARE(GuiFrontendRegistry::resolveId(QStringLiteral("classic"), QStringLiteral("modern")),
             QStringLiteral("classic"));
    QCOMPARE(GuiFrontendRegistry::resolveId(QStringLiteral("modern"), QStringLiteral("classic")),
             QStringLiteral("modern"));
    QCOMPARE(GuiFrontendRegistry::resolveId(QStringLiteral("bogus"), QStringLiteral("modern")),
             QStringLiteral("modern"));
    QCOMPARE(GuiFrontendRegistry::resolveId(QStringLiteral("bogus"), QStringLiteral("classic")),
             QStringLiteral("classic"));

    // 2. ModernWindow App menu: live Dark / Light switching & Classic interface prompt
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("themeButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("toolsMenuButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("settingsButton")) == nullptr);
    auto* appMenuButton = m_window->findChild<QPushButton*>(QStringLiteral("appMenuButton"));
    auto* themeMenu = m_window->findChild<QMenu*>(QStringLiteral("themeMenu"));
    auto* interfaceMenu = m_window->findChild<QMenu*>(QStringLiteral("interfaceMenu"));
    QVERIFY(appMenuButton && appMenuButton->menu() && themeMenu && interfaceMenu);

    auto* actionThemeDark = themeMenu->findChild<QAction*>(QStringLiteral("actionThemeDark"));
    auto* actionThemeLight = themeMenu->findChild<QAction*>(QStringLiteral("actionThemeLight"));
    auto* actionInterfaceClassic = interfaceMenu->findChild<QAction*>(QStringLiteral("actionInterface_classic"));
    QVERIFY(actionThemeDark && actionThemeLight && actionInterfaceClassic);

    actionThemeDark->trigger();
    QCOMPARE(config()->get(Config::GUI_ApplicationTheme).toString(), QStringLiteral("dark"));
    QVERIFY(kpxcApp->isDarkTheme());
    QVERIFY(actionThemeDark->isChecked());

    actionThemeLight->trigger();
    QCOMPARE(config()->get(Config::GUI_ApplicationTheme).toString(), QStringLiteral("light"));
    QVERIFY(!kpxcApp->isDarkTheme());
    QVERIFY(actionThemeLight->isChecked());

    qputenv("KEEPASSXC_GUI", "modern");
    QVERIFY(GuiFrontendRegistry::isOverriddenByEnv());
    handleNextMessageBox([](QMessageBox* box) {
        for (auto* button : box->buttons()) {
            if (box->buttonRole(button) == QMessageBox::NoRole) {
                button->click();
                return;
            }
        }
        box->reject();
    });
    actionInterfaceClassic->trigger();
    QTRY_COMPARE(config()->get(Config::GUI_Interface).toString(), QStringLiteral("classic"));
    QVERIFY(!GuiFrontendRegistry::isOverriddenByEnv());
    QVERIFY(actionInterfaceClassic->isChecked());

    auto* actionInterfaceModern = interfaceMenu->findChild<QAction*>(QStringLiteral("actionInterface_modern"));
    QVERIFY(actionInterfaceModern);

    // 3. Bridged ApplicationSettingsWidget Interface & Theme dropdowns sync back to ModernWindow
    auto* appSettingsAction = m_window->findChild<QAction*>(QStringLiteral("actionApplicationSettings"));
    QVERIFY(appSettingsAction);
    appSettingsAction->trigger();
    QTRY_VERIFY(m_window->findChild<ApplicationSettingsWidget*>() != nullptr);
    auto* settingsWidget = m_window->findChild<ApplicationSettingsWidget*>();
    QPointer<QDialog> appSettingsDialog = qobject_cast<QDialog*>(settingsWidget->window());
    QVERIFY(appSettingsDialog && appSettingsDialog->isVisible());

    auto* interfaceCombo = settingsWidget->findChild<QComboBox*>(QStringLiteral("interfaceComboBox"));
    auto* themeCombo = settingsWidget->findChild<QComboBox*>(QStringLiteral("themeComboBox"));
    QVERIFY(interfaceCombo && themeCombo);
    QCOMPARE(interfaceCombo->count(), 2);
    QCOMPARE(themeCombo->count(), 4);
    QCOMPARE(interfaceCombo->currentData().toString(), QStringLiteral("classic"));

    const int modernIdx = interfaceCombo->findData(QStringLiteral("modern"));
    QVERIFY(modernIdx >= 0);
    interfaceCombo->setCurrentIndex(modernIdx);

    const int darkIdx = themeCombo->findData(QStringLiteral("dark"));
    QVERIFY(darkIdx >= 0);
    themeCombo->setCurrentIndex(darkIdx);

    auto* buttonBox = settingsWidget->findChild<QDialogButtonBox*>();
    QVERIFY(buttonBox && buttonBox->button(QDialogButtonBox::Ok));
    buttonBox->button(QDialogButtonBox::Ok)->click();
    QTRY_VERIFY(appSettingsDialog.isNull());

    QCOMPARE(config()->get(Config::GUI_ApplicationTheme).toString(), QStringLiteral("dark"));
    QCOMPARE(config()->get(Config::GUI_Interface).toString(), QStringLiteral("modern"));
    QVERIFY(kpxcApp->isDarkTheme());
    QVERIFY(actionThemeDark->isChecked());
    QVERIFY(actionInterfaceModern->isChecked());

    // 4. Cohesive styling tokens & standalone generator dialog styling
    const auto qss = ModernTheme::buildStylesheet(ModernTheme::colors(m_window->palette()));
    QVERIFY(!qss.contains(QStringLiteral("border-radius: 12px")));
    QVERIFY(qss.contains(QStringLiteral("border-radius: 6px")));
    auto* generatorButton = m_window->findChild<QPushButton*>(QStringLiteral("generatorButton"));
    QVERIFY(generatorButton);
    generatorButton->click();
    QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("modernDialog")) != nullptr);
    auto* genDialog = m_window->findChild<QDialog*>(QStringLiteral("modernDialog"));
    QVERIFY(!genDialog->styleSheet().isEmpty());
    auto* regenBtn = genDialog->findChild<QPushButton*>(QStringLiteral("generatorRegenerate"));
    QVERIFY(regenBtn);
    QCOMPARE(regenBtn->property("role").toString(), QStringLiteral("subtleAction"));
    genDialog->accept();
    QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("modernDialog")) == nullptr);

    // Reset back cleanly
    qunsetenv("KEEPASSXC_GUI");
    config()->set(Config::GUI_ApplicationTheme, QStringLiteral("auto"));
    kpxcApp->applyTheme();
}

void TestModernGui::testSyncButtonRemoteSyncAndMerge()
{
    config()->remove(Config::GUI_RemoteSyncState);
    config()->sync();
    const auto localPath = m_dir.filePath(QStringLiteral("sync-local.kdbx"));
    const auto remoteSourcePath = m_dir.filePath(QStringLiteral("sync-remote.kdbx"));
    const auto remoteUploadedPath = m_dir.filePath(QStringLiteral("sync-uploaded.kdbx"));
    const auto mergeSourcePath = m_dir.filePath(QStringLiteral("sync-merge.kdbx"));

    // 1. Create remote database with "Remote Only"
    {
        Database remoteDb;
        QVERIFY(remoteDb.setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Remote Only"));
        entry->setUsername(QStringLiteral("remote-user"));
        entry->setGroup(remoteDb.rootGroup());
        QString err;
        QVERIFY2(remoteDb.saveAs(remoteSourcePath, Database::Atomic, {}, &err), qPrintable(err));
    }

    // 2. Create extra database for Merge test with "Merged Entry"
    {
        Database mergeDb;
        QVERIFY(mergeDb.setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Merged Entry"));
        entry->setGroup(mergeDb.rootGroup());
        QString err;
        QVERIFY2(mergeDb.saveAs(mergeSourcePath, Database::Atomic, {}, &err), qPrintable(err));
    }

    // 3. Create local database with "Local Only" + RemoteSettings profile "Cloud"
    {
        auto localDb = QSharedPointer<Database>::create();
        QVERIFY(localDb->setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Local Only"));
        entry->setUsername(QStringLiteral("local-user"));
        entry->setGroup(localDb->rootGroup());

        RemoteSettings remoteSettings(localDb);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Cloud");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();

        QString err;
        QVERIFY2(localDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(localPath, *params, localDb);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    const auto resetRemoteHook = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    RemoteHandler::setRemoteProcessFunc([remoteSourcePath, remoteUploadedPath](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, remoteSourcePath, remoteUploadedPath));
    });

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    QVERIFY(syncButton && m_window->findChild<QMenu*>(QStringLiteral("syncMenu")));
    QVERIFY(!syncButton->isEnabled());

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(syncButton->isEnabled());

    // Trigger dynamic Sync menu build: single target hides redundant row; Merge lives in Vault -> Import
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Cloud")) == nullptr);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) == nullptr);
    auto* setupAction = syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"));
    auto* importMenu = m_window->findChild<QMenu*>(QStringLiteral("importMenu"));
    auto* mergeAction = importMenu ? importMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) : nullptr;
    QVERIFY(setupAction && importMenu && mergeAction);
    QCOMPARE(setupAction->text(), QStringLiteral("Sync Settings…"));

    triggerSyncPopoverAction(m_window.get());
    QApplication::processEvents();

    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entries);
    QCOMPARE(entries->count(), 2);

    // Verify uploaded remote vault has both entries
    QVERIFY(QFileInfo::exists(remoteUploadedPath));
    {
        Database uploadedDb;
        QString err;
        QVERIFY2(uploadedDb.open(remoteUploadedPath, m_key, &err), qPrintable(err));
        QVERIFY(uploadedDb.rootGroup()->findEntryByPath(QStringLiteral("/Local Only")));
        QVERIFY(uploadedDb.rootGroup()->findEntryByPath(QStringLiteral("/Remote Only")));
    }

    // Verify Setup Remote Sync opens DatabaseSettingsDialog on Remote Sync page
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    setupAction = syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"));
    QVERIFY(setupAction);
    setupAction->trigger();
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>() != nullptr);
    auto* dbSettingsDlg = qobject_cast<QDialog*>(m_window->findChild<DatabaseSettingsDialog*>()->window());
    auto* remoteWidget = dbSettingsDlg->findChild<DatabaseSettingsWidgetRemote*>();
    QVERIFY(remoteWidget && remoteWidget->isVisible());
    dbSettingsDlg->reject();
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>() == nullptr);

    // Verify Merge flow integrates cleanly with MergeDialog
    auto* mergeTimer = new QTimer(this);
    mergeTimer->setInterval(20);
    connect(mergeTimer, &QTimer::timeout, mergeTimer, [mergeTimer]() {
        if (auto* dlg = qobject_cast<MergeDialog*>(QApplication::activeModalWidget())) {
            if (auto* bb = dlg->findChild<QDialogButtonBox*>()) {
                if (auto* ok = bb->button(QDialogButtonBox::Ok)) {
                    mergeTimer->stop();
                    mergeTimer->deleteLater();
                    ok->click();
                }
            }
        }
    });
    mergeTimer->start();

    bool mergedChanged = false;
    QString mergeMessage;
    const auto activeDb = m_window->findChild<QListWidget*>(QStringLiteral("entryList")) ? true : false;
    QVERIFY(activeDb);
    mergeAction->setEnabled(true);
    // Test mergeDatabaseFromFile directly (avoids OS file chooser in headless Xvfb)
    Database dbCheck;
    QString err;
    QVERIFY2(dbCheck.open(localPath, m_key, &err), qPrintable(err));
    // Trigger merge against the live VaultSession database via ModernWindow child or reopen check
    QPointer<QAction> checkSetup = setupAction;
    QVERIFY(!checkSetup.isNull());
    auto localDbPtr = QSharedPointer<Database>::create();
    QVERIFY2(localDbPtr->open(localPath, m_key, &err), qPrintable(err));
    QVERIFY(ClassicBridge::mergeDatabaseFromFile(
        m_window.get(), localDbPtr, mergeSourcePath, &mergedChanged, &mergeMessage));
    QVERIFY(mergedChanged);
    QVERIFY(localDbPtr->rootGroup()->findEntryByPath(QStringLiteral("/Merged Entry")));
}

void TestModernGui::testCreditCardEmptyFieldsAndTemplates()
{
    const auto path = m_dir.filePath(QStringLiteral("credit-card-ui.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* ccGroup = new Group;
        ccGroup->setUuid(QUuid::createUuid());
        ccGroup->setName(QStringLiteral("Credit Cards"));
        ccGroup->setParent(db.rootGroup());

        // Non-templated Credit Card entry (no _etm_template_uuid, empty Username/Password/URL)
        auto* debit = new Entry;
        debit->setUuid(QUuid::createUuid());
        debit->setTitle(QStringLiteral("[Lloyds GBP] Debit"));
        debit->setIcon(66);
        debit->attributes()->set(QStringLiteral("Card Number"), QStringLiteral("4111 2222 3333 4444"), false);
        debit->attributes()->set(QStringLiteral("CVV"), QStringLiteral("512"), true);
        debit->attributes()->set(QStringLiteral("Expiry"), QStringLiteral("12/29"), false);
        debit->setGroup(ccGroup);

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    // 1. Non-templated Credit Card hides empty Username/Password/URL completely
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(),
             QStringLiteral("[Lloyds GBP] Debit"));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewUsernameCopy")));
    QVERIFY(!m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue")));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewUrlCopy")));

    auto* cardNum = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Card Number"));
    auto* cvvVal = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_CVV"));
    auto* cvvReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewCustomReveal_CVV"));
    QVERIFY(cardNum && cvvVal && cvvReveal);
    QCOMPARE(cardNum->text(), QStringLiteral("4111 2222 3333 4444"));
    QCOMPARE(cvvVal->text(), QStringLiteral("••••"));
    cvvReveal->click();
    QCOMPARE(cvvVal->text(), QStringLiteral("512"));

    // 2. Create new entry from Template -> Credit Card via newTemplateButton menu
    auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    QVERIFY(templateButton && templateButton->menu());
    auto* templateMenu = templateButton->menu();
    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* creditCardAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Credit Card"));
    QVERIFY(creditCardAction);
    creditCardAction->trigger();
    QApplication::processEvents();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* templateCombo = editor->findChild<QComboBox*>(QStringLiteral("editorTemplateCombo"));
    auto* showLoginCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorShowLoginFields"));
    auto* usernameEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* cardNumEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Card Number"));
    auto* cvvEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_CVV"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(templateCombo && showLoginCheck && usernameEdit && titleEdit && cardNumEdit && cvvEdit && saveEditor);

    QCOMPARE(templateCombo->currentText(), QStringLiteral("Credit Card"));
    QVERIFY(showLoginCheck->isVisibleTo(editor));
    QVERIFY(!showLoginCheck->isChecked());
    QVERIFY(!usernameEdit->isVisibleTo(editor));

    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral("Corporate Amex"));
    cardNumEdit->setFocus();
    QTest::keyClicks(cardNumEdit, QStringLiteral("3782 822463 10005"));
    cvvEdit->setFocus();
    QTest::keyClicks(cvvEdit, QStringLiteral("8431"));
    saveEditor->click();
    QApplication::processEvents();
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());

    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Corporate Amex"));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewUsernameCopy")));
    QVERIFY(!m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue")));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewUrlCopy")));

    auto* savedNumLabel = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Card Number"));
    auto* savedCvvLabel = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_CVV"));
    auto* savedCvvReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewCustomReveal_CVV"));
    QVERIFY(savedNumLabel && savedCvvLabel && savedCvvReveal);
    QCOMPARE(savedNumLabel->text(), QStringLiteral("3782 822463 10005"));
    QCOMPARE(savedCvvLabel->text(), QStringLiteral("••••"));
    savedCvvReveal->click();
    QCOMPARE(savedCvvLabel->text(), QStringLiteral("8431"));

    // Save to disk and verify _etm_template_uuid + Templates/Credit Card persisted
    auto* saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb && saveDb->isEnabled());
    saveDb->trigger();
    QApplication::processEvents();

    Database reopened;
    QString err;
    QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
    const auto* createdCard = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Corporate Amex"));
    QVERIFY(createdCard);
    QVERIFY(createdCard->username().isEmpty());
    QCOMPARE(createdCard->attributes()->value(QStringLiteral("Card Number")), QStringLiteral("3782 822463 10005"));
    QCOMPARE(createdCard->attributes()->value(QStringLiteral("CVV")), QStringLiteral("8431"));
    QVERIFY(!createdCard->attributes()->value(QStringLiteral("_etm_template_uuid")).isEmpty());
    QVERIFY(reopened.metadata()->entryTemplatesGroup() != nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByPath(QStringLiteral("/Templates/Credit Card")) != nullptr);
}

void TestModernGui::testGroupManagementAndMoveEntry()
{
    const auto path = m_dir.filePath(QStringLiteral("groups-gui.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        db.metadata()->setName(QStringLiteral("VaultRoot"));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));
        db.metadata()->setRecycleBinEnabled(true);

        auto* work = new Group;
        work->setUuid(QUuid::createUuid());
        work->setName(QStringLiteral("Work"));
        work->setParent(db.rootGroup());

        auto* payroll = new Entry;
        payroll->setUuid(QUuid::createUuid());
        payroll->setTitle(QStringLiteral("Payroll Portal"));
        payroll->setUsername(QStringLiteral("alex"));
        payroll->setPassword(QStringLiteral("Str0ngPass!"));
        payroll->setGroup(work);

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* newGroupBtn = m_window->findChild<QPushButton*>(QStringLiteral("newGroupButton"));
    QVERIFY(groups && entries && newGroupBtn);

    // 1. Create a new group "Finance" via + Group button
    auto* rootItem = findSidebarItem(groups, QStringLiteral("VaultRoot"));
    QVERIFY(rootItem);
    groups->setCurrentItem(rootItem);
    QApplication::processEvents();

    handleNextModalDialog([](QDialog* dlg) {
        QCOMPARE(dlg->objectName(), QStringLiteral("groupEditDialog"));
        auto* nameEdit = dlg->findChild<QLineEdit*>(QStringLiteral("groupNameEdit"));
        auto* notesEdit = dlg->findChild<QPlainTextEdit*>(QStringLiteral("groupNotesEdit"));
        auto* iconBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupIconPickerButton"));
        auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupSaveButton"));
        QVERIFY(nameEdit && notesEdit && iconBtn && saveBtn);
        nameEdit->setText(QStringLiteral("Finance"));
        notesEdit->setPlainText(QStringLiteral("Bank and cards"));
        handleModalDialogByName(QStringLiteral("iconPickerDialog"), [saveBtn](QDialog* pickerDlg) {
            auto* stdList = pickerDlg->findChild<QListWidget*>(QStringLiteral("iconStandardList"));
            auto* acceptBtn = pickerDlg->findChild<QPushButton*>(QStringLiteral("iconPickerAccept"));
            QVERIFY(stdList && acceptBtn);
            QVERIFY(stdList->count() > 66);
            stdList->setCurrentRow(66);
            acceptBtn->click();
            QTimer::singleShot(0, saveBtn, [saveBtn] { saveBtn->click(); });
        });
        iconBtn->click();
    });
    newGroupBtn->click();
    QApplication::processEvents();

    auto* financeItem = findSidebarItem(groups, QStringLiteral("Finance"));
    QVERIFY(financeItem);

    // 2. Edit Payroll Portal via EntryEditorWidget and change its Group from Work to Finance
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    groups->setCurrentItem(allItems);
    QApplication::processEvents();
    QVERIFY(entries->count() == 1);

    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    QApplication::processEvents();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* groupCombo = editor->findChild<QComboBox*>(QStringLiteral("editorGroupCombo"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(groupCombo && saveEditor);

    const int financeComboIdx = groupCombo->findText(QStringLiteral("Finance"), Qt::MatchEndsWith);
    QVERIFY(financeComboIdx >= 0);
    groupCombo->setCurrentIndex(financeComboIdx);
    QVERIFY(editor->isDirty());
    saveEditor->click();
    QApplication::processEvents();
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());

    financeItem = findSidebarItem(groups, QStringLiteral("Finance"));
    QVERIFY(financeItem);
    QCOMPARE(financeItem->data(0, ModernTheme::CountRole).toInt(), 1);

    // 3. Edit group "Finance" -> rename to "Wealth" via groupTree context menu
    groups->expandAll();
    groups->scrollToItem(financeItem);
    QApplication::processEvents();
    const auto financeRect = groups->visualItemRect(financeItem);
    QVERIFY(!financeRect.isEmpty());
    QCOMPARE(groups->itemAt(financeRect.center()), financeItem);

    emit groups->customContextMenuRequested(financeRect.center());
    QPointer<QMenu> groupMenu = groups->findChild<QMenu*>(QStringLiteral("groupContextMenu"));
    QVERIFY(groupMenu);
    auto* editGroupAction = groupMenu->findChild<QAction*>(QStringLiteral("actionEditGroup"));
    QVERIFY(editGroupAction);

    bool editDialogHandled = false;
    handleNextModalDialog([&editDialogHandled](QDialog* dlg) {
        editDialogHandled = true;
        auto* nameEdit = dlg->findChild<QLineEdit*>(QStringLiteral("groupNameEdit"));
        auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupSaveButton"));
        QVERIFY(nameEdit && saveBtn);
        nameEdit->setText(QStringLiteral("Wealth"));
        saveBtn->click();
    });
    groupMenu->close();
    editGroupAction->trigger();
    QApplication::processEvents();
    QVERIFY(editDialogHandled);

    auto* wealthItem = findSidebarItem(groups, QStringLiteral("Wealth"));
    QVERIFY(wealthItem);

    // 4. Recycle "Wealth" (plus Payroll Portal inside it) via groupTree context menu
    groups->expandAll();
    groups->scrollToItem(wealthItem);
    QApplication::processEvents();
    const auto wealthRect = groups->visualItemRect(wealthItem);
    QVERIFY(!wealthRect.isEmpty());
    QCOMPARE(groups->itemAt(wealthRect.center()), wealthItem);

    emit groups->customContextMenuRequested(wealthRect.center());
    groupMenu = groups->findChild<QMenu*>(QStringLiteral("groupContextMenu"));
    QVERIFY(groupMenu);
    auto* deleteGroupAction = groupMenu->findChild<QAction*>(QStringLiteral("actionDeleteGroup"));
    QVERIFY(deleteGroupAction);

    bool deleteBoxHandled = false;
    handleNextMessageBox([&deleteBoxHandled](QMessageBox* box) {
        deleteBoxHandled = true;
        box->button(QMessageBox::Yes)->click();
    });
    groupMenu->close();
    deleteGroupAction->trigger();
    QApplication::processEvents();
    QVERIFY(deleteBoxHandled);

    auto* binItem = findSidebarItem(groups, QStringLiteral("Recycle Bin"));
    QVERIFY(binItem);
    QCOMPARE(binItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(binItem->childCount(), 1);
    QCOMPARE(binItem->child(0)->text(0), QStringLiteral("Wealth"));

    // 5. Empty Recycle Bin via Recycle Bin context menu
    groups->expandAll();
    groups->scrollToItem(binItem);
    QApplication::processEvents();
    const auto binRect = groups->visualItemRect(binItem);
    QVERIFY(!binRect.isEmpty());
    QCOMPARE(groups->itemAt(binRect.center()), binItem);

    emit groups->customContextMenuRequested(binRect.center());
    groupMenu = groups->findChild<QMenu*>(QStringLiteral("groupContextMenu"));
    QVERIFY(groupMenu);
    auto* emptyAction = groupMenu->findChild<QAction*>(QStringLiteral("actionEmptyRecycleBin"));
    QVERIFY(emptyAction && emptyAction->isEnabled());

    bool emptyBoxHandled = false;
    handleNextMessageBox([&emptyBoxHandled](QMessageBox* box) {
        emptyBoxHandled = true;
        box->button(QMessageBox::Yes)->click();
    });
    groupMenu->close();
    emptyAction->trigger();
    QApplication::processEvents();
    QVERIFY(emptyBoxHandled);

    binItem = findSidebarItem(groups, QStringLiteral("Recycle Bin"));
    QVERIFY(binItem);
    QCOMPARE(binItem->data(0, ModernTheme::CountRole).toInt(), 0);
    QVERIFY(!findSidebarItem(groups, QStringLiteral("Wealth")));

    // 6. Save and verify persistence
    auto* saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb && saveDb->isEnabled());
    saveDb->trigger();
    QApplication::processEvents();

    Database reopened;
    QString err;
    QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
    QVERIFY(reopened.rootGroup()->findGroupByPath(QStringLiteral("/Work")) != nullptr);
    QVERIFY(reopened.rootGroup()->findGroupByPath(QStringLiteral("/Wealth")) == nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByPath(QStringLiteral("/Work/Payroll Portal")) == nullptr);
}

void TestModernGui::testAttachmentsAndHistory()
{
    const auto path = m_dir.filePath(QStringLiteral("attachments-history-gui.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Vault Secret"));
        entry->setUsername(QStringLiteral("admin"));
        entry->setPassword(QStringLiteral("FirstPass1"));
        entry->attachments()->set(QStringLiteral("readme.txt"), QByteArrayLiteral("Line 1\nLine 2"));
        entry->attachments()->set(QStringLiteral("blob.bin"), QByteArray("\x00\xff\x01\x02", 4));
        entry->setGroup(db.rootGroup());

        entry->beginUpdate();
        entry->setPassword(QStringLiteral("SecondPass2"));
        entry->endUpdate();

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    // 1. Check ATTACHMENTS card and text preview dialog
    auto* attCard = m_window->findChild<QWidget*>(QStringLiteral("viewAttachmentsCard"));
    QVERIFY(attCard);
    auto* previewReadme = m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_readme.txt"));
    auto* previewBlob = m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_blob.bin"));
    QVERIFY(previewReadme && previewBlob);
    QVERIFY(previewReadme->isEnabled());
    QVERIFY(!previewBlob->isEnabled());

    bool previewShown = false;
    handleNextModalDialog([&previewShown](QDialog* dlg) {
        QCOMPARE(dlg->objectName(), QStringLiteral("attachmentPreviewDialog"));
        auto* text = dlg->findChild<QPlainTextEdit*>(QStringLiteral("attachmentPreviewText"));
        auto* closeBtn = dlg->findChild<QPushButton*>(QStringLiteral("attachmentPreviewCloseButton"));
        QVERIFY(text && closeBtn);
        QCOMPARE(text->toPlainText(), QStringLiteral("Line 1\nLine 2"));
        previewShown = true;
        closeBtn->click();
    });
    previewReadme->click();
    QApplication::processEvents();
    QVERIFY(previewShown);

    // 2. Check HISTORY card & snapshot dialog reveal
    auto* histCard = m_window->findChild<QWidget*>(QStringLiteral("viewHistoryCard"));
    QVERIFY(histCard);
    auto* viewHist0 = m_window->findChild<QPushButton*>(QStringLiteral("viewHistoryView_0"));
    QVERIFY(viewHist0);

    bool snapshotShown = false;
    handleNextModalDialog([&snapshotShown](QDialog* dlg) {
        QCOMPARE(dlg->objectName(), QStringLiteral("historySnapshotDialog"));
        auto* pwLabel = dlg->findChild<QLabel*>(QStringLiteral("historyField_Password"));
        auto* revealBtn = dlg->findChild<QPushButton*>(QStringLiteral("historyReveal_Password"));
        auto* closeBtn = dlg->findChild<QPushButton*>(QStringLiteral("historySnapshotClose"));
        QVERIFY(pwLabel && revealBtn && closeBtn);
        QCOMPARE(pwLabel->text(), QStringLiteral("••••"));
        revealBtn->click();
        QCOMPARE(pwLabel->text(), QStringLiteral("FirstPass1"));
        snapshotShown = true;
        closeBtn->click();
    });
    viewHist0->click();
    QApplication::processEvents();
    QVERIFY(snapshotShown);

    // 3. Stage attachment add + remove inside EntryEditorWidget
    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    QApplication::processEvents();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* removeBlob = editor->findChild<QPushButton*>(QStringLiteral("editorRemoveAttachment_blob.bin"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(removeBlob && saveEditor);
    removeBlob->click();
    editor->addAttachmentData(QStringLiteral("cert.pem"), QByteArrayLiteral("PEM DATA"));
    QVERIFY(editor->isDirty());
    saveEditor->click();
    QApplication::processEvents();
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());

    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_cert.pem")));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_blob.bin")));

    // 4. Restore history revision 0 and clear remaining history
    auto* restoreHist0 = m_window->findChild<QPushButton*>(QStringLiteral("viewHistoryRestore_0"));
    QVERIFY(restoreHist0);
    bool restoreConfirmed = false;
    handleNextMessageBox([&restoreConfirmed](QMessageBox* box) {
        restoreConfirmed = true;
        box->button(QMessageBox::Yes)->click();
    });
    restoreHist0->click();
    QApplication::processEvents();
    QVERIFY(restoreConfirmed);

    auto* pwReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"));
    auto* pwVal = m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue"));
    QVERIFY(pwReveal && pwVal);
    pwReveal->click();
    QCOMPARE(pwVal->text(), QStringLiteral("FirstPass1"));

    auto* clearHist = m_window->findChild<QPushButton*>(QStringLiteral("viewHistoryClearAll"));
    QVERIFY(clearHist);
    bool clearConfirmed = false;
    handleNextMessageBox([&clearConfirmed](QMessageBox* box) {
        clearConfirmed = true;
        box->button(QMessageBox::Yes)->click();
    });
    clearHist->click();
    QApplication::processEvents();
    QVERIFY(clearConfirmed);
    QVERIFY(!m_window->findChild<QWidget*>(QStringLiteral("viewHistoryCard")));

    // 5. Save to disk and verify persistence
    auto* saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb && saveDb->isEnabled());
    saveDb->trigger();
    QApplication::processEvents();

    Database reopened;
    QString err;
    QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
    const auto* saved = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Vault Secret"));
    QVERIFY(saved);
    QCOMPARE(saved->password(), QStringLiteral("FirstPass1"));
    QVERIFY(saved->attachments()->hasKey(QStringLiteral("readme.txt")));
    QVERIFY(saved->attachments()->hasKey(QStringLiteral("blob.bin")));
    QVERIFY(!saved->attachments()->hasKey(QStringLiteral("cert.pem")));
    QVERIFY(saved->historyItems().isEmpty());
}

void TestModernGui::testMetadataIconsExpiryAndTotpQr()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const auto path = createDisposableVault(QStringLiteral("metadata-gui.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Starter Entry"));

    const auto customIconPath = m_dir.filePath(QStringLiteral("custom-portal.png"));
    {
        QImage img(48, 48, QImage::Format_ARGB32);
        img.fill(QColor(QStringLiteral("#2563eb")));
        QVERIFY(img.save(customIconPath, "PNG"));
    }

    // 1. Entry icon picker: import & assign custom icon, then revert to standard icon
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* iconBtn = editor->findChild<QPushButton*>(QStringLiteral("editorIconButton"));
    auto* editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(iconBtn && editorSaveBtn);

    QUuid pickedCustomUuid;
    handleModalDialogByName(QStringLiteral("iconPickerDialog"), [&](QDialog* dlg) {
        auto* picker = qobject_cast<IconPickerDialog*>(dlg);
        auto* acceptBtn = dlg->findChild<QPushButton*>(QStringLiteral("iconPickerAccept"));
        QVERIFY(picker && acceptBtn);
        QString importErr;
        QVERIFY2(picker->importCustomIconFromFile(customIconPath, &importErr), qPrintable(importErr));
        QVERIFY(picker->isCustomIcon());
        pickedCustomUuid = picker->selectedIconUuid();
        QVERIFY(!pickedCustomUuid.isNull());
        acceptBtn->click();
    });
    iconBtn->click();
    QTRY_COMPARE(editor->selectedIconUuid(), pickedCustomUuid);
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    if (auto* saveDbBtn = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
        saveDbBtn && saveDbBtn->isEnabled()) {
        saveDbBtn->trigger();
        QTRY_VERIFY(!saveDbBtn->isEnabled());
    }
    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* entry = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Starter Entry"));
        QVERIFY(entry);
        QCOMPARE(entry->iconUuid(), pickedCustomUuid);
    }

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    iconBtn = editor->findChild<QPushButton*>(QStringLiteral("editorIconButton"));
    editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(iconBtn && editorSaveBtn);

    handleModalDialogByName(QStringLiteral("iconPickerDialog"), [](QDialog* dlg) {
        auto* tabStd = dlg->findChild<QPushButton*>(QStringLiteral("iconTabStandard"));
        auto* stdList = dlg->findChild<QListWidget*>(QStringLiteral("iconStandardList"));
        auto* acceptBtn = dlg->findChild<QPushButton*>(QStringLiteral("iconPickerAccept"));
        QVERIFY(tabStd && stdList && acceptBtn);
        tabStd->click();
        QVERIFY(stdList->count() > 19);
        stdList->setCurrentRow(19);
        acceptBtn->click();
    });
    iconBtn->click();
    QTRY_VERIFY(editor->selectedIconUuid().isNull());
    QCOMPARE(editor->selectedIconNumber(), 19);
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    if (auto* saveDbBtn = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
        saveDbBtn && saveDbBtn->isEnabled()) {
        saveDbBtn->trigger();
        QTRY_VERIFY(!saveDbBtn->isEnabled());
    }
    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* entry = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Starter Entry"));
        QVERIFY(entry);
        QVERIFY(entry->iconUuid().isNull());
        QCOMPARE(entry->iconNumber(), 19);
    }

    // 2. Expiration toggle, preset, past expiry -> Expired badge/filter, and clear expiry
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* expiresCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorExpiresCheck"));
    auto* expiryDateEdit = editor->findChild<QDateTimeEdit*>(QStringLiteral("editorExpiryDateTime"));
    auto* preset30Btn = editor->findChild<QPushButton*>(QStringLiteral("editorExpiryPreset30d"));
    editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(expiresCheck && expiryDateEdit && preset30Btn && editorSaveBtn);
    QVERIFY(!expiresCheck->isChecked());
    QVERIFY(!expiryDateEdit->isEnabled());

    preset30Btn->click();
    QVERIFY(expiresCheck->isChecked());
    QVERIFY(expiryDateEdit->isEnabled());
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewExpiryPill")) != nullptr);
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("expiredPill")) == nullptr);

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    expiryDateEdit = editor->findChild<QDateTimeEdit*>(QStringLiteral("editorExpiryDateTime"));
    editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(expiryDateEdit && editorSaveBtn);
    expiryDateEdit->setDateTime(Clock::currentDateTime().addDays(-2));
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("expiredPill")) != nullptr);
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewExpiryPill")) == nullptr);

    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(groups && entries);
    auto* expiredSidebar = findSidebarItem(groups, QStringLiteral("Expired"));
    QVERIFY(expiredSidebar);
    groups->setCurrentItem(expiredSidebar);
    QTRY_COMPARE(entries->count(), 1);
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    groups->setCurrentItem(allItems);
    QTRY_COMPARE(entries->count(), 1);

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    expiresCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorExpiresCheck"));
    editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(expiresCheck && editorSaveBtn && expiresCheck->isChecked());
    expiresCheck->click();
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("expiredPill")) == nullptr);
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewExpiryPill")) == nullptr);
    auto* expiredAfterClear = findSidebarItem(groups, QStringLiteral("Expired"));
    QVERIFY(expiredAfterClear != nullptr);
    QCOMPARE(expiredAfterClear->data(0, ModernTheme::CountRole).toInt(), 0);

    // 3. TOTP otpauth:// Paste URI + native QR dialog + lock cleanup
    const auto otpUri = QStringLiteral(
        "otpauth://totp/Starter%20Entry:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256");
    QApplication::clipboard()->setText(otpUri);

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    if (auto* addTotp = editor->findChild<QCheckBox*>(QStringLiteral("editorAddTotp"))) {
        addTotp->click();
    } else if (auto* replaceTotp = editor->findChild<QCheckBox*>(QStringLiteral("editorReplaceTotp"))) {
        replaceTotp->click();
    } else {
        QFAIL("Neither editorAddTotp nor editorReplaceTotp was found");
    }
    auto* pasteUriBtn = editor->findChild<QPushButton*>(QStringLiteral("editorTotpPasteUri"));
    auto* totpSecretEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTotpSecret"));
    editorSaveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(pasteUriBtn && totpSecretEdit && editorSaveBtn);
    pasteUriBtn->click();
    QCOMPARE(totpSecretEdit->text(), otpUri);
    bool foundParsedHint = false;
    for (auto* lbl : editor->findChildren<QLabel*>()) {
        if (lbl->isVisible() && lbl->text().contains(QStringLiteral("SHA-256"))
            && lbl->text().contains(QStringLiteral("60s"))) {
            foundParsedHint = true;
            break;
        }
    }
    QVERIFY(foundParsedHint);
    editorSaveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    auto* qrBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewTotpQrButton"));
    QVERIFY(qrBtn);
    qrBtn->click();
    QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("totpQrDialog")) != nullptr);
    QPointer<QDialog> qrDlg = m_window->findChild<QDialog*>(QStringLiteral("totpQrDialog"));
    QVERIFY(qrDlg && qrDlg->isVisible() && !qrDlg->isModal());

    auto* svgWidget = qrDlg->findChild<SquareSvgWidget*>(QStringLiteral("totpQrSvg"));
    auto* uriLabel = qrDlg->findChild<QLabel*>(QStringLiteral("totpQrUriLabel"));
    auto* revealBtn = qrDlg->findChild<QPushButton*>(QStringLiteral("totpQrRevealButton"));
    auto* copyUriBtn = qrDlg->findChild<QPushButton*>(QStringLiteral("totpQrCopyUriButton"));
    QVERIFY(svgWidget && uriLabel && revealBtn && copyUriBtn);
    QVERIFY(!uriLabel->text().contains(QStringLiteral("JBSWY3DPEHPK3PXP")));

    revealBtn->click();
    QVERIFY(uriLabel->text().contains(QStringLiteral("otpauth://totp/")));
    QVERIFY(uriLabel->text().contains(QStringLiteral("JBSWY3DPEHPK3PXP")));

    QApplication::clipboard()->clear();
    copyUriBtn->click();
    QVERIFY(QApplication::clipboard()->text().contains(QStringLiteral("otpauth://totp/")));
    QVERIFY(QApplication::clipboard()->text().contains(QStringLiteral("JBSWY3DPEHPK3PXP")));

    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_VERIFY(qrDlg.isNull());
    QVERIFY(QApplication::clipboard()->text().isEmpty());
}

void TestModernGui::testUnlockRecentDatabasesAndHardwareKeyUi()
{
    config()->set(Config::RememberLastDatabases, true);
    config()->set(Config::NumberOfRememberedLastDatabases, 5);
    config()->set(Config::RememberLastKeyFiles, true);
    config()->remove(Config::LastDatabases);
    config()->remove(Config::LastKeyFiles);
    config()->remove(Config::LastChallengeResponse);

    const auto db1Path = createDisposableVault(QStringLiteral("recent-one.kdbx"));
    QVERIFY(!db1Path.isEmpty());

    const auto keyFilePath = m_dir.filePath(QStringLiteral("recent-two.keyx"));
    QString keyErr;
    QVERIFY2(FileKey::create(keyFilePath, &keyErr), qPrintable(keyErr));
    const auto db2Path = m_dir.filePath(QStringLiteral("recent-two.kdbx"));
    {
        auto kfKey = QSharedPointer<CompositeKey>::create();
        kfKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        auto fileKey = QSharedPointer<FileKey>::create();
        QVERIFY2(fileKey->load(keyFilePath, &keyErr), qPrintable(keyErr));
        kfKey->addKey(fileKey);

        Database db;
        QVERIFY(db.setKey(kfKey));
        db.rootGroup()->setName(QStringLiteral("Second Vault"));
        QVERIFY2(db.saveAs(db2Path, Database::Atomic, {}, &keyErr), qPrintable(keyErr));
    }

    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);

    m_window->openDatabase(db1Path, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);

    m_window->openDatabase(db2Path, QStringLiteral("disposable"), keyFilePath);
    QTRY_COMPARE(pages->currentIndex(), 1);
    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);

    // 1. Recent Databases list & Vault submenu contain both unlocked vaults in MRU order
    auto* recentSection = m_window->findChild<QWidget*>(QStringLiteral("unlockRecentSection"));
    auto* recentList = m_window->findChild<QListWidget*>(QStringLiteral("recentDatabasesList"));
    auto* clearRecentBtn = m_window->findChild<QPushButton*>(QStringLiteral("unlockClearRecentButton"));
    auto* recentMenu = m_window->findChild<QMenu*>(QStringLiteral("recentDatabasesMenu"));
    QVERIFY(recentSection && recentList && clearRecentBtn && recentMenu);
    QVERIFY(recentSection->isVisible());
    QCOMPARE(recentList->count(), 2);
    QCOMPARE(recentList->item(0)->data(Qt::UserRole).toString(), QDir::toNativeSeparators(db2Path));
    QCOMPARE(recentList->item(1)->data(Qt::UserRole).toString(), QDir::toNativeSeparators(db1Path));

    emit recentMenu->aboutToShow();
    QApplication::processEvents();
    auto* recentAct0 = recentMenu->findChild<QAction*>(QStringLiteral("actionRecentDatabase_0"));
    auto* recentAct1 = recentMenu->findChild<QAction*>(QStringLiteral("actionRecentDatabase_1"));
    auto* clearMenuAct = recentMenu->findChild<QAction*>(QStringLiteral("actionClearRecentDatabases"));
    QVERIFY(recentAct0 && recentAct1 && clearMenuAct);
    QVERIFY(recentAct0->text().contains(QStringLiteral("recent-two.kdbx")));
    QVERIFY(recentAct1->text().contains(QStringLiteral("recent-one.kdbx")));

    // 2. Hardware key unlock widgets & non-blocking refresh under Xvfb
    auto* useHwCheck = m_window->findChild<QCheckBox*>(QStringLiteral("unlockUseHardwareKey"));
    auto* hwCombo = m_window->findChild<QComboBox*>(QStringLiteral("unlockHardwareKeyCombo"));
    auto* hwRefresh = m_window->findChild<QPushButton*>(QStringLiteral("unlockRefreshHardwareKeys"));
    QVERIFY(useHwCheck && hwCombo && hwRefresh);
    hwRefresh->click();
    QTRY_VERIFY(hwRefresh->isEnabled());
    if (YubiKey::instance()->foundKeys().isEmpty()) {
        QVERIFY(!useHwCheck->isChecked());
        QVERIFY(!hwCombo->isEnabled());
    }

    // 3. Remembered LastChallengeResponse parsing + LastKeyFiles prefill via recentDatabasesList click
    auto lastCr = config()->get(Config::LastChallengeResponse).toHash();
    lastCr.insert(QDir::toNativeSeparators(db2Path), QStringLiteral("987654:2"));
    config()->set(Config::LastChallengeResponse, lastCr);

    QLineEdit* pwEdit = nullptr;
    QLineEdit* keyFileEdit = nullptr;
    for (auto* edit : m_window->findChildren<QLineEdit*>()) {
        if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
            pwEdit = edit;
        } else if (edit->parent() == recentSection->parentWidget() && edit->echoMode() == QLineEdit::Normal
                   && edit->objectName().isEmpty()) {
            keyFileEdit = edit;
        }
    }
    QVERIFY(pwEdit && keyFileEdit);
    keyFileEdit->clear();

    emit recentList->itemClicked(recentList->item(0));
    QTRY_COMPARE(keyFileEdit->text(), QDir::toNativeSeparators(keyFilePath));
    QCOMPARE(pages->currentIndex(), 0);
    pwEdit->setText(QStringLiteral("disposable"));
    QTest::keyClick(pwEdit, Qt::Key_Return);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->isEnabled());

    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);

    clearRecentBtn->click();
    QTRY_COMPARE(recentList->count(), 0);
    QVERIFY(!recentSection->isVisible());
    QVERIFY(config()->get(Config::LastDatabases).toStringList().isEmpty());
}

void TestModernGui::testUnlockErrorLayoutAndBusyState()
{
    const auto oldTheme = config()->get(Config::GUI_ApplicationTheme);
    const auto restoreTheme = qScopeGuard([&] {
        config()->set(Config::GUI_ApplicationTheme, oldTheme);
        kpxcApp->applyTheme();
    });
    config()->set(Config::GUI_ApplicationTheme, QStringLiteral("dark"));
    kpxcApp->applyTheme();

    const auto dbPath = createDisposableVault(QStringLiteral("unlock-error-layout.kdbx"));
    m_window->resize(960, 640);
    m_window->show();
    QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));

    // Ensure Recent Databases is populated alongside the unlock form
    m_window->openDatabase(dbPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);

    auto* unlockScroll = m_window->findChild<QScrollArea*>(QStringLiteral("unlockScroll"));
    auto* recentSection = m_window->findChild<QWidget*>(QStringLiteral("unlockRecentSection"));
    auto* statusLabel = m_window->findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
    auto* progress = m_window->findChild<QProgressBar*>(QStringLiteral("unlockProgressBar"));
    auto* useHwCheck = m_window->findChild<QCheckBox*>(QStringLiteral("unlockUseHardwareKey"));
    auto* hwCombo = m_window->findChild<QComboBox*>(QStringLiteral("unlockHardwareKeyCombo"));
    auto* hwRefresh = m_window->findChild<QPushButton*>(QStringLiteral("unlockRefreshHardwareKeys"));
    auto* openBtn = m_window->findChild<QPushButton*>(QStringLiteral("openDatabaseButton"));
    QPushButton* unlockBtn = nullptr;
    for (auto* btn : unlockScroll->findChildren<QPushButton*>()) {
        if (btn->text() == tr("Unlock")) {
            unlockBtn = btn;
            break;
        }
    }
    QVERIFY(unlockScroll && recentSection && statusLabel && progress && useHwCheck && hwCombo && hwRefresh && openBtn
            && unlockBtn);
    QVERIFY(recentSection->isVisible());

    QLineEdit* pwEdit = nullptr;
    for (auto* edit : m_window->findChildren<QLineEdit*>()) {
        if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
            pwEdit = edit;
            break;
        }
    }
    QVERIFY(pwEdit);

    pwEdit->setText(QStringLiteral("wrong-password"));
    QTest::keyClick(pwEdit, Qt::Key_Return);
    QTRY_VERIFY(statusLabel->isVisible());

    QCOMPARE(pages->currentIndex(), 0);
    QCOMPARE(statusLabel->property("role").toString(), QStringLiteral("errorText"));
    QVERIFY(!statusLabel->text().isEmpty());
    QVERIFY(!progress->isVisible());
    QCOMPARE(pwEdit->text(), QStringLiteral("wrong-password"));
    QCOMPARE(pwEdit->selectedText(), QStringLiteral("wrong-password"));

    QApplication::processEvents();
    QVERIFY2(useHwCheck->height() >= 20, qPrintable(QStringLiteral("useHwCheck height=%1").arg(useHwCheck->height())));
    QVERIFY2(hwCombo->height() >= 28, qPrintable(QStringLiteral("hwCombo height=%1").arg(hwCombo->height())));
    QVERIFY2(hwRefresh->height() >= 28, qPrintable(QStringLiteral("hwRefresh height=%1").arg(hwRefresh->height())));
    QVERIFY2(statusLabel->height() >= statusLabel->heightForWidth(statusLabel->width()) - 2,
             qPrintable(QStringLiteral("status height=%1, needed=%2")
                            .arg(statusLabel->height())
                            .arg(statusLabel->heightForWidth(statusLabel->width()))));

    auto* card = unlockScroll->findChild<QFrame*>(QStringLiteral("fieldCard"));
    QVERIFY(card);
    const auto rectInCard = [card](const QWidget* w) { return QRect(w->mapTo(card, QPoint(0, 0)), w->size()); };
    const QRect useHwRect = rectInCard(useHwCheck);
    const QRect hwComboRect = rectInCard(hwCombo);
    const QRect hwRefreshRect = rectInCard(hwRefresh);
    const QRect unlockBtnRect = rectInCard(unlockBtn);
    const QRect openBtnRect = rectInCard(openBtn);
    const QRect statusRect = rectInCard(statusLabel);
    const QRect recentRect = rectInCard(recentSection);

    QVERIFY(useHwRect.bottom() < hwComboRect.top());
    QVERIFY(hwComboRect.bottom() < unlockBtnRect.top());
    QVERIFY(hwRefreshRect.bottom() < unlockBtnRect.top());
    QVERIFY(openBtnRect.bottom() < statusRect.top());
    QVERIFY(!statusRect.intersects(recentRect));
    QVERIFY(statusRect.bottom() < recentRect.top());
    QCOMPARE(unlockScroll->horizontalScrollBar()->maximum(), 0);

    pwEdit->setText(QStringLiteral("disposable"));
    QTest::keyClick(pwEdit, Qt::Key_Return);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(pwEdit->text().isEmpty());
}

void TestModernGui::testPassphraseCustomWordList()
{
    const auto origWordList = config()->get(Config::PasswordGenerator_WordList);
    const auto origWordCount = config()->get(Config::PasswordGenerator_WordCount);
    const auto origSep = config()->get(Config::PasswordGenerator_WordSeparator);
    const auto origCase = config()->get(Config::PasswordGenerator_WordCase);
    auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::PasswordGenerator_WordList, origWordList);
        config()->set(Config::PasswordGenerator_WordCount, origWordCount);
        config()->set(Config::PasswordGenerator_WordSeparator, origSep);
        config()->set(Config::PasswordGenerator_WordCase, origCase);
    });

    const auto customSrc = m_dir.filePath(QStringLiteral("gui-custom-words.txt"));
    {
        QFile f(customSrc);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Text));
        QTextStream out(&f);
        for (int i = 0; i < 1350; ++i) {
            out << QStringLiteral("gword%1").arg(i, 4, 10, QLatin1Char('0')) << '\n';
        }
    }

    auto* generatorButton = m_window->findChild<QPushButton*>(QStringLiteral("generatorButton"));
    QVERIFY(generatorButton);
    generatorButton->click();
    QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("modernDialog")) != nullptr);
    auto* dialog = m_window->findChild<QDialog*>(QStringLiteral("modernDialog"));
    auto* panel = dialog->findChild<PasswordGeneratorPanel*>();
    QVERIFY(panel);

    auto* phraseRadio = panel->findChild<QRadioButton*>(QStringLiteral("generatorPassphraseMode"));
    auto* wordListCombo = panel->findChild<QComboBox*>(QStringLiteral("generatorWordListCombo"));
    auto* addBtn = panel->findChild<QPushButton*>(QStringLiteral("generatorAddWordList"));
    auto* removeBtn = panel->findChild<QPushButton*>(QStringLiteral("generatorRemoveWordList"));
    auto* preview = panel->findChild<QLineEdit*>(QStringLiteral("generatorPreview"));
    QVERIFY(phraseRadio && wordListCombo && addBtn && removeBtn && preview);

    phraseRadio->click();
    QApplication::processEvents();

    QString error;
    QVERIFY2(panel->addCustomWordListFromFile(customSrc, &error, true), qPrintable(error));
    const auto importedPath = wordListCombo->currentData().toString();
    auto cleanupFile = qScopeGuard([&] { VaultSession::removeCustomWordList(importedPath, nullptr); });

    QVERIFY(wordListCombo->currentData(Qt::UserRole + 1).toBool());
    QVERIFY(removeBtn->isEnabled());
    QCOMPARE(config()->get(Config::PasswordGenerator_WordList).toString(), importedPath);
    QVERIFY(preview->text().contains(QStringLiteral("gword"), Qt::CaseInsensitive));

    dialog->close();
}

void TestModernGui::testAutoTypeActionsAndGlobalTrigger()
{
    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host);
    QCOMPARE(host->window(), m_window.get());
    QVERIFY(!host->isDatabaseOpened());
    QVERIFY(host->activeDatabase().isNull());
    QVERIFY(host->openDatabases().isEmpty());

    const auto path = createDisposableVault(QStringLiteral("autotype-gui.kdbx"));
    m_window->openDatabase(path);

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* statusLabel = m_window->findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
    QVERIFY(pages && statusLabel);
    QCOMPARE(pages->currentIndex(), 0);

    if (autoType()->isAvailable()) {
        emit autoType() -> globalAutoTypeTriggered(QStringLiteral("Example"));
        QTRY_VERIFY(statusLabel->isVisible());
        QVERIFY(statusLabel->text().contains(QStringLiteral("Auto-Type")));

        QLineEdit* pwEdit = nullptr;
        for (auto* edit : m_window->findChildren<QLineEdit*>()) {
            if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
                pwEdit = edit;
                break;
            }
        }
        QVERIFY(pwEdit);
        pwEdit->setText(QStringLiteral("disposable"));
        QTest::keyClick(pwEdit, Qt::Key_Return);
        QTRY_COMPARE(pages->currentIndex(), 1);

        QPointer<AutoTypeQuickDialog> selectDlg;
        QTRY_VERIFY([&] {
            for (auto* top : QApplication::topLevelWidgets()) {
                if (auto* dlg = qobject_cast<AutoTypeQuickDialog*>(top); dlg && dlg->isVisible()) {
                    selectDlg = dlg;
                    return true;
                }
            }
            return false;
        }());
        auto* dlgSearch = selectDlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(dlgSearch);
        QCOMPARE(dlgSearch->text(), QStringLiteral("Example"));
        selectDlg->reject();
        QApplication::processEvents();
    } else {
        m_window->openDatabase(path, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);
    }

    QVERIFY(host->isDatabaseOpened());
    QVERIFY(host->activeDatabase());
    QCOMPARE(host->openDatabases().size(), 1);

    if (autoType()->isAvailable()) {
        auto* autoTypeBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailAutoTypeButton"));
        QVERIFY(autoTypeBtn);
        QVERIFY(autoTypeBtn->isEnabled());
        QVERIFY(autoTypeBtn->menu());
        auto* defaultAction = autoTypeBtn->menu()->findChild<QAction*>(QStringLiteral("actionAutoTypeDefault"));
        auto* userAction = autoTypeBtn->menu()->findChild<QAction*>(QStringLiteral("actionAutoTypeUsername"));
        auto* passAction = autoTypeBtn->menu()->findChild<QAction*>(QStringLiteral("actionAutoTypePassword"));
        auto* urlAction = autoTypeBtn->menu()->findChild<QAction*>(QStringLiteral("actionAutoTypeUrl"));
        QVERIFY(defaultAction && userAction && passAction && urlAction);
        QVERIFY(defaultAction->isEnabled());
        QVERIFY(userAction->isEnabled());
        QVERIFY(passAction->isEnabled());
        QVERIFY(urlAction->isEnabled());

        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        auto* autoTypeCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorAutoTypeEnabled"));
        auto* autoTypeSeq = editor->findChild<QLineEdit*>(QStringLiteral("editorAutoTypeSequence"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        auto* errLabel = editor->findChild<QLabel*>(QStringLiteral("editorError"));
        QVERIFY(autoTypeCheck && autoTypeSeq && saveBtn && errLabel);
        QVERIFY(autoTypeCheck->isChecked());

        // Invalid Auto-Type sequence must be rejected inside editor
        autoTypeSeq->setFocus();
        QTest::keyClicks(autoTypeSeq, QStringLiteral("{INVALID"));
        saveBtn->click();
        QTRY_VERIFY(errLabel->isVisible());
        QVERIFY(errLabel->text().contains(QStringLiteral("Invalid Auto-Type sequence")));
        QVERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);

        // Replace with valid sequence and save
        autoTypeSeq->selectAll();
        QTest::keyClick(autoTypeSeq, Qt::Key_Backspace);
        QTest::keyClicks(autoTypeSeq, QStringLiteral("{USERNAME}{TAB}{PASSWORD}"));
        saveBtn->click();
        QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

        QTRY_VERIFY([&] {
            auto* btn = m_window->findChild<QPushButton*>(QStringLiteral("detailAutoTypeButton"));
            if (!btn || !btn->menu()) {
                return false;
            }
            auto* act = btn->menu()->findChild<QAction*>(QStringLiteral("actionAutoTypeDefault"));
            return act && act->text().contains(QStringLiteral("{USERNAME}{TAB}{PASSWORD}"));
        }());

        // Ctrl+V in search box must paste text cleanly without triggering Auto-Type
        auto* searchEdit = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
        QVERIFY(searchEdit);
        QApplication::clipboard()->setText(QStringLiteral("pasted-search"));
        searchEdit->clear();
        searchEdit->setFocus();
        QTest::keyClick(searchEdit, Qt::Key_V, Qt::ControlModifier);
        QCOMPARE(searchEdit->text(), QStringLiteral("pasted-search"));
        searchEdit->clear();

        // Disabling Auto-Type on entry disables detailAutoTypeButton
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
        auto* disableCheck = m_window->findChild<QCheckBox*>(QStringLiteral("editorAutoTypeEnabled"));
        QVERIFY(disableCheck);
        disableCheck->click();
        m_window->findChild<QPushButton*>(QStringLiteral("editorSave"))->click();
        QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);
        QTRY_VERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("detailAutoTypeButton"))->isEnabled());
    }
}

void TestModernGui::testBrowserServiceIntegration()
{
#ifndef KPXC_FEATURE_BROWSER
    QSKIP("Browser support is disabled.");
#else
    const bool origUnlock = browserSettings()->unlockDatabase();
    auto restoreBrowserSettings = qScopeGuard([&] { browserSettings()->setUnlockDatabase(origUnlock); });

    QVERIFY(!browserService()->isDatabaseOpened());
    QVERIFY(browserService()->getDatabase().isNull());
    QVERIFY(browserService()->getOpenDatabases().isEmpty());

    QUuid entryId;
    const auto path = createDisposableVault(QStringLiteral("browser-gui.kdbx"), &entryId);
    QVERIFY(!entryId.isNull());
    m_window->openDatabase(path);

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* statusLabel = m_window->findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
    QVERIFY(pages && statusLabel);
    QCOMPARE(pages->currentIndex(), 0);

    // Locked requestUnlock flow prompts user on ModernWindow
    browserSettings()->setUnlockDatabase(true);
    QVERIFY(!browserService()->openDatabase(true));
    QTRY_VERIFY(statusLabel->isVisible());
    QVERIFY(statusLabel->text().contains(QStringLiteral("browser"), Qt::CaseInsensitive));

    QLineEdit* pwEdit = nullptr;
    for (auto* edit : m_window->findChildren<QLineEdit*>()) {
        if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
            pwEdit = edit;
            break;
        }
    }
    QVERIFY(pwEdit);
    pwEdit->setText(QStringLiteral("disposable"));
    QTest::keyClick(pwEdit, Qt::Key_Return);
    QTRY_COMPARE(pages->currentIndex(), 1);

    QVERIFY(browserService()->isDatabaseOpened());
    auto db = browserService()->getDatabase();
    QVERIFY(db);
    QCOMPARE(browserService()->getOpenDatabases().size(), 1);
    QVERIFY(!browserService()->getCurrentTotp(Tools::uuidToHex(entryId)).isEmpty());

    // PasskeyImportDialog works without Classic MainWindow
    {
        PasskeyImportDialog importDlg(m_window.get());
        importDlg.setInfo(QStringLiteral("example.org"), QStringLiteral("passkey-user"), db, false);
        auto* dbCombo = importDlg.findChild<QComboBox*>(QStringLiteral("selectDatabaseCombobBox"));
        QVERIFY(dbCombo);
        QCOMPARE(dbCombo->count(), 1);
    }

    // BrowserService entry mutation refreshes ModernWindow entry list
    EntryParameters params;
    params.title = QStringLiteral("Browser Added");
    params.login = QStringLiteral("browser-user");
    params.password = QStringLiteral("browser-pass");
    params.siteUrl = QStringLiteral("https://browser.example");
    browserService()->addEntry(params, {}, {}, false);

    auto* entriesList = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entriesList);
    QTRY_VERIFY([&] {
        for (int i = 0; i < entriesList->count(); ++i) {
            if (entriesList->item(i)->text() == QStringLiteral("Browser Added")) {
                return true;
            }
        }
        return false;
    }());

    // Passkey attached to Starter Entry renders detailPasskeyCard cleanly
    Entry* starterEntry = db->rootGroup()->findEntryByUuid(entryId, true);
    QVERIFY(starterEntry);
    browserService()->addPasskeyToEntry(starterEntry,
                                        QStringLiteral("example.org"),
                                        QStringLiteral("Example"),
                                        QStringLiteral("passkey-user"),
                                        QStringLiteral("cred-id-xyz"),
                                        QStringLiteral("handle-123"),
                                        QStringLiteral("-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----"));

    for (int i = 0; i < entriesList->count(); ++i) {
        if (entriesList->item(i)->data(Qt::UserRole).toUuid() == entryId) {
            entriesList->setCurrentRow(i);
            break;
        }
    }

    QTRY_VERIFY(m_window->findChild<QWidget*>(QStringLiteral("detailPasskeyCard")) != nullptr);
    auto* rpLabel = m_window->findChild<QLabel*>(QStringLiteral("viewPasskeyRelyingParty"));
    auto* userLabel = m_window->findChild<QLabel*>(QStringLiteral("viewPasskeyUsername"));
    auto* credLabel = m_window->findChild<QLabel*>(QStringLiteral("viewPasskeyCredentialId"));
    auto* copyCredBtn = m_window->findChild<QPushButton*>(QStringLiteral("copy_viewPasskeyCredentialId"));
    QVERIFY(rpLabel && userLabel && credLabel && copyCredBtn);
    QCOMPARE(rpLabel->text(), QStringLiteral("example.org"));
    QCOMPARE(userLabel->text(), QStringLiteral("passkey-user"));
    QCOMPARE(credLabel->text(), QStringLiteral("cred-id-xyz"));

    copyCredBtn->click();
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("cred-id-xyz"));
#endif
}

void TestModernGui::testExternalReloadAndSshAgentAndTrayBehavior()
{
    const auto oldAutoReload = config()->get(Config::AutoReloadOnChange);
    const auto oldMinClose = config()->get(Config::GUI_MinimizeOnClose);
    const auto oldShowTray = config()->get(Config::GUI_ShowTrayIcon);
    const auto oldMinTray = config()->get(Config::GUI_MinimizeToTray);
#ifdef KPXC_FEATURE_SSHAGENT
    const auto oldSshEnabled = config()->get(Config::SSHAgent_Enabled);
#endif
    const auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::AutoReloadOnChange, oldAutoReload);
        config()->set(Config::GUI_MinimizeOnClose, oldMinClose);
        config()->set(Config::GUI_ShowTrayIcon, oldShowTray);
        config()->set(Config::GUI_MinimizeToTray, oldMinTray);
#ifdef KPXC_FEATURE_SSHAGENT
        sshAgent()->setEnabled(oldSshEnabled.toBool());
#endif
    });

    const auto path = createDisposableVault(QStringLiteral("reload-tray-ssh.kdbx"));
    QVERIFY(!path.isEmpty());

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host && host->isDatabaseOpened());
    auto initialDb = host->activeDatabase();
    QVERIFY(initialDb);

    // 1. External reload via databaseFileChanged with AutoReloadOnChange enabled
    config()->set(Config::AutoReloadOnChange, true);
    {
        Database extDb;
        QString err;
        QVERIFY2(extDb.open(path, m_key, &err), qPrintable(err));
        auto* extEntry = new Entry();
        extEntry->setUuid(QUuid::createUuid());
        extEntry->setGroup(extDb.rootGroup());
        extEntry->setTitle(QStringLiteral("Synced From Disk"));
        QVERIFY2(extDb.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    QVERIFY(
        QMetaObject::invokeMethod(initialDb.data(), "databaseFileChanged", Qt::DirectConnection, Q_ARG(bool, false)));

    auto* entriesList = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entriesList);
    QTRY_VERIFY([&] {
        for (int i = 0; i < entriesList->count(); ++i) {
            if (entriesList->item(i)->text() == QStringLiteral("Synced From Disk")) {
                return true;
            }
        }
        return false;
    }());

    auto reloadedDb = host->activeDatabase();
    QVERIFY(reloadedDb && reloadedDb != initialDb);

    auto* saveBtn = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveBtn);
    QVERIFY(!saveBtn->isEnabled());
    reloadedDb->markAsModified();
    QTRY_VERIFY(saveBtn->isEnabled());
    saveBtn->trigger();
    QTRY_VERIFY(!saveBtn->isEnabled());

#ifdef KPXC_FEATURE_SSHAGENT
    // 2. SSH Agent Clear action visibility tracks SSHAgent::setEnabled()
    auto* clearSshAction = m_window->findChild<QAction*>(QStringLiteral("actionClearSSHAgent"));
    QVERIFY(clearSshAction);
    sshAgent()->setEnabled(true);
    QTRY_VERIFY(clearSshAction->isVisible() && clearSshAction->isEnabled());
    sshAgent()->setEnabled(false);
    QTRY_VERIFY(!clearSshAction->isVisible() && !clearSshAction->isEnabled());
#endif

    // 3. Minimize-on-close ignores non-explicit close, then Quit closes & locks cleanly
    config()->set(Config::GUI_ShowTrayIcon, false);
    config()->set(Config::GUI_MinimizeOnClose, true);
    QVERIFY(!m_window->close());
    QVERIFY(m_window->isVisible());
    QVERIFY(host->isDatabaseOpened());

    m_window->bringToFront();
    QApplication::processEvents();

    auto* quitAction = m_window->findChild<QAction*>(QStringLiteral("actionQuit"));
    QVERIFY(quitAction);
    quitAction->trigger();
    QTRY_VERIFY(!m_window->isVisible());
    QTRY_VERIFY(!host->isDatabaseOpened());
}

void TestModernGui::testAsyncWeakCountAndResponsiveInteractions()
{
    const auto path = m_dir.filePath(QStringLiteral("async-perf.kdbx"));
    QUuid weakId;
    QUuid strongId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* weakEntry = new Entry();
        weakId = QUuid::createUuid();
        weakEntry->setUuid(weakId);
        weakEntry->setGroup(db.rootGroup());
        weakEntry->setTitle(QStringLiteral("Weak Account"));
        weakEntry->setPassword(QStringLiteral("123456"));

        auto* strongEntry = new Entry();
        strongId = QUuid::createUuid();
        strongEntry->setUuid(strongId);
        strongEntry->setGroup(db.rootGroup());
        strongEntry->setTitle(QStringLiteral("Strong Account"));
        strongEntry->setPassword(QStringLiteral("Correct-Horse-Battery-Staple-99!#"));

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* groupsTree = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entriesList = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* searchEdit = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    QVERIFY(groupsTree && entriesList && searchEdit);

    // 1. Async weak scan populates sidebar Weak count cleanly without blocking unlock
    QTreeWidgetItem* weakItem = nullptr;
    for (int i = 0; i < groupsTree->topLevelItemCount(); ++i) {
        auto* item = groupsTree->topLevelItem(i);
        if (item
            && static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt())
                   == ModernTheme::SidebarKind::SmartFilter
            && static_cast<VaultSession::SmartFilter>(item->data(0, ModernTheme::SmartFilterRole).toInt())
                   == VaultSession::SmartFilter::Weak) {
            weakItem = item;
            break;
        }
    }
    QVERIFY(weakItem);
    QTRY_COMPARE(weakItem->data(0, ModernTheme::CountRole).toInt(), 1);

    // 2. Detail strength pill uses strengthQuality dynamic property with no inline stylesheet parsing
    QTRY_VERIFY(entriesList->count() == 2);
    auto* strengthPill = m_window->findChild<QLabel*>(QStringLiteral("viewPasswordStrength"));
    QVERIFY(strengthPill);
    QVERIFY(!strengthPill->property("strengthQuality").toString().isEmpty());
    QVERIFY(strengthPill->styleSheet().isEmpty());

    // 3. Debounced search filters smoothly after typing and restores immediately when cleared
    searchEdit->setText(QStringLiteral("Strong Account"));
    QTRY_COMPARE(entriesList->count(), 1);
    QCOMPARE(entriesList->item(0)->text(), QStringLiteral("Strong Account"));
    searchEdit->clear();
    QTRY_COMPARE(entriesList->count(), 2);

    // 4. Inline generator stays uninitialized until Generate toggle is clicked
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
    auto* inlineGenerator = m_window->findChild<PasswordGeneratorPanel*>(QStringLiteral("editorPasswordGenerator"));
    auto* generateToggle = m_window->findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"));
    QVERIFY(inlineGenerator && generateToggle);
    QVERIFY(!inlineGenerator->isInitialized());

    generateToggle->click();
    QTRY_VERIFY(inlineGenerator->isInitialized());
    QVERIFY(inlineGenerator->isVisible());

    m_window->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);
}

void TestModernGui::testPhase3ShortcutsGeometryAndKeeShare()
{
    const auto origKeeShareActive = KeeShare::active();
    const auto origGeom = config()->get(Config::GUI_MainWindowGeometry);
    const auto origSplitter = config()->get(Config::GUI_ModernSplitterState);
    const auto origHideOnCopy = config()->get(Config::HideWindowOnCopy);
    const auto origMinimizeOnCopy = config()->get(Config::MinimizeOnCopy);
    const auto origDoubleClickCopy = config()->get(Config::Security_EnableCopyOnDoubleClick);
    const auto origMinimizeOnClose = config()->get(Config::GUI_MinimizeOnClose);
    const auto origMinimizeToTray = config()->get(Config::GUI_MinimizeToTray);
    auto restoreConfig = qScopeGuard([&] {
        KeeShare::setActive(origKeeShareActive);
        config()->set(Config::GUI_MainWindowGeometry, origGeom);
        config()->set(Config::GUI_ModernSplitterState, origSplitter);
        config()->set(Config::HideWindowOnCopy, origHideOnCopy);
        config()->set(Config::MinimizeOnCopy, origMinimizeOnCopy);
        config()->set(Config::Security_EnableCopyOnDoubleClick, origDoubleClickCopy);
        config()->set(Config::GUI_MinimizeOnClose, origMinimizeOnClose);
        config()->set(Config::GUI_MinimizeToTray, origMinimizeToTray);
    });

    KeeShare::setActive(KeeShareSettings::Active());
    config()->set(Config::HideWindowOnCopy, false);
    config()->set(Config::MinimizeOnCopy, false);
    config()->set(Config::Security_EnableCopyOnDoubleClick, false);
    config()->set(Config::GUI_MinimizeOnClose, false);
    config()->set(Config::GUI_MinimizeToTray, false);

    const auto path = m_dir.filePath(QStringLiteral("phase3a.kdbx"));
    const auto sharePath = m_dir.filePath(QStringLiteral("shared.kdbx.zip"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* sharedGroup = new Group();
        sharedGroup->setUuid(QUuid::createUuid());
        sharedGroup->setName(QStringLiteral("Team Share"));
        sharedGroup->setParent(db.rootGroup());

        KeeShareSettings::Reference ref;
        ref.type = KeeShareSettings::ExportTo;
        ref.uuid = sharedGroup->uuid();
        ref.path = sharePath;
        KeeShare::setReferenceTo(sharedGroup, ref);

        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setGroup(sharedGroup);
        entry->setTitle(QStringLiteral("Phase 3 Account"));
        entry->setUsername(QStringLiteral("alice.phase3"));
        entry->setPassword(QStringLiteral("Phase3Secret!42"));
        entry->setUrl(QStringLiteral("https://phase3.example.org"));
        entry->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* groupsTree = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entriesList = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* searchEdit = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    auto* helpButton = m_window->findChild<QToolButton*>(QStringLiteral("searchHelpButton"));
    auto* splitter = m_window->findChild<QSplitter*>(QStringLiteral("modernSplitter"));
    QVERIFY(groupsTree && entriesList && searchEdit && helpButton && splitter);
    QTRY_COMPARE(entriesList->count(), 1);

    // 1. KeeShare group displays shared tooltip
    QTreeWidgetItem* sharedItem = nullptr;
    for (QTreeWidgetItemIterator it(groupsTree); *it; ++it) {
        if ((*it)->text(0) == QStringLiteral("Team Share")) {
            sharedItem = *it;
            break;
        }
    }
    QVERIFY(sharedItem);
    QVERIFY(sharedItem->toolTip(0).contains(sharePath));

    // 2. Search help '?' button opens and dismisses themed searchHelpPopup
    helpButton->click();
    auto* helpPopup = m_window->findChild<QFrame*>(QStringLiteral("searchHelpPopup"));
    QVERIFY(helpPopup);
    QTRY_VERIFY(helpPopup->isVisible());
    QTest::keyClick(helpPopup, Qt::Key_Escape);
    QTRY_VERIFY(!helpPopup->isVisible());

    // 3. Power-user shortcuts copy secrets cleanly without hijacking focused search input
    entriesList->setFocus();
    QApplication::processEvents();
    QTest::keyClick(entriesList, Qt::Key_B, Qt::ControlModifier);
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("alice.phase3"));

    QTest::keyClick(entriesList, Qt::Key_C, Qt::ControlModifier);
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("Phase3Secret!42"));

    QTest::keyClick(entriesList, Qt::Key_T, Qt::ControlModifier);
    QTRY_VERIFY(QApplication::clipboard()->text().size() == 6);
    QVERIFY(QApplication::clipboard()->text() != QStringLiteral("Phase3Secret!42"));

    QTest::keyClick(entriesList, Qt::Key_U, Qt::ControlModifier | Qt::ShiftModifier);
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("https://phase3.example.org"));

    // F3 focuses search box, and Ctrl+C in searchLineEdit copies search text rather than entry password
    QTest::keyClick(entriesList, Qt::Key_F3);
    QTRY_VERIFY(searchEdit->hasFocus());
    searchEdit->setText(QStringLiteral("Phase 3"));
    searchEdit->selectAll();
    QTest::keyClick(searchEdit, Qt::Key_C, Qt::ControlModifier);
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("Phase 3"));
    searchEdit->clear();
    QTRY_COMPARE(entriesList->count(), 1);

    // 4. Return key & Double-click open editor by default, or copies secret when Security_EnableCopyOnDoubleClick is
    // true
    entriesList->setFocus();
    QApplication::processEvents();
    QTest::keyClick(entriesList, Qt::Key_Return);
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
    m_window->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

    QTRY_VERIFY(!entriesList->visualItemRect(entriesList->item(0)).isEmpty());
    const auto itemCenter = entriesList->visualItemRect(entriesList->item(0)).center();
    const auto globalCenter = entriesList->viewport()->mapToGlobal(itemCenter);
    const auto sendDoubleClick = [&] {
        QMouseEvent press(
            QEvent::MouseButtonPress, itemCenter, globalCenter, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QMouseEvent release1(
            QEvent::MouseButtonRelease, itemCenter, globalCenter, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
        QMouseEvent dblClick(
            QEvent::MouseButtonDblClick, itemCenter, globalCenter, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QMouseEvent release2(
            QEvent::MouseButtonRelease, itemCenter, globalCenter, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
        QApplication::sendEvent(entriesList->viewport(), &press);
        QApplication::sendEvent(entriesList->viewport(), &release1);
        QApplication::sendEvent(entriesList->viewport(), &dblClick);
        QApplication::sendEvent(entriesList->viewport(), &release2);
    };
    sendDoubleClick();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
    m_window->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

    config()->set(Config::Security_EnableCopyOnDoubleClick, true);
    config()->set(Config::HideWindowOnCopy, true);
    config()->set(Config::MinimizeOnCopy, true);
    QApplication::clipboard()->clear();
    sendDoubleClick();
    QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("Phase3Secret!42"));
    QVERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);
    QTRY_VERIFY(m_window->isMinimized() || m_window->windowState().testFlag(Qt::WindowMinimized));
    m_window->bringToFront();
    QApplication::processEvents();

    // 5. Window geometry & Modern 3-pane splitter state persist cleanly across windows (including KeeShare reuse)
    m_window->resize(1020, 660);
    const QList<int> targetSizes{210, 310, 500};
    splitter->setSizes(targetSizes);
    QApplication::processEvents();
    const auto savedStateBeforeClose = splitter->saveState();
    QVERIFY(!savedStateBeforeClose.isEmpty());

    QVERIFY(m_window->close());
    QVERIFY(!config()->get(Config::GUI_MainWindowGeometry).toByteArray().isEmpty());
    const auto persistedSplitter = config()->get(Config::GUI_ModernSplitterState).toByteArray();
    QVERIFY(!persistedSplitter.isEmpty());

    m_window.reset();
    QApplication::processEvents();

    m_window = std::make_unique<ModernWindow>(true);
    m_window->show();
    m_window->activateWindow();
    QVERIFY(QTest::qWaitForWindowActive(m_window.get()));
    auto* secondSplitter = m_window->findChild<QSplitter*>(QStringLiteral("modernSplitter"));
    QVERIFY(secondSplitter);
    QCOMPARE(secondSplitter->saveState(), persistedSplitter);
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_COMPARE(m_window->findChild<QListWidget*>(QStringLiteral("entryList"))->count(), 1);
}

void TestModernGui::testBatchSelectionAndPerEntrySshKeyCard()
{
    const auto path = m_dir.filePath(QStringLiteral("batch-ssh.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* targetGroup = new Group;
        targetGroup->setUuid(QUuid::createUuid());
        targetGroup->setName(QStringLiteral("Target"));
        targetGroup->setParent(db.rootGroup());

        auto* alpha = new Entry;
        alpha->setUuid(QUuid::createUuid());
        alpha->setTitle(QStringLiteral("Alpha"));
        alpha->setUsername(QStringLiteral("alpha@example.com"));
        alpha->setPassword(QStringLiteral("AlphaPass!123"));
        alpha->setGroup(db.rootGroup());

        auto* beta = new Entry;
        beta->setUuid(QUuid::createUuid());
        beta->setTitle(QStringLiteral("Beta"));
        beta->setUsername(QStringLiteral("beta@example.com"));
        beta->setPassword(QStringLiteral("BetaPass!123"));
        beta->setGroup(db.rootGroup());

        auto* zetaSsh = new Entry;
        zetaSsh->setUuid(QUuid::createUuid());
        zetaSsh->setTitle(QStringLiteral("Zeta SSH"));
        zetaSsh->setUsername(QStringLiteral("ssh@example.com"));
        zetaSsh->setPassword(QStringLiteral("SshPass!123"));
        zetaSsh->setGroup(db.rootGroup());
#ifdef KPXC_FEATURE_SSHAGENT
        KeeAgentSettings sshSettings;
        sshSettings.setAllowUseOfSshKey(true);
        sshSettings.setAddAtDatabaseOpen(true);
        sshSettings.setRemoveAtDatabaseClose(true);
        sshSettings.setSelectedType(QStringLiteral("file"));
        sshSettings.setFileName(QStringLiteral("/tmp/test_id_ed25519"));
        sshSettings.toEntry(zetaSsh);
#endif

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(pages && groups && entries);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE(entries->count(), 3);

    auto selectTitles = [&](const QStringList& titles) {
        entries->clearSelection();
        entries->setCurrentRow(-1);
        for (int i = 0; i < entries->count(); ++i) {
            auto* item = entries->item(i);
            if (titles.contains(item->text())) {
                item->setSelected(true);
            }
        }
    };

    // 1. Multi-select shows batchSelectionCard and batch Move -> Target moves both entries
    selectTitles({QStringLiteral("Alpha"), QStringLiteral("Beta")});
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard")) != nullptr);
    auto* moveBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchMoveButton"));
    auto* deleteBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchDeleteButton"));
    auto* clearBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchClearSelectionButton"));
    QVERIFY(moveBtn && deleteBtn && clearBtn);
    QVERIFY(moveBtn->menu() != nullptr);

    QMetaObject::invokeMethod(moveBtn->menu(), "aboutToShow", Qt::DirectConnection);
    QAction* targetAction = nullptr;
    for (auto* act : moveBtn->menu()->actions()) {
        const QString cleanText = act->text().remove(QLatin1Char('&'));
        if (cleanText == QLatin1String("Target") || cleanText.endsWith(QLatin1String(" / Target"))
            || cleanText.endsWith(QLatin1String("/Target"))) {
            targetAction = act;
            break;
        }
    }
    QVERIFY(targetAction != nullptr);
    targetAction->trigger();

    QTreeWidgetItem* targetSidebar = nullptr;
    QTreeWidgetItemIterator itTarget(groups);
    while (*itTarget) {
        if ((*itTarget)->text(0) == QLatin1String("Target")) {
            targetSidebar = *itTarget;
            break;
        }
        ++itTarget;
    }
    QVERIFY(targetSidebar);
    groups->setCurrentItem(targetSidebar);
    QTRY_COMPARE(entries->count(), 2);

    // 2. Batch delete in Target moves both to Recycle Bin (NoConfirmMoveEntryToRecycleBin=true)
    selectTitles({QStringLiteral("Alpha"), QStringLiteral("Beta")});
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard")) != nullptr);
    deleteBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchDeleteButton"));
    QVERIFY(deleteBtn);
    deleteBtn->click();
    QTRY_COMPARE(entries->count(), 0);

    // 3. Recycle Bin multi-select reveals batchRestoreButton and restores both to Target
    QTreeWidgetItem* recycleSidebar = nullptr;
    QTRY_VERIFY([&] {
        recycleSidebar = findSidebarItem(groups, QStringLiteral("Recycle Bin"));
        return recycleSidebar != nullptr;
    }());
    groups->setCurrentItem(recycleSidebar);
    QTRY_COMPARE(entries->count(), 2);

    selectTitles({QStringLiteral("Alpha"), QStringLiteral("Beta")});
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard")) != nullptr);
    auto* restoreBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchRestoreButton"));
    QVERIFY(restoreBtn);
    QVERIFY(restoreBtn->isVisible() && restoreBtn->isEnabled());
    restoreBtn->click();
    QTRY_COMPARE(entries->count(), 0);

    targetSidebar = findSidebarItem(groups, QStringLiteral("Target"));
    QVERIFY(targetSidebar);
    groups->setCurrentItem(targetSidebar);
    QTRY_COMPARE(entries->count(), 2);

    // 4. Switch to All Items and test batchClearSelectionButton
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    groups->setCurrentItem(allItems);
    QTRY_COMPARE(entries->count(), 3);

    selectTitles({QStringLiteral("Alpha"), QStringLiteral("Beta")});
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard")) != nullptr);
    clearBtn = m_window->findChild<QPushButton*>(QStringLiteral("batchClearSelectionButton"));
    QVERIFY(clearBtn);
    clearBtn->click();
    QTRY_VERIFY(entries->selectedItems().isEmpty());
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard")) == nullptr);

#ifdef KPXC_FEATURE_SSHAGENT
    // 5. Selecting Zeta SSH renders detailSshKeyCard with live SSHAgent enabled state
    const bool oldSshEnabled = sshAgent()->isEnabled();
    const auto restoreSsh = qScopeGuard([&] { sshAgent()->setEnabled(oldSshEnabled); });

    sshAgent()->setEnabled(false);
    for (int i = 0; i < entries->count(); ++i) {
        auto* item = entries->item(i);
        if (item->text() == QLatin1String("Zeta SSH")) {
            item->setSelected(true);
            entries->setCurrentItem(item);
            break;
        }
    }

    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("detailSshKeyCard")) != nullptr);
    QTRY_VERIFY([&] {
        auto* addBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshAddButton"));
        auto* removeBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshRemoveButton"));
        return addBtn && removeBtn && !addBtn->isEnabled() && !removeBtn->isEnabled();
    }());

    sshAgent()->setEnabled(true);
    QTRY_VERIFY([&] {
        auto* addBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshAddButton"));
        auto* removeBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshRemoveButton"));
        return addBtn && removeBtn && addBtn->isEnabled() && removeBtn->isEnabled();
    }());
#endif
}

void TestModernGui::testModernAutoTypeQuickDialog()
{
    AutoTypeQuickDialog::clearRecentState();
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->setKey(m_key));

    auto* github = new Entry;
    github->setUuid(QUuid::createUuid());
    github->setTitle(QStringLiteral("GitHub Demo"));
    github->setUsername(QStringLiteral("octocat"));
    github->setPassword(QStringLiteral("OctoPass!99"));
    github->setUrl(QStringLiteral("https://github.com"));
    github->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
    github->setGroup(db->rootGroup());

    auto* mail = new Entry;
    mail->setUuid(QUuid::createUuid());
    mail->setTitle(QStringLiteral("Fastmail"));
    mail->setUsername(QStringLiteral("alex@fastmail.test"));
    mail->setPassword(QStringLiteral("FastPass!77"));
    mail->setUrl(QStringLiteral("https://fastmail.test"));
    mail->setGroup(db->rootGroup());

    QList<QPair<Entry*, QString>> triggered;

    // 1. Window-matched list + live auto-fallback to all unlocked entries + Enter to Auto-Type
    {
        auto* dlg = new AutoTypeQuickDialog();
        dlg->setMatches({{github, github->effectiveAutoTypeSequence()}},
                        {db},
                        {},
                        QStringLiteral("Firefox — GitHub"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool virtualMode) {
                            Q_UNUSED(virtualMode);
                            triggered.append(match);
                        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* allBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeAllEntriesButton"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        auto* totpBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeTotpButton"));
        auto* passBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypePassButton"));
        QVERIFY(search && allBtn && list && totpBtn && passBtn);

        QCOMPARE(list->count(), 1);
        QVERIFY(!allBtn->isChecked());
        QVERIFY(totpBtn->isEnabled());

        // Searching a non-matched entry automatically broadens scope to All entries
        search->setFocus();
        QTest::keyClicks(search, QStringLiteral("Fastmail"));
        QTRY_VERIFY(allBtn->isChecked());
        QTRY_COMPARE(list->count(), 1);
        QVERIFY(!totpBtn->isEnabled());
        QVERIFY(passBtn->isEnabled());

        // Return invokes Auto-Type with selected entry
        QTest::keyClick(search, Qt::Key_Return);
        QTRY_COMPARE(triggered.size(), 1);
        QCOMPARE(triggered.last().first, mail);
    }

    // 2. Ctrl+1 / Ctrl+2 / Ctrl+3 hotkeys invoke field-specific Auto-Type sequences
    {
        auto* dlg = new AutoTypeQuickDialog();
        dlg->setMatches({{github, github->effectiveAutoTypeSequence()}, {mail, mail->effectiveAutoTypeSequence()}},
                        {db},
                        {},
                        QStringLiteral("Browser"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QCOMPARE(list->count(), 2);
        QCOMPARE(list->currentRow(), 0); // "Fastmail" (sorted A-Z)
        QTest::keyClick(search, Qt::Key_Down);
        QCOMPARE(list->currentRow(), 1); // "GitHub Demo"

        QTest::keyClick(search, Qt::Key_1, Qt::ControlModifier);
        QTRY_COMPARE(triggered.size(), 2);
        QCOMPARE(triggered.last().first, github);
        QCOMPARE(triggered.last().second, QStringLiteral("{USERNAME}"));
    }

    // 3. Copy button and Ctrl+C shortcut copy field to clipboard and close dialog
    {
        QApplication::clipboard()->clear();
        auto* dlg = new AutoTypeQuickDialog();
        dlg->setMatches({{github, github->effectiveAutoTypeSequence()}},
                        {db},
                        {},
                        QStringLiteral("Browser"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* copyUserBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeCopyUserButton"));
        QVERIFY(copyUserBtn && copyUserBtn->isEnabled());
        QPointer<AutoTypeQuickDialog> dlgGuard(dlg);
        copyUserBtn->click();
        QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("octocat"));
        QTRY_VERIFY(dlgGuard.isNull());
    }

    {
        QApplication::clipboard()->clear();
        auto* dlg = new AutoTypeQuickDialog();
        dlg->setMatches({{github, github->effectiveAutoTypeSequence()}},
                        {db},
                        {},
                        QStringLiteral("Browser"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(search);
        QPointer<AutoTypeQuickDialog> dlgGuard(dlg);
        QTest::keyClick(search, Qt::Key_C, Qt::ControlModifier);
        QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("OctoPass!99"));
        QTRY_VERIFY(dlgGuard.isNull());
    }
}

void TestModernGui::testEntryAdvancedEditorsAndPasskeyActions()
{
    QUuid entryId;
    const auto path = createDisposableVault(QStringLiteral("entry-adv-gui.kdbx"), &entryId);

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(pages && entries);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() >= 1);
    entries->setCurrentRow(0);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton")) != nullptr);

    // 1. Open in-pane editor and configure Auto-Type Associations, Browser Integration, and SSH Agent
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QPointer<EntryEditorWidget> editor = nullptr;
    QTRY_VERIFY((editor = m_window->findChild<EntryEditorWidget*>()) != nullptr);

    // Auto-Type Window Associations
    auto* assocToggle = editor->findChild<QPushButton*>(QStringLiteral("editorAutoTypeAssocToggle"));
    auto* assocContainer = editor->findChild<QWidget*>(QStringLiteral("editorAutoTypeAssocContainer"));
    auto* winCombo = editor->findChild<QComboBox*>(QStringLiteral("editorAutoTypeWindowCombo"));
    auto* seqEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorAutoTypeAssocSequenceEdit"));
    auto* addAssocBtn = editor->findChild<QPushButton*>(QStringLiteral("editorAutoTypeAddAssoc"));
    auto* assocList = editor->findChild<QListWidget*>(QStringLiteral("editorAutoTypeAssocList"));
    QVERIFY(assocToggle && assocContainer && winCombo && seqEdit && addAssocBtn && assocList);
    assocToggle->click();
    QTRY_VERIFY(assocContainer->isVisible());
    winCombo->setCurrentText(QStringLiteral("*Firefox*"));
    seqEdit->setText(QStringLiteral("{USERNAME}{ENTER}"));
    addAssocBtn->click();
    QCOMPARE(assocList->count(), 1);

#ifdef KPXC_FEATURE_BROWSER
    // Browser Integration card
    auto* browserToggle = editor->findChild<QPushButton*>(QStringLiteral("editorBrowserToggle"));
    auto* browserContainer = editor->findChild<QWidget*>(QStringLiteral("editorBrowserContainer"));
    auto* browserHide = editor->findChild<QCheckBox*>(QStringLiteral("editorBrowserHideCheck"));
    auto* browserSkip = editor->findChild<QCheckBox*>(QStringLiteral("editorBrowserSkipAutoSubmitCheck"));
    auto* browserNotHttp = editor->findChild<QCheckBox*>(QStringLiteral("editorBrowserNotHttpAuthCheck"));
    QVERIFY(browserToggle && browserContainer && browserHide && browserSkip && browserNotHttp);
    browserToggle->click();
    QTRY_VERIFY(browserContainer->isVisible());
    browserHide->setChecked(true);
    browserSkip->setChecked(true);
    browserNotHttp->setChecked(true);
#endif

    // Websites & apps are visible without expanding anything
    const auto visibleLinks = [](QWidget* parent, const QString& name) {
        QStringList values;
        for (auto* value : parent->findChildren<QWidget*>(name)) {
            if (value->isVisible()) {
                values << value->property("text").toString();
            }
        }
        return values;
    };
    auto* linkInput = editor->findChild<QLineEdit*>(QStringLiteral("editorLinkInput"));
    auto* linkAdd = editor->findChild<QPushButton*>(QStringLiteral("editorLinkAdd"));
    QVERIFY(linkInput && linkAdd);
    QVERIFY(linkInput->isVisible());
    linkInput->setText(QStringLiteral("https://removed.example.org"));
    linkAdd->click();
    linkInput->setText(QStringLiteral("https://sso.example.org"));
    linkAdd->click();
    QTRY_COMPARE(visibleLinks(editor, QStringLiteral("editorLinkValue")).size(), 2);
    editor->findChild<QPushButton*>(QStringLiteral("editorLinkRemove"))->click();
    QTRY_COMPARE(visibleLinks(editor, QStringLiteral("editorLinkValue")),
                 QStringList{QStringLiteral("https://sso.example.org")});
    // Typed but not added: must be saved as well
    linkInput->setText(QStringLiteral("androidapp://com.example.app"));

#ifdef KPXC_FEATURE_SSHAGENT
    // SSH Agent card
    auto* sshToggle = editor->findChild<QPushButton*>(QStringLiteral("editorSshToggle"));
    auto* sshContainer = editor->findChild<QWidget*>(QStringLiteral("editorSshContainer"));
    auto* sshEnable = editor->findChild<QCheckBox*>(QStringLiteral("editorSshEnableCheck"));
    auto* sshAddOpen = editor->findChild<QCheckBox*>(QStringLiteral("editorSshAddOnOpenCheck"));
    auto* sshFileRadio = editor->findChild<QRadioButton*>(QStringLiteral("editorSshFileRadio"));
    auto* sshFileEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorSshFileEdit"));
    QVERIFY(sshToggle && sshContainer && sshEnable && sshAddOpen && sshFileRadio && sshFileEdit);
    sshToggle->click();
    QTRY_VERIFY(sshContainer->isVisible());
    sshEnable->setChecked(true);
    sshAddOpen->setChecked(true);
    sshFileRadio->setChecked(true);
    sshFileEdit->clear();
    QTest::keyClicks(sshFileEdit, QStringLiteral("/tmp/test_gui_ed25519"));
#endif

    // Save entry and verify cards in detail view + persistence when re-opening editor
    auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(saveBtn);
    saveBtn->click();
    QTRY_VERIFY(editor.isNull());

    const QStringList expectedLinks{QStringLiteral("https://sso.example.org"), QStringLiteral("com.example.app")};
    QTRY_COMPARE(visibleLinks(m_window.get(), QStringLiteral("viewLinkValue")), expectedLinks);
#ifdef KPXC_FEATURE_SSHAGENT
    QTRY_VERIFY(m_window->findChild<QFrame*>(QStringLiteral("detailSshKeyCard")) != nullptr);
#endif

    // Re-open editor and verify all persisted sections
    auto* editBtnAgain = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtnAgain);
    editBtnAgain->click();
    QPointer<EntryEditorWidget> editor2 = nullptr;
    QTRY_VERIFY((editor2 = m_window->findChild<EntryEditorWidget*>()) != nullptr);

    auto* assocList2 = editor2->findChild<QListWidget*>(QStringLiteral("editorAutoTypeAssocList"));
    QVERIFY(assocList2 && assocList2->count() == 1);
    QVERIFY(assocList2->item(0)->text().contains(QStringLiteral("*Firefox*")));

#ifdef KPXC_FEATURE_BROWSER
    auto* browserHide2 = editor2->findChild<QCheckBox*>(QStringLiteral("editorBrowserHideCheck"));
    QVERIFY(browserHide2 && browserHide2->isChecked());
#endif
    QTRY_COMPARE(visibleLinks(editor2, QStringLiteral("editorLinkValue")), expectedLinks);

#ifdef KPXC_FEATURE_SSHAGENT
    auto* sshEnable2 = editor2->findChild<QCheckBox*>(QStringLiteral("editorSshEnableCheck"));
    auto* sshAddOpen2 = editor2->findChild<QCheckBox*>(QStringLiteral("editorSshAddOnOpenCheck"));
    auto* sshFileEdit2 = editor2->findChild<QLineEdit*>(QStringLiteral("editorSshFileEdit"));
    QVERIFY(sshEnable2 && sshEnable2->isChecked());
    QVERIFY(sshAddOpen2 && sshAddOpen2->isChecked());
    QVERIFY(sshFileEdit2);
    QCOMPARE(sshFileEdit2->text(), QStringLiteral("/tmp/test_gui_ed25519"));
#endif

    QTest::keyClick(editor2, Qt::Key_Escape);
    QTRY_VERIFY(editor2.isNull());

#ifdef KPXC_FEATURE_BROWSER
    // 2. Verify Vault menu Import Passkey action exists and Remove Passkey flow works end-to-end
    auto* importPkAction = m_window->findChild<QAction*>(QStringLiteral("actionImportPasskey"));
    QVERIFY(importPkAction && importPkAction->isEnabled());

    auto* vaultMenu = m_window->findChild<QMenu*>(QStringLiteral("vaultMenu"));
    QVERIFY(vaultMenu);

    // Inject passkey attributes on the entry via GuiFrontendHost active database and refresh detail view
    auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(!activeDb.isNull());
    auto* entryObj = activeDb->rootGroup()->findEntryByUuid(entryId);
    QVERIFY(entryObj != nullptr);
    entryObj->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("passkey.example.com"));
    entryObj->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("bob@example.com"));
    entryObj->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-gui"), true);
    entryObj->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM,
                                QStringLiteral("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"),
                                true);
    entryObj->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, QStringLiteral("handle-gui"), true);

    entries->setCurrentRow(-1);
    entries->setCurrentRow(0);
    QPushButton* removePkBtn = nullptr;
    QTRY_VERIFY((removePkBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewPasskeyRemoveButton")))
                != nullptr);
    QVERIFY(m_window->findChild<QWidget*>(QStringLiteral("detailPasskeyCard")) != nullptr);

    bool removeConfirmed = false;
    handleNextMessageBox([&removeConfirmed](QMessageBox* box) {
        removeConfirmed = true;
        for (auto* button : box->buttons()) {
            if (box->buttonRole(button) == QMessageBox::YesRole) {
                button->click();
                return;
            }
        }
        QFAIL("Expected YesRole button in MessageBox");
    });
    removePkBtn->click();
    QTRY_VERIFY(removeConfirmed);
    QTRY_VERIFY(m_window->findChild<QWidget*>(QStringLiteral("detailPasskeyCard")) == nullptr);
#endif
}

void TestModernGui::testGroupAdvancedDialogAndActions()
{
    const auto path = m_dir.filePath(QStringLiteral("group-adv-gui.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* work = new Group();
        work->setUuid(QUuid::createUuid());
        work->setName(QStringLiteral("Work"));
        work->setParent(db.rootGroup());

        auto* zebra = new Group();
        zebra->setUuid(QUuid::createUuid());
        zebra->setName(QStringLiteral("Zebra"));
        zebra->setParent(work);

        auto* alpha = new Group();
        alpha->setUuid(QUuid::createUuid());
        alpha->setName(QStringLiteral("Alpha"));
        alpha->setParent(work);

        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Work Item"));
        entry->setGroup(work);

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(pages && groups);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto openContextMenuForGroup = [&](const QString& groupName) -> QMenu* {
        auto* foldersHeader = findSidebarItem(groups, QStringLiteral("Folders"));
        if (foldersHeader && !foldersHeader->data(0, ModernTheme::ExpandedRole).toBool()) {
            groups->scrollToItem(foldersHeader);
            const QRect hdrRect = groups->visualItemRect(foldersHeader);
            if (!hdrRect.isEmpty()) {
                QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, hdrRect.center());
                QApplication::processEvents();
            }
        }
        groups->expandAll();
        auto* item = findSidebarItem(groups, groupName);
        if (!item) {
            return nullptr;
        }
        groups->scrollToItem(item);
        QApplication::processEvents();
        const auto rect = groups->visualItemRect(item);
        if (rect.isEmpty()) {
            return nullptr;
        }
        emit groups->customContextMenuRequested(rect.center());
        return groups->findChild<QMenu*>(QStringLiteral("groupContextMenu"));
    };

    // 1. Verify Group Edit dialog tabs (General, Browser, KeeShare) and save overrides
    QPointer<QMenu> menu = openContextMenuForGroup(QStringLiteral("Work"));
    QVERIFY(menu);
    auto* editAction = menu->findChild<QAction*>(QStringLiteral("actionEditGroup"));
    auto* cloneAction = menu->findChild<QAction*>(QStringLiteral("actionCloneGroup"));
    auto* sortAscAction = menu->findChild<QAction*>(QStringLiteral("actionSortSubgroupsAsc"));
    auto* sortDescAction = menu->findChild<QAction*>(QStringLiteral("actionSortSubgroupsDesc"));
    QVERIFY(editAction && cloneAction && sortAscAction && sortDescAction);
    QVERIFY(editAction->isEnabled() && cloneAction->isEnabled() && sortAscAction->isEnabled()
            && sortDescAction->isEnabled());
#ifdef KPXC_FEATURE_NETWORK
    auto* faviconsAction = menu->findChild<QAction*>(QStringLiteral("actionGroupDownloadFavicons"));
    QVERIFY(faviconsAction && faviconsAction->isEnabled());
#endif

    bool editHandled = false;
    handleNextModalDialog([&editHandled](QDialog* dlg) {
        editHandled = true;
        QCOMPARE(dlg->objectName(), QStringLiteral("groupEditDialog"));
        auto* tabs = dlg->findChild<QTabWidget*>(QStringLiteral("groupEditTabs"));
        QVERIFY(tabs);
#ifdef KPXC_FEATURE_BROWSER
        QVERIFY(tabs->count() >= 3);
#else
        QVERIFY(tabs->count() >= 2);
#endif
        QVERIFY(dlg->findChild<QWidget*>(QStringLiteral("groupEditKeeShareWidget")) != nullptr);

        auto* expireCheck = dlg->findChild<QCheckBox*>(QStringLiteral("groupExpireCheck"));
        auto* searchCombo = dlg->findChild<QComboBox*>(QStringLiteral("groupSearchCombo"));
        auto* autoTypeCombo = dlg->findChild<QComboBox*>(QStringLiteral("groupAutoTypeCombo"));
        auto* seqCheck = dlg->findChild<QCheckBox*>(QStringLiteral("groupAutoTypeSeqCustomCheck"));
        auto* seqEdit = dlg->findChild<QLineEdit*>(QStringLiteral("groupAutoTypeSeqEdit"));
        auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupSaveButton"));
        QVERIFY(expireCheck && searchCombo && autoTypeCombo && seqCheck && seqEdit && saveBtn);

        expireCheck->setChecked(true);
        searchCombo->setCurrentIndex(2); // Disable
        autoTypeCombo->setCurrentIndex(1); // Enable
        seqCheck->setChecked(true);
        seqEdit->setText(QStringLiteral("{PASSWORD}{ENTER}"));

#ifdef KPXC_FEATURE_BROWSER
        auto* browserHideCombo = dlg->findChild<QComboBox*>(QStringLiteral("groupBrowserHideCombo"));
        QVERIFY(browserHideCombo);
        browserHideCombo->setCurrentIndex(1); // Enable
#endif
        saveBtn->click();
    });
    menu->close();
    editAction->trigger();
    QTRY_VERIFY(editHandled);

    // Re-open Edit Group dialog and verify persisted values
    menu = openContextMenuForGroup(QStringLiteral("Work"));
    QVERIFY(menu);
    editAction = menu->findChild<QAction*>(QStringLiteral("actionEditGroup"));
    QVERIFY(editAction);
    bool verifyHandled = false;
    handleNextModalDialog([&verifyHandled](QDialog* dlg) {
        verifyHandled = true;
        QVERIFY(dlg->findChild<QCheckBox*>(QStringLiteral("groupExpireCheck"))->isChecked());
        QCOMPARE(dlg->findChild<QComboBox*>(QStringLiteral("groupSearchCombo"))->currentIndex(), 2);
        QCOMPARE(dlg->findChild<QComboBox*>(QStringLiteral("groupAutoTypeCombo"))->currentIndex(), 1);
        QVERIFY(dlg->findChild<QCheckBox*>(QStringLiteral("groupAutoTypeSeqCustomCheck"))->isChecked());
        QCOMPARE(dlg->findChild<QLineEdit*>(QStringLiteral("groupAutoTypeSeqEdit"))->text(),
                 QStringLiteral("{PASSWORD}{ENTER}"));
#ifdef KPXC_FEATURE_BROWSER
        QCOMPARE(dlg->findChild<QComboBox*>(QStringLiteral("groupBrowserHideCombo"))->currentIndex(), 1);
#endif
        dlg->findChild<QPushButton*>(QStringLiteral("groupCancelButton"))->click();
    });
    menu->close();
    editAction->trigger();
    QTRY_VERIFY(verifyHandled);

    // 2. Sort subgroups Asc ("Alpha" < "Zebra") then Desc ("Zebra" > "Alpha")
    menu = openContextMenuForGroup(QStringLiteral("Work"));
    QVERIFY(menu);
    sortAscAction = menu->findChild<QAction*>(QStringLiteral("actionSortSubgroupsAsc"));
    QVERIFY(sortAscAction);
    menu->close();
    sortAscAction->trigger();
    QApplication::processEvents();

    auto* workItem = findSidebarItem(groups, QStringLiteral("Work"));
    QVERIFY(workItem && workItem->childCount() == 2);
    QCOMPARE(workItem->child(0)->text(0), QStringLiteral("Alpha"));
    QCOMPARE(workItem->child(1)->text(0), QStringLiteral("Zebra"));

    menu = openContextMenuForGroup(QStringLiteral("Work"));
    QVERIFY(menu);
    sortDescAction = menu->findChild<QAction*>(QStringLiteral("actionSortSubgroupsDesc"));
    QVERIFY(sortDescAction);
    menu->close();
    sortDescAction->trigger();
    QApplication::processEvents();

    workItem = findSidebarItem(groups, QStringLiteral("Work"));
    QVERIFY(workItem && workItem->childCount() == 2);
    QCOMPARE(workItem->child(0)->text(0), QStringLiteral("Zebra"));
    QCOMPARE(workItem->child(1)->text(0), QStringLiteral("Alpha"));

    // 3. Clone Group creates "Work - Clone"
    menu = openContextMenuForGroup(QStringLiteral("Work"));
    QVERIFY(menu);
    cloneAction = menu->findChild<QAction*>(QStringLiteral("actionCloneGroup"));
    QVERIFY(cloneAction);
    menu->close();
    cloneAction->trigger();
    QTRY_VERIFY(findSidebarItem(groups, QStringLiteral("Work - Clone")) != nullptr);
}

void TestModernGui::testFdoSecretsBridgeAndSettingsPage()
{
#ifndef KPXC_FEATURE_FDOSECRETS
    QSKIP("FdoSecrets feature is disabled in this build.");
#else
    auto* plugin = FdoSecretsPlugin::getPlugin();
    QVERIFY(plugin != nullptr);
    auto* dbTabs = plugin->dbTabs();
    QVERIFY(dbTabs != nullptr);
    QVERIFY(dbTabs->isHeadlessBridge());

    const auto path = createDisposableVault(QStringLiteral("fdo-bridge-gui.kdbx"));
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    QTRY_COMPARE(dbTabs->count(), 1);
    auto* dbWidget = dbTabs->databaseWidgetFromIndex(0);
    QVERIFY(dbWidget != nullptr);
    QVERIFY(dbWidget->isHeadlessBridge());
    QVERIFY(!dbWidget->isLocked());
    QCOMPARE(dbWidget->database(), GuiFrontendHost::activeHost()->activeDatabase());

    // Open Application Settings twice to verify Secret Service page is registered and never double-freed
    auto* appSettingsAction = m_window->findChild<QAction*>(QStringLiteral("actionApplicationSettings"));
    QVERIFY(appSettingsAction);
    for (int cycle = 0; cycle < 2; ++cycle) {
        appSettingsAction->trigger();
        ApplicationSettingsWidget* settingsWidget = nullptr;
        QTRY_VERIFY((settingsWidget = m_window->findChild<ApplicationSettingsWidget*>()) != nullptr);

        bool foundSecretServicePage = false;
        for (auto* listWidget : settingsWidget->findChildren<QListWidget*>()) {
            for (int r = 0; r < listWidget->count(); ++r) {
                if (listWidget->item(r)->text() == QObject::tr("Secret Service Integration")) {
                    foundSecretServicePage = true;
                    break;
                }
            }
        }
        QVERIFY(foundSecretServicePage);

        QPointer<QDialog> dlg = qobject_cast<QDialog*>(settingsWidget->window());
        QVERIFY(dlg && dlg->isVisible());
        dlg->reject();
        QTRY_VERIFY(dlg.isNull());
    }

    // Locking via bridge widget locks ModernWindow and notifies locked state
    QVERIFY(dbWidget->lock());
    QTRY_COMPARE(pages->currentIndex(), 0);
    QTRY_VERIFY(dbWidget->isLocked());

    // Unlocking via bridge unlock request emits databaseUnlockDialogFinished and updates unlocked DB
    QSignalSpy finishedSpy(dbTabs, &DatabaseTabWidget::databaseUnlockDialogFinished);
    dbTabs->unlockDatabaseInDialog(dbWidget, DatabaseOpenDialog::Intent::None);
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(!dbWidget->isLocked());
    QTRY_COMPARE(finishedSpy.count(), 1);
    QCOMPARE(finishedSpy.at(0).at(0).toBool(), true);
    QCOMPARE(qvariant_cast<DatabaseWidget*>(finishedSpy.at(0).at(1)), dbWidget);
#endif
}

void TestModernGui::testConvenienceParityActions()
{
    lockWindow();

    const bool origAlwaysOnTop = config()->get(Config::GUI_AlwaysOnTop).toBool();
    const bool origCompactMode = config()->get(Config::GUI_CompactMode).toBool();
    const auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::GUI_AlwaysOnTop, origAlwaysOnTop);
        config()->set(Config::GUI_CompactMode, origCompactMode);
        config()->sync();
        clipboard()->clearCopiedText();
        m_window = std::make_unique<ModernWindow>(false);
    });

    config()->set(Config::GUI_AlwaysOnTop, false);
    config()->set(Config::GUI_CompactMode, false);
    config()->sync();

    const auto path = m_dir.filePath(QStringLiteral("slice5-parity.kdbx"));
    QUuid orderedGroupId;
    QUuid firstId;
    QUuid secondId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* orderedGroup = new Group();
        orderedGroup->setUuid(QUuid::createUuid());
        orderedGroup->setName(QStringLiteral("Ordered"));
        orderedGroup->setParent(db.rootGroup());
        orderedGroupId = orderedGroup->uuid();

        auto* first = new Entry();
        first->setUuid(QUuid::createUuid());
        first->setTitle(QStringLiteral("ZebraFirst"));
        first->setUsername(QStringLiteral("alice"));
        first->setPassword(QStringLiteral("ZebraPass!1"));
        first->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
        first->setTags(QStringLiteral("Work"));
        first->setGroup(orderedGroup);
        firstId = first->uuid();

        auto* second = new Entry();
        second->setUuid(QUuid::createUuid());
        second->setTitle(QStringLiteral("AlphaSecond"));
        second->setUsername(QStringLiteral("bob"));
        second->setPassword(QStringLiteral("AlphaPass!2"));
        second->setGroup(orderedGroup);
        secondId = second->uuid();

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window = std::make_unique<ModernWindow>(false);
    m_window->show();
    QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));

    auto* vaultMenu = m_window->findChild<QMenu*>(QStringLiteral("vaultMenu"));
    auto* appMenu = m_window->findChild<QMenu*>(QStringLiteral("appMenu"));
    auto* viewMenu = appMenu ? appMenu->findChild<QMenu*>(QStringLiteral("viewMenu")) : nullptr;
    QVERIFY(vaultMenu && appMenu && viewMenu);

    auto* saveBackupAction = vaultMenu->findChild<QAction*>(QStringLiteral("actionSaveBackup"));
    QVERIFY(saveBackupAction);
    QVERIFY(!saveBackupAction->isEnabled());
#ifdef KPXC_FEATURE_UPDATES
    auto* checkUpdatesAction = appMenu->findChild<QAction*>(QStringLiteral("actionCheckForUpdates"));
    QVERIFY(checkUpdatesAction);
#endif

    auto* alwaysOnTopAction = viewMenu->findChild<QAction*>(QStringLiteral("actionAlwaysOnTop"));
    auto* allowCaptureAction = viewMenu->findChild<QAction*>(QStringLiteral("actionAllowScreenCapture"));
    auto* compactAction = viewMenu->findChild<QAction*>(QStringLiteral("actionCompactMode"));
    QVERIFY(alwaysOnTopAction && allowCaptureAction && compactAction);
    QCOMPARE(allowCaptureAction->isVisible(), osUtils->canPreventScreenCapture());

    // Always on Top toggle persists and updates window flag
    QVERIFY(!alwaysOnTopAction->isChecked());
    alwaysOnTopAction->trigger();
    QTRY_VERIFY(config()->get(Config::GUI_AlwaysOnTop).toBool());
    QVERIFY(m_window->windowFlags().testFlag(Qt::WindowStaysOnTopHint));
    alwaysOnTopAction->trigger();
    QTRY_VERIFY(!config()->get(Config::GUI_AlwaysOnTop).toBool());
    QVERIFY(!m_window->windowFlags().testFlag(Qt::WindowStaysOnTopHint));

    // Unlock vault
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(saveBackupAction->isEnabled());

    // Compact mode updates delegate height live (54 -> 40 -> 54) and persists config
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
    QVERIFY(entries && groups && sortCombo);
    auto* delegate = qobject_cast<EntryListDelegate*>(entries->itemDelegate());
    QVERIFY(delegate);
    QVERIFY(!delegate->compactMode());
    QCOMPARE(delegate->sizeHint(QStyleOptionViewItem{}, QModelIndex{}).height(), 54);
    compactAction->trigger();
    QTRY_VERIFY(delegate->compactMode());
    QCOMPARE(delegate->sizeHint(QStyleOptionViewItem{}, QModelIndex{}).height(), 40);
    QVERIFY(config()->get(Config::GUI_CompactMode).toBool());
    compactAction->trigger();
    QTRY_VERIFY(!delegate->compactMode());
    QCOMPARE(delegate->sizeHint(QStyleOptionViewItem{}, QModelIndex{}).height(), 54);
    QVERIFY(!config()->get(Config::GUI_CompactMode).toBool());

    // Select "Ordered" subgroup
    groups->expandAll();
    std::function<QTreeWidgetItem*(QTreeWidgetItem*)> findOrderedGroup =
        [&](QTreeWidgetItem* parent) -> QTreeWidgetItem* {
        const int count = parent ? parent->childCount() : groups->topLevelItemCount();
        for (int i = 0; i < count; ++i) {
            auto* item = parent ? parent->child(i) : groups->topLevelItem(i);
            const auto kind = static_cast<ModernTheme::SidebarKind>(item->data(0, ModernTheme::KindRole).toInt());
            if (kind == ModernTheme::SidebarKind::Group && item->data(0, Qt::UserRole).toUuid() == orderedGroupId) {
                return item;
            }
            if (auto* nested = findOrderedGroup(item)) {
                return nested;
            }
        }
        return nullptr;
    };
    QTreeWidgetItem* orderedItem = findOrderedGroup(nullptr);
    QVERIFY(orderedItem);
    groups->setCurrentItem(orderedItem);
    QTRY_COMPARE(entries->count(), 2);

    const auto findEntryRow = [&](const QUuid& targetId) -> int {
        for (int i = 0; i < entries->count(); ++i) {
            if (entries->item(i)->data(Qt::UserRole).toUuid() == targetId) {
                return i;
            }
        }
        return -1;
    };

    const auto openEntryContextMenuForItem = [&](int row) -> QPointer<QMenu> {
        for (auto* stale : entries->findChildren<QMenu*>(QStringLiteral("entryContextMenu"))) {
            stale->close();
            stale->deleteLater();
        }
        QApplication::processEvents();
        auto* item = entries->item(row);
        if (!item) {
            return nullptr;
        }
        entries->scrollToItem(item);
        const auto rect = entries->visualItemRect(item);
        if (rect.isEmpty()) {
            return nullptr;
        }
        emit entries->customContextMenuRequested(rect.center());
        return entries->findChild<QMenu*>(QStringLiteral("entryContextMenu"));
    };

    // Select ZebraFirst and verify Copy Password + TOTP (More menu action and Ctrl+Shift+T)
    const int firstRow = findEntryRow(firstId);
    QVERIFY(firstRow >= 0);
    entries->setCurrentItem(entries->item(firstRow), QItemSelectionModel::ClearAndSelect);
    auto* titleLabel = m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"));
    QVERIFY2(titleLabel,
             m_window->findChild<QFrame*>(QStringLiteral("batchSelectionCard"))
                 ? "Showing batchSelectionCard instead of single entry"
                 : "No entry detail title rendered");
    QCOMPARE(titleLabel->text(), QStringLiteral("ZebraFirst"));
    QTRY_VERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewTotpCode")) != nullptr);
    const auto liveTotp = m_window->findChild<QLabel*>(QStringLiteral("viewTotpCode"))->text().remove(QLatin1Char(' '));
    QCOMPARE(liveTotp.size(), 6);
    const auto expectedCombined = QStringLiteral("ZebraPass!1") + liveTotp;

    auto* moreButton = m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton"));
    QVERIFY(moreButton && moreButton->menu());
    auto* moreCopyPwTotp = moreButton->menu()->findChild<QAction*>(QStringLiteral("actionCopyPasswordTotp"));
    QVERIFY(moreCopyPwTotp && moreCopyPwTotp->isEnabled());
    clipboard()->clearCopiedText();
    moreCopyPwTotp->trigger();
    QTRY_COMPARE(QApplication::clipboard()->text(), expectedCombined);

    clipboard()->clearCopiedText();
    m_window->activateWindow();
    QVERIFY(QTest::qWaitForWindowActive(m_window.get()));
    entries->setFocus();
    QTRY_VERIFY(entries->hasFocus());
    QTest::keyClick(entries, Qt::Key_T, Qt::ControlModifier | Qt::ShiftModifier);
    QTRY_COMPARE(QApplication::clipboard()->text(), expectedCombined);

    // Move Up / Move Down via single-entry context menu switches SortOrder to GroupOrder
    const int secondRow = findEntryRow(secondId);
    QVERIFY(secondRow >= 0);
    QPointer<QMenu> ctxMenu = openEntryContextMenuForItem(secondRow);
    QVERIFY(ctxMenu);
    auto* moveUpAction = ctxMenu->findChild<QAction*>(QStringLiteral("actionMoveEntryUp"));
    auto* moveDownAction = ctxMenu->findChild<QAction*>(QStringLiteral("actionMoveEntryDown"));
    QVERIFY(moveUpAction && moveUpAction->isEnabled());
    QVERIFY(moveDownAction && !moveDownAction->isEnabled());
    moveUpAction->trigger();
    ctxMenu->close();

    QTRY_COMPARE(sortCombo->currentData().toInt(), static_cast<int>(VaultSession::SortOrder::GroupOrder));
    QTRY_VERIFY(entries->count() >= 2 && entries->item(0) && entries->item(0)->data(Qt::UserRole).toUuid() == secondId
                && entries->item(1));
    QCOMPARE(entries->item(1)->data(Qt::UserRole).toUuid(), firstId);

    ctxMenu = openEntryContextMenuForItem(0);
    QVERIFY(ctxMenu);
    moveUpAction = ctxMenu->findChild<QAction*>(QStringLiteral("actionMoveEntryUp"));
    moveDownAction = ctxMenu->findChild<QAction*>(QStringLiteral("actionMoveEntryDown"));
    QVERIFY(moveUpAction && !moveUpAction->isEnabled());
    QVERIFY(moveDownAction && moveDownAction->isEnabled());
    moveDownAction->trigger();
    ctxMenu->close();

    QTRY_VERIFY(entries->count() >= 2 && entries->item(0) && entries->item(0)->data(Qt::UserRole).toUuid() == firstId
                && entries->item(1));
    QCOMPARE(entries->item(1)->data(Qt::UserRole).toUuid(), secondId);

    // Clone with options dialog (enable credential referencing)
    bool cloneHandled = false;
    handleNextModalDialog([&cloneHandled](QDialog* dlg) {
        cloneHandled = true;
        QCOMPARE(dlg->objectName(), QStringLiteral("cloneEntryDialog"));
        auto* refCheck = dlg->findChild<QCheckBox*>(QStringLiteral("cloneRefCredentialsCheck"));
        QVERIFY(refCheck);
        refCheck->setChecked(true);
        dlg->accept();
    });

    ctxMenu = openEntryContextMenuForItem(findEntryRow(firstId));
    QVERIFY(ctxMenu);
    auto* cloneOptionsAction = ctxMenu->findChild<QAction*>(QStringLiteral("actionCloneWithOptions"));
    QVERIFY(cloneOptionsAction && cloneOptionsAction->isEnabled());
    cloneOptionsAction->trigger();
    ctxMenu->close();
    QTRY_VERIFY(cloneHandled);
    QTRY_COMPARE(entries->count(), 3);

    // Selected entry is the newly cloned entry; verify its raw username uses {REF:U@I:...}
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
    auto* editorUser = m_window->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    QVERIFY(editorUser);
    QVERIFY(editorUser->text().startsWith(QStringLiteral("{REF:U@I:")));
    m_window->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

    // Tags submenu: single-entry toggle off, then multi-select batch toggle on
    ctxMenu = openEntryContextMenuForItem(findEntryRow(firstId));
    QVERIFY(ctxMenu);
    auto* tagsMenu = ctxMenu->findChild<QMenu*>(QStringLiteral("menuEntryTags"));
    QVERIFY(tagsMenu && tagsMenu->isEnabled());
    auto* workTag = tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_Work"));
    QVERIFY(workTag && workTag->isCheckable() && workTag->isChecked());
    workTag->toggle();
    ctxMenu->close();

    ctxMenu = openEntryContextMenuForItem(findEntryRow(firstId));
    QVERIFY(ctxMenu);
    tagsMenu = ctxMenu->findChild<QMenu*>(QStringLiteral("menuEntryTags"));
    QVERIFY(tagsMenu);
    workTag = tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_Work"));
    QVERIFY(workTag && !workTag->isChecked());
    ctxMenu->close();

    // Multi-select batch tag enable on firstId + secondId
    entries->clearSelection();
    entries->item(findEntryRow(firstId))->setSelected(true);
    entries->item(findEntryRow(secondId))->setSelected(true);
    ctxMenu = openEntryContextMenuForItem(findEntryRow(firstId));
    QVERIFY(ctxMenu);
    tagsMenu = ctxMenu->findChild<QMenu*>(QStringLiteral("menuEntryTags"));
    QVERIFY(tagsMenu);
    workTag = tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_Work"));
    QVERIFY(workTag && !workTag->isChecked());
    workTag->toggle();
    ctxMenu->close();

    entries->clearSelection();
    ctxMenu = openEntryContextMenuForItem(findEntryRow(secondId));
    QVERIFY(ctxMenu);
    tagsMenu = ctxMenu->findChild<QMenu*>(QStringLiteral("menuEntryTags"));
    QVERIFY(tagsMenu);
    workTag = tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_Work"));
    QVERIFY(workTag && workTag->isChecked());
    ctxMenu->close();

    // Visible clipboard countdown bar in statusBar()
    auto* clipWidget = m_window->findChild<QWidget*>(QStringLiteral("clipboardCountdownWidget"));
    auto* clipLabel = m_window->findChild<QLabel*>(QStringLiteral("clipboardCountdownLabel"));
    auto* clipBar = m_window->findChild<QProgressBar*>(QStringLiteral("clipboardCountdownBar"));
    auto* clipClearBtn = m_window->findChild<QPushButton*>(QStringLiteral("clipboardClearNowButton"));
    QVERIFY(clipWidget && clipLabel && clipBar && clipClearBtn);
    QTRY_VERIFY(clipWidget->isVisible());
    clipboard()->clearCopiedText();
    QTRY_VERIFY(!clipWidget->isVisible());

    emit clipboard() -> updateCountdown(60, QStringLiteral("Clipboard clears in 6s"));
    QTRY_VERIFY(clipWidget->isVisible());
    QCOMPARE(clipBar->value(), 60);
    QCOMPARE(clipLabel->text(), QStringLiteral("Clipboard clears in 6s"));

    clipClearBtn->click();
    QTRY_VERIFY(!clipWidget->isVisible());
}

void TestModernGui::testAutoTypeQuickDialogRecentStatePersistence()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);
    AutoTypeQuickDialog::clearRecentState();

    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->setKey(m_key));

    auto* githubAlpha = new Entry;
    githubAlpha->setUuid(QUuid::createUuid());
    githubAlpha->setTitle(QStringLiteral("Work - GitHub Admin"));
    githubAlpha->setUsername(QStringLiteral("alpha"));
    githubAlpha->setPassword(QStringLiteral("AlphaPass!1"));
    githubAlpha->setUrl(QStringLiteral("https://github.com"));
    githubAlpha->setGroup(db->rootGroup());

    auto* githubBeta = new Entry;
    githubBeta->setUuid(QUuid::createUuid());
    githubBeta->setTitle(QStringLiteral("Work - GitHub Personal"));
    githubBeta->setUsername(QStringLiteral("beta"));
    githubBeta->setPassword(QStringLiteral("BetaPass!2"));
    githubBeta->setUrl(QStringLiteral("https://github.com"));
    githubBeta->autoTypeAssociations()->add({QStringLiteral("Work Login"), QStringLiteral("{PASSWORD}{ENTER}")});
    githubBeta->setGroup(db->rootGroup());

    auto* gitlab = new Entry;
    gitlab->setUuid(QUuid::createUuid());
    gitlab->setTitle(QStringLiteral("GitLab Prod"));
    gitlab->setUsername(QStringLiteral("gluser"));
    gitlab->setPassword(QStringLiteral("GlPass!3"));
    gitlab->setUrl(QStringLiteral("https://gitlab.example"));
    gitlab->setGroup(db->rootGroup());

    QList<QPair<Entry*, QString>> triggered;

    // 1. Search, move down to custom association row 2, trigger Return -> exact sequence saved
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({}, {db}, {}, QStringLiteral("Firefox"), {}, [&](const QPair<Entry*, QString>& match, bool) {
            triggered.append(match);
        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QCOMPARE(list->count(), 4);

        search->setFocus();
        QTest::keyClicks(search, QStringLiteral("Work - GitHub"));
        QTRY_COMPARE(list->count(), 3);
        QCOMPARE(list->currentRow(), 0); // githubAlpha

        QTest::keyClick(search, Qt::Key_Down);
        QTest::keyClick(search, Qt::Key_Down);
        QCOMPARE(list->currentRow(), 2); // githubBeta custom {PASSWORD}{ENTER}

        QTest::keyClick(search, Qt::Key_Return);
        QTRY_COMPARE(triggered.size(), 1);
        QCOMPARE(triggered.last().first, githubBeta);
        QCOMPARE(triggered.last().second, QStringLiteral("{PASSWORD}{ENTER}"));
        QTRY_VERIFY(guard.isNull());
    }

    // 2. Reopen after 20s: exact search + exact row restored; trigger Ctrl+1 ({USERNAME})
    clock->advanceSecond(20);
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({},
                        {db},
                        {githubBeta, QStringLiteral("{PASSWORD}{ENTER}")},
                        QStringLiteral("Firefox"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QCOMPARE(search->text(), QStringLiteral("Work - GitHub"));
        QCOMPARE(search->selectedText(), QStringLiteral("Work - GitHub"));
        QCOMPARE(list->count(), 3);
        QCOMPARE(list->currentRow(), 2);

        // Select row 1 (githubBeta default sequence), then execute Ctrl+1 ({USERNAME})
        QTest::keyClick(search, Qt::Key_Up);
        QCOMPARE(list->currentRow(), 1);
        QTest::keyClick(search, Qt::Key_1, Qt::ControlModifier);
        QTRY_COMPARE(triggered.size(), 2);
        QCOMPARE(triggered.last().first, githubBeta);
        QCOMPARE(triggered.last().second, QStringLiteral("{USERNAME}"));
        QTRY_VERIFY(guard.isNull());
    }

    // 3. Reopen after Ctrl+1 ({USERNAME}): UUID fallback keeps githubBeta (row 1) selected instead of resetting to row
    // 0,
    //    and Ctrl+C copies password rather than auto-selected search text!
    clock->advanceSecond(20);
    {
        QApplication::clipboard()->clear();
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({},
                        {db},
                        {githubBeta, QStringLiteral("{USERNAME}")},
                        QStringLiteral("Firefox"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QCOMPARE(search->text(), QStringLiteral("Work - GitHub"));
        QCOMPARE(search->selectedText(), QStringLiteral("Work - GitHub"));
        QCOMPARE(list->currentRow(), 1);

        QTest::keyClick(search, Qt::Key_C, Qt::ControlModifier);
        QTRY_COMPARE(QApplication::clipboard()->text(), QStringLiteral("BetaPass!2"));
        QTRY_VERIFY(guard.isNull());
    }

    // 4. Advance 50s (rolling TTL: 90s total since #1, 50s since Copy #3): search & githubBeta still restored,
    //    and typing overwrites the auto-selected search string immediately.
    clock->advanceSecond(50);
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({}, {db}, {}, QStringLiteral("Firefox"), {}, [&](const QPair<Entry*, QString>& match, bool) {
            triggered.append(match);
        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QCOMPARE(search->text(), QStringLiteral("Work - GitHub"));
        QCOMPARE(search->selectedText(), QStringLiteral("Work - GitHub"));
        QCOMPARE(list->currentRow(), 1);

        QTest::keyClicks(search, QStringLiteral("GitLab"));
        QTRY_COMPARE(search->text(), QStringLiteral("GitLab"));
        QTRY_COMPARE(list->count(), 1);

        dlg->reject();
        QTRY_VERIFY(guard.isNull());
    }

    // 5. Different non-empty windowTitle WITH direct matches ignores prior window's search
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({{githubAlpha, githubAlpha->effectiveAutoTypeSequence()}},
                        {db},
                        {},
                        QStringLiteral("GitHub - Sign in"),
                        {},
                        [&](const QPair<Entry*, QString>& match, bool) { triggered.append(match); });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* allBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeAllEntriesButton"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && allBtn && list);
        QVERIFY(search->text().isEmpty());
        QVERIFY(!allBtn->isChecked());
        QCOMPARE(list->count(), 1);

        dlg->reject();
        QTRY_VERIFY(guard.isNull());
    }

    // 6. clearRecentState() (as invoked on vault lock) resets search and selection immediately
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({}, {db}, {}, QStringLiteral("Notes"), {}, [&](const QPair<Entry*, QString>& match, bool) {
            triggered.append(match);
        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QTest::keyClicks(search, QStringLiteral("GitLab"));
        QTRY_COMPARE(dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"))->count(), 1);
        dlg->reject();
        QTRY_VERIFY(guard.isNull());
    }

    AutoTypeQuickDialog::clearRecentState();

    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({}, {db}, {}, QStringLiteral("Notes"), {}, [&](const QPair<Entry*, QString>& match, bool) {
            triggered.append(match);
        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        auto* copyUserBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeCopyUserButton"));
        QVERIFY(search && list && copyUserBtn);
        QVERIFY(search->text().isEmpty());
        QCOMPARE(list->count(), 4);
        QCOMPARE(list->currentRow(), 0);

        // Save search + copy action, then let TTL expire completely
        QTest::keyClicks(search, QStringLiteral("Work - GitHub"));
        QTRY_COMPARE(list->count(), 3);
        QTest::keyClick(search, Qt::Key_Down);
        QCOMPARE(list->currentRow(), 1);
        copyUserBtn->click();
        QTRY_VERIFY(guard.isNull());
    }

    // 7. TTL expiration clears search and selection
    clock->advanceSecond(static_cast<int>(AutoTypeQuickDialog::recentStateTtlMs() / 1000) + 2);
    {
        auto* dlg = new AutoTypeQuickDialog();
        QPointer<AutoTypeQuickDialog> guard(dlg);
        dlg->setMatches({}, {db}, {}, QStringLiteral("Notes"), {}, [&](const QPair<Entry*, QString>& match, bool) {
            triggered.append(match);
        });
        dlg->show();
        dlg->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(dlg));

        auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
        QVERIFY(search && list);
        QVERIFY(search->text().isEmpty());
        QCOMPARE(list->count(), 4);
        QCOMPARE(list->currentRow(), 0);

        dlg->reject();
        QTRY_VERIFY(guard.isNull());
    }

    AutoTypeQuickDialog::clearRecentState();
    QApplication::clipboard()->clear();
}

void TestModernGui::testRemoteSyncStatusPersistenceAndBanner()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);
    config()->sync();

    const auto localPath = m_dir.filePath(QStringLiteral("sync-ux-local.kdbx"));
    const auto remoteSourcePath = m_dir.filePath(QStringLiteral("sync-ux-remote.kdbx"));
    const auto remoteUploadedPath = m_dir.filePath(QStringLiteral("sync-ux-uploaded.kdbx"));

    {
        Database remoteDb;
        QVERIFY(remoteDb.setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Remote Entry"));
        entry->setUsername(QStringLiteral("remote-user"));
        entry->setGroup(remoteDb.rootGroup());
        QString err;
        QVERIFY2(remoteDb.saveAs(remoteSourcePath, Database::Atomic, {}, &err), qPrintable(err));
    }

    {
        auto localDb = QSharedPointer<Database>::create();
        QVERIFY(localDb->setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Local Entry"));
        entry->setUsername(QStringLiteral("local-user"));
        entry->setGroup(localDb->rootGroup());

        RemoteSettings remoteSettings(localDb);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Cloud");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();

        QString err;
        QVERIFY2(localDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(localPath, *params, localDb);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    bool failUpload = false;
    const auto cleanupGuard = qScopeGuard([oldAutoSave] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    RemoteHandler::setRemoteProcessFunc([&failUpload, remoteSourcePath, remoteUploadedPath](QObject* parent) {
        return QScopedPointer<RemoteProcess>(
            new FakeRemoteProcess(parent, remoteSourcePath, failUpload ? QString() : remoteUploadedPath));
    });

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* saveButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    auto* bannerTitle = m_window->findChild<QLabel*>(QStringLiteral("syncBannerTitle"));
    auto* bannerDetail = m_window->findChild<QLabel*>(QStringLiteral("syncBannerDetail"));
    auto* retryBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncBannerRetryButton"));
    auto* detailsBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncBannerDetailsButton"));
    auto* dismissBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncBannerDismissButton"));
    QVERIFY(syncButton && m_window->findChild<QMenu*>(QStringLiteral("syncMenu")) && saveButton && banner && bannerTitle
            && bannerDetail && retryBtn && detailsBtn && dismissBtn);

    // 1. Open vault with remote profile -> Never synced
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(syncButton->isEnabled());
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("never"));
    QCOMPARE(syncButton->text(), QStringLiteral("--"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Not synced yet")));
    QVERIFY(!banner->isVisible());

    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* card = syncMenu->findChild<QFrame*>(QStringLiteral("syncStatusCard"));
    auto* cardState = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    auto* cardLastSync = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardLastSync"));
    auto* cardBadge = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardProfileBadge"));
    QVERIFY(card && cardState && cardLastSync && cardBadge);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Cloud")) == nullptr);
    QCOMPARE(cardBadge->text(), QStringLiteral("Cloud"));
    QVERIFY(cardLastSync->text().contains(QStringLiteral("Never")));

    // 2. Execute sync -> Synced Now + top floating success banner (no layout shift)
    const QRect pagesGeomBefore = pages->geometry();
    triggerSyncPopoverAction(m_window.get());
    QApplication::processEvents();
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(syncButton->text(), QStringLiteral("Now"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("just now")));
    QVERIFY(banner->isVisible());
    QCOMPARE(pages->geometry(), pagesGeomBefore);
    QVERIFY(banner->geometry().left() >= 0);
    QVERIFY(banner->geometry().right() < m_window->centralWidget()->width());
    QCOMPARE(banner->property("bannerState").toString(), QStringLiteral("success"));
    QVERIFY(bannerTitle->text().contains(QStringLiteral("Cloud")));
    QVERIFY(bannerDetail->text().contains(QStringLiteral("Today")));

    // 3. Advance clock by 5 minutes + trigger age refresh -> compact "5m", full "5m ago" in tooltip
    clock->advanceSecond(305);
    QMetaObject::invokeMethod(m_window.get(), "updateSyncUi", Qt::DirectConnection);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(syncButton->text(), QStringLiteral("5m"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("5m ago")));

    // 4. Edit an entry without saving -> pending state, compact "5m", full status in tooltip
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entries && entries->count() >= 2);
    entries->setCurrentRow(0);
    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* userEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    auto* editorSave = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(userEdit && editorSave);
    userEdit->setFocus();
    userEdit->selectAll();
    QTest::keyClicks(userEdit, QStringLiteral("edited-user"));
    editorSave->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

    QTRY_VERIFY(saveButton->isEnabled());
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    QCOMPARE(syncButton->text(), QStringLiteral("5m"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Changes here to upload")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("5m ago")));

    // 5. Save database locally -> must REMAIN pending (SHA-256 differs from synced baseline!)
    saveButton->trigger();
    QTRY_VERIFY(!saveButton->isEnabled());
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    QCOMPARE(syncButton->text(), QStringLiteral("5m"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Saved local changes not yet uploaded")));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* cardStateLocal = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    auto* cardDetail = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardDetail"));
    auto* cardNote = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardRemoteNote"));
    QVERIFY(cardStateLocal && cardDetail && cardNote);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Cloud")) == nullptr);
    QCOMPARE(cardStateLocal->text(), QStringLiteral("Changes here to upload"));
    QVERIFY(cardDetail->text().contains(QStringLiteral("Saved local changes")));
    QVERIFY(cardNote->text().contains(QStringLiteral("as of the last check")));

    // 6. Lock and reopen database -> persisted last sync & Local pending survive lock/reopen
    lockWindow();
    QVERIFY(!banner->isVisible());
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("none"));

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    QCOMPARE(syncButton->text(), QStringLiteral("5m"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Changes here to upload")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("5m ago")));

    // 7. Re-sync -> Synced Now
    triggerSyncPopoverAction(m_window.get());
    QApplication::processEvents();
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(syncButton->text(), QStringLiteral("Now"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("just now")));

    // 8. Upload failure -> Error state + bottom-right floating banner + 20s auto-hide with hover pause + Retry
    failUpload = true;
    triggerSyncPopoverAction(m_window.get());
    QApplication::processEvents();

    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("error"));
    QCOMPARE(syncButton->text(), QStringLiteral("Now"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Sync failed")));
    QVERIFY(banner->isVisible());
    QCOMPARE(pages->geometry(), pagesGeomBefore);
    const QWidget* central = m_window->centralWidget();
    QVERIFY(central);
    QVERIFY(banner->geometry().left() >= 0);
    QVERIFY(banner->geometry().right() < central->width());
    QVERIFY(banner->geometry().right() >= central->width() - 32);
    QVERIFY(banner->geometry().bottom() >= central->height() - 40);
    QVERIFY(banner->geometry().top() > central->height() / 2);
    QCOMPARE(banner->property("bannerState").toString(), QStringLiteral("error"));
    QVERIFY(banner->property("autoHideActive").toBool());
    QVERIFY(retryBtn->isVisible());
    QVERIFY(dismissBtn->isVisible());
    QVERIFY(detailsBtn->isVisible());

    QEvent enterEvent(QEvent::Enter);
    QCoreApplication::sendEvent(banner, &enterEvent);
    QVERIFY(!banner->property("autoHideActive").toBool());
    QEvent leaveEvent(QEvent::Leave);
    QCoreApplication::sendEvent(banner, &leaveEvent);
    QVERIFY(banner->property("autoHideActive").toBool());

    failUpload = false;
    retryBtn->click();
    QApplication::processEvents();
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(syncButton->text(), QStringLiteral("Now"));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("just now")));
    QCOMPARE(banner->property("bannerState").toString(), QStringLiteral("success"));
    QVERIFY(banner->property("autoHideActive").toBool());
    QCOMPARE(pages->geometry(), pagesGeomBefore);

    dismissBtn->click();
    QTRY_VERIFY(!banner->isVisible());
    QVERIFY(!banner->property("autoHideActive").toBool());
    QCOMPARE(pages->geometry(), pagesGeomBefore);
}

void TestModernGui::testTemplateCreateEditCustomizeAndSaveFromEntry()
{
    QUuid existingEntryId;
    const auto vaultPath = createDisposableVault(QStringLiteral("modern-templates.kdbx"), &existingEntryId);
    m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    QVERIFY(templateButton && templateButton->menu());
    auto* templateMenu = templateButton->menu();
    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* newTemplateAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplateDefinition"));
    QVERIFY(newTemplateAction != nullptr);
    QVERIFY(templateMenu->findChild<QAction*>(QStringLiteral("actionManageTemplates")) != nullptr);

    // 1. Create a custom "API Key" template via Template ▾ -> New Template…
    handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* dlg) {
        auto* nameEdit = dlg->findChild<QLineEdit*>(QStringLiteral("templateNameEdit"));
        auto* addFieldBtn = dlg->findChild<QPushButton*>(QStringLiteral("templateAddFieldButton"));
        auto* addDividerBtn = dlg->findChild<QPushButton*>(QStringLiteral("templateAddDividerButton"));
        auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
        QVERIFY(nameEdit && addFieldBtn && addDividerBtn && saveBtn);

        nameEdit->setText(QStringLiteral("API Key"));

        addFieldBtn->click();
        addFieldBtn->click();
        addDividerBtn->click();
        addFieldBtn->click();

        const auto labelEdits = dlg->findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"));
        const auto typeCombos = dlg->findChildren<QComboBox*>(QStringLiteral("templateFieldTypeCombo"));
        const auto defaultEdits = dlg->findChildren<QLineEdit*>(QStringLiteral("templateFieldDefaultEdit"));
        QCOMPARE(labelEdits.size(), 4);
        QCOMPARE(typeCombos.size(), 3);
        QCOMPARE(defaultEdits.size(), 3);

        labelEdits[0]->setText(QStringLiteral("Endpoint"));
        typeCombos[0]->setCurrentIndex(typeCombos[0]->findData(static_cast<int>(VaultSession::FieldType::Url)));
        labelEdits[1]->setText(QStringLiteral("Token"));
        typeCombos[1]->setCurrentIndex(
            typeCombos[1]->findData(static_cast<int>(VaultSession::FieldType::ProtectedInline)));
        labelEdits[2]->setText(QStringLiteral("Environment"));
        labelEdits[3]->setText(QStringLiteral("Region"));
        defaultEdits[2]->setText(QStringLiteral("us-east-1"));

        saveBtn->click();
    });
    newTemplateAction->trigger();

    // 2. Verify "API Key" appears in Template ▾ and pre-populates default value in EntryEditorWidget
    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* apiKeyAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_API Key"));
    QVERIFY(apiKeyAction);
    apiKeyAction->trigger();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* regionEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Region"));
    auto* tokenEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Token"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(titleEdit && regionEdit && tokenEdit && saveEditor);
    QCOMPARE(regionEdit->text(), QStringLiteral("us-east-1"));
    titleEdit->setText(QStringLiteral("Payment API"));
    tokenEdit->setText(QStringLiteral("tok_secret_123"));
    saveEditor->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);

    // 3. Customize built-in "Wi-Fi Network" via Template ▾ -> Manage Templates…
    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* manageTemplatesAction = templateMenu->findChild<QAction*>(QStringLiteral("actionManageTemplates"));
    QVERIFY(manageTemplatesAction);
    handleModalDialogByName(QStringLiteral("templateManagerDialog"), [this](QDialog* mgr) {
        auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"));
        auto* editBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerEditButton"));
        auto* closeBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerCloseButton"));
        QVERIFY(list && editBtn && closeBtn);

        bool foundWifi = false;
        for (int i = 0; i < list->count(); ++i) {
            if (list->item(i)->text().contains(QStringLiteral("Wi-Fi"))) {
                list->setCurrentRow(i);
                foundWifi = true;
                break;
            }
        }
        QVERIFY(foundWifi);
        QCOMPARE(editBtn->text(), QStringLiteral("Customize…"));

        handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* ed) {
            auto* addFieldBtn = ed->findChild<QPushButton*>(QStringLiteral("templateAddFieldButton"));
            auto* saveBtn = ed->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
            QVERIFY(addFieldBtn && saveBtn);
            addFieldBtn->click();
            const auto labels = ed->findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"));
            QVERIFY(!labels.isEmpty());
            labels.last()->setText(QStringLiteral("VLAN"));
            saveBtn->click();
        });
        editBtn->click();

        QCOMPARE(editBtn->text(), QStringLiteral("Edit…"));
        closeBtn->click();
    });
    manageTemplatesAction->trigger();

    // 4. Save an existing credential entry as a reusable template via More ▾ -> Save as Template…
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entries);
    entries->clearSelection();
    bool selectedExisting = false;
    for (int i = 0; i < entries->count(); ++i) {
        if (entries->item(i)->data(Qt::UserRole).toUuid() == existingEntryId) {
            entries->setCurrentRow(i, QItemSelectionModel::ClearAndSelect);
            selectedExisting = true;
            break;
        }
    }
    QVERIFY(selectedExisting);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton")) != nullptr);
    auto* moreBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton"));
    QVERIFY(moreBtn && moreBtn->menu());
    auto* saveAsTemplateAction = moreBtn->menu()->findChild<QAction*>(QStringLiteral("actionSaveAsTemplate"));
    QVERIFY(saveAsTemplateAction && saveAsTemplateAction->isEnabled());

    handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* ed) {
        auto* nameEdit = ed->findChild<QLineEdit*>(QStringLiteral("templateNameEdit"));
        auto* notesEdit = ed->findChild<QPlainTextEdit*>(QStringLiteral("templateNotesEdit"));
        auto* saveBtn = ed->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
        QVERIFY(nameEdit && notesEdit && saveBtn);
        QVERIFY(notesEdit->toPlainText().isEmpty());
        for (auto* defEdit : ed->findChildren<QLineEdit*>(QStringLiteral("templateFieldDefaultEdit"))) {
            QVERIFY(defEdit->text().isEmpty());
        }
        nameEdit->setText(QStringLiteral("Saved Service Template"));
        saveBtn->click();
    });
    saveAsTemplateAction->trigger();

    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Saved Service Template")) != nullptr);

    // 5. Raw Templates system group is hidden from sidebar; template lives under Item Types & Templates and Manage
    // Templates… opens TemplateManager
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(groups);
    QVERIFY(findSidebarItem(groups, QStringLiteral("Templates")) == nullptr);
    auto* savedTmplSidebar = findSidebarItem(groups, QStringLiteral("Saved Service Template"));
    QVERIFY(savedTmplSidebar != nullptr);
    QCOMPARE(savedTmplSidebar->data(0, ModernTheme::KindRole).toInt(),
             static_cast<int>(ModernTheme::SidebarKind::Template));

    auto* manageSidebarItem = findSidebarItem(groups, QStringLiteral("Manage Templates…"));
    QVERIFY(manageSidebarItem != nullptr);
    QCOMPARE(manageSidebarItem->data(0, ModernTheme::KindRole).toInt(),
             static_cast<int>(ModernTheme::SidebarKind::Action));

    bool openedManagerFromSidebar = false;
    handleModalDialogByName(QStringLiteral("templateManagerDialog"), [&openedManagerFromSidebar](QDialog* mgr) {
        openedManagerFromSidebar = true;
        const auto ensureClosed = qScopeGuard([mgr] {
            if (mgr->isVisible()) {
                mgr->reject();
            }
        });
        auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"));
        auto* editBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerEditButton"));
        auto* closeBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerCloseButton"));
        QVERIFY(list && editBtn && closeBtn);
        bool foundSaved = false;
        for (int i = 0; i < list->count(); ++i) {
            if (list->item(i)->text().contains(QStringLiteral("Saved Service Template"))) {
                list->setCurrentRow(i);
                foundSaved = true;
                break;
            }
        }
        QVERIFY(foundSaved);
        handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* ed) {
            auto* saveBtn = ed->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
            QVERIFY(saveBtn);
            ed->reject();
        });
        editBtn->click();
        closeBtn->click();
    });
    groups->scrollToItem(manageSidebarItem);
    const QRect manageRect = groups->visualItemRect(manageSidebarItem);
    QVERIFY(!manageRect.isEmpty());
    QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, manageRect.center());
    QTRY_VERIFY(openedManagerFromSidebar);
}

void TestModernGui::testRemoteSyncStateUnitAndCorruptConfig()
{
    auto resetSyncCfg = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    QCOMPARE(RemoteSyncState::normalizeDatabaseKey(QString()), QString());
    QCOMPARE(RemoteSyncState::normalizeDatabaseKey(QStringLiteral("   ")), QString());

    const QString samplePath = m_dir.filePath(QStringLiteral("sync-unit.kdbx"));
    {
        QFile f(samplePath);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("alpha-bytes");
    }
    QCOMPARE(RemoteSyncState::normalizeDatabaseKey(QStringLiteral("  ") + samplePath + QStringLiteral("  ")),
             QFileInfo(samplePath).canonicalFilePath());

    QVERIFY(RemoteSyncState::computeFileSha256(QString()).isEmpty());
    QVERIFY(RemoteSyncState::computeFileSha256(m_dir.filePath(QStringLiteral("does-not-exist.kdbx"))).isEmpty());
    const QString sha1 = RemoteSyncState::computeFileSha256(samplePath);
    QCOMPARE(sha1.size(), 64);
    {
        QFile f(samplePath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("beta-bytes-updated");
    }
    const QString sha2 = RemoteSyncState::computeFileSha256(samplePath);
    QCOMPARE(sha2.size(), 64);
    QVERIFY(sha1 != sha2);

    // Resilience against corrupt JSON and unexpected JSON root types
    for (const auto& corruptValue : {QString(), QStringLiteral("{not valid json"), QStringLiteral("[1, 2, 3]")}) {
        config()->set(Config::GUI_RemoteSyncState, corruptValue);
        const auto rec = RemoteSyncState::loadForDatabase(samplePath);
        QVERIFY(rec.lastProfile.isEmpty());
        QVERIFY(rec.profiles.isEmpty());
    }

    // Bounded LRU storage (max 32 DB keys retained, newest kept, oldest evicted)
    config()->remove(Config::GUI_RemoteSyncState);
    QString oldestKey;
    QString newestKey;
    for (int i = 0; i < 35; ++i) {
        const QString dbPath = m_dir.filePath(QStringLiteral("lru_%1.kdbx").arg(i, 2, 10, QLatin1Char('0')));
        {
            QFile f(dbPath);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("db");
        }
        const QString canonicalKey = RemoteSyncState::normalizeDatabaseKey(dbPath);
        if (i == 0) {
            oldestKey = canonicalKey;
        }
        if (i == 34) {
            newestKey = canonicalKey;
        }
        RemoteSyncState::DatabaseRecord rec;
        rec.lastProfile = QStringLiteral("Cloud");
        rec.profiles.insert(QStringLiteral("Cloud"), {1000 + i, sha2, QStringLiteral("up_to_date"), {}});
        RemoteSyncState::saveForDatabase(dbPath, rec);
    }

    const QJsonDocument storedDoc =
        QJsonDocument::fromJson(config()->get(Config::GUI_RemoteSyncState).toString().toUtf8());
    QVERIFY(storedDoc.isObject());
    const QJsonObject storedObj = storedDoc.object();
    QVERIFY(storedObj.size() <= 32);
    QVERIFY(storedObj.contains(newestKey));
    QVERIFY(!storedObj.contains(oldestKey));

    // Outcome codes and relative/absolute time formatting edge cases
    QCOMPARE(RemoteSyncState::outcomeCode(true, true, true), QStringLiteral("pulled_pushed"));
    QCOMPARE(RemoteSyncState::outcomeCode(true, false, false), QStringLiteral("pulled"));
    QCOMPARE(RemoteSyncState::outcomeCode(false, true, true), QStringLiteral("pushed"));
    QCOMPARE(RemoteSyncState::outcomeCode(false, false, false), QStringLiteral("up_to_date"));
    QVERIFY(!RemoteSyncState::formatOutcomeText(QStringLiteral("pulled_pushed")).isEmpty());
    QVERIFY(!RemoteSyncState::formatOutcomeText(QStringLiteral("pulled")).isEmpty());
    QVERIFY(!RemoteSyncState::formatOutcomeText(QStringLiteral("pushed")).isEmpty());
    QVERIFY(!RemoteSyncState::formatOutcomeText(QStringLiteral("up_to_date")).isEmpty());
    QVERIFY(RemoteSyncState::formatOutcomeText(QStringLiteral("unknown_code")).isEmpty());

    const qint64 nowSec = QDateTime(QDate(2026, 6, 15), QTime(14, 30, 0), Qt::UTC).toSecsSinceEpoch();
    QVERIFY(RemoteSyncState::formatRelativeTime(0, nowSec).isEmpty());
    QVERIFY(RemoteSyncState::formatRelativeTime(-10, nowSec).isEmpty());
    QCOMPARE(RemoteSyncState::formatRelativeTime(nowSec + 30, nowSec), QStringLiteral("just now"));
    QCOMPARE(RemoteSyncState::formatRelativeTime(nowSec - 20, nowSec), QStringLiteral("just now"));
    QCOMPARE(RemoteSyncState::formatRelativeTime(nowSec - 120, nowSec), QStringLiteral("2m ago"));
    QCOMPARE(RemoteSyncState::formatRelativeTime(nowSec - 7200, nowSec), QStringLiteral("2h ago"));
    QCOMPARE(RemoteSyncState::formatRelativeTime(nowSec - 2 * 86400, nowSec), QStringLiteral("2d ago"));
    const QString olderRel = RemoteSyncState::formatRelativeTime(nowSec - 14 * 86400, nowSec);
    QVERIFY(!olderRel.isEmpty() && !olderRel.contains(QStringLiteral("ago")));

    QVERIFY(RemoteSyncState::formatCompactRelativeTime(0, nowSec).isEmpty());
    QVERIFY(RemoteSyncState::formatCompactRelativeTime(-10, nowSec).isEmpty());
    QCOMPARE(RemoteSyncState::formatCompactRelativeTime(nowSec + 30, nowSec), QStringLiteral("Now"));
    QCOMPARE(RemoteSyncState::formatCompactRelativeTime(nowSec - 20, nowSec), QStringLiteral("Now"));
    QCOMPARE(RemoteSyncState::formatCompactRelativeTime(nowSec - 120, nowSec), QStringLiteral("2m"));
    QCOMPARE(RemoteSyncState::formatCompactRelativeTime(nowSec - 7200, nowSec), QStringLiteral("2h"));
    QCOMPARE(RemoteSyncState::formatCompactRelativeTime(nowSec - 2 * 86400, nowSec), QStringLiteral("2d"));
    const QString olderCompact = RemoteSyncState::formatCompactRelativeTime(nowSec - 14 * 86400, nowSec);
    QVERIFY(!olderCompact.isEmpty() && !olderCompact.contains(QStringLiteral("ago")));

    QVERIFY(RemoteSyncState::formatAbsoluteTime(0, nowSec).isEmpty());
    QVERIFY(RemoteSyncState::formatAbsoluteTime(nowSec - 60, nowSec).contains(QStringLiteral("Today")));
    QVERIFY(RemoteSyncState::formatAbsoluteTime(nowSec - 86400, nowSec).contains(QStringLiteral("Yesterday")));
    const QString olderAbs = RemoteSyncState::formatAbsoluteTime(nowSec - 5 * 86400, nowSec);
    QVERIFY(!olderAbs.isEmpty() && !olderAbs.contains(QStringLiteral("Today"))
            && !olderAbs.contains(QStringLiteral("Yesterday")));
}

void TestModernGui::testSecurityPlainTextLockAndLockedShortcuts()
{
    const auto path = m_dir.filePath(QStringLiteral("security-gui.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* grp = new Group();
        grp->setUuid(QUuid::createUuid());
        grp->setName(QStringLiteral("<h1>SecGroup</h1>"));
        grp->setParent(db.rootGroup());

        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("<b>Title</b>"));
        entry->setUsername(QStringLiteral("<img src=x>"));
        entry->setPassword(QStringLiteral("SuperSecret!99"));
        entry->setUrl(QStringLiteral("https://example.com"));
        entry->setNotes(QStringLiteral("<i>SecretNote</i>"));
        entry->attributes()->set(QStringLiteral("<u>Key</u>"), QStringLiteral("<script>alert(1)</script>"), false);
        entry->setGroup(grp);

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* searchEdit = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    auto* detailScroll = m_window->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
    auto* genBtn = m_window->findChild<QPushButton*>(QStringLiteral("generatorButton"));
    QVERIFY(pages && entries && searchEdit && detailScroll && genBtn);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() >= 1);

    // 1. PlainText anti-HTML injection checks in detail labels
    auto* titleLbl = m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"));
    auto* customValLbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_<u>Key</u>"));
    QVERIFY(titleLbl && customValLbl);
    QCOMPARE(titleLbl->textFormat(), Qt::PlainText);
    QCOMPARE(titleLbl->text(), QStringLiteral("<b>Title</b>"));
    QCOMPARE(customValLbl->textFormat(), Qt::PlainText);
    QCOMPARE(customValLbl->text(), QStringLiteral("<script>alert(1)</script>"));

    bool sawUserHtmlLiteral = false;
    bool sawNotesHtmlLiteral = false;
    for (const auto* lbl : detailScroll->findChildren<QLabel*>()) {
        if (lbl->text() == QStringLiteral("<img src=x>")) {
            QCOMPARE(lbl->textFormat(), Qt::PlainText);
            sawUserHtmlLiteral = true;
        }
        if (lbl->text() == QStringLiteral("<i>SecretNote</i>")) {
            QCOMPARE(lbl->textFormat(), Qt::PlainText);
            sawNotesHtmlLiteral = true;
        }
    }
    QVERIFY(sawUserHtmlLiteral && sawNotesHtmlLiteral);

    // 2. Reveal secret, copy to clipboard, populate search, open standalone generator -> lockRequested clears all
    auto* pwReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"));
    auto* pwValue = m_window->findChild<QLabel*>(QStringLiteral("viewPasswordValue"));
    auto* pwCopy = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordCopy"));
    QVERIFY(pwReveal && pwValue && pwCopy);

    pwReveal->click();
    QCOMPARE(pwValue->text(), QStringLiteral("SuperSecret!99"));
    pwCopy->click();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("SuperSecret!99"));
    searchEdit->setText(QStringLiteral("Title"));

    genBtn->click();
    QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("modernDialog")) != nullptr);
    QPointer<QDialog> genDialog = m_window->findChild<QDialog*>(QStringLiteral("modernDialog"));
    QVERIFY(genDialog && genDialog->isVisible());

    emit kpxcApp->lockRequested();
    QApplication::processEvents();

    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(QApplication::clipboard()->text().isEmpty());
    QVERIFY(searchEdit->text().isEmpty());
    QCOMPARE(entries->count(), 0);
    QTRY_VERIFY(genDialog.isNull() || !genDialog->isVisible());
    for (const auto* lbl : detailScroll->findChildren<QLabel*>()) {
        QVERIFY(!lbl->text().contains(QStringLiteral("SuperSecret!99")));
    }

    // 3. Locked-state shortcuts are safely ignored with zero crashes or clipboard side-effects
    for (const auto& shortcut : {
             QKeySequence(QStringLiteral("Ctrl+C")),
             QKeySequence(QStringLiteral("Ctrl+B")),
             QKeySequence(QStringLiteral("Ctrl+D")),
             QKeySequence(QStringLiteral("Ctrl+T")),
             QKeySequence(QStringLiteral("Ctrl+U")),
             QKeySequence(QStringLiteral("Ctrl+Shift+T")),
             QKeySequence(QStringLiteral("Ctrl+Shift+S")),
             QKeySequence(Qt::Key_F2),
             QKeySequence(Qt::Key_Delete),
             QKeySequence(QStringLiteral("Ctrl+N")),
             QKeySequence(QStringLiteral("Ctrl+S")),
         }) {
        const auto comb = shortcut[0];
        QTest::keyClick(m_window.get(), comb.key(), comb.keyboardModifiers());
    }
    emit kpxcApp->lockRequested();
    QApplication::processEvents();
    QCOMPARE(pages->currentIndex(), 0);
    QVERIFY(QApplication::clipboard()->text().isEmpty());

    // 4. TemplateEditorDialog validation & TemplateManagerDialog built-in protection + Duplicate/Delete regressions
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    QVERIFY(templateButton && templateButton->menu());
    auto* templateMenu = templateButton->menu();
    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* newTemplateAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplateDefinition"));
    QVERIFY(newTemplateAction);

    handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* dlg) {
        auto* nameEdit = dlg->findChild<QLineEdit*>(QStringLiteral("templateNameEdit"));
        auto* errLabel = dlg->findChild<QLabel*>(QStringLiteral("templateEditorError"));
        auto* addFieldBtn = dlg->findChild<QPushButton*>(QStringLiteral("templateAddFieldButton"));
        auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
        QVERIFY(nameEdit && errLabel && addFieldBtn && saveBtn);

        // Empty name stays open with inline error
        saveBtn->click();
        QVERIFY(errLabel->isVisible() && dlg->isVisible());

        // Duplicate field keys rejected
        nameEdit->setText(QStringLiteral("BadTmpl"));
        addFieldBtn->click();
        addFieldBtn->click();
        const auto labels = dlg->findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"));
        QCOMPARE(labels.size(), 2);
        labels[0]->setText(QStringLiteral("Dup"));
        labels[1]->setText(QStringLiteral("Dup"));
        saveBtn->click();
        QVERIFY(errLabel->isVisible() && dlg->isVisible());

        // Reserved key rejected
        labels[1]->setText(QStringLiteral("_etm_reserved"));
        saveBtn->click();
        QVERIFY(errLabel->isVisible() && dlg->isVisible());

        // Valid input accepts cleanly
        labels[1]->setText(QStringLiteral("ValidField"));
        saveBtn->click();
    });
    newTemplateAction->trigger();

    QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
    auto* manageTemplatesAction = templateMenu->findChild<QAction*>(QStringLiteral("actionManageTemplates"));
    QVERIFY(manageTemplatesAction);
    handleModalDialogByName(QStringLiteral("templateManagerDialog"), [this](QDialog* mgr) {
        auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"));
        auto* dupBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerDuplicateButton"));
        auto* deleteBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerDeleteButton"));
        auto* closeBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerCloseButton"));
        QVERIFY(list && dupBtn && deleteBtn && closeBtn);

        const auto selectByPrefix = [list](const QString& prefix) -> bool {
            for (int i = 0; i < list->count(); ++i) {
                if (list->item(i)->text().startsWith(prefix)) {
                    list->setCurrentRow(i);
                    return true;
                }
            }
            return false;
        };

        // Built-in template cannot be deleted
        QVERIFY(selectByPrefix(QStringLiteral("Identity  —")));
        QVERIFY(!deleteBtn->isEnabled());

        // Custom vault template can be duplicated and deleted
        QVERIFY(selectByPrefix(QStringLiteral("BadTmpl  —")));
        QVERIFY(deleteBtn->isEnabled());

        handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* ed) {
            auto* saveBtn = ed->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
            QVERIFY(saveBtn);
            saveBtn->click();
        });
        dupBtn->click();
        QVERIFY(selectByPrefix(QStringLiteral("BadTmpl Copy  —")));

        // Markup in a template name is shown literally in the delete confirmation
        handleModalDialogByName(QStringLiteral("templateEditorDialog"), [](QDialog* ed) {
            auto* nameEdit = ed->findChild<QLineEdit*>(QStringLiteral("templateNameEdit"));
            auto* saveBtn = ed->findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
            QVERIFY(nameEdit && saveBtn);
            nameEdit->setText(QStringLiteral("<b>Markup</b>"));
            saveBtn->click();
        });
        dupBtn->click();
        QVERIFY(selectByPrefix(QStringLiteral("<b>Markup</b>  —")));
        QString confirmText;
        handleNextMessageBox([&confirmText](QMessageBox* box) {
            confirmText = box->text();
            box->reject();
        });
        deleteBtn->click();
        QVERIFY2(confirmText.contains(QStringLiteral("&lt;b&gt;Markup&lt;/b&gt;")), qPrintable(confirmText));

        QVERIFY(selectByPrefix(QStringLiteral("BadTmpl  —")));
        bool clickedYes = false;
        handleNextMessageBox([&clickedYes](QMessageBox* box) {
            for (auto* button : box->buttons()) {
                if (box->buttonRole(button) == QMessageBox::YesRole) {
                    clickedYes = true;
                    button->click();
                    return;
                }
            }
            QFAIL("Expected YesRole button in template delete confirmation dialog");
        });
        deleteBtn->click();
        QVERIFY(clickedYes);

        QVERIFY(!selectByPrefix(QStringLiteral("BadTmpl  —")));
        QVERIFY(selectByPrefix(QStringLiteral("BadTmpl Copy  —")));
        closeBtn->click();
    });
    manageTemplatesAction->trigger();
}

void TestModernGui::testBrowserReliabilityTrayCloseAndTemplateListLayout()
{
    const auto origShowTray = config()->get(Config::GUI_ShowTrayIcon);
    const auto origTrayAppearance = config()->get(Config::GUI_TrayIconAppearance);
    const auto origMinClose = config()->get(Config::GUI_MinimizeOnClose);
    const auto origMinTray = config()->get(Config::GUI_MinimizeToTray);
    const bool origQuitOnLastClosed = QApplication::quitOnLastWindowClosed();
#ifdef KPXC_FEATURE_BROWSER
    const bool origBrowserUnlock = browserSettings()->unlockDatabase();
#endif
    const auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::GUI_ShowTrayIcon, origShowTray);
        config()->set(Config::GUI_TrayIconAppearance, origTrayAppearance);
        config()->set(Config::GUI_MinimizeOnClose, origMinClose);
        config()->set(Config::GUI_MinimizeToTray, origMinTray);
        QMetaObject::invokeMethod(m_window.get(), "updateTrayIcon", Qt::DirectConnection);
        QApplication::setQuitOnLastWindowClosed(origQuitOnLastClosed);
#ifdef KPXC_FEATURE_BROWSER
        browserSettings()->setUnlockDatabase(origBrowserUnlock);
#endif
    });

    const auto path = createDisposableVault(QStringLiteral("browser-tray-template.kdbx"));
    QVERIFY(!path.isEmpty());

    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host);

    // 1. Unlock/Lock emit databaseUnlocked/databaseLocked without duplicate activeDatabaseChanged notifications
    {
        QSignalSpy unlockedSpy(host, &GuiFrontendHost::databaseUnlocked);
        QSignalSpy lockedSpy(host, &GuiFrontendHost::databaseLocked);
        QSignalSpy activeChangedSpy(host, &GuiFrontendHost::activeDatabaseChanged);

        m_window->openDatabase(path, QStringLiteral("disposable"));
        auto* pages = m_window->findChild<QStackedWidget*>();
        QVERIFY(pages);
        QTRY_COMPARE(pages->currentIndex(), 1);

        QCOMPARE(unlockedSpy.count(), 1);
        QCOMPARE(activeChangedSpy.count(), 0);

        auto* lockBtn = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
        QVERIFY(lockBtn);
        lockBtn->trigger();
        QTRY_COMPARE(pages->currentIndex(), 0);
        QCOMPARE(lockedSpy.count(), 1);
        QCOMPARE(activeChangedSpy.count(), 0);
    }

#ifdef KPXC_FEATURE_BROWSER
    // 2. Browser unlock cancellation via Escape clears pending bringToFront state so retries keep working
    {
        browserSettings()->setUnlockDatabase(true);
        auto* pages = m_window->findChild<QStackedWidget*>();
        auto* statusLabel = m_window->findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
        QVERIFY(pages && statusLabel);
        QCOMPARE(pages->currentIndex(), 0);

        QLineEdit* pwEdit = nullptr;
        for (auto* edit : m_window->findChildren<QLineEdit*>()) {
            if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
                pwEdit = edit;
                break;
            }
        }
        QVERIFY(pwEdit);

        QSignalSpy unlockFinishedSpy(host, &GuiFrontendHost::databaseUnlockFinished);
        QVERIFY(!browserService()->openDatabase(true));
        QTRY_VERIFY(browserService()->isBringToFrontRequested());
        QTRY_VERIFY(statusLabel->isVisible());

        pwEdit->setFocus();
        QTest::keyClick(pwEdit, Qt::Key_Escape);
        QTRY_COMPARE(unlockFinishedSpy.count(), 1);
        QCOMPARE(unlockFinishedSpy.takeFirst().at(0).toBool(), false);
        QVERIFY(!browserService()->isBringToFrontRequested());
        QTRY_VERIFY(!statusLabel->isVisible());

        // Second request must still fire cleanly and complete on real unlock
        QVERIFY(!browserService()->openDatabase(true));
        QTRY_VERIFY(browserService()->isBringToFrontRequested());
        pwEdit->setText(QStringLiteral("disposable"));
        QTest::keyClick(pwEdit, Qt::Key_Return);
        QTRY_COMPARE(pages->currentIndex(), 1);
        QTRY_COMPARE(unlockFinishedSpy.count(), 1);
        QCOMPARE(unlockFinishedSpy.takeFirst().at(0).toBool(), true);
        QVERIFY(!browserService()->isBringToFrontRequested());
    }
#else
    {
        m_window->openDatabase(path, QStringLiteral("disposable"));
        auto* pages = m_window->findChild<QStackedWidget*>();
        QVERIFY(pages);
        QTRY_COMPARE(pages->currentIndex(), 1);
    }
#endif

    // 3. TemplateManagerDialog list uses custom QStyledItemDelegate with non-overlapping item rects
    {
        auto* newTmplBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
        QVERIFY(newTmplBtn && newTmplBtn->menu());
        QMetaObject::invokeMethod(newTmplBtn->menu(), "aboutToShow", Qt::DirectConnection);
        auto* manageAct = newTmplBtn->menu()->findChild<QAction*>(QStringLiteral("actionManageTemplates"));
        QVERIFY(manageAct);

        bool checkedLayout = false;
        handleModalDialogByName(QStringLiteral("templateManagerDialog"), [&checkedLayout](QDialog* mgr) {
            auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"));
            auto* closeBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerCloseButton"));
            QVERIFY(list && closeBtn);
            QVERIFY(list->uniformItemSizes());
            QVERIFY(qobject_cast<QStyledItemDelegate*>(list->itemDelegate()) != nullptr);
            QVERIFY(list->count() >= 4);

            list->setCurrentRow(1);
            QApplication::processEvents();

            for (int i = 0; i < list->count(); ++i) {
                const QRect rect = list->visualItemRect(list->item(i));
                QVERIFY(rect.height() >= 40);
                if (i + 1 < list->count()) {
                    const QRect nextRect = list->visualItemRect(list->item(i + 1));
                    QVERIFY2(rect.bottom() < nextRect.top(),
                             qPrintable(QStringLiteral("Overlap between row %1 (%2) and row %3 (%4)")
                                            .arg(i)
                                            .arg(rect.bottom())
                                            .arg(i + 1)
                                            .arg(nextRect.top())));
                }
            }
            checkedLayout = true;
            closeBtn->click();
        });
        manageAct->trigger();
        QVERIFY(checkedLayout);
    }

    // 4. Tray + MinimizeOnClose parity
    QApplication::setQuitOnLastWindowClosed(true);
    config()->set(Config::GUI_ShowTrayIcon, true);
    config()->set(Config::GUI_MinimizeOnClose, true);
    config()->set(Config::GUI_MinimizeToTray, true);
    QVERIFY(QMetaObject::invokeMethod(m_window.get(), "updateTrayIcon", Qt::DirectConnection));

    auto* trayIcon = m_window->findChild<QSystemTrayIcon*>();
    QVERIFY(trayIcon);
    const auto analyzeTrayImage = [](const QImage& raw) {
        const QImage img = raw.convertToFormat(QImage::Format_ARGB32);
        int visiblePixels = 0;
        quint64 opaqueLumaSum = 0;
        int opaquePixels = 0;
        for (int y = 0; y < img.height(); ++y) {
            const auto* row = reinterpret_cast<const QRgb*>(img.constScanLine(y));
            for (int x = 0; x < img.width(); ++x) {
                const int alpha = qAlpha(row[x]);
                if (alpha > 0) {
                    ++visiblePixels;
                }
                if (alpha >= 128) {
                    opaqueLumaSum += qGray(qRed(row[x]), qGreen(row[x]), qBlue(row[x]));
                    ++opaquePixels;
                }
            }
        }
        const int avgLuma = opaquePixels > 0 ? int(opaqueLumaSum / quint64(opaquePixels)) : -1;
        return QPair<int, int>(visiblePixels, avgLuma);
    };
    for (const bool unlockedState : {false, true}) {
        int lightAvgLuma = -1;
        int darkAvgLuma = -1;
        for (const QString& appearance :
             {QStringLiteral("monochrome-light"), QStringLiteral("monochrome-dark"), QStringLiteral("colorful")}) {
            config()->set(Config::GUI_TrayIconAppearance, appearance);
            const QIcon ti = icons()->trayIcon(unlockedState);
            QVERIFY2(!ti.isNull(), qPrintable(QStringLiteral("Null tray icon for %1").arg(appearance)));
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(Q_OS_HAIKU)
            QVERIFY2(ti.name().isEmpty(),
                     qPrintable(QStringLiteral("Tray icon %1 must be nameless so StatusNotifierItem uses IconPixmap")
                                    .arg(appearance)));
            QCOMPARE(ti.isMask(), appearance != QLatin1String("colorful"));
            const auto sizes = ti.availableSizes();
            QVERIFY(sizes.contains(QSize(22, 22)));
            QVERIFY(sizes.contains(QSize(32, 32)));
            QVERIFY(sizes.contains(QSize(64, 64)));
#endif
            const auto stats22 = analyzeTrayImage(ti.pixmap(22, 22).toImage());
            const auto stats32 = analyzeTrayImage(ti.pixmap(32, 32).toImage());
            QVERIFY2(stats22.first > 0, qPrintable(QStringLiteral("Empty 22x22 tray icon for %1").arg(appearance)));
            QVERIFY2(stats32.first > 0, qPrintable(QStringLiteral("Empty 32x32 tray icon for %1").arg(appearance)));
            if (appearance == QLatin1String("monochrome-light")) {
                lightAvgLuma = stats32.second;
            } else if (appearance == QLatin1String("monochrome-dark")) {
                darkAvgLuma = stats32.second;
            }
            QVERIFY(QMetaObject::invokeMethod(m_window.get(), "updateTrayIcon", Qt::DirectConnection));
            QVERIFY(!trayIcon->icon().isNull());
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(Q_OS_HAIKU)
            QVERIFY(trayIcon->icon().name().isEmpty());
#endif
        }
        QVERIFY2(lightAvgLuma > 200, qPrintable(QStringLiteral("Unexpected light tray luma: %1").arg(lightAvgLuma)));
        QVERIFY2(darkAvgLuma >= 0 && darkAvgLuma < 55,
                 qPrintable(QStringLiteral("Unexpected dark tray luma: %1").arg(darkAvgLuma)));
    }
    config()->set(Config::GUI_TrayIconAppearance, origTrayAppearance);
    QVERIFY(QMetaObject::invokeMethod(m_window.get(), "updateTrayIcon", Qt::DirectConnection));

    if (trayIcon->isVisible()) {
        QVERIFY(!QApplication::quitOnLastWindowClosed());
        QVERIFY(!m_window->close());
        QTRY_VERIFY(m_window->isHidden());
        QVERIFY(host->isMinimizedToSystemTray());
        QVERIFY(host->isDatabaseOpened());

        auto* toggleAction = m_window->findChild<QAction*>(QStringLiteral("actionTrayToggle"));
        QVERIFY(toggleAction);
        toggleAction->trigger();
        QTRY_VERIFY(m_window->isVisible());
        QVERIFY(!host->isMinimizedToSystemTray());

        auto* quitAction = m_window->findChild<QAction*>(QStringLiteral("actionQuit"));
        QVERIFY(quitAction);
        quitAction->trigger();
        QTRY_VERIFY(!m_window->isVisible());
        QTRY_VERIFY(!host->isDatabaseOpened());
        QVERIFY(QApplication::quitOnLastWindowClosed());
    }
}

void TestModernGui::testExportAndAttachmentPermissionsAndPathSanitization()
{
#ifdef Q_OS_UNIX
    const mode_t prevUmask = ::umask(0022);
    const auto restoreUmask = qScopeGuard([prevUmask] { ::umask(prevUmask); });
#endif

    // 1. SEC-006: suggestedAttachmentSavePath strips relative/absolute traversal and control characters
    const QString safeBase = m_dir.filePath(QStringLiteral("safe-attachments"));
    QVERIFY(QDir().mkpath(safeBase));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("../../.ssh/authorized_keys"), safeBase),
             QDir(safeBase).filePath(QStringLiteral("authorized_keys")));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("..\\..\\evil.bat"), safeBase),
             QDir(safeBase).filePath(QStringLiteral("evil.bat")));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("/etc/passwd"), safeBase),
             QDir(safeBase).filePath(QStringLiteral("passwd")));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("../.."), safeBase),
             QDir(safeBase).filePath(QStringLiteral("attachment")));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("."), safeBase),
             QDir(safeBase).filePath(QStringLiteral("attachment")));
    QCOMPARE(ModernWindow::suggestedAttachmentSavePath(QStringLiteral("///"), safeBase),
             QDir(safeBase).filePath(QStringLiteral("attachment")));

    // 2. Build a vault containing a traversal-named confidential attachment and verify 0600 export permissions
    const auto vaultPath = m_dir.filePath(QStringLiteral("sec006-007-exports.kdbx"));
    const QString traversalKey = QStringLiteral("../../.ssh/id_ed25519");
    const QByteArray secretKeyBytes = QByteArrayLiteral("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n");
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("SSH Bastion"));
        entry->setUsername(QStringLiteral("ops"));
        entry->setPassword(QStringLiteral("ExportSecret!42"));
        entry->setNotes(QStringLiteral("Confidential recovery note"));
        entry->attachments()->set(traversalKey, secretKeyBytes);
        entry->setGroup(db.rootGroup());

        QString err;
        QVERIFY2(db.saveAs(vaultPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    const auto exportedAttachmentPath = m_dir.filePath(QStringLiteral("exported-id_ed25519"));
    auto* saveAttBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentSave_%1").arg(traversalKey));
    QVERIFY(saveAttBtn);
    fileDialog()->setNextFileName(exportedAttachmentPath);
    saveAttBtn->click();
    QApplication::processEvents();

    QFile savedAtt(exportedAttachmentPath);
    QVERIFY(savedAtt.open(QIODevice::ReadOnly));
    QCOMPARE(savedAtt.readAll(), secretKeyBytes);
    savedAtt.close();

#ifdef Q_OS_UNIX
    const auto groupOtherMask = QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
                                | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther;
    QCOMPARE(int(QFileInfo(exportedAttachmentPath).permissions() & groupOtherMask), 0);
#endif

    // 3. SEC-007: Export to CSV and XML via Vault menu -> 0600 permissions enforced even over pre-existing 0644 files
    auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
    QVERIFY(vaultBtn && vaultBtn->menu());
    QAction* exportCsvAction = nullptr;
    QAction* exportXmlAction = nullptr;
    for (auto* menu : vaultBtn->menu()->findChildren<QMenu*>()) {
        for (auto* act : menu->actions()) {
            if (act->text().contains(QStringLiteral("CSV"))) {
                exportCsvAction = act;
            } else if (act->text().contains(QStringLiteral("XML"))) {
                exportXmlAction = act;
            }
        }
    }
    QVERIFY(exportCsvAction && exportXmlAction);

    const auto csvPath = m_dir.filePath(QStringLiteral("vault-export.csv"));
    const auto xmlPath = m_dir.filePath(QStringLiteral("vault-export.xml"));
    for (const auto& preExisting : {csvPath, xmlPath}) {
        QFile seed(preExisting);
        QVERIFY(seed.open(QIODevice::WriteOnly | QIODevice::Truncate));
        seed.write("old");
        seed.close();
        QFile::setPermissions(preExisting,
                              QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup
                                  | QFileDevice::ReadOther);
    }

    for (const auto& pair : {qMakePair(exportCsvAction, csvPath), qMakePair(exportXmlAction, xmlPath)}) {
        bool confirmedExport = false;
        handleNextMessageBox([&confirmedExport](QMessageBox* box) {
            for (auto* btn : box->buttons()) {
                if (box->buttonRole(btn) == QMessageBox::YesRole) {
                    confirmedExport = true;
                    btn->click();
                    return;
                }
            }
            QFAIL("Expected YesRole button in plaintext export confirmation");
        });
        fileDialog()->setNextFileName(pair.second);
        pair.first->trigger();
        QApplication::processEvents();
        QVERIFY(confirmedExport);

        QFile exported(pair.second);
        QVERIFY(exported.open(QIODevice::ReadOnly));
        const QByteArray payload = exported.readAll();
        QVERIFY(payload.contains("ExportSecret!42"));
        exported.close();
#ifdef Q_OS_UNIX
        QCOMPARE(int(QFileInfo(pair.second).permissions() & groupOtherMask), 0);
#endif
    }
}

void TestModernGui::testHtmlExportIsOwnerOnlyAndStopsOnFailure()
{
#ifdef Q_OS_UNIX
    const mode_t prevUmask = ::umask(0022);
    const auto restoreUmask = qScopeGuard([prevUmask] { ::umask(prevUmask); });
#endif
    const auto vaultPath = createDisposableVault(QStringLiteral("html-export.kdbx"));
    QVERIFY(!vaultPath.isEmpty());
    auto db = QSharedPointer<Database>::create();
    QString err;
    QVERIFY2(db->open(vaultPath, m_key, &err), qPrintable(err));

    const auto exportTo = [&](const QString& path, QString* failure) {
        QPointer<QDialog> dialog =
            ClassicBridge::exportDatabaseHtml(m_window.get(), db, [failure](const QString& e) { *failure = e; });
        QSignalSpy accepted(dialog.data(), &QDialog::accepted);
        fileDialog()->setNextFileName(path);
        dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
        const int acceptedCount = accepted.count();
        QApplication::processEvents();
        return acceptedCount;
    };

    // A new file and a file that others could already read must both end up owner-only
    const auto freshPath = m_dir.filePath(QStringLiteral("fresh-export.html"));
    const auto existingPath = m_dir.filePath(QStringLiteral("existing-export.html"));
    {
        QFile seed(existingPath);
        QVERIFY(seed.open(QIODevice::WriteOnly));
        seed.write("old");
        seed.close();
        QVERIFY(QFile::setPermissions(existingPath,
                                      QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup
                                          | QFileDevice::ReadOther));
    }
    for (const auto& path : {freshPath, existingPath}) {
        QString failure;
        QCOMPARE(exportTo(path, &failure), 1);
        QVERIFY2(failure.isEmpty(), qPrintable(failure));
        QFile exported(path);
        QVERIFY(exported.open(QIODevice::ReadOnly));
        QVERIFY(exported.readAll().contains("SuperSecret!99"));
#ifdef Q_OS_UNIX
        const auto groupOtherMask = QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
                                    | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther;
        QCOMPARE(int(QFileInfo(path).permissions() & groupOtherMask), 0);
#endif
    }

    // A failed export reports the error and does not finish as accepted
    QString failure;
    QCOMPARE(exportTo(m_dir.filePath(QStringLiteral("missing-dir/export.html")), &failure), 0);
    QVERIFY(!failure.isEmpty());
}

#ifdef KPXC_FEATURE_BROWSER
void TestModernGui::testPasskeyExportIsOwnerOnly()
{
#ifdef Q_OS_UNIX
    const mode_t prevUmask = ::umask(0022);
    const auto restoreUmask = qScopeGuard([prevUmask] { ::umask(prevUmask); });
#endif
    const auto exportDir = m_dir.filePath(QStringLiteral("passkey-export"));
    QVERIFY(QDir().mkpath(exportDir));

    Entry entry;
    entry.setTitle(QStringLiteral("Owner Only Passkey"));
    entry.attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("PASSKEY-PRIVATE-KEY"), true);

    bool confirmed = false;
    handleNextModalDialog([&](QDialog* dlg) {
        confirmed = true;
        fileDialog()->setNextDirectory(exportDir);
        dlg->accept();
    });
    PasskeyExporter exporter(m_window.get());
    exporter.showExportDialog({&entry});
    QVERIFY(confirmed);

    const auto exportedPath = QDir(exportDir).filePath(QStringLiteral("Owner Only Passkey.passkey"));
    QFile exported(exportedPath);
    QVERIFY(exported.open(QIODevice::ReadOnly));
    QVERIFY(exported.readAll().contains("PASSKEY-PRIVATE-KEY"));
#ifdef Q_OS_UNIX
    const auto groupOtherMask = QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
                                | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther;
    QCOMPARE(int(QFileInfo(exportedPath).permissions() & groupOtherMask), 0);
#endif
}
#endif

void TestModernGui::testDatabaseSwitchClosesVaultDialogs()
{
    const auto firstPath = createDisposableVault(QStringLiteral("switch-first.kdbx"));
    const auto secondPath = createDisposableVault(QStringLiteral("switch-second.kdbx"));
    QVERIFY(!firstPath.isEmpty() && !secondPath.isEmpty());
    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host);

    const auto openExportDialog = [&]() -> QPointer<QDialog> {
        auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
        for (auto* menu : vaultBtn->menu()->findChildren<QMenu*>()) {
            for (auto* act : menu->actions()) {
                if (act->text().contains(QStringLiteral("HTML"))) {
                    act->trigger();
                }
            }
        }
        return m_window->findChild<QDialog*>(QStringLiteral("classicHtmlExportDialog"));
    };

    // Opening another file
    m_window->openDatabase(firstPath, QStringLiteral("disposable"));
    QTRY_VERIFY(host->isDatabaseOpened());
    QWeakPointer<Database> firstDb(host->activeDatabase());
    auto exportDialog = openExportDialog();
    QVERIFY(exportDialog);
    QSignalSpy lockingSpy(m_window.get(), &ModernWindow::vaultLocking);
    m_window->openDatabase(secondPath, QStringLiteral("disposable"));
    QTRY_VERIFY(host->isDatabaseOpened());
    QCOMPARE(lockingSpy.count(), 1);
    QTRY_VERIFY(exportDialog.isNull());
    QTRY_VERIFY(firstDb.isNull());

    // Creating or importing a database
    QWeakPointer<Database> secondDb(host->activeDatabase());
    exportDialog = openExportDialog();
    QVERIFY(exportDialog);
    auto newDb = QSharedPointer<Database>::create();
    QVERIFY(newDb->setKey(m_key));
    QVERIFY(QMetaObject::invokeMethod(m_window.get(),
                                      "adoptNewDatabase",
                                      Qt::DirectConnection,
                                      Q_ARG(QSharedPointer<Database>, newDb),
                                      Q_ARG(bool, false)));
    QCOMPARE(host->activeDatabase(), newDb);
    QCOMPARE(lockingSpy.count(), 2);
    QTRY_VERIFY(exportDialog.isNull());
    QTRY_VERIFY(secondDb.isNull());
    newDb->markAsClean();
}

void TestModernGui::testReloadClosesStaleDatabaseDialogs()
{
    config()->set(Config::AutoReloadOnChange, true);
    const auto path = createDisposableVault(QStringLiteral("reload-stale-dialog.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* host = GuiFrontendHost::activeHost();
    QTRY_VERIFY(host->isDatabaseOpened());
    QWeakPointer<Database> initialDb(host->activeDatabase());

    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"))->trigger();
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>() != nullptr);

    {
        Database extDb;
        QString err;
        QVERIFY2(extDb.open(path, m_key, &err), qPrintable(err));
        extDb.metadata()->setName(QStringLiteral("Changed on disk"));
        QVERIFY2(extDb.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }
    QVERIFY(QMetaObject::invokeMethod(
        initialDb.toStrongRef().data(), "databaseFileChanged", Qt::DirectConnection, Q_ARG(bool, false)));

    // The dialog edited the replaced Database object, so it must not stay open and accept changes
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>() == nullptr);
    QTRY_VERIFY(initialDb.isNull());
    QCOMPARE(host->activeDatabase()->metadata()->name(), QStringLiteral("Changed on disk"));
}

void TestModernGui::testRemoteSyncStopsWhenVaultLocks()
{
    const auto remotePath = createDisposableVault(QStringLiteral("sync-lock-remote.kdbx"));
    const auto otherPath = createDisposableVault(QStringLiteral("sync-lock-other.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("sync-lock-local.kdbx"));
    const auto uploadedPath = m_dir.filePath(QStringLiteral("sync-lock-uploaded.kdbx"));
    {
        auto db = QSharedPointer<Database>::create();
        QVERIFY(db->setKey(m_key));
        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Cloud");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        QString err;
        QVERIFY2(db->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(localPath, *params, db);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    // The download blocks until the test has acted on the window from the nested event loop
    QSemaphore downloadGate;
    const auto resetRemoteHook = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
    });
    RemoteHandler::setRemoteProcessFunc([&downloadGate, remotePath, uploadedPath](QObject* parent) {
        downloadGate.tryAcquire(1, 5000);
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, remotePath, uploadedPath));
    });

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    auto* host = GuiFrontendHost::activeHost();
    QTRY_VERIFY(host->isDatabaseOpened());
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    QVERIFY(pages && syncButton);

    bool acted = false;
    bool switchRefused = false;
    QTimer::singleShot(50, m_window.get(), [&] {
        const auto syncingDb = host->activeDatabase();
        m_window->openDatabase(otherPath, QStringLiteral("disposable"));
        switchRefused = syncingDb && host->activeDatabase() == syncingDb;
        emit kpxcApp->lockRequested();
        acted = true;
        downloadGate.release();
    });
    triggerSyncPopoverAction(m_window.get());
    downloadGate.release();

    QVERIFY(acted);
    QVERIFY(switchRefused);
    QCOMPARE(pages->currentIndex(), 0);
    QVERIFY(!host->isDatabaseOpened());
    QVERIFY(!QFileInfo::exists(uploadedPath));

    // The lock must also leave the local file as it was
    Database localDb;
    QString err;
    QVERIFY2(localDb.open(localPath, m_key, &err), qPrintable(err));
    QVERIFY(localDb.rootGroup()->entriesRecursive().isEmpty());
}

void TestModernGui::testPrivacySettingsForNotesTotpAndSearch()
{
    const auto path = m_dir.filePath(QStringLiteral("privacy-settings.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Private"));
        entry->setNotes(QStringLiteral("Recovery code 1234"));
        entry->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
        entry->setGroup(db.rootGroup());
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }
    config()->set(Config::Security_HideNotes, true);
    config()->set(Config::Security_HideTotpPreviewPanel, true);
    config()->set(Config::Security_ClearSearch, true);
    config()->set(Config::Security_ClearSearchTimeout, 1);

    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_VERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewNotesValue")) != nullptr);

    auto* notes = m_window->findChild<QLabel*>(QStringLiteral("viewNotesValue"));
    auto* notesReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewNotesReveal"));
    QVERIFY(notesReveal);
    QVERIFY(!notes->text().contains(QStringLiteral("1234")));
    notesReveal->click();
    QCOMPARE(notes->text(), QStringLiteral("Recovery code 1234"));
    notesReveal->click();
    QVERIFY(!notes->text().contains(QStringLiteral("1234")));

    static const QRegularExpression digit(QStringLiteral("[0-9]"));
    auto* totp = m_window->findChild<QLabel*>(QStringLiteral("viewTotpCode"));
    auto* totpReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewTotpReveal"));
    QVERIFY(totp && totpReveal);
    QVERIFY(!totp->text().contains(digit));
    totpReveal->click();
    QVERIFY(totp->text().contains(digit));
    totpReveal->click();
    QVERIFY(!totp->text().contains(digit));

    // The search clears a set time after the field loses focus, and never while it is in use
    auto* search = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    auto* clearTimer = m_window->findChild<QTimer*>(QStringLiteral("clearSearchTimer"));
    QVERIFY(search && clearTimer);
    search->setFocus();
    search->setText(QStringLiteral("Private"));
    QVERIFY(!clearTimer->isActive());
    search->clearFocus();
    QVERIFY(clearTimer->isActive());
    QCOMPARE(clearTimer->interval(), 60000);
    search->setFocus();
    QVERIFY(!clearTimer->isActive());
    search->clearFocus();
    clearTimer->setInterval(1);
    QTRY_VERIFY(search->text().isEmpty());
}

void TestModernGui::testLockClosesAndScrubsAllOpenModalVaultDialogs()
{
    const auto vaultPath = m_dir.filePath(QStringLiteral("sec004-modal-lock.kdbx"));
    const auto mergeSrcPath = m_dir.filePath(QStringLiteral("sec004-merge-src.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Modal Lock Target"));
        entry->setUsername(QStringLiteral("alice"));
        entry->setPassword(QStringLiteral("OldHistorySecret!1"));
        entry->attachments()->set(QStringLiteral("recovery.txt"), QByteArrayLiteral("RECOVERY-SECRET-7788"));
        entry->setGroup(db.rootGroup());

        entry->beginUpdate();
        entry->setPassword(QStringLiteral("CurrentSecret!2"));
        entry->endUpdate();

        QString err;
        QVERIFY2(db.saveAs(vaultPath, Database::Atomic, {}, &err), qPrintable(err));
    }
    {
        Database mergeDb;
        QVERIFY(mergeDb.setKey(m_key));
        auto* extra = new Entry();
        extra->setUuid(QUuid::createUuid());
        extra->setTitle(QStringLiteral("Incoming Merge Entry"));
        extra->setPassword(QStringLiteral("MergeSecret!3"));
        extra->setGroup(mergeDb.rootGroup());

        QString err;
        QVERIFY2(mergeDb.saveAs(mergeSrcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(pages && host);

    // 1. ExportDialog (HTML export opened via ExportDialog::open()) closes and drops QSharedPointer<const Database> on
    // lock
    {
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);
        QWeakPointer<Database> weakDb(host->activeDatabase());
        QVERIFY(!weakDb.isNull());

        auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
        QVERIFY(vaultBtn && vaultBtn->menu());
        QAction* exportHtmlAction = nullptr;
        for (auto* menu : vaultBtn->menu()->findChildren<QMenu*>()) {
            for (auto* act : menu->actions()) {
                if (act->text().contains(QStringLiteral("HTML"))) {
                    exportHtmlAction = act;
                    break;
                }
            }
        }
        QVERIFY(exportHtmlAction);
        exportHtmlAction->trigger();

        QTRY_VERIFY(m_window->findChild<QDialog*>(QStringLiteral("classicHtmlExportDialog")) != nullptr);
        QPointer<QDialog> htmlExportDlg = m_window->findChild<QDialog*>(QStringLiteral("classicHtmlExportDialog"));
        QVERIFY(htmlExportDlg && htmlExportDlg->isVisible());

        emit kpxcApp->lockRequested();
        QApplication::processEvents();

        QTRY_COMPARE(pages->currentIndex(), 0);
        QTRY_VERIFY(htmlExportDlg.isNull());
        QTRY_VERIFY(weakDb.isNull());
    }

    // 2. attachmentPreviewDialog (nested exec()) scrubs attachmentPreviewText and closes immediately on lock
    {
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);

        auto* previewBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_recovery.txt"));
        QVERIFY(previewBtn && previewBtn->isEnabled());

        bool sawPreviewBeforeLock = false;
        QString scrubbedTextSnapshot = QStringLiteral("UNSET");
        handleModalDialogByName(QStringLiteral("attachmentPreviewDialog"), [&](QDialog* dlg) {
            auto* previewText = dlg->findChild<QPlainTextEdit*>(QStringLiteral("attachmentPreviewText"));
            QVERIFY(previewText);
            QCOMPARE(previewText->toPlainText(), QStringLiteral("RECOVERY-SECRET-7788"));
            sawPreviewBeforeLock = true;
            emit kpxcApp->lockRequested();
            scrubbedTextSnapshot = previewText->toPlainText();
        });
        previewBtn->click();
        QApplication::processEvents();

        QVERIFY(sawPreviewBeforeLock);
        QVERIFY(scrubbedTextSnapshot.isEmpty());
        QCOMPARE(pages->currentIndex(), 0);
        QVERIFY(QApplication::activeModalWidget() == nullptr);
    }

    // 3. historySnapshotDialog with revealed secret scrubs labels and closes without restoring on lock
    {
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);

        auto* viewHistBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewHistoryView_0"));
        QVERIFY(viewHistBtn);

        bool sawRevealedHistory = false;
        QString postLockLabelText = QStringLiteral("UNSET");
        handleModalDialogByName(QStringLiteral("historySnapshotDialog"), [&](QDialog* dlg) {
            auto* pwLabel = dlg->findChild<QLabel*>(QStringLiteral("historyField_Password"));
            auto* revealBtn = dlg->findChild<QPushButton*>(QStringLiteral("historyReveal_Password"));
            QVERIFY(pwLabel && revealBtn);
            revealBtn->click();
            QCOMPARE(pwLabel->text(), QStringLiteral("OldHistorySecret!1"));
            sawRevealedHistory = true;
            emit kpxcApp->lockRequested();
            postLockLabelText = pwLabel->text();
        });
        viewHistBtn->click();
        QApplication::processEvents();

        QVERIFY(sawRevealedHistory);
        QVERIFY(postLockLabelText.isEmpty());
        QCOMPARE(pages->currentIndex(), 0);
        QVERIFY(QApplication::activeModalWidget() == nullptr);
    }

    // 4. Nested modal stack (TemplateManagerDialog -> TemplateEditorDialog) unwinds innermost-first cleanly on lock
    {
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);

        auto* newTmplBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
        QVERIFY(newTmplBtn && newTmplBtn->menu());
        QMetaObject::invokeMethod(newTmplBtn->menu(), "aboutToShow", Qt::DirectConnection);
        auto* manageAct = newTmplBtn->menu()->findChild<QAction*>(QStringLiteral("actionManageTemplates"));
        QVERIFY(manageAct);

        bool lockedInsideNestedEditor = false;
        handleModalDialogByName(QStringLiteral("templateManagerDialog"), [&](QDialog* mgr) {
            auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"));
            auto* editBtn = mgr->findChild<QPushButton*>(QStringLiteral("templateManagerEditButton"));
            QVERIFY(list && editBtn && list->count() > 0);
            list->setCurrentRow(0);

            handleModalDialogByName(QStringLiteral("templateEditorDialog"), [&](QDialog* ed) {
                QVERIFY(ed->isVisible());
                lockedInsideNestedEditor = true;
                emit kpxcApp->lockRequested();
            });
            editBtn->click();
        });
        manageAct->trigger();
        QApplication::processEvents();

        QVERIFY(lockedInsideNestedEditor);
        QCOMPARE(pages->currentIndex(), 0);
        QVERIFY(QApplication::activeModalWidget() == nullptr);
    }

    // 5. MergeDialog (nested exec() holding source & target QSharedPointer<Database>) closes and releases DB on lock
    {
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);
        QWeakPointer<Database> weakDb(host->activeDatabase());
        QVERIFY(!weakDb.isNull());

        auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
        auto* importMenu = m_window->findChild<QMenu*>(QStringLiteral("importMenu"));
        QVERIFY(syncMenu && importMenu);
        QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
        QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) == nullptr);
        auto* mergeAct = importMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase"));
        QVERIFY(mergeAct && mergeAct->isEnabled());

        bool sawMergeDialog = false;
        QPointer<QDialog> mergeGuard;
        handleNextModalDialog([&](QDialog* dlg) {
            QVERIFY(qobject_cast<MergeDialog*>(dlg) != nullptr);
            mergeGuard = dlg;
            sawMergeDialog = true;
            emit kpxcApp->lockRequested();
        });
        fileDialog()->setNextFileName(mergeSrcPath);
        mergeAct->trigger();
        QApplication::processEvents();

        QVERIFY(sawMergeDialog);
        QCOMPARE(pages->currentIndex(), 0);
        QTRY_VERIFY(mergeGuard.isNull());
        QTRY_VERIFY(weakDb.isNull());
        QVERIFY(QApplication::activeModalWidget() == nullptr);
    }
}

void TestModernGui::testTier2PlainTextEscapingAndAutoTypeLockPurge()
{
    const auto origAutoReload = config()->get(Config::AutoReloadOnChange);
    const auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::AutoReloadOnChange, origAutoReload);
        AutoTypeQuickDialog::clearRecentState();
    });

    const QString htmlEntryTitle = QStringLiteral("<b style=\"color:red\"><img src=\"x\">CloneMe</b>");
    const QString vaultPath = m_dir.filePath(QStringLiteral("sec005-<img src=x><b style=color:red>ext.kdbx"));
    {
        Database db;
        QString err;
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setGroup(db.rootGroup());
        entry->setTitle(htmlEntryTitle);
        entry->setUsername(QStringLiteral("sec005-user"));
        entry->setPassword(QStringLiteral("Sec005Secret!9"));
        entry->setUrl(QStringLiteral("https://sec005.example"));
        QVERIFY(db.setKey(m_key));
        QVERIFY2(db.saveAs(vaultPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host && host->isDatabaseOpened());

    // 1. SEC-005 (#8): cloneEntryInteractive subtitle enforces Qt::PlainText on entry titles with HTML tags
    {
        auto* moreBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton"));
        QVERIFY(moreBtn && moreBtn->menu());
        auto* cloneOptAct = moreBtn->menu()->findChild<QAction*>(QStringLiteral("actionCloneWithOptions"));
        QVERIFY(cloneOptAct && cloneOptAct->isEnabled());

        bool sawCloneDialog = false;
        handleModalDialogByName(QStringLiteral("cloneEntryDialog"), [&](QDialog* dlg) {
            auto* subtitle = dlg->findChild<QLabel*>(QStringLiteral("cloneDialogSubtitle"));
            QVERIFY(subtitle);
            QCOMPARE(subtitle->textFormat(), Qt::PlainText);
            QVERIFY(subtitle->text().contains(htmlEntryTitle));
            sawCloneDialog = true;
            dlg->reject();
        });
        cloneOptAct->trigger();
        QApplication::processEvents();
        QVERIFY(sawCloneDialog);
    }

    // 2. SEC-005 (#8): IconPickerDialog title, selection, and status labels enforce Qt::PlainText
    {
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* iconBtn = editor->findChild<QPushButton*>(QStringLiteral("editorIconButton"));
        auto* cancelBtn = editor->findChild<QPushButton*>(QStringLiteral("editorCancel"));
        QVERIFY(iconBtn && cancelBtn);

        bool sawPicker = false;
        handleModalDialogByName(QStringLiteral("iconPickerDialog"), [&](QDialog* dlg) {
            auto* picker = qobject_cast<IconPickerDialog*>(dlg);
            auto* selLabel = dlg->findChild<QLabel*>(QStringLiteral("iconPickerSelection"));
            auto* statusLabel = dlg->findChild<QLabel*>(QStringLiteral("iconPickerStatus"));
            QVERIFY(picker && selLabel && statusLabel);
            QCOMPARE(selLabel->textFormat(), Qt::PlainText);
            QCOMPARE(statusLabel->textFormat(), Qt::PlainText);
            for (const auto* lbl : dlg->findChildren<QLabel*>()) {
                if (!lbl->text().isEmpty()) {
                    QCOMPARE(lbl->textFormat(), Qt::PlainText);
                }
            }

            QString importErr;
            QVERIFY(!picker->importCustomIconFromFile(m_dir.filePath(QStringLiteral("<b>missing.png")), &importErr));
            QVERIFY(statusLabel->isVisible());
            QCOMPARE(statusLabel->textFormat(), Qt::PlainText);
            sawPicker = true;
            dlg->reject();
        });
        iconBtn->click();
        QApplication::processEvents();
        QVERIFY(sawPicker);
        cancelBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    }

    // 3. SEC-005 (#8): handleDatabaseFileChanged HTML-escapes vault filename in both RichText MessageBox prompts
    {
        config()->set(Config::AutoReloadOnChange, false);
        auto activeDb = host->activeDatabase();
        QVERIFY(activeDb);

        bool sawNonDirtyPrompt = false;
        QString nonDirtyPromptText;
        handleNextMessageBox([&](QMessageBox* box) {
            sawNonDirtyPrompt = true;
            nonDirtyPromptText = box->text();
            for (auto* btn : box->buttons()) {
                if (box->buttonRole(btn) == QMessageBox::NoRole) {
                    btn->click();
                    return;
                }
            }
            box->reject();
        });
        QVERIFY(QMetaObject::invokeMethod(
            activeDb.data(), "databaseFileChanged", Qt::DirectConnection, Q_ARG(bool, false)));
        QVERIFY(sawNonDirtyPrompt);
        QVERIFY(nonDirtyPromptText.contains(QStringLiteral("&lt;img src=x&gt;&lt;b style=color:red&gt;ext.kdbx")));
        QVERIFY(!nonDirtyPromptText.contains(QStringLiteral("<img src=x>")));

        bool sawDirtySavePrompt = false;
        QString dirtySavePromptText;
        handleNextMessageBox([&](QMessageBox* box) {
            sawDirtySavePrompt = true;
            dirtySavePromptText = box->text();
            for (auto* btn : box->buttons()) {
                if (box->buttonRole(btn) == QMessageBox::RejectRole) {
                    btn->click();
                    return;
                }
            }
            box->reject();
        });
        QVERIFY(
            QMetaObject::invokeMethod(activeDb.data(), "databaseFileChanged", Qt::DirectConnection, Q_ARG(bool, true)));
        QVERIFY(sawDirtySavePrompt);
        QVERIFY(dirtySavePromptText.contains(QStringLiteral("&lt;img src=x&gt;&lt;b style=color:red&gt;ext.kdbx")));
        QVERIFY(!dirtySavePromptText.contains(QStringLiteral("<img src=x>")));
    }

    // 3b. SEC-005 (#8): delete/recycle confirmations interpolating vault-controlled entry titles use Qt::PlainText,
    //     and ModernTheme::plainToolTip() neutralizes markup in vault/file-derived tooltips.
    {
        const auto origNoConfirm = config()->get(Config::Security_NoConfirmMoveEntryToRecycleBin);
        config()->set(Config::Security_NoConfirmMoveEntryToRecycleBin, false);
        const auto restoreNoConfirm =
            qScopeGuard([&] { config()->set(Config::Security_NoConfirmMoveEntryToRecycleBin, origNoConfirm); });

        auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
        QVERIFY(entries);
        QTRY_COMPARE(entries->count(), 1);
        entries->setCurrentRow(0);

        auto* moreBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton"));
        QVERIFY(moreBtn && moreBtn->menu());
        QAction* deleteAct = nullptr;
        for (auto* act : moreBtn->menu()->actions()) {
            if (act->text() == QStringLiteral("Move to Recycle Bin")
                || act->text() == QStringLiteral("Delete permanently…")) {
                deleteAct = act;
            }
        }
        QVERIFY(deleteAct);

        bool sawDeletePrompt = false;
        handleNextMessageBox([&](QMessageBox* box) {
            sawDeletePrompt = true;
            QCOMPARE(box->textFormat(), Qt::PlainText);
            QVERIFY2(box->text().contains(htmlEntryTitle), qPrintable(box->text()));
            box->reject();
        });
        deleteAct->trigger();
        QTRY_VERIFY(sawDeletePrompt);
        QApplication::processEvents();
        QCOMPARE(entries->count(), 1);

        QCOMPARE(ModernTheme::plainToolTip(QStringLiteral("/plain/path.kdbx")), QStringLiteral("/plain/path.kdbx"));
        const auto safeTip = ModernTheme::plainToolTip(QStringLiteral("<b>x</b><img src=\"y\">\nline2"));
        QVERIFY(!safeTip.contains(QStringLiteral("<img")));
        QVERIFY(safeTip.contains(QStringLiteral("&lt;img")));
        QVERIFY(safeTip.contains(QStringLiteral("<br")));
    }

    // 4. SEC-008 (#11) & SEC-009 (#15): AutoTypeQuickDialog enforces Qt::PlainText + escaped tooltip,
    //    closes & drops QSharedPointer<Database> on lock, and never repopulates s_recentState via hideEvent()
    {
        AutoTypeQuickDialog::clearRecentState();
        const QString spoofWindowTitle = QStringLiteral("<b style=\"color:red\"><img src=\"x\">SpoofBank</b>");

        QWeakPointer<Database> weakDb;
        QPointer<AutoTypeQuickDialog> dlgGuard;
        {
            auto activeDb = host->activeDatabase();
            QVERIFY(activeDb);
            weakDb = activeDb;
            auto* entry = activeDb->rootGroup()->entries().value(0, nullptr);
            QVERIFY(entry);

            QList<QPair<Entry*, QString>> matches{{entry, entry->defaultAutoTypeSequence()}};
            auto* rawDialog = host->createAutoTypeDialog(
                matches, {activeDb}, {}, spoofWindowTitle, QString(), [](const QPair<Entry*, QString>&, bool) {});
            auto* dlg = qobject_cast<AutoTypeQuickDialog*>(rawDialog);
            QVERIFY(dlg);
            dlgGuard = dlg;

            auto* contextLabel = dlg->findChild<QLabel*>(QStringLiteral("autoTypeWindowContextLabel"));
            auto* searchInput = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
            QVERIFY(contextLabel && searchInput);
            QCOMPARE(contextLabel->textFormat(), Qt::PlainText);
            QVERIFY(contextLabel->toolTip().contains(QStringLiteral("&lt;b")));
            QVERIFY(!contextLabel->toolTip().contains(QStringLiteral("<img")));
            for (const auto* lbl : dlg->findChildren<QLabel*>()) {
                QCOMPARE(lbl->textFormat(), Qt::PlainText);
            }

            dlg->show();
            QApplication::processEvents();
            QVERIFY(dlg->isVisible());
            searchInput->setText(QStringLiteral("TopSecretSearchQuery"));
            QApplication::processEvents();
        }

        // Trigger lock while AutoTypeQuickDialog is still open on screen
        emit kpxcApp->lockRequested();
        QApplication::processEvents();

        QCOMPARE(pages->currentIndex(), 0);
        QTRY_VERIFY(dlgGuard.isNull());
        QTRY_VERIFY(weakDb.isNull());

        // Re-unlock within recent-state TTL and confirm "TopSecretSearchQuery" was NOT saved on lock
        m_window->openDatabase(vaultPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);
        auto reopenedDb = host->activeDatabase();
        QVERIFY(reopenedDb);
        auto* reopenedEntry = reopenedDb->rootGroup()->entries().value(0, nullptr);
        QVERIFY(reopenedEntry);

        QList<QPair<Entry*, QString>> reopenedMatches{{reopenedEntry, reopenedEntry->defaultAutoTypeSequence()}};
        auto* freshRaw = host->createAutoTypeDialog(
            reopenedMatches, {reopenedDb}, {}, spoofWindowTitle, QString(), [](const QPair<Entry*, QString>&, bool) {});
        QPointer<AutoTypeQuickDialog> freshDlg(qobject_cast<AutoTypeQuickDialog*>(freshRaw));
        QVERIFY(freshDlg);
        auto* freshSearch = freshDlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(freshSearch);
        QVERIFY2(freshSearch->text().isEmpty(), qPrintable(freshSearch->text()));
        freshDlg->close();
        QTRY_VERIFY(freshDlg.isNull());
    }
}

void TestModernGui::testAutoTypeLockedQuickUnlockDialog()
{
    const bool prevQuitOnLastWindowClosed = QApplication::quitOnLastWindowClosed();
    QApplication::setQuitOnLastWindowClosed(false);
    const auto restoreQuitBehavior = qScopeGuard(
        [prevQuitOnLastWindowClosed] { QApplication::setQuitOnLastWindowClosed(prevQuitOnLastWindowClosed); });

    if (autoType()->isAvailable()) {
        const auto path = createDisposableVault(QStringLiteral("locked-quick-unlock.kdbx"));
        QVERIFY(!path.isEmpty());
        m_window->openDatabase(path);

        auto* pages = m_window->findChild<QStackedWidget*>();
        auto* statusLabel = m_window->findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
        QVERIFY(pages && statusLabel);
        QCOMPARE(pages->currentIndex(), 0);

        auto findQuickUnlock = []() -> QuickUnlockDialog* {
            for (auto* top : QApplication::topLevelWidgets()) {
                if (auto* dlg = qobject_cast<QuickUnlockDialog*>(top); dlg && dlg->isVisible()) {
                    return dlg;
                }
            }
            return nullptr;
        };
        auto findAutoTypeDialog = []() -> AutoTypeQuickDialog* {
            for (auto* top : QApplication::topLevelWidgets()) {
                if (auto* dlg = qobject_cast<AutoTypeQuickDialog*>(top); dlg && dlg->isVisible()) {
                    return dlg;
                }
            }
            return nullptr;
        };

        // 1. Triggering global Auto-Type while hidden opens QuickUnlockDialog without raising main window
        m_window->hide();
        QTRY_VERIFY(!m_window->isVisible());

        emit autoType() -> globalAutoTypeTriggered(QStringLiteral("Example"));
        QPointer<QuickUnlockDialog> quickDlg;
        QTRY_VERIFY([&] {
            quickDlg = findQuickUnlock();
            return quickDlg != nullptr;
        }());
        QVERIFY(!m_window->isVisible());
        QVERIFY(quickDlg->windowFlags().testFlag(Qt::WindowStaysOnTopHint));

        auto* dbLbl = quickDlg->findChild<QLabel*>(QStringLiteral("quickUnlockDbLabel"));
        auto* pwInput = quickDlg->findChild<QLineEdit*>(QStringLiteral("quickUnlockPasswordInput"));
        auto* statusLbl = quickDlg->findChild<QLabel*>(QStringLiteral("quickUnlockStatusLabel"));
        QVERIFY(dbLbl && pwInput && statusLbl);
        QVERIFY(dbLbl->text().contains(QStringLiteral("locked-quick-unlock.kdbx")));
        QCOMPARE(pwInput->echoMode(), QLineEdit::Password);

        // Password show/hide toggle switches EchoMode cleanly
        QAction* eyeAction = nullptr;
        for (auto* act : pwInput->actions()) {
            if (act->isCheckable()) {
                eyeAction = act;
                break;
            }
        }
        QVERIFY(eyeAction);
        eyeAction->trigger();
        QCOMPARE(pwInput->echoMode(), QLineEdit::Normal);
        eyeAction->trigger();
        QCOMPARE(pwInput->echoMode(), QLineEdit::Password);

        // 2. Wrong password stays in QuickUnlockDialog with error feedback
        pwInput->setText(QStringLiteral("wrong"));
        QTest::keyClick(pwInput, Qt::Key_Return);
        QTRY_VERIFY(statusLbl->isVisible());
        QCOMPARE(statusLbl->property("role").toString(), QStringLiteral("errorText"));
        QVERIFY(pwInput->isEnabled());
        QCOMPARE(findQuickUnlock(), quickDlg.data());
        QCOMPARE(pages->currentIndex(), 0);
        QVERIFY(!m_window->isVisible());

        // 3. Escape closes QuickUnlockDialog and cancels pending Auto-Type
        QTest::keyClick(pwInput, Qt::Key_Escape);
        QTRY_VERIFY(findQuickUnlock() == nullptr);
        QTRY_VERIFY(!quickDlg);
        m_window->openDatabase(path, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);
        QTest::qWait(50);
        QVERIFY(findAutoTypeDialog() == nullptr);
        lockWindow();
        QTRY_COMPARE(pages->currentIndex(), 0);

        // 4. Options expand + Open App hands back to main window while preserving pending Auto-Type
        m_window->hide();
        QTRY_VERIFY(!m_window->isVisible());
        emit autoType() -> globalAutoTypeTriggered(QStringLiteral("Example"));
        QTRY_VERIFY([&] {
            quickDlg = findQuickUnlock();
            return quickDlg != nullptr;
        }());
        auto* optionsBtn = quickDlg->findChild<QPushButton*>(QStringLiteral("quickUnlockOptionsToggle"));
        auto* advContainer = quickDlg->findChild<QWidget*>(QStringLiteral("quickUnlockAdvancedContainer"));
        auto* openAppBtn = quickDlg->findChild<QPushButton*>(QStringLiteral("quickUnlockOpenAppButton"));
        QVERIFY(optionsBtn && advContainer && openAppBtn);
        QVERIFY(!advContainer->isVisible());
        optionsBtn->click();
        QTRY_VERIFY(advContainer->isVisible());
        openAppBtn->click();
        QTRY_VERIFY(findQuickUnlock() == nullptr);
        QTRY_VERIFY(m_window->isVisible());
        QVERIFY(statusLabel->text().contains(QStringLiteral("Auto-Type")));

        QLineEdit* mainPwEdit = nullptr;
        for (auto* edit : m_window->findChildren<QLineEdit*>()) {
            if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
                mainPwEdit = edit;
                break;
            }
        }
        QVERIFY(mainPwEdit);
        mainPwEdit->setText(QStringLiteral("disposable"));
        QTest::keyClick(mainPwEdit, Qt::Key_Return);
        QTRY_COMPARE(pages->currentIndex(), 1);
        QPointer<AutoTypeQuickDialog> handoffDlg;
        QTRY_VERIFY([&] {
            handoffDlg = findAutoTypeDialog();
            return handoffDlg != nullptr;
        }());
        handoffDlg->reject();
        QApplication::processEvents();
        lockWindow();
        QTRY_COMPARE(pages->currentIndex(), 0);

        // 5. Happy path unlock via QuickUnlockDialog keeps main window hidden & honors Security_RelockAutoType
        config()->set(Config::Security_RelockAutoType, true);
        const auto restoreRelock = qScopeGuard([] { config()->set(Config::Security_RelockAutoType, false); });

        m_window->hide();
        QTRY_VERIFY(!m_window->isVisible());
        emit autoType() -> globalAutoTypeTriggered(QStringLiteral("Example"));
        QTRY_VERIFY([&] {
            quickDlg = findQuickUnlock();
            return quickDlg != nullptr;
        }());
        pwInput = quickDlg->findChild<QLineEdit*>(QStringLiteral("quickUnlockPasswordInput"));
        QVERIFY(pwInput);
        pwInput->setText(QStringLiteral("disposable"));
        QTest::keyClick(pwInput, Qt::Key_Return);
        QTRY_VERIFY(findQuickUnlock() == nullptr);
        QTRY_COMPARE(pages->currentIndex(), 1);
        QVERIFY(!m_window->isVisible());

        QPointer<AutoTypeQuickDialog> selectDlg;
        QTRY_VERIFY([&] {
            selectDlg = findAutoTypeDialog();
            return selectDlg != nullptr;
        }());
        auto* dlgSearch = selectDlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(dlgSearch);
        QCOMPARE(dlgSearch->text(), QStringLiteral("Example"));

        selectDlg->reject();
        QTRY_COMPARE(pages->currentIndex(), 0);

        // 6. No-database fallback raises main window with guidance status
        m_window.reset();
        QApplication::processEvents();
        ModernWindow emptyWindow(true);
        emptyWindow.resize(900, 620);
        emptyWindow.hide();
        QTRY_VERIFY(!emptyWindow.isVisible());
        emit autoType() -> globalAutoTypeTriggered({});
        QTRY_VERIFY(emptyWindow.isVisible());
        auto* emptyStatus = emptyWindow.findChild<QLabel*>(QStringLiteral("unlockStatusLabel"));
        QVERIFY(emptyStatus && emptyStatus->text().contains(QStringLiteral("Auto-Type")));
    }

#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS) && !defined(Q_OS_HAIKU)
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken({}), QByteArray());
    QCOMPARE(
        GlobalShortcutsPortal::sanitizeActivationToken({{QStringLiteral("activation_token"), QStringLiteral("   ")}}),
        QByteArray());
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken(
                 {{QStringLiteral("activation_token"), QStringLiteral("  tok-abc_123  ")}}),
             QByteArray("tok-abc_123"));
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken(
                 {{QStringLiteral("activation_token"), QStringLiteral("bad\ntok")}}),
             QByteArray());
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken({{QStringLiteral("activation_token"),
                                                              QStringLiteral("bad\x1f"
                                                                             "tok")}}),
             QByteArray());
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken({{QStringLiteral("activation_token"),
                                                              QStringLiteral("bad\x7f"
                                                                             "tok")}}),
             QByteArray());
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken(
                 {{QStringLiteral("activation_token"), QString(1025, QLatin1Char('x'))}}),
             QByteArray());
    QCOMPARE(GlobalShortcutsPortal::sanitizeActivationToken(
                 {{QStringLiteral("activation_token"), QString(1024, QLatin1Char('x'))}}),
             QByteArray(1024, 'x'));

    // A portal that refuses the app must not be reported as missing
    const QString reason = QStringLiteral("An app id is required");
    const QString appId = QStringLiteral("io.github.wmdanor.KeePassWM");
    QVERIFY(GlobalShortcutsPortal::unavailableMessage(false, reason, appId).contains(QStringLiteral("not available")));
    const QString refused = GlobalShortcutsPortal::unavailableMessage(true, reason, appId);
    QVERIFY(refused.contains(reason));
    QVERIFY(refused.contains(QStringLiteral("io.github.wmdanor.KeePassWM.desktop")));
    QVERIFY(!refused.contains(QStringLiteral("not available")));
    // The message box shows rich text, so text from the portal must be escaped
    QVERIFY(!GlobalShortcutsPortal::unavailableMessage(true, QStringLiteral("<b>x</b>"), appId)
                 .contains(QStringLiteral("<b>")));
#endif
}

void TestModernGui::testCustomFieldsAndRecentListsDelegateLayout()
{
    // 1. Stylesheet guard: neither Light nor Dark theme emits ::item QSS for delegate-owned lists
    {
        QPalette lightPal = m_window->palette();
        lightPal.setColor(QPalette::Window, QColor(QStringLiteral("#f5f6f8")));
        lightPal.setColor(QPalette::Base, Qt::white);
        lightPal.setColor(QPalette::Text, QColor(QStringLiteral("#1f2328")));
        const auto lightColors = ModernTheme::colors(lightPal);
        QVERIFY(!lightColors.dark);

        QPalette darkPal = lightPal;
        darkPal.setColor(QPalette::Window, QColor(QStringLiteral("#232629")));
        darkPal.setColor(QPalette::Base, QColor(QStringLiteral("#1b1e20")));
        darkPal.setColor(QPalette::Text, QColor(QStringLiteral("#eff0f1")));
        const auto darkColors = ModernTheme::colors(darkPal);
        QVERIFY(darkColors.dark);

        for (const auto& colors : {lightColors, darkColors}) {
            const QString css = ModernTheme::buildStylesheet(colors);
            QVERIFY(!css.contains(QStringLiteral("customFieldsList::item")));
            QVERIFY(!css.contains(QStringLiteral("recentDatabasesList::item")));
            QVERIFY(css.contains(QStringLiteral("QFrame#customFieldsListFrame")));
            QVERIFY(css.contains(QStringLiteral("QFrame#recentDatabasesFrame")));
        }
    }

    config()->set(Config::RememberLastDatabases, true);

    const QString recentOtherPath = createDisposableVault(QStringLiteral("recent-list-layout.kdbx"));
    QVERIFY(!recentOtherPath.isEmpty());

    const QString customFieldsPath = m_dir.filePath(QStringLiteral("custom-fields-layout.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Custom Fields Entry"));
        entry->setUsername(QStringLiteral("alex"));
        entry->setPassword(QStringLiteral("CustomSecret!1"));
        entry->attributes()->set(QStringLiteral("73b86_Mother's maiden name"), QStringLiteral("Smith"), false);
        entry->attributes()->set(QStringLiteral("Additional Details_PIN"), QStringLiteral("1234"), true);
        entry->attributes()->set(
            QStringLiteral("Contact Information_internal_email"), QStringLiteral("internal@example.com"), false);
        entry->attributes()->set(QStringLiteral("c8e4d_cardholder name"), QStringLiteral("Alex Demo"), false);
        entry->attributes()->set(QStringLiteral("c8e4d_expiry date"), QStringLiteral("09/28"), false);
        entry->attributes()->set(QStringLiteral("c8e4d_number"), QStringLiteral("45391284"), false);
        entry->attributes()->set(QStringLiteral("c8e4d_verification number"), QStringLiteral("742"), true);
        entry->setGroup(db.rootGroup());
        QString error;
        QVERIFY2(db.saveAs(customFieldsPath, Database::Atomic, {}, &error), qPrintable(error));
    }

    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);

    m_window->openDatabase(recentOtherPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);

    m_window->openDatabase(customFieldsPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    QApplication::processEvents();

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* customFields = editor->findChild<CustomFieldsEditor*>(QStringLiteral("editorCustomFields"));
    auto* listFrame = editor->findChild<QFrame*>(QStringLiteral("customFieldsListFrame"));
    auto* list = editor->findChild<QListWidget*>(QStringLiteral("customFieldsList"));
    QVERIFY(customFields && listFrame && list);

    if (auto* scroll = editor->findChild<QScrollArea*>()) {
        scroll->ensureWidgetVisible(listFrame);
        QApplication::processEvents();
    }

    // 2. Custom fields list uses clean NoFrame wrapper, custom delegate, uniform sizing, mouse tracking, and tooltips
    QCOMPARE(list->parentWidget(), listFrame);
    QCOMPARE(list->frameShape(), QFrame::NoFrame);
    QVERIFY(list->viewport() && !list->viewport()->autoFillBackground());
    QVERIFY(list->uniformItemSizes());
    QVERIFY(list->spacing() >= 2);
    QCOMPARE(list->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
    QCOMPARE(list->textElideMode(), Qt::ElideRight);
    QVERIFY(list->hasMouseTracking());
    QVERIFY(list->viewport()->hasMouseTracking());
    QVERIFY(list->itemDelegate() != nullptr);
    QVERIFY(typeid(*list->itemDelegate()) != typeid(QStyledItemDelegate));
    QCOMPARE(list->count(), 7);

    const int minCustomRowHeight = std::max(30, list->fontMetrics().height() + 10);
    for (int i = 0; i < list->count(); ++i) {
        auto* item = list->item(i);
        QVERIFY(item);
        QCOMPARE(item->toolTip(), item->text());
        const QRect rect = list->visualItemRect(item);
        QVERIFY(rect.height() >= minCustomRowHeight);
        if (i + 1 < list->count()) {
            const QRect nextRect = list->visualItemRect(list->item(i + 1));
            QVERIFY2(rect.bottom() < nextRect.top(),
                     qPrintable(QStringLiteral("Overlap between custom field row %1 (%2) and row %3 (%4)")
                                    .arg(i)
                                    .arg(rect.bottom())
                                    .arg(i + 1)
                                    .arg(nextRect.top())));
        }
    }

    list->setCurrentRow(0);
    QApplication::processEvents();
    QTest::mouseMove(list->viewport(), list->visualItemRect(list->item(1)).center());
    QApplication::processEvents();
    QVERIFY(list->visualItemRect(list->item(0)).bottom() < list->visualItemRect(list->item(1)).top());

    // Renaming updates both list item text and hover tooltip
    auto* formStack = customFields->findChild<QStackedWidget*>();
    QVERIFY(formStack && formStack->currentWidget());
    QLineEdit* nameEdit = nullptr;
    for (auto* candidate : formStack->currentWidget()->findChildren<QLineEdit*>()) {
        if (candidate->echoMode() == QLineEdit::Normal) {
            nameEdit = candidate;
            break;
        }
    }
    QVERIFY(nameEdit);
    nameEdit->setFocus();
    nameEdit->selectAll();
    QTest::keyClicks(nameEdit, QStringLiteral("Renamed Custom Field Tooltip"));
    QApplication::processEvents();
    QCOMPARE(list->item(0)->text(), QStringLiteral("Renamed Custom Field Tooltip"));
    QCOMPARE(list->item(0)->toolTip(), QStringLiteral("Renamed Custom Field Tooltip"));

    // 3. Recent Databases list on unlock page shares the same non-overlapping delegate & frame structure
    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);

    auto* recentFrame = m_window->findChild<QFrame*>(QStringLiteral("recentDatabasesFrame"));
    auto* recentList = m_window->findChild<QListWidget*>(QStringLiteral("recentDatabasesList"));
    QVERIFY(recentFrame && recentList);
    QCOMPARE(recentList->parentWidget(), recentFrame);
    QCOMPARE(recentList->frameShape(), QFrame::NoFrame);
    QVERIFY(recentList->viewport() && !recentList->viewport()->autoFillBackground());
    QVERIFY(recentList->uniformItemSizes());
    QVERIFY(recentList->spacing() >= 2);
    QCOMPARE(recentList->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
    QVERIFY(recentList->hasMouseTracking());
    QVERIFY(recentList->viewport()->hasMouseTracking());
    QVERIFY(recentList->itemDelegate() != nullptr);
    QVERIFY(typeid(*recentList->itemDelegate()) != typeid(QStyledItemDelegate));
    QCOMPARE(recentList->count(), 2);

    recentList->setCurrentRow(0);
    QApplication::processEvents();
    QTest::mouseMove(recentList->viewport(), recentList->visualItemRect(recentList->item(1)).center());
    QApplication::processEvents();

    const QRect r0 = recentList->visualItemRect(recentList->item(0));
    const QRect r1 = recentList->visualItemRect(recentList->item(1));
    QVERIFY(r0.height() >= 44);
    QVERIFY(r1.height() >= 44);
    QVERIFY2(r0.bottom() < r1.top(),
             qPrintable(
                 QStringLiteral("Overlap between recent db row 0 (%1) and row 1 (%2)").arg(r0.bottom()).arg(r1.top())));
}

void TestModernGui::testRedesignedTypeTemplateSidebarAndWatchtower()
{
    ClockResetGuard resetClock;
    const auto fixedNow = QDateTime(QDate(2026, 6, 15), QTime(12, 0, 0), Qt::UTC);
    MockClock::setup(new MockClock(fixedNow));

    const auto path = m_dir.filePath(QStringLiteral("redesign-sidebar.kdbx"));
    Database db;
    QVERIFY(db.setKey(m_key));
    db.rootGroup()->setName(QStringLiteral("VaultRoot"));

    auto* work = new Group();
    work->setUuid(QUuid::createUuid());
    work->setName(QStringLiteral("Work"));
    work->setParent(db.rootGroup());

    auto* bin = new Group();
    bin->setUuid(QUuid::createUuid());
    bin->setName(QStringLiteral("Recycle Bin"));
    bin->setParent(db.rootGroup());
    db.metadata()->setRecycleBinEnabled(true);
    db.metadata()->setRecycleBin(bin);

    auto* templatesGroup = new Group();
    templatesGroup->setUuid(QUuid::createUuid());
    templatesGroup->setName(QStringLiteral("Templates"));
    templatesGroup->setParent(db.rootGroup());
    db.metadata()->setEntryTemplatesGroup(templatesGroup);

    auto* customTemplate = new Entry();
    customTemplate->setUuid(QUuid::createUuid());
    customTemplate->setTitle(QStringLiteral("Server Node"));
    customTemplate->setGroup(templatesGroup);

    auto* cardTemplate = new Entry();
    cardTemplate->setUuid(QUuid::createUuid());
    cardTemplate->setTitle(QStringLiteral("Credit Card"));
    cardTemplate->setGroup(templatesGroup);

    auto* loginFav = new Entry();
    loginFav->setUuid(QUuid::createUuid());
    loginFav->setTitle(QStringLiteral("Pinned Login"));
    loginFav->setUsername(QStringLiteral("fav@example.com"));
    loginFav->setPassword(QStringLiteral("Strong!Pass#123456"));
    loginFav->setTags(QStringLiteral("Favorite, dev"));
    loginFav->setGroup(work);

    auto* reusedA = new Entry();
    reusedA->setUuid(QUuid::createUuid());
    reusedA->setTitle(QStringLiteral("Shared Pass A"));
    reusedA->setUsername(QStringLiteral("a@example.com"));
    reusedA->setPassword(QStringLiteral("ReusedPass!987654"));
    reusedA->setGroup(work);

    auto* reusedB = new Entry();
    reusedB->setUuid(QUuid::createUuid());
    reusedB->setTitle(QStringLiteral("Shared Pass B"));
    reusedB->setUsername(QStringLiteral("b@example.com"));
    reusedB->setPassword(QStringLiteral("ReusedPass!987654"));
    reusedB->setGroup(work);

    auto* totpLogin = new Entry();
    totpLogin->setUuid(QUuid::createUuid());
    totpLogin->setTitle(QStringLiteral("TOTP Login"));
    totpLogin->setUsername(QStringLiteral("totp@example.com"));
    totpLogin->setPassword(QStringLiteral("TotpPass!987654"));
    totpLogin->setTotp(Totp::createSettings(QStringLiteral("JBSWY3DPEHPK3PXP")));
    totpLogin->setGroup(work);

    auto* passkeyEntry = new Entry();
    passkeyEntry->setUuid(QUuid::createUuid());
    passkeyEntry->setTitle(QStringLiteral("Passkey Account"));
    passkeyEntry->setUsername(QStringLiteral("pk@example.com"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("example.org"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("pk@example.com"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-1"), true);
    passkeyEntry->setGroup(work);

    auto* cardEntry = new Entry();
    cardEntry->setUuid(QUuid::createUuid());
    cardEntry->setTitle(QStringLiteral("Corporate Card"));
    cardEntry->setPassword(QStringLiteral("CardSecret!88888"));
    cardEntry->attributes()->set(QStringLiteral("_etm_template_uuid"),
                                 Tools::uuidToHex(cardTemplate->uuid()).toUpper());
    cardEntry->setGroup(work);

    auto* wifiEntry = new Entry();
    wifiEntry->setUuid(QUuid::createUuid());
    wifiEntry->setTitle(QStringLiteral("Studio Wi-Fi"));
    wifiEntry->setPassword(QStringLiteral("WifiSecret!77777"));
    wifiEntry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:wifi"));
    wifiEntry->setGroup(work);

    auto* expiringEntry = new Entry();
    expiringEntry->setUuid(QUuid::createUuid());
    expiringEntry->setTitle(QStringLiteral("Expiring Token"));
    expiringEntry->setPassword(QStringLiteral("ExpiringPass!6543"));
    TimeInfo expSoonTime;
    expSoonTime.setExpires(true);
    expSoonTime.setExpiryTime(fixedNow.addDays(10));
    expiringEntry->setTimeInfo(expSoonTime);
    expiringEntry->setGroup(work);

    auto* expiredWeak = new Entry();
    expiredWeak->setUuid(QUuid::createUuid());
    expiredWeak->setTitle(QStringLiteral("Old Weak Account"));
    expiredWeak->setPassword(QStringLiteral("password123"));
    TimeInfo expiredTime;
    expiredTime.setExpires(true);
    expiredTime.setExpiryTime(fixedNow.addDays(-3));
    expiredWeak->setTimeInfo(expiredTime);
    expiredWeak->setGroup(work);

    auto* recycled = new Entry();
    recycled->setUuid(QUuid::createUuid());
    recycled->setTitle(QStringLiteral("Deleted Account"));
    recycled->setPassword(QStringLiteral("DeletedSecret!111"));
    recycled->setGroup(bin);

    QString error;
    QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* search = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    QVERIFY(groups && entries && search);

    // 1. Verify section hierarchy & visibility
    QVERIFY(findSidebarItem(groups, QStringLiteral("Templates")) == nullptr);
    QVERIFY(findSidebarItem(groups, QStringLiteral("Favorite")) == nullptr);
    QVERIFY(findSidebarItem(groups, QStringLiteral("dev")) != nullptr);

    auto* favItem = findSidebarItem(groups, QStringLiteral("Favorites"));
    auto* loginsItem = findSidebarItem(groups, QStringLiteral("Logins"));
    auto* totpItem = findSidebarItem(groups, QStringLiteral("Two-Factor (2FA)"));
    auto* passkeysItem = findSidebarItem(groups, QStringLiteral("Passkeys"));
    auto* creditCardItem = findSidebarItem(groups, QStringLiteral("Credit Card"));
    auto* bankAccountItem = findSidebarItem(groups, QStringLiteral("Bank Account"));
    auto* wifiItem = findSidebarItem(groups, QStringLiteral("Wi-Fi Network"));
    auto* customTmplItem = findSidebarItem(groups, QStringLiteral("Server Node"));
    auto* manageTmplItem = findSidebarItem(groups, QStringLiteral("Manage Templates…"));
    auto* weakItem = findSidebarItem(groups, QStringLiteral("Weak Passwords"));
    auto* reusedItem = findSidebarItem(groups, QStringLiteral("Reused Passwords"));
    auto* expiredItem = findSidebarItem(groups, QStringLiteral("Expired"));
    auto* expiringSoonItem = findSidebarItem(groups, QStringLiteral("Expiring Within 30 Days"));
    auto* foldersHeader = findSidebarItem(groups, QStringLiteral("Folders"));
    auto* rootFolderItem = findSidebarItem(groups, QStringLiteral("VaultRoot"));
    auto* newFolderAction = findSidebarItem(groups, QStringLiteral("+ New Folder…"));
    QVERIFY(favItem && loginsItem && totpItem && passkeysItem && creditCardItem && bankAccountItem && wifiItem
            && customTmplItem && manageTmplItem && weakItem && reusedItem && expiredItem && expiringSoonItem
            && foldersHeader && rootFolderItem && newFolderAction);

    QCOMPARE(favItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(creditCardItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(bankAccountItem->data(0, ModernTheme::CountRole).toInt(), 0);
    QCOMPARE(wifiItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(passkeysItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(reusedItem->data(0, ModernTheme::CountRole).toInt(), 2);
    QCOMPARE(expiredItem->data(0, ModernTheme::CountRole).toInt(), 1);
    QCOMPARE(expiringSoonItem->data(0, ModernTheme::CountRole).toInt(), 1);

    // 2. Collapsible Folders: collapsed by default, clicking Folders header toggles visibility
    QVERIFY(!foldersHeader->data(0, ModernTheme::ExpandedRole).toBool());
    QVERIFY(rootFolderItem->isHidden());
    QVERIFY(newFolderAction->isHidden());

    groups->scrollToItem(foldersHeader);
    QTest::mouseClick(
        groups->viewport(), Qt::LeftButton, Qt::NoModifier, groups->visualItemRect(foldersHeader).center());
    QApplication::processEvents();
    QVERIFY(foldersHeader->data(0, ModernTheme::ExpandedRole).toBool());
    QVERIFY(!rootFolderItem->isHidden());
    QVERIFY(!newFolderAction->isHidden());
    QVERIFY(findSidebarItem(groups, QStringLiteral("Work")) != nullptr);

    QTest::mouseClick(
        groups->viewport(), Qt::LeftButton, Qt::NoModifier, groups->visualItemRect(foldersHeader).center());
    QApplication::processEvents();
    QVERIFY(!foldersHeader->data(0, ModernTheme::ExpandedRole).toBool());
    QVERIFY(rootFolderItem->isHidden());

    // 3. Filtering via new sidebar categories
    groups->setCurrentItem(favItem);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Pinned Login"));

    groups->setCurrentItem(wifiItem);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Studio Wi-Fi"));

    groups->setCurrentItem(passkeysItem);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Passkey Account"));

    groups->setCurrentItem(reusedItem);
    QTRY_COMPARE(entries->count(), 2);

    groups->setCurrentItem(expiringSoonItem);
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Expiring Token"));

    // 4. Root-pop on re-clicking already selected Logins category clears active search
    groups->scrollToItem(loginsItem);
    QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, groups->visualItemRect(loginsItem).center());
    QTRY_COMPARE(entries->count(), 7);
    search->setText(QStringLiteral("Pinned"));
    QTRY_COMPARE(entries->count(), 1);

    groups->scrollToItem(loginsItem);
    QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, groups->visualItemRect(loginsItem).center());
    QTRY_VERIFY(search->text().isEmpty());
    QTRY_COMPARE(entries->count(), 7);
}

void TestModernGui::testQuickFilterChipsFavoritesAndContextAwareNew()
{
    const auto path = m_dir.filePath(QStringLiteral("redesign-m3.kdbx"));
    Database db;
    QVERIFY(db.setKey(m_key));
    db.rootGroup()->setName(QStringLiteral("VaultRoot"));

    auto* work = new Group();
    work->setUuid(QUuid::createUuid());
    work->setName(QStringLiteral("Work"));
    work->setParent(db.rootGroup());

    auto* loginEntry = new Entry();
    loginEntry->setUuid(QUuid::createUuid());
    loginEntry->setTitle(QStringLiteral("Alpha Login"));
    loginEntry->setUsername(QStringLiteral("alpha@example.com"));
    loginEntry->setPassword(QStringLiteral("AlphaSecret!1234"));
    loginEntry->setTags(QStringLiteral("work"));
    loginEntry->setGroup(work);

    auto* totpEntry = new Entry();
    totpEntry->setUuid(QUuid::createUuid());
    totpEntry->setTitle(QStringLiteral("Beta TOTP"));
    totpEntry->setUsername(QStringLiteral("beta@example.com"));
    totpEntry->setPassword(QStringLiteral("BetaSecret!1234"));
    totpEntry->setTotp(Totp::createSettings(QStringLiteral("JBSWY3DPEHPK3PXP")));
    totpEntry->setGroup(work);

    auto* passkeyEntry = new Entry();
    passkeyEntry->setUuid(QUuid::createUuid());
    passkeyEntry->setTitle(QStringLiteral("Gamma Passkey"));
    passkeyEntry->setUsername(QStringLiteral("gamma@example.com"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("passkey.test"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("gamma@example.com"));
    passkeyEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-m3"), true);
    passkeyEntry->setGroup(work);

    auto* wifiEntry = new Entry();
    wifiEntry->setUuid(QUuid::createUuid());
    wifiEntry->setTitle(QStringLiteral("Studio Wi-Fi"));
    wifiEntry->setPassword(QStringLiteral("WifiPass!998877"));
    wifiEntry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:wifi"));
    wifiEntry->setGroup(work);

    QString error;
    QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* chipScroll = m_window->findChild<QScrollArea*>(QStringLiteral("quickFilterChipScroll"));
    auto* splitGroup = m_window->findChild<QFrame*>(QStringLiteral("newEntrySplitGroup"));
    auto* newBtn = m_window->findChild<QPushButton*>(QStringLiteral("newEntryButton"));
    auto* newTmplBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    QVERIFY(groups && entries && chipScroll && splitGroup && newBtn && newTmplBtn);
    QCOMPARE(newBtn->parentWidget(), splitGroup);
    QCOMPARE(newTmplBtn->parentWidget(), splitGroup);
    QVERIFY(chipScroll->isVisibleTo(m_window.get()));

    // 1. Quick Filter Chip Bar includes active templates only and supports single-select + deselect to All
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("quickChip_all")) != nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("quickChip_favorites")) != nullptr);
    auto* chipLogins = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_logins"));
    auto* chipTotp = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_totp"));
    auto* chipPasskeys = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_passkeys"));
    auto* chipWifi = m_window->findChild<QPushButton*>(QStringLiteral("quickChip_template_builtin:wifi"));
    QVERIFY(chipLogins && chipTotp && chipPasskeys && chipWifi);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("quickChip_template_builtin:credit-card")) == nullptr);

    QCOMPARE(entries->count(), 4);
    chipTotp->click();
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Beta TOTP"));
    QVERIFY(chipTotp->isChecked());

    chipPasskeys->click();
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Gamma Passkey"));
    QVERIFY(!chipTotp->isChecked());
    QVERIFY(chipPasskeys->isChecked());

    chipLogins->click();
    QTRY_COMPARE(entries->count(), 3);
    chipLogins->click(); // clicking active chip resets to All
    QTRY_COMPARE(entries->count(), 4);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("quickChip_all"))->isChecked());

    // Chip bar hides outside All Items and shows again under All Items
    auto* loginsSidebar = findSidebarItem(groups, QStringLiteral("Logins"));
    auto* allSidebar = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(loginsSidebar && allSidebar);
    groups->setCurrentItem(loginsSidebar);
    QTRY_COMPARE(entries->count(), 3);
    QVERIFY(!chipScroll->isVisibleTo(m_window.get()));
    groups->setCurrentItem(allSidebar);
    QTRY_COMPARE(entries->count(), 4);
    QVERIFY(chipScroll->isVisibleTo(m_window.get()));

    // 2. 1-click Star toggle in detail header + context menu + IsFavoriteRole + Tags exclusion
    entries->setCurrentRow(0, QItemSelectionModel::ClearAndSelect);
    QCOMPARE(entries->currentItem()->text(), QStringLiteral("Alpha Login"));
    auto* favBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewFavoriteButton"));
    QVERIFY(favBtn && !favBtn->isChecked());
    favBtn->click();
    QApplication::processEvents();

    auto* favSidebar = findSidebarItem(groups, QStringLiteral("Favorites"));
    QVERIFY(favSidebar);
    QCOMPARE(favSidebar->data(0, ModernTheme::CountRole).toInt(), 1);
    QVERIFY(findSidebarItem(groups, QStringLiteral("Favorite")) == nullptr);

    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewFavoriteButton"))->isChecked());
    QCOMPARE(entries->item(0)->data(ModernTheme::IsFavoriteRole).toBool(), true);

    const QRect item0Rect = entries->visualItemRect(entries->item(0));
    QVERIFY(!item0Rect.isEmpty());
    emit entries->customContextMenuRequested(item0Rect.center());
    QPointer<QMenu> ctxMenu = entries->findChild<QMenu*>(QStringLiteral("entryContextMenu"));
    QVERIFY(ctxMenu);
    auto* favCtxAct = ctxMenu->findChild<QAction*>(QStringLiteral("actionToggleFavorite"));
    auto* tagsMenu = ctxMenu->findChild<QMenu*>(QStringLiteral("menuEntryTags"));
    QVERIFY(favCtxAct && tagsMenu);
    QCOMPARE(favCtxAct->text(), QStringLiteral("Remove from Favorites"));
    QVERIFY(tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_Favorite")) == nullptr);
    QVERIFY(tagsMenu->findChild<QAction*>(QStringLiteral("actionTag_work")) != nullptr);
    ctxMenu->close();
    QApplication::processEvents();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);

    // Batch context menu Favorites toggle
    entries->clearSelection();
    entries->item(0)->setSelected(true);
    entries->item(1)->setSelected(true);
    entries->setCurrentItem(entries->item(0), QItemSelectionModel::Current);
    QCOMPARE(entries->selectedItems().size(), 2);
    emit entries->customContextMenuRequested(entries->visualItemRect(entries->item(0)).center());
    ctxMenu = entries->findChild<QMenu*>(QStringLiteral("entryContextMenu"));
    QVERIFY(ctxMenu);
    favCtxAct = ctxMenu->findChild<QAction*>(QStringLiteral("actionToggleFavorite"));
    QVERIFY(favCtxAct);
    QCOMPARE(favCtxAct->text(), QStringLiteral("Add 2 entry(s) to Favorites"));
    favCtxAct->trigger();
    QApplication::processEvents();
    favSidebar = findSidebarItem(groups, QStringLiteral("Favorites"));
    QCOMPARE(favSidebar->data(0, ModernTheme::CountRole).toInt(), 2);

    // 3. Context-aware + New split button uses active template (and materializes 0-count built-in cleanly)
    auto* cardSidebar = findSidebarItem(groups, QStringLiteral("Credit Card"));
    QVERIFY(cardSidebar);
    groups->setCurrentItem(cardSidebar);
    QTRY_COMPARE(entries->count(), 0);

    newBtn->click();
    QApplication::processEvents();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* tmplCombo = editor->findChild<QComboBox*>(QStringLiteral("editorTemplateCombo"));
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(tmplCombo && titleEdit && saveBtn);
    QCOMPARE(tmplCombo->currentText(), QStringLiteral("Credit Card"));
    titleEdit->setText(QStringLiteral("My Amex Card"));
    saveBtn->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    // Remains in Credit Card filter with materialized count == 1
    QTRY_COMPARE(entries->count(), 1);
    QCOMPARE(entries->item(0)->text(), QStringLiteral("My Amex Card"));
    cardSidebar = findSidebarItem(groups, QStringLiteral("Credit Card"));
    QVERIFY(cardSidebar);
    QCOMPARE(cardSidebar->data(0, ModernTheme::CountRole).toInt(), 1);

    // Clicking "Login (Standard)" from split dropdown still creates standard Login
    QVERIFY(newTmplBtn->menu());
    QMetaObject::invokeMethod(newTmplBtn->menu(), "aboutToShow", Qt::DirectConnection);
    auto* stdLoginAct = newTmplBtn->menu()->findChild<QAction*>(QStringLiteral("actionNewTemplate_default"));
    QVERIFY(stdLoginAct);
    QCOMPARE(stdLoginAct->text(), QStringLiteral("Login (Standard)"));
    stdLoginAct->trigger();
    QApplication::processEvents();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    tmplCombo = editor->findChild<QComboBox*>(QStringLiteral("editorTemplateCombo"));
    QVERIFY(tmplCombo);
    QVERIFY(tmplCombo->currentData().toString().isEmpty());
    editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    // Selecting Wi-Fi quick chip under All Items also primes + New with Wi-Fi Network template
    allSidebar = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allSidebar);
    groups->setCurrentItem(allSidebar);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("quickChip_template_builtin:wifi")) != nullptr);
    m_window->findChild<QPushButton*>(QStringLiteral("quickChip_template_builtin:wifi"))->click();
    QTRY_COMPARE(entries->count(), 1);
    newBtn->click();
    QApplication::processEvents();
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    tmplCombo = editor->findChild<QComboBox*>(QStringLiteral("editorTemplateCombo"));
    QVERIFY(tmplCombo);
    QCOMPARE(tmplCombo->currentText(), QStringLiteral("Wi-Fi Network"));
    editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
}

void TestModernGui::testLightModeMonochromeBuiltInIconTinting()
{
    auto* actionLight = m_window->findChild<QAction*>(QStringLiteral("actionThemeLight"));
    auto* actionDark = m_window->findChild<QAction*>(QStringLiteral("actionThemeDark"));
    QVERIFY(actionLight && actionDark);
    const auto restoreLight = qScopeGuard([actionLight] {
        actionLight->trigger();
        QApplication::processEvents();
    });

    actionLight->trigger();
    QApplication::processEvents();

    const auto path = m_dir.filePath(QStringLiteral("icon-tinting.kdbx"));
    Database db;
    QVERIFY(db.setKey(m_key));
    db.rootGroup()->setName(QStringLiteral("VaultRoot"));

    const auto customUuid = QUuid::createUuid();
    QImage customImg(32, 32, QImage::Format_ARGB32);
    customImg.fill(QColor(0, 210, 90));
    QByteArray customPng;
    QBuffer pngBuffer(&customPng);
    QVERIFY(pngBuffer.open(QIODevice::WriteOnly));
    QVERIFY(customImg.save(&pngBuffer, "PNG"));
    db.metadata()->addCustomIcon(customUuid, customPng, QStringLiteral("green"));

    auto* builtInEntry = new Entry();
    builtInEntry->setUuid(QUuid::createUuid());
    builtInEntry->setTitle(QStringLiteral("A BuiltIn Card"));
    builtInEntry->setIcon(66);
    builtInEntry->setGroup(db.rootGroup());

    auto* customEntry = new Entry();
    customEntry->setUuid(QUuid::createUuid());
    customEntry->setTitle(QStringLiteral("B Custom Icon"));
    customEntry->setIcon(customUuid);
    customEntry->setGroup(db.rootGroup());

    QString error;
    QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(entries && groups);
    QTRY_COMPARE(entries->count(), 2);

    // 1. Light mode: built-in entry icon is tinted monochrome to labelText; custom icon keeps vivid green
    const auto lightColors = ModernTheme::colors(QApplication::palette());
    QVERIFY(!lightColors.dark);

    const auto title0 = entries->item(0)->data(ModernTheme::TitleRole).toString();
    QCOMPARE(title0, QStringLiteral("A BuiltIn Card"));
    const QImage builtInLightImg = entries->item(0)
                                       ->data(ModernTheme::IconPixmapRole)
                                       .value<QPixmap>()
                                       .toImage()
                                       .convertToFormat(QImage::Format_ARGB32);
    QVERIFY(!builtInLightImg.isNull());
    int lightOpaqueCount = 0;
    for (int y = 0; y < builtInLightImg.height(); ++y) {
        for (int x = 0; x < builtInLightImg.width(); ++x) {
            const QRgb px = builtInLightImg.pixel(x, y);
            if (qAlpha(px) >= 200) {
                ++lightOpaqueCount;
                const auto msg = QStringLiteral("fmt=%1 x=%2 y=%3 rgba=(%4,%5,%6,%7) expected=(%8,%9,%10)")
                                     .arg(builtInLightImg.format())
                                     .arg(x)
                                     .arg(y)
                                     .arg(qRed(px))
                                     .arg(qGreen(px))
                                     .arg(qBlue(px))
                                     .arg(qAlpha(px))
                                     .arg(lightColors.labelText.red())
                                     .arg(lightColors.labelText.green())
                                     .arg(lightColors.labelText.blue());
                QVERIFY2(qAbs(qRed(px) - lightColors.labelText.red()) <= 3, qPrintable(msg));
                QVERIFY2(qAbs(qGreen(px) - lightColors.labelText.green()) <= 3, qPrintable(msg));
                QVERIFY2(qAbs(qBlue(px) - lightColors.labelText.blue()) <= 3, qPrintable(msg));
            }
        }
    }
    QVERIFY(lightOpaqueCount > 0);

    const QImage customLightImg = entries->item(1)
                                      ->data(ModernTheme::IconPixmapRole)
                                      .value<QPixmap>()
                                      .toImage()
                                      .convertToFormat(QImage::Format_ARGB32);
    bool sawGreenLight = false;
    for (int y = 0; y < customLightImg.height(); ++y) {
        for (int x = 0; x < customLightImg.width(); ++x) {
            const QRgb px = customLightImg.pixel(x, y);
            if (qAlpha(px) >= 200 && qGreen(px) > 150 && qRed(px) < 40) {
                sawGreenLight = true;
                break;
            }
        }
    }
    QVERIFY(sawGreenLight);

    // Sidebar built-in Logins icon provides crisp Selected pixmap matching accentText in Light mode
    auto* loginsSidebar = findSidebarItem(groups, QStringLiteral("Logins"));
    QVERIFY(loginsSidebar);
    const QImage selectedSidebarImg =
        loginsSidebar->icon(0).pixmap(QSize(16, 16), QIcon::Selected).toImage().convertToFormat(QImage::Format_ARGB32);
    bool sawAccentSelected = false;
    for (int y = 0; y < selectedSidebarImg.height(); ++y) {
        for (int x = 0; x < selectedSidebarImg.width(); ++x) {
            const QRgb px = selectedSidebarImg.pixel(x, y);
            if (qAlpha(px) >= 200 && qAbs(qRed(px) - lightColors.accentText.red()) <= 3
                && qAbs(qGreen(px) - lightColors.accentText.green()) <= 3
                && qAbs(qBlue(px) - lightColors.accentText.blue()) <= 3) {
                sawAccentSelected = true;
                break;
            }
        }
    }
    QVERIFY(sawAccentSelected);

    // 2. Dark mode: built-in entry icon is NOT monochrome-tinted; custom icon remains green
    actionDark->trigger();
    QApplication::processEvents();
    const auto darkColors = ModernTheme::colors(QApplication::palette());
    QVERIFY(darkColors.dark);

    const QImage builtInDarkImg = entries->item(0)
                                      ->data(ModernTheme::IconPixmapRole)
                                      .value<QPixmap>()
                                      .toImage()
                                      .convertToFormat(QImage::Format_ARGB32);
    bool sawNonTintedColor = false;
    for (int y = 0; y < builtInDarkImg.height(); ++y) {
        for (int x = 0; x < builtInDarkImg.width(); ++x) {
            const QRgb px = builtInDarkImg.pixel(x, y);
            if (qAlpha(px) >= 200
                && (qAbs(qRed(px) - darkColors.labelText.red()) > 8
                    || qAbs(qGreen(px) - darkColors.labelText.green()) > 8
                    || qAbs(qBlue(px) - darkColors.labelText.blue()) > 8)) {
                sawNonTintedColor = true;
                break;
            }
        }
    }
    QVERIFY(sawNonTintedColor);

    const QImage customDarkImg = entries->item(1)
                                     ->data(ModernTheme::IconPixmapRole)
                                     .value<QPixmap>()
                                     .toImage()
                                     .convertToFormat(QImage::Format_ARGB32);
    bool sawGreenDark = false;
    for (int y = 0; y < customDarkImg.height(); ++y) {
        for (int x = 0; x < customDarkImg.width(); ++x) {
            const QRgb px = customDarkImg.pixel(x, y);
            if (qAlpha(px) >= 200 && qGreen(px) > 150 && qRed(px) < 40) {
                sawGreenDark = true;
                break;
            }
        }
    }
    QVERIFY(sawGreenDark);
}

void TestModernGui::testSidebarSymmetryAndPaneMargins()
{
    const auto path = m_dir.filePath(QStringLiteral("layout-symmetry.kdbx"));
    Database db;
    QVERIFY(db.setKey(m_key));
    db.rootGroup()->setName(QStringLiteral("Root"));

    auto* work = new Group();
    work->setUuid(QUuid::createUuid());
    work->setName(QStringLiteral("Work"));
    work->setParent(db.rootGroup());

    auto* nested = new Group();
    nested->setUuid(QUuid::createUuid());
    nested->setName(QStringLiteral("Nested"));
    nested->setParent(work);

    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Symmetric Entry"));
    entry->setUsername(QStringLiteral("user@example.com"));
    entry->setPassword(QStringLiteral("Sup3rS3cur3P@ss!"));
    entry->setTags(QStringLiteral("Favorite, alpha, dev"));
    entry->setGroup(nested);

    QString error;
    QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    m_window->resize(1140, 720);
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QApplication::processEvents();

    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* detailViewport = m_window->findChild<QWidget*>(QStringLiteral("detailViewport"));
    auto* detailPanel = m_window->findChild<QWidget*>(QStringLiteral("entryDetails"));
    QVERIFY(groups && entries && detailViewport && detailPanel && detailPanel->layout());
    QTRY_COMPARE(entries->count(), 1);

    // 1. Sidebar has no 14px empty root branch gutter, while nested folders stay indented
    QVERIFY(!groups->rootIsDecorated());
    auto* allItems = findSidebarItem(groups, QStringLiteral("All Items"));
    QVERIFY(allItems);
    QCOMPARE(groups->visualItemRect(allItems).left(), 0);

    auto* foldersHeader = findSidebarItem(groups, QStringLiteral("Folders"));
    QVERIFY(foldersHeader);
    QTest::mouseClick(
        groups->viewport(), Qt::LeftButton, Qt::NoModifier, groups->visualItemRect(foldersHeader).center());
    QApplication::processEvents();
    auto* workItem = findSidebarItem(groups, QStringLiteral("Work"));
    auto* nestedItem = findSidebarItem(groups, QStringLiteral("Nested"));
    QVERIFY(workItem && nestedItem);
    groups->expandItem(workItem);
    QApplication::processEvents();
    QVERIFY(groups->visualItemRect(nestedItem).left() > groups->visualItemRect(workItem).left());

    // 2. Inter-pane visual gaps (Left<->Middle and Middle<->Right) match within <= 2px
    const int leftPaneRight = groups->mapTo(m_window.get(), QPoint(groups->width(), 0)).x();
    const int middlePaneLeft = entries->mapTo(m_window.get(), QPoint(0, 0)).x();
    const int middlePaneRight = entries->mapTo(m_window.get(), QPoint(entries->width(), 0)).x();
    const int detailContentLeft =
        detailPanel->mapTo(m_window.get(), QPoint(detailPanel->layout()->contentsMargins().left(), 0)).x();
    const int gapLeftMiddle = middlePaneLeft - leftPaneRight;
    const int gapMiddleRight = detailContentLeft - middlePaneRight;
    QVERIFY2(qAbs(gapLeftMiddle - gapMiddleRight) <= 2,
             qPrintable(QStringLiteral("gapLeftMiddle=%1 gapMiddleRight=%2").arg(gapLeftMiddle).arg(gapMiddleRight)));

    // 3. Checked filterChip ("Favorite") has enough width for bold text (no "avorit" clipping)
    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QTRY_VERIFY((editor = m_window->findChild<EntryEditorWidget*>()) != nullptr);
    QApplication::processEvents();

    QPushButton* favoriteChip = nullptr;
    for (auto* btn : editor->findChildren<QPushButton*>()) {
        if (btn->property("role").toString() == QLatin1String("filterChip")
            && btn->text() == QLatin1String("Favorite")) {
            favoriteChip = btn;
            break;
        }
    }
    QVERIFY(favoriteChip);
    QVERIFY(favoriteChip->isChecked());
    const int boldWidth = QFontMetrics(favoriteChip->font()).horizontalAdvance(QStringLiteral("Favorite"));
    QVERIFY2(favoriteChip->width() >= boldWidth + 16,
             qPrintable(QStringLiteral("chipWidth=%1 boldTextWidth=%2").arg(favoriteChip->width()).arg(boldWidth)));

    editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
}

void TestModernGui::testAsyncSortFilterAndRapidCancellationOnLargeVault()
{
    const auto path = m_dir.filePath(QStringLiteral("large-async.kdbx"));
    QUuid targetEntryId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        const QDateTime baseTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC);

        auto* group = new Group();
        group->setUuid(QUuid::createUuid());
        group->setName(QStringLiteral("Scale"));
        group->setParent(db.rootGroup());

        for (int i = 0; i < 500; ++i) {
            auto* entry = new Entry();
            entry->setUuid(QUuid::createUuid());
            const int scrambled = (i * 137) % 500;
            entry->setTitle(QStringLiteral("Large Entry %1").arg(scrambled, 3, 10, QLatin1Char('0')));
            entry->setUsername(QStringLiteral("user_%1").arg(scrambled));
            entry->setPassword(QStringLiteral("Str0ng!Large#%1").arg(scrambled));
            TimeInfo ti = entry->timeInfo();
            ti.setCreationTime(baseTime.addSecs(-scrambled * 60));
            ti.setLastModificationTime(baseTime.addSecs(-(499 - scrambled) * 60));
            entry->setTimeInfo(ti);
            entry->setGroup(group);
            if (scrambled == 255) {
                targetEntryId = entry->uuid();
            }
        }

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
    auto* search = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    auto* clearFilters = m_window->findChild<QPushButton*>(QStringLiteral("clearFiltersButton"));
    auto* countLabel = m_window->findChild<QLabel*>(QStringLiteral("entriesCountLabel"));
    QVERIFY(pages && entries && sortCombo && search && clearFilters && countLabel);

    QVERIFY(entries->uniformItemSizes());
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() == 500 && entries->item(0) && entries->item(499));
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Large Entry 000"));
    QCOMPARE(entries->item(499)->text(), QStringLiteral("Large Entry 499"));
    QVERIFY(countLabel->text().contains(QStringLiteral("500")));

    // Select a specific entry and confirm it remains selected across rapid back-to-back sort changes
    QListWidgetItem* selectedItem = nullptr;
    for (int i = 0; i < entries->count(); ++i) {
        if (entries->item(i)->data(Qt::UserRole).toUuid() == targetEntryId) {
            selectedItem = entries->item(i);
            break;
        }
    }
    QVERIFY(selectedItem);
    entries->setCurrentItem(selectedItem);
    QTRY_VERIFY(entries->currentItem() && entries->currentItem()->data(Qt::UserRole).toUuid() == targetEntryId);

    const int ascIdx = sortCombo->findData(static_cast<int>(VaultSession::SortOrder::TitleAsc));
    const int descIdx = sortCombo->findData(static_cast<int>(VaultSession::SortOrder::TitleDesc));
    const int modIdx = sortCombo->findData(static_cast<int>(VaultSession::SortOrder::ModifiedDesc));
    QVERIFY(ascIdx >= 0 && descIdx >= 0 && modIdx >= 0);

    // Fire rapid sort changes without draining the event loop between them
    sortCombo->setCurrentIndex(descIdx);
    sortCombo->setCurrentIndex(modIdx);
    sortCombo->setCurrentIndex(ascIdx);
    sortCombo->setCurrentIndex(descIdx);

    QTRY_VERIFY(entries->count() == 500 && entries->item(0)
                && entries->item(0)->text() == QStringLiteral("Large Entry 499") && entries->item(499));
    QCOMPARE(entries->item(499)->text(), QStringLiteral("Large Entry 000"));
    QVERIFY(entries->currentItem());
    QCOMPARE(entries->currentItem()->data(Qt::UserRole).toUuid(), targetEntryId);

    // Search filter and clear on 500-entry collection
    search->setText(QStringLiteral("\"Large Entry 25\""));
    QTest::keyClick(search, Qt::Key_Return);
    QTRY_VERIFY(entries->count() == 10 && entries->item(0));
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Large Entry 259"));

    clearFilters->click();
    QTRY_VERIFY(entries->count() == 500 && entries->item(0));
    QCOMPARE(entries->item(0)->text(), QStringLiteral("Large Entry 499"));

    // Compact mode updates delegate height and pre-scaled icon pixmaps across 500 rows
    auto* appMenu = m_window->findChild<QMenu*>(QStringLiteral("appMenu"));
    QVERIFY(appMenu);
    auto* compactAction = appMenu->findChild<QAction*>(QStringLiteral("actionCompactMode"));
    auto* delegate = qobject_cast<EntryListDelegate*>(entries->itemDelegate());
    QVERIFY(compactAction && delegate);
    QVERIFY(!delegate->compactMode());

    const auto normalPix = entries->item(0)->data(ModernTheme::IconPixmapRole).value<QPixmap>();
    QVERIFY(!normalPix.isNull() && normalPix.width() <= 20 && normalPix.height() <= 20);

    compactAction->trigger();
    QTRY_VERIFY(delegate->compactMode());
    const auto compactPix = entries->item(0)->data(ModernTheme::IconPixmapRole).value<QPixmap>();
    QVERIFY(!compactPix.isNull() && compactPix.width() <= 16 && compactPix.height() <= 16);

    compactAction->trigger();
    QTRY_VERIFY(!delegate->compactMode());

    // Triggering async sort right before lock cancels pending work cleanly without crashing
    sortCombo->setCurrentIndex(ascIdx);
    lockWindow();
    QApplication::processEvents();
    QCOMPARE(entries->count(), 0);
}

void TestModernGui::testEditableProtectedPasswordTemplateAndCustomFields()
{
    const auto path = m_dir.filePath(QStringLiteral("editable-protected-fields.kdbx"));
    QUuid mainId;
    QUuid notesId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* group = new Group;
        group->setUuid(QUuid::createUuid());
        group->setName(QStringLiteral("Secrets"));
        group->setParent(db.rootGroup());

        auto* entry = new Entry;
        mainId = QUuid::createUuid();
        entry->setUuid(mainId);
        entry->setTitle(QStringLiteral("Edit Secret Test"));
        entry->setUsername(QStringLiteral("alice"));
        entry->setPassword(QStringLiteral("OrigPass!123"));
        entry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:credit-card"));
        entry->attributes()->set(QStringLiteral("Card Number"), QStringLiteral("4111 2222 3333 4444"), false);
        entry->attributes()->set(QStringLiteral("CVV"), QStringLiteral("742"), true);
        entry->attributes()->set(QStringLiteral("PIN"), QStringLiteral("1357"), true);
        entry->attributes()->set(QStringLiteral("Recovery PIN"), QStringLiteral("482910"), true);
        entry->attributes()->set(QStringLiteral("Recovery Codes"), QStringLiteral("CODE-1\nCODE-2\nCODE-3"), true);
        entry->attributes()->set(QStringLiteral("MultiPlain"), QStringLiteral("LineA\nLineB"), false);
        entry->setGroup(group);

        auto* notesEntry = new Entry;
        notesId = QUuid::createUuid();
        notesEntry->setUuid(notesId);
        notesEntry->setTitle(QStringLiteral("Protected Notes Entry"));
        notesEntry->setPassword(QStringLiteral("NotesPass!1"));
        notesEntry->attributes()->set(EntryAttributes::NotesKey, QStringLiteral("Secret Line 1\nSecret Line 2"), true);
        notesEntry->setGroup(group);

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* saveDbBtn = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(pages && entries && saveDbBtn);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE(entries->count(), 2);

    auto selectByTitle = [&](const QString& title) {
        entries->clearSelection();
        for (int i = 0; i < entries->count(); ++i) {
            if (entries->item(i)->text() == title) {
                entries->setCurrentRow(i, QItemSelectionModel::ClearAndSelect);
                QApplication::processEvents();
                return true;
            }
        }
        return false;
    };

    auto openEditor = [&]() {
        auto* btn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
        if (!btn) {
            return false;
        }
        btn->click();
        QApplication::processEvents();
        return true;
    };

    QVERIFY(selectByTitle(QStringLiteral("Edit Secret Test")));
    QVERIFY(openEditor());

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    QVERIFY(!editor->isDirty());
    QVERIFY(!editor->findChild<QCheckBox*>(QStringLiteral("editorReplacePassword")));

    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* pwEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorPassword"));
    auto* showPwBtn = editor->findChild<QPushButton*>(QStringLiteral("editorShowPassword"));
    auto* customFields = editor->findChild<CustomFieldsEditor*>(QStringLiteral("editorCustomFields"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(titleEdit && pwEdit && showPwBtn && customFields && saveEditor);

    for (auto* cb : customFields->findChildren<QCheckBox*>()) {
        QVERIFY(!cb->text().contains(QStringLiteral("Replace existing value")));
    }

    QVERIFY(pwEdit->isEnabled());
    QCOMPARE(pwEdit->echoMode(), QLineEdit::Password);
    QCOMPARE(pwEdit->text(), QStringLiteral("OrigPass!123"));
    QVERIFY(showPwBtn->isEnabled());
    showPwBtn->click();
    QCOMPARE(pwEdit->echoMode(), QLineEdit::Normal);
    QCOMPARE(pwEdit->text(), QStringLiteral("OrigPass!123"));
    showPwBtn->click();
    QCOMPARE(pwEdit->echoMode(), QLineEdit::Password);
    QVERIFY(!editor->isDirty());

    // 1. Edit only Title and save: all protected fields must remain completely preserved
    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral(" v1"));
    QVERIFY(editor->isDirty());
    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    saveDbBtn->trigger();
    QTRY_VERIFY(!saveDbBtn->isEnabled());

    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* saved = reopened.rootGroup()->findEntryByUuid(mainId);
        QVERIFY(saved);
        QCOMPARE(saved->title(), QStringLiteral("Edit Secret Test v1"));
        QCOMPARE(saved->password(), QStringLiteral("OrigPass!123"));
        QCOMPARE(saved->attributes()->value(QStringLiteral("CVV")), QStringLiteral("742"));
        QCOMPARE(saved->attributes()->value(QStringLiteral("PIN")), QStringLiteral("1357"));
        QCOMPARE(saved->attributes()->value(QStringLiteral("Recovery PIN")), QStringLiteral("482910"));
        QCOMPARE(saved->attributes()->value(QStringLiteral("Recovery Codes")),
                 QStringLiteral("CODE-1\nCODE-2\nCODE-3"));
        QVERIFY(saved->attributes()->isProtected(EntryAttributes::PasswordKey));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("CVV")));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("PIN")));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("Recovery PIN")));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("Recovery Codes")));
    }

    // 2. Reopen editor and directly edit Password, protected template field, single-line & multiline custom fields
    QVERIFY(openEditor());
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);

    pwEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorPassword"));
    customFields = editor->findChild<CustomFieldsEditor*>(QStringLiteral("editorCustomFields"));
    saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    auto* cvvEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_CVV"));
    auto* cvvShow = editor->findChild<QPushButton*>(QStringLiteral("editorTemplateShow_CVV"));
    auto* cfList = customFields->findChild<QListWidget*>(QStringLiteral("customFieldsList"));
    auto* cfStack = customFields->findChild<QStackedWidget*>();
    QVERIFY(pwEdit && customFields && saveEditor && cvvEdit && cvvShow && cfList && cfStack);

    // Edit Password directly in place
    pwEdit->setFocus();
    pwEdit->setCursorPosition(pwEdit->text().size());
    QTest::keyClicks(pwEdit, QStringLiteral("_v2"));
    QVERIFY(editor->isDirty());
    QCOMPARE(pwEdit->text(), QStringLiteral("OrigPass!123_v2"));

    // Verify & edit protected template field CVV directly (leave PIN untouched)
    QVERIFY(cvvEdit->isEnabled());
    QCOMPARE(cvvEdit->echoMode(), QLineEdit::Password);
    QCOMPARE(cvvEdit->text(), QStringLiteral("742"));
    QVERIFY(cvvShow->isEnabled());
    cvvShow->click();
    QCOMPARE(cvvEdit->echoMode(), QLineEdit::Normal);
    cvvEdit->setFocus();
    cvvEdit->selectAll();
    QTest::keyClicks(cvvEdit, QStringLiteral("999"));

    auto selectCustomRow = [&](const QString& key) {
        for (int i = 0; i < cfList->count(); ++i) {
            if (cfList->item(i)->text() == key) {
                cfList->setCurrentRow(i);
                QApplication::processEvents();
                return cfStack->currentWidget();
            }
        }
        return static_cast<QWidget*>(nullptr);
    };

    // Single-line protected custom field ("Recovery PIN")
    auto* pinForm = selectCustomRow(QStringLiteral("Recovery PIN"));
    QVERIFY(pinForm);
    auto* pinSecret = pinForm->findChild<QLineEdit*>(QStringLiteral("customFieldSecretValue"));
    auto* pinShow = pinForm->findChild<QPushButton*>(QStringLiteral("customFieldShowSecret"));
    QVERIFY(pinSecret && pinShow);
    QVERIFY(pinSecret->isEnabled());
    QCOMPARE(pinSecret->echoMode(), QLineEdit::Password);
    QCOMPARE(pinSecret->text(), QStringLiteral("482910"));
    QVERIFY(pinShow->isEnabled());
    pinShow->click();
    QCOMPARE(pinSecret->echoMode(), QLineEdit::Normal);
    pinSecret->setFocus();
    pinSecret->setCursorPosition(pinSecret->text().size());
    QTest::keyClicks(pinSecret, QStringLiteral("-X"));
    QCOMPARE(pinSecret->text(), QStringLiteral("482910-X"));

    // Multiline protected custom field ("Recovery Codes")
    auto* codesForm = selectCustomRow(QStringLiteral("Recovery Codes"));
    QVERIFY(codesForm);
    auto* codesShow = codesForm->findChild<QPushButton*>(QStringLiteral("customFieldShowMultilineSecret"));
    auto* codesPlain = codesForm->findChild<QPlainTextEdit*>(QStringLiteral("customFieldPlainValue"));
    auto* codesHide = codesForm->findChild<QPushButton*>(QStringLiteral("customFieldHideMultilineSecret"));
    QVERIFY(codesShow && codesPlain && codesHide);
    QVERIFY(codesShow->isVisibleTo(codesForm) && codesShow->isEnabled());
    codesShow->click();
    QApplication::processEvents();
    QVERIFY(codesPlain->isVisibleTo(codesForm));
    QCOMPARE(codesPlain->toPlainText(), QStringLiteral("CODE-1\nCODE-2\nCODE-3"));
    codesPlain->setPlainText(QStringLiteral("CODE-1\nCODE-2\nCODE-3\nCODE-4"));
    codesHide->click();
    QApplication::processEvents();
    QVERIFY(!codesPlain->isVisibleTo(codesForm));
    codesShow->click();
    QApplication::processEvents();
    QCOMPARE(codesPlain->toPlainText(), QStringLiteral("CODE-1\nCODE-2\nCODE-3\nCODE-4"));

    // Protecting a multiline unprotected custom field preserves newlines
    auto* multiForm = selectCustomRow(QStringLiteral("MultiPlain"));
    QVERIFY(multiForm);
    auto* multiProtect = multiForm->findChild<QCheckBox*>(QStringLiteral("customFieldProtect"));
    auto* multiShow = multiForm->findChild<QPushButton*>(QStringLiteral("customFieldShowMultilineSecret"));
    auto* multiPlain = multiForm->findChild<QPlainTextEdit*>(QStringLiteral("customFieldPlainValue"));
    QVERIFY(multiProtect && multiShow && multiPlain);
    QCOMPARE(multiPlain->toPlainText(), QStringLiteral("LineA\nLineB"));
    multiProtect->click();
    QApplication::processEvents();
    QVERIFY(multiShow->isVisibleTo(multiForm));
    multiShow->click();
    QApplication::processEvents();
    QCOMPARE(multiPlain->toPlainText(), QStringLiteral("LineA\nLineB"));

    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    saveDbBtn->trigger();
    QTRY_VERIFY(!saveDbBtn->isEnabled());

    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* saved = reopened.rootGroup()->findEntryByUuid(mainId);
        QVERIFY(saved);
        QCOMPARE(saved->password(), QStringLiteral("OrigPass!123_v2"));
        QCOMPARE(saved->attributes()->value(QStringLiteral("CVV")), QStringLiteral("999"));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("CVV")));
        QCOMPARE(saved->attributes()->value(QStringLiteral("PIN")), QStringLiteral("1357"));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("PIN")));
        QCOMPARE(saved->attributes()->value(QStringLiteral("Recovery PIN")), QStringLiteral("482910-X"));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("Recovery PIN")));
        QCOMPARE(saved->attributes()->value(QStringLiteral("Recovery Codes")),
                 QStringLiteral("CODE-1\nCODE-2\nCODE-3\nCODE-4"));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("Recovery Codes")));
        QCOMPARE(saved->attributes()->value(QStringLiteral("MultiPlain")), QStringLiteral("LineA\nLineB"));
        QVERIFY(saved->attributes()->isProtected(QStringLiteral("MultiPlain")));
    }

    // 3. Unprotecting an existing protected custom field reveals value immediately and saves unprotected
    QVERIFY(openEditor());
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    customFields = editor->findChild<CustomFieldsEditor*>(QStringLiteral("editorCustomFields"));
    saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(customFields && saveEditor);
    cfList = customFields->findChild<QListWidget*>(QStringLiteral("customFieldsList"));
    cfStack = customFields->findChild<QStackedWidget*>();
    QVERIFY(cfList && cfStack);

    pinForm = selectCustomRow(QStringLiteral("Recovery PIN"));
    QVERIFY(pinForm);
    auto* pinProtect = pinForm->findChild<QCheckBox*>(QStringLiteral("customFieldProtect"));
    auto* pinPlain = pinForm->findChild<QPlainTextEdit*>(QStringLiteral("customFieldPlainValue"));
    QVERIFY(pinProtect && pinPlain && pinProtect->isChecked());
    pinProtect->click();
    QApplication::processEvents();
    QCOMPARE(pinPlain->toPlainText(), QStringLiteral("482910-X"));
    QVERIFY(editor->isDirty());

    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    saveDbBtn->trigger();
    QTRY_VERIFY(!saveDbBtn->isEnabled());

    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* saved = reopened.rootGroup()->findEntryByUuid(mainId);
        QVERIFY(saved);
        QCOMPARE(saved->attributes()->value(QStringLiteral("Recovery PIN")), QStringLiteral("482910-X"));
        QVERIFY(!saved->attributes()->isProtected(QStringLiteral("Recovery PIN")));
    }

    // 4. Protected standard Notes field can be shown & edited directly, and Lock wipes open editor immediately
    QVERIFY(selectByTitle(QStringLiteral("Protected Notes Entry")));
    QVERIFY(openEditor());
    editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* showNotes = editor->findChild<QPushButton*>(QStringLiteral("editorShowNotes"));
    auto* notesEdit = editor->findChild<QPlainTextEdit*>(QStringLiteral("editorNotes"));
    saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(showNotes && notesEdit && saveEditor);
    QVERIFY(!notesEdit->isVisibleTo(editor));
    showNotes->click();
    QApplication::processEvents();
    QVERIFY(notesEdit->isVisibleTo(editor));
    QCOMPARE(notesEdit->toPlainText(), QStringLiteral("Secret Line 1\nSecret Line 2"));
    notesEdit->setPlainText(QStringLiteral("Secret Line 1\nSecret Line 2\nUpdated"));
    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    saveDbBtn->trigger();
    QTRY_VERIFY(!saveDbBtn->isEnabled());

    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        const auto* savedNotes = reopened.rootGroup()->findEntryByUuid(notesId);
        QVERIFY(savedNotes);
        QCOMPARE(savedNotes->notes(), QStringLiteral("Secret Line 1\nSecret Line 2\nUpdated"));
        QVERIFY(savedNotes->attributes()->isProtected(EntryAttributes::NotesKey));
    }

    QVERIFY(openEditor());
    QVERIFY(m_window->findChild<EntryEditorWidget*>());
    m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"))->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());
}

void TestModernGui::testRemoteProcessPropagatesSshAuthSock()
{
#if defined(KPXC_FEATURE_SSHAGENT) && !defined(Q_OS_WIN)
    const bool oldEnabled = sshAgent()->isEnabled();
    QString oldOverride = sshAgent()->authSockOverride();
    const auto restoreAgent = qScopeGuard([&] {
        sshAgent()->setAuthSockOverride(oldOverride);
        sshAgent()->setEnabled(oldEnabled);
    });

    const QString expectedSock = m_dir.filePath(QStringLiteral("fake-ssh-agent.sock"));
    QString sockToSet = expectedSock;
    sshAgent()->setAuthSockOverride(sockToSet);
    sshAgent()->setEnabled(true);

    {
        // By default, SSH_AUTH_SOCK must NOT be forwarded to custom commands
        RemoteProcess defaultProc(this);
        defaultProc.start(QStringLiteral("printenv SSH_AUTH_SOCK"));
        QVERIFY(defaultProc.waitForFinished(5000));
        QVERIFY(defaultProc.exitCode() != 0 || defaultProc.readOutput().trimmed().isEmpty());
    }

    RemoteProcess proc(this);
    proc.setForwardSshAgent(true);
    proc.start(QStringLiteral("printenv SSH_AUTH_SOCK"));
    QVERIFY(proc.waitForFinished(5000));
    QCOMPARE(proc.exitCode(), 0);
    QCOMPARE(proc.readOutput().trimmed(), expectedSock);
#else
    QSKIP("SSH Agent socket propagation test requires non-Windows SSHAgent support");
#endif
}

void TestModernGui::testMalformedPemKeysAreRejected()
{
#ifdef KPXC_FEATURE_SSHAGENT
    const auto toPem = [](const QByteArray& der, const QByteArray& type) {
        return "-----BEGIN " + type + " PRIVATE KEY-----\n" + der.toBase64() + "\n-----END " + type
               + " PRIVATE KEY-----\n";
    };
    const auto accepted = [&toPem](const QByteArray& der, const QByteArray& type) {
        OpenSSHKey key;
        return key.parsePKCS1PEM(toPem(der, type));
    };

    const Botan::RSA_PrivateKey rsa(Botan::system_rng(), 2048);
    const auto bits = rsa.private_key_bits();
    const QByteArray der(reinterpret_cast<const char*>(bits.data()), static_cast<int>(bits.size()));
    QVERIFY(accepted(der, "RSA"));

    // Every truncated copy of a valid key is refused
    for (int size = 1; size < der.size(); size += 7) {
        QVERIFY2(!accepted(der.left(size), "RSA"), qPrintable(QString::number(size)));
    }

    // Integers claiming to be far larger than the data are refused without allocating that much
    const auto hugeInteger = QByteArray::fromHex("300e02010002847fffffff4142");
    QVERIFY(!accepted(hugeInteger, "RSA"));
    QVERIFY(!accepted(hugeInteger, "DSA"));

    // Too few integers, and a negative integer
    QVERIFY(!accepted(QByteArray::fromHex("3006020100020103"), "RSA"));
    QVERIFY(!accepted(QByteArray::fromHex("3012020100020103020103020103020103020181"), "DSA"));
    // The same structure is fine for DSA when all five integers are positive
    QVERIFY(accepted(QByteArray::fromHex("3012020100020103020103020103020103020103"), "DSA"));
#else
    QSKIP("Requires SSH Agent support");
#endif
}

void TestModernGui::testRemoteDownloadUsesPrivateFolder()
{
#ifdef Q_OS_UNIX
    const auto oldTmpDir = qgetenv("TMPDIR");
    const auto restoreTmpDir = qScopeGuard([&oldTmpDir] {
        if (oldTmpDir.isNull()) {
            qunsetenv("TMPDIR");
        } else {
            qputenv("TMPDIR", oldTmpDir);
        }
    });
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const auto tmpPath = dir.filePath(QStringLiteral("with a space"));
    QVERIFY(QDir().mkpath(tmpPath));
    qputenv("TMPDIR", QFile::encodeName(tmpPath));

    const auto sourcePath = dir.filePath(QStringLiteral("source.kdbx"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("vault"), 5);
    source.close();
    QVERIFY(source.setPermissions(QFileDevice::ReadOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther));

    RemoteParams params;
    params.downloadCommand = QStringLiteral("cp \"%1\" {TEMP_DATABASE}").arg(sourcePath);
    params.downloadTimeoutMsec = 5000;
    RemoteHandler handler;
    const auto first = handler.download(&params);
    QVERIFY2(first.success, qPrintable(first.errorMessage));
    const auto second = handler.download(&params);
    QVERIFY2(second.success, qPrintable(second.errorMessage));
    QVERIFY(first.filePath != second.filePath);

    for (const auto& path : {first.filePath, second.filePath}) {
        QVERIFY(path.startsWith(tmpPath));
        const auto folder = QFileInfo(path).absolutePath();
        QVERIFY(folder != tmpPath);
        struct stat info = {};
        QCOMPARE(::stat(QFile::encodeName(folder).constData(), &info), 0);
        QCOMPARE(info.st_mode & 0777, 0700u);
    }

    // The same path reaches the upload command as one argument
    const auto uploadedPath = dir.filePath(QStringLiteral("uploaded.kdbx"));
    params.uploadCommand = QStringLiteral("cp {TEMP_DATABASE} \"%1\"").arg(uploadedPath);
    params.uploadTimeoutMsec = 5000;
    const auto uploaded = handler.upload(first.filePath, &params);
    QVERIFY2(uploaded.success, qPrintable(uploaded.errorMessage));
    QVERIFY(QFile::exists(uploadedPath));
#else
    QSKIP("Requires Unix file permissions");
#endif
}

void TestModernGui::testBrowserPromptsShowNamesLiterally()
{
#ifdef KPXC_FEATURE_BROWSER
    auto db = QSharedPointer<Database>::create();
    QString promptText;
    handleNextMessageBox([&promptText](QMessageBox* box) {
        promptText = box->text();
        box->reject();
    });
    const auto result = browserService()->createNewGroup(QStringLiteral("<b>Markup</b>"), db);
    QVERIFY(result.isEmpty());
    QVERIFY2(promptText.contains(QStringLiteral("&lt;b&gt;Markup&lt;/b&gt;")), qPrintable(promptText));
#else
    QSKIP("Requires browser support");
#endif
}

void TestModernGui::testProxyForwardsNonAsciiText()
{
#if defined(KPXC_FEATURE_BROWSER) && defined(Q_OS_LINUX)
    const auto proxyPath = QDir(QCoreApplication::applicationDirPath())
                               .absoluteFilePath(QStringLiteral("../../src/proxy/keepassxc-proxy"));
    if (!QFile::exists(proxyPath)) {
        QSKIP("The proxy has not been built");
    }

    // The proxy finds the app's socket through XDG_RUNTIME_DIR
    QTemporaryDir runtimeDir;
    QVERIFY(runtimeDir.isValid());
    const auto socketFolder = runtimeDir.filePath(QStringLiteral("app/org.keepassxc.KeePassXC"));
    QVERIFY(QDir().mkpath(socketFolder));
    QLocalServer server;
    QVERIFY(server.listen(socketFolder + QStringLiteral("/org.keepassxc.KeePassXC.BrowserServer")));

    QProcess proxy;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("XDG_RUNTIME_DIR"), runtimeDir.path());
    proxy.setProcessEnvironment(environment);
    proxy.start(proxyPath, {});
    QVERIFY(proxy.waitForStarted(5000));
    const auto stopProxy = qScopeGuard([&proxy] {
        proxy.closeWriteChannel();
        if (!proxy.waitForFinished(5000)) {
            proxy.kill();
            proxy.waitForFinished(5000);
        }
    });
    QTRY_VERIFY(server.hasPendingConnections());
    auto* socket = server.nextPendingConnection();

    const auto message = QStringLiteral("{\"name\":\"Zoë, Ігор, 日本\"}").toUtf8();
    const auto length = static_cast<quint32>(message.size());
    proxy.write(reinterpret_cast<const char*>(&length), sizeof(length));
    proxy.write(message);
    QTRY_COMPARE(socket->bytesAvailable(), message.size());
    QCOMPARE(socket->readAll(), message);
#else
    QSKIP("Requires browser support on Linux");
#endif
}

void TestModernGui::testProxyExitsWhenAppCloses()
{
#if defined(KPXC_FEATURE_BROWSER) && defined(Q_OS_LINUX)
    const auto proxyPath = QDir(QCoreApplication::applicationDirPath())
                               .absoluteFilePath(QStringLiteral("../../src/proxy/keepassxc-proxy"));
    if (!QFile::exists(proxyPath)) {
        QSKIP("The proxy has not been built");
    }

    // The proxy finds the app's socket through XDG_RUNTIME_DIR
    QTemporaryDir runtimeDir;
    QVERIFY(runtimeDir.isValid());
    const auto socketFolder = runtimeDir.filePath(QStringLiteral("app/org.keepassxc.KeePassXC"));
    QVERIFY(QDir().mkpath(socketFolder));
    QLocalServer server;
    QVERIFY(server.listen(socketFolder + QStringLiteral("/org.keepassxc.KeePassXC.BrowserServer")));

    QProcess proxy;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("XDG_RUNTIME_DIR"), runtimeDir.path());
    proxy.setProcessEnvironment(environment);
    proxy.start(proxyPath, {});
    QVERIFY(proxy.waitForStarted(5000));
    const auto stopProxy = qScopeGuard([&proxy] {
        proxy.closeWriteChannel();
        if (!proxy.waitForFinished(5000)) {
            proxy.kill();
            proxy.waitForFinished(5000);
        }
    });
    QTRY_VERIFY(server.hasPendingConnections());
    auto* socket = server.nextPendingConnection();

    // The browser reconnects only when the proxy exits, even though its input is still open
    socket->disconnectFromServer();
    QVERIFY(proxy.waitForFinished(5000));
    QCOMPARE(proxy.exitStatus(), QProcess::NormalExit);
#else
    QSKIP("Requires browser support on Linux");
#endif
}

void TestModernGui::testFirefoxHostFilesFollowTheApp()
{
#if defined(KPXC_FEATURE_BROWSER) && defined(Q_OS_LINUX)
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const auto oldHome = qgetenv("HOME");
    const auto restoreHome = qScopeGuard([&oldHome] { qputenv("HOME", oldHome); });
    qputenv("HOME", home.path().toLocal8Bit());

    const QDir hosts(home.filePath(QStringLiteral(".mozilla/native-messaging-hosts")));
    QVERIFY(QDir().mkpath(hosts.path()));
    const auto extensionHost = hosts.filePath(QStringLiteral("io.github.wmdanor.keepasswm.json"));
    const auto upstreamHost = hosts.filePath(QStringLiteral("org.keepassxc.keepassxc_browser.json"));
    const auto readHost = [](const QString& path) {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
    };

    // Nothing is written for a browser that was never set up
    NativeMessageInstaller installer;
    installer.updateBinaryPaths();
    QVERIFY(hosts.isEmpty());

    // The extension's install script wrote a path to an AppImage that has since been replaced
    QFile file(extensionHost);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(R"({"name":"io.github.wmdanor.keepasswm","path":"/removed/KeePassWM.AppImage","type":"stdio"})");
    file.close();
    QVERIFY(installer.isBrowserEnabled(BrowserShared::SupportedBrowsers::FIREFOX));

    installer.updateBinaryPaths();
    auto host = readHost(extensionHost);
    QCOMPARE(host["path"].toString(), installer.getProxyPath());
    QCOMPARE(host["name"].toString(), QStringLiteral("io.github.wmdanor.keepasswm"));
    QCOMPARE(host["allowed_extensions"].toArray(), QJsonArray{QStringLiteral("keepasswm@wmdanor.dev")});
    host = readHost(upstreamHost);
    QCOMPARE(host["path"].toString(), installer.getProxyPath());
    QCOMPARE(host["allowed_extensions"].toArray(), QJsonArray{QStringLiteral("keepassxc-browser@keepassxc.org")});

    installer.setBrowserEnabled(BrowserShared::SupportedBrowsers::FIREFOX, false);
    QVERIFY(hosts.isEmpty());
#else
    QSKIP("Requires browser support on Linux");
#endif
}

void TestModernGui::testChromiumHostFilesFollowTheApp()
{
#if defined(KPXC_FEATURE_BROWSER) && defined(Q_OS_LINUX)
    QTemporaryDir config;
    QVERIFY(config.isValid());
    const bool hadConfigHome = qEnvironmentVariableIsSet("XDG_CONFIG_HOME");
    const auto oldConfigHome = qgetenv("XDG_CONFIG_HOME");
    const auto restoreConfigHome = qScopeGuard([&] {
        if (hadConfigHome) {
            qputenv("XDG_CONFIG_HOME", oldConfigHome);
        } else {
            qunsetenv("XDG_CONFIG_HOME");
        }
    });
    qputenv("XDG_CONFIG_HOME", config.path().toLocal8Bit());

    const QDir hosts(config.filePath(QStringLiteral("chromium/NativeMessagingHosts")));
    QVERIFY(QDir().mkpath(hosts.path()));
    const auto extensionHost = hosts.filePath(QStringLiteral("io.github.wmdanor.keepasswm.json"));
    const auto upstreamHost = hosts.filePath(QStringLiteral("org.keepassxc.keepassxc_browser.json"));
    const auto readHost = [](const QString& path) {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
    };

    // The extension's install script wrote a path to an AppImage that has since been replaced
    QFile file(extensionHost);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(R"({"name":"io.github.wmdanor.keepasswm","path":"/removed/KeePassWM.AppImage","type":"stdio"})");
    file.close();

    NativeMessageInstaller installer;
    QVERIFY(installer.isBrowserEnabled(BrowserShared::SupportedBrowsers::CHROMIUM));
    QVERIFY(!installer.isBrowserEnabled(BrowserShared::SupportedBrowsers::BRAVE));
    installer.setBrowserEnabled(BrowserShared::SupportedBrowsers::CHROMIUM, true);

    auto host = readHost(extensionHost);
    QCOMPARE(host["path"].toString(), installer.getProxyPath());
    QCOMPARE(host["name"].toString(), QStringLiteral("io.github.wmdanor.keepasswm"));
    QCOMPARE(host["allowed_origins"].toArray(),
             QJsonArray{QStringLiteral("chrome-extension://mmcienfgemainnfncakgjkfbjjnihbnh/")});
    QVERIFY(!host.contains("allowed_extensions"));

    // The KeePassWM extension gets no access through the host of KeePassXC-Browser, and the other way round
    host = readHost(upstreamHost);
    QCOMPARE(host["path"].toString(), installer.getProxyPath());
    QVERIFY(!host["allowed_origins"].toArray().contains(
        QStringLiteral("chrome-extension://mmcienfgemainnfncakgjkfbjjnihbnh/")));

    installer.setBrowserEnabled(BrowserShared::SupportedBrowsers::CHROMIUM, false);
    QVERIFY(hosts.isEmpty());

    // Brave Origin has its own profile folder, which is only used if that edition is installed
    const auto brave = BrowserShared::SupportedBrowsers::BRAVE;
    const QString originProfile = config.filePath(QStringLiteral("BraveSoftware/Brave-Origin"));
    installer.setBrowserEnabled(brave, true);
    QVERIFY(!QFileInfo::exists(originProfile));
    QVERIFY(QDir().mkpath(originProfile));
    installer.updateBinaryPaths();
    const QDir braveHosts(config.filePath(QStringLiteral("BraveSoftware/Brave-Browser/NativeMessagingHosts")));
    const QDir originHosts(originProfile + QStringLiteral("/NativeMessagingHosts"));
    QCOMPARE(originHosts.entryList(QDir::Files).size(), 2);
    for (const auto& name : originHosts.entryList(QDir::Files)) {
        QCOMPARE(readHost(originHosts.filePath(name)), readHost(braveHosts.filePath(name)));
    }
    installer.setBrowserEnabled(brave, false);
    QVERIFY(braveHosts.isEmpty());
    QVERIFY(originHosts.isEmpty());
#else
    QSKIP("Requires browser support on Linux");
#endif
}

void TestModernGui::testSshKeyTemplateWorkflow()
{
#ifdef KPXC_FEATURE_SSHAGENT
    const bool oldSshEnabled = sshAgent()->isEnabled();
    QString oldSockOverride = sshAgent()->authSockOverride();
    const auto restoreSsh = qScopeGuard([&] {
        sshAgent()->setAuthSockOverride(oldSockOverride);
        sshAgent()->setEnabled(oldSshEnabled);
    });
    QString clearedOverride;
    sshAgent()->setAuthSockOverride(clearedOverride);
    sshAgent()->setEnabled(true);

    const QString path = createDisposableVault(QStringLiteral("modern-ssh-template.kdbx"));
    m_window->openDatabase(path, QStringLiteral("disposable"));

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* tmplBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    auto* saveDbBtn = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(pages && groups && tmplBtn && tmplBtn->menu() && saveDbBtn);
    QTRY_COMPARE(pages->currentIndex(), 1);

    // 1. Sidebar lists SSH Key type and + New dropdown includes SSH Key template action
    QVERIFY(findSidebarItem(groups, QStringLiteral("SSH Key")) != nullptr);
    QMetaObject::invokeMethod(tmplBtn->menu(), "aboutToShow", Qt::DirectConnection);
    auto* sshAction = tmplBtn->menu()->findChild<QAction*>(QStringLiteral("actionNewTemplate_SSH Key"));
    QVERIFY(sshAction != nullptr);
    sshAction->trigger();
    QApplication::processEvents();

    // 2. Verify native SSH Key editor defaults and tucked extra login fields
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* sshPanel = editor->findChild<QWidget*>(QStringLiteral("editorSshKeyPanel"));
    auto* enableCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorSshEnableCheck"));
    auto* addOpenCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorSshAddOnOpenCheck"));
    auto* removeCloseCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorSshRemoveOnCloseCheck"));
    auto* showLoginCheck = editor->findChild<QCheckBox*>(QStringLiteral("editorShowLoginFields"));
    auto* usernameEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    auto* urlEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUrl"));
    auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
    auto* keyTypeEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Key Type"));
    auto* fpEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Fingerprint"));
    auto* pubEdit = editor->findChild<QPlainTextEdit*>(QStringLiteral("editorTemplateField_Public Key"));
    auto* statusLbl = editor->findChild<QLabel*>(QStringLiteral("editorSshKeyStatus"));
    QVERIFY(sshPanel && enableCheck && addOpenCheck && removeCloseCheck && showLoginCheck);
    QVERIFY(usernameEdit && urlEdit && titleEdit && keyTypeEdit && fpEdit && pubEdit && statusLbl);

    QVERIFY(sshPanel->isVisibleTo(editor));
    QVERIFY(enableCheck->isChecked());
    QVERIFY(addOpenCheck->isChecked());
    QVERIFY(removeCloseCheck->isChecked());
    QVERIFY(showLoginCheck->isVisibleTo(editor));
    QVERIFY(!showLoginCheck->isChecked());
    QVERIFY(!usernameEdit->isVisibleTo(editor));
    QVERIFY(!urlEdit->isVisibleTo(editor));

    bool foundPassphraseLabel = false;
    for (auto* lbl : editor->findChildren<QLabel*>()) {
        if (lbl->isVisibleTo(editor) && lbl->text().contains(QStringLiteral("Passphrase"))) {
            foundPassphraseLabel = true;
            break;
        }
    }
    QVERIFY(foundPassphraseLabel);

    // 3. Inline Generate Key creates Ed25519 key and populates template metadata automatically
    auto* genBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSshGenerateButton"));
    auto* genDrawer = editor->findChild<QWidget*>(QStringLiteral("editorSshGenDrawer"));
    auto* genType = editor->findChild<QComboBox*>(QStringLiteral("editorSshGenType"));
    auto* genComment = editor->findChild<QLineEdit*>(QStringLiteral("editorSshGenComment"));
    auto* genConfirm = editor->findChild<QPushButton*>(QStringLiteral("editorSshGenConfirmButton"));
    QVERIFY(genBtn && genDrawer && genType && genComment && genConfirm);

    genBtn->click();
    QVERIFY(genDrawer->isVisibleTo(editor));
    const int edIdx = genType->findData(QStringLiteral("ed25519"));
    QVERIFY(edIdx >= 0);
    genType->setCurrentIndex(edIdx);
    genComment->setText(QStringLiteral("test@example.com"));
    genConfirm->click();
    QApplication::processEvents();

    const QString generatedFp = fpEdit->text().trimmed();
    QCOMPARE(keyTypeEdit->text(), QStringLiteral("ssh-ed25519"));
    QVERIFY(generatedFp.startsWith(QStringLiteral("SHA256:")));
    QVERIFY(pubEdit->toPlainText().trimmed().startsWith(QStringLiteral("ssh-ed25519 ")));
    QVERIFY(pubEdit->toPlainText().contains(QStringLiteral("test@example.com")));
    QVERIFY(statusLbl->text().contains(QStringLiteral("SHA256:")));

    titleEdit->setFocus();
    QTest::keyClicks(titleEdit, QStringLiteral("Deploy SSH Key"));
    urlEdit->setText(QStringLiteral("ssh://deploy.example.com:8022"));
    auto* saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(saveEditor);
    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    // Save DB and verify materialized /Templates/SSH Key + KeeAgent.settings persistence
    QVERIFY(saveDbBtn->isEnabled());
    saveDbBtn->trigger();
    QTRY_VERIFY(!saveDbBtn->isEnabled());
    {
        Database reopened;
        QString err;
        QVERIFY2(reopened.open(path, m_key, &err), qPrintable(err));
        QVERIFY(reopened.rootGroup()->findEntryByPath(QStringLiteral("/Templates/SSH Key")) != nullptr);
        const auto* saved = reopened.rootGroup()->findEntryByPath(QStringLiteral("/Deploy SSH Key"));
        QVERIFY(saved);
        QCOMPARE(saved->attributes()->value(QStringLiteral("Fingerprint")), generatedFp);
        QVERIFY(saved->attachments()->hasKey(QStringLiteral("id_ed25519")));
        QVERIFY(saved->attachments()->hasKey(QStringLiteral("KeeAgent.settings")));
    }

    // 4. Detail view shows 1Password-style SSH Key card, hides KeeAgent.settings, and guards Private Key
    auto* sshCard = m_window->findChild<QFrame*>(QStringLiteral("detailSshKeyCard"));
    auto* statusPill = m_window->findChild<QLabel*>(QStringLiteral("detailSshAgentStatusPill"));
    auto* addAgentBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshAddButton"));
    auto* removeAgentBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshRemoveButton"));
    auto* copyPubBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshCopyPublicKeyButton"));
    auto* savePubBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshSavePublicKeyButton"));
    auto* copyCfgBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshCopyConfigButton"));
    auto* privVal = m_window->findChild<QLabel*>(QStringLiteral("detailSshPrivateKeyValue"));
    auto* revealPrivBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshRevealPrivateKeyButton"));
    auto* copyPrivBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshCopyPrivateKeyButton"));
    auto* savePrivBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshSavePrivateKeyButton"));
    QVERIFY(sshCard && statusPill && addAgentBtn && removeAgentBtn);
    QVERIFY(copyPubBtn && savePubBtn && copyCfgBtn && privVal && revealPrivBtn && copyPrivBtn && savePrivBtn);

    QCOMPARE(privVal->text(), QStringLiteral("••••"));
    revealPrivBtn->click();
    QVERIFY(privVal->text().contains(QStringLiteral("-----BEGIN OPENSSH PRIVATE KEY-----")));
    revealPrivBtn->click();
    QCOMPARE(privVal->text(), QStringLiteral("••••"));

    QVERIFY(!m_window->findChild<QWidget*>(QStringLiteral("viewAttachmentsCard")));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentSave_KeeAgent.settings")));
    QVERIFY(!m_window->findChild<QPushButton*>(QStringLiteral("viewAttachmentPreview_KeeAgent.settings")));

    QApplication::clipboard()->clear();
    copyPubBtn->click();
    QTRY_VERIFY(QApplication::clipboard()->text().startsWith(QStringLiteral("ssh-ed25519 ")));

    copyCfgBtn->click();
    QTRY_VERIFY(QApplication::clipboard()->text().contains(QStringLiteral("IdentityFile ~/.ssh/")));
    QVERIFY(QApplication::clipboard()->text().contains(QStringLiteral("IdentitiesOnly yes")));
    QVERIFY(QApplication::clipboard()->text().contains(QStringLiteral("Host deploy.example.com\n")));
    QVERIFY(QApplication::clipboard()->text().contains(QStringLiteral("    Port 8022\n")));

    copyPrivBtn->click();
    QTRY_VERIFY(QApplication::clipboard()->text().contains(QStringLiteral("-----BEGIN OPENSSH PRIVATE KEY-----")));

    // 5. Re-open editor -> Paste Key rejects malformed input cleanly, then accepts valid PEM and wipes paste buffer
    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);

    editor = m_window->findChild<EntryEditorWidget*>();
    auto* pasteToggle = editor->findChild<QPushButton*>(QStringLiteral("editorSshPasteToggle"));
    auto* pasteDrawer = editor->findChild<QWidget*>(QStringLiteral("editorSshPasteDrawer"));
    auto* pasteEdit = editor->findChild<QPlainTextEdit*>(QStringLiteral("editorSshPasteEdit"));
    auto* pasteConfirm = editor->findChild<QPushButton*>(QStringLiteral("editorSshPasteConfirmButton"));
    auto* errLbl = editor->findChild<QLabel*>(QStringLiteral("editorError"));
    fpEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_Fingerprint"));
    pubEdit = editor->findChild<QPlainTextEdit*>(QStringLiteral("editorTemplateField_Public Key"));
    QVERIFY(pasteToggle && pasteDrawer && pasteEdit && pasteConfirm && errLbl && fpEdit && pubEdit);

    pasteToggle->click();
    QVERIFY(pasteDrawer->isVisibleTo(editor));
    pasteEdit->setPlainText(QStringLiteral("not-a-valid-openssh-key"));
    pasteConfirm->click();
    QApplication::processEvents();
    QVERIFY(errLbl->isVisibleTo(editor));
    QVERIFY(!errLbl->text().isEmpty());
    QCOMPARE(fpEdit->text().trimmed(), generatedFp);

    OpenSSHKey rotatedKey;
    QVERIFY(OpenSSHKeyGen::generateEd25519(rotatedKey));
    rotatedKey.setComment(QStringLiteral("rotated@example.com"));
    const QString rotatedFp = rotatedKey.fingerprint();
    QString rotatedPem = rotatedKey.privateKey();
    rotatedKey.clearPrivate();

    pasteEdit->setPlainText(rotatedPem);
    rotatedPem.fill(QChar(0));
    pasteConfirm->click();
    QApplication::processEvents();
    QVERIFY(pasteEdit->toPlainText().isEmpty());
    QCOMPARE(fpEdit->text().trimmed(), rotatedFp);
    QVERIFY(pubEdit->toPlainText().contains(QStringLiteral("rotated@example.com")));

    saveEditor = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
    QVERIFY(saveEditor);
    saveEditor->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

    auto* fpView = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Fingerprint"));
    QVERIFY(fpView);
    QCOMPARE(fpView->text().trimmed(), rotatedFp);

    // 6. Lock wipes SSH secrets and detail/editor panels cleanly
    auto* lockBtn = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
    QVERIFY(lockBtn);
    lockBtn->trigger();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(!m_window->findChild<QFrame*>(QStringLiteral("detailSshKeyCard")));
    QVERIFY(!m_window->findChild<EntryEditorWidget*>());
    QVERIFY(QApplication::clipboard()->text().isEmpty());
#else
    QSKIP("SSH Key template workflow test requires KPXC_FEATURE_SSHAGENT");
#endif
}

void TestModernGui::testManagedSshAgentSettingsAndIntegration()
{
#if defined(KPXC_FEATURE_SSHAGENT) && !defined(Q_OS_WIN)
    if (ManagedSSHAgent::findSshAgentBinary().isEmpty()) {
        QSKIP("ssh-agent binary not available");
    }

    const bool oldEnabled = sshAgent()->isEnabled();
    const bool oldManaged = sshAgent()->useManagedAgent();
    QString oldOverride = sshAgent()->authSockOverride();
    const bool hadXdg = qEnvironmentVariableIsSet("XDG_RUNTIME_DIR");
    const QByteArray oldXdg = qgetenv("XDG_RUNTIME_DIR");

    const QString xdgRuntimeDir = m_dir.filePath(QStringLiteral("xdg-rt"));
    QVERIFY(QDir().mkpath(xdgRuntimeDir));
    QVERIFY(
        QFile::setPermissions(xdgRuntimeDir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
    qputenv("XDG_RUNTIME_DIR", QFile::encodeName(xdgRuntimeDir));

    const auto restore = qScopeGuard([&] {
        sshAgent()->setEnabled(false);
        sshAgent()->setUseManagedAgent(oldManaged);
        sshAgent()->setAuthSockOverride(oldOverride);
        sshAgent()->setEnabled(oldEnabled);
        if (hadXdg) {
            qputenv("XDG_RUNTIME_DIR", oldXdg);
        } else {
            qunsetenv("XDG_RUNTIME_DIR");
        }
        QApplication::clipboard()->clear();
    });

    sshAgent()->setEnabled(false);
    sshAgent()->setUseManagedAgent(false);

    // 1. Settings UI toggles managed mode, disables manual override, copies config, and starts managed agent
    AgentSettingsWidget settingsWidget;
    settingsWidget.loadSettings();

    auto* enableCheck = settingsWidget.findChild<QCheckBox*>(QStringLiteral("enableSSHAgentCheckBox"));
    auto* managedCheck = settingsWidget.findChild<QCheckBox*>(QStringLiteral("useManagedAgentCheckBox"));
    auto* managedPanel = settingsWidget.findChild<QWidget*>(QStringLiteral("managedAgentWidget"));
    auto* copyConfigBtn = settingsWidget.findChild<QPushButton*>(QStringLiteral("copyManagedAgentConfigButton"));
    auto* sockOverrideEdit = settingsWidget.findChild<QLineEdit*>(QStringLiteral("sshAuthSockOverrideEdit"));
    auto* sockValueLabel = settingsWidget.findChild<QLabel*>(QStringLiteral("sshAuthSockLabel"));
    QVERIFY(enableCheck && managedCheck && managedPanel && copyConfigBtn && sockOverrideEdit && sockValueLabel);

    enableCheck->setChecked(true);
    managedCheck->setChecked(true);
    QApplication::processEvents();
    QVERIFY(managedPanel->isVisibleTo(&settingsWidget));
    QVERIFY(!sockOverrideEdit->isEnabled());

    copyConfigBtn->click();
    QCOMPARE(QApplication::clipboard()->text(),
             QStringLiteral("Host *\n    IdentityAgent \"%1\"\n").arg(sshAgent()->managedIdentityAgentConfigValue()));

    settingsWidget.saveSettings();
    QVERIFY(sshAgent()->isEnabled());
    QVERIFY(sshAgent()->useManagedAgent());
    QVERIFY(sshAgent()->isManagedAgentRunning());
    const QString managedSock = sshAgent()->managedSocketPath();
    QVERIFY(managedSock.startsWith(xdgRuntimeDir + QLatin1Char('/')));
    QVERIFY(QFileInfo::exists(managedSock));

    settingsWidget.loadSettings();
    QCOMPARE(sockValueLabel->text(), managedSock);

    // 2. RemoteProcess strips SSH_AUTH_SOCK by default and receives managed SSH_AUTH_SOCK when opted in
    {
        RemoteProcess defaultProc(this);
        defaultProc.start(QStringLiteral("printenv SSH_AUTH_SOCK"));
        QVERIFY(defaultProc.waitForFinished(5000));
        QVERIFY(defaultProc.exitCode() != 0 || defaultProc.readOutput().trimmed().isEmpty());

        RemoteProcess proc(this);
        proc.setForwardSshAgent(true);
        proc.start(QStringLiteral("printenv SSH_AUTH_SOCK"));
        QVERIFY(proc.waitForFinished(5000));
        QCOMPARE(proc.exitCode(), 0);
        QCOMPARE(proc.readOutput().trimmed(), managedSock);
    }

    // 3. Vault unlock loads key into managed agent, detail card reflects Loaded status, and Copy ~/.ssh/config works
    const QString dbPath = m_dir.filePath(QStringLiteral("managed-ssh.kdbx"));
    QUuid entryId;
    OpenSSHKey expectedKey;
    QVERIFY(OpenSSHKeyGen::generateEd25519(expectedKey));
    expectedKey.setComment(QStringLiteral("managed@example.com"));
    QByteArray pemBytes = expectedKey.privateKey().toUtf8();
    const auto pemGuard = qScopeGuard([&pemBytes] {
        pemBytes.fill('\0');
        pemBytes.clear();
    });
    const QString fingerprint = expectedKey.fingerprint();
    const QString pubKey = expectedKey.publicKey().trimmed();
    expectedKey.clearPrivate();

    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Managed Server Key"));
        entry->setIcon(30);
        entry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:ssh-key"));
        entry->attributes()->set(QStringLiteral("Key Type"), QStringLiteral("Ed25519"));
        entry->attributes()->set(QStringLiteral("Fingerprint"), fingerprint);
        entry->attributes()->set(QStringLiteral("Public Key"), pubKey);
        entry->attachments()->set(QStringLiteral("id_ed25519.pem"), pemBytes);

        KeeAgentSettings sshSettings;
        sshSettings.setAllowUseOfSshKey(true);
        sshSettings.setAddAtDatabaseOpen(true);
        sshSettings.setRemoveAtDatabaseClose(true);
        sshSettings.setSelectedType(QStringLiteral("attachment"));
        sshSettings.setAttachmentName(QStringLiteral("id_ed25519.pem"));
        sshSettings.toEntry(entry);
        entry->setGroup(db.rootGroup());
        entryId = entry->uuid();

        QString err;
        QVERIFY2(db.saveAs(dbPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(dbPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(pages && entries);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() >= 1 && entries->currentItem()
                && entries->currentItem()->data(Qt::UserRole).toUuid() == entryId);

    QLabel* statusPill = nullptr;
    QPushButton* copyCfgBtn = nullptr;
    QTRY_VERIFY((statusPill = m_window->findChild<QLabel*>(QStringLiteral("detailSshAgentStatusPill"))) != nullptr
                && (copyCfgBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailSshCopyConfigButton")))
                       != nullptr);
    QCOMPARE(statusPill->text(), QStringLiteral("Loaded in Agent"));

    QApplication::clipboard()->clear();
    copyCfgBtn->click();
    QVERIFY(QApplication::clipboard()->text().contains(
        QStringLiteral("IdentityAgent \"%1\"").arg(sshAgent()->managedIdentityAgentConfigValue())));

    // 4. Lock removes keys from managed agent while keeping agent socket alive until disabled
    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);
    bool stillLoaded = true;
    QVERIFY(sshAgent()->checkIdentity(expectedKey, stillLoaded));
    QVERIFY(!stillLoaded);
    QVERIFY(sshAgent()->isManagedAgentRunning());

    // Replacing the vault with a new or imported one also removes its keys
    m_window->openDatabase(dbPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(sshAgent()->checkIdentity(expectedKey, stillLoaded));
    QVERIFY(stillLoaded);
    auto replacementDb = QSharedPointer<Database>::create();
    QVERIFY(replacementDb->setKey(m_key));
    QVERIFY(QMetaObject::invokeMethod(m_window.get(),
                                      "adoptNewDatabase",
                                      Qt::DirectConnection,
                                      Q_ARG(QSharedPointer<Database>, replacementDb),
                                      Q_ARG(bool, false)));
    QCOMPARE(GuiFrontendHost::activeHost()->activeDatabase(), replacementDb);
    QVERIFY(sshAgent()->checkIdentity(expectedKey, stillLoaded));
    QVERIFY(!stillLoaded);
    replacementDb->markAsClean();
    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);

    // 5. Disabling SSH Agent in Settings stops the managed agent process and unlinks its socket
    enableCheck->setChecked(false);
    settingsWidget.saveSettings();
    QVERIFY(!sshAgent()->isManagedAgentRunning());
    QVERIFY(!QFileInfo::exists(managedSock));

    // 6. Unlock while disabled, then enable managed agent in Settings: key auto-loads immediately
    m_window->openDatabase(dbPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY((statusPill = m_window->findChild<QLabel*>(QStringLiteral("detailSshAgentStatusPill"))) != nullptr);
    QCOMPARE(statusPill->text(), QStringLiteral("Agent disabled"));

    settingsWidget.loadSettings();
    enableCheck->setChecked(true);
    managedCheck->setChecked(true);
    QApplication::processEvents();
    settingsWidget.saveSettings();

    QVERIFY(sshAgent()->isManagedAgentRunning());
    bool reloadedInAgent = false;
    QVERIFY(sshAgent()->checkIdentity(expectedKey, reloadedInAgent) && reloadedInAgent);
    QTRY_VERIFY((statusPill = m_window->findChild<QLabel*>(QStringLiteral("detailSshAgentStatusPill"))) != nullptr
                && statusPill->text() == QStringLiteral("Loaded in Agent"));

    enableCheck->setChecked(false);
    settingsWidget.saveSettings();
    QVERIFY(!sshAgent()->isManagedAgentRunning());
#else
    QSKIP("Managed SSH Agent test requires non-Windows SSHAgent support");
#endif
}

void TestModernGui::testEditorClearSecretsScrubsDraftsAndStagedAttachments()
{
    // SEC-003 (#14): EntryEditorWidget::clearSecrets() must drop cached protected template drafts and staged
    // attachment bytes so they cannot be resurrected (or linger in memory) after cancel/lock.
    const auto path = createDisposableVault(QStringLiteral("sec003-editor.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(pages && entries);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE(entries->count(), 1);
    entries->setCurrentRow(0);
    QApplication::processEvents();

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QApplication::processEvents();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* templateCombo = editor->findChild<QComboBox*>(QStringLiteral("editorTemplateCombo"));
    QVERIFY(templateCombo);
    const int originalIndex = templateCombo->currentIndex();
    const int cardIndex = templateCombo->findText(QStringLiteral("Credit Card"));
    QVERIFY(cardIndex >= 0 && cardIndex != originalIndex);

    const QString draftSecret = QStringLiteral("DraftCvv-Sec003");
    auto cvvEdit = [&]() { return editor->findChild<QLineEdit*>(QStringLiteral("editorTemplateField_CVV")); };

    templateCombo->setCurrentIndex(cardIndex);
    QApplication::processEvents();
    QVERIFY(cvvEdit());
    cvvEdit()->setFocus();
    QTest::keyClicks(cvvEdit(), draftSecret);
    QCOMPARE(cvvEdit()->text(), draftSecret);

    // Positive control: switching away and back restores the protected draft from m_draftTemplateValues.
    templateCombo->setCurrentIndex(originalIndex);
    QApplication::processEvents();
    templateCombo->setCurrentIndex(cardIndex);
    QApplication::processEvents();
    QVERIFY(cvvEdit());
    QCOMPARE(cvvEdit()->text(), draftSecret);
    templateCombo->setCurrentIndex(originalIndex);
    QApplication::processEvents();

    editor->addAttachmentData(QStringLiteral("sec003.bin"), QByteArray("SEC003-ATTACHMENT-BYTES"));
    QVERIFY(editor->buildEdit().attachmentsToAdd.contains(QStringLiteral("sec003.bin")));

    editor->clearSecrets();

    QVERIFY(editor->buildEdit().attachmentsToAdd.isEmpty());
    templateCombo->setCurrentIndex(cardIndex);
    QApplication::processEvents();
    QVERIFY(cvvEdit());
    QVERIFY2(cvvEdit()->text().isEmpty(), qPrintable(cvvEdit()->text()));

    handleNextMessageBox([](QMessageBox* box) {
        if (auto* discard = box->button(QMessageBox::Discard)) {
            discard->click();
        } else {
            box->reject();
        }
    });
    editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
}

void TestModernGui::testModernUpdateDialogAndBanner()
{
#ifndef KPXC_FEATURE_UPDATES
    QSKIP("Update checks are disabled in this build");
#else
    auto* action = m_window->findChild<QAction*>(QStringLiteral("actionCheckForUpdates"));
    QVERIFY(action);
    QCOMPARE(action->text(), QStringLiteral("Updates && Previews…"));
    action->trigger();

    QPointer<ModernUpdateDialog> dlg;
    QTRY_VERIFY((dlg = m_window->findChild<ModernUpdateDialog*>()) != nullptr);
    QVERIFY(dlg->isVisible());

    ModernReleaseUpdateHelper::ReleaseCatalog catalog;
    ModernReleaseUpdateHelper::ReleaseInfo stableNew;
    stableNew.channel = ModernReleaseUpdateHelper::ReleaseChannel::Stable;
    stableNew.tagName = QStringLiteral("2.8.0-wm.4");
    stableNew.versionName = QStringLiteral("2.8.0-wm.4");
    stableNew.buildNumber = 4;
    stableNew.commitSha = QStringLiteral("1111111222222233333333444444445555555566");
    stableNew.publishedAt = QDateTime::fromString(QStringLiteral("2026-12-20T12:00:00Z"), Qt::ISODate).toUTC();
    stableNew.htmlUrl = QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/releases/tag/2.8.0-wm.4"));
    stableNew.appImageAsset.name = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage");
    stableNew.appImageAsset.size = 54 * 1024 * 1024;
    stableNew.hasSigningAssets = true;
    stableNew.installState = ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable;
    stableNew.bodyPlainSummary = QStringLiteral("Adds signed Ed25519 AppImage updates and PR previews.");

    ModernReleaseUpdateHelper::ReleaseInfo stableCur = stableNew;
    stableCur.tagName = QStringLiteral("2.8.0-wm.3");
    stableCur.versionName = QStringLiteral("2.8.0-wm.3");
    stableCur.buildNumber = 3;
    stableCur.installState = ModernReleaseUpdateHelper::ReleaseInstallState::Installed;
    stableCur.bodyPlainSummary = QStringLiteral("Current installed build.");

    ModernReleaseUpdateHelper::ReleaseInfo stableOld = stableNew;
    stableOld.tagName = QStringLiteral("2.8.0-wm.2");
    stableOld.versionName = QStringLiteral("2.8.0-wm.2");
    stableOld.buildNumber = 2;
    stableOld.installState = ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild;
    stableOld.bodyPlainSummary = QStringLiteral("Previous stable release.");

    ModernReleaseUpdateHelper::ReleaseInfo preview;
    preview.channel = ModernReleaseUpdateHelper::ReleaseChannel::Preview;
    preview.tagName = QStringLiteral("pr-34");
    preview.prNumber = 34;
    preview.prTitle = QStringLiteral("Fix Wayland Auto-Type Shift Latch");
    preview.versionName = QStringLiteral("2.8.0-wm.0-pr.34.12");
    preview.buildNumber = 12;
    preview.commitSha = QStringLiteral("764d22d");
    preview.publishedAt = QDateTime::fromString(QStringLiteral("2026-12-20T14:00:00Z"), Qt::ISODate).toUTC();
    preview.htmlUrl = QUrl(QStringLiteral("https://github.com/wmdanor/keepassxc/pull/34"));
    preview.appImageAsset.name = QStringLiteral("KeePassWM-pr-34-x86_64.AppImage");
    preview.appImageAsset.size = 55 * 1024 * 1024;
    preview.hasSigningAssets = false;
    preview.installState = ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel;
    preview.bodyPlainSummary = QStringLiteral("Resolves Shift-latching on KDE/KWin Wayland portals.");

    catalog.stableReleases = {stableNew, stableCur, stableOld};
    catalog.previewReleases = {preview};
    catalog.latestStable = stableNew;
    catalog.hasStableUpdate = true;

    // 1. Unconfigured signing key fails closed (install buttons disabled)
    ModernReleaseUpdateHelper::CurrentAppIdentity noKeyId;
    noKeyId.version = QStringLiteral("2.8.0-wm.3");
    noKeyId.buildNumber = 3;
    noKeyId.channel = QStringLiteral("stable");
    noKeyId.commitSha = QStringLiteral("aaaaaaa");
    noKeyId.runningFromAppImage = true;
    noKeyId.appImageWritable = true;
    noKeyId.appImagePath = QStringLiteral("/home/user/Applications/KeePassWM.AppImage");
    noKeyId.arch = QStringLiteral("x86_64");
    dlg->setCatalogForTesting(catalog, noKeyId);

    for (auto* label : dlg->findChildren<QLabel*>()) {
        QCOMPARE(label->textFormat(), Qt::PlainText);
    }
    auto* tabs = dlg->findChild<QTabWidget*>(QStringLiteral("updateChannelTabs"));
    QVERIFY(tabs);
    QCOMPARE(tabs->tabText(0), QStringLiteral("Stable"));
    QCOMPARE(tabs->tabText(1), QStringLiteral("Previews (1)"));

    auto* updateBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_2.8.0-wm.4"));
    QVERIFY(updateBtn && !updateBtn->isEnabled());

    // 2. Configured key enables writable AppImage install actions with channel-aware labels
    auto keyId = noKeyId;
    keyId.pinnedEd25519PubKey = QByteArray(32, '\x42');
    dlg->setCatalogForTesting(catalog, keyId);
    updateBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_2.8.0-wm.4"));
    auto* installedBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_2.8.0-wm.3"));
    auto* rollbackBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_2.8.0-wm.2"));
    auto* previewBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_pr-34"));
    QVERIFY(updateBtn && installedBtn && rollbackBtn && previewBtn);
    QVERIFY(updateBtn->isEnabled());
    QCOMPARE(updateBtn->text(), QStringLiteral("Install && Restart"));
    QCOMPARE(installedBtn->text(), QStringLiteral("Reinstall"));
    QCOMPARE(rollbackBtn->text(), QStringLiteral("Rollback && Restart"));
    QCOMPARE(previewBtn->text(), QStringLiteral("Install Preview && Restart"));
    QVERIFY(!previewBtn->isEnabled());

    // A signed preview needs the preview key. The release key alone does not enable it.
    catalog.previewReleases[0].hasSigningAssets = true;
    dlg->setCatalogForTesting(catalog, keyId);
    previewBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_pr-34"));
    QVERIFY(previewBtn && !previewBtn->isEnabled());

    keyId.pinnedPreviewEd25519PubKey = QByteArray(32, '\x43');
    dlg->setCatalogForTesting(catalog, keyId);
    previewBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_pr-34"));
    QVERIFY(previewBtn && previewBtn->isEnabled());
    QStringList badges;
    for (auto* badge : previewBtn->parentWidget()->findChildren<QLabel*>(QStringLiteral("updateReleaseBadge"))) {
        badges << badge->text();
    }
    QCOMPARE(badges, QStringList({QStringLiteral("Preview"), QStringLiteral("Unreviewed")}));

    // Declining the warning starts nothing. Accepting it starts the install, which this local build then refuses.
    auto* status = dlg->findChild<QLabel*>(QStringLiteral("updateStatusLabel"));
    QVERIFY(status);
    MessageBox::setNextAnswer(MessageBox::Cancel);
    previewBtn->click();
    QVERIFY(status->text().isEmpty());
    MessageBox::setNextAnswer(MessageBox::Continue);
    previewBtn->click();
    QVERIFY(!status->text().isEmpty());

    // In a preview, the latest stable release is the highlighted way back
    auto previewId = keyId;
    previewId.channel = QStringLiteral("preview");
    previewId.releaseTag = QStringLiteral("pr-34");
    auto backCatalog = catalog;
    backCatalog.stableReleases[0].installState = ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel;
    backCatalog.latestStable = backCatalog.stableReleases[0];
    backCatalog.hasStableUpdate = false;
    dlg->setCatalogForTesting(backCatalog, previewId);
    updateBtn = dlg->findChild<QPushButton*>(QStringLiteral("updateReleaseActionButton_2.8.0-wm.4"));
    QVERIFY(updateBtn && updateBtn->isEnabled());
    QCOMPARE(updateBtn->text(), QStringLiteral("Return to Stable && Restart"));
    QCOMPARE(updateBtn->property("role").toString(), QStringLiteral("primaryAction"));

    // 3. Opt-in auto-check toggle persists
    auto* autoCheck = dlg->findChild<QCheckBox*>(QStringLiteral("updateAutoCheckBox"));
    QVERIFY(autoCheck);
    autoCheck->setChecked(true);
    QVERIFY(config()->get(Config::GUI_ModernUpdateAutoCheck).toBool());
    autoCheck->setChecked(false);
    QVERIFY(!config()->get(Config::GUI_ModernUpdateAutoCheck).toBool());

    dlg->close();
    QTRY_VERIFY(dlg.isNull());

    // 4. Floating update banner does not shift main stacked widget geometry and Dismiss persists tag
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    const QRect beforeGeom = pages->geometry();
    QVERIFY(QMetaObject::invokeMethod(m_window.get(),
                                      "showUpdateBanner",
                                      Qt::DirectConnection,
                                      Q_ARG(QString, QStringLiteral("2.8.0-wm.4")),
                                      Q_ARG(QString, QStringLiteral("2.8.0-wm.4")),
                                      Q_ARG(QString, QStringLiteral("Signed stable update available."))));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("updateAvailableBanner"));
    auto* dismissBtn = m_window->findChild<QPushButton*>(QStringLiteral("updateBannerDismissButton"));
    QVERIFY(banner && dismissBtn);
    QTRY_VERIFY(banner->isVisible());
    QCOMPARE(pages->geometry(), beforeGeom);

    dismissBtn->click();
    QTRY_VERIFY(!banner->isVisible());
    QCOMPARE(config()->get(Config::GUI_ModernUpdateDismissedTag).toString(), QStringLiteral("2.8.0-wm.4"));
#endif
}

void TestModernGui::testNewEntryDetailsShownWhileAutoSaving_data()
{
    QTest::addColumn<int>("entryCount");
    QTest::newRow("small vault") << 3;
    QTest::newRow("more than one list batch") << 90;
    QTest::newRow("asynchronous query") << 150;
    QTest::newRow("many list batches") << 1000;
}

void TestModernGui::testNewEntryDetailsShownWhileAutoSaving()
{
    QFETCH(int, entryCount);
    const auto path = createSlowSavingVault(QStringLiteral("new-entry-%1.kdbx").arg(entryCount), entryCount);
    QVERIFY(!path.isEmpty());
    config()->set(Config::AutoSaveAfterEveryChange, true);

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* newButton = m_window->findChild<QPushButton*>(QStringLiteral("newEntryButton"));
    auto* saveDbButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(entries && newButton && saveDbButton);
    QTRY_COMPARE(entries->count(), entryCount);

    newButton->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"))->setText(QStringLiteral("Zz Created"));
    auto* userEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"));
    userEdit->setFocus();
    QTest::keyClicks(userEdit, QStringLiteral("created@example.com"));
    editor->findChild<QPushButton*>(QStringLiteral("editorSave"))->click();
    QVERIFY(saveDbButton->isEnabled());

    // The automatic save starts from the event loop and the list is filled while it runs
    QTRY_VERIFY(!saveDbButton->isEnabled());
    QTRY_COMPARE(entries->count(), entryCount + 1);
    QTRY_VERIFY(entries->currentItem() && entries->currentItem()->text() == QStringLiteral("Zz Created"));
    const auto detailTexts = [this] {
        QStringList texts;
        if (const auto* details = m_window->findChild<QWidget*>(QStringLiteral("entryDetails"))) {
            for (const auto* text : details->findChildren<QLabel*>()) {
                texts.append(text->text());
            }
        }
        return texts;
    };
    QTRY_VERIFY(detailTexts().contains(QStringLiteral("Zz Created")));
    QVERIFY(detailTexts().contains(QStringLiteral("created@example.com")));
}

void TestModernGui::testSelectingEntryWhileSavingShowsDetails()
{
    const auto path = createSlowSavingVault(QStringLiteral("select-while-saving.kdbx"), 3);
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* saveDbButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(entries && saveDbButton);
    QTRY_COMPARE(entries->count(), 3);

    auto* favorite = m_window->findChild<QPushButton*>(QStringLiteral("viewFavoriteButton"));
    QVERIFY(favorite);
    favorite->click();
    QVERIFY(saveDbButton->isEnabled());

    bool selectedDuringSave = false;
    QTimer::singleShot(50, this, [&] {
        selectedDuringSave = !saveDbButton->isEnabled();
        QTest::mouseClick(
            entries->viewport(), Qt::LeftButton, Qt::NoModifier, entries->visualItemRect(entries->item(2)).center());
    });
    saveDbButton->trigger();
    QVERIFY(selectedDuringSave);
    QTRY_VERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle")));
    QTRY_COMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Entry 002"));
}

void TestModernGui::testListRefreshDuringSaveIsNotLost()
{
    const auto path = createSlowSavingVault(QStringLiteral("refresh-while-saving.kdbx"), 150);
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
    auto* saveDbButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(entries && sortCombo && saveDbButton);
    QTRY_COMPARE(entries->count(), 150);

    auto* favorite = m_window->findChild<QPushButton*>(QStringLiteral("viewFavoriteButton"));
    QVERIFY(favorite);
    favorite->click();
    QTRY_COMPARE(entries->count(), 150);

    bool sortedDuringSave = false;
    QTimer::singleShot(50, this, [&] {
        sortedDuringSave = !saveDbButton->isEnabled();
        sortCombo->setCurrentIndex(sortCombo->findData(static_cast<int>(VaultSession::SortOrder::TitleDesc)));
    });
    saveDbButton->trigger();
    QVERIFY(sortedDuringSave);
    QTRY_COMPARE(entries->count(), 150);
    QTRY_VERIFY(entries->item(0) && entries->item(0)->text() == QStringLiteral("Entry 149"));
    QTRY_VERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle")));
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Entry 000"));
}

void TestModernGui::testEditedEntryStaysInFilteredList()
{
    const auto path = m_dir.filePath(QStringLiteral("edited-filtered.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        for (const auto* title : {"Mail one", "Mail two", "Bank"}) {
            auto* entry = new Entry;
            entry->setUuid(QUuid::createUuid());
            entry->setTitle(QString::fromLatin1(title));
            entry->setTags(QStringLiteral("dev"));
            entry->setGroup(db.rootGroup());
        }
        QString error;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));
    }
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* search = m_window->findChild<QLineEdit*>(QStringLiteral("searchLineEdit"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(entries && search && groups);
    QTRY_COMPARE(entries->count(), 3);
    const auto titles = [entries] {
        QStringList result;
        for (int i = 0; i < entries->count(); ++i) {
            result.append(entries->item(i)->text());
        }
        return result;
    };
    const auto editCurrent = [this](const QString& field, const QString& value) {
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        auto* edit = editor->findChild<QLineEdit*>(field);
        edit->setFocus();
        edit->selectAll();
        QTest::keyClick(edit, Qt::Key_Delete);
        QTest::keyClicks(edit, value);
        editor->findChild<QPushButton*>(QStringLiteral("editorSave"))->click();
    };

    // The new title does not match the search
    search->setText(QStringLiteral("mail"));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Mail one"), QStringLiteral("Mail two")}));
    editCurrent(QStringLiteral("editorTitle"), QStringLiteral("Renamed"));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Mail two"), QStringLiteral("Renamed")}));
    QCOMPARE(entries->currentItem()->text(), QStringLiteral("Renamed"));
    QCOMPARE(m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"))->text(), QStringLiteral("Renamed"));

    // Another search applies normally, also when returning to the first one
    search->setText(QStringLiteral("bank"));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Bank")}));
    search->setText(QStringLiteral("mail"));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Mail two")}));
    search->clear();
    QTRY_COMPARE(entries->count(), 3);

    // The entry loses the tag that the sidebar filters by
    groups->setCurrentItem(findSidebarItem(groups, QStringLiteral("dev")));
    QTRY_COMPARE(entries->count(), 3);
    entries->setCurrentRow(2, QItemSelectionModel::ClearAndSelect);
    QCOMPARE(entries->currentItem()->text(), QStringLiteral("Renamed"));
    editCurrent(QStringLiteral("editorTags"), QString());
    QTRY_COMPARE(entries->count(), 3);
    QCOMPARE(entries->currentItem()->text(), QStringLiteral("Renamed"));
    groups->setCurrentItem(findSidebarItem(groups, QStringLiteral("All Items")));
    QTRY_COMPARE(entries->count(), 3);
    groups->setCurrentItem(findSidebarItem(groups, QStringLiteral("dev")));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Bank"), QStringLiteral("Mail two")}));

    // A deleted entry is not kept
    groups->setCurrentItem(findSidebarItem(groups, QStringLiteral("All Items")));
    QTRY_COMPARE(entries->count(), 3);
    search->setText(QStringLiteral("bank"));
    QTRY_COMPARE(entries->count(), 1);
    editCurrent(QStringLiteral("editorTitle"), QStringLiteral("Shop"));
    QTRY_COMPARE(titles(), QStringList({QStringLiteral("Shop")}));
    entries->setFocus();
    QTest::keyClick(entries, Qt::Key_Delete);
    QTRY_COMPARE(entries->count(), 0);
}

void TestModernGui::testSortOrderIsRemembered_data()
{
    QTest::addColumn<int>("order");
    QTest::addColumn<QString>("stored");
    QTest::newRow("title ascending") << int(VaultSession::SortOrder::TitleAsc) << QStringLiteral("TitleAsc");
    QTest::newRow("title descending") << int(VaultSession::SortOrder::TitleDesc) << QStringLiteral("TitleDesc");
    QTest::newRow("modified") << int(VaultSession::SortOrder::ModifiedDesc) << QStringLiteral("ModifiedDesc");
    QTest::newRow("created") << int(VaultSession::SortOrder::CreatedDesc) << QStringLiteral("CreatedDesc");
    QTest::newRow("group order") << int(VaultSession::SortOrder::GroupOrder) << QStringLiteral("GroupOrder");
}

void TestModernGui::testSortOrderIsRemembered()
{
    QFETCH(int, order);
    QFETCH(QString, stored);
    const auto path = createDisposableVault(QStringLiteral("sort-%1.kdbx").arg(stored));
    QVERIFY(!path.isEmpty());
    const auto currentOrder = [this] {
        return m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"))->currentData().toInt();
    };

    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
    QVERIFY(sortCombo);
    // Start from another order, so that choosing the default one is a change too
    sortCombo->setCurrentIndex((sortCombo->findData(order) + 1) % sortCombo->count());
    sortCombo->setCurrentIndex(sortCombo->findData(order));
    QCOMPARE(config()->get(Config::GUI_ModernEntrySortOrder).toString(), stored);

    lockWindow();
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QCOMPARE(currentOrder(), order);

    lockWindow();
    m_window.reset();
    m_window = std::make_unique<ModernWindow>(true);
    m_window->show();
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QCOMPARE(currentOrder(), order);
}

void TestModernGui::testUnknownSortOrderFallsBackToTitle()
{
    for (const auto& stored : {QString(), QStringLiteral("Nonsense"), QStringLiteral("Default"), QStringLiteral("3")}) {
        config()->set(Config::GUI_ModernEntrySortOrder, stored);
        m_window = std::make_unique<ModernWindow>(true);
        const auto* sortCombo = m_window->findChild<QComboBox*>(QStringLiteral("entrySortCombo"));
        QVERIFY(sortCombo);
        QCOMPARE(sortCombo->currentData().toInt(), static_cast<int>(VaultSession::SortOrder::TitleAsc));
    }
}

void TestModernGui::testAutoTypeQuickDialogKeepsLayoutWithoutMatches()
{
    AutoTypeQuickDialog::clearRecentState();
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->setKey(m_key));
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("GitHub Demo"));
    entry->setUsername(QStringLiteral("octocat"));
    entry->setGroup(db->rootGroup());

    QPointer<AutoTypeQuickDialog> dlg = new AutoTypeQuickDialog();
    dlg->setMatches({}, {db}, {}, {}, {}, [](const QPair<Entry*, QString>&, bool) {});
    dlg->show();
    QVERIFY(QTest::qWaitForWindowExposed(dlg));

    auto* search = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
    auto* list = dlg->findChild<QListWidget*>(QStringLiteral("autoTypeEntryList"));
    auto* empty = dlg->findChild<QLabel*>(QStringLiteral("emptyHint"));
    auto* actions = dlg->findChild<QFrame*>(QStringLiteral("autoTypeActionBar"));
    QVERIFY(search && list && empty && actions);

    search->setText(QStringLiteral("GitHub"));
    QTRY_COMPARE(list->count(), 1);
    QTRY_VERIFY(list->isVisible() && !empty->isVisible());
    const auto area = [&](const QWidget* widget) { return QRect(widget->mapTo(dlg, QPoint()), widget->size()); };
    const auto searchArea = area(search);
    const auto listArea = area(list);
    const auto actionsArea = area(actions);

    search->setText(QStringLiteral("no such entry"));
    QTRY_VERIFY(!list->isVisible() && empty->isVisible());
    QApplication::processEvents();
    QCOMPARE(area(search), searchArea);
    QCOMPARE(area(actions), actionsArea);
    QCOMPARE(area(empty), listArea);

    search->setText(QStringLiteral("GitHub"));
    QTRY_VERIFY(list->isVisible() && !empty->isVisible());
    QCOMPARE(area(list), listArea);
    dlg->close();
}

void TestModernGui::testAmpersandsInMenusAndButtons()
{
    const auto path = m_dir.filePath(QStringLiteral("salt & pepper.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* group = new Group;
        group->setUuid(QUuid::createUuid());
        group->setName(QStringLiteral("Home & Garden"));
        group->setParent(db.rootGroup());
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Tagged"));
        entry->setTags(QStringLiteral("R&D"));
        entry->setGroup(db.rootGroup());
        QString error;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));
    }
    config()->set(Config::RememberLastDatabases, true);
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(entries);
    QTRY_COMPARE(entries->count(), 1);

#ifdef KPXC_FEATURE_UPDATES
    auto* updates = m_window->findChild<QAction*>(QStringLiteral("actionCheckForUpdates"));
    QVERIFY(updates);
    QCOMPARE(updates->text(), QStringLiteral("Updates && Previews…"));
#endif

    auto* recentMenu = m_window->findChild<QMenu*>(QStringLiteral("recentDatabasesMenu"));
    QVERIFY(recentMenu);
    emit recentMenu->aboutToShow();
    auto* recent = recentMenu->findChild<QAction*>(QStringLiteral("actionRecentDatabase_0"));
    QVERIFY(recent);
    QVERIFY(recent->text().startsWith(QStringLiteral("salt && pepper.kdbx")));

    const auto actionWithText = [this](const QString& text) -> QAction* {
        for (auto* menu : m_window->findChildren<QMenu*>()) {
            emit menu->aboutToShow();
            for (auto* action : menu->actions()) {
                if (action->text() == text) {
                    return action;
                }
            }
        }
        return nullptr;
    };
    QVERIFY(actionWithText(QStringLiteral("R&&D")));
    QVERIFY(actionWithText(QStringLiteral("Root / Home && Garden"))
            || actionWithText(QStringLiteral("Passwords / Home && Garden")));

    // The tag button in the editor shows the tag and still switches the right one
    auto* editButton = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editButton);
    editButton->click();
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    QVERIFY(editor);
    auto* tagsEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTags"));
    QPushButton* tagButton = nullptr;
    for (auto* button : editor->findChildren<QPushButton*>()) {
        if (button->text() == QStringLiteral("R&&D")) {
            tagButton = button;
        }
    }
    QVERIFY(tagsEdit && tagButton);
    QVERIFY(tagButton->isChecked());
    tagButton->click();
    QCOMPARE(tagsEdit->text(), QString());
    QVERIFY(!tagButton->isChecked());
    tagButton->click();
    QCOMPARE(tagsEdit->text(), QStringLiteral("R&D"));
    QVERIFY(tagButton->isChecked());
    editor->findChild<QPushButton*>(QStringLiteral("editorSave"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
}

// CI has to run these tests
#define START_SSH_SERVER()                                                                                             \
    QFile::remove(m_dir.filePath(QStringLiteral("known-hosts")));                                                      \
    if (!startSshServer()) {                                                                                           \
        QVERIFY(!qEnvironmentVariableIsSet("CI"));                                                                     \
        QSKIP("No SSH server on this computer");                                                                       \
    }                                                                                                                  \
    MessageBox::setNextAnswer(MessageBox::Yes)

// A real SSH server on this computer, which accepts the key from addSyncTarget()
bool TestModernGui::startSshServer()
{
#if defined(KPXC_FEATURE_SSHAGENT) && defined(Q_OS_UNIX)
    m_sshServer.reset();
    const QString sshd = QStringLiteral("/usr/sbin/sshd");
    if (!QFileInfo(sshd).isExecutable()) {
        return false;
    }
    const auto write = [this](const QString& name, const QString& content, bool executable = false) {
        QFile file(m_dir.filePath(name));
        const bool success = file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(content.toUtf8()) > 0;
        return success
               && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner
                                      | (executable ? QFile::ExeOwner : QFile::Permissions()));
    };
    OpenSSHKey hostKey;
    if (!OpenSSHKeyGen::generateEd25519(hostKey) || !write(QStringLiteral("ssh-host-key"), hostKey.privateKey())) {
        return false;
    }
    if (m_sshPort == 0) {
        QTcpServer freePort;
        if (!OpenSSHKeyGen::generateEd25519(m_sshKey) || !freePort.listen(QHostAddress::LocalHost)) {
            return false;
        }
        m_sshPort = freePort.serverPort();
    }
    QFile::remove(m_dir.filePath(QStringLiteral("sftp-log")));
    QFile::remove(m_dir.filePath(QStringLiteral("sftp-limit")));
    // With a "sftp-limit" file, the connection breaks after that many bytes
    if (!write(QStringLiteral("ssh-authorized-keys"), m_sshKey.publicKey() + QLatin1Char('\n'))
        || !write(QStringLiteral("sftp-command"),
                  QStringLiteral("#!/bin/sh\n"
                                 "echo run >> \"%1/sftp-log\"\n"
                                 "for server in /usr/lib/openssh /usr/libexec/openssh /usr/lib/ssh /usr/libexec; do\n"
                                 "  [ -x \"$server/sftp-server\" ] && break\n"
                                 "done\n"
                                 "if [ -f \"%1/sftp-limit\" ]; then\n"
                                 "  dd bs=4096 iflag=count_bytes count=\"$(cat \"%1/sftp-limit\")\" 2>/dev/null |"
                                 " \"$server/sftp-server\"\n"
                                 "  exit 255\n"
                                 "fi\n"
                                 "exec \"$server/sftp-server\"\n")
                      .arg(m_dir.path()),
                  true)
        || !write(QStringLiteral("sshd-config"),
                  QStringLiteral("Port %1\n"
                                 "ListenAddress 127.0.0.1\n"
                                 "HostKey %2/ssh-host-key\n"
                                 "AuthorizedKeysFile %2/ssh-authorized-keys\n"
                                 "PidFile none\n"
                                 "StrictModes no\n"
                                 "UsePAM no\n"
                                 "PasswordAuthentication no\n"
                                 "PermitRootLogin yes\n"
                                 "Subsystem sftp internal-sftp\n"
                                 "ForceCommand %2/sftp-command\n")
                      .arg(m_sshPort)
                      .arg(m_dir.path()))) {
        return false;
    }
    m_sshServer.reset(new QProcess);
    m_sshServer->setProcessChannelMode(QProcess::MergedChannels);
    m_sshServer->start(
        sshd, {QStringLiteral("-D"), QStringLiteral("-e"), QStringLiteral("-f"), m_dir.filePath("sshd-config")});
    QByteArray output;
    while (!output.contains("Server listening")) {
        if (!m_sshServer->waitForReadyRead(5000)) {
            qWarning() << output << m_sshServer->errorString();
            return false;
        }
        output += m_sshServer->readAll();
    }
    SftpConnection::setKnownHostsFile(m_dir.filePath(QStringLiteral("known-hosts")));
    return true;
#else
    return false;
#endif
}

void TestModernGui::addSyncTarget(const QSharedPointer<Database>& db, const QString& serverPath, bool direct)
{
    RemoteParams params;
    params.name = QStringLiteral("Server");
    params.downloadTimeoutMsec = 10000;
    params.uploadTimeoutMsec = 10000;
    if (!direct) {
        params.downloadCommand = QStringLiteral("cp \"%1\" {TEMP_DATABASE}").arg(serverPath);
        params.uploadCommand = QStringLiteral("cp {TEMP_DATABASE} \"%1\"").arg(serverPath);
    }
#ifdef KPXC_FEATURE_SSHAGENT
    else {
        auto* group = new Group;
        group->setUuid(QUuid::createUuid());
        group->setName(QStringLiteral("SSH keys"));
        group->setParent(db->rootGroup());
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Sync key"));
        entry->attachments()->set(QStringLiteral("id_ed25519"), m_sshKey.privateKey().toUtf8());
        KeeAgentSettings settings;
        settings.setSelectedType(QStringLiteral("attachment"));
        settings.setAttachmentName(QStringLiteral("id_ed25519"));
        settings.setUseConfirmConstraintWhenAdding(true);
        settings.toEntry(entry);
        entry->setGroup(group);

        params.useSftp = true;
        params.sftpHost = QStringLiteral("127.0.0.1");
        params.sftpPort = m_sshPort;
        params.sftpUser = QString::fromLocal8Bit(::getpwuid(::getuid())->pw_name);
        params.sftpPath = serverPath;
        params.sftpKeyEntry = entry->uuid();
    }
#endif
    RemoteSettings settings(db);
    settings.addRemoteParams(new RemoteParams(params));
    settings.saveSettings();
    if (!direct && !db->filePath().isEmpty()) {
        RemoteSyncState::approveCommand(db->filePath(), params, db);
    }
    qDeleteAll(settings.getAllRemoteParams());
}

QSharedPointer<Database> TestModernGui::createSyncDatabase(const QString& path, const QString& entryTitle)
{
    auto db = QSharedPointer<Database>::create();
    db->setKey(m_key);
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(entryTitle);
    entry->setGroup(db->rootGroup());
    QString error;
    if (!db->saveAs(path, Database::Atomic, {}, &error)) {
        qWarning() << error;
        return {};
    }
    return db;
}

bool TestModernGui::addEntryToFile(const QString& path, const QString& entryTitle)
{
    Database db;
    if (!db.open(path, m_key)) {
        return false;
    }
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(entryTitle);
    entry->setGroup(db.rootGroup());
    return db.save();
}

QStringList TestModernGui::entryTitlesInFile(const QString& path)
{
    Database db;
    QString error;
    if (!db.open(path, m_key, &error)) {
        return {error};
    }
    QStringList titles;
    for (const auto* entry : db.rootGroup()->entries()) {
        titles << entry->title();
    }
    titles.sort();
    return titles;
}

void TestModernGui::testSyncUploadsOnlyWhenNeeded_data()
{
    QTest::addColumn<bool>("direct");
    QTest::newRow("SFTP server") << true;
    QTest::newRow("custom command") << false;
}

void TestModernGui::testSyncUploadsOnlyWhenNeeded()
{
    QFETCH(bool, direct);
    if (direct) {
        START_SSH_SERVER();
    }

    const auto serverPath = m_dir.filePath(QStringLiteral("needed-server-%1.kdbx").arg(direct));
    const auto localPath = m_dir.filePath(QStringLiteral("needed-local-%1.kdbx").arg(direct));
    auto db = createSyncDatabase(serverPath, QStringLiteral("Shared"));
    QVERIFY(db);
    QVERIFY(QFile::copy(serverPath, localPath));
    QVERIFY(QFile::setPermissions(serverPath, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup));
    db = QSharedPointer<Database>::create();
    QVERIFY(db->open(localPath, m_key));

    addSyncTarget(db, serverPath, direct);
    const auto sync = [&] {
        return ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* error) {
            return db->save(Database::Atomic, {}, error);
        });
    };

    // 1. A new entry on this computer
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("From desktop"));
    entry->setGroup(db->rootGroup());
    auto result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(result.uploaded);
    QCOMPARE(QFile::permissions(serverPath) & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther),
             QFile::Permissions(QFile::ReadGroup));

    // 2. Nothing changed, so the server file stays as it is
    const auto serverHash = RemoteSyncState::computeFileSha256(serverPath);
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(!result.uploaded);
    QVERIFY(!result.localChanged);
    QVERIFY(!result.remoteChanged);
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverHash);

    // 3. Only the server has something new
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("From phone")));
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(!result.uploaded);
    QVERIFY(result.localChanged);
    QCOMPARE(entryTitlesInFile(localPath), QStringList({"From desktop", "From phone", "Shared"}));

    // 4. Editing an entry is enough for an upload
    entry->setUpdateTimeinfo(false);
    entry->setTitle(QStringLiteral("From desktop, edited"));
    auto timeInfo = entry->timeInfo();
    timeInfo.setLastModificationTime(Clock::currentDateTimeUtc().addSecs(5));
    entry->setTimeInfo(timeInfo);
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(result.uploaded);
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"From desktop, edited", "From phone", "Shared"}));

    if (direct) {
        // One connection for each sync
        QFile log(m_dir.filePath(QStringLiteral("sftp-log")));
        QVERIFY(log.open(QIODevice::ReadOnly));
        QCOMPARE(log.readAll().count('\n'), 4);
        QVERIFY(QDir(m_dir.path()).entryList({QFileInfo(serverPath).fileName() + QStringLiteral(".*")}).isEmpty());
    }
}

void TestModernGui::testSyncKeepsChangeMadeDuringSync_data()
{
    testSyncUploadsOnlyWhenNeeded_data();
}

void TestModernGui::testSyncKeepsChangeMadeDuringSync()
{
    QFETCH(bool, direct);
    if (direct) {
        START_SSH_SERVER();
    }

    const auto serverPath = m_dir.filePath(QStringLiteral("race-server-%1.kdbx").arg(direct));
    const auto localPath = m_dir.filePath(QStringLiteral("race-local-%1.kdbx").arg(direct));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, direct);

    // The phone uploads after the desktop has downloaded and merged, just before it uploads
    int uploads = 0;
    bool phoneSaved = false;
    const auto result = ClassicBridge::syncWithRemote(
        m_window.get(),
        db,
        QStringLiteral("Server"),
        [&](QString* error) { return db->save(Database::Atomic, {}, error); },
        [&](const QString& stage) {
            if (stage == QObject::tr("Uploading…") && ++uploads == 1) {
                phoneSaved = addEntryToFile(serverPath, QStringLiteral("From phone"));
            }
        });
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(phoneSaved);
    QCOMPARE(uploads, 2);
    const QStringList everything{"From phone", "On desktop", "On server"};
    QCOMPARE(entryTitlesInFile(serverPath), everything);
    QCOMPARE(entryTitlesInFile(localPath), everything);
    QVERIFY(QDir(m_dir.path()).entryList({QFileInfo(serverPath).fileName() + QStringLiteral(".*")}).isEmpty());

    // A server file that changes every time is never overwritten
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Later"));
    entry->setGroup(db->rootGroup());
    int phoneSaves = 0;
    const auto busy = ClassicBridge::syncWithRemote(
        m_window.get(),
        db,
        QStringLiteral("Server"),
        [&](QString* error) { return db->save(Database::Atomic, {}, error); },
        [&](const QString& stage) {
            if (stage == QObject::tr("Uploading…")) {
                addEntryToFile(serverPath, QStringLiteral("Phone %1").arg(++phoneSaves));
            }
        });
    QVERIFY(!busy.success);
    QVERIFY(!busy.uploaded);
    QCOMPARE(entryTitlesInFile(serverPath).size(), everything.size() + phoneSaves);
    QVERIFY(entryTitlesInFile(localPath).contains(QStringLiteral("Later")));
}

void TestModernGui::testInterruptedUploadKeepsServerCopy()
{
    START_SSH_SERVER();

    const auto serverPath = m_dir.filePath(QStringLiteral("interrupted-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("interrupted-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    db->rootGroup()->entries().first()->attachments()->set(QStringLiteral("large"),
                                                           randomGen()->randomArray(1024 * 1024));
    addSyncTarget(db, serverPath, true);
    const auto sync = [&] {
        return ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* error) {
            return db->save(Database::Atomic, {}, error);
        });
    };

    QFile limit(m_dir.filePath(QStringLiteral("sftp-limit")));
    QVERIFY(limit.open(QIODevice::WriteOnly));
    limit.write("400000");
    limit.close();
    const auto serverHash = RemoteSyncState::computeFileSha256(serverPath);
    const QStringList leftovers{QFileInfo(serverPath).fileName() + QStringLiteral(".*.tmp")};

    auto result = sync();
    QVERIFY(!result.success);
    QVERIFY(!result.errorMessage.isEmpty());
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverHash);
    // The upload had started, so this really was an interrupted one
    QCOMPARE(QDir(m_dir.path()).entryList(leftovers).size(), 1);

    // The next sync finishes the job and cleans up
    QVERIFY(limit.remove());
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"On desktop", "On server"}));
    // The leftover could be an upload that is still running
    const auto left = QDir(m_dir.path()).entryList(leftovers);
    QCOMPARE(left.size(), 1);

    // Later it is removed, but nothing else is
    const QStringList otherFiles{QFileInfo(serverPath).fileName() + QStringLiteral(".backup.tmp"),
                                 QStringLiteral("other.kdbx.0123456789ab.tmp")};
    for (const auto& name : left + otherFiles) {
        QFile file(m_dir.filePath(name));
        QVERIFY(file.open(QIODevice::ReadWrite));
        QVERIFY(file.setFileTime(QDateTime::currentDateTime().addDays(-2), QFileDevice::FileModificationTime));
    }
    db->rootGroup()->entries().first()->setNotes(QStringLiteral("Changed"));
    result = sync();
    QVERIFY2(result.success && result.uploaded, qPrintable(result.errorMessage));
    QVERIFY(!QFile::exists(m_dir.filePath(left.first())));
    for (const auto& name : otherFiles) {
        QVERIFY(QFile::exists(m_dir.filePath(name)));
    }
}

void TestModernGui::testSyncFollowsSymbolicLinkOnServer()
{
    START_SSH_SERVER();

    const auto serverPath = m_dir.filePath(QStringLiteral("linked-server.kdbx"));
    const auto linkPath = m_dir.filePath(QStringLiteral("link.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("linked-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    QVERIFY(QFile::link(serverPath, linkPath));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, linkPath, true);

    const auto result =
        ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* error) {
            return db->save(Database::Atomic, {}, error);
        });
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(QFileInfo(linkPath).isSymLink());
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"On desktop", "On server"}));
}

void TestModernGui::testSyncChecksServerIdentity()
{
    START_SSH_SERVER();
    MessageBox::setNextAnswer(MessageBox::Cancel);

    const auto serverPath = m_dir.filePath(QStringLiteral("identity-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("identity-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    const auto serverHash = RemoteSyncState::computeFileSha256(serverPath);
    const auto sync = [&] {
        return ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* error) {
            return db->save(Database::Atomic, {}, error);
        });
    };

    // 1. Not trusted: the key is not even offered to the server
    auto result = sync();
    QVERIFY(!result.success);
    QVERIFY(!result.downloaded);
    QVERIFY2(result.errorMessage.contains(QStringLiteral("not trusted")), qPrintable(result.errorMessage));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("sftp-log"))));

    // 2. Trusted, and remembered for the next time. Another question would block here.
    MessageBox::setNextAnswer(MessageBox::Yes);
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(RemoteSyncState::computeFileSha256(serverPath) != serverHash);
    result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));

    // 3. Another server answers under the same name
    QVERIFY(startSshServer());
    result = sync();
    QVERIFY(!result.success);
    QVERIFY(!result.downloaded);
    QVERIFY2(result.errorMessage.contains(QStringLiteral("has changed")), qPrintable(result.errorMessage));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("sftp-log"))));
}

void TestModernGui::testSyncExplainsSetupProblems()
{
    START_SSH_SERVER();
#ifdef KPXC_FEATURE_SSHAGENT
    const auto serverPath = m_dir.filePath(QStringLiteral("problems-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("problems-local.kdbx"));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    const auto syncError = [&] {
        return ClassicBridge::syncWithRemote(
                   m_window.get(), db, QStringLiteral("Server"), [&](QString*) { return true; })
            .errorMessage;
    };

    auto error = syncError();
    QVERIFY2(error.contains(serverPath) && error.contains(QStringLiteral("no such file")), qPrintable(error));

    auto* entry = db->rootGroup()->findEntryByPath(QStringLiteral("SSH keys/Sync key"));
    QVERIFY(entry);
    OpenSSHKey otherKey;
    QVERIFY(OpenSSHKeyGen::generateEd25519(otherKey));
    entry->attachments()->set(QStringLiteral("id_ed25519"), otherKey.privateKey().toUtf8());
    error = syncError();
    QVERIFY2(error.contains(QStringLiteral("did not accept the SSH key")), qPrintable(error));

    // Only the size counts here, the file takes no space
    QFile huge(serverPath);
    QVERIFY(huge.open(QIODevice::WriteOnly) && huge.resize(Q_INT64_C(1024) * 1024 * 1024 + 1));
    huge.close();
    entry->attachments()->set(QStringLiteral("id_ed25519"), m_sshKey.privateKey().toUtf8());
    error = syncError();
    QVERIFY(huge.remove());
    QVERIFY2(error.contains(QStringLiteral("larger than")), qPrintable(error));

    // The settings page cannot save such a port, but the database can come from somewhere else
    const auto sftpSettings = db->metadata()->customData()->value(CustomData::SftpSyncSettings);
    const auto port = QStringLiteral("\"port\":%1");
    for (const int wrongPort : {-1, 0, 65536 + m_sshPort}) {
        auto changed = sftpSettings;
        changed.replace(port.arg(m_sshPort), port.arg(wrongPort));
        QVERIFY(changed != sftpSettings);
        db->metadata()->customData()->set(CustomData::SftpSyncSettings, changed);
        error = syncError();
        QVERIFY2(error.contains(QStringLiteral("port between")), qPrintable(error));
    }
    db->metadata()->customData()->set(CustomData::SftpSyncSettings, sftpSettings);

    delete entry;
    error = syncError();
    QVERIFY2(error.contains(QStringLiteral("was not found")), qPrintable(error));

    m_sshServer.reset();
    addSyncTarget(db, serverPath, true);
    error = syncError();
    QVERIFY2(error.contains(QStringLiteral("Could not connect")), qPrintable(error));
#endif
}

void TestModernGui::testLockStopsSignIn_data()
{
    QTest::addColumn<bool>("whileAsking");
    QTest::newRow("while connecting") << false;
    QTest::newRow("during the question") << true;
}

void TestModernGui::testLockStopsSignIn()
{
    QFETCH(bool, whileAsking);
    START_SSH_SERVER();
    if (whileAsking) {
        MessageBox::setNextAnswer(MessageBox::NoButton); // Show the real question
    }
    const auto resetAnswer = qScopeGuard([] { MessageBox::setNextAnswer(MessageBox::NoButton); });

    const auto path = m_dir.filePath(QStringLiteral("locked-sync.kdbx"));
    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, path, true);

    bool locked = false;
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        auto* question = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
        if (whileAsking && !question) {
            return;
        }
        timer.stop();
        locked = true;
        if (question) {
            for (auto* button : question->buttons()) {
                if (question->buttonRole(button) != QMessageBox::RejectRole) {
                    button->click();
                    return;
                }
            }
        }
    });
    timer.start(0);
    const auto result = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("Server"), [](QString*) { return true; }, {}, [&] { return !locked; });

    QVERIFY(locked);
    QVERIFY(!result.success);
    QVERIFY(!result.downloaded);
    QVERIFY2(result.canceled, qPrintable(result.errorMessage));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("known-hosts"))));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("sftp-log")))); // The key was not used
}

void TestModernGui::testClosingSettingsDuringDownloadTest()
{
    const auto resetAnswer = qScopeGuard([] { MessageBox::setNextAnswer(MessageBox::NoButton); });
    MessageBox::setNextAnswer(MessageBox::Yes);
    auto db = createSyncDatabase(m_dir.filePath(QStringLiteral("closed-download.kdbx")), QStringLiteral("On desktop"));
    QVERIFY(db);
    QPointer<QDialog> dialog(ClassicBridge::createDatabaseSettingsDialog(m_window.get(), db, 2, 0, {}));
    auto* page = dialog->findChild<DatabaseSettingsWidgetRemote*>();
    QVERIFY(page);
    page->findChild<QLineEdit*>(QStringLiteral("downloadCommand"))->setText(QStringLiteral("sleep 1"));
    QTimer::singleShot(0, this, [&] { delete dialog; });
    page->findChild<QPushButton*>(QStringLiteral("testDownloadCommandButton"))->click();
    QVERIFY(!dialog);
}

void TestModernGui::testSyncStopsWhenDownloadIsUnreadable()
{
    auto db = createSyncDatabase(m_dir.filePath(QStringLiteral("unreadable-local.kdbx")), QStringLiteral("On desktop"));
    QVERIFY(db);
    const auto uploaded = m_dir.filePath(QStringLiteral("unreadable-server.kdbx"));
    addSyncTarget(db, uploaded, false);
    // A folder cannot be read as a file, not even by root
    auto settings = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    const auto download = QStringLiteral("cp \\\"%1\\\" {TEMP_DATABASE}").arg(uploaded);
    QVERIFY(settings.contains(download));
    settings.replace(download, QStringLiteral("mkdir {TEMP_DATABASE}"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, settings);
    {
        RemoteSettings remoteSettings(db);
        if (const auto* mutated = remoteSettings.getRemoteParams(QStringLiteral("Server"))) {
            RemoteSyncState::approveCommand(db->filePath(), *mutated, db);
        }
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    const auto result =
        ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [](QString*) { return true; });
    QVERIFY(!result.success);
    QVERIFY2(result.errorMessage.contains(QStringLiteral("Could not read")), qPrintable(result.errorMessage));
    QVERIFY(!QFile::exists(uploaded));
}

void TestModernGui::testSyncTargetSettings()
{
    START_SSH_SERVER();
    const auto serverPath = m_dir.filePath(QStringLiteral("settings-server.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(m_dir.filePath(QStringLiteral("settings-local.kdbx")), QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QUuid keyEntry;
    {
        // Only a custom command target, as made by an older version
        RemoteSettings settings(db);
        auto* params = settings.getRemoteParams(QStringLiteral("Server"));
        QVERIFY(params);
        keyEntry = params->sftpKeyEntry;
        qDeleteAll(settings.getAllRemoteParams());
    }
    db->metadata()->customData()->remove(CustomData::SftpSyncSettings);
    addSyncTarget(db, serverPath, false);
    const auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    QVERIFY(!db->metadata()->customData()->contains(CustomData::SftpSyncSettings));

    const auto openSettings = [&] {
        return QPointer<QDialog>(ClassicBridge::createDatabaseSettingsDialog(m_window.get(), db, 2, 0, {}));
    };
    auto dialog = openSettings();
    QVERIFY(dialog);
    dialog->show();
    auto* connection = dialog->findChild<QComboBox*>(QStringLiteral("connectionComboBox"));
    auto* commandTabs = dialog->findChild<QWidget*>(QStringLiteral("commandTabWidget"));
    auto* sftpFields = dialog->findChild<QWidget*>(QStringLiteral("sftpWidget"));
    QVERIFY(connection && commandTabs && sftpFields);
    QTRY_VERIFY(commandTabs->isVisible());
    QVERIFY(!sftpFields->isVisible());

    // Add a direct target next to it
    connection->setCurrentIndex(0);
    QVERIFY(sftpFields->isVisible());
    QVERIFY(!commandTabs->isVisible());
    dialog->findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("Direct"));
    dialog->findChild<QLineEdit*>(QStringLiteral("sftpHost"))->setText(QStringLiteral("127.0.0.1"));
    dialog->findChild<QSpinBox*>(QStringLiteral("sftpPort"))->setValue(m_sshPort);
    dialog->findChild<QLineEdit*>(QStringLiteral("sftpUser"))
        ->setText(QString::fromLocal8Bit(::getpwuid(::getuid())->pw_name));
    dialog->findChild<QLineEdit*>(QStringLiteral("sftpPath"))->setText(serverPath);
    auto* save = dialog->findChild<QPushButton*>(QStringLiteral("saveSettingsButton"));
    auto* targets = dialog->findChild<QListWidget*>(QStringLiteral("settingsListWidget"));
    save->click();
    QCOMPARE(targets->count(), 1); // No key selected yet
    auto* keys = dialog->findChild<QComboBox*>(QStringLiteral("sftpKey"));
    QCOMPARE(keys->count(), 2);
    keys->setCurrentIndex(1);
    QCOMPARE(keys->currentData().toUuid(), keyEntry);

    auto* message =
        dialog->findChild<DatabaseSettingsWidgetRemote*>()->findChild<QWidget*>(QStringLiteral("messageWidget"));
    dialog->findChild<QPushButton*>(QStringLiteral("testSftpButton"))->click();
    QTRY_COMPARE(message->property("text").toString(),
                 QStringLiteral("The connection works and the database was found."));
    save->click();
    QCOMPARE(targets->count(), 2);
    dialog->findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"))->button(QDialogButtonBox::Ok)->click();
    QTRY_VERIFY(!dialog);

    // For the first target, automatic sync can be chosen before the name is typed
    {
        const auto firstPath = m_dir.filePath(QStringLiteral("settings-first.kdbx"));
        const auto withoutTargets = createSyncDatabase(firstPath, QStringLiteral("On desktop"));
        QVERIFY(withoutTargets);
        DatabaseSettingsWidgetRemote page;
        page.enableAutoSync();
        page.loadSettings(withoutTargets);
        auto* autoSync = page.findChild<QCheckBox*>(QStringLiteral("autoSyncCheckBox"));
        autoSync->click();
        page.findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("First"));
        QVERIFY(autoSync->isChecked());
        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        // The name of another target shows the choice for that one
        page.findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("Second"));
        QVERIFY(!autoSync->isChecked());
    }

    // KeePassXC still reads its own list, without the new kind of target
    QCOMPARE(db->metadata()->customData()->value(CustomData::RemoteProgramSettings), commands);
    RemoteSettings settings(db);
    QCOMPARE(settings.getAllRemoteParams().size(), 2);
    const auto* direct = settings.getRemoteParams(QStringLiteral("Direct"));
    QVERIFY(direct && direct->useSftp);
    QCOMPARE(direct->sftpPort, m_sshPort);
    QCOMPARE(direct->sftpPath, serverPath);
    QCOMPARE(direct->sftpKeyEntry, keyEntry);
    QVERIFY(!settings.getRemoteParams(QStringLiteral("Server"))->useSftp);
    qDeleteAll(settings.getAllRemoteParams());

    const auto result =
        ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Direct"), [&](QString* error) {
            return db->save(Database::Atomic, {}, error);
        });
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"On desktop", "On server"}));
}

void TestModernGui::testSyncTargetNamesStayUnique()
{
    auto db = createSyncDatabase(m_dir.filePath(QStringLiteral("names.kdbx")), QStringLiteral("On desktop"));
    QVERIFY(db);
    const auto add = [&](const QString& name, bool useSftp) {
        RemoteSettings settings(db);
        auto* params = new RemoteParams;
        params->name = name;
        params->useSftp = useSftp;
        params->sftpHost = QStringLiteral("example.test");
        params->downloadCommand = QStringLiteral("download");
        settings.addRemoteParams(params);
        settings.saveSettings();
        qDeleteAll(settings.getAllRemoteParams());
    };
    add(QStringLiteral("Direct"), true);
    add(QStringLiteral("Commands"), false);

    // The Classic interface does not list the direct target, but must not replace it either
    DatabaseSettingsWidgetRemote page;
    page.loadSettings(db);
    auto* targets = page.findChild<QListWidget*>(QStringLiteral("settingsListWidget"));
    auto* name = page.findChild<QLineEdit*>(QStringLiteral("nameLineEdit"));
    auto* save = page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"));
    QCOMPARE(targets->count(), 1);
    name->setText(QStringLiteral("Direct"));
    save->click();
    QCOMPARE(targets->count(), 1);
    QCOMPARE(page.findChild<QWidget*>(QStringLiteral("messageWidget"))->property("text").toString(),
             QStringLiteral("Another sync target already has this name."));

    // Removing means the selected target, not the one whose name was typed in
    page.findChild<QPushButton*>(QStringLiteral("removeSettingsButton"))->click();
    QCOMPARE(targets->count(), 0);
    QVERIFY(page.saveSettings());
    {
        RemoteSettings settings(db);
        QVERIFY(settings.getRemoteParams(QStringLiteral("Direct")));
        qDeleteAll(settings.getAllRemoteParams());
    }
    add(QStringLiteral("Commands"), false);
    page.loadSettings(db);
    QCOMPARE(targets->count(), 1);

    // The selected target can still be changed
    name->setText(QStringLiteral("Commands"));
    page.findChild<QLineEdit*>(QStringLiteral("downloadCommand"))->setText(QStringLiteral("changed"));
    save->click();
    QVERIFY(page.saveSettings());

    // KeePassXC can add a command target with the same name
    auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    QVERIFY(commands.contains(QStringLiteral("changed")));
    commands.replace(QStringLiteral("Commands"), QStringLiteral("Direct"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, commands);
    RemoteSettings settings(db);
    QCOMPARE(settings.getAllRemoteParams().size(), 2);
    QVERIFY(!settings.getRemoteParams(QStringLiteral("Direct"))->useSftp);
    QVERIFY(settings.getRemoteParams(QStringLiteral("Direct (SFTP)"))->useSftp);
    qDeleteAll(settings.getAllRemoteParams());
}

void TestModernGui::testClosingSettingsDuringConnectionTest_data()
{
    QTest::addColumn<bool>("lock");
    QTest::addColumn<bool>("whileAsking");
    QTest::newRow("closed while connecting") << false << false;
    QTest::newRow("locked while connecting") << true << false;
    QTest::newRow("locked during the question") << true << true;
}

void TestModernGui::testClosingSettingsDuringConnectionTest()
{
    QFETCH(bool, lock);
    QFETCH(bool, whileAsking);
    START_SSH_SERVER();
    if (whileAsking) {
        MessageBox::setNextAnswer(MessageBox::NoButton); // Show the real question
    }
    const auto knownHosts = m_dir.filePath(QStringLiteral("known-hosts"));
    QFile::remove(knownHosts);

    const auto path = m_dir.filePath(QStringLiteral("closed-settings.kdbx"));
    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, path, true);
    QVERIFY(db->save());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* lockButton = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
    QTRY_VERIFY(lockButton->isEnabled());
    m_window->findChild<QAction*>(QStringLiteral("actionDatabaseSettings"))->trigger();
    QPointer<DatabaseSettingsWidgetRemote> page;
    QTRY_VERIFY(page = m_window->findChild<DatabaseSettingsWidgetRemote*>());

    bool asked = false;
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        if (whileAsking && !qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            return;
        }
        timer.stop();
        asked = whileAsking;
        if (lock) {
            lockButton->trigger();
        } else {
            delete page->window();
        }
    });
    timer.start(0);
    page->findChild<QPushButton*>(QStringLiteral("testSftpButton"))->click();
    MessageBox::setNextAnswer(MessageBox::NoButton);

    QTRY_VERIFY(!page);
    QCOMPARE(asked, whileAsking);
    QVERIFY(!QFile::exists(knownHosts)); // Nobody trusted this server
}

void TestModernGui::testServerTextIsNotShownAsHtml()
{
#ifdef KPXC_FEATURE_SSHAGENT
    // This server ends the connection with a message of its own, before its identity is checked
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    connect(&server, &QTcpServer::newConnection, &server, [&server] {
        const QByteArray text = "<a href='https://example.test'>Sign in</a>";
        QByteArray payload;
        QDataStream message(&payload, QIODevice::WriteOnly);
        message << quint8(1) << quint32(11) << text << quint32(0);
        const int padding = 8 - (payload.size() + 5) % 8 + 8;
        QByteArray packet;
        QDataStream header(&packet, QIODevice::WriteOnly);
        header << quint32(payload.size() + 1 + padding) << quint8(padding);
        server.nextPendingConnection()->write("SSH-2.0-test\r\n" + packet + payload + QByteArray(padding, '\0'));
    });
    m_sshPort = server.serverPort();
    const auto resetPort = qScopeGuard([this] { m_sshPort = 0; });
    QVERIFY(OpenSSHKeyGen::generateEd25519(m_sshKey));
    const auto path = m_dir.filePath(QStringLiteral("server-text.kdbx"));
    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, path, true);

    const std::unique_ptr<QDialog> dialog(ClassicBridge::createDatabaseSettingsDialog(m_window.get(), db, 2, 0, {}));
    auto* page = dialog->findChild<DatabaseSettingsWidgetRemote*>();
    page->findChild<QPushButton*>(QStringLiteral("testSftpButton"))->click();
    const auto shown = page->findChild<QWidget*>(QStringLiteral("messageWidget"))->property("text").toString();
    QVERIFY2(Qt::mightBeRichText(shown), qPrintable(shown));
    QTextDocument document;
    document.setHtml(shown);
    QVERIFY2(document.toPlainText().contains(QStringLiteral("<a href='https://example.test'>")), qPrintable(shown));
    QVERIFY2(!shown.contains(QStringLiteral("<a")), qPrintable(shown));
#endif
}

void TestModernGui::allowAutomaticSync(const QString& path)
{
    Database db;
    QVERIFY(db.open(path, m_key));
    const QSharedPointer<Database> shared(&db, [](Database*) {});
    auto record = RemoteSyncState::loadForDatabase(path);
    record.autoSyncApproval = ClassicBridge::remoteSyncApproval(shared, QStringLiteral("Server"));
    QVERIFY(!record.autoSyncApproval.isEmpty());
    RemoteSyncState::saveForDatabase(path, record);
}

void TestModernGui::testMainSyncTarget()
{
    const auto serverPath = createDisposableVault(QStringLiteral("main-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("main-local.kdbx"));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    const auto addTarget = [&](const QString& name) {
        RemoteSettings settings(db);
        auto* params = new RemoteParams;
        params->name = name;
        params->downloadCommand = QStringLiteral("download ") + name;
        params->downloadTimeoutMsec = 5000;
        params->uploadTimeoutMsec = 5000;
        settings.addRemoteParams(params);
        settings.saveSettings();
        RemoteSyncState::approveCommand(localPath, *params, db);
        qDeleteAll(settings.getAllRemoteParams());
    };
    const auto cleanup = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
    });
    config()->remove(Config::GUI_RemoteSyncState);
    addTarget(QStringLiteral("Backup"));
    QVERIFY(db->save());
    RemoteHandler::setRemoteProcessFunc([serverPath](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, {}));
    });
    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* menu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && menu);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("syncMenuButton")) == nullptr);
    QCOMPARE(syncButton->menu(), menu);

    // 1. The only target is the main one, so the popover exposes 1-click Sync Now
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QCOMPARE(RemoteSyncState::loadForDatabase(localPath).lastProfile, QStringLiteral("Backup"));
    QVERIFY(syncButton->isEnabled());

    // 2. With two targets and no main target, the user chooses from target rows (popover hides Sync Now,
    // both clicking Sync button and Ctrl+Shift+S open the menu)
    emit kpxcApp->lockRequested();
    db = QSharedPointer<Database>::create();
    QVERIFY(db->open(localPath, m_key));
    addTarget(QStringLiteral("Server"));
    QVERIFY(db->save());
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QMetaObject::invokeMethod(menu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(menu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton")) == nullptr);
    bool menuOpened = false;
    QTimer::singleShot(100, menu, [&] {
        menuOpened = menu->isVisible();
        menu->close();
    });
    syncButton->click();
    QTRY_VERIFY(menuOpened);
    QTRY_VERIFY(!menu->isVisible());

    QShortcut* quickSyncShortcut = nullptr;
    for (auto* sc : m_window->findChildren<QShortcut*>()) {
        if (sc->key() == QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_S)) {
            quickSyncShortcut = sc;
            break;
        }
    }
    QVERIFY(quickSyncShortcut);
    bool shortcutMenuOpened = false;
    QTimer::singleShot(100, menu, [&] {
        shortcutMenuOpened = menu->isVisible();
        menu->close();
    });
    emit quickSyncShortcut->activated();
    QTRY_VERIFY(shortcutMenuOpened);
    QTRY_VERIFY(!menu->isVisible());

    // The approved target is gone, for example because another device removed it. Saving ends the pause.
    {
        auto stale = RemoteSyncState::loadForDatabase(localPath);
        stale.mainTarget = QStringLiteral("Gone");
        stale.autoSyncApproval = QStringLiteral("approval");
        RemoteSyncState::saveForDatabase(localPath, stale);
        DatabaseSettingsWidgetRemote page;
        page.enableAutoSync();
        page.loadSettings(GuiFrontendHost::activeHost()->activeDatabase());
        auto* mainTarget = page.findChild<QCheckBox*>(QStringLiteral("mainTargetCheckBox"));
        QVERIFY(!mainTarget->isChecked());
        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        QVERIFY(page.saveSettings());
        QVERIFY(RemoteSyncState::loadForDatabase(localPath).autoSyncApproval.isEmpty());
        // Without the other target, the last one is the main one
        page.findChild<QPushButton*>(QStringLiteral("removeSettingsButton"))->click();
        QVERIFY(mainTarget->isChecked());
    }

    // 3. Choose one in the settings
    {
        const auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
        DatabaseSettingsWidgetRemote page;
        page.enableAutoSync();
        page.loadSettings(openDb);
        auto* targets = page.findChild<QListWidget*>(QStringLiteral("settingsListWidget"));
        auto* mainTarget = page.findChild<QCheckBox*>(QStringLiteral("mainTargetCheckBox"));
        auto* autoSync = page.findChild<QCheckBox*>(QStringLiteral("autoSyncCheckBox"));
        targets->setCurrentItem(targets->findItems(QStringLiteral("Server"), Qt::MatchExactly).first());
        QVERIFY(mainTarget->isEnabled() && !mainTarget->isChecked());
        QVERIFY(!autoSync->isEnabled());
        mainTarget->click();
        QVERIFY(autoSync->isEnabled() && !autoSync->isChecked());
        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        QVERIFY(page.saveSettings());
        QVERIFY(!mainTarget->isEnabled() && mainTarget->isChecked());

        // Not the main one, and neither is a new one
        targets->setCurrentItem(targets->findItems(QStringLiteral("Backup"), Qt::MatchExactly).first());
        QVERIFY(mainTarget->isEnabled() && !mainTarget->isChecked());
        page.findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("New"));
        QVERIFY(mainTarget->isEnabled() && !mainTarget->isChecked());
    }
    emit kpxcApp->lockRequested();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    const auto record = RemoteSyncState::loadForDatabase(localPath);
    QCOMPARE(record.lastProfile, QStringLiteral("Server"));
    QCOMPARE(record.mainTarget, QStringLiteral("Server"));
    QVERIFY(record.autoSyncApproval.isEmpty());
    QVERIFY(!m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"))->isActive());
}

void TestModernGui::testAutomaticSync_data()
{
    testSyncUploadsOnlyWhenNeeded_data();
}

void TestModernGui::testAutomaticSync()
{
    QFETCH(bool, direct);
    if (direct) {
        START_SSH_SERVER();
    }
    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    // Every sync has to remove its temporary files again
    const auto tempPath = m_dir.filePath(QStringLiteral("auto-temp-%1").arg(direct));
    QVERIFY(QDir().mkpath(tempPath));
    const auto oldTempPath = qgetenv("TMPDIR");
    qputenv("TMPDIR", QFile::encodeName(tempPath));
    const auto restoreTempPath = qScopeGuard([&oldTempPath] {
        if (oldTempPath.isNull()) {
            qunsetenv("TMPDIR");
        } else {
            qputenv("TMPDIR", oldTempPath);
        }
    });

    const auto serverPath = m_dir.filePath(QStringLiteral("auto-server-%1.kdbx").arg(direct));
    const auto localPath = m_dir.filePath(QStringLiteral("auto-local-%1.kdbx").arg(direct));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, direct);
    QVERIFY(db->save());

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(syncButton && banner && timer && entries);

    // 1. Off until allowed here. This also confirms the server.
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(!timer->isActive());
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(!timer->isActive());
    {
        DatabaseSettingsWidgetRemote page;
        page.enableSftp();
        page.enableAutoSync();
        page.loadSettings(GuiFrontendHost::activeHost()->activeDatabase());
        auto* autoSync = page.findChild<QCheckBox*>(QStringLiteral("autoSyncCheckBox"));
        QVERIFY(autoSync->isEnabled() && !autoSync->isChecked());
        autoSync->click();
        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        QVERIFY(page.saveSettings());
        QVERIFY(autoSync->isChecked());
    }
    emit kpxcApp->lockRequested();

    // 2. After unlocking, a change on the server arrives without a message
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("From phone")));
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(timer->isActive());
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("From phone")), 10000);
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(!banner->isVisible());
    QVERIFY(syncButton->isEnabled());
    const auto listed = [&](const QString& title) {
        for (int i = 0; i < entries->count(); ++i) {
            if (entries->item(i)->text().contains(title)) {
                return true;
            }
        }
        return false;
    };
    QTRY_VERIFY(listed(QStringLiteral("From phone")));
    if (direct) {
        // SFTP uses a continuous light check well within the ~30s arrival target
        QTRY_VERIFY(timer->isActive() && timer->remainingTime() <= 30000);
    } else {
        // Custom commands keep the slower full-check interval
        QTRY_VERIFY(timer->isActive() && timer->remainingTime() > 60000);
    }

    // 3. A change here is uploaded soon after it was saved
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Added here"));
    entry->setGroup(openDb->rootGroup());
    QVERIFY(openDb->save());
    QVERIFY(timer->remainingTime() <= 4000);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(serverPath).contains(QStringLiteral("Added here")), 10000);
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(!banner->isVisible());

    // 4. Nothing changed: no merge, so the user does not even have to be idle
    const auto record = RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("Server"));
    QCOMPARE(record.syncedFileSha256, RemoteSyncState::computeFileSha256(localPath));
    QCOMPARE(record.serverFileSha256, RemoteSyncState::computeFileSha256(serverPath));
    ClassicBridge::AutomaticSync automatic;
    automatic.localSha256 = record.syncedFileSha256;
    automatic.serverSha256 = record.serverFileSha256;
    automatic.mayMerge = [] { return false; };
    const auto sync = [&] {
        return ClassicBridge::syncWithRemote(
            m_window.get(), openDb, QStringLiteral("Server"), [](QString*) { return false; }, {}, {}, automatic);
    };
    auto result = sync();
    QVERIFY2(result.success, qPrintable(result.errorMessage));
    QVERIFY(!result.uploaded && !result.localChanged);

    // With a change, the same call leaves everything as it is
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Not yet")));
    result = sync();
    QVERIFY(!result.success);
    QCOMPARE(result.problem, ClassicBridge::SyncProblem::Postponed);
    QVERIFY(!openDb->isModified());
    QVERIFY(!openDb->rootGroup()->findEntryByPath(QStringLiteral("/Not yet")));

    // A failed download leaves nothing behind either
    QVERIFY(QFile::remove(serverPath));
    result = sync();
    QVERIFY(!result.success);
    QCOMPARE(QDir(tempPath).entryList(QDir::Dirs | QDir::NoDotAndDotDot), QStringList());

    // 5. A lock stops it
    emit kpxcApp->lockRequested();
    QVERIFY(!timer->isActive());
}

void TestModernGui::testAutomaticSyncNeedsApproval()
{
    const auto cleanup = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
    });
    config()->remove(Config::GUI_RemoteSyncState);
    const auto serverPath = createDisposableVault(QStringLiteral("approval-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("approval-local.kdbx"));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, false);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    // Any change of the target needs another approval, also when only the target type or the database differs
    RemoteParams params;
    params.downloadTimeoutMsec = params.uploadTimeoutMsec = 1000;
    params.downloadCommand = QStringLiteral("download");
    const auto approval = RemoteSyncState::approvalFor(params, db);
    QCOMPARE(RemoteSyncState::approvalFor(params, db), approval);
    QSet<QString> approvals{approval, RemoteSyncState::approvalFor(params, QSharedPointer<Database>::create())};
    const QList<std::function<void(RemoteParams&)>> changes{
        [](RemoteParams& p) { p.downloadCommand += QLatin1Char('x'); },
        [](RemoteParams& p) { p.downloadInput = QStringLiteral("x"); },
        [](RemoteParams& p) { p.uploadCommand = QStringLiteral("x"); },
        [](RemoteParams& p) { p.uploadInput = QStringLiteral("x"); },
        [](RemoteParams& p) { p.useSftp = true; },
        [](RemoteParams& p) { p.sftpHost = QStringLiteral("x"); },
        [](RemoteParams& p) { p.sftpPort = 23; },
        [](RemoteParams& p) { p.sftpUser = QStringLiteral("x"); },
        [](RemoteParams& p) { p.sftpPath = QStringLiteral("x"); },
        [](RemoteParams& p) { p.sftpKeyEntry = QUuid::createUuid(); }};
    for (const auto& change : changes) {
        change(params);
        approvals << RemoteSyncState::approvalFor(params, db);
    }
    QCOMPARE(approvals.size(), changes.size() + 2);

    // Another device changes the command
    std::atomic<int> commandsRun{0};
    RemoteHandler::setRemoteProcessFunc([&commandsRun, serverPath](QObject* parent) {
        ++commandsRun;
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, serverPath));
    });
    auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    commands.replace(QStringLiteral("cp "), QStringLiteral("download; upload; cp "));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, commands);
    QVERIFY(db->save());

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(!timer->isActive());
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("attention"));
    timer->start(0); // Even then
    QTest::qWait(200);
    QCOMPARE(commandsRun.load(), 0);

    // The button leads to the settings instead of running the new command
    triggerSyncPopoverAction(m_window.get());
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>());
    QPointer<QDialog> dialog = qobject_cast<QDialog*>(m_window->findChild<DatabaseSettingsDialog*>()->window());
    QVERIFY(dialog);
    QCOMPARE(commandsRun.load(), 0);
    auto* page = dialog->findChild<DatabaseSettingsWidgetRemote*>();
    auto* autoSync = page->findChild<QCheckBox*>(QStringLiteral("autoSyncCheckBox"));
    QVERIFY(autoSync->isVisible() && autoSync->isEnabled() && !autoSync->isChecked());
    QVERIFY(page->findChild<QWidget*>(QStringLiteral("messageWidget"))->isVisible());

    // Closing it without a decision changes nothing
    const auto ok = [&] {
        dialog->findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"))->button(QDialogButtonBox::Ok)->click();
    };
    ok();
    QTRY_VERIFY(!dialog);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("attention"));

    triggerSyncPopoverAction(m_window.get());
    QTRY_VERIFY(m_window->findChild<DatabaseSettingsDialog*>());
    dialog = qobject_cast<QDialog*>(m_window->findChild<DatabaseSettingsDialog*>()->window());
    page = dialog->findChild<DatabaseSettingsWidgetRemote*>();
    page->findChild<QCheckBox*>(QStringLiteral("autoSyncCheckBox"))->click();
    page->findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
    ok();
    QTRY_VERIFY(!dialog);
    QVERIFY(timer->isActive());
    GuiFrontendHost::activeHost()->activeDatabase()->save();
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("synced"), 10000);
    QVERIFY(commandsRun > 0);
}

void TestModernGui::testAutomaticSyncNeverAsks()
{
    START_SSH_SERVER();
    MessageBox::setNextAnswer(MessageBox::NoButton); // A question would be shown
    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);
    const auto serverPath = m_dir.filePath(QStringLiteral("quiet-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("quiet-local.kdbx"));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);
    {
        Database other;
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("other password")));
        QVERIFY(other.setKey(key));
        QVERIFY(other.saveAs(serverPath));
    }
    const auto serverHash = RemoteSyncState::computeFileSha256(serverPath);

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    bool asked = false;
    QTimer watch;
    connect(&watch, &QTimer::timeout, this, [&] {
        if (auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
            asked = true;
            dialog->reject();
        }
    });
    watch.start(10);

    // 1. A server that this computer does not know. The key is not used.
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("attention"), 10000);
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("does not know the server")));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("known-hosts"))));
    QVERIFY(!QFile::exists(m_dir.filePath(QStringLiteral("sftp-log"))));
    QTRY_VERIFY(timer->isActive());
    QVERIFY(timer->remainingTime() > 60000);

    // 2. Another password on the server
    MessageBox::setNextAnswer(MessageBox::Yes);
    db = GuiFrontendHost::activeHost()->activeDatabase();
    SftpConnection connection([&] {
        RemoteSettings settings(db);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        return params;
    }());
    QString error;
    QVERIFY2(connection.open(m_window.get(), db, &error), qPrintable(error));
    timer->start(0);
    QTRY_VERIFY_WITH_TIMEOUT(syncButton->toolTip().contains(QStringLiteral("could not be opened")), 10000);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("attention"));

    // Saving does not repeat it right away
    QTRY_VERIFY(timer->isActive());
    QVERIFY(db->save());
    QVERIFY(timer->remainingTime() > 60000);

    // 3. No server. The next attempts come sooner, but less and less often.
    m_sshServer.reset();
    timer->start(0);
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("offline"), 10000);
    QVERIFY(!syncButton->text().contains(QStringLiteral("Server not reachable")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Server not reachable")));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* cardTitle = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    QVERIFY(cardTitle);
    QCOMPARE(cardTitle->text(), QStringLiteral("Server not reachable"));
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Server")) == nullptr);
    QTRY_VERIFY(timer->isActive());
    QVERIFY(timer->remainingTime() <= 40000);
    timer->start(0);
    QTRY_VERIFY_WITH_TIMEOUT(timer->isActive() && timer->remainingTime() > 35000, 10000);

    QVERIFY(!asked);
    QVERIFY(!banner->isVisible());
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverHash);
}

void TestModernGui::testAutomaticSyncWaitsForUser()
{
    const auto cleanup = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
    });
    config()->remove(Config::GUI_RemoteSyncState);
    const auto serverPath = m_dir.filePath(QStringLiteral("waits-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("waits-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, false);
    auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    commands.replace(QStringLiteral("cp \\\""), QStringLiteral("download \\\""));
    commands.replace(QStringLiteral("cp {"), QStringLiteral("upload {"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, commands);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    // Each command waits until the test has done what is planned for it. This happens in the event loop of the sync.
    std::atomic<int> commandsStarted{0};
    QSemaphore gate;
    int commandsHandled = 0;
    std::function<void()> duringNextCommand;
    std::function<void()> duringUploadCheck;
    QTimer commandWatch;
    connect(&commandWatch, &QTimer::timeout, this, [&] {
        if (commandsStarted > commandsHandled) {
            ++commandsHandled;
            if (const auto action = std::exchange(duringNextCommand, std::exchange(duringUploadCheck, {}))) {
                action();
            }
            gate.release();
        }
    });
    commandWatch.start(5);
    RemoteHandler::setRemoteProcessFunc([&, serverPath](QObject* parent) {
        ++commandsStarted;
        gate.tryAcquire(1, 10000);
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, serverPath));
    });

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* editButton = [this] { return m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton")); }();
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    const auto edit = [&] {
        entries->setCurrentRow(0);
        QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton")));
        editButton = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
        editButton->click();
        QVERIFY(m_window->findChild<EntryEditorWidget*>());
    };
    const auto stopEditing = [&] {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    };

    // 1. The editor is open, so it does not even start
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(entries->count(), 1);
    edit();
    timer->start(0);
    QTest::qWait(100);
    QCOMPARE(commandsStarted.load(), 0);
    QVERIFY(timer->isActive());
    stopEditing();

    // 2. The user starts editing during the download, so the merge has to wait
    const auto state = [&] { return syncButton->property("syncState").toString(); };
    QString stateDuringSync;
    duringNextCommand = [&] {
        stateDuringSync = state();
        edit();
    };
    timer->start(0);
    QTRY_COMPARE(commandsStarted.load(), 1);
    QTRY_VERIFY(state() != QLatin1String("syncing"));
    QCOMPARE(stateDuringSync, QStringLiteral("syncing"));
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(m_window->findChild<EntryEditorWidget*>());
    QVERIFY(!openDb->isModified());
    QCOMPARE(openDb->rootGroup()->entries().size(), 1);
    QVERIFY(timer->isActive() && timer->remainingTime() <= 6000);
    stopEditing();

    // 3. A save during the check before the upload is not lost and counts as not synced yet
    int listedDuringSync = 0;
    duringNextCommand = [] {};
    duringUploadCheck = [&] {
        // Already merged and shown
        QTRY_COMPARE(entries->count(), 2);
        listedDuringSync = entries->count();
        auto* entry = new Entry;
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("During upload"));
        entry->setGroup(openDb->rootGroup());
        QVERIFY(openDb->save());
    };
    timer->start(0);
    QTRY_COMPARE(state(), QStringLiteral("pending"));
    QCOMPARE(commandsStarted.load(), 4);
    QCOMPARE(listedDuringSync, 2);
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"On desktop", "On server"}));
    QVERIFY(timer->isActive() && timer->remainingTime() <= 4000);

    // 4. A click during an automatic sync starts one with the usual messages right after it
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    bool bannerBefore = true;
    bool bannerAfter = false;
    duringNextCommand = [&] {
        bannerBefore = banner->isVisible();
        triggerSyncPopoverAction(m_window.get());
        bannerAfter = banner->isVisible();
    };
    timer->start(0);
    QTRY_COMPARE(banner->property("bannerState").toString(), QStringLiteral("success"));
    QVERIFY(!bannerBefore && bannerAfter);
    QCOMPARE(entryTitlesInFile(serverPath), QStringList({"During upload", "On desktop", "On server"}));

    // The database cannot move to another file during a sync
    bool saveAsAsked = false;
    bool acted = false;
    QTimer dialogWatch;
    connect(&dialogWatch, &QTimer::timeout, this, [&] {
        if (auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
            saveAsAsked = true;
            dialog->reject();
        }
    });
    dialogWatch.start(10);
    auto* saveAs = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabaseAs"));
    QVERIFY(saveAs && saveAs->isEnabled());
    duringNextCommand = [&] {
        saveAs->trigger();
        acted = true;
    };
    timer->start(0);
    QTRY_VERIFY(acted);
    QVERIFY(!saveAsAsked);
    QTRY_VERIFY(state() != QLatin1String("syncing"));
    saveAs->trigger();
    QVERIFY(saveAsAsked);
    dialogWatch.stop();

    // 5. Locked during the download: nothing is merged or uploaded
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Too late")));
    const int before = commandsStarted;
    duringNextCommand = [] { emit kpxcApp->lockRequested(); };
    timer->start(0);
    QTRY_COMPARE(commandsStarted.load(), before + 1);
    QTest::qWait(200);
    QCOMPARE(commandsStarted.load(), before + 1);
    QVERIFY(!timer->isActive());
    QVERIFY(!entryTitlesInFile(localPath).contains(QStringLiteral("Too late")));
}

// The user can lock and unlock while an automatic sync still waits for the server
void TestModernGui::testAutomaticSyncAcrossSessions()
{
    const auto cleanup = qScopeGuard([] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
        config()->remove(Config::AutoReloadOnChange);
    });
    config()->remove(Config::GUI_RemoteSyncState);
    config()->set(Config::AutoReloadOnChange, true);
    const auto serverPath = m_dir.filePath(QStringLiteral("sessions-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("sessions-local.kdbx"));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, false);
    auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    commands.replace(QStringLiteral("cp \\\""), QStringLiteral("download \\\""));
    commands.replace(QStringLiteral("cp {"), QStringLiteral("upload {"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, commands);
    QVERIFY(db->save());
    QVERIFY(QFile::copy(localPath, serverPath));
    allowAutomaticSync(localPath);

    std::atomic<bool> commandWaits{false};
    QSemaphore gate;
    RemoteHandler::setRemoteProcessFunc([&, serverPath](QObject* parent) {
        commandWaits = true;
        gate.tryAcquire(1, 10000);
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, serverPath));
    });
    std::function<void()> duringCommand;
    QTimer commandWatch;
    connect(&commandWatch, &QTimer::timeout, this, [&] {
        if (commandWaits.exchange(false)) {
            if (const auto action = std::exchange(duringCommand, {})) {
                action();
            }
            gate.release();
        }
    });
    commandWatch.start(5);

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));

    // 1. Both files are the same, so this sync saves nothing. Meanwhile, another program replaces the local file. That
    // file was never synced, so it must not be recorded as synced.
    const auto syncedHash = RemoteSyncState::computeFileSha256(localPath);
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QString recordedHash;
    bool replaced = false;
    duringCommand = [&] {
        // The app has not noticed it yet
        GuiFrontendHost::activeHost()->activeDatabase()->blockSignals(true);
        replaced = addEntryToFile(localPath, QStringLiteral("Other program"));
    };
    timer->start(0);
    QTRY_VERIFY(
        !(recordedHash =
              RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("Server")).syncedFileSha256)
             .isEmpty());
    QVERIFY(replaced);
    QCOMPARE(recordedHash, syncedHash);

    // 2. A new session during the sync
    emit kpxcApp->lockRequested();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE(entries->count(), 2);
    bool unlockedAgain = false;
    bool acted = false;
    duringCommand = [&] {
        emit kpxcApp->lockRequested();
        // Another database cannot be opened now, but the same one can be unlocked
        for (auto* field : pages->widget(0)->findChildren<QLineEdit*>()) {
            if (field->echoMode() == QLineEdit::Password) {
                field->setText(QStringLiteral("disposable"));
                emit field->returnPressed();
            }
        }
        unlockedAgain = GuiFrontendHost::activeHost()->isDatabaseOpened();
        // The old sync has not ended yet
        if (unlockedAgain && addEntryToFile(localPath, QStringLiteral("After unlocking"))) {
            emit GuiFrontendHost::activeHost() -> activeDatabase()->databaseFileChanged(false);
        }
        acted = true;
    };
    timer->start(0);
    QTRY_VERIFY(acted);
    QVERIFY(unlockedAgain);
    QTRY_VERIFY(syncButton->isEnabled());
    QTRY_COMPARE(entries->count(), 3); // Reloaded
}

// Quitting ends all event loops, also the one that watches for a server that stopped answering
void TestModernGui::testQuitDuringStalledSync()
{
    START_SSH_SERVER();
    const auto path = m_dir.filePath(QStringLiteral("stalled.kdbx"));
    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, path, true);
    RemoteSettings settings(db);
    const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
    qDeleteAll(settings.getAllRemoteParams());
    const auto started = m_dir.filePath(QStringLiteral("stalled"));
    QFile command(m_dir.filePath(QStringLiteral("sftp-command")));
    QVERIFY(command.open(QIODevice::WriteOnly | QIODevice::Truncate));
    command.write(QStringLiteral("#!/bin/sh\ntouch \"%1\"\nexec sleep 30\n").arg(started).toUtf8());
    command.close();

    // Only the event loops matter here, not what the app does when it really ends
    const QSignalBlocker noAboutToQuit(qApp);
    bool opened = true;
    QElapsedTimer sinceQuit;
    QTimer watch;
    connect(&watch, &QTimer::timeout, this, [&] {
        if (QFile::exists(started)) {
            watch.stop();
            sinceQuit.start();
            QCoreApplication::quit();
        }
    });
    watch.start(20);
    QTimer::singleShot(0, this, [&] {
        SftpConnection connection(params);
        QString error;
        opened = connection.open(m_window.get(), db, &error);
    });
    QCoreApplication::exec(); // Later event loops only work again after this has returned
    QVERIFY(!opened);
    QVERIFY(sinceQuit.isValid());
    QVERIFY2(sinceQuit.elapsed() < 5000, qPrintable(QString::number(sinceQuit.elapsed())));
}

// A sync pauses KeeShare, and saving during the pause ends the watching of shared files
void TestModernGui::testSharingResumesAfterSync()
{
    const auto original = KeeShare::active();
    const auto restore = qScopeGuard([&] { KeeShare::setActive(original); });
    KeeShareSettings::Active active;
    active.in = true;
    KeeShare::setActive(active);

    const auto sharePath = m_dir.filePath(QStringLiteral("resumed-share.kdbx"));
    const auto path = m_dir.filePath(QStringLiteral("resumed.kdbx"));
    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    auto* group = new Group;
    group->setUuid(QUuid::createUuid());
    group->setName(QStringLiteral("Shared"));
    group->setParent(db->rootGroup());
    KeeShareSettings::Reference reference;
    reference.type = KeeShareSettings::ImportFrom;
    reference.uuid = group->uuid();
    reference.path = sharePath;
    reference.password = QStringLiteral("disposable");
    KeeShare::setReferenceTo(group, reference);
    QVERIFY(createSyncDatabase(sharePath, QStringLiteral("Shared before")));
    KeeShare::instance()->connectDatabase(db, {});
    const auto disconnectDatabase = qScopeGuard([&] { KeeShare::instance()->connectDatabase({}, db); });
    QTRY_COMPARE(group->entries().size(), 1);

    QVERIFY(KeeShare::instance()->setSharingEnabled(db, false));
    emit db->modified();
    QVERIFY(addEntryToFile(sharePath, QStringLiteral("Shared meanwhile")));
    QVERIFY(KeeShare::instance()->setSharingEnabled(db, true));
    QTRY_COMPARE(group->entries().size(), 2);
}

void TestModernGui::testSyncDetailedStatusEvaluation()
{
    using namespace RemoteSyncState;

    const QString localV1 = QStringLiteral("aaaa");
    const QString localV2 = QStringLiteral("bbbb");
    const QString serverV1 = QStringLiteral("1111");
    const QString serverV2 = QStringLiteral("2222");

    ProfileRecord syncedRec;
    syncedRec.lastSyncEpochSec = 1700000000;
    syncedRec.syncedFileSha256 = localV1;
    syncedRec.serverFileSha256 = serverV1;

    // 1. All 4 states from 3 hashes
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.observedServerSha256 = serverV1;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::Synced);
        QVERIFY(!r.localChanged && !r.serverChanged);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Synced"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("synced"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV2;
        input.observedServerSha256 = serverV1;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::LocalChanged);
        QVERIFY(r.localChanged && !r.serverChanged);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Changes here to upload"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("pending"));
    }
    {
        // Unsaved in-memory edits count as locally changed even when on-disk hash still matches
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.observedServerSha256 = serverV1;
        input.hasUnsavedChanges = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::LocalChanged);
        QVERIFY(r.localChanged && !r.serverChanged);
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.observedServerSha256 = serverV2;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::ServerChanged);
        QVERIFY(!r.localChanged && r.serverChanged);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Newer version on the server"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("pending"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV2;
        input.observedServerSha256 = serverV2;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::BothChanged);
        QVERIFY(r.localChanged && r.serverChanged);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Changes on both sides, will be merged"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("pending"));
    }
    {
        // Server changed + unsaved local edit -> BothChanged
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.observedServerSha256 = serverV2;
        input.hasUnsavedChanges = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::BothChanged);
        QVERIFY(r.localChanged && r.serverChanged);
    }

    // 2. Upload-only targets never report a server change
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.observedServerSha256 = serverV2;
        input.canCheckServer = false;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::Synced);
        QVERIFY(!r.serverChanged);
    }

    // 3. Problem and action states
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.hasError = true;
        input.serverUnreachable = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::ServerUnreachable);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Server not reachable"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("offline"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.hasError = true;
        input.serverFileMissing = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::ServerFileMissing);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Server file missing"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("error"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV2;
        input.observedServerSha256 = serverV2;
        input.hasError = true;
        input.concurrentChange = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::ConcurrentChange);
        QVERIFY(r.localChanged);
        QVERIFY(r.serverChanged);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Server busy"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("pending"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.needsApproval = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::NeedsApproval);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Needs approval"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("attention"));
    }
    {
        TargetStatusInput input;
        input.record = syncedRec;
        input.currentLocalSha256 = localV1;
        input.hasError = true;
        input.needsUser = true;
        const auto r = evaluateTargetStatus(input);
        QCOMPARE(r.status, TargetStatus::NeedsUser);
        QCOMPARE(statusTitle(r.status), QStringLiteral("Action needed"));
        QCOMPARE(statusStateProperty(r.status), QStringLiteral("attention"));
    }
}

void TestModernGui::testSyncDetailedStatusStates()
{
    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("status-states-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("status-states-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("Initial")));
    auto db = createSyncDatabase(localPath, QStringLiteral("Initial"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, false);
    auto commands = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    commands.replace(QStringLiteral("cp \\\""), QStringLiteral("download \\\""));
    commands.replace(QStringLiteral("cp {"), QStringLiteral("upload {"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, commands);
    QVERIFY(db->save());
    {
        RemoteSettings rs(db);
        if (auto* p = rs.getRemoteParams(QStringLiteral("Server"))) {
            RemoteSyncState::approveCommand(localPath, *p, db);
        }
        qDeleteAll(rs.getAllRemoteParams());
    }

    std::atomic<int> commandsStarted{0};
    QSemaphore gate;
    int commandsHandled = 0;
    std::function<void()> duringNextCommand;
    QTimer commandWatch;
    connect(&commandWatch, &QTimer::timeout, this, [&] {
        if (commandsStarted > commandsHandled) {
            ++commandsHandled;
            if (const auto action = std::exchange(duringNextCommand, {})) {
                action();
            }
            gate.release();
        }
    });
    commandWatch.start(5);
    RemoteHandler::setRemoteProcessFunc([&, serverPath](QObject* parent) {
        ++commandsStarted;
        gate.tryAcquire(1, 10000);
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, serverPath));
    });

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(syncButton && syncMenu && timer && pages && entries);

    const auto openSyncMenuCard = [&]() {
        QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
        auto* title = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
        auto* detail = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardDetail"));
        auto* note = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardRemoteNote"));
        auto* row = syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Server"));
        return std::tuple{title, detail, note, row};
    };

    // 1. Manual sync with auto-sync OFF -> Synced + "as of the last check", no extra background calls
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    const int callsAfterManualSync = commandsStarted.load();
    QTest::qWait(150);
    QCOMPARE(commandsStarted.load(), callsAfterManualSync);
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && detail && note && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Synced"));
        QVERIFY(note->text().contains(QStringLiteral("as of the last check")));
        QVERIFY(note->text().contains(QStringLiteral("Automatic sync is off")));
    }

    // 2. Unsaved local change -> Changes here to upload
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(openDb);
    {
        auto* e = new Entry;
        e->setUuid(QUuid::createUuid());
        e->setTitle(QStringLiteral("Unsaved Local"));
        e->setGroup(openDb->rootGroup());
    }
    QVERIFY(openDb->isModified());
    QMetaObject::invokeMethod(m_window.get(), "updateSyncUi", Qt::DirectConnection);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && detail && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Changes here to upload"));
        QVERIFY(detail->text().contains(QStringLiteral("Unsaved local changes")));
    }

    // Sync to return to clean Synced baseline (saves + uploads)
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    // 3. Enable automatic sync, modify server, and trigger postponed sync -> Newer version on the server
    allowAutomaticSync(localPath);
    lockWindow();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() >= 1);
    timer->stop();

    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Server Newer Entry")));

    // First verify ClassicBridge::syncWithRemote directly returns serverSha256 on Postponed
    {
        const auto rec = RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("Server"));
        ClassicBridge::AutomaticSync automatic;
        automatic.localSha256 = rec.syncedFileSha256;
        automatic.serverSha256 = rec.serverFileSha256;
        automatic.mayMerge = [] { return false; };
        const auto res = ClassicBridge::syncWithRemote(
            m_window.get(),
            GuiFrontendHost::activeHost()->activeDatabase(),
            QStringLiteral("Server"),
            [](QString*) { return false; },
            {},
            {},
            automatic);
        QVERIFY(!res.success);
        QCOMPARE(res.problem, ClassicBridge::SyncProblem::Postponed);
        QCOMPARE(res.serverSha256, RemoteSyncState::computeFileSha256(serverPath));
    }

    // Now exercise live automatic sync postponed by opening the editor during download
    const auto openEditor = [&] {
        entries->setCurrentRow(0);
        QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton")));
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        QVERIFY(m_window->findChild<EntryEditorWidget*>());
    };
    const auto closeEditor = [&] {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        if (editor) {
            editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
            QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
        }
    };

    const int beforePostponed = commandsStarted.load();
    duringNextCommand = [&] { openEditor(); };
    timer->start(0);
    QTRY_COMPARE(commandsStarted.load(), beforePostponed + 1);
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    QVERIFY(!syncButton->text().contains(QStringLiteral("Server newer")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Newer version on the server")));
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && detail && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Newer version on the server"));
    }

    // 4. While server is newer, make an unsaved local change -> Changes on both sides, will be merged
    openDb = GuiFrontendHost::activeHost()->activeDatabase();
    {
        auto* e = new Entry;
        e->setUuid(QUuid::createUuid());
        e->setTitle(QStringLiteral("Both Sides Local"));
        e->setGroup(openDb->rootGroup());
    }
    QVERIFY(openDb->isModified());
    QMetaObject::invokeMethod(m_window.get(), "updateSyncUi", Qt::DirectConnection);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("pending"));
    QVERIFY(!syncButton->text().contains(QStringLiteral("Merge needed")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Changes on both sides")));
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && detail && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Changes on both sides, will be merged"));
        QVERIFY(detail->text().contains(QStringLiteral("Unsaved local changes")));
    }

    // Save locally via UI -> still Changes on both sides, will be merged (with saved detail)
    auto* saveButton = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveButton);
    saveButton->setEnabled(true);
    saveButton->trigger();
    QTRY_VERIFY(!openDb->isModified());
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && detail && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Changes on both sides, will be merged"));
        QVERIFY(detail->text().contains(QStringLiteral("Saved local changes")));
    }

    // Close editor and run sync -> merges both sides and returns to Synced
    closeEditor();
    timer->stop();
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(entryTitlesInFile(serverPath).contains(QStringLiteral("Server Newer Entry")));
    QVERIFY(entryTitlesInFile(serverPath).contains(QStringLiteral("Both Sides Local")));

    // 5. Needs approval state in button and status card (single-target row remains hidden)
    openDb = GuiFrontendHost::activeHost()->activeDatabase();
    auto modifiedCommands = openDb->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    modifiedCommands.replace(QStringLiteral("download "), QStringLiteral("download-changed "));
    openDb->metadata()->customData()->set(CustomData::RemoteProgramSettings, modifiedCommands);
    QVERIFY(openDb->save());
    lockWindow();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("attention"));
    QVERIFY(!syncButton->text().contains(QStringLiteral("Needs approval")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Automatic sync is paused")));
    {
        auto [title, detail, note, row] = openSyncMenuCard();
        QVERIFY(title && row == nullptr);
        QCOMPARE(title->text(), QStringLiteral("Needs approval"));
    }

    // 6. Upload-only target (custom command without download) shows NO server state
    lockWindow();
    const auto uploadOnlyPath = m_dir.filePath(QStringLiteral("upload-only-local.kdbx"));
    const auto uploadDestPath = m_dir.filePath(QStringLiteral("upload-only-dest.kdbx"));
    auto uploadDb = createSyncDatabase(uploadOnlyPath, QStringLiteral("Upload Entry"));
    QVERIFY(uploadDb);
    {
        RemoteSettings remoteSettings(uploadDb);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("UploadOnly");
        params->uploadCommand = QStringLiteral("upload {DB_PATH}");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        RemoteSyncState::approveCommand(uploadOnlyPath, *params, uploadDb);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }
    QVERIFY(uploadDb->save());
    RemoteHandler::setRemoteProcessFunc([uploadDestPath](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, QString(), uploadDestPath));
    });

    m_window->openDatabase(uploadOnlyPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    const auto uploadRec =
        RemoteSyncState::loadForDatabase(uploadOnlyPath).profiles.value(QStringLiteral("UploadOnly"));
    QVERIFY(uploadRec.serverFileSha256.isEmpty());
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* uploadTitle = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    auto* uploadDetail = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardDetail"));
    auto* uploadNote = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardRemoteNote"));
    QVERIFY(uploadTitle && uploadDetail && uploadNote);
    QCOMPARE(uploadTitle->text(), QStringLiteral("Synced"));
    QVERIFY(!uploadDetail->text().contains(QStringLiteral("server"), Qt::CaseInsensitive));
    QVERIFY(!uploadNote->text().contains(QStringLiteral("server"), Qt::CaseInsensitive));
    QVERIFY(uploadNote->text().contains(QStringLiteral("only uploads")));
}

void TestModernGui::testSyncServerFileMissing()
{
    START_SSH_SERVER();
    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("missing-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("missing-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QVERIFY(db->save());

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    // First sync confirms host and establishes synced state
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("synced"), 10000);

    // Remove the file on the server -> SftpConnection detects SSH_FX_NO_SUCH_FILE -> ServerFileMissing
    QVERIFY(QFile::remove(serverPath));
    const auto directResult = ClassicBridge::syncWithRemote(m_window.get(),
                                                            GuiFrontendHost::activeHost()->activeDatabase(),
                                                            QStringLiteral("Server"),
                                                            [](QString*) { return false; });
    QVERIFY(!directResult.success);
    QCOMPARE(directResult.problem, ClassicBridge::SyncProblem::ServerFileMissing);

    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("error"), 10000);
    QVERIFY(!syncButton->text().contains(QStringLiteral("Server file missing")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Server file missing")));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* cardTitle = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    QVERIFY(cardTitle);
    QCOMPARE(cardTitle->text(), QStringLiteral("Server file missing"));
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Server")) == nullptr);

    // Stop SSH server -> Server not reachable
    m_sshServer.reset();
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE_WITH_TIMEOUT(syncButton->property("syncState").toString(), QStringLiteral("offline"), 10000);
    QVERIFY(!syncButton->text().contains(QStringLiteral("Server not reachable")));
    QVERIFY(syncButton->toolTip().contains(QStringLiteral("Server not reachable")));
}

void TestModernGui::testSyncChangeListPrivacyAndSafety()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 1), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("changes-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("changes-local.kdbx"));
    const auto otherPath = m_dir.filePath(QStringLiteral("changes-other.kdbx"));

    const QUuid sharedUuid = QUuid::createUuid();
    const QUuid deletedUuid = QUuid::createUuid();

    // Base database with Shared Entry + To Delete + Remote target (Synchronize mode so deletions merge)
    auto localDb = QSharedPointer<Database>::create();
    QVERIFY(localDb->setKey(m_key));
    localDb->rootGroup()->setMergeMode(Group::Synchronize);
    {
        auto* shared = new Entry;
        shared->setUuid(sharedUuid);
        shared->setTitle(QStringLiteral("Shared Account"));
        shared->setUsername(QStringLiteral("old-user"));
        shared->setGroup(localDb->rootGroup());

        auto* toDelete = new Entry;
        toDelete->setUuid(deletedUuid);
        toDelete->setTitle(QStringLiteral("Obsolete Login"));
        toDelete->setGroup(localDb->rootGroup());
    }
    addSyncTarget(localDb, serverPath, false);
    QString err;
    QVERIFY2(localDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    {
        RemoteSettings rs(localDb);
        if (auto* p = rs.getRemoteParams(QStringLiteral("Server"))) {
            RemoteSyncState::approveCommand(localPath, *p, localDb);
        }
        qDeleteAll(rs.getAllRemoteParams());
    }
    QVERIFY(QFile::copy(localPath, serverPath));

    // Advance clock so server modifications and deletions win cleanly
    clock->advanceSecond(60);

    // Mutate server copy: add HTML-titled entry, modify Shared Account, delete Obsolete Login, add secret custom data
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));

        auto* htmlEntry = new Entry;
        htmlEntry->setUuid(QUuid::createUuid());
        htmlEntry->setTitle(QStringLiteral("<b>Bank & Trust</b>"));
        htmlEntry->setGroup(serverDb.rootGroup());

        auto* shared = serverDb.rootGroup()->findEntryByUuid(sharedUuid);
        QVERIFY(shared);
        shared->setUsername(QStringLiteral("updated-user"));

        auto* obsolete = serverDb.rootGroup()->findEntryByUuid(deletedUuid);
        QVERIFY(obsolete);
        delete obsolete;

        serverDb.metadata()->customData()->set(QStringLiteral("SecretPluginKey"),
                                               QStringLiteral("SUPER_SECRET_CUSTOM_VALUE_12345"));
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    // Also add a new local entry so both pushed and pulled changes are verified
    {
        Database localMut;
        QVERIFY2(localMut.open(localPath, m_key, &err), qPrintable(err));
        auto* localNew = new Entry;
        localNew->setUuid(QUuid::createUuid());
        localNew->setTitle(QStringLiteral("Local New Entry"));
        localNew->setGroup(localMut.rootGroup());
        QVERIFY2(localMut.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    QVERIFY(createSyncDatabase(otherPath, QStringLiteral("Other Vault Entry")));

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    GuiFrontendHost::activeHost()->activeDatabase()->rootGroup()->setMergeMode(Group::Synchronize);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    // 1. Inspect change list in sync menu: plain text, accurate items, zero custom-data leakage
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    auto* changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    auto* cardDetail = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardDetail"));
    QVERIFY(changesHeader && changesList && cardDetail);
    QCOMPARE(changesHeader->textFormat(), Qt::PlainText);
    QCOMPARE(changesList->textFormat(), Qt::PlainText);
    const QString headerText = changesHeader->text();
    const QString listText = changesList->text();
    QVERIFY2(headerText.contains(QStringLiteral("2 added")), qPrintable(headerText + QStringLiteral(" | ") + listText));
    QVERIFY2(headerText.contains(QStringLiteral("1 changed")),
             qPrintable(headerText + QStringLiteral(" | ") + listText));
    QVERIFY2(headerText.contains(QStringLiteral("1 deleted")),
             qPrintable(headerText + QStringLiteral(" | ") + listText));
    QVERIFY(listText.contains(QStringLiteral("Added (received): <b>Bank & Trust</b>")));
    QVERIFY(listText.contains(QStringLiteral("Added (sent): Local New Entry")));
    QVERIFY(listText.contains(QStringLiteral("Changed (received): Shared Account")));
    QVERIFY(listText.contains(QStringLiteral("Deleted (received): Obsolete Login")));

    // Custom data key and value MUST NEVER appear anywhere in UI or tooltip
    QVERIFY(!listText.contains(QStringLiteral("SUPER_SECRET_CUSTOM_VALUE_12345")));
    QVERIFY(!listText.contains(QStringLiteral("SecretPluginKey")));
    QVERIFY(!cardDetail->text().contains(QStringLiteral("SUPER_SECRET_CUSTOM_VALUE_12345")));
    QVERIFY(!syncButton->toolTip().contains(QStringLiteral("SUPER_SECRET_CUSTOM_VALUE_12345")));

    // 2. Entry titles and custom data values MUST NEVER be persisted to Config
    const QString persistedJson = config()->get(Config::GUI_RemoteSyncState).toString();
    QVERIFY(!persistedJson.contains(QStringLiteral("Bank & Trust")));
    QVERIFY(!persistedJson.contains(QStringLiteral("Local New Entry")));
    QVERIFY(!persistedJson.contains(QStringLiteral("Shared Account")));
    QVERIFY(!persistedJson.contains(QStringLiteral("Obsolete Login")));
    QVERIFY(!persistedJson.contains(QStringLiteral("SUPER_SECRET_CUSTOM_VALUE_12345")));

    // 3. Locking MUST clear in-memory change list and menu widgets immediately
    lockWindow();
    QVERIFY(syncMenu->actions().isEmpty());
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) == nullptr);

    // Reopening the database MUST NOT show the cleared change list
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) == nullptr);

    // 4. Switching to another database clears any active sync change list
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Switch Test Entry")));
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) != nullptr);

    m_window->openDatabase(otherPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(syncMenu->actions().isEmpty());
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) == nullptr);
}

void TestModernGui::testSyncChangeListRecycledIsDeleted()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 2), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("recycle-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("recycle-local.kdbx"));
    const QUuid bankUuid = QUuid::createUuid();
    const QUuid localDeleteUuid = QUuid::createUuid();
    const QUuid alreadyRecycledUuid = QUuid::createUuid();

    // Default merge mode (Group::KeepNewer) with no Recycle Bin initially on either side
    auto localDb = QSharedPointer<Database>::create();
    QVERIFY(localDb->setKey(m_key));
    QCOMPARE(localDb->rootGroup()->mergeMode(), Group::KeepNewer);
    {
        auto* bank = new Entry;
        bank->setUuid(bankUuid);
        bank->setTitle(QStringLiteral("Bank"));
        bank->setGroup(localDb->rootGroup());

        auto* localDel = new Entry;
        localDel->setUuid(localDeleteUuid);
        localDel->setTitle(QStringLiteral("Local Trash"));
        localDel->setGroup(localDb->rootGroup());

        auto* recycled = new Entry;
        recycled->setUuid(alreadyRecycledUuid);
        recycled->setTitle(QStringLiteral("Already Binned"));
        recycled->setGroup(localDb->rootGroup());
    }
    addSyncTarget(localDb, serverPath, false);
    QString err;
    QVERIFY2(localDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    {
        RemoteSettings rs(localDb);
        if (auto* p = rs.getRemoteParams(QStringLiteral("Server"))) {
            RemoteSyncState::approveCommand(localPath, *p, localDb);
        }
        qDeleteAll(rs.getAllRemoteParams());
    }
    QVERIFY(QFile::copy(localPath, serverPath));

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    // 1. Recycle "Bank" on the server copy (creates Recycle Bin on server only) and modify it at the same time
    clock->advanceSecond(60);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* bank = serverDb.rootGroup()->findEntryByUuid(bankUuid);
        QVERIFY(bank);
        bank->setUsername(QStringLiteral("updated-before-delete"));
        serverDb.recycleEntry(bank);
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    auto* changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QVERIFY2(changesHeader->text().contains(QStringLiteral("1 deleted")), qPrintable(changesHeader->text()));
    QVERIFY2(!changesHeader->text().contains(QStringLiteral("added")), qPrintable(changesHeader->text()));
    QVERIFY2(!changesHeader->text().contains(QStringLiteral("changed")), qPrintable(changesHeader->text()));
    QCOMPARE(changesList->text(), QStringLiteral("Deleted (received): Bank"));

    // 2. Recycle an entry locally (creating a local Recycle Bin) and push to server
    clock->advanceSecond(60);
    {
        auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
        auto* localDel = openDb->rootGroup()->findEntryByUuid(localDeleteUuid);
        QVERIFY(localDel);
        openDb->recycleEntry(localDel);
        auto* alreadyRecycled = openDb->rootGroup()->findEntryByUuid(alreadyRecycledUuid);
        QVERIFY(alreadyRecycled);
        openDb->recycleEntry(alreadyRecycled);
        QVERIFY2(openDb->save(Database::Atomic, {}, &err), qPrintable(err));
    }
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QVERIFY2(changesHeader->text().contains(QStringLiteral("2 deleted")), qPrintable(changesHeader->text()));
    QVERIFY2(!changesList->text().contains(QStringLiteral("Recycle Bin")), qPrintable(changesList->text()));
    QVERIFY(changesList->text().contains(QStringLiteral("Deleted (sent): Local Trash")));
    QVERIFY(changesList->text().contains(QStringLiteral("Deleted (sent): Already Binned")));

    // 3. Modifying an already-recycled entry is reported as Changed, not Deleted
    clock->advanceSecond(60);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* alreadyRecycled = serverDb.rootGroup()->findEntryByUuid(alreadyRecycledUuid);
        QVERIFY(alreadyRecycled);
        alreadyRecycled->setUsername(QStringLiteral("changed-in-bin"));
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QVERIFY2(changesHeader->text().contains(QStringLiteral("1 changed")), qPrintable(changesHeader->text()));
    QVERIFY2(!changesHeader->text().contains(QStringLiteral("deleted")), qPrintable(changesHeader->text()));
    QCOMPARE(changesList->text(), QStringLiteral("Changed (received): Already Binned"));
}

void TestModernGui::testSyncChangeListPersistsAcrossNoOpAutoSync()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 3), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("auto-persist-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("auto-persist-local.kdbx"));

    auto db = createSyncDatabase(localPath, QStringLiteral("Bank"));
    addSyncTarget(db, serverPath, false);
    QString err;
    QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));
    allowAutomaticSync(localPath);

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && timer && pages);

    // First auto-sync pulls "From phone"
    clock->advanceSecond(60);
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("From phone")));
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("From phone")), 10000);
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    auto* changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QCOMPARE(changesHeader->text(), QStringLiteral("Last sync changes (just now) · 1 added"));
    QCOMPARE(changesList->text(), QStringLiteral("Added (received): From phone"));

    // 10 minutes later, an automatic sync that finds no changes MUST keep the last change list with its own age
    clock->advanceSecond(600);
    timer->start(0);
    QTRY_COMPARE_WITH_TIMEOUT(
        RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("Server")).lastSyncEpochSec,
        clock->currentDateTimeUtc().toSecsSinceEpoch(),
        10000);

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QCOMPARE(changesHeader->text(), QStringLiteral("Last sync changes (10m ago) · 1 added"));
    QCOMPARE(changesList->text(), QStringLiteral("Added (received): From phone"));

    // Locking still clears the list immediately
    lockWindow();
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) == nullptr);
}

void TestModernGui::testSyncChangeListDownloadOnlyTarget()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 4), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("dlonly-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("dlonly-local.kdbx"));

    auto db = createSyncDatabase(localPath, QStringLiteral("Bank"));
    {
        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("ReadOnly");
        params->downloadCommand = QStringLiteral("cp \"%1\" {TEMP_DATABASE}").arg(serverPath);
        params->downloadTimeoutMsec = 10000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        RemoteSyncState::approveCommand(localPath, *params, db);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }
    QString err;
    QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));

    // Add a local-only entry that can never be uploaded to this target
    clock->advanceSecond(60);
    QVERIFY(addEntryToFile(localPath, QStringLiteral("Only here")));

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    // 1. Server unchanged: no change list, and outcome is not "pushed"
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QCOMPARE(RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("ReadOnly")).lastOutcome,
             QStringLiteral("up_to_date"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList")) == nullptr);
    QVERIFY(!entryTitlesInFile(serverPath).contains(QStringLiteral("Only here")));

    // 2. Server adds an entry: only the received entry is listed, never "Only here"
    clock->advanceSecond(60);
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("From server")));
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("ReadOnly")).lastOutcome,
                 QStringLiteral("pulled"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* changesHeader = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesHeader"));
    auto* changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesHeader && changesList);
    QCOMPARE(changesHeader->text(), QStringLiteral("Last sync changes (just now) · 1 added"));
    QCOMPARE(changesList->text(), QStringLiteral("Added (received): From server"));
    QVERIFY(!entryTitlesInFile(serverPath).contains(QStringLiteral("Only here")));
}

void TestModernGui::testSyncChangeListSanitizesFormatAndSurrogates()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 5), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("sanitize-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("sanitize-local.kdbx"));

    auto db = createSyncDatabase(localPath, QStringLiteral("Base"));
    addSyncTarget(db, serverPath, false);
    QString err;
    QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));

    clock->advanceSecond(60);
    const QString bidiTitle = QStringLiteral("Safe\u202E\u200BLabel");
    const QString emojiTitle = QString(59, QLatin1Char('A')) + QString::fromUcs4(U"\U0001F511") + QLatin1Char('B');
    const QString emptyAfterSanitize = QStringLiteral("\u202E \u200B\x07");
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        for (const auto& title : {bidiTitle, emojiTitle, emptyAfterSanitize}) {
            auto* entry = new Entry;
            entry->setUuid(QUuid::createUuid());
            entry->setTitle(title);
            entry->setGroup(serverDb.rootGroup());
        }
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* changesList = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardChangesList"));
    QVERIFY(changesList);
    const QString listText = changesList->text();

    // Invisible Other_Format characters (BiDi overrides, zero-width spaces) are stripped
    for (const QChar ch : listText) {
        QVERIFY2(ch.category() != QChar::Other_Format, qPrintable(QString::number(ch.unicode(), 16)));
    }
    // Truncation keeps the full supplementary emoji code point intact (no lone surrogates)
    for (int i = 0; i < listText.size(); ++i) {
        if (listText.at(i).isHighSurrogate()) {
            QVERIFY(i + 1 < listText.size() && listText.at(i + 1).isLowSurrogate());
            ++i;
        } else {
            QVERIFY(!listText.at(i).isLowSurrogate());
        }
    }
    QVERIFY(listText.contains(QStringLiteral("Added (received): SafeLabel")));
    const QString expectedTruncated = QString(59, QLatin1Char('A')) + QString::fromUcs4(U"\U0001F511") + QChar(0x2026);
    QVERIFY2(listText.contains(QStringLiteral("Added (received): ") + expectedTruncated), qPrintable(listText));
    QVERIFY2(listText.contains(QStringLiteral("Added (received): (Untitled entry)")), qPrintable(listText));
}

void TestModernGui::testSyncSameSecondConcurrentEditsConverge()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 10), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("same-sec-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("same-sec-local.kdbx"));
    const QUuid sharedUuid = QUuid::createUuid();
    const QUuid unlimitedUuid = QUuid::createUuid();

    auto baseDb = QSharedPointer<Database>::create();
    QVERIFY(baseDb->setKey(m_key));
    baseDb->metadata()->setHistoryMaxItems(-1);
    {
        auto* shared = new Entry;
        shared->setUuid(sharedUuid);
        shared->setTitle(QStringLiteral("Shared Account"));
        shared->setPassword(QStringLiteral("initial-pass"));
        shared->setGroup(baseDb->rootGroup());

        auto* histEntry = new Entry;
        histEntry->setUuid(unlimitedUuid);
        histEntry->setTitle(QStringLiteral("Unlimited History Entry"));
        histEntry->setPassword(QStringLiteral("v0"));
        histEntry->setGroup(baseDb->rootGroup());
    }
    addSyncTarget(baseDb, serverPath, false);
    QString err;
    QVERIFY2(baseDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    {
        RemoteSettings rs(baseDb);
        if (auto* p = rs.getRemoteParams(QStringLiteral("Server"))) {
            RemoteSyncState::approveCommand(localPath, *p, baseDb);
        }
        qDeleteAll(rs.getAllRemoteParams());
    }
    QVERIFY(QFile::copy(localPath, serverPath));

    // 1. Concurrent same-second edits on Shared Account (exact same UTC second on local and server)
    clock->advanceSecond(60);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* shared = serverDb.rootGroup()->findEntryByUuid(sharedUuid);
        QVERIFY(shared);
        shared->beginUpdate();
        shared->setPassword(QStringLiteral("server-same-second"));
        shared->endUpdate();
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    {
        Database localDb;
        QVERIFY2(localDb.open(localPath, m_key, &err), qPrintable(err));
        auto* shared = localDb.rootGroup()->findEntryByUuid(sharedUuid);
        QVERIFY(shared);
        shared->beginUpdate();
        shared->setPassword(QStringLiteral("desktop-same-second"));
        shared->endUpdate();
        QVERIFY2(localDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    // 2. Older desktop edit + newer server edit with historyMaxItems == -1 (unlimited)
    clock->advanceSecond(30);
    {
        Database localDb;
        QVERIFY2(localDb.open(localPath, m_key, &err), qPrintable(err));
        auto* entry = localDb.rootGroup()->findEntryByUuid(unlimitedUuid);
        QVERIFY(entry);
        entry->beginUpdate();
        entry->setPassword(QStringLiteral("desktop-older-edit"));
        entry->endUpdate();
        QVERIFY2(localDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    clock->advanceSecond(30);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* entry = serverDb.rootGroup()->findEntryByUuid(unlimitedUuid);
        QVERIFY(entry);
        entry->beginUpdate();
        entry->setPassword(QStringLiteral("server-newer-edit"));
        entry->endUpdate();
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && pages);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QCOMPARE(RemoteSyncState::loadForDatabase(localPath).lastProfile, QStringLiteral("Server"));

    // Reload both files from disk and verify convergence + zero data loss
    Database finalLocal;
    Database finalServer;
    QVERIFY2(finalLocal.open(localPath, m_key, &err), qPrintable(err));
    QVERIFY2(finalServer.open(serverPath, m_key, &err), qPrintable(err));

    const Entry* localShared = finalLocal.rootGroup()->findEntryByUuid(sharedUuid);
    const Entry* serverShared = finalServer.rootGroup()->findEntryByUuid(sharedUuid);
    QVERIFY(localShared && serverShared);
    QCOMPARE(localShared->password(), serverShared->password());
    QVERIFY(localShared->password() == QStringLiteral("server-same-second")
            || localShared->password() == QStringLiteral("desktop-same-second"));
    const QString losingPassword = (localShared->password() == QStringLiteral("server-same-second"))
                                       ? QStringLiteral("desktop-same-second")
                                       : QStringLiteral("server-same-second");
    auto hasHistoryPassword = [](const Entry* entry, const QString& pwd) {
        for (const Entry* hist : entry->historyItems()) {
            if (hist->password() == pwd) {
                return true;
            }
        }
        return false;
    };
    QVERIFY(hasHistoryPassword(localShared, losingPassword));
    QVERIFY(hasHistoryPassword(serverShared, losingPassword));

    // Verify older desktop edit was uploaded to server history despite historyMaxItems == -1
    const Entry* localUnlimited = finalLocal.rootGroup()->findEntryByUuid(unlimitedUuid);
    const Entry* serverUnlimited = finalServer.rootGroup()->findEntryByUuid(unlimitedUuid);
    QVERIFY(localUnlimited && serverUnlimited);
    QCOMPARE(localUnlimited->password(), QStringLiteral("server-newer-edit"));
    QCOMPARE(serverUnlimited->password(), QStringLiteral("server-newer-edit"));
    QVERIFY(hasHistoryPassword(localUnlimited, QStringLiteral("desktop-older-edit")));
    QVERIFY(hasHistoryPassword(serverUnlimited, QStringLiteral("desktop-older-edit")));
}

void TestModernGui::testSpecModernSyncFixedPointNoPingPong()
{
    // Specification: Opening a KDBX with CustomData (including _LAST_MODIFIED and kp2a_order),
    // reordered DeletedObjects, and an already-deadlocked same-second entry state, then syncing
    // over real SSH/SFTP must self-heal in one pass and perform ZERO spurious re-uploads on
    // subsequent syncs even as wall-clock time advances.
    START_SSH_SERVER();

    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 7, 15), QTime(10, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("fixed-point-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("fixed-point-local.kdbx"));
    const QUuid entryUuid = QUuid::createUuid();
    const QUuid delUuid1 = QUuid::createUuid();
    const QUuid delUuid2 = QUuid::createUuid();
    const QString originalMetaLastMod = QStringLiteral("2026-07-01T08:00:00Z");
    const QString originalEntryLastMod = QStringLiteral("2026-07-01T08:05:00Z");

    auto baseDb = QSharedPointer<Database>::create();
    QVERIFY(baseDb->setKey(m_key));
    baseDb->metadata()->customData()->setLoadedItem(CustomData::LastModified, {originalMetaLastMod, {}});
    baseDb->metadata()->customData()->setLoadedItem(QStringLiteral("kp2a_meta"), {QStringLiteral("shared"), {}});
    {
        auto* entry = new Entry;
        entry->setUuid(entryUuid);
        entry->setTitle(QStringLiteral("Ping Pong Guard"));
        entry->setPassword(QStringLiteral("base-pass"));
        entry->customData()->setLoadedItem(CustomData::LastModified, {originalEntryLastMod, {}});
        entry->customData()->setLoadedItem(QStringLiteral("kp2a_order"), {QStringLiteral("fieldA,fieldB"), {}});
        entry->setGroup(baseDb->rootGroup());
    }
    addSyncTarget(baseDb, serverPath, /*direct=*/true);
    // addSyncTarget modifies metadata custom data, so pin a deterministic _LAST_MODIFIED afterwards
    baseDb->metadata()->customData()->setLoadedItem(CustomData::LastModified, {originalMetaLastMod, {}});

    const QDateTime delTime1 = Clock::serialized(clock->currentDateTimeUtc().addSecs(-120));
    const QDateTime delTime2 = Clock::serialized(clock->currentDateTimeUtc().addSecs(-60));
    baseDb->setDeletedObjects({{delUuid1, delTime1}, {delUuid2, delTime1}});

    QString err;
    QVERIFY2(baseDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));

    // Create an already-diverged same-second state + reordered DeletedObjects + differing _LAST_MODIFIED
    const QDateTime conflictTime = Clock::serialized(clock->advanceSecond(30));
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* e = serverDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(e);
        e->beginUpdate();
        e->setPassword(QStringLiteral("phone-same-second"));
        e->endUpdate();
        e->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2026-07-15T10:00:30Z"), {}});
        serverDb.setDeletedObjects({{delUuid2, delTime2}, {delUuid1, delTime1}});
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    {
        Database localDb;
        QVERIFY2(localDb.open(localPath, m_key, &err), qPrintable(err));
        auto* e = localDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(e);
        e->beginUpdate();
        e->setPassword(QStringLiteral("desktop-same-second"));
        e->endUpdate();
        e->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2026-07-15T10:00:25Z"), {}});
        QVERIFY2(localDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    // Advance clock before opening & syncing so any wall-clock _LAST_MODIFIED pollution would immediately show up!
    clock->advanceMinute(10);

    auto db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(localPath, m_key, &err), qPrintable(err));
    QCOMPARE(db->metadata()->customData()->value(CustomData::LastModified), originalMetaLastMod);

    const auto runSftpSync = [&]() {
        return ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* saveErr) {
            return db->save(Database::Atomic, {}, saveErr);
        });
    };

    // Sync #1: automatically heals the deadlocked same-second entry & DeletedObjects
    auto res1 = runSftpSync();
    QVERIFY2(res1.success, qPrintable(res1.errorMessage));
    QVERIFY(res1.uploaded);
    QCOMPARE(res1.problem, ClassicBridge::SyncProblem::None);

    const QString settledServerHash = RemoteSyncState::computeFileSha256(serverPath);
    QVERIFY(!settledServerHash.isEmpty());

    // Advance clock and sync #2 (reopening local DB from disk to also exercise KdbxXmlReader on every sync!)
    clock->advanceMinute(5);
    db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(localPath, m_key, &err), qPrintable(err));
    QCOMPARE(db->metadata()->customData()->value(CustomData::LastModified), originalMetaLastMod);

    auto res2 = runSftpSync();
    QVERIFY2(res2.success, qPrintable(res2.errorMessage));
    QVERIFY(!res2.uploaded);
    QVERIFY(!res2.remoteChanged);
    QVERIFY(!res2.localChanged);
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), settledServerHash);

    // Advance clock again and sync #3 via ModernWindow UI: must reach stable Synced state with zero uploads
    clock->advanceMinute(5);
    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && pages);
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    triggerSyncPopoverAction(m_window.get());
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), settledServerHash);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    // Verify winner converged and loser backup is preserved at conflictTime - 1s with zero duplicates
    Database finalServer;
    QVERIFY2(finalServer.open(serverPath, m_key, &err), qPrintable(err));
    const Entry* finalEntry = finalServer.rootGroup()->findEntryByUuid(entryUuid);
    QVERIFY(finalEntry);
    const QString losingPwd = (finalEntry->password() == QStringLiteral("phone-same-second"))
                                  ? QStringLiteral("desktop-same-second")
                                  : QStringLiteral("phone-same-second");
    int loserCount = 0;
    for (const Entry* hist : finalEntry->historyItems()) {
        if (hist->password() == losingPwd) {
            ++loserCount;
            QCOMPARE(Clock::serialized(hist->timeInfo().lastModificationTime()), conflictTime.addSecs(-1));
        }
    }
    QCOMPARE(loserCount, 1);
}

void TestModernGui::testTopBarAndMenuCleanup()
{
    const auto cleanup = qScopeGuard([this] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        qunsetenv("KEEPASSXC_GUI");
        config()->set(Config::GUI_ApplicationTheme, QStringLiteral("auto"));
        config()->set(Config::GUI_Interface, QStringLiteral("modern"));
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
        kpxcApp->applyTheme();
        lockWindow();
    });
    config()->remove(Config::GUI_RemoteSyncState);
    config()->sync();
    lockWindow();

    // 1. Top bar exposes the 4 uniform non-split controls (Vault ▾, Sync ▾, Generator…, Menu ▾) with zero split
    // dividers and removes Save/Lock/Theme/Tools/Settings buttons
    auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
    auto* syncBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* genBtn = m_window->findChild<QPushButton*>(QStringLiteral("generatorButton"));
    auto* appMenuBtn = m_window->findChild<QPushButton*>(QStringLiteral("appMenuButton"));
    QVERIFY(vaultBtn && syncBtn && genBtn && appMenuBtn);
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitGroup")) == nullptr);
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitDivider")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("syncMenuButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("saveButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("lockButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("themeButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("toolsMenuButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("settingsButton")) == nullptr);

    QCOMPARE(vaultBtn->text(), QStringLiteral("Vault"));
    QVERIFY(vaultBtn->property("hasMenu").toBool());
    QVERIFY(syncBtn->property("hasMenu").toBool());
    QCOMPARE(genBtn->text(), QStringLiteral("Generator…"));
    QCOMPARE(appMenuBtn->text(), QStringLiteral("Menu"));
    QVERIFY(appMenuBtn->property("hasMenu").toBool());
    QVERIFY(!appMenuBtn->icon().isNull());
    QCOMPARE(appMenuBtn->toolTip(), QStringLiteral("Menu"));
    QCOMPARE(appMenuBtn->accessibleName(), QStringLiteral("Menu"));

    auto* vaultMenu = vaultBtn->menu();
    auto* syncMenu = syncBtn->menu();
    auto* appMenu = appMenuBtn->menu();
    QVERIFY(vaultMenu && syncMenu && appMenu);
    QCOMPARE(vaultMenu->objectName(), QStringLiteral("vaultMenu"));
    QCOMPARE(syncMenu->objectName(), QStringLiteral("syncMenu"));
    QCOMPARE(appMenu->objectName(), QStringLiteral("appMenu"));

    // 2. Verify Vault and App menus, Title Case, Save/Lock shortcuts, icons, and zero duplicate or removed actions
    auto* importMenu = vaultMenu->findChild<QMenu*>(QStringLiteral("importMenu"));
    auto* exportMenu = vaultMenu->findChild<QMenu*>(QStringLiteral("exportMenu"));
    auto* recentMenu = vaultMenu->findChild<QMenu*>(QStringLiteral("recentDatabasesMenu"));
    auto* themeMenu = appMenu->findChild<QMenu*>(QStringLiteral("themeMenu"));
    auto* interfaceMenu = appMenu->findChild<QMenu*>(QStringLiteral("interfaceMenu"));
    auto* viewMenu = appMenu->findChild<QMenu*>(QStringLiteral("viewMenu"));
    QVERIFY(importMenu && exportMenu && recentMenu && themeMenu && interfaceMenu && viewMenu);
    QVERIFY(!themeMenu->icon().isNull());
    QVERIFY(!interfaceMenu->icon().isNull());
    QVERIFY(!viewMenu->icon().isNull());

    QCOMPARE(recentMenu->title(), QStringLiteral("Recent Vaults"));
    QCOMPARE(importMenu->title(), QStringLiteral("Import"));
    QCOMPARE(exportMenu->title(), QStringLiteral("Export"));
    QCOMPARE(themeMenu->title(), QStringLiteral("Theme"));
    QCOMPARE(interfaceMenu->title(), QStringLiteral("Interface"));
    QCOMPARE(viewMenu->title(), QStringLiteral("View"));
    QCOMPARE(interfaceMenu->menuAction()->isVisible(), GuiFrontendRegistry::hasMultipleFrontends());

    auto* openAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionOpenDatabase"));
    auto* newAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionNewDatabase"));
    auto* saveAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    auto* saveAsAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionSaveDatabaseAs"));
    auto* saveBackupAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionSaveBackup"));
    auto* importFileAct = importMenu->findChild<QAction*>(QStringLiteral("actionImportDatabase"));
    auto* mergeAct = importMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase"));
    auto* exportCsvAct = exportMenu->findChild<QAction*>(QStringLiteral("actionExportCsv"));
    auto* exportHtmlAct = exportMenu->findChild<QAction*>(QStringLiteral("actionExportHtml"));
    auto* exportXmlAct = exportMenu->findChild<QAction*>(QStringLiteral("actionExportXml"));
    auto* reportsAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionDatabaseReports"));
    auto* lockAct = vaultMenu->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
    QVERIFY(openAct && newAct && saveAct && saveAsAct && saveBackupAct && importFileAct && mergeAct && exportCsvAct
            && exportHtmlAct && exportXmlAct && reportsAct && lockAct);

    QCOMPARE(openAct->text(), QStringLiteral("Open Vault…"));
    QCOMPARE(openAct->shortcut(), QKeySequence::Open);
    QCOMPARE(newAct->text(), QStringLiteral("New Vault…"));
    QCOMPARE(saveAct->text(), QStringLiteral("Save Vault"));
    QCOMPARE(saveAct->shortcut(), QKeySequence::Save);
    QCOMPARE(saveAsAct->text(), QStringLiteral("Save Vault As…"));
    QCOMPARE(saveBackupAct->text(), QStringLiteral("Save Backup Copy…"));
    QCOMPARE(importFileAct->text(), QStringLiteral("From File…"));
    QCOMPARE(mergeAct->text(), QStringLiteral("Merge from Database…"));
    QCOMPARE(exportCsvAct->text(), QStringLiteral("CSV File…"));
    QCOMPARE(exportHtmlAct->text(), QStringLiteral("HTML File…"));
    QCOMPARE(exportXmlAct->text(), QStringLiteral("XML File…"));
    QCOMPARE(reportsAct->text(), QStringLiteral("Database Reports…"));
    QCOMPARE(lockAct->text(), QStringLiteral("Lock Vault"));
    QCOMPARE(lockAct->shortcut(), QKeySequence(Qt::CTRL | Qt::Key_L));
#ifdef KPXC_FEATURE_BROWSER
    auto* importPasskeyAct = importMenu->findChild<QAction*>(QStringLiteral("actionImportPasskey"));
    QVERIFY(importPasskeyAct);
    QCOMPARE(importPasskeyAct->text(), QStringLiteral("Passkey…"));
#endif

    // Vault menu strictly holds vault files, save/lock & reports (no app items, no settings)
    QVERIFY(vaultMenu->findChild<QAction*>(QStringLiteral("actionCheckForUpdates")) == nullptr);
    QVERIFY(vaultMenu->findChild<QAction*>(QStringLiteral("actionAbout")) == nullptr);
    QVERIFY(vaultMenu->findChild<QAction*>(QStringLiteral("actionQuit")) == nullptr);
    QVERIFY(vaultMenu->findChild<QAction*>(QStringLiteral("actionDatabaseSettings")) == nullptr);
    QVERIFY(vaultMenu->findChild<QAction*>(QStringLiteral("actionClearSSHAgent")) == nullptr);

    // App & Settings menu (Menu ▾) holds settings, appearance, optional SSH unload, updates, about, quit
    auto* appSettingsAct = appMenu->findChild<QAction*>(QStringLiteral("actionApplicationSettings"));
    auto* vaultSettingsAct = appMenu->findChild<QAction*>(QStringLiteral("actionDatabaseSettings"));
    auto* aboutAct = appMenu->findChild<QAction*>(QStringLiteral("actionAbout"));
    auto* quitAct = appMenu->findChild<QAction*>(QStringLiteral("actionQuit"));
    QVERIFY(appSettingsAct && vaultSettingsAct && aboutAct && quitAct);
    QCOMPARE(appSettingsAct->text(), QStringLiteral("Application Settings…"));
    QCOMPARE(appSettingsAct->shortcut(), QKeySequence(Qt::CTRL | Qt::Key_Comma));
    QCOMPARE(vaultSettingsAct->text(), QStringLiteral("Vault Settings…"));
    QCOMPARE(aboutAct->text(), QStringLiteral("About KeePassWM…"));
    QCOMPARE(quitAct->text(), QStringLiteral("Quit"));
    QCOMPARE(quitAct->shortcut(), QKeySequence::Quit);
#ifdef KPXC_FEATURE_UPDATES
    auto* updatesAct = appMenu->findChild<QAction*>(QStringLiteral("actionCheckForUpdates"));
    QVERIFY(updatesAct);
    QCOMPARE(updatesAct->text(), QStringLiteral("Updates && Previews…"));
#endif
#ifdef KPXC_FEATURE_SSHAGENT
    auto* clearSshAct = appMenu->findChild<QAction*>(QStringLiteral("actionClearSSHAgent"));
    QVERIFY(clearSshAct);
    QCOMPARE(clearSshAct->text(), QStringLiteral("Unload SSH Keys from Agent"));
    const bool prevSshEnabled = sshAgent()->isEnabled();
    const auto restoreSsh = qScopeGuard([prevSshEnabled] { sshAgent()->setEnabled(prevSshEnabled); });
    sshAgent()->setEnabled(false);
    QTRY_VERIFY(!clearSshAct->isVisible());
    sshAgent()->setEnabled(true);
    QTRY_VERIFY(clearSshAct->isVisible() && clearSshAct->isEnabled());
#endif

    // Removed duplicates/clutter must not exist anywhere in top menus
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionPasswordGenerator")) == nullptr);
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionRemoteSyncSettings")) == nullptr);
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionVaultManageTemplates")) == nullptr);
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionQuickAutoType")) == nullptr);
    QVERIFY(m_window->findChild<QAction*>(QStringLiteral("actionChangeMasterKey")) == nullptr);

    QSet<QString> seenObjectNames;
    for (auto* rootMenu : {vaultMenu, appMenu}) {
        for (auto* act : rootMenu->findChildren<QAction*>()) {
            const auto name = act->objectName();
            if (!name.isEmpty()) {
                QVERIFY2(!seenObjectNames.contains(name), qPrintable(QStringLiteral("Duplicate action: %1").arg(name)));
                seenObjectNames.insert(name);
            }
        }
    }

    // 3. Verify locked / no-vault enabled states (Generator works locked & unlocked)
    QVERIFY(openAct->isEnabled());
    QVERIFY(newAct->isEnabled());
    QVERIFY(importMenu->isEnabled());
    QVERIFY(importFileAct->isEnabled());
    QVERIFY(!saveAct->isEnabled());
    QVERIFY(!saveAsAct->isEnabled());
    QVERIFY(!saveBackupAct->isEnabled());
    QVERIFY(!mergeAct->isEnabled());
#ifdef KPXC_FEATURE_BROWSER
    QVERIFY(!importPasskeyAct->isEnabled());
#endif
    QVERIFY(!exportMenu->isEnabled());
    QVERIFY(!reportsAct->isEnabled());
    QVERIFY(!lockAct->isEnabled());
    QVERIFY(genBtn->isEnabled());
    QVERIFY(appSettingsAct->isEnabled());
    QVERIFY(!vaultSettingsAct->isEnabled());
    QVERIFY(aboutAct->isEnabled());
    QVERIFY(quitAct->isEnabled());
    QVERIFY(!syncBtn->isEnabled());

    // 4. Unlock vault with 0 sync targets -> verify unlocked enabled states, global Ctrl+S/Ctrl+L, + 0-target Sync menu
    const auto zeroTargetPath = createDisposableVault(QStringLiteral("menu-cleanup-zero.kdbx"));
    QVERIFY(!zeroTargetPath.isEmpty());
    m_window->openDatabase(zeroTargetPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    QVERIFY(!saveAct->isEnabled());
    QVERIFY(saveAsAct->isEnabled());
    QVERIFY(saveBackupAct->isEnabled());
    QVERIFY(mergeAct->isEnabled());
#ifdef KPXC_FEATURE_BROWSER
    QVERIFY(importPasskeyAct->isEnabled());
#endif
    QVERIFY(exportMenu->isEnabled());
    QVERIFY(reportsAct->isEnabled());
    QVERIFY(lockAct->isEnabled());
    QVERIFY(genBtn->isEnabled());
    QVERIFY(vaultSettingsAct->isEnabled());
    QVERIFY(syncBtn->isEnabled());

    // Global Ctrl+S and Ctrl+L shortcuts work directly on the main window without opening Vault menu
    m_window->show();
    QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));
    m_window->activateWindow();
    QApplication::processEvents();
    auto zeroDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(zeroDb);
    zeroDb->rootGroup()->entries().first()->setNotes(QStringLiteral("Shortcut save test"));
    QTRY_VERIFY(saveAct->isEnabled());
    QTest::keyClick(m_window.get(), Qt::Key_S, Qt::ControlModifier);
    QTRY_VERIFY(!zeroDb->isModified());
    QTRY_VERIFY(!saveAct->isEnabled());
    QTest::keyClick(m_window.get(), Qt::Key_L, Qt::ControlModifier);
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(!lockAct->isEnabled());

    // Re-open unlocked for remaining Sync menu checks
    m_window->openDatabase(zeroTargetPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);

    // 0-target Sync menu: Set Up Remote Sync…, no card, no Sync Now button, no target rows, no Merge
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QFrame*>(QStringLiteral("syncStatusCard")) == nullptr);
    QVERIFY(syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton")) == nullptr);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) == nullptr);
    auto* setupAct = syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"));
    QVERIFY(setupAct);
    QCOMPARE(setupAct->text(), QStringLiteral("Set Up Remote Sync…"));

    const auto hasRemoteSyncHeader = [&]() {
        auto* hdr = syncMenu->findChild<QLabel*>(QStringLiteral("syncMenuSectionHeader"));
        return hdr != nullptr && hdr->text() == QStringLiteral("Remote Sync");
    };
    QVERIFY(!hasRemoteSyncHeader());

    // 5. 1-target Sync menu: hides redundant Remote Sync header + target row, exposes adaptive Sync Now / Retry Sync
    // CTA
    const auto oneLocalPath = m_dir.filePath(QStringLiteral("menu-cleanup-one.kdbx"));
    const auto oneRemotePath = createDisposableVault(QStringLiteral("menu-cleanup-one-remote.kdbx"));
    const auto oneUploadedPath = m_dir.filePath(QStringLiteral("menu-cleanup-one-uploaded.kdbx"));
    QVERIFY(!oneRemotePath.isEmpty());
    {
        auto db = createSyncDatabase(oneLocalPath, QStringLiteral("One Target Entry"));
        QVERIFY(db);
        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Primary");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        QString err;
        QVERIFY2(db->saveAs(oneLocalPath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(oneLocalPath, *params, db);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    bool failRemote = false;
    RemoteHandler::setRemoteProcessFunc([oneRemotePath, oneUploadedPath, &failRemote](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(
            parent, failRemote ? QStringLiteral("/nonexistent/sync-fail.kdbx") : oneRemotePath, oneUploadedPath));
    });

    m_window->openDatabase(oneLocalPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QFrame*>(QStringLiteral("syncStatusCard")) != nullptr);
    auto* syncNowBtn = syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"));
    QVERIFY(syncNowBtn && syncNowBtn->isEnabled());
    QCOMPARE(syncNowBtn->text(), QStringLiteral("Sync Now"));
    QVERIFY(!hasRemoteSyncHeader());
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Primary")) == nullptr);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) == nullptr);
    setupAct = syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"));
    QVERIFY(setupAct);
    QCOMPARE(setupAct->text(), QStringLiteral("Sync Settings…"));

    // Popover Sync Now button triggers real sync and closes menu
    syncMenu->popup(syncBtn->mapToGlobal(QPoint(0, syncBtn->height())));
    QTRY_VERIFY(syncMenu->isVisible());
    syncNowBtn = syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"));
    QVERIFY(syncNowBtn && syncNowBtn->isEnabled());
    syncNowBtn->click();
    QTRY_VERIFY(!syncMenu->isVisible());
    QTRY_COMPARE(syncBtn->property("syncState").toString(), QStringLiteral("synced"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QFrame*>(QStringLiteral("syncStatusCard")) != nullptr);
    syncNowBtn = syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"));
    QVERIFY(syncNowBtn && syncNowBtn->isEnabled());
    QCOMPARE(syncNowBtn->text(), QStringLiteral("Sync Now"));
    QVERIFY(!hasRemoteSyncHeader());
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Primary")) == nullptr);

    // Error state with 1 target adapts CTA label to Retry Sync
    failRemote = true;
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncBtn->property("syncState").toString(), QStringLiteral("error"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* errCardState = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardStateLabel"));
    QVERIFY(errCardState);
    auto* retryBtn = syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"));
    QVERIFY(retryBtn && retryBtn->isEnabled());
    QCOMPARE(retryBtn->text(), QStringLiteral("Retry Sync"));
    QVERIFY(!hasRemoteSyncHeader());
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Primary")) == nullptr);

    // 6. 2-target Sync menu: shows Remote Sync header widget + BOTH target rows, omits ambiguous Sync Now CTA without
    // main target, no Merge
    failRemote = false;
    const auto twoLocalPath = m_dir.filePath(QStringLiteral("menu-cleanup-two.kdbx"));
    const auto twoUploadedPath = m_dir.filePath(QStringLiteral("menu-cleanup-two-uploaded.kdbx"));
    {
        auto db = createSyncDatabase(twoLocalPath, QStringLiteral("Two Targets Entry"));
        QVERIFY(db);
        RemoteSettings remoteSettings(db);
        auto* p1 = new RemoteParams;
        p1->name = QStringLiteral("Primary");
        p1->downloadCommand = QStringLiteral("mock-download");
        p1->downloadTimeoutMsec = 5000;
        p1->uploadCommand = QStringLiteral("mock-upload");
        p1->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(p1);
        auto* p2 = new RemoteParams;
        p2->name = QStringLiteral("Secondary");
        p2->downloadCommand = QStringLiteral("mock-download");
        p2->downloadTimeoutMsec = 5000;
        p2->uploadCommand = QStringLiteral("mock-upload");
        p2->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(p2);
        remoteSettings.saveSettings();
        QString err;
        QVERIFY2(db->saveAs(twoLocalPath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(twoLocalPath, *p1, db);
        RemoteSyncState::approveCommand(twoLocalPath, *p2, db);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }
    RemoteHandler::setRemoteProcessFunc([oneRemotePath, twoUploadedPath](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, oneRemotePath, twoUploadedPath));
    });

    m_window->openDatabase(twoLocalPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    QVERIFY(syncMenu->findChild<QFrame*>(QStringLiteral("syncStatusCard")) != nullptr);
    QVERIFY(syncMenu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton")) == nullptr);
    QVERIFY(hasRemoteSyncHeader());
    auto* primaryRow = syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Primary"));
    auto* secondaryRow = syncMenu->findChild<QAction*>(QStringLiteral("actionRemoteSync_Secondary"));
    setupAct = syncMenu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"));
    QVERIFY(primaryRow && secondaryRow && setupAct);
    QVERIFY(syncMenu->findChild<QAction*>(QStringLiteral("actionMergeDatabase")) == nullptr);
    QCOMPARE(setupAct->text(), QStringLiteral("Sync Settings…"));

    secondaryRow->trigger();
    QTRY_COMPARE(syncBtn->property("syncState").toString(), QStringLiteral("synced"));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* cardBadge = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardProfileBadge"));
    QVERIFY(cardBadge);
    QCOMPARE(cardBadge->text(), QStringLiteral("Secondary"));

    // 7. Theme and Interface switching works cleanly through App menu (Menu ▾)
    auto* darkAct = themeMenu->findChild<QAction*>(QStringLiteral("actionThemeDark"));
    auto* lightAct = themeMenu->findChild<QAction*>(QStringLiteral("actionThemeLight"));
    auto* classicIfaceAct = interfaceMenu->findChild<QAction*>(QStringLiteral("actionInterface_classic"));
    QVERIFY(darkAct && lightAct && classicIfaceAct);

    darkAct->trigger();
    QCOMPARE(config()->get(Config::GUI_ApplicationTheme).toString(), QStringLiteral("dark"));
    QVERIFY(kpxcApp->isDarkTheme());
    QVERIFY(darkAct->isChecked());

    lightAct->trigger();
    QCOMPARE(config()->get(Config::GUI_ApplicationTheme).toString(), QStringLiteral("light"));
    QVERIFY(!kpxcApp->isDarkTheme());
    QVERIFY(lightAct->isChecked());

    handleNextMessageBox([](QMessageBox* box) {
        for (auto* button : box->buttons()) {
            if (box->buttonRole(button) == QMessageBox::NoRole) {
                button->click();
                return;
            }
        }
        box->reject();
    });
    classicIfaceAct->trigger();
    QTRY_COMPARE(config()->get(Config::GUI_Interface).toString(), QStringLiteral("classic"));
    QVERIFY(classicIfaceAct->isChecked());
}

void TestModernGui::testTopBarAndDynamicButtonsNeverShiftLayout()
{
    const auto cleanup = qScopeGuard([this] {
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
        lockWindow();
    });
    config()->remove(Config::GUI_RemoteSyncState);
    config()->sync();
    lockWindow();

    m_window->resize(1180, 740);
    m_window->show();
    QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));

    auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
    auto* syncBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* genBtn = m_window->findChild<QPushButton*>(QStringLiteral("generatorButton"));
    auto* appMenuBtn = m_window->findChild<QPushButton*>(QStringLiteral("appMenuButton"));
    auto* saveAct = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    auto* newBtn = m_window->findChild<QPushButton*>(QStringLiteral("newEntryButton"));
    auto* newMenuBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(vaultBtn && syncBtn && genBtn && appMenuBtn && saveAct && newBtn && newMenuBtn && pages && entries);
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitGroup")) == nullptr);
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitDivider")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("syncMenuButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("saveButton")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("lockButton")) == nullptr);

    // Compact fixed-width unified Sync menu button stays sleek (never an oversized 200px+ bar)
    QVERIFY2(syncBtn->width() <= 130, qPrintable(QStringLiteral("Sync button too wide: %1px").arg(syncBtn->width())));

    struct TopBarGeom
    {
        QRect vault;
        QRect sync;
        QRect gen;
        QRect appMenu;
    };
    const auto rectInWindow = [this](const QWidget* w) {
        return QRect(w->mapTo(m_window.get(), QPoint(0, 0)), w->size());
    };
    const auto captureTopBar = [&]() -> TopBarGeom {
        QApplication::processEvents();
        return {
            rectInWindow(vaultBtn),
            rectInWindow(syncBtn),
            rectInWindow(genBtn),
            rectInWindow(appMenuBtn),
        };
    };
    const auto assertSameTopBar = [](const TopBarGeom& baseline, const TopBarGeom& current, const char* phase) {
        const auto check = [&](const QRect& expected, const QRect& actual, const char* name) {
            QVERIFY2(expected.x() == actual.x() && expected.width() == actual.width(),
                     qPrintable(QStringLiteral("[%1] %2 shifted: expected x=%3 w=%4, got x=%5 w=%6")
                                    .arg(QLatin1String(phase), QLatin1String(name))
                                    .arg(expected.x())
                                    .arg(expected.width())
                                    .arg(actual.x())
                                    .arg(actual.width())));
        };
        check(baseline.vault, current.vault, "vaultMenuButton");
        check(baseline.sync, current.sync, "syncButton");
        check(baseline.gen, current.gen, "generatorButton");
        check(baseline.appMenu, current.appMenu, "appMenuButton");
    };

    // Prepare a vault with a remote target and a protected custom field
    const auto localPath = m_dir.filePath(QStringLiteral("zero-shift-local.kdbx"));
    const auto remotePath = m_dir.filePath(QStringLiteral("zero-shift-remote.kdbx"));
    const auto uploadedPath = m_dir.filePath(QStringLiteral("zero-shift-uploaded.kdbx"));
    {
        auto db = createSyncDatabase(localPath, QStringLiteral("Zero Shift Entry"));
        QVERIFY(db);
        auto* entry = db->rootGroup()->entries().first();
        entry->setPassword(QStringLiteral("ZeroShift-Pass-2026!"));
        entry->attributes()->set(QStringLiteral("Secret PIN"), QStringLiteral("987654"), true);
        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Cloud");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        QString err;
        QVERIFY2(db->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
        QVERIFY2(db->saveAs(remotePath, Database::Atomic, {}, &err), qPrintable(err));
        RemoteSyncState::approveCommand(localPath, *params, db);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    bool failRemote = false;
    RemoteHandler::setRemoteProcessFunc([remotePath, uploadedPath, &failRemote](QObject* parent) {
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(
            parent, failRemote ? QStringLiteral("/nonexistent/zero-shift-fail.kdbx") : remotePath, uploadedPath));
    });

    const TopBarGeom baseline = captureTopBar();

    // 1. Unlock vault (NeverSynced) -> verify 0px top-bar shift + exact entry-list split-button height alignment
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(entries->count() >= 1);
    QApplication::processEvents();
    assertSameTopBar(baseline, captureTopBar(), "NeverSynced");

    // Verify entry-list + New | ▾ split button has exact matching height, top, and bottom
    QCOMPARE(newBtn->height(), newMenuBtn->height());
    QCOMPARE(newBtn->geometry().top(), newMenuBtn->geometry().top());
    QCOMPARE(newBtn->geometry().bottom(), newMenuBtn->geometry().bottom());
    QCOMPARE(newBtn->mapToGlobal(QPoint(0, 0)).y(), newMenuBtn->mapToGlobal(QPoint(0, 0)).y());
    QCOMPARE(newBtn->mapToGlobal(QPoint(0, newBtn->height())).y(),
             newMenuBtn->mapToGlobal(QPoint(0, newMenuBtn->height())).y());

    // All 4 non-split top-bar controls share exact uniform outer height
    for (auto* control : {vaultBtn, syncBtn, genBtn, appMenuBtn}) {
        QCOMPARE(control->height(), vaultBtn->height());
    }

    // 2. Cycle through live Synced -> LocalChanged (Save dirty <-> clean) -> Failed states
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncBtn->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(syncBtn->text(), QStringLiteral("Now"));
    assertSameTopBar(baseline, captureTopBar(), "Synced");

    // Dirty local DB -> Save action enables + Sync becomes pending
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(openDb);
    openDb->rootGroup()->entries().first()->setNotes(QStringLiteral("Dirty change"));
    QVERIFY(openDb->isModified());
    QMetaObject::invokeMethod(m_window.get(), "updateSyncUi", Qt::DirectConnection);
    QTRY_VERIFY(saveAct->isEnabled());
    QCOMPARE(syncBtn->property("syncState").toString(), QStringLiteral("pending"));
    assertSameTopBar(baseline, captureTopBar(), "LocalChanged+SaveDirty");

    // Save via action -> clean again
    saveAct->trigger();
    QTRY_VERIFY(!openDb->isModified());
    QTRY_VERIFY(!saveAct->isEnabled());
    assertSameTopBar(baseline, captureTopBar(), "SavedClean");

    // Sync failure -> Error state
    failRemote = true;
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncBtn->property("syncState").toString(), QStringLiteral("error"));
    assertSameTopBar(baseline, captureTopBar(), "Failed");

    // Cycle every compact sync status text & state property to guarantee 0px shift across all states
    const QList<QPair<QString, QString>> allSyncVisualStates = {
        {QStringLiteral("none"), QStringLiteral("Sync")},
        {QStringLiteral("never"), QStringLiteral("--")},
        {QStringLiteral("syncing"), QStringLiteral("…")},
        {QStringLiteral("synced"), QStringLiteral("Now")},
        {QStringLiteral("synced"), QStringLiteral("59m")},
        {QStringLiteral("synced"), QStringLiteral("23h")},
        {QStringLiteral("synced"), QStringLiteral("6d")},
        {QStringLiteral("synced"), QStringLiteral("26 Dec")},
        {QStringLiteral("pending"), QStringLiteral("3m")},
        {QStringLiteral("attention"), QStringLiteral("--")},
        {QStringLiteral("offline"), QStringLiteral("2h")},
        {QStringLiteral("error"), QStringLiteral("26 Dec")},
    };
    for (const auto& [stateProp, labelText] : allSyncVisualStates) {
        syncBtn->setProperty("syncState", stateProp);
        syncBtn->style()->unpolish(syncBtn);
        syncBtn->style()->polish(syncBtn);
        syncBtn->setText(labelText);
        QApplication::processEvents();
        assertSameTopBar(baseline, captureTopBar(), qPrintable(labelText));
    }

    // 3. Entry detail Reveal <-> Hide buttons must never shift sibling Copy button
    entries->setCurrentRow(0);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal")) != nullptr);
    auto* pwReveal = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"));
    auto* pwCopy = m_window->findChild<QPushButton*>(QStringLiteral("viewPasswordCopy"));
    QVERIFY(pwReveal && pwCopy);
    QApplication::processEvents();
    const QRect pwRevealBefore = rectInWindow(pwReveal);
    const QRect pwCopyBefore = rectInWindow(pwCopy);

    pwReveal->click();
    QApplication::processEvents();
    QCOMPARE(pwReveal->text(), QStringLiteral("Hide"));
    QCOMPARE(rectInWindow(pwReveal).x(), pwRevealBefore.x());
    QCOMPARE(rectInWindow(pwReveal).width(), pwRevealBefore.width());
    QCOMPARE(rectInWindow(pwCopy).x(), pwCopyBefore.x());

    pwReveal->click();
    QApplication::processEvents();
    QCOMPARE(pwReveal->text(), QStringLiteral("Reveal"));
    QCOMPARE(rectInWindow(pwReveal).x(), pwRevealBefore.x());
    QCOMPARE(rectInWindow(pwCopy).x(), pwCopyBefore.x());

    // 4. Entry editor Show <-> Hide button must never shift sibling Generate button
    auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
    QVERIFY(editBtn);
    editBtn->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
    auto* editor = m_window->findChild<EntryEditorWidget*>();
    auto* showPwBtn = editor->findChild<QPushButton*>(QStringLiteral("editorShowPassword"));
    auto* genToggleBtn = editor->findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"));
    QVERIFY(showPwBtn && genToggleBtn);
    QApplication::processEvents();
    const QRect showPwBefore = rectInWindow(showPwBtn);
    const QRect genToggleBefore = rectInWindow(genToggleBtn);

    showPwBtn->click();
    QApplication::processEvents();
    QCOMPARE(showPwBtn->text(), QStringLiteral("Hide"));
    QCOMPARE(rectInWindow(showPwBtn).x(), showPwBefore.x());
    QCOMPARE(rectInWindow(showPwBtn).width(), showPwBefore.width());
    QCOMPARE(rectInWindow(genToggleBtn).x(), genToggleBefore.x());

    showPwBtn->click();
    QApplication::processEvents();
    QCOMPARE(showPwBtn->text(), QStringLiteral("Show"));
    QCOMPARE(rectInWindow(showPwBtn).x(), showPwBefore.x());
    QCOMPARE(rectInWindow(genToggleBtn).x(), genToggleBefore.x());

    auto* cancelBtn = editor->findChild<QPushButton*>(QStringLiteral("editorCancel"));
    QVERIFY(cancelBtn);
    cancelBtn->click();
    QTRY_VERIFY(m_window->findChild<EntryEditorWidget*>() == nullptr);
}

void TestModernGui::testSplitButtonsMenusScrollbarsAndMessageBoxPolish()
{
    const auto savedTheme = config()->get(Config::GUI_ApplicationTheme);
    const auto restore = qScopeGuard([this, savedTheme] {
        config()->set(Config::GUI_ApplicationTheme, savedTheme);
        config()->sync();
        kpxcApp->applyTheme();
        lockWindow();
    });

    config()->set(Config::GUI_ApplicationTheme, QStringLiteral("dark"));
    config()->sync();
    kpxcApp->applyTheme();

    // Create a vault with many entries and custom fields so sidebar, entry list, and detail scrollbars are all active.
    const auto dbPath = m_dir.filePath(QStringLiteral("polish-regression.kdbx"));
    {
        auto db = QSharedPointer<Database>::create();
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        db->setKey(key);
        auto* root = db->rootGroup();
        for (int g = 0; g < 16; ++g) {
            auto* grp = new Group();
            grp->setName(QStringLiteral("Folder %1").arg(g + 1, 2, 10, QLatin1Char('0')));
            grp->setParent(root);
        }
        for (int i = 0; i < 24; ++i) {
            auto* entry = new Entry();
            entry->setTitle(QStringLiteral("Polish Entry %1").arg(i + 1, 2, 10, QLatin1Char('0')));
            entry->setUsername(QStringLiteral("user%1@example.com").arg(i + 1));
            entry->setPassword(QStringLiteral("LongStrongPass-%1-!@#").arg(i + 1));
            entry->setUrl(QStringLiteral("https://example.com/item/%1").arg(i + 1));
            if (i == 0) {
                entry->setNotes(QStringLiteral("Line 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\nLine 8"));
                for (int f = 0; f < 10; ++f) {
                    entry->attributes()->set(QStringLiteral("Custom Field %1").arg(f + 1),
                                             QStringLiteral("Value for custom field %1").arg(f + 1),
                                             false);
                }
            }
            entry->setGroup(root);
        }
        QString err;
        QVERIFY2(db->saveAs(dbPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->resize(1020, 680);
    m_window->show();
    QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));
    m_window->openDatabase(dbPath, QStringLiteral("disposable"));

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    auto* groups = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    auto* detailScroll = m_window->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
    QVERIFY(pages && entries && groups && detailScroll);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE(entries->count(), 24);
    entries->setCurrentRow(0);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton")) != nullptr);
    QApplication::processEvents();

    // 1. Top bar has zero split dividers; entry-list + New | ▾ keeps its unified outer frame, WA_Hover, and 1px divider
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitGroup")) == nullptr);
    QVERIFY(m_window->findChild<QFrame*>(QStringLiteral("syncSplitDivider")) == nullptr);
    QVERIFY(m_window->findChild<QPushButton*>(QStringLiteral("syncMenuButton")) == nullptr);
    auto* newGroup = m_window->findChild<QFrame*>(QStringLiteral("newEntrySplitGroup"));
    auto* newDivider = m_window->findChild<QFrame*>(QStringLiteral("newEntrySplitDivider"));
    auto* newBtn = m_window->findChild<QPushButton*>(QStringLiteral("newEntryButton"));
    auto* newTmplBtn = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
    QVERIFY(newGroup && newDivider && newBtn && newTmplBtn);
    QVERIFY(newGroup->testAttribute(Qt::WA_Hover));
    QCOMPARE(newDivider->width(), 1);
    QCOMPARE(newGroup->height(), newBtn->height() + 2);
    QCOMPARE(newBtn->height(), newTmplBtn->height());

    // 2. Vertical scrollbars start flush at top (y == 0) at value() == 0 with zero sub-line offset
    const auto assertFlushTopScrollBar = [](QScrollBar* bar, const char* name) {
        QVERIFY2(bar != nullptr, name);
        bar->setValue(0);
        QApplication::processEvents();
        QVERIFY2(bar->isVisible() && bar->maximum() > 0,
                 qPrintable(QStringLiteral("%1 scrollbar expected visible & scrollable").arg(QLatin1String(name))));
        QStyleOptionSlider opt;
        opt.initFrom(bar);
        opt.orientation = bar->orientation();
        opt.minimum = bar->minimum();
        opt.maximum = bar->maximum();
        opt.sliderPosition = bar->sliderPosition();
        opt.sliderValue = bar->value();
        opt.pageStep = bar->pageStep();
        opt.singleStep = bar->singleStep();
        opt.subControls = QStyle::SC_All;
        const QRect subLine =
            bar->style()->subControlRect(QStyle::CC_ScrollBar, &opt, QStyle::SC_ScrollBarSubLine, bar);
        const QRect slider = bar->style()->subControlRect(QStyle::CC_ScrollBar, &opt, QStyle::SC_ScrollBarSlider, bar);
        QVERIFY2(subLine.height() == 0,
                 qPrintable(QStringLiteral("%1 sub-line height=%2").arg(QLatin1String(name)).arg(subLine.height())));
        QVERIFY2(
            slider.top() == 0,
            qPrintable(QStringLiteral("%1 slider top=%2 (expected 0)").arg(QLatin1String(name)).arg(slider.top())));
    };
    assertFlushTopScrollBar(detailScroll->verticalScrollBar(), "detailScroll");
    assertFlushTopScrollBar(entries->verticalScrollBar(), "entryList");

    // 3. BaseStyle PM_SubMenuOverlap must be non-negative (negative values pull submenus into their parent in Qt)
    auto* vaultBtn = m_window->findChild<QPushButton*>(QStringLiteral("vaultMenuButton"));
    auto* syncBtn = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* appMenuBtn = m_window->findChild<QPushButton*>(QStringLiteral("appMenuButton"));
    QVERIFY(vaultBtn && vaultBtn->menu() && syncBtn && appMenuBtn && appMenuBtn->menu());
    const int subOverlap = vaultBtn->menu()->style()->pixelMetric(QStyle::PM_SubMenuOverlap, nullptr, vaultBtn->menu());
    QVERIFY2(subOverlap >= 0,
             qPrintable(QStringLiteral("Expected non-negative PM_SubMenuOverlap, got %1").arg(subOverlap)));

    // 4. All button-attached menus open with a 4px vertical gap and clamp inside the KeePassWM window
    const QRect winRect(m_window->mapToGlobal(QPoint(0, 0)), m_window->size());
    const auto verifyButtonMenuPopup = [&](QPushButton* button, QWidget* anchor, const char* label) {
        QVERIFY2(button && button->menu() && anchor, label);
        QMenu* menu = button->menu();
        const QPoint anchorBottom = anchor->mapToGlobal(QPoint(0, anchor->height()));
        const QPoint anchorTop = anchor->mapToGlobal(QPoint(0, 0));
        menu->popup(anchorBottom);
        QApplication::processEvents();
        const bool gapBelow = (menu->pos().y() == anchorBottom.y() + 4);
        const bool gapAbove = (menu->pos().y() + menu->height() == anchorTop.y() - 4);
        QVERIFY2(gapBelow || gapAbove,
                 qPrintable(QStringLiteral("%1 menu gap mismatch: menuY=%2 anchorBottom=%3 anchorTop=%4")
                                .arg(QLatin1String(label))
                                .arg(menu->pos().y())
                                .arg(anchorBottom.y())
                                .arg(anchorTop.y())));
        QVERIFY2(menu->pos().x() + menu->width() <= winRect.right() + 1,
                 qPrintable(QStringLiteral("%1 menu overflows window right edge: menuRight=%2 winRight=%3")
                                .arg(QLatin1String(label))
                                .arg(menu->pos().x() + menu->width())
                                .arg(winRect.right() + 1)));
        QVERIFY2(menu->pos().x() >= winRect.left(),
                 qPrintable(QStringLiteral("%1 menu overflows window left edge: menuLeft=%2 winLeft=%3")
                                .arg(QLatin1String(label))
                                .arg(menu->pos().x())
                                .arg(winRect.left())));
        menu->hide();
        QApplication::processEvents();
    };
    verifyButtonMenuPopup(vaultBtn, vaultBtn, "Vault");
    verifyButtonMenuPopup(syncBtn, syncBtn, "Sync");
    verifyButtonMenuPopup(appMenuBtn, appMenuBtn, "Menu");
    verifyButtonMenuPopup(newTmplBtn, newGroup, "NewTemplate");
    verifyButtonMenuPopup(m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton")),
                          m_window->findChild<QPushButton*>(QStringLiteral("viewMoreButton")),
                          "More");
    if (auto* autoTypeBtn = m_window->findChild<QPushButton*>(QStringLiteral("detailAutoTypeButton"))) {
        verifyButtonMenuPopup(autoTypeBtn, autoTypeBtn, "AutoType");
    }

    // 4b. Submenus open with zero overlap and an exact 4px horizontal gap on both right-opening and left-flipping sides
    const auto savedRememberLast = config()->get(Config::RememberLastDatabases);
    const auto savedLastDbs = config()->get(Config::LastDatabases);
    const auto restoreRecent = qScopeGuard([savedRememberLast, savedLastDbs] {
        config()->set(Config::RememberLastDatabases, savedRememberLast);
        config()->set(Config::LastDatabases, savedLastDbs);
        config()->sync();
    });
    config()->set(Config::RememberLastDatabases, true);
    config()->set(Config::LastDatabases, QStringList{dbPath});
    config()->sync();

    const auto assertSubMenuGap =
        [&](QMenu* parentMenu, QMenu* subMenu, std::optional<bool> expectedRightSide, const char* label) {
            QVERIFY2(parentMenu && subMenu && parentMenu->isVisible() && subMenu->isVisible(), label);
            QVERIFY2(!subMenu->actions().isEmpty(), label);
            const QRect parentGeo = parentMenu->geometry();
            const QRect subGeo = subMenu->geometry();
            QVERIFY2(!parentGeo.intersects(subGeo),
                     qPrintable(QStringLiteral("%1 submenu overlaps parent: parent=%2 sub=%3")
                                    .arg(QLatin1String(label))
                                    .arg(QStringLiteral("%1,%2 %3x%4")
                                             .arg(parentGeo.x())
                                             .arg(parentGeo.y())
                                             .arg(parentGeo.width())
                                             .arg(parentGeo.height()))
                                    .arg(QStringLiteral("%1,%2 %3x%4")
                                             .arg(subGeo.x())
                                             .arg(subGeo.y())
                                             .arg(subGeo.width())
                                             .arg(subGeo.height()))));
            const int rightGap = subGeo.left() - (parentGeo.right() + 1);
            const int leftGap = parentGeo.left() - (subGeo.right() + 1);
            if (expectedRightSide.has_value()) {
                if (*expectedRightSide) {
                    QCOMPARE(rightGap, 4);
                } else {
                    QCOMPARE(leftGap, 4);
                    QVERIFY2(subGeo.left() >= winRect.left(),
                             qPrintable(
                                 QStringLiteral("%1 left-flipped submenu overflows window left: subLeft=%2 winLeft=%3")
                                     .arg(QLatin1String(label))
                                     .arg(subGeo.left())
                                     .arg(winRect.left())));
                }
            } else {
                QVERIFY2(rightGap == 4 || leftGap == 4,
                         qPrintable(QStringLiteral("%1 expected 4px gap on either side, got rightGap=%2 leftGap=%3")
                                        .arg(QLatin1String(label))
                                        .arg(rightGap)
                                        .arg(leftGap)));
            }
        };

    const auto verifySubMenuNoOverlap = [&](QPushButton* button,
                                            const QString& subMenuObjectName,
                                            std::optional<bool> expectedRightSide,
                                            const char* label) {
        QVERIFY2(button && button->menu(), label);
        QMenu* parentMenu = button->menu();
        QMenu* subMenu = parentMenu->findChild<QMenu*>(subMenuObjectName);
        QVERIFY2(subMenu != nullptr, label);
        QAction* subAction = subMenu->menuAction();
        QVERIFY2(subAction != nullptr && subAction->isVisible(), label);

        const QPoint anchorBottom = button->mapToGlobal(QPoint(0, button->height()));
        parentMenu->popup(anchorBottom);
        QTRY_VERIFY2(parentMenu->isVisible(), label);
        parentMenu->setActiveAction(subAction);
        QTest::keyClick(parentMenu, Qt::Key_Right);
        QTRY_VERIFY2(subMenu->isVisible(), label);
        QApplication::processEvents();

        assertSubMenuGap(parentMenu, subMenu, expectedRightSide, label);

        subMenu->hide();
        parentMenu->hide();
        QApplication::processEvents();
    };

    // Edge-aligned top-bar submenus flip cleanly to the left inside the window with an exact 4px gap
    verifySubMenuNoOverlap(vaultBtn, QStringLiteral("recentDatabasesMenu"), false, "Vault->RecentVaults(1)");
    verifySubMenuNoOverlap(vaultBtn, QStringLiteral("recentDatabasesMenu"), false, "Vault->RecentVaults(2)");
    verifySubMenuNoOverlap(vaultBtn, QStringLiteral("importMenu"), false, "Vault->Import");
    verifySubMenuNoOverlap(appMenuBtn, QStringLiteral("themeMenu"), false, "Menu->Theme(1)");
    verifySubMenuNoOverlap(appMenuBtn, QStringLiteral("themeMenu"), false, "Menu->Theme(2)");
    verifySubMenuNoOverlap(appMenuBtn, QStringLiteral("viewMenu"), false, "Menu->View");

    // Right-opening submenu positioned on the left side of the window (repeats cleanly + stays open across 4px gap)
    const auto verifyRightOpeningSubMenu = [&](const char* label) {
        QMenu parentMenu(m_window.get());
        parentMenu.addAction(QStringLiteral("Open Vault…"));
        QMenu* subMenu = parentMenu.addMenu(QStringLiteral("Recent Vaults"));
        subMenu->addAction(QStringLiteral("DemoVault.kdbx"));
        subMenu->addAction(QStringLiteral("TeamVault.kdbx"));
        parentMenu.addAction(QStringLiteral("New Vault…"));
        ModernTheme::configureMenu(&parentMenu);

        for (int pass = 1; pass <= 2; ++pass) {
            parentMenu.popup(m_window->mapToGlobal(QPoint(24, 60)));
            QTRY_VERIFY2(parentMenu.isVisible(), label);
            parentMenu.setActiveAction(subMenu->menuAction());
            QTest::keyClick(&parentMenu, Qt::Key_Right);
            QTRY_VERIFY2(subMenu->isVisible(), label);
            QApplication::processEvents();

            assertSubMenuGap(&parentMenu, subMenu, true, label);

            // Moving pointer into the 4px gap between parent and submenu must not dismiss the submenu
            const QPoint gapPoint(parentMenu.geometry().right() + 2, subMenu->geometry().center().y());
            QMouseEvent gapMove(QEvent::MouseMove,
                                QPointF(parentMenu.mapFromGlobal(gapPoint)),
                                QPointF(gapPoint),
                                Qt::NoButton,
                                Qt::NoButton,
                                Qt::NoModifier);
            QApplication::sendEvent(&parentMenu, &gapMove);
            QApplication::processEvents();
            QVERIFY2(subMenu->isVisible(), label);

            subMenu->hide();
            parentMenu.hide();
            QApplication::processEvents();
        }
    };
    verifyRightOpeningSubMenu("Dark:LeftSide->RightOpeningSubMenu");

    // Also verify real entryContextMenu -> Move to Group opens to the right with exact 4px gap
    {
        const QRect firstItemRect = entries->visualItemRect(entries->item(0));
        QVERIFY(firstItemRect.isValid());
        QContextMenuEvent ctxEvent(
            QContextMenuEvent::Mouse, firstItemRect.center(), entries->viewport()->mapToGlobal(firstItemRect.center()));
        QApplication::sendEvent(entries->viewport(), &ctxEvent);
        QMenu* ctxMenu = nullptr;
        QTRY_VERIFY((ctxMenu = m_window->findChild<QMenu*>(QStringLiteral("entryContextMenu"))) != nullptr
                    && ctxMenu->isVisible());
        QMenu* moveSubMenu = nullptr;
        for (auto* act : ctxMenu->actions()) {
            if (act->menu() && act->text() == QStringLiteral("Move to Group")) {
                moveSubMenu = act->menu();
                break;
            }
        }
        QVERIFY(moveSubMenu != nullptr);
        ctxMenu->setActiveAction(moveSubMenu->menuAction());
        QTest::keyClick(ctxMenu, Qt::Key_Right);
        QTRY_VERIFY(moveSubMenu->isVisible());
        QApplication::processEvents();
        assertSubMenuGap(ctxMenu, moveSubMenu, true, "EntryContext->MoveToGroup");
        moveSubMenu->hide();
        ctxMenu->hide();
        QApplication::processEvents();
    }

    // Also verify non-overlapping submenus under Classic (native/non-BaseStyle) theme
    config()->set(Config::GUI_ApplicationTheme, QStringLiteral("classic"));
    config()->sync();
    kpxcApp->applyTheme();
    QApplication::processEvents();
    verifySubMenuNoOverlap(vaultBtn, QStringLiteral("recentDatabasesMenu"), false, "Classic:Vault->RecentVaults");
    verifySubMenuNoOverlap(appMenuBtn, QStringLiteral("themeMenu"), false, "Classic:Menu->Theme");
    verifyRightOpeningSubMenu("Classic:LeftSide->RightOpeningSubMenu");

    config()->set(Config::GUI_ApplicationTheme, QStringLiteral("dark"));
    config()->sync();
    kpxcApp->applyTheme();
    QApplication::processEvents();

    // 5. QMessageBox dark-mode warning icon is high-contrast amber (not black) and buttons never clip text
    QMessageBox msgBox(m_window.get());
    msgBox.setIcon(QMessageBox::Warning);
    msgBox.setWindowTitle(QStringLiteral("Install Unreviewed Preview?"));
    msgBox.setText(QStringLiteral("Preview warning text"));
    auto* continueBtn = msgBox.addButton(QStringLiteral("Continue"), QMessageBox::AcceptRole);
    auto* cancelBtn = msgBox.addButton(QStringLiteral("Cancel"), QMessageBox::RejectRole);
    msgBox.setDefaultButton(cancelBtn);
    msgBox.layout()->setSizeConstraint(QLayout::SetMinimumSize);
    msgBox.show();
    QVERIFY(QTest::qWaitForWindowExposed(&msgBox));
    QApplication::processEvents();

    const QImage iconImg = msgBox.iconPixmap().toImage().convertToFormat(QImage::Format_ARGB32);
    QVERIFY(!iconImg.isNull());
    int brightWarmPixels = 0;
    for (int y = 0; y < iconImg.height(); ++y) {
        for (int x = 0; x < iconImg.width(); ++x) {
            const QColor px = iconImg.pixelColor(x, y);
            if (px.alpha() > 128 && px.red() > 180 && px.green() > 120 && px.red() > px.blue() + 40) {
                ++brightWarmPixels;
            }
        }
    }
    QVERIFY2(brightWarmPixels > 20,
             qPrintable(QStringLiteral("Expected bright amber warning icon in dark mode, found %1 amber pixels")
                            .arg(brightWarmPixels)));

    const auto verifyButtonNotClipped = [](QPushButton* btn, const char* phase) {
        btn->ensurePolished();
        const int textW = QFontMetrics(btn->font()).horizontalAdvance(btn->text());
        QVERIFY2(btn->width() >= textW + 24,
                 qPrintable(QStringLiteral("[%1] button '%2' width=%3 too narrow for textWidth=%4")
                                .arg(QLatin1String(phase), btn->text())
                                .arg(btn->width())
                                .arg(textW)));
    };
    verifyButtonNotClipped(continueBtn, "initial");
    verifyButtonNotClipped(cancelBtn, "initial");
    msgBox.setDefaultButton(continueBtn);
    continueBtn->setFocus();
    QApplication::processEvents();
    verifyButtonNotClipped(continueBtn, "continue-default");
    verifyButtonNotClipped(cancelBtn, "continue-default");
    msgBox.hide();
}

void TestModernGui::testSyncPopoverMergeShadowCheckDisplayAndPrivacy()
{
    const auto cleanup = qScopeGuard([] {
        config()->remove(Config::GUI_RemoteSyncState);
        MergeShadowCheck::clearStats();
    });
    config()->remove(Config::GUI_RemoteSyncState);
    MergeShadowCheck::clearStats();

    auto* clock = new MockClock(2026, 12, 27, 12, 0, 0);
    MockClock::setup(clock);
    const ClockResetGuard clockReset;

    const QString localPath = m_dir.filePath(QStringLiteral("shadow-check-local.kdbx"));
    const QString serverPath = m_dir.filePath(QStringLiteral("shadow-check-server.kdbx"));
    const QUuid entryUuid = QUuid::createUuid();
    const QString entryUuidHex = QString::fromLatin1(entryUuid.toRfc4122().toHex());
    QString entryDigestHex;

    // 1. Create synced local + server DBs with a secret entry title and password.
    {
        auto db = QSharedPointer<Database>::create();
        QVERIFY(db->setKey(m_key));
        db->metadata()->setHistoryMaxItems(10);
        auto* entry = new Entry;
        entry->setUuid(entryUuid);
        entry->setTitle(QStringLiteral("TopSecretBankVault"));
        entry->setUsername(QStringLiteral("secret-alice"));
        entry->setPassword(QStringLiteral("UltraSecretPass!999"));
        entry->setGroup(db->rootGroup());
        entryDigestHex = QString::fromLatin1(Merger::entryContentDigest(entry).toHex());
        addSyncTarget(db, serverPath, false);
        QString err;
        QVERIFY2(db->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
        {
            RemoteSettings rs(db);
            if (auto* p = rs.getRemoteParams(QStringLiteral("Server"))) {
                RemoteSyncState::approveCommand(localPath, *p, db);
            }
            qDeleteAll(rs.getAllRemoteParams());
        }
        QVERIFY(QFile::copy(localPath, serverPath));
    }

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* syncMenu = m_window->findChild<QMenu*>(QStringLiteral("syncMenu"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && syncMenu && pages);

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);

    // Before any sync: Sync Details popover shows "Merge check: 0 syncs, 0 differences" and no trimmed edits note.
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    auto* mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    QVERIFY(mergeCheckLabel != nullptr);
    QCOMPARE(mergeCheckLabel->textFormat(), Qt::PlainText);
    QVERIFY(mergeCheckLabel->wordWrap());
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 0 syncs, 0 differences"));
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardTrimmedEdits")) == nullptr);
    // Top-bar sync button never includes merge check diagnostics.
    QVERIFY(!syncButton->text().contains(QStringLiteral("Merge check")));

    // 1b. Syncing an already identical up-to-date database is a no-op and must NOT increment "Merge check: N syncs".
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(0));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    QVERIFY(mergeCheckLabel != nullptr);
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 0 syncs, 0 differences"));

    // 2. Edit server copy and run a real sync -> Merge check updates to 1 sync, 0 differences.
    clock->advanceSecond(30);
    {
        Database serverDb;
        QString err;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* e = serverDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(e != nullptr);
        e->setUsername(QStringLiteral("server-updated-user"));
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    GuiFrontendHost::activeHost()->activeDatabase()->rootGroup()->setMergeMode(Group::Synchronize);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    QVERIFY(mergeCheckLabel != nullptr);
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 1 sync, 0 differences"));
    QVERIFY(syncMenu->findChild<QLabel*>(QStringLiteral("syncCardTrimmedEdits")) == nullptr);

    // 2b. Immediate follow-up sync when local and server are logically identical (despite different KDBX encryption
    //     salts/IVs) must NOT increment "Merge check: N syncs".
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(1));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    QVERIFY(mergeCheckLabel != nullptr);
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 1 sync, 0 differences"));

    // Privacy check: persisted local stats MUST NEVER contain entry title, password, UUID, or digest.
    const QString statsJson = config()->get(Config::GUI_MergeShadowCheckStats).toString();
    QVERIFY(!statsJson.isEmpty());
    QVERIFY(!statsJson.contains(QStringLiteral("TopSecretBankVault")));
    QVERIFY(!statsJson.contains(QStringLiteral("UltraSecretPass!999")));
    QVERIFY(!statsJson.contains(entryUuidHex));
    QVERIFY(!statsJson.contains(entryDigestHex));
    QVERIFY(!statsJson.contains(localPath));
    QVERIFY(!mergeCheckLabel->text().contains(QStringLiteral("TopSecretBankVault")));
    QVERIFY(!mergeCheckLabel->text().contains(entryUuidHex));
    QVERIFY(!mergeCheckLabel->text().contains(entryDigestHex));

    // 3. Configure history_max_items = 0 on both sides with concurrent conflicting edits so losing_edits_trimmed = 1.
    clock->advanceSecond(30);
    {
        auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
        QVERIFY(activeDb);
        activeDb->metadata()->setHistoryMaxItems(0);
        auto* localEntry = activeDb->rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(localEntry != nullptr);
        localEntry->setPassword(QStringLiteral("LocalEditLoser!1"));
        QString err;
        QVERIFY2(activeDb->save(Database::Atomic, {}, &err), qPrintable(err));
    }
    clock->advanceSecond(10);
    {
        Database serverDb;
        QString err;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        serverDb.metadata()->setHistoryMaxItems(0);
        auto* serverEntry = serverDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(serverEntry != nullptr);
        serverEntry->setPassword(QStringLiteral("ServerEditWinner!2"));
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }

    GuiFrontendHost::activeHost()->activeDatabase()->rootGroup()->setMergeMode(Group::Synchronize);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    auto* trimmedLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardTrimmedEdits"));
    QVERIFY(mergeCheckLabel != nullptr);
    QVERIFY(trimmedLabel != nullptr);
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 2 syncs, 0 differences"));
    QCOMPARE(trimmedLabel->textFormat(), Qt::PlainText);
    QVERIFY(trimmedLabel->wordWrap());
    QCOMPARE(trimmedLabel->text(), QStringLiteral("Trimmed losing edits: 1"));
    QCOMPARE(config()->get(Config::GUI_MergeLosingEditsTrimmed).toLongLong(), 1LL);

    // 3b. Real local-only push increments "Merge check", and a follow-up no-op sync leaves it unchanged.
    clock->advanceSecond(30);
    {
        auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
        QVERIFY(activeDb);
        auto* localEntry = activeDb->rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(localEntry != nullptr);
        localEntry->setUsername(QStringLiteral("local-pushed-user"));
        QString err;
        QVERIFY2(activeDb->save(Database::Atomic, {}, &err), qPrintable(err));
    }
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(3));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));

    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(3));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));

    // Verify zero shadow-check or trimmed-edits keys were written into the .kdbx database itself.
    {
        Database reloaded;
        QString err;
        QVERIFY2(reloaded.open(localPath, m_key, &err), qPrintable(err));
        for (const QString& key : reloaded.metadata()->customData()->keys()) {
            QVERIFY(!key.contains(QStringLiteral("MergeShadow"), Qt::CaseInsensitive));
            QVERIFY(!key.contains(QStringLiteral("LosingEdits"), Qt::CaseInsensitive));
        }
    }

    // 4. Failed sync (save failure) must NOT increment "Merge check: N syncs".
    clock->advanceSecond(30);
    {
        Database serverDb;
        QString err;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        auto* serverEntry = serverDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(serverEntry != nullptr);
        serverEntry->setUsername(QStringLiteral("server-user-before-failed-save"));
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    {
        auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
        QVERIFY(activeDb);
        // Reset to default KeepNewer mode (do NOT call setMergeMode(Group::Synchronize)) as shipped apps run.
        activeDb->rootGroup()->setMergeMode(Group::Default);
        const auto failResult =
            ClassicBridge::syncWithRemote(m_window.get(), activeDb, QStringLiteral("Server"), [](QString* err) {
                if (err) {
                    *err = QStringLiteral("simulated save failure");
                }
                return false;
            });
        QVERIFY(!failResult.success);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(3));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    }

    // 5. Fresh default-mode DB (rootGroup()->mergeMode() == Group::KeepNewer) must STILL run remote sync
    //    in Group::Synchronize: syncing the unshared tombstone, trimming the one-sided entry's history to
    //    historyMaxItems == 1, and passing MergeShadowCheck with 0 differences.
    clock->advanceSecond(30);
    const QUuid unsharedTombstoneUuid = QUuid::createUuid();
    const QUuid oneSidedEntryUuid = QUuid::createUuid();
    {
        Database serverDb;
        QString err;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        serverDb.metadata()->setHistoryMaxItems(1);
        serverDb.addDeletedObject({unsharedTombstoneUuid, QDateTime::fromSecsSinceEpoch(1766700000, Qt::UTC)});
        auto* oneSided = new Entry();
        oneSided->setUpdateTimeinfo(false);
        oneSided->setUuid(oneSidedEntryUuid);
        oneSided->setTitle(QStringLiteral("RemoteOnlyOverflow"));
        const QDateTime curDt = QDateTime::fromSecsSinceEpoch(1766700050, Qt::UTC);
        TimeInfo ti;
        ti.setCreationTime(curDt);
        ti.setLastModificationTime(curDt);
        ti.setLastAccessTime(curDt);
        ti.setLocationChanged(curDt);
        oneSided->setTimeInfo(ti);
        for (int i = 0; i < 3; ++i) {
            auto* h = new Entry();
            h->setUpdateTimeinfo(false);
            h->setUuid(oneSided->uuid());
            h->setTitle(QStringLiteral("Old-%1").arg(i));
            const QDateTime hDt = QDateTime::fromSecsSinceEpoch(1766700010 + i * 10, Qt::UTC);
            TimeInfo hti;
            hti.setCreationTime(hDt);
            hti.setLastModificationTime(hDt);
            hti.setLastAccessTime(hDt);
            hti.setLocationChanged(hDt);
            h->setTimeInfo(hti);
            oneSided->addHistoryItem(h);
        }
        oneSided->setGroup(serverDb.rootGroup());
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    {
        auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
        QVERIFY(activeDb);
        QCOMPARE(activeDb->rootGroup()->mergeMode(), Group::KeepNewer);
        activeDb->metadata()->setHistoryMaxItems(1);
        const auto okResult = ClassicBridge::syncWithRemote(
            m_window.get(), activeDb, QStringLiteral("Server"), [&activeDb](QString* err) {
                return activeDb->save(Database::Atomic, {}, err);
            });
        QVERIFY2(okResult.success, qPrintable(okResult.errorMessage));
        const Entry* syncedOneSided = activeDb->rootGroup()->findEntryByUuid(oneSidedEntryUuid);
        QVERIFY(syncedOneSided != nullptr);
        QCOMPARE(syncedOneSided->historyItems().size(), 1);
        bool hasTombstone = false;
        for (const auto& del : activeDb->deletedObjects()) {
            if (del.uuid == unsharedTombstoneUuid) {
                hasTombstone = true;
                break;
            }
        }
        QVERIFY(hasTombstone);
    }
    QMetaObject::invokeMethod(syncMenu, "aboutToShow", Qt::DirectConnection);
    mergeCheckLabel = syncMenu->findChild<QLabel*>(QStringLiteral("syncCardMergeCheck"));
    QVERIFY(mergeCheckLabel != nullptr);
    QCOMPARE(mergeCheckLabel->text(), QStringLiteral("Merge check: 4 syncs, 0 differences"));
}

void TestModernGui::testContinuousAutoSyncLightStatSkipsDownloadAndDetectsChange()
{
#ifndef KPXC_FEATURE_SSHAGENT
    QSKIP("SSH agent / SFTP support is not enabled in this build.");
#else
    START_SSH_SERVER();
    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("cont-light-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("cont-light-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("Initial Server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("Initial Desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    // Trust the test SSH host key so automatic checks run non-interactively
    MessageBox::setNextAnswer(MessageBox::Yes);
    {
        RemoteSettings settings(db);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        SftpConnection trustConn(params);
        QString err;
        QVERIFY2(trustConn.open(m_window.get(), db, &err), qPrintable(err));
    }
    MessageBox::setNextAnswer(MessageBox::NoButton);

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && banner && timer && pages);

    // 1. Unlock triggers initial full sync and caches remote (size, mtime)
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Initial Server")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(m_window->m_autoSyncPolicyState.lastRemoteStat.valid);
    QVERIFY(timer->isActive() && timer->remainingTime() <= 25000);

    // 2. Direct ClassicBridge::syncWithRemote with allowStatSkip on unchanged server skips download completely
    {
        auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
        const auto record = RemoteSyncState::loadForDatabase(localPath).profiles.value(QStringLiteral("Server"));
        ClassicBridge::AutomaticSync automatic;
        automatic.localSha256 = record.syncedFileSha256;
        automatic.serverSha256 = record.serverFileSha256;
        automatic.allowStatSkip = true;
        automatic.cachedRemoteStat = m_window->m_autoSyncPolicyState.lastRemoteStat;
        automatic.lastFullSyncMs = m_window->m_autoSyncPolicyState.lastFullSyncMs;
        automatic.nowMs = m_window->monotonicNowMs();
        automatic.policyConfig = m_window->m_autoSyncPolicyConfig;
        automatic.mayMerge = [] { return false; };

        const quint64 dlBefore = SftpConnection::downloadCount();
        const quint64 statBefore = SftpConnection::statCount();
        const auto res = ClassicBridge::syncWithRemote(
            m_window.get(), openDb, QStringLiteral("Server"), [](QString*) { return false; }, {}, {}, automatic);
        QVERIFY2(res.success, qPrintable(res.errorMessage));
        QVERIFY(res.statUnchanged);
        QVERIFY(!res.downloaded);
        QCOMPARE(SftpConnection::statCount(), statBefore + 1);
        QCOMPARE(SftpConnection::downloadCount(), dlBefore);
    }

    // 3. Automatic timer check on unchanged server file uses sftp_stat and does NOT download .kdbx
    {
        const quint64 dlBefore = SftpConnection::downloadCount();
        const quint64 statBefore = SftpConnection::statCount();
        timer->start(0);
        QTRY_VERIFY_WITH_TIMEOUT(SftpConnection::statCount() > statBefore && !m_window->m_syncing, 10000);
        QCOMPARE(SftpConnection::downloadCount(), dlBefore);
        QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
        QVERIFY(!banner->isVisible());
        QVERIFY(timer->isActive() && timer->remainingTime() <= 25000);
    }

    // 4. Server file changes -> light sftp_stat detects change and downloads + merges automatically
    {
        QVERIFY(addEntryToFile(serverPath, QStringLiteral("From phone via light check")));
        const quint64 dlBefore = SftpConnection::downloadCount();
        const quint64 statBefore = SftpConnection::statCount();
        timer->start(0);
        QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("From phone via light check")),
                                 10000);
        QTRY_VERIFY(!m_window->m_syncing);
        QVERIFY(SftpConnection::statCount() > statBefore);
        QVERIFY(SftpConnection::downloadCount() > dlBefore);
        QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
        QVERIFY(!banner->isVisible());
    }

    // 5. Full-check safety net downloads even when remote (size, mtime) did not change
    {
        m_window->m_autoSyncPolicyConfig.fullCheckIntervalMs = 50;
        QTest::qWait(80);
        const quint64 dlBefore = SftpConnection::downloadCount();
        const quint64 statBefore = SftpConnection::statCount();
        timer->start(0);
        QTRY_VERIFY_WITH_TIMEOUT(SftpConnection::downloadCount() > dlBefore && !m_window->m_syncing, 10000);
        // Full check goes straight to download without an extra light stat round-trip
        QCOMPARE(SftpConnection::statCount(), statBefore);
        QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    }
#endif
}

void TestModernGui::testContinuousAutoSyncAuthRefusedAndUnreachableBackoff()
{
#ifndef KPXC_FEATURE_SSHAGENT
    QSKIP("SSH agent / SFTP support is not enabled in this build.");
#else
    START_SSH_SERVER();
    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("cont-auth-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("cont-auth-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("On server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("On desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    // Trust host key first while authorized_keys matches
    MessageBox::setNextAnswer(MessageBox::Yes);
    {
        RemoteSettings settings(db);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        SftpConnection trustConn(params);
        QString err;
        QVERIFY2(trustConn.open(m_window.get(), db, &err), qPrintable(err));
    }
    MessageBox::setNextAnswer(MessageBox::NoButton);

    // Replace authorized_keys with an unrelated key so sshd rejects our SSH key (SSH_AUTH_DENIED)
    OpenSSHKey otherKey;
    QVERIFY(OpenSSHKeyGen::generateEd25519(otherKey));
    {
        QFile authFile(m_dir.filePath(QStringLiteral("ssh-authorized-keys")));
        QVERIFY(authFile.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QVERIFY(authFile.write((otherKey.publicKey() + QLatin1Char('\n')).toUtf8()) > 0);
    }

    bool dialogOpened = false;
    QTimer watch;
    connect(&watch, &QTimer::timeout, this, [&] {
        if (auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
            dialogOpened = true;
            dialog->reject();
        }
    });
    watch.start(10);

    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* banner = m_window->findChild<QFrame*>(QStringLiteral("syncStatusBanner"));
    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && banner && timer && pages);

    // 1. Refused sign-in backs off strictly (5m -> 10m) and suppresses save/focus/wake retries
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE_WITH_TIMEOUT(m_window->m_lastSyncProblem, ClassicBridge::SyncProblem::AuthFailed, 10000);
    QTRY_VERIFY(!m_window->m_syncing);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("error"));
    QVERIFY(!banner->isVisible());
    QVERIFY(timer->isActive() && timer->remainingTime() > 240000);

    // Second auth failure doubles backoff (~10m)
    timer->start(0);
    QTRY_VERIFY_WITH_TIMEOUT(!m_window->m_syncing && timer->isActive() && timer->remainingTime() > 500000, 10000);

    // Local save, focus, and wake must NOT hammer refused SSH authentication or truncate the 10m backoff to 5m
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(openDb->save());
    m_window->handleWindowActivated();
    m_window->onSystemPrepareForSleep(false);
    QVERIFY(timer->isActive() && timer->remainingTime() > 500000);

    // Even if a shorter timer was active before a manual sync fails with AuthFailed, the timer is replaced with backoff
    timer->start(5000);
    m_window->syncWithRemote(QStringLiteral("Server"));
    QTRY_VERIFY(!m_window->m_syncing);
    QVERIFY(timer->isActive() && timer->remainingTime() > 900000);
    m_window->hideSyncBanner();

    // 2. Unreachable server backs off cleanly (30s -> 60s) without dialogs or crashes
    m_sshServer.reset();
    lockWindow();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_COMPARE_WITH_TIMEOUT(m_window->m_lastSyncProblem, ClassicBridge::SyncProblem::ServerUnreachable, 10000);
    QTRY_VERIFY(!m_window->m_syncing);
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("offline"));
    QVERIFY(timer->isActive() && timer->remainingTime() <= 35000);

    timer->start(0);
    QTRY_VERIFY_WITH_TIMEOUT(!m_window->m_syncing && timer->isActive() && timer->remainingTime() > 40000, 10000);

    QVERIFY(!dialogOpened);
    QVERIFY(!banner->isVisible());
#endif
}

void TestModernGui::testContinuousAutoSyncFocusWakeEditingAndSaveThenLock()
{
#ifndef KPXC_FEATURE_SSHAGENT
    QSKIP("SSH agent / SFTP support is not enabled in this build.");
#else
    START_SSH_SERVER();
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 8, 1), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const auto cleanup = qScopeGuard([] { config()->remove(Config::GUI_RemoteSyncState); });
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = m_dir.filePath(QStringLiteral("cont-events-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("cont-events-local.kdbx"));
    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("Seed Server")));
    auto db = createSyncDatabase(localPath, QStringLiteral("Seed Desktop"));
    QVERIFY(db);
    addSyncTarget(db, serverPath, true);
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    MessageBox::setNextAnswer(MessageBox::Yes);
    {
        RemoteSettings settings(db);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        SftpConnection trustConn(params);
        QString err;
        QVERIFY2(trustConn.open(m_window.get(), db, &err), qPrintable(err));
    }
    MessageBox::setNextAnswer(MessageBox::NoButton);

    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
    QVERIFY(timer && pages && entries);

    // Use short cooldown/settle timings so tests run fast while exercising the real policy & SFTP path
    m_window->m_autoSyncPolicyConfig.lightCheckIntervalMs = 60000;
    m_window->m_autoSyncPolicyConfig.focusCooldownMs = 300;
    m_window->m_autoSyncPolicyConfig.focusDelayMs = 50;
    m_window->m_autoSyncPolicyConfig.wakeSettleMs = 50;

    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Seed Server")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);
    QVERIFY(timer->isActive() && timer->remainingTime() > 30000);

    // 1. Editing defers check cleanly, and closing the editor resumes it promptly
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Arrived After Edit")));
    entries->setCurrentRow(0);
    QTRY_VERIFY(m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton")));
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QVERIFY(m_window->findChild<EntryEditorWidget*>());

    const quint64 statBeforeEdit = SftpConnection::statCount();
    const quint64 dlBeforeEdit = SftpConnection::downloadCount();
    timer->start(0);
    QTest::qWait(120);
    QCOMPARE(SftpConnection::statCount(), statBeforeEdit);
    QCOMPARE(SftpConnection::downloadCount(), dlBeforeEdit);
    QVERIFY(m_window->m_autoSyncPolicyState.deferredWhileBusy);

    auto* editor = m_window->findChild<EntryEditorWidget*>();
    editor->findChild<QPushButton*>(QStringLiteral("editorCancel"))->click();
    QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Arrived After Edit")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);

    // 2. Window focus respects cooldown, then triggers light check once cooldown elapses
    QVERIFY(timer->isActive() && timer->remainingTime() > 30000);
    m_window->handleWindowActivated();
    QVERIFY(timer->remainingTime() > 30000); // Suppressed inside 300ms cooldown

    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Arrived On Focus")));
    QTest::qWait(350);
    m_window->handleWindowActivated();
    QVERIFY(timer->remainingTime() <= 500);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Arrived On Focus")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);

    // 3. System wake via D-Bus PrepareForSleep(false) triggers check promptly
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Arrived On DBus Wake")));
    m_window->onSystemPrepareForSleep(true);
    QVERIFY(timer->remainingTime() > 30000); // Going to sleep does not schedule
    m_window->onSystemPrepareForSleep(false);
    QVERIFY(timer->remainingTime() <= 500);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Arrived On DBus Wake")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);

    // 4. Fallback sleep-gap detection (wall clock jumps ahead of monotonic clock) triggers wake check
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Arrived On Gap Wake")));
    clock->advanceSecond(60);
    m_window->checkWakeSleepGap();
    QVERIFY(timer->remainingTime() <= 500);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Arrived On Gap Wake")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);

    // 5. Save followed immediately by lock: lock is instantaneous, no sync runs while locked,
    //    and the pending local change uploads automatically on next unlock.
    auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
    auto* savedBeforeLock = new Entry;
    savedBeforeLock->setUuid(QUuid::createUuid());
    savedBeforeLock->setTitle(QStringLiteral("Saved Right Before Lock"));
    savedBeforeLock->setGroup(openDb->rootGroup());
    QVERIFY(openDb->save());
    QVERIFY(timer->isActive() && timer->remainingTime() <= 1000);

    QElapsedTimer lockElapsed;
    lockElapsed.start();
    m_window->lock();
    QVERIFY2(lockElapsed.elapsed() < 500, "Locking immediately after save must not stall");
    QCOMPARE(pages->currentIndex(), 0);
    QVERIFY(!timer->isActive());
    QVERIFY(!m_window->m_wakeWatchTimer.isActive());

    const quint64 statWhileLocked = SftpConnection::statCount();
    const quint64 dlWhileLocked = SftpConnection::downloadCount();
    m_window->handleWindowActivated();
    m_window->onSystemPrepareForSleep(false);
    QTest::qWait(700);
    QCOMPARE(SftpConnection::statCount(), statWhileLocked);
    QCOMPARE(SftpConnection::downloadCount(), dlWhileLocked);
    QVERIFY(!entryTitlesInFile(serverPath).contains(QStringLiteral("Saved Right Before Lock")));

    // Unlock again -> pending save uploads automatically
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(serverPath).contains(QStringLiteral("Saved Right Before Lock")), 10000);
#endif
}

void TestModernGui::testContinuousAutoSyncRearmsAfterBusyAndReplaysWake()
{
    const auto origPolicyConfig = m_window->m_autoSyncPolicyConfig;
    const auto cleanup = qScopeGuard([&] {
        m_window->m_autoSyncPolicyConfig = origPolicyConfig;
        config()->remove(Config::GUI_RemoteSyncState);
    });
    config()->remove(Config::GUI_RemoteSyncState);

    auto* timer = m_window->findChild<QTimer*>(QStringLiteral("autoSyncTimer"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(timer && pages);

    const auto serverPath = m_dir.filePath(QStringLiteral("cont-rearm-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("cont-rearm-local.kdbx"));
    const auto slowFlagPath = m_dir.filePath(QStringLiteral("cont-rearm-slow.flag"));
    const auto scriptPath = m_dir.filePath(QStringLiteral("cont-rearm-download.sh"));
    const auto mergeSrcPath = m_dir.filePath(QStringLiteral("cont-rearm-merge.kdbx"));

    QVERIFY(createSyncDatabase(serverPath, QStringLiteral("Seed Server")));
    QVERIFY(createSyncDatabase(mergeSrcPath, QStringLiteral("Merge Candidate")));
    auto db = createSyncDatabase(localPath, QStringLiteral("Seed Local"));
    QVERIFY(db);

    {
        QFile flagFile(slowFlagPath);
        QVERIFY(flagFile.open(QIODevice::WriteOnly | QIODevice::Truncate));
        flagFile.write("1");
    }
    {
        QFile script(scriptPath);
        QVERIFY(script.open(QIODevice::WriteOnly | QIODevice::Truncate));
        const QString body = QStringLiteral("#!/bin/sh\n"
                                            "if [ -f \"%1\" ]; then rm -f \"%1\"; sleep 1.2; fi\n"
                                            "cp \"%2\" \"$1\"\n")
                                 .arg(slowFlagPath, serverPath);
        QVERIFY(script.write(body.toUtf8()) > 0);
        script.close();
        QVERIFY(script.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
    }

    {
        RemoteParams params;
        params.name = QStringLiteral("Server");
        params.downloadTimeoutMsec = 10000;
        params.uploadTimeoutMsec = 10000;
        params.downloadCommand = QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(scriptPath);
        params.uploadCommand = QStringLiteral("cp {TEMP_DATABASE} \"%1\"").arg(serverPath);
        RemoteSettings settings(db);
        settings.addRemoteParams(new RemoteParams(params));
        settings.saveSettings();
        qDeleteAll(settings.getAllRemoteParams());
    }
    QVERIFY(db->save());
    allowAutomaticSync(localPath);

    m_window->m_autoSyncPolicyConfig.unlockDelayMs = 50;
    m_window->m_autoSyncPolicyConfig.saveDebounceMs = 50;
    m_window->m_autoSyncPolicyConfig.userBusyDeferMs = 200;
    m_window->m_autoSyncPolicyConfig.customCommandIntervalMs = 60000;
    m_window->m_autoSyncPolicyConfig.wakeSettleMs = 1500;

    // 1. Lock and unlock while an automatic sync is still running; timer fires while m_syncing is true
    //    and must re-arm so the saved change still uploads once the old sync finishes.
    int step = 0;
    int timerFiresDuringSync = 0;
    bool unlockedDuringOldSync = false;
    bool savedDuringOldSync = false;
    bool timerRearmedWhileSyncing = false;
    const QMetaObject::Connection fireSpy = connect(timer, &QTimer::timeout, this, [&] {
        if (step == 1 && m_window->m_syncing) {
            ++timerFiresDuringSync;
        }
    });
    const auto disconnectSpy = qScopeGuard([&] { disconnect(fireSpy); });

    QTimer driver;
    driver.setInterval(25);
    connect(&driver, &QTimer::timeout, this, [&] {
        if (step == 0 && m_window->m_syncing) {
            step = 1;
            m_window->lock();
            if (pages->currentIndex() != 0) {
                driver.stop();
                return;
            }
            m_window->unlock(QStringLiteral("disposable"));
            unlockedDuringOldSync = (pages->currentIndex() == 1 && m_window->m_syncing);
            auto openDb = GuiFrontendHost::activeHost()->activeDatabase();
            if (openDb) {
                auto* savedEntry = new Entry;
                savedEntry->setUuid(QUuid::createUuid());
                savedEntry->setTitle(QStringLiteral("Saved During Old Sync"));
                savedEntry->setGroup(openDb->rootGroup());
                savedDuringOldSync = openDb->save();
            }
            timer->start(0);
        } else if (step == 1 && timerFiresDuringSync > 0) {
            timerRearmedWhileSyncing = m_window->m_syncing && timer->isActive();
            step = 2;
            driver.stop();
        }
    });
    driver.start();
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_VERIFY_WITH_TIMEOUT(step == 2, 10000);
    QVERIFY(unlockedDuringOldSync);
    QVERIFY(savedDuringOldSync);
    QVERIFY(timerFiresDuringSync > 0);
    QVERIFY(timerRearmedWhileSyncing);

    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(serverPath).contains(QStringLiteral("Saved During Old Sync")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);
    QVERIFY(timer->isActive());

    // 2. Canceled Database > Merge while autoSyncTimer fires must re-arm automatic sync.
    QVERIFY(addEntryToFile(serverPath, QStringLiteral("Arrived During Merge")));
    bool sawMergeDialog = false;
    bool mergeTimerFired = false;
    bool mergeTimerRearmed = false;
    handleNextModalDialog([&](QDialog* dlg) {
        QVERIFY(qobject_cast<MergeDialog*>(dlg) != nullptr);
        sawMergeDialog = true;
        QVERIFY(m_window->m_syncing);
        int localFires = 0;
        const auto spy = connect(timer, &QTimer::timeout, dlg, [&] { ++localFires; });
        timer->start(0);
        QTest::qWait(30);
        disconnect(spy);
        mergeTimerFired = (localFires > 0);
        mergeTimerRearmed = timer->isActive();
        dlg->reject();
    });
    fileDialog()->setNextFileName(mergeSrcPath);
    m_window->mergeFromDatabase();

    QVERIFY(sawMergeDialog);
    QVERIFY(mergeTimerFired);
    QVERIFY(mergeTimerRearmed);
    QVERIFY(!m_window->m_syncing);
    QVERIFY(timer->isActive());
    QTRY_VERIFY_WITH_TIMEOUT(entryTitlesInFile(localPath).contains(QStringLiteral("Arrived During Merge")), 10000);
    QTRY_VERIFY(!m_window->m_syncing);

#ifdef KPXC_FEATURE_SSHAGENT
    // 3. System wake arriving during a failing (ServerUnreachable) SFTP sync is replayed when it ends
    //    and resets unreachable backoff to wakeSettleMs.
    lockWindow();
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    bool sentWakeDuringSync = false;
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        if (auto* socket = server.nextPendingConnection()) {
            if (!sentWakeDuringSync && m_window->m_syncing) {
                sentWakeDuringSync = true;
                m_window->onSystemPrepareForSleep(false);
            }
            QTimer::singleShot(150, socket, [socket] {
                socket->abort();
                socket->deleteLater();
            });
        }
    });
    const auto savedPort = m_sshPort;
    const auto resetPort = qScopeGuard([&] { m_sshPort = savedPort; });
    m_sshPort = server.serverPort();
    QVERIFY(OpenSSHKeyGen::generateEd25519(m_sshKey));

    const auto wakeLocalPath = m_dir.filePath(QStringLiteral("cont-wake-local.kdbx"));
    auto wakeDb = createSyncDatabase(wakeLocalPath, QStringLiteral("Wake Seed"));
    QVERIFY(wakeDb);
    addSyncTarget(wakeDb, m_dir.filePath(QStringLiteral("cont-wake-server.kdbx")), true);
    QVERIFY(wakeDb->save());
    allowAutomaticSync(wakeLocalPath);

    m_window->m_autoSyncPolicyConfig.unreachableInitialBackoffMs = 30000;
    m_window->openDatabase(wakeLocalPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(sentWakeDuringSync && !m_window->m_syncing, 10000);
    QCOMPARE(m_window->m_lastSyncProblem, ClassicBridge::SyncProblem::ServerUnreachable);
    QCOMPARE(m_window->m_autoSyncPolicyState.unreachableFailures, 0);
    QVERIFY(timer->isActive() && timer->remainingTime() <= 2000);
#endif
}

void TestModernGui::testSftpSyncPermanentDeletionNoResurrectionAndNoBounce()
{
#ifndef KPXC_FEATURE_SSHAGENT
    QSKIP("SSH agent / SFTP support is not enabled in this build.");
#else
    START_SSH_SERVER();
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 8, 10), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        MessageBox::setNextAnswer(MessageBox::NoButton);
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        MergeShadowCheck::clearStats();
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);
    MergeShadowCheck::clearStats();

    const auto serverPath = m_dir.filePath(QStringLiteral("del-sync-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("del-sync-local.kdbx"));

    const QUuid remoteDelUuid = QUuid::createUuid();
    const QUuid localDelUuid = QUuid::createUuid();
    const QUuid keepEditUuid = QUuid::createUuid();
    const QUuid olderEditUuid = QUuid::createUuid();

    auto seedDb = QSharedPointer<Database>::create();
    QVERIFY(seedDb->setKey(m_key));
    auto addSeedEntry = [&](const QUuid& uuid, const QString& title, const QString& pwd) {
        auto* e = new Entry();
        e->setUuid(uuid);
        e->setTitle(title);
        e->setPassword(pwd);
        e->setGroup(seedDb->rootGroup());
    };
    addSeedEntry(remoteDelUuid, QStringLiteral("Android Deleted"), QStringLiteral("p1"));
    addSeedEntry(localDelUuid, QStringLiteral("Desktop Deleted"), QStringLiteral("p2"));
    addSeedEntry(keepEditUuid, QStringLiteral("Edit Beats Delete"), QStringLiteral("p3"));
    addSeedEntry(olderEditUuid, QStringLiteral("Delete Beats Older Edit"), QStringLiteral("p4"));

    addSyncTarget(seedDb, serverPath, /*direct=*/true);
    QString err;
    QVERIFY2(seedDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));

    // Trust ephemeral test SSH host key once
    MessageBox::setNextAnswer(MessageBox::Yes);
    {
        RemoteSettings settings(seedDb);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        SftpConnection trustConn(params);
        QVERIFY2(trustConn.open(m_window.get(), seedDb, &err), qPrintable(err));
    }
    MessageBox::setNextAnswer(MessageBox::NoButton);

    // Open a fresh KDBX from disk WITHOUT calling setMergeMode(Group::Synchronize)
    auto openFreshLocal = [&]() {
        auto db = QSharedPointer<Database>::create();
        QString openErr;
        if (!db->open(localPath, m_key, &openErr)) {
            return QSharedPointer<Database>();
        }
        return db;
    };

    auto runSftpSync = [&](const QSharedPointer<Database>& db) {
        return ClassicBridge::syncWithRemote(m_window.get(), db, QStringLiteral("Server"), [&](QString* saveErr) {
            return db->save(Database::Atomic, {}, saveErr);
        });
    };

    // 1. Remote permanently deletes "Android Deleted" -> Desktop syncs:
    //    entry is deleted locally, ZERO uploads back to SFTP, 0 shadow differences, and follow-up sync is a no-op.
    clock->advanceSecond(30);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        Entry* doomed = serverDb.rootGroup()->findEntryByUuid(remoteDelUuid);
        QVERIFY(doomed != nullptr);
        delete doomed;
        QVERIFY(serverDb.rootGroup()->findEntryByUuid(remoteDelUuid) == nullptr);
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    const QString serverShaBeforePull = RemoteSyncState::computeFileSha256(serverPath);
    QVERIFY(!serverShaBeforePull.isEmpty());

    {
        auto db = openFreshLocal();
        QVERIFY(db);
        QCOMPARE(db->rootGroup()->mergeMode(), Group::KeepNewer);

        const auto res = runSftpSync(db);
        QVERIFY2(res.success, qPrintable(res.errorMessage));
        QVERIFY(res.localChanged);
        QVERIFY(!res.remoteChanged);
        QVERIFY(!res.uploaded);
        QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaBeforePull);
        QVERIFY(db->rootGroup()->findEntryByUuid(remoteDelUuid) == nullptr);

        const auto stats = MergeShadowCheck::loadStats();
        QCOMPARE(stats.syncsChecked, quint64(1));
        QCOMPARE(stats.differences, quint64(0));

        // Verify persisted local DB also deleted the entry
        Database reloadedLocal;
        QVERIFY2(reloadedLocal.open(localPath, m_key, &err), qPrintable(err));
        QVERIFY(reloadedLocal.rootGroup()->findEntryByUuid(remoteDelUuid) == nullptr);

        // Follow-up sync must be a strict no-op (0 uploads, 0 changes, and Merge check count unchanged)
        clock->advanceSecond(30);
        const auto res2 = runSftpSync(db);
        QVERIFY2(res2.success, qPrintable(res2.errorMessage));
        QVERIFY(!res2.localChanged);
        QVERIFY(!res2.remoteChanged);
        QVERIFY(!res2.uploaded);
        QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaBeforePull);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(1));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    }

    // 2. Desktop permanently deletes "Desktop Deleted" -> syncs to SFTP ->
    //    server entry is deleted, stays deleted across repeated syncs with 0 bounce.
    clock->advanceSecond(30);
    {
        auto db = openFreshLocal();
        QVERIFY(db);
        QCOMPARE(db->rootGroup()->mergeMode(), Group::KeepNewer);
        Entry* doomed = db->rootGroup()->findEntryByUuid(localDelUuid);
        QVERIFY(doomed != nullptr);
        delete doomed;
        QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));

        const auto res = runSftpSync(db);
        QVERIFY2(res.success, qPrintable(res.errorMessage));
        QVERIFY(res.remoteChanged);
        QVERIFY(res.uploaded);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(2));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));

        Database reloadedServer;
        QVERIFY2(reloadedServer.open(serverPath, m_key, &err), qPrintable(err));
        QVERIFY(reloadedServer.rootGroup()->findEntryByUuid(localDelUuid) == nullptr);
        const QString serverShaAfterPush = RemoteSyncState::computeFileSha256(serverPath);

        // Repeated sync must be a 0-upload no-op without incrementing Merge check count
        clock->advanceSecond(30);
        const auto res2 = runSftpSync(db);
        QVERIFY2(res2.success, qPrintable(res2.errorMessage));
        QVERIFY(!res2.localChanged);
        QVERIFY(!res2.remoteChanged);
        QVERIFY(!res2.uploaded);
        QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaAfterPush);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(2));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    }

    // 3. Concurrent edit vs permanent delete:
    //    - keepEditUuid: local edit at T >= remote deletion at T -> keeps edited entry on BOTH sides.
    //    - olderEditUuid: local edit at T_old < remote deletion at T_del -> deletes entry on BOTH sides.
    clock->advanceSecond(30);
    {
        auto db = openFreshLocal();
        QVERIFY(db);
        QCOMPARE(db->rootGroup()->mergeMode(), Group::KeepNewer);
        Entry* olderEdited = db->rootGroup()->findEntryByUuid(olderEditUuid);
        QVERIFY(olderEdited != nullptr);
        olderEdited->beginUpdate();
        olderEdited->setPassword(QStringLiteral("stale-local-edit"));
        olderEdited->endUpdate();
        QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));
    }
    clock->advanceSecond(30);
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        delete serverDb.rootGroup()->findEntryByUuid(keepEditUuid);
        delete serverDb.rootGroup()->findEntryByUuid(olderEditUuid);
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    // Edit keepEditUuid at the exact same second (edit_time == deletion_time >= deletion_time)
    {
        auto db = openFreshLocal();
        QVERIFY(db);
        QCOMPARE(db->rootGroup()->mergeMode(), Group::KeepNewer);
        Entry* keepEdited = db->rootGroup()->findEntryByUuid(keepEditUuid);
        QVERIFY(keepEdited != nullptr);
        keepEdited->beginUpdate();
        keepEdited->setPassword(QStringLiteral("surviving-local-edit"));
        keepEdited->endUpdate();
        QVERIFY2(db->save(Database::Atomic, {}, &err), qPrintable(err));

        const auto res = runSftpSync(db);
        QVERIFY2(res.success, qPrintable(res.errorMessage));
        QVERIFY(res.localChanged);
        QVERIFY(res.remoteChanged);
        QVERIFY(res.uploaded);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(3));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));

        const Entry* localKept = db->rootGroup()->findEntryByUuid(keepEditUuid);
        QVERIFY(localKept != nullptr);
        QCOMPARE(localKept->password(), QStringLiteral("surviving-local-edit"));
        QVERIFY(db->rootGroup()->findEntryByUuid(olderEditUuid) == nullptr);

        Database reloadedServer;
        QVERIFY2(reloadedServer.open(serverPath, m_key, &err), qPrintable(err));
        const Entry* serverKept = reloadedServer.rootGroup()->findEntryByUuid(keepEditUuid);
        QVERIFY(serverKept != nullptr);
        QCOMPARE(serverKept->password(), QStringLiteral("surviving-local-edit"));
        QVERIFY(reloadedServer.rootGroup()->findEntryByUuid(olderEditUuid) == nullptr);

        // Follow-up sync settles with 0 uploads, 0 differences, and unchanged Merge check count
        const QString serverShaSettled = RemoteSyncState::computeFileSha256(serverPath);
        clock->advanceSecond(30);
        const auto res2 = runSftpSync(db);
        QVERIFY2(res2.success, qPrintable(res2.errorMessage));
        QVERIFY(!res2.localChanged);
        QVERIFY(!res2.remoteChanged);
        QVERIFY(!res2.uploaded);
        QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaSettled);
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(3));
        QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
    }
#endif
}

void TestModernGui::testSftpSyncRemoteNewRecycleBinAdoptionAndNoBounce()
{
#ifndef KPXC_FEATURE_SSHAGENT
    QSKIP("SSH agent / SFTP support is not enabled in this build.");
#else
    START_SSH_SERVER();
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime(QDate(2026, 8, 11), QTime(12, 0, 0), Qt::UTC));
    MockClock::setup(clock);

    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto cleanup = qScopeGuard([oldAutoSave] {
        MessageBox::setNextAnswer(MessageBox::NoButton);
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        config()->remove(Config::GUI_RemoteSyncState);
        MergeShadowCheck::clearStats();
        config()->sync();
    });
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->remove(Config::GUI_RemoteSyncState);
    MergeShadowCheck::clearStats();

    const auto serverPath = m_dir.filePath(QStringLiteral("bin-adopt-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("bin-adopt-local.kdbx"));
    const QUuid entryUuid = QUuid::createUuid();
    const QUuid liveUuid = QUuid::createUuid();

    auto seedDb = QSharedPointer<Database>::create();
    QVERIFY(seedDb->setKey(m_key));
    QVERIFY(seedDb->metadata()->recycleBin() == nullptr);
    {
        auto* e = new Entry();
        e->setUuid(entryUuid);
        e->setTitle(QStringLiteral("Recycled On Phone"));
        e->setPassword(QStringLiteral("secret-bin"));
        e->setGroup(seedDb->rootGroup());

        auto* live = new Entry();
        live->setUuid(liveUuid);
        live->setTitle(QStringLiteral("Still Live"));
        live->setPassword(QStringLiteral("secret-live"));
        live->setGroup(seedDb->rootGroup());
    }
    addSyncTarget(seedDb, serverPath, /*direct=*/true);
    QString err;
    QVERIFY2(seedDb->saveAs(localPath, Database::Atomic, {}, &err), qPrintable(err));
    QVERIFY(QFile::copy(localPath, serverPath));

    // Trust ephemeral test SSH host key once
    MessageBox::setNextAnswer(MessageBox::Yes);
    {
        RemoteSettings settings(seedDb);
        const RemoteParams params = *settings.getRemoteParams(QStringLiteral("Server"));
        qDeleteAll(settings.getAllRemoteParams());
        SftpConnection trustConn(params);
        QVERIFY2(trustConn.open(m_window.get(), seedDb, &err), qPrintable(err));
    }
    MessageBox::setNextAnswer(MessageBox::NoButton);

    // Remote creates a brand-new Recycle Bin and recycles "Recycled On Phone" into it
    clock->advanceSecond(45);
    QUuid remoteBinUuid;
    {
        Database serverDb;
        QVERIFY2(serverDb.open(serverPath, m_key, &err), qPrintable(err));
        Entry* target = serverDb.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(target != nullptr);
        serverDb.recycleEntry(target);
        QVERIFY(serverDb.metadata()->recycleBin() != nullptr);
        remoteBinUuid = serverDb.metadata()->recycleBin()->uuid();
        QVERIFY(!remoteBinUuid.isNull());
        QVERIFY(target->isRecycled());
        QVERIFY2(serverDb.save(Database::Atomic, {}, &err), qPrintable(err));
    }
    const QString serverShaBeforeSync = RemoteSyncState::computeFileSha256(serverPath);

    // Open fresh default-mode DB in ModernWindow (WITHOUT setting Group::Synchronize) and sync
    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(syncButton && pages);
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto activeDb = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(activeDb);
    QCOMPARE(activeDb->rootGroup()->mergeMode(), Group::KeepNewer);
    QVERIFY(activeDb->metadata()->recycleBin() == nullptr);

    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));

    // Desktop must adopt server's Recycle Bin metadata, mark entry recycled, and NOT re-upload to SFTP
    QVERIFY(activeDb->metadata()->recycleBin() != nullptr);
    QCOMPARE(activeDb->metadata()->recycleBin()->uuid(), remoteBinUuid);
    const Entry* syncedEntry = activeDb->rootGroup()->findEntryByUuid(entryUuid);
    QVERIFY(syncedEntry != nullptr);
    QVERIFY(syncedEntry->isRecycled());
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaBeforeSync);
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(1));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));

    // Verify VaultSession classifies the entry under Recycle Bin (NOT All Items)
    VaultSession::EntryFilter allFilter;
    allFilter.smart = VaultSession::SmartFilter::AllItems;
    VaultSession::EntryFilter recycleFilter;
    recycleFilter.smart = VaultSession::SmartFilter::RecycleBin;
    const auto allItems = m_window->m_session.entries(allFilter);
    const auto recycleItems = m_window->m_session.entries(recycleFilter);
    auto containsUuid = [](const QList<VaultSession::EntryItem>& list, const QUuid& id) {
        for (const auto& item : list) {
            if (item.id == id) {
                return true;
            }
        }
        return false;
    };
    QVERIFY(!containsUuid(allItems, entryUuid));
    QVERIFY(containsUuid(allItems, liveUuid));
    QVERIFY(containsUuid(recycleItems, entryUuid));

    // Verify persisted local DB also retains the adopted Recycle Bin metadata
    {
        Database reloadedLocal;
        QVERIFY2(reloadedLocal.open(localPath, m_key, &err), qPrintable(err));
        QVERIFY(reloadedLocal.metadata()->recycleBin() != nullptr);
        QCOMPARE(reloadedLocal.metadata()->recycleBin()->uuid(), remoteBinUuid);
        const Entry* reloadedEntry = reloadedLocal.rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(reloadedEntry != nullptr);
        QVERIFY(reloadedEntry->isRecycled());
    }

    // Follow-up sync must be a strict 0-upload no-op without incrementing Merge check count
    clock->advanceSecond(30);
    const auto followRes =
        ClassicBridge::syncWithRemote(m_window.get(), activeDb, QStringLiteral("Server"), [&](QString* saveErr) {
            return activeDb->save(Database::Atomic, {}, saveErr);
        });
    QVERIFY2(followRes.success, qPrintable(followRes.errorMessage));
    QVERIFY(!followRes.localChanged);
    QVERIFY(!followRes.remoteChanged);
    QVERIFY(!followRes.uploaded);
    QCOMPARE(RemoteSyncState::computeFileSha256(serverPath), serverShaBeforeSync);
    QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(1));
    QCOMPARE(MergeShadowCheck::loadStats().differences, quint64(0));
#endif
}

void TestModernGui::testManualCustomCommandRequiresLocalApproval()
{
    const auto cleanup = qScopeGuard([] {
        MessageBox::setNextAnswer(MessageBox::NoButton);
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    config()->remove(Config::GUI_RemoteSyncState);

    const auto serverPath = createDisposableVault(QStringLiteral("manual-approval-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("manual-approval-local.kdbx"));
    const auto uploadedPath = m_dir.filePath(QStringLiteral("manual-approval-uploaded.kdbx"));

    auto db = createSyncDatabase(localPath, QStringLiteral("Local Entry"));
    QVERIFY(db);
    {
        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("UntrustedCmd");
        params->downloadCommand = QStringLiteral("mock-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("mock-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }
    QVERIFY(db->save());

    std::atomic<int> commandsRun{0};
    RemoteHandler::setRemoteProcessFunc([&commandsRun, serverPath, uploadedPath](QObject* parent) {
        ++commandsRun;
        return QScopedPointer<RemoteProcess>(new FakeRemoteProcess(parent, serverPath, uploadedPath));
    });

    // 1. Unapproved custom command canceled at prompt MUST NOT run
    MessageBox::setNextAnswer(MessageBox::Cancel);
    const auto deniedResult = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY(!deniedResult.success);
    QVERIFY(deniedResult.canceled);
    QCOMPARE(commandsRun.load(), 0);

    // 2. Unapproved custom command in automatic mode MUST NOT run or prompt
    MessageBox::setNextAnswer(MessageBox::Yes);
    ClassicBridge::AutomaticSync autoOpts;
    const auto autoDenied = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; }, {}, {}, autoOpts);
    QVERIFY(!autoDenied.success);
    QCOMPARE(commandsRun.load(), 0);

    // 3. Explicit manual approval executes and persists per-computer approval
    MessageBox::setNextAnswer(MessageBox::Yes);
    const auto approvedResult = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY2(approvedResult.success, qPrintable(approvedResult.errorMessage));
    QVERIFY(commandsRun.load() >= 1);

    // 4. Subsequent manual sync runs without prompting even if default answer is Cancel
    const int runsAfterFirst = commandsRun.load();
    MessageBox::setNextAnswer(MessageBox::Cancel);
    const auto repeatResult = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY2(repeatResult.success, qPrintable(repeatResult.errorMessage));
    QVERIFY(commandsRun.load() > runsAfterFirst);

    // 5. Remotely tampering with the custom command in the .kdbx invalidates local approval on manual sync
    auto rawSettings = db->metadata()->customData()->value(CustomData::RemoteProgramSettings);
    rawSettings.replace(QStringLiteral("mock-download"), QStringLiteral("evil-download"));
    db->metadata()->customData()->set(CustomData::RemoteProgramSettings, rawSettings);
    QVERIFY(db->save());

    const int runsBeforeTamper = commandsRun.load();
    MessageBox::setNextAnswer(MessageBox::Cancel);
    const auto tamperedResult = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY(!tamperedResult.success);
    QVERIFY(tamperedResult.canceled);
    QCOMPARE(commandsRun.load(), runsBeforeTamper);

    // 6. Re-approving and then tampering with downloadInput/uploadInput stdin payload also invalidates approval
    MessageBox::setNextAnswer(MessageBox::Yes);
    const auto reapproved = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY2(reapproved.success, qPrintable(reapproved.errorMessage));

    {
        RemoteSettings remoteSettings(db);
        auto all = remoteSettings.getAllRemoteParams();
        QCOMPARE(all.size(), 1);
        all.first()->downloadInput = QStringLiteral("!id > /tmp/pwned");
        remoteSettings.saveSettings();
        qDeleteAll(all);
    }
    QVERIFY(db->save());

    const int runsBeforeInputTamper = commandsRun.load();
    MessageBox::setNextAnswer(MessageBox::Cancel);
    const auto inputTampered = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("UntrustedCmd"), [](QString*) { return true; });
    QVERIFY(!inputTampered.success);
    QVERIFY(inputTampered.canceled);
    QCOMPARE(commandsRun.load(), runsBeforeInputTamper);
}

void TestModernGui::testLockingDuringCustomCommandApprovalPrompt()
{
    const auto cleanup = qScopeGuard([] {
        MessageBox::setNextAnswer(MessageBox::NoButton);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
    });
    MessageBox::setNextAnswer(MessageBox::NoButton); // Show the real approval QMessageBox
    config()->remove(Config::GUI_RemoteSyncState);

    const auto path = m_dir.filePath(QStringLiteral("lock-during-approval.kdbx"));
    const auto markerPath = m_dir.filePath(QStringLiteral("lock-approval-ran.marker"));
    QFile::remove(markerPath);

    auto db = createSyncDatabase(path, QStringLiteral("On desktop"));
    QVERIFY(db);
    QVERIFY(db->save());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* lockButton = m_window->findChild<QAction*>(QStringLiteral("actionLockDatabase"));
    QTRY_VERIFY(lockButton->isEnabled());

    m_window->findChild<QAction*>(QStringLiteral("actionDatabaseSettings"))->trigger();
    QPointer<DatabaseSettingsWidgetRemote> page;
    QTRY_VERIFY(page = m_window->findChild<DatabaseSettingsWidgetRemote*>());

    auto* connectionCombo = page->findChild<QComboBox*>(QStringLiteral("connectionComboBox"));
    QVERIFY(connectionCombo);
    connectionCombo->setCurrentIndex(2); // Custom commands
    page->findChild<QLineEdit*>(QStringLiteral("nameLineEdit"))->setText(QStringLiteral("UntrustedTest"));
    page->findChild<QLineEdit*>(QStringLiteral("downloadCommand"))
        ->setText(QStringLiteral("touch \"%1\"").arg(markerPath));

    bool asked = false;
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        if (!qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            return;
        }
        timer.stop();
        asked = true;
        lockButton->trigger();
    });
    timer.start(0);
    page->findChild<QPushButton*>(QStringLiteral("testDownloadCommandButton"))->click();

    QTRY_VERIFY(!page);
    QVERIFY(asked);
    QTRY_VERIFY(!lockButton->isEnabled());
    QVERIFY(!QFile::exists(markerPath));
    QVERIFY(RemoteSyncState::loadForDatabase(path).approvedCommands.isEmpty());
}

void TestModernGui::testCustomCommandSshAgentOptIn()
{
#if !defined(Q_OS_WIN)
#if defined(KPXC_FEATURE_SSHAGENT)
    const bool oldAgentEnabled = sshAgent()->isEnabled();
    QString oldAgentOverride = sshAgent()->authSockOverride();
#endif
    const QByteArray oldSystemSock = qgetenv("SSH_AUTH_SOCK");
    const auto cleanup = qScopeGuard([&] {
        MessageBox::setNextAnswer(MessageBox::NoButton);
        config()->remove(Config::GUI_RemoteSyncState);
        config()->sync();
        if (oldSystemSock.isNull()) {
            qunsetenv("SSH_AUTH_SOCK");
        } else {
            qputenv("SSH_AUTH_SOCK", oldSystemSock);
        }
#if defined(KPXC_FEATURE_SSHAGENT)
        sshAgent()->setAuthSockOverride(oldAgentOverride);
        sshAgent()->setEnabled(oldAgentEnabled);
#endif
    });
    MessageBox::setNextAnswer(MessageBox::NoButton);
    config()->remove(Config::GUI_RemoteSyncState);

    const QString systemSock = m_dir.filePath(QStringLiteral("system-ssh-agent.sock"));
    const QString overrideSock = m_dir.filePath(QStringLiteral("override-ssh-agent.sock"));
    qputenv("SSH_AUTH_SOCK", systemSock.toUtf8());

    // 1. Direct RemoteHandler check with external system SSH_AUTH_SOCK (built-in SSH agent off)
#if defined(KPXC_FEATURE_SSHAGENT)
    sshAgent()->setEnabled(false);
#endif
    {
        RemoteParams probe;
        probe.downloadCommand = QStringLiteral("printenv SSH_AUTH_SOCK");
        probe.downloadTimeoutMsec = 5000;

        RemoteHandler defaultHandler;
        const auto stripped = defaultHandler.download(&probe);
        QVERIFY(stripped.stdOutput.trimmed().isEmpty());

        RemoteHandler optInHandler;
        optInHandler.setForwardSshAgent(true);
        const auto forwarded = optInHandler.download(&probe);
        QCOMPARE(forwarded.stdOutput.trimmed(), systemSock);
    }

    // 2. Direct RemoteHandler check with built-in SSH agent enabled
    QString activeExpectedSock = systemSock;
#if defined(KPXC_FEATURE_SSHAGENT)
    QString sockArg = overrideSock;
    sshAgent()->setAuthSockOverride(sockArg);
    sshAgent()->setEnabled(true);
    activeExpectedSock = overrideSock;
    {
        RemoteParams probe;
        probe.downloadCommand = QStringLiteral("printenv SSH_AUTH_SOCK");
        probe.downloadTimeoutMsec = 5000;

        RemoteHandler defaultHandler;
        const auto stripped = defaultHandler.download(&probe);
        QVERIFY(stripped.stdOutput.trimmed().isEmpty());

        RemoteHandler optInHandler;
        optInHandler.setForwardSshAgent(true);
        const auto forwarded = optInHandler.download(&probe);
        QCOMPARE(forwarded.stdOutput.trimmed(), overrideSock);
    }
#endif

    // 3. End-to-end ClassicBridge::syncWithRemote() with real approval QMessageBox checkbox
    const auto serverPath = createDisposableVault(QStringLiteral("ssh-optin-server.kdbx"));
    const auto localPath = m_dir.filePath(QStringLiteral("ssh-optin-local.kdbx"));
    const auto envLogPath = m_dir.filePath(QStringLiteral("ssh-optin-env.log"));
    const auto dlScriptPath = m_dir.filePath(QStringLiteral("ssh-optin-dl.sh"));
    const auto ulScriptPath = m_dir.filePath(QStringLiteral("ssh-optin-ul.sh"));

    auto writeScript = [](const QString& scriptPath, const QString& body) {
        QFile f(scriptPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return false;
        }
        f.write(body.toUtf8());
        f.close();
        return f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    };
    QVERIFY(
        writeScript(dlScriptPath,
                    QStringLiteral("#!/bin/sh\nprintf 'dl:%s\\n' \"${SSH_AUTH_SOCK:-NONE}\" >> '%1'\ncp '%2' \"$1\"\n")
                        .arg(envLogPath, serverPath)));
    QVERIFY(
        writeScript(ulScriptPath,
                    QStringLiteral("#!/bin/sh\nprintf 'ul:%s\\n' \"${SSH_AUTH_SOCK:-NONE}\" >> '%1'\ncp \"$1\" '%2'\n")
                        .arg(envLogPath, serverPath)));

    auto db = createSyncDatabase(localPath, QStringLiteral("Local Only"));
    QVERIFY(db);
    auto setTargetCommands = [&](const QString& dlCmd, const QString& ulCmd, const QString& dlInput = {}) {
        RemoteSettings remoteSettings(db);
        remoteSettings.removeRemoteParams(QStringLiteral("AgentSync"));
        auto* params = new RemoteParams;
        params->name = QStringLiteral("AgentSync");
        params->downloadCommand = dlCmd;
        params->downloadInput = dlInput;
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = ulCmd;
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        qDeleteAll(remoteSettings.getAllRemoteParams());
        QVERIFY(db->save());
    };
    auto readLogLines = [&]() {
        QFile f(envLogPath);
        if (!f.open(QIODevice::ReadOnly)) {
            return QStringList{};
        }
        const QString text = QString::fromUtf8(f.readAll()).trimmed();
        return text.isEmpty() ? QStringList{} : text.split(QLatin1Char('\n'));
    };
    auto answerApprovalPrompt = [&](bool checkSshAgent) {
        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, [timer, checkSshAgent] {
            auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (!box) {
                return;
            }
            timer->stop();
            timer->deleteLater();
            auto* cb = box->checkBox();
            QVERIFY(cb);
            QVERIFY(!cb->isChecked()); // Always off by default
            if (checkSshAgent) {
                cb->setChecked(true);
            }
            for (auto* btn : box->buttons()) {
                if (box->buttonRole(btn) == QMessageBox::YesRole) {
                    btn->click();
                    return;
                }
            }
            QFAIL("Yes button not found in approval dialog");
        });
        timer->start(0);
    };

    setTargetCommands(QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(dlScriptPath),
                      QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(ulScriptPath));

    // 3a. Approving without ticking checkbox keeps SSH_AUTH_SOCK stripped for both download and upload
    QFile::remove(envLogPath);
    answerApprovalPrompt(false);
    const auto firstSync = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("AgentSync"), [&](QString*) { return db->save(); });
    QVERIFY2(firstSync.success, qPrintable(firstSync.errorMessage));
    const QStringList firstLines = readLogLines();
    QVERIFY(firstLines.contains(QStringLiteral("dl:NONE")));
    QVERIFY(firstLines.contains(QStringLiteral("ul:NONE")));

    // 3b. Updating the command requires re-approval; ticking checkbox opts in for both download and upload
    QVERIFY(addEntryToFile(localPath, QStringLiteral("Second Local Entry")));
    QVERIFY(db->open(localPath, db->key()));
    setTargetCommands(QStringLiteral("\"%1\" {TEMP_DATABASE} v2").arg(dlScriptPath),
                      QStringLiteral("\"%1\" {TEMP_DATABASE} v2").arg(ulScriptPath));
    QFile::remove(envLogPath);
    answerApprovalPrompt(true);
    const auto optInSync = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("AgentSync"), [&](QString*) { return db->save(); });
    QVERIFY2(optInSync.success, qPrintable(optInSync.errorMessage));
    const QStringList optInLines = readLogLines();
    QVERIFY2(optInLines.contains(QStringLiteral("dl:%1").arg(activeExpectedSock)),
             qPrintable(optInLines.join(QLatin1Char(','))));
    QVERIFY2(optInLines.contains(QStringLiteral("ul:%1").arg(activeExpectedSock)),
             qPrintable(optInLines.join(QLatin1Char(','))));

    // 3c. Automatic sync on the opted-in target forwards SSH_AUTH_SOCK without prompting
    QFile::remove(envLogPath);
    ClassicBridge::AutomaticSync autoOpts;
    const auto autoSync = ClassicBridge::syncWithRemote(
        m_window.get(), db, QStringLiteral("AgentSync"), [&](QString*) { return db->save(); }, {}, {}, autoOpts);
    QVERIFY2(autoSync.success, qPrintable(autoSync.errorMessage));
    QVERIFY(readLogLines().contains(QStringLiteral("dl:%1").arg(activeExpectedSock)));

    // 3d. Tampering with downloadInput invalidates BOTH command approval and SSH agent approval
    setTargetCommands(QStringLiteral("\"%1\" {TEMP_DATABASE} v2").arg(dlScriptPath),
                      QStringLiteral("\"%1\" {TEMP_DATABASE} v2").arg(ulScriptPath),
                      QStringLiteral("tampered-input"));
    {
        RemoteSettings remoteSettings(db);
        const auto* tampered = remoteSettings.getRemoteParams(QStringLiteral("AgentSync"));
        QVERIFY(tampered);
        const auto rec = RemoteSyncState::loadForDatabase(db->filePath());
        QVERIFY(!RemoteSyncState::isCommandApproved(rec, *tampered, db));
        QVERIFY(!RemoteSyncState::isSshAgentAllowed(rec, *tampered, db));
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    // 4. DatabaseSettingsWidgetRemote UI: opt in, test live checkbox, persist, reload, and revoke
    {
        DatabaseSettingsWidgetRemote page;
        page.loadSettings(db);
        auto* sshCheck = page.findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
        QVERIFY(sshCheck);
        QVERIFY(!sshCheck->isChecked());
        sshCheck->click();
        QVERIFY(sshCheck->isChecked());
        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        QVERIFY(page.saveSettings());
    }
    {
        DatabaseSettingsWidgetRemote page;
        page.loadSettings(db);
        auto* sshCheck = page.findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
        QVERIFY(sshCheck);
        QVERIFY(sshCheck->isChecked());

        // Test with checkbox checked forwards SSH_AUTH_SOCK
        QFile::remove(envLogPath);
        page.findChild<QPushButton*>(QStringLiteral("testDownloadCommandButton"))->click();
        QVERIFY(readLogLines().contains(QStringLiteral("dl:%1").arg(activeExpectedSock)));

        // Unchecking and clicking Test strips SSH_AUTH_SOCK immediately; saving revokes persisted opt-in
        sshCheck->click();
        QVERIFY(!sshCheck->isChecked());
        QFile::remove(envLogPath);
        page.findChild<QPushButton*>(QStringLiteral("testDownloadCommandButton"))->click();
        QVERIFY(readLogLines().contains(QStringLiteral("dl:NONE")));

        page.findChild<QPushButton*>(QStringLiteral("saveSettingsButton"))->click();
        QVERIFY(page.saveSettings());
    }
    {
        RemoteSettings remoteSettings(db);
        const auto* current = remoteSettings.getRemoteParams(QStringLiteral("AgentSync"));
        QVERIFY(current);
        QVERIFY(!RemoteSyncState::isSshAgentAllowed(db, *current));
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    // 5. ModernWindow Sync button end-to-end: approving with SSH agent opt-in MUST survive ModernWindow::recordSync()
    //    so the second sync runs without re-prompting and still forwards SSH_AUTH_SOCK.
    config()->remove(Config::GUI_RemoteSyncState);
    config()->sync();
    setTargetCommands(QStringLiteral("\"%1\" {TEMP_DATABASE} mw").arg(dlScriptPath),
                      QStringLiteral("\"%1\" {TEMP_DATABASE} mw").arg(ulScriptPath));
    m_window->openDatabase(localPath, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    auto* syncButton = m_window->findChild<QPushButton*>(QStringLiteral("syncButton"));
    QVERIFY(syncButton);
    QTRY_VERIFY(syncButton->isEnabled());

    QFile::remove(envLogPath);
    answerApprovalPrompt(true);
    triggerSyncPopoverAction(m_window.get());
    QTRY_COMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    QVERIFY(readLogLines().contains(QStringLiteral("dl:%1").arg(activeExpectedSock)));
    {
        const auto persisted = RemoteSyncState::loadForDatabase(localPath);
        QVERIFY2(!persisted.approvedCommands.value(QStringLiteral("AgentSync")).isEmpty(),
                 "ModernWindow::recordSync() must not wipe approvedCommands");
        QVERIFY2(!persisted.sshAgentApprovals.value(QStringLiteral("AgentSync")).isEmpty(),
                 "ModernWindow::recordSync() must not wipe sshAgentApprovals");
    }

    // Second sync: if it prompted again, setNextAnswer(Cancel) would cancel/fail the sync
    QFile::remove(envLogPath);
    MessageBox::setNextAnswer(MessageBox::Cancel);
    triggerSyncPopoverAction(m_window.get());
    QTRY_VERIFY(readLogLines().contains(QStringLiteral("dl:%1").arg(activeExpectedSock)));
    QCOMPARE(syncButton->property("syncState").toString(), QStringLiteral("synced"));
    MessageBox::setNextAnswer(MessageBox::NoButton);
    m_window->lock();
#else
    QSKIP("SSH agent forwarding opt-in test is Unix-only");
#endif
}

void TestModernGui::testRemoteImportWizardSshAgentOptIn()
{
#if !defined(Q_OS_WIN)
#if defined(KPXC_FEATURE_SSHAGENT)
    const bool oldAgentEnabled = sshAgent()->isEnabled();
    QString oldAgentOverride = sshAgent()->authSockOverride();
#endif
    const QByteArray oldSystemSock = qgetenv("SSH_AUTH_SOCK");
    const auto cleanup = qScopeGuard([&] {
        if (oldSystemSock.isNull()) {
            qunsetenv("SSH_AUTH_SOCK");
        } else {
            qputenv("SSH_AUTH_SOCK", oldSystemSock);
        }
#if defined(KPXC_FEATURE_SSHAGENT)
        sshAgent()->setAuthSockOverride(oldAgentOverride);
        sshAgent()->setEnabled(oldAgentEnabled);
#endif
    });

    const QString systemSock = m_dir.filePath(QStringLiteral("import-system-ssh-agent.sock"));
    const QString overrideSock = m_dir.filePath(QStringLiteral("import-override-ssh-agent.sock"));
    qputenv("SSH_AUTH_SOCK", systemSock.toUtf8());
#if defined(KPXC_FEATURE_SSHAGENT)
    sshAgent()->setEnabled(false);
#endif

    const auto remotePath = m_dir.filePath(QStringLiteral("wizard-remote-source.kdbx"));
    auto sourceDb = createSyncDatabase(remotePath, QStringLiteral("Remote Imported Entry"));
    QVERIFY(sourceDb);
    QVERIFY(sourceDb->save());

    const auto envLogPath = m_dir.filePath(QStringLiteral("wizard-ssh-env.log"));
    const auto scriptPath = m_dir.filePath(QStringLiteral("wizard-remote-dl.sh"));
    {
        QFile f(scriptPath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        const QString body = QStringLiteral("#!/bin/sh\n"
                                            "printf '%s\\n' \"${SSH_AUTH_SOCK:-NONE}\" > '%1'\n"
                                            "if [ -z \"${SSH_AUTH_SOCK:-}\" ]; then\n"
                                            "  echo 'Permission denied (publickey) <tag>' >&2\n"
                                            "  exit 1\n"
                                            "fi\n"
                                            "cp '%2' \"$1\"\n")
                                 .arg(envLogPath, remotePath);
        f.write(body.toUtf8());
        f.close();
        QVERIFY(f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
    }
    auto readLoggedSock = [&]() {
        QFile f(envLogPath);
        if (!f.open(QIODevice::ReadOnly)) {
            return QString();
        }
        return QString::fromUtf8(f.readAll()).trimmed();
    };

    ImportWizard wizard;
    wizard.show();
    QVERIFY(QTest::qWaitForWindowExposed(&wizard));

    auto* importTypeList = wizard.currentPage()->findChild<QListWidget*>(QStringLiteral("importTypeList"));
    QVERIFY(importTypeList);
    for (int i = 0; i < importTypeList->count(); ++i) {
        auto* item = importTypeList->item(i);
        if (item->data(Qt::UserRole) == ImportWizard::IMPORT_REMOTE) {
            importTypeList->setCurrentItem(item);
            break;
        }
    }

    auto* allowSshCheck = wizard.currentPage()->findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
    QVERIFY(allowSshCheck);
    QVERIFY(allowSshCheck->isVisible());
    QVERIFY(!allowSshCheck->isChecked()); // Off by default

    auto* downloadCmdEdit = wizard.currentPage()->findChild<QLineEdit*>(QStringLiteral("downloadCommand"));
    auto* passwordEdit = wizard.currentPage()->findChild<QLineEdit*>(QStringLiteral("passwordEdit"));
    QVERIFY(downloadCmdEdit && passwordEdit);
    downloadCmdEdit->setText(QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(scriptPath));
    passwordEdit->setText(QStringLiteral("disposable"));

    // 1. Default unchecked: SSH_AUTH_SOCK is stripped, real download error stays visible and HTML-escaped, Finish fails
    QFile::remove(envLogPath);
    wizard.next();
    QCOMPARE(readLoggedSock(), QStringLiteral("NONE"));
    auto* msgWidget = wizard.currentPage()->findChild<MessageWidget*>(QStringLiteral("messageWidget"));
    QVERIFY(msgWidget);
    QVERIFY(msgWidget->isVisible());
    QVERIFY2(msgWidget->text().contains(QStringLiteral("Permission denied (publickey)")),
             qPrintable(msgWidget->text()));
    QVERIFY2(msgWidget->text().contains(QStringLiteral("&lt;tag&gt;")), qPrintable(msgWidget->text()));
    QVERIFY(!msgWidget->text().contains(QStringLiteral("Password or key file may be incorrect")));
    QVERIFY(!wizard.validateCurrentPage());
    QVERIFY(!wizard.database());

    // 2. Opt in (external system SSH_AUTH_SOCK, built-in agent off, NEW_DATABASE): succeeds and cleans up temp download
    wizard.back();
    allowSshCheck = wizard.currentPage()->findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
    QVERIFY(allowSshCheck && !allowSshCheck->isChecked());
    allowSshCheck->click();
    QVERIFY(allowSshCheck->isChecked());

    QFile::remove(envLogPath);
    wizard.next();
    QCOMPARE(readLoggedSock(), systemSock);
    QVERIFY(!wizard.currentPage()->findChildren<QTableWidget*>().isEmpty());
    QVERIFY(wizard.validateCurrentPage());
    QVERIFY(wizard.database());
    QVERIFY(wizard.database()->rootGroup()->findEntryByPath(QStringLiteral("/Remote Imported Entry")));
    QVERIFY(!QFile::exists(wizard.database()->filePath()));

    // 3. Opt in with built-in SSH agent enabled and TEMPORARY_DATABASE retains temp file on success
    wizard.back();
    auto* tempDbRadio = wizard.currentPage()->findChild<QRadioButton*>(QStringLiteral("temporaryDatabaseRadio"));
    QVERIFY(tempDbRadio);
    tempDbRadio->click();
    QVERIFY(tempDbRadio->isChecked());
#if defined(KPXC_FEATURE_SSHAGENT)
    QString sockArg = overrideSock;
    sshAgent()->setAuthSockOverride(sockArg);
    sshAgent()->setEnabled(true);
#endif
    allowSshCheck = wizard.currentPage()->findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
    QVERIFY(allowSshCheck && allowSshCheck->isChecked());
    QFile::remove(envLogPath);
    wizard.next();
#if defined(KPXC_FEATURE_SSHAGENT)
    QCOMPARE(readLoggedSock(), overrideSock);
#else
    QCOMPARE(readLoggedSock(), systemSock);
#endif
    QVERIFY(wizard.validateCurrentPage());
    QVERIFY(wizard.database());
    QVERIFY(wizard.database()->rootGroup()->findEntryByPath(QStringLiteral("/Remote Imported Entry")));
    const QString retainedTempPath = wizard.database()->filePath();
    QVERIFY(QFile::exists(retainedTempPath));
    RemoteHandler::removeDownload(retainedTempPath);

    // 3b. TEMPORARY_DATABASE with wrong password fails and still removes the downloaded temp file
    wizard.back();
    passwordEdit = wizard.currentPage()->findChild<QLineEdit*>(QStringLiteral("passwordEdit"));
    QVERIFY(passwordEdit);
    passwordEdit->setText(QStringLiteral("wrong-password"));
    const auto tempPathLog = m_dir.filePath(QStringLiteral("wizard-temp-path.log"));
    {
        QFile f(scriptPath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        const QString body =
            QStringLiteral("#!/bin/sh\nprintf '%s\\n' \"$1\" > '%1'\ncp '%2' \"$1\"\n").arg(tempPathLog, remotePath);
        f.write(body.toUtf8());
        f.close();
        QVERIFY(f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
    }
    wizard.next();
    QVERIFY(!wizard.validateCurrentPage());
    msgWidget = wizard.currentPage()->findChild<MessageWidget*>(QStringLiteral("messageWidget"));
    QVERIFY(msgWidget && msgWidget->isVisible());
    QVERIFY(msgWidget->text().contains(QStringLiteral("Password or key file may be incorrect")));
    QVERIFY(wizard.currentPage()->findChildren<QTableWidget*>().isEmpty());
    {
        QFile f(tempPathLog);
        QVERIFY(f.open(QIODevice::ReadOnly));
        const QString failedTempPath = QString::fromUtf8(f.readAll()).trimmed();
        QVERIFY(!failedTempPath.isEmpty());
        QVERIFY(!QFile::exists(failedTempPath));
    }

    // 4. Switching away from Remote Database hides and resets the SSH agent checkbox
    wizard.back();
    importTypeList = wizard.currentPage()->findChild<QListWidget*>(QStringLiteral("importTypeList"));
    QVERIFY(importTypeList);
    importTypeList->setCurrentRow(0); // CSV
    allowSshCheck = wizard.currentPage()->findChild<QCheckBox*>(QStringLiteral("allowSshAgentCheckBox"));
    QVERIFY(allowSshCheck);
    QVERIFY(!allowSshCheck->isVisible());
    QVERIFY(!allowSshCheck->isChecked());
#else
    QSKIP("SSH agent forwarding opt-in test is Unix-only");
#endif
}

void TestModernGui::testCompactEntryEditorLayoutNoOverflow()
{
    const auto oldTheme = config()->get(Config::GUI_ApplicationTheme);
    const auto restoreTheme = qScopeGuard([&] {
        config()->set(Config::GUI_ApplicationTheme, oldTheme);
        kpxcApp->applyTheme();
    });

    const auto dbPath = m_dir.filePath(QStringLiteral("compact-editor-layout.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        auto db = QSharedPointer<Database>::create();
        QVERIFY(db->setKey(key));
        db->rootGroup()->setName(QStringLiteral("Root Vault"));

        auto* g1 = new Group();
        g1->setUuid(QUuid::createUuid());
        g1->setName(QStringLiteral("Work"));
        g1->setParent(db->rootGroup());

        auto* g2 = new Group();
        g2->setUuid(QUuid::createUuid());
        g2->setName(QStringLiteral("Production Infrastructure Services"));
        g2->setParent(g1);

        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Compact Layout Entry"));
        entry->setUsername(QStringLiteral("operator@example.com"));
        entry->setPassword(QStringLiteral("v9!K2#mQ7@pL4$xR8zT1wB5^yH3&cJ6*"));
        entry->setUrl(QStringLiteral("https://console.example.com/admin/dashboard"));
        entry->setNotes(QStringLiteral("Notes for compact viewport layout regression test."));
        entry->setTags(QStringLiteral("work, dev, infra, 2fa"));
        entry->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
        entry->attributes()->set(QStringLiteral("Recovery PIN"), QStringLiteral("482910"), true);
        entry->attributes()->set(QStringLiteral("Region"), QStringLiteral("eu-west-1"), false);
        entry->attributes()->set(QStringLiteral("KP2A_URL_1"), QStringLiteral("https://auth.example.com/login"));
        entry->attributes()->set(QStringLiteral("AndroidApp1"), QStringLiteral("androidapp://com.example.console"));
        entry->attachments()->set(QStringLiteral("very_long_unbroken_recovery_certificate_filename_without_spaces.pem"),
                                  QByteArrayLiteral("demo-cert"));
        entry->setGroup(g2);

        QString saveError;
        QVERIFY2(db->saveAs(dbPath, Database::Atomic, {}, &saveError), qPrintable(saveError));
    }

    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);

    for (const QString& theme : {QStringLiteral("light"), QStringLiteral("dark")}) {
        config()->set(Config::GUI_ApplicationTheme, theme);
        kpxcApp->applyTheme();

        m_window->resize(1180, 740);
        m_window->show();
        QVERIFY(QTest::qWaitForWindowExposed(m_window.get()));
        m_window->openDatabase(dbPath, QStringLiteral("disposable"));
        QTRY_COMPARE(pages->currentIndex(), 1);

        auto* entries = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
        QVERIFY(entries);
        QTRY_VERIFY(entries->count() >= 1);
        entries->setCurrentRow(0);
        QApplication::processEvents();

        auto* editBtn = m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"));
        QVERIFY(editBtn);
        editBtn->click();

        EntryEditorWidget* editor = nullptr;
        QTRY_VERIFY((editor = m_window->findChild<EntryEditorWidget*>()) != nullptr);
        auto* detailScroll = editor->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
        QVERIFY(detailScroll && detailScroll->widget() && detailScroll->viewport());

        const auto assertNoOverflow = [&](const QString& stage) {
            QApplication::processEvents();
            QTest::qWait(40);
            QApplication::processEvents();

            const int contentW = detailScroll->widget()->width();
            const int viewportW = detailScroll->viewport()->width();
            QVERIFY2(viewportW > 0, qPrintable(QStringLiteral("[%1/%2] invalid viewport width").arg(theme, stage)));
            QVERIFY2(contentW <= viewportW + 2,
                     qPrintable(QStringLiteral("[%1/%2] detailScroll overflow: content=%3px > viewport=%4px")
                                    .arg(theme, stage)
                                    .arg(contentW)
                                    .arg(viewportW)));
            if (auto* hbar = detailScroll->horizontalScrollBar()) {
                QVERIFY2(!hbar->isVisible(),
                         qPrintable(QStringLiteral("[%1/%2] unexpected horizontal scrollbar").arg(theme, stage)));
            }

            const auto checkControls = [&](const auto& widgets) {
                for (auto* w : widgets) {
                    if (!w || !w->isVisible()) {
                        continue;
                    }
                    if (qobject_cast<QLineEdit*>(w->parentWidget()) || qobject_cast<QScrollBar*>(w->parentWidget())) {
                        continue;
                    }
                    const QString name =
                        w->objectName().isEmpty() ? QString::fromLatin1(w->metaObject()->className()) : w->objectName();
                    QVERIFY2(w->width() >= 10 && w->height() >= 10,
                             qPrintable(QStringLiteral("[%1/%2] crushed control '%3' (%4x%5)")
                                            .arg(theme, stage, name)
                                            .arg(w->width())
                                            .arg(w->height())));
                    const QWidget* clipHost = editor;
                    for (const QWidget* p = w->parentWidget(); p && p != editor; p = p->parentWidget()) {
                        if (const auto* area = qobject_cast<const QAbstractScrollArea*>(p); area && area->viewport()) {
                            clipHost = area->viewport();
                            break;
                        }
                    }
                    const QPoint pos = w->mapTo(clipHost, QPoint(0, 0));
                    const int rightEdge = pos.x() + w->width();
                    QVERIFY2(pos.x() >= -2 && rightEdge <= clipHost->width() + 2,
                             qPrintable(QStringLiteral("[%1/%2] control '%3' clipped (x=%4..%5, host=%6)")
                                            .arg(theme, stage, name)
                                            .arg(pos.x())
                                            .arg(rightEdge)
                                            .arg(clipHost->width())));
                }
            };
            checkControls(editor->findChildren<QPushButton*>());
            checkControls(editor->findChildren<QLineEdit*>());
            checkControls(editor->findChildren<QComboBox*>());
            checkControls(editor->findChildren<QDateTimeEdit*>());
            checkControls(editor->findChildren<QSpinBox*>());
        };

        auto* expiryDate = editor->findChild<QDateTimeEdit*>(QStringLiteral("editorExpiryDateTime"));
        auto* preset30 = editor->findChild<QPushButton*>(QStringLiteral("editorExpiryPreset30d"));
        auto* preset1y = editor->findChild<QPushButton*>(QStringLiteral("editorExpiryPreset1y"));
        auto* genToggle = editor->findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"));
        auto* autoTypeToggle = editor->findChild<QPushButton*>(QStringLiteral("editorAutoTypeAssocToggle"));
        auto* replaceTotp = editor->findChild<QCheckBox*>(QStringLiteral("editorReplaceTotp"));
        auto* totpType = editor->findChild<QComboBox*>(QStringLiteral("editorTotpType"));
        QVERIFY(expiryDate && preset30 && preset1y && genToggle && autoTypeToggle && replaceTotp && totpType);

        // 1. Standard 1180x740: zero overflow and Expiration stays cleanly on one row
        assertNoOverflow(QStringLiteral("1180x740-closed"));
        {
            const QPoint datePos = expiryDate->mapTo(detailScroll->widget(), QPoint(0, 0));
            const QPoint p30Pos = preset30->mapTo(detailScroll->widget(), QPoint(0, 0));
            QVERIFY2(
                std::abs(datePos.y() - p30Pos.y()) <= 8,
                qPrintable(QStringLiteral("[%1] Expiration should sit on one row at 1180x740 (date y=%2, +30d y=%3)")
                               .arg(theme)
                               .arg(datePos.y())
                               .arg(p30Pos.y())));
        }

        // 2. Compact 960x640 without generator: zero overflow and Expiration presets wrap cleanly without overlap
        m_window->resize(960, 640);
        assertNoOverflow(QStringLiteral("960x640-closed"));
        {
            const QRect dateRect(expiryDate->mapTo(detailScroll->widget(), QPoint(0, 0)), expiryDate->size());
            const QRect p30Rect(preset30->mapTo(detailScroll->widget(), QPoint(0, 0)), preset30->size());
            const QRect p1yRect(preset1y->mapTo(detailScroll->widget(), QPoint(0, 0)), preset1y->size());
            QVERIFY2(!dateRect.intersects(p30Rect) && !dateRect.intersects(p1yRect),
                     qPrintable(QStringLiteral("[%1] Expiration controls overlap at 960x640").arg(theme)));
            const bool fitsOnSameRow = p30Rect.left() >= dateRect.right() && std::abs(p30Rect.y() - dateRect.y()) <= 8;
            const bool wrapsBelow = p30Rect.top() >= dateRect.bottom();
            QVERIFY2(
                fitsOnSameRow || wrapsBelow,
                qPrintable(QStringLiteral(
                               "[%1] Expiration presets should either fit cleanly beside date or wrap below at 960x640")
                               .arg(theme)));
        }

        // 3. Compact 960x640 with inline password generator open (Password mode)
        genToggle->click();
        assertNoOverflow(QStringLiteral("960x640-generator-password"));
        {
            auto* genPanel = editor->findChild<PasswordGeneratorPanel*>(QStringLiteral("editorPasswordGenerator"));
            QVERIFY(genPanel && genPanel->isVisible());
            auto* regenBtn = genPanel->findChild<QPushButton*>(QStringLiteral("generatorRegenerate"));
            auto* useBtn = genPanel->findChild<QPushButton*>(QStringLiteral("generatorUsePassword"));
            QVERIFY(regenBtn && regenBtn->isVisible());
            QVERIFY(useBtn && useBtn->isVisible());
            // Ensure Password mode does not inflate vertically to match hidden Passphrase page height
            auto* excludeCheck = genPanel->findChild<QCheckBox*>(QStringLiteral("generatorExcludeLookAlike"));
            auto* symbolsCheck = genPanel->findChild<QCheckBox*>(QStringLiteral("generatorSymbols"));
            QVERIFY(excludeCheck && symbolsCheck);
            const int gap = excludeCheck->mapTo(genPanel, QPoint(0, 0)).y()
                            - (symbolsCheck->mapTo(genPanel, QPoint(0, 0)).y() + symbolsCheck->height());
            QVERIFY2(
                gap >= 0 && gap <= 24,
                qPrintable(QStringLiteral("[%1] Unexpected vertical gap (%2px) in Password mode").arg(theme).arg(gap)));
            const int actionGap = regenBtn->mapTo(genPanel, QPoint(0, 0)).y()
                                  - (excludeCheck->mapTo(genPanel, QPoint(0, 0)).y() + excludeCheck->height());
            QVERIFY2(actionGap >= 0 && actionGap <= 32,
                     qPrintable(QStringLiteral("[%1] Unexpected blank space (%2px) above inline generator actions")
                                    .arg(theme)
                                    .arg(actionGap)));
        }

        // 4. Compact 960x640 with inline generator switched to Passphrase mode
        auto* passphraseRadio = editor->findChild<QRadioButton*>(QStringLiteral("generatorPassphraseMode"));
        QVERIFY(passphraseRadio);
        passphraseRadio->click();
        assertNoOverflow(QStringLiteral("960x640-generator-passphrase"));

        // 5. Compact 960x640 with Auto-Type Window Associations, custom TOTP, and SSH Agent expanded
        autoTypeToggle->click();
        replaceTotp->click();
        totpType->setCurrentIndex(2);
#ifdef KPXC_FEATURE_SSHAGENT
        auto* sshToggle = editor->findChild<QPushButton*>(QStringLiteral("editorSshToggle"));
        QVERIFY(sshToggle);
        sshToggle->click();
#endif
        assertNoOverflow(QStringLiteral("960x640-expanded-sections"));

        // 6. Narrower splitter drag (~360px detail pane)
        auto* splitter = m_window->findChild<QSplitter*>();
        QVERIFY(splitter);
        const auto origSizes = splitter->sizes();
        QVERIFY(origSizes.size() >= 3);
        const int total = origSizes.at(0) + origSizes.at(1) + origSizes.at(2);
        const int detailW = std::min(360, std::max(320, total - 500));
        const int navW = std::max(180, (total - detailW) / 2);
        const int listW = total - detailW - navW;
        splitter->setSizes({navW, listW, detailW});
        assertNoOverflow(QStringLiteral("960x640-narrow-splitter"));
        splitter->setSizes(origSizes);

        // 7. Return to 1180x740 with expanded sections still open and verify SSH attachment combo expands cleanly
        m_window->resize(1180, 740);
        assertNoOverflow(QStringLiteral("1180x740-expanded"));
#ifdef KPXC_FEATURE_SSHAGENT
        auto* sshAttCombo = editor->findChild<QComboBox*>(QStringLiteral("editorSshAttachmentCombo"));
        QVERIFY(sshAttCombo && sshAttCombo->isVisible());
        QVERIFY2(sshAttCombo->width() >= 220,
                 qPrintable(QStringLiteral("[%1] SSH attachment combo should expand on 1180x740 (width=%2)")
                                .arg(theme)
                                .arg(sshAttCombo->width())));
#endif

        // Cancel cleanly and lock before testing next theme
        auto* cancelBtn = editor->findChild<QPushButton*>(QStringLiteral("editorCancel"));
        QVERIFY(cancelBtn);
        handleNextMessageBox([](QMessageBox* box) {
            if (auto* discard = box->button(QMessageBox::Discard)) {
                discard->click();
            } else {
                box->accept();
            }
        });
        cancelBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
        lockWindow();
    }
}

void TestModernGui::testQuickUnlockHardwareKeySync()
{
    class MockChallengeResponseKey final : public ChallengeResponseKey
    {
    public:
        MockChallengeResponseKey(YubiKeySlot slot, QByteArray secret)
            : ChallengeResponseKey(slot)
            , m_secret(std::move(secret))
        {
        }

        QByteArray rawKey() const override
        {
            return m_response;
        }

        bool challenge(const QByteArray& challenge) override
        {
            setError({});
            m_response = QCryptographicHash::hash(challenge + m_secret, QCryptographicHash::Sha256);
            return true;
        }

    private:
        QByteArray m_secret;
        QByteArray m_response;
    };

    const bool oldRemember = config()->get(Config::RememberLastKeyFiles).toBool();
    const QVariant oldLastCr = config()->get(Config::LastChallengeResponse);
    const auto cleanup = qScopeGuard([this, oldRemember, oldLastCr] {
        m_window->closeQuickUnlockDialog();
        config()->set(Config::RememberLastKeyFiles, oldRemember);
        config()->set(Config::LastChallengeResponse, oldLastCr);
        config()->sync();
    });
    config()->set(Config::RememberLastKeyFiles, true);
    config()->set(Config::LastChallengeResponse, QVariantHash{});

    const YubiKeySlot slotA{111111u, 2};
    const YubiKeySlot slotB{222222u, 2};
    YubiKey::KeyMap keys;
    keys.insert(slotA, QStringLiteral("YubiKey #111111 (Slot 2)"));
    keys.insert(slotB, QStringLiteral("YubiKey #222222 (Slot 2)"));

    const auto pwOnlyPath = createDisposableVault(QStringLiteral("hwkey-sync-pwonly.kdbx"));
    QVERIFY(!pwOnlyPath.isEmpty());

    const auto crKeyB = QSharedPointer<MockChallengeResponseKey>::create(slotB, QByteArrayLiteral("yubi-secret-B"));
    const auto crDbPath = m_dir.filePath(QStringLiteral("hwkey-sync-yubi.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        key->addChallengeResponseKey(crKeyB);
        Database db;
        QVERIFY(db.setKey(key));
        auto* entry = new Entry();
        entry->setTitle(QStringLiteral("Hardware Key Entry"));
        entry->setGroup(db.rootGroup());
        QString err;
        QVERIFY2(db.saveAs(crDbPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    auto* pages = m_window->findChild<QStackedWidget*>();
    auto* mainHwCheck = m_window->findChild<QCheckBox*>(QStringLiteral("unlockUseHardwareKey"));
    auto* mainHwCombo = m_window->findChild<QComboBox*>(QStringLiteral("unlockHardwareKeyCombo"));
    QVERIFY(pages && mainHwCheck && mainHwCombo);

    auto waitForPollIdle = [this] {
        QApplication::processEvents();
        QTRY_VERIFY(!m_window->m_pollingHardwareKeys);
    };

    // 1. Hardware key OFF on main unlock screen -> OFF in Quick Unlock, including after key re-detection.
    m_window->openDatabase(pwOnlyPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(mainHwCheck->isEnabled());
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!mainHwCombo->isEnabled());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotA);

    m_window->showQuickUnlockDialog(QStringLiteral("Unlock for Auto-Type"));
    QPointer<QuickUnlockDialog> quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    auto* quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    auto* quickHwCombo = quickDlg->findChild<QComboBox*>(QStringLiteral("quickUnlockHardwareKeyCombo"));
    auto* quickSummary = quickDlg->findChild<QLabel*>(QStringLiteral("quickUnlockAuthSummaryLabel"));
    QVERIFY(quickHwCheck && quickHwCombo && quickSummary);
    QVERIFY(quickHwCheck->isEnabled());
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());
    QVERIFY(!quickSummary->text().contains(QStringLiteral("YubiKey")));

    // Re-detecting hardware keys while Quick Unlock is open must NOT flip it on.
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());

    // Direct configure(..., selectedSlot=slotA, useHardwareKey=false) must explicitly force hardware key OFF.
    quickDlg->configure(pwOnlyPath, QStringLiteral("Reconfigured"), QString(), keys, slotA, false);
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 2. Hardware key ON on main unlock screen -> Quick Unlock uses the same key and honors user override on refresh.
    mainHwCheck->setChecked(true);
    const int mainSlotBIdx = mainHwCombo->findData(QVariant::fromValue(slotB));
    QVERIFY(mainSlotBIdx >= 0);
    mainHwCombo->setCurrentIndex(mainSlotBIdx);
    QVERIFY(mainHwCheck->isChecked());
    QVERIFY(mainHwCombo->isEnabled());

    m_window->showQuickUnlockDialog(QStringLiteral("Unlock for Auto-Type"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    quickHwCombo = quickDlg->findChild<QComboBox*>(QStringLiteral("quickUnlockHardwareKeyCombo"));
    QVERIFY(quickHwCheck && quickHwCombo);
    QVERIFY(quickHwCheck->isChecked());
    QVERIFY(quickHwCombo->isEnabled());
    QCOMPARE(quickHwCombo->currentData().value<YubiKeySlot>(), slotB);

    // Re-detecting hardware keys (including after a transient empty scan) preserves ON + slotB on both screens.
    m_window->applyDetectedHardwareKeys({});
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!quickHwCheck->isChecked());
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(mainHwCheck->isChecked());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotB);
    QVERIFY(quickHwCheck->isChecked());
    QCOMPARE(quickHwCombo->currentData().value<YubiKeySlot>(), slotB);

    // Unchecking inside Quick Unlock stays OFF even after re-detection.
    quickHwCheck->setChecked(false);
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 3. Successful unlock WITH hardware key from Quick Unlock remembers slotB on BOTH screens after lock (no restart).
    m_window->openDatabase(crDbPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!mainHwCheck->isChecked());

    QVERIFY(m_window->unlockWithCredentials(QStringLiteral("disposable"), QString(), crKeyB, /*fromQuickDialog=*/true));
    QTRY_COMPARE(pages->currentIndex(), 1);
    const QString crDbKey = QDir::toNativeSeparators(QFileInfo(crDbPath).absoluteFilePath());
    QCOMPARE(config()->get(Config::LastChallengeResponse).toHash().value(crDbKey).toString(),
             QStringLiteral("222222:2"));

    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(mainHwCheck->isChecked());
    QVERIFY(mainHwCombo->isEnabled());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotB);

    m_window->showQuickUnlockDialog(QStringLiteral("Unlock for Auto-Type"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    quickHwCombo = quickDlg->findChild<QComboBox*>(QStringLiteral("quickUnlockHardwareKeyCombo"));
    QVERIFY(quickHwCheck && quickHwCombo);
    QVERIFY(quickHwCheck->isChecked());
    QVERIFY(quickHwCombo->isEnabled());
    QCOMPARE(quickHwCombo->currentData().value<YubiKeySlot>(), slotB);
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(quickHwCheck->isChecked());
    QCOMPARE(quickHwCombo->currentData().value<YubiKeySlot>(), slotB);
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 4. Stale remembered hardware key turned OFF via main screen unlock -> stays OFF on BOTH screens after lock.
    const QString pwDbKey = QDir::toNativeSeparators(QFileInfo(pwOnlyPath).absoluteFilePath());
    {
        QVariantHash seededCr = config()->get(Config::LastChallengeResponse).toHash();
        seededCr.insert(pwDbKey, QStringLiteral("111111:2"));
        config()->set(Config::LastChallengeResponse, seededCr);
    }
    m_window->openDatabase(pwOnlyPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(mainHwCheck->isChecked());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotA);

    mainHwCheck->setChecked(false);
    QVERIFY(m_window->unlockWithCredentials(QStringLiteral("disposable"), QString(), {}, /*fromQuickDialog=*/false));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(!config()->get(Config::LastChallengeResponse).toHash().contains(pwDbKey));

    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!mainHwCombo->isEnabled());

    m_window->showQuickUnlockDialog(QStringLiteral("Unlock for Auto-Type"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    quickHwCombo = quickDlg->findChild<QComboBox*>(QStringLiteral("quickUnlockHardwareKeyCombo"));
    QVERIFY(quickHwCheck && quickHwCombo);
    QVERIFY(!quickHwCheck->isChecked());
    QVERIFY(!quickHwCombo->isEnabled());
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!quickHwCheck->isChecked());
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 5. Stale remembered hardware key turned OFF via Quick Unlock -> stays OFF on BOTH screens after lock.
    {
        QVariantHash seededCr = config()->get(Config::LastChallengeResponse).toHash();
        seededCr.insert(pwDbKey, QStringLiteral("111111:2"));
        config()->set(Config::LastChallengeResponse, seededCr);
    }
    m_window->openDatabase(pwOnlyPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(mainHwCheck->isChecked());

    QVERIFY(m_window->unlockWithCredentials(QStringLiteral("disposable"), QString(), {}, /*fromQuickDialog=*/true));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(!config()->get(Config::LastChallengeResponse).toHash().contains(pwDbKey));

    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(!mainHwCheck->isChecked());
    m_window->showQuickUnlockDialog(QStringLiteral("Unlock for Auto-Type"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    QVERIFY(quickHwCheck);
    QVERIFY(!quickHwCheck->isChecked());
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!quickHwCheck->isChecked());
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 6. Pending async detection: remembered OFF stays OFF once keys arrive; remembered ON turns ON once keys arrive.
    m_window->applyDetectedHardwareKeys({});
    m_window->showQuickUnlockDialog(QStringLiteral("Pending detection off"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    QVERIFY(quickHwCheck);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(!mainHwCheck->isChecked());
    QVERIFY(!quickHwCheck->isChecked());
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    m_window->openDatabase(crDbPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys({});
    m_window->showQuickUnlockDialog(QStringLiteral("Pending detection on"));
    quickDlg = m_window->m_quickUnlockDialog;
    QVERIFY(quickDlg != nullptr);
    quickHwCheck = quickDlg->findChild<QCheckBox*>(QStringLiteral("quickUnlockUseHardwareKey"));
    quickHwCombo = quickDlg->findChild<QComboBox*>(QStringLiteral("quickUnlockHardwareKeyCombo"));
    QVERIFY(quickHwCheck && quickHwCombo);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(mainHwCheck->isChecked());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotB);
    QVERIFY(quickHwCheck->isChecked());
    QCOMPARE(quickHwCombo->currentData().value<YubiKeySlot>(), slotB);
    m_window->closeQuickUnlockDialog();
    QTRY_VERIFY(!quickDlg);

    // 7. RememberLastKeyFiles == false never writes LastChallengeResponse to config and clears state on close.
    config()->set(Config::RememberLastKeyFiles, false);
    config()->set(Config::LastChallengeResponse, QVariantHash{});
    m_window->openDatabase(crDbPath);
    waitForPollIdle();
    m_window->applyDetectedHardwareKeys(keys);
    QVERIFY(m_window->unlockWithCredentials(QStringLiteral("disposable"), QString(), crKeyB, /*fromQuickDialog=*/true));
    QTRY_COMPARE(pages->currentIndex(), 1);
    QVERIFY(config()->get(Config::LastChallengeResponse).toHash().isEmpty());
    lockWindow();
    QTRY_COMPARE(pages->currentIndex(), 0);
    QVERIFY(mainHwCheck->isChecked());
    QCOMPARE(mainHwCombo->currentData().value<YubiKeySlot>(), slotB);
    m_window->closeCurrentDatabase();
    QVERIFY(!m_window->m_rememberedYubiKeySlot.has_value());
    QVERIFY(!m_window->m_overrideYubiKeySlot.has_value());
}

void TestModernGui::testAutoTypeQuickDialogStackingAndTransientParent()
{
    const bool prevQuitOnLastWindowClosed = QApplication::quitOnLastWindowClosed();
    QApplication::setQuitOnLastWindowClosed(false);
    const auto restoreState = qScopeGuard([this, prevQuitOnLastWindowClosed] {
        AutoTypeQuickDialog::clearRecentState();
        QApplication::setQuitOnLastWindowClosed(prevQuitOnLastWindowClosed);
        if (m_window) {
            m_window->setWindowFlag(Qt::WindowStaysOnTopHint, false);
            m_window->showNormal();
            m_window->show();
        }
    });
    AutoTypeQuickDialog::clearRecentState();

    const auto path = createDisposableVault(QStringLiteral("autotype-stacking.kdbx"));
    QVERIFY(!path.isEmpty());
    m_window->showNormal();
    m_window->show();
    m_window->raise();
    m_window->activateWindow();
    QVERIFY(QTest::qWaitForWindowActive(m_window.get()));
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);
    QTRY_VERIFY(m_window->isVisible() && !m_window->isMinimized() && m_window->windowHandle() != nullptr);

    auto db = GuiFrontendHost::activeHost()->activeDatabase();
    QVERIFY(db && !db->rootGroup()->entriesRecursive().isEmpty());
    Entry* sampleEntry = db->rootGroup()->entriesRecursive().first();
    const QList<QPair<Entry*, QString>> matches{{sampleEntry, QStringLiteral("{USERNAME}{TAB}{PASSWORD}{ENTER}")}};

    // 1. Visible, active main window -> transientParent attached to ModernWindow, search focused,
    //    and activating Auto-Type clears transientParent + hides dialog BEFORE invoking callback.
    {
        bool callbackInvoked = false;
        bool visibleDuringCallback = true;
        QWindow* transientDuringCallback = reinterpret_cast<QWindow*>(0x1);
        QPointer<AutoTypeQuickDialog> dlg;

        QDialog* raw = GuiFrontendHost::activeHost()->createAutoTypeDialog(
            matches,
            {db},
            {},
            QStringLiteral("Example Login — Browser"),
            QString(),
            [&](const QPair<Entry*, QString>& selected, bool) {
                callbackInvoked = (selected.first == sampleEntry);
                visibleDuringCallback = dlg && dlg->isVisible();
                transientDuringCallback =
                    (dlg && dlg->windowHandle()) ? dlg->windowHandle()->transientParent() : nullptr;
            });
        dlg = qobject_cast<AutoTypeQuickDialog*>(raw);
        QVERIFY(dlg != nullptr);
        QVERIFY(dlg->windowFlags().testFlag(Qt::Dialog));
        QVERIFY(dlg->windowFlags().testFlag(Qt::WindowStaysOnTopHint));
        QVERIFY(!dlg->testAttribute(Qt::WA_X11BypassTransientForHint));
        QVERIFY(dlg->windowHandle() != nullptr);
        QCOMPARE(dlg->windowHandle()->transientParent(), m_window->windowHandle());

        dlg->show();
        dlg->raise();
        dlg->activateWindow();
        auto* searchInput = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(searchInput != nullptr);
        QTRY_VERIFY(dlg->isVisible());
        QCOMPARE(dlg->windowHandle()->transientParent(), m_window->windowHandle());
        QTRY_VERIFY(searchInput->hasFocus());

        QTest::keyClick(searchInput, Qt::Key_Return);
        QVERIFY(callbackInvoked);
        QVERIFY(!visibleDuringCallback);
        QCOMPARE(transientDuringCallback, static_cast<QWindow*>(nullptr));
        QTRY_VERIFY(!dlg);
    }

    // 1b. AlwaysOnTop main window -> transientParent attached even when not active;
    //     deferred showEvent timer must not steal focus away from an explicitly focused child control.
    {
        m_window->setWindowFlag(Qt::WindowStaysOnTopHint, true);
        m_window->show();
        QTRY_VERIFY(m_window->isVisible() && m_window->windowHandle() != nullptr);

        QDialog* raw = GuiFrontendHost::activeHost()->createAutoTypeDialog(
            matches, {db}, {}, QStringLiteral("AlwaysOnTop Target"), QString(), {});
        QPointer<AutoTypeQuickDialog> dlg = qobject_cast<AutoTypeQuickDialog*>(raw);
        QVERIFY(dlg != nullptr);
        QVERIFY(!dlg->testAttribute(Qt::WA_X11BypassTransientForHint));
        QCOMPARE(dlg->windowHandle()->transientParent(), m_window->windowHandle());

        dlg->show();
        auto* cancelBtn = dlg->findChild<QPushButton*>(QStringLiteral("autoTypeCancelButton"));
        QVERIFY(cancelBtn != nullptr);
        cancelBtn->setFocus(Qt::TabFocusReason);
        QApplication::processEvents();
        QCOMPARE(dlg->focusWidget(), static_cast<QWidget*>(cancelBtn));

        dlg->reject();
        QTRY_VERIFY(!dlg);
        m_window->setWindowFlag(Qt::WindowStaysOnTopHint, false);
        m_window->show();
    }

    // 2. Hidden main window -> independent top-level (no transientParent), does NOT show ModernWindow.
    {
        m_window->hide();
        QTRY_VERIFY(!m_window->isVisible());

        QDialog* raw = GuiFrontendHost::activeHost()->createAutoTypeDialog(
            matches, {db}, {}, QStringLiteral("Hidden Owner Target"), QString(), {});
        QPointer<AutoTypeQuickDialog> dlg = qobject_cast<AutoTypeQuickDialog*>(raw);
        QVERIFY(dlg != nullptr);
        QVERIFY(dlg->windowFlags().testFlag(Qt::Dialog));
        QVERIFY(dlg->windowFlags().testFlag(Qt::WindowStaysOnTopHint));
        QVERIFY(dlg->testAttribute(Qt::WA_X11BypassTransientForHint));

        dlg->show();
        QTRY_VERIFY(dlg->isVisible());
        QVERIFY(dlg->windowHandle() != nullptr);
        QCOMPARE(dlg->windowHandle()->transientParent(), static_cast<QWindow*>(nullptr));
        QVERIFY(!m_window->isVisible());

        auto* searchInput = dlg->findChild<QLineEdit*>(QStringLiteral("autoTypeSearchInput"));
        QVERIFY(searchInput != nullptr);
        QTRY_VERIFY(searchInput->hasFocus());

        dlg->reject();
        QTRY_VERIFY(!dlg);
        QVERIFY(!m_window->isVisible());
    }

    // 3. Minimized main window -> independent top-level (no transientParent), keeps ModernWindow minimized.
    {
        m_window->showMinimized();
        QTRY_VERIFY(m_window->isMinimized());

        QDialog* raw = GuiFrontendHost::activeHost()->createAutoTypeDialog(
            matches, {db}, {}, QStringLiteral("Minimized Owner Target"), QString(), {});
        QPointer<AutoTypeQuickDialog> dlg = qobject_cast<AutoTypeQuickDialog*>(raw);
        QVERIFY(dlg != nullptr);
        QVERIFY(dlg->testAttribute(Qt::WA_X11BypassTransientForHint));

        dlg->show();
        QTRY_VERIFY(dlg->isVisible());
        QVERIFY(dlg->windowHandle() != nullptr);
        QCOMPARE(dlg->windowHandle()->transientParent(), static_cast<QWindow*>(nullptr));
        QVERIFY(m_window->isMinimized());

        dlg->reject();
        QTRY_VERIFY(!dlg);
        QVERIFY(m_window->isMinimized());
    }
}

void TestModernGui::testStandardizedDateAndCardExpiryPickers()
{
    const auto path = createDisposableVault(QStringLiteral("standardized-dates.kdbx"));
    m_window->openDatabase(path, QStringLiteral("disposable"));
    m_window->resize(1280, 800);
    m_window->show();
    QApplication::processEvents();

    // 1. Credit Card Month/Year picker: partial selection blocked, valid future date saved as YYYY-MM and
    //    displayed as "MM / YYYY", past date shows Expired pill.
    {
        auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
        QVERIFY(templateButton && templateButton->menu());
        auto* templateMenu = templateButton->menu();
        QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
        auto* creditCardAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Credit Card"));
        QVERIFY(creditCardAction);
        creditCardAction->trigger();
        QApplication::processEvents();

        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
        auto* expPicker =
            editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_Expiration Date"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        auto* errorLbl = editor->findChild<QLabel*>(QStringLiteral("editorError"));
        QVERIFY(titleEdit && expPicker && saveBtn && errorLbl);

        titleEdit->setText(QStringLiteral("Sapphire Visa"));

        // Partial selection (month only, no year) must block save with clear inline error
        expPicker->monthCombo()->setCurrentIndex(expPicker->monthCombo()->findData(9));
        QVERIFY(expPicker->isIncomplete());
        saveBtn->click();
        QApplication::processEvents();
        QVERIFY(m_window->findChild<EntryEditorWidget*>() != nullptr);
        QVERIFY(errorLbl->isVisibleTo(editor));

        // Select complete future Month + Year -> saves canonical "2029-09"
        expPicker->yearCombo()->setCurrentIndex(expPicker->yearCombo()->findData(2029));
        QVERIFY(!expPicker->isIncomplete());
        QCOMPARE(expPicker->rawValue(), QStringLiteral("2029-09"));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

        auto* viewExp = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Expiration Date"));
        QVERIFY(viewExp);
        QCOMPARE(viewExp->text(), QStringLiteral("09 / 2029"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldExpiredPill_Expiration Date")) == nullptr);

        // Edit to an expired month/year -> shows Expired pill on Expiration Date, but NOT on past Valid From
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        QApplication::processEvents();
        editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* validFromPicker =
            editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_Valid From"));
        expPicker = editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_Expiration Date"));
        saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(validFromPicker && expPicker && saveBtn);
        validFromPicker->setYearMonth({2022, 1});
        expPicker->setYearMonth({2024, 3});
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

        auto* viewValidFrom = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Valid From"));
        viewExp = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Expiration Date"));
        QVERIFY(viewValidFrom && viewExp);
        QCOMPARE(viewValidFrom->text(), QStringLiteral("01 / 2022"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldExpiredPill_Valid From")) == nullptr);
        QCOMPARE(viewExp->text(), QStringLiteral("03 / 2024"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldExpiredPill_Expiration Date")) != nullptr);
    }

    // 2. Full Date picker (Identity): optional empty date never writes a sentinel like 2000-01-01;
    //    selecting a leap date saves canonical YYYY-MM-DD; clicking Clear writes empty string.
    {
        auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
        QVERIFY(templateButton && templateButton->menu());
        auto* templateMenu = templateButton->menu();
        QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
        auto* identityAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Identity"));
        QVERIFY(identityAction);
        identityAction->trigger();
        QApplication::processEvents();

        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
        auto* dobPicker = editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_Date of Birth"));
        auto* idExpPicker =
            editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_ID Expiration Date"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(titleEdit && dobPicker && idExpPicker && saveBtn);

        QVERIFY(!dobPicker->hasDate());
        QVERIFY(dobPicker->rawValue().isEmpty());
        QVERIFY(!idExpPicker->hasDate());
        QVERIFY(idExpPicker->rawValue().isEmpty());

        titleEdit->setText(QStringLiteral("Passport Holder"));
        // Leave ID Expiration Date empty; set Date of Birth via picker button + QDateEdit
        dobPicker->setDateButton()->click();
        QApplication::processEvents();
        QVERIFY(dobPicker->hasDate());
        dobPicker->dateEdit()->setDate(QDate(1992, 2, 29));
        QCOMPARE(dobPicker->rawValue(), QStringLiteral("1992-02-29"));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

        auto* viewDob = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Date of Birth"));
        QVERIFY(viewDob);
        QCOMPARE(viewDob->text(), QStringLiteral("1992-02-29"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_ID Expiration Date")) == nullptr);

        // Reopen and Clear Date of Birth -> empty string persisted, no sentinel date
        m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
        QApplication::processEvents();
        editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        dobPicker = editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_Date of Birth"));
        saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(dobPicker && saveBtn);
        dobPicker->clearButton()->click();
        QApplication::processEvents();
        QVERIFY(!dobPicker->hasDate());
        QVERIFY(dobPicker->rawValue().isEmpty());
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Date of Birth")) == nullptr);
    }

    // Save DB and verify non-destructive preservation of unparseable/ambiguous legacy values
    auto* saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb);
    saveDb->trigger();
    QTRY_VERIFY(!saveDb->isEnabled());
    lockWindow();

    // Inject unparseable legacy strings directly into the saved KDBX file
    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));
        auto* card = db.rootGroup()->findEntryByPath(QStringLiteral("/Sapphire Visa"));
        auto* idEntry = db.rootGroup()->findEntryByPath(QStringLiteral("/Passport Holder"));
        QVERIFY(card && idEntry);
        // Also verify optional unset date did not write any sentinel value
        QVERIFY(!idEntry->attributes()->hasKey(QStringLiteral("ID Expiration Date")));
        QVERIFY(idEntry->attributes()->value(QStringLiteral("Date of Birth")).isEmpty());

        card->attributes()->set(QStringLiteral("Expiration Date"), QStringLiteral("End of 2029"), false);
        idEntry->attributes()->set(QStringLiteral("Date of Birth"), QStringLiteral("03/04/2026"), false);
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    QApplication::processEvents();

    auto selectEntry = [this](const QString& prefix) {
        auto* list = m_window->findChild<QListWidget*>(QStringLiteral("entryList"));
        if (!list) {
            return false;
        }
        for (int i = 0; i < list->count(); ++i) {
            auto* item = list->item(i);
            if (item->text().startsWith(prefix)) {
                list->setCurrentItem(item, QItemSelectionModel::ClearAndSelect);
                QApplication::processEvents();
                auto* titleLbl = m_window->findChild<QLabel*>(QStringLiteral("viewEntryTitle"));
                return titleLbl && titleLbl->text().startsWith(prefix);
            }
        }
        return false;
    };

    // 3a. Card with unparseable legacy expiry -> shows notice, editing unrelated Title preserves raw value
    QVERIFY(selectEntry(QStringLiteral("Sapphire Visa")));
    {
        auto* lbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Expiration Date"));
        QVERIFY(lbl);
        QCOMPARE(lbl->text(), QStringLiteral("End of 2029"));
    }
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldLegacyPill_Expiration Date")) != nullptr);

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QApplication::processEvents();
    {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* expPicker =
            editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_Expiration Date"));
        auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(expPicker && titleEdit && saveBtn);
        QVERIFY(expPicker->hasLegacyUnparsedValue());
        QVERIFY(expPicker->legacyNoticeLabel()->isVisibleTo(editor));

        // Verify compact 960x640 Light & Dark layout has zero horizontal scrollbar AND zero right-edge button clipping
        for (const QString& theme : {QStringLiteral("light"), QStringLiteral("dark")}) {
            config()->set(Config::GUI_ApplicationTheme, theme);
            kpxcApp->applyTheme();
            m_window->resize(960, 640);
            QApplication::processEvents();
            auto* detailScroll = editor->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
            QVERIFY(detailScroll && detailScroll->widget() && detailScroll->viewport());
            QCOMPARE(detailScroll->horizontalScrollBar()->maximum(), 0);
            QVERIFY2(detailScroll->widget()->width() <= detailScroll->viewport()->width(),
                     qPrintable(QStringLiteral("theme=%1 panelWidth=%2 viewportWidth=%3")
                                    .arg(theme)
                                    .arg(detailScroll->widget()->width())
                                    .arg(detailScroll->viewport()->width())));
            for (auto* btn : detailScroll->widget()->findChildren<QPushButton*>()) {
                if (!btn->isVisibleTo(detailScroll->widget())) {
                    continue;
                }
                const int rightX = btn->mapTo(detailScroll->widget(), QPoint(btn->width() - 1, 0)).x();
                QVERIFY2(rightX < detailScroll->viewport()->width(),
                         qPrintable(QStringLiteral("Button %1 (%2) clipped at rightX=%3 >= viewportWidth=%4")
                                        .arg(btn->objectName(), btn->text())
                                        .arg(rightX)
                                        .arg(detailScroll->viewport()->width())));
            }
        }
        m_window->resize(1280, 800);
        QApplication::processEvents();

        titleEdit->setText(QStringLiteral("Sapphire Visa Renamed"));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    }
    {
        auto* lbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Expiration Date"));
        QVERIFY(lbl);
        QCOMPARE(lbl->text(), QStringLiteral("End of 2029"));
    }

    // 3b. Identity with ambiguous legacy date "03/04/2026" -> preserved non-destructively when editing Title
    QVERIFY(selectEntry(QStringLiteral("Passport Holder")));
    {
        auto* lbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Date of Birth"));
        QVERIFY(lbl);
        QCOMPARE(lbl->text(), QStringLiteral("03/04/2026"));
    }
    QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldLegacyPill_Date of Birth")) != nullptr);

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QApplication::processEvents();
    {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* dobPicker = editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_Date of Birth"));
        auto* idExpPicker =
            editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_ID Expiration Date"));
        auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(dobPicker && idExpPicker && titleEdit && saveBtn);
        QVERIFY(dobPicker->hasLegacyUnparsedValue());
        QVERIFY(dobPicker->legacyNoticeLabel()->isVisibleTo(editor));

        // Verify QCalendarWidget weekend formatting uses ModernTheme labelText (not Qt's hardcoded Qt::red)
        for (const QString& theme : {QStringLiteral("light"), QStringLiteral("dark")}) {
            config()->set(Config::GUI_ApplicationTheme, theme);
            kpxcApp->applyTheme();
            QTest::qWait(10);
            QApplication::processEvents();
            auto* cal = dobPicker->dateEdit()->calendarWidget();
            QVERIFY(cal);
            const auto expectedColors = ModernTheme::colors(QApplication::palette());
            QCOMPARE(cal->weekdayTextFormat(Qt::Saturday).foreground().color(), expectedColors.labelText);
            QCOMPARE(cal->weekdayTextFormat(Qt::Sunday).foreground().color(), expectedColors.labelText);
            QCOMPARE(cal->headerTextFormat().foreground().color(), expectedColors.labelText);
        }

        // Verify genuine full date ID Expiration Date stays IsoDatePickerWidget and saves canonical YYYY-MM-DD
        idExpPicker->setDate(QDate(2029, 5, 15));
        QCOMPARE(idExpPicker->rawValue(), QStringLiteral("2029-05-15"));

        titleEdit->setText(QStringLiteral("Passport Holder Renamed"));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    }
    {
        auto* lbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Date of Birth"));
        QVERIFY(lbl);
        QCOMPARE(lbl->text(), QStringLiteral("03/04/2026"));
        auto* idExpLbl = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_ID Expiration Date"));
        QVERIFY(idExpLbl);
        QCOMPARE(idExpLbl->text(), QStringLiteral("2029-05-15"));
    }

    // 4. TemplateEditorDialog round-trip with Date (YYYY-MM-DD) and Card Expiry (MM / YYYY)
    {
        TemplateEditorDialog dlg(nullptr,
                                 {},
                                 QStringLiteral("New Template"),
                                 QStringLiteral("Define fields"),
                                 QStringLiteral("Create"),
                                 m_window.get());
        dlg.show();
        QApplication::processEvents();

        auto* nameEdit = dlg.findChild<QLineEdit*>(QStringLiteral("templateNameEdit"));
        auto* addFieldBtn = dlg.findChild<QPushButton*>(QStringLiteral("templateAddFieldButton"));
        auto* saveBtn = dlg.findChild<QPushButton*>(QStringLiteral("templateEditorSave"));
        auto* errLabel = dlg.findChild<QLabel*>(QStringLiteral("templateEditorError"));
        QVERIFY(nameEdit && addFieldBtn && saveBtn && errLabel);

        nameEdit->setText(QStringLiteral("Membership Card"));
        addFieldBtn->click();
        addFieldBtn->click();
        QApplication::processEvents();

        const auto labelEdits = dlg.findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"));
        const auto typeCombos = dlg.findChildren<QComboBox*>(QStringLiteral("templateFieldTypeCombo"));
        const auto defaultEdits = dlg.findChildren<QLineEdit*>(QStringLiteral("templateFieldDefaultEdit"));
        QCOMPARE(labelEdits.size(), 2);
        QCOMPARE(typeCombos.size(), 2);
        QCOMPARE(defaultEdits.size(), 2);

        labelEdits[0]->setText(QStringLiteral("Joined"));
        const int dateIdx = typeCombos[0]->findData(static_cast<int>(VaultSession::FieldType::Date));
        QVERIFY(dateIdx >= 0);
        typeCombos[0]->setCurrentIndex(dateIdx);

        labelEdits[1]->setText(QStringLiteral("Valid Thru"));
        const int ymIdx = typeCombos[1]->findData(static_cast<int>(VaultSession::FieldType::YearMonth));
        QVERIFY(ymIdx >= 0);
        typeCombos[1]->setCurrentIndex(ymIdx);

        // Invalid leap date default must be rejected by dialog validation
        defaultEdits[0]->setText(QStringLiteral("2025-02-29"));
        saveBtn->click();
        QApplication::processEvents();
        QVERIFY(dlg.isVisible());
        QVERIFY(errLabel->isVisibleTo(&dlg));

        // Valid legacy defaults canonicalize cleanly
        defaultEdits[0]->setText(QStringLiteral("2024/02/29"));
        defaultEdits[1]->setText(QStringLiteral("09/29"));
        saveBtn->click();
        QApplication::processEvents();
        QCOMPARE(dlg.result(), static_cast<int>(QDialog::Accepted));

        const auto res = dlg.templateEdit();
        QCOMPARE(res.name, QStringLiteral("Membership Card"));
        QCOMPARE(res.fields.size(), 2);
        QCOMPARE(res.fields[0].type, VaultSession::FieldType::Date);
        QCOMPARE(res.fields[0].defaultValue, QStringLiteral("2024-02-29"));
        QCOMPARE(res.fields[1].type, VaultSession::FieldType::YearMonth);
        QCOMPARE(res.fields[1].defaultValue, QStringLiteral("2029-09"));
    }

    // 5. Real-world imported Credit card template with _etm_type_@exp_date = Date and 6-digit YYYYMM (202905):
    //    - View mode displays "05 / 2029" with NO "Unformatted" pill
    //    - Edit mode opens YearMonthPickerWidget (NOT IsoDatePickerWidget / day calendar), pre-populated with 05 / 2029
    //    - Saving persists canonical "2029-05"
    //    - Zero right-edge clipping at 960x640 across Light and Dark
    saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb);
    if (saveDb->isEnabled()) {
        saveDb->trigger();
        QTRY_VERIFY(!saveDb->isEnabled());
    }
    lockWindow();

    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));
        Group* templatesGroup = const_cast<Group*>(db.metadata()->entryTemplatesGroup());
        QVERIFY(templatesGroup);

        auto* legacyCardTmpl = new Entry();
        legacyCardTmpl->setUuid(QUuid::createUuid());
        legacyCardTmpl->setGroup(templatesGroup);
        legacyCardTmpl->setTitle(QStringLiteral("Credit card"));
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_position_Number"), QStringLiteral("0"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_type_Number"), QStringLiteral("Inline"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_position_CVV"), QStringLiteral("1"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_type_CVV"), QStringLiteral("Protected Inline"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_position_PIN"), QStringLiteral("2"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_type_PIN"), QStringLiteral("Protected Inline"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_position_Card holder"), QStringLiteral("3"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_type_Card holder"), QStringLiteral("Inline"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_position_@exp_date"), QStringLiteral("4"), false);
        legacyCardTmpl->attributes()->set(QStringLiteral("_etm_type_@exp_date"), QStringLiteral("Date"), false);

        auto* importedCard = new Entry();
        importedCard->setUuid(QUuid::createUuid());
        importedCard->setGroup(db.rootGroup());
        importedCard->setTitle(QStringLiteral("Imported Mastercard"));
        importedCard->attributes()->set(
            QStringLiteral("_etm_template_uuid"), Tools::uuidToHex(legacyCardTmpl->uuid()).toUpper(), false);
        importedCard->attributes()->set(QStringLiteral("Number"), QStringLiteral("5555 4444 3333 2222"), false);
        importedCard->attributes()->set(QStringLiteral("CVV"), QStringLiteral("123"), true);
        importedCard->attributes()->set(QStringLiteral("PIN"), QStringLiteral("4567"), true);
        importedCard->attributes()->set(QStringLiteral("Card holder"), QStringLiteral("Igor Example"), false);
        importedCard->attributes()->set(QStringLiteral("@exp_date"), QStringLiteral("202905"), false);

        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    QApplication::processEvents();
    QVERIFY(selectEntry(QStringLiteral("Imported Mastercard")));

    {
        auto* viewExp = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_@exp_date"));
        QVERIFY(viewExp);
        QCOMPARE(viewExp->text(), QStringLiteral("05 / 2029"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldLegacyPill_@exp_date")) == nullptr);
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldExpiredPill_@exp_date")) == nullptr);
    }

    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QApplication::processEvents();
    {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        // Must open YearMonthPickerWidget (NOT IsoDatePickerWidget / day calendar!)
        auto* ymPicker = editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_@exp_date"));
        auto* isoPicker = editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_@exp_date"));
        QVERIFY(ymPicker != nullptr);
        QVERIFY(isoPicker == nullptr);
        QVERIFY(ymPicker->selectedYearMonth().has_value());
        QCOMPARE(ymPicker->selectedYearMonth()->year, 2029);
        QCOMPARE(ymPicker->selectedYearMonth()->month, 5);
        QCOMPARE(ymPicker->rawValue(), QStringLiteral("2029-05"));

        // Verify zero right-edge clipping of Show / Clear / +1y at 960x640 in Light and Dark
        for (const QString& theme : {QStringLiteral("light"), QStringLiteral("dark")}) {
            config()->set(Config::GUI_ApplicationTheme, theme);
            kpxcApp->applyTheme();
            m_window->resize(960, 640);
            QApplication::processEvents();
            auto* detailScroll = editor->findChild<QScrollArea*>(QStringLiteral("detailScroll"));
            QVERIFY(detailScroll && detailScroll->widget() && detailScroll->viewport());
            QVERIFY2(detailScroll->widget()->width() <= detailScroll->viewport()->width(),
                     qPrintable(QStringLiteral("Imported card theme=%1 panelWidth=%2 viewportWidth=%3")
                                    .arg(theme)
                                    .arg(detailScroll->widget()->width())
                                    .arg(detailScroll->viewport()->width())));
            for (const QString& btnName : {QStringLiteral("editorTemplateShow_CVV"),
                                           QStringLiteral("editorTemplateShow_PIN"),
                                           QStringLiteral("yearMonthClearButton"),
                                           QStringLiteral("editorExpiryPreset1y")}) {
                auto* btn = editor->findChild<QPushButton*>(btnName);
                QVERIFY2(btn != nullptr, qPrintable(btnName));
                const int rightX = btn->mapTo(detailScroll->widget(), QPoint(btn->width() - 1, 0)).x();
                QVERIFY2(rightX < detailScroll->viewport()->width(),
                         qPrintable(QStringLiteral("Imported card %1 rightX=%2 >= viewportWidth=%3")
                                        .arg(btnName)
                                        .arg(rightX)
                                        .arg(detailScroll->viewport()->width())));
            }
            auto* monthCombo = ymPicker->monthCombo();
            auto* yearCombo = ymPicker->yearCombo();
            QVERIFY(monthCombo && yearCombo);
            QCOMPARE(monthCombo->maxVisibleItems(), 10);
            QCOMPARE(yearCombo->maxVisibleItems(), 10);
            QVERIFY(yearCombo->view() != nullptr);
            QCOMPARE(yearCombo->view()->verticalScrollBarPolicy(), Qt::ScrollBarAsNeeded);
            QCOMPARE(yearCombo->style()->styleHint(QStyle::SH_ComboBox_Popup, nullptr, yearCombo), 0);

            // Verify opening the Year QComboBox renders a compact scrollable dropdown (not a full-height QMenu popup)
            const auto hidePopupGuard = qScopeGuard([yearCombo] {
                yearCombo->hidePopup();
                QApplication::processEvents();
            });
            yearCombo->showPopup();
            QTRY_VERIFY(yearCombo->view()->isVisible());
            QApplication::processEvents();
            QWidget* popupContainer = yearCombo->view()->window();
            QVERIFY(popupContainer != nullptr);
            QVERIFY(popupContainer != m_window.get());
            QVERIFY(popupContainer->isVisible());
            QVERIFY2(popupContainer->height() > 0 && popupContainer->height() <= 360
                         && popupContainer->height() < m_window->height(),
                     qPrintable(QStringLiteral("Year combo popup height=%1 (window=%2) theme=%3")
                                    .arg(popupContainer->height())
                                    .arg(m_window->height())
                                    .arg(theme)));
            QVERIFY2(yearCombo->view()->verticalScrollBar() && yearCombo->view()->verticalScrollBar()->isVisible(),
                     qPrintable(QStringLiteral("Year combo popup scrollbar not visible in theme=%1").arg(theme)));
        }
        m_window->resize(1280, 800);
        QApplication::processEvents();

        // Trigger a month change and back to 05/2029 so it marks edited and saves canonical 2029-05
        ymPicker->setYearMonth({2029, 6});
        ymPicker->setYearMonth({2029, 5});
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(saveBtn);
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    }

    // Confirm canonical "2029-05" was persisted to KDBX
    saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb);
    saveDb->trigger();
    QTRY_VERIFY(!saveDb->isEnabled());
    lockWindow();
    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));
        auto* importedCard = db.rootGroup()->findEntryByPath(QStringLiteral("/Imported Mastercard"));
        QVERIFY(importedCard);
        QCOMPARE(importedCard->attributes()->value(QStringLiteral("@exp_date")), QStringLiteral("2029-05"));
    }

    // 6. Round-2 regressions: L2 (non-destructive legacy "Select date…"), L3 (unfocused wheel guard),
    //    L4 (ISO date-time display & timestamp preservation notice), M1 (group expiry timestamp preserved on rename),
    //    and L1 (new entry with legacy "05/29" default in Date-typed template field succeeds in UI + save).
    // 6a. L2 + L3 widget-level deterministic checks on IsoDatePickerWidget and YearMonthPickerWidget
    {
        IsoDatePickerWidget isoPicker;
        isoPicker.setRawValue(QStringLiteral("03/04/2026"));
        QVERIFY(!isoPicker.hasDate());
        QVERIFY(isoPicker.hasLegacyUnparsedValue());
        QCOMPARE(isoPicker.rawValue(), QStringLiteral("03/04/2026"));

        QSignalSpy changedSpy(&isoPicker, &IsoDatePickerWidget::valueChanged);
        // Clicking "Select date…" on a preserved legacy value must NOT discard it or emit valueChanged
        isoPicker.setDateButton()->click();
        QApplication::processEvents();
        QCOMPARE(changedSpy.count(), 0);
        QVERIFY(!isoPicker.hasDate());
        QVERIFY(isoPicker.hasLegacyUnparsedValue());
        QCOMPARE(isoPicker.rawValue(), QStringLiteral("03/04/2026"));

        // Pressing Escape cancels the pending picker and preserves the legacy text
        QKeyEvent escEvent(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
        QApplication::sendEvent(isoPicker.dateEdit(), &escEvent);
        QApplication::processEvents();
        QCOMPARE(changedSpy.count(), 0);
        QCOMPARE(isoPicker.rawValue(), QStringLiteral("03/04/2026"));

        // Clicking a calendar day (even today's date) commits the replacement cleanly
        isoPicker.setDateButton()->click();
        QApplication::processEvents();
        const QDate today = isoPicker.dateEdit()->date();
        emit isoPicker.dateEdit()->calendarWidget()->clicked(today);
        QApplication::processEvents();
        QCOMPARE(changedSpy.count(), 1);
        QVERIFY(isoPicker.hasDate());
        QVERIFY(!isoPicker.hasLegacyUnparsedValue());
        QCOMPARE(isoPicker.rawValue(), DateFieldUtils::formatCanonicalDate(today));

        // L3: unfocused mouse wheel over IsoDatePickerWidget::dateEdit must NOT alter the selected date
        isoPicker.setDate(QDate(2027, 6, 15));
        isoPicker.dateEdit()->clearFocus();
        QWheelEvent dateWheel(QPointF(10, 10),
                              QPointF(10, 10),
                              QPoint(0, 0),
                              QPoint(0, 120),
                              Qt::NoButton,
                              Qt::NoModifier,
                              Qt::NoScrollPhase,
                              false);
        QApplication::sendEvent(isoPicker.dateEdit(), &dateWheel);
        QCOMPARE(isoPicker.rawValue(), QStringLiteral("2027-06-15"));

        // L3: unfocused mouse wheel over YearMonthPickerWidget month/year combos must NOT alter card expiry
        YearMonthPickerWidget ymPicker;
        ymPicker.setRawValue(QStringLiteral("2029-05"));
        ymPicker.monthCombo()->clearFocus();
        ymPicker.yearCombo()->clearFocus();
        QWheelEvent monthWheel(QPointF(10, 10),
                               QPointF(10, 10),
                               QPoint(0, 0),
                               QPoint(0, -120),
                               Qt::NoButton,
                               Qt::NoModifier,
                               Qt::NoScrollPhase,
                               false);
        QApplication::sendEvent(ymPicker.monthCombo(), &monthWheel);
        QWheelEvent yearWheel(QPointF(10, 10),
                              QPointF(10, 10),
                              QPoint(0, 0),
                              QPoint(0, 120),
                              Qt::NoButton,
                              Qt::NoModifier,
                              Qt::NoScrollPhase,
                              false);
        QApplication::sendEvent(ymPicker.yearCombo(), &yearWheel);
        QCOMPARE(ymPicker.rawValue(), QStringLiteral("2029-05"));

        // Default year range is compact (currentYear - 10 .. currentYear + 20 = 31 years + placeholder),
        // while stored out-of-range valid years (1900..2199) are still inserted and selected dynamically.
        QCOMPARE(ymPicker.yearCombo()->count(), 32);
        ymPicker.setRawValue(QStringLiteral("1995-03"));
        QVERIFY(ymPicker.selectedYearMonth().has_value());
        QCOMPARE(ymPicker.selectedYearMonth()->year, 1995);
        QCOMPARE(ymPicker.selectedYearMonth()->month, 3);
        QCOMPARE(ymPicker.rawValue(), QStringLiteral("1995-03"));
        ymPicker.setRawValue(QStringLiteral("2095-11"));
        QVERIFY(ymPicker.selectedYearMonth().has_value());
        QCOMPARE(ymPicker.selectedYearMonth()->year, 2095);
        QCOMPARE(ymPicker.selectedYearMonth()->month, 11);
        QCOMPARE(ymPicker.rawValue(), QStringLiteral("2095-11"));
    }

    // 6b. M1 (group expiry preserved on rename, end-of-day 23:59:59 when explicitly changed) +
    //     L4 (ISO date-time visible in View mode & preserved in Edit mode until date changed)
    const QDateTime originalGroupExpiryUtc = QDateTime(QDate(2027, 3, 4), QTime(15, 30, 0)).toUTC();
    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));

        auto* timedGroup = new Group;
        timedGroup->setUuid(QUuid::createUuid());
        timedGroup->setName(QStringLiteral("Expiring Folder"));
        timedGroup->setExpires(true);
        timedGroup->setExpiryTime(originalGroupExpiryUtc);
        timedGroup->setParent(db.rootGroup());

        // Entry with a Date-typed template field storing a legacy ISO date-time string (L4)
        Group* tmplGroup = const_cast<Group*>(db.metadata()->entryTemplatesGroup());
        QVERIFY(tmplGroup);
        auto* dtTmpl = new Entry;
        dtTmpl->setUuid(QUuid::createUuid());
        dtTmpl->setTitle(QStringLiteral("Event Ticket"));
        dtTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        dtTmpl->attributes()->set(QStringLiteral("_etm_position_Event Date"), QStringLiteral("0"));
        dtTmpl->attributes()->set(QStringLiteral("_etm_title_Event Date"), QStringLiteral("Event Date"));
        dtTmpl->attributes()->set(QStringLiteral("_etm_type_Event Date"), QStringLiteral("Date"));
        dtTmpl->setGroup(tmplGroup);

        auto* ticket = new Entry;
        ticket->setUuid(QUuid::createUuid());
        ticket->setTitle(QStringLiteral("Concert Ticket"));
        ticket->attributes()->set(QStringLiteral("_etm_template_uuid"), Tools::uuidToHex(dtTmpl->uuid()).toUpper());
        ticket->attributes()->set(QStringLiteral("Event Date"), QStringLiteral("2026-05-17T10:30:00Z"), false);
        ticket->setGroup(db.rootGroup());

        // Legacy template with Date schema and "05/29" default value (L1 end-to-end GUI check)
        auto* travelTmpl = new Entry;
        travelTmpl->setUuid(QUuid::createUuid());
        travelTmpl->setTitle(QStringLiteral("Travel Pass"));
        travelTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        travelTmpl->attributes()->set(QStringLiteral("_etm_position_Expiration Date"), QStringLiteral("0"));
        travelTmpl->attributes()->set(QStringLiteral("_etm_title_Expiration Date"), QStringLiteral("Expiration Date"));
        travelTmpl->attributes()->set(QStringLiteral("_etm_type_Expiration Date"), QStringLiteral("Date"));
        travelTmpl->attributes()->set(QStringLiteral("Expiration Date"), QStringLiteral("05/29"), false);
        travelTmpl->setGroup(tmplGroup);

        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    m_window->openDatabase(path, QStringLiteral("disposable"));
    QApplication::processEvents();

    // M1: Rename "Expiring Folder" without touching expiry -> exact 15:30:00 timestamp must survive unchanged
    auto* groupsTree = m_window->findChild<QTreeWidget*>(QStringLiteral("groupTree"));
    QVERIFY(groupsTree);
    auto openGroupMenu = [&](const QString& groupName) -> QMenu* {
        auto* foldersHeader = findSidebarItem(groupsTree, QStringLiteral("Folders"));
        if (foldersHeader && !foldersHeader->data(0, ModernTheme::ExpandedRole).toBool()) {
            groupsTree->scrollToItem(foldersHeader);
            const QRect hdrRect = groupsTree->visualItemRect(foldersHeader);
            if (!hdrRect.isEmpty()) {
                QTest::mouseClick(groupsTree->viewport(), Qt::LeftButton, Qt::NoModifier, hdrRect.center());
                QApplication::processEvents();
            }
        }
        groupsTree->expandAll();
        auto* item = findSidebarItem(groupsTree, groupName);
        if (!item) {
            return nullptr;
        }
        groupsTree->scrollToItem(item);
        QApplication::processEvents();
        const QRect rect = groupsTree->visualItemRect(item);
        if (rect.isEmpty()) {
            return nullptr;
        }
        emit groupsTree->customContextMenuRequested(rect.center());
        return groupsTree->findChild<QMenu*>(QStringLiteral("groupContextMenu"));
    };

    {
        QPointer<QMenu> menu = openGroupMenu(QStringLiteral("Expiring Folder"));
        QVERIFY(menu);
        auto* editAction = menu->findChild<QAction*>(QStringLiteral("actionEditGroup"));
        QVERIFY(editAction);
        bool renamed = false;
        handleNextModalDialog([&renamed](QDialog* dlg) {
            renamed = true;
            QCOMPARE(dlg->objectName(), QStringLiteral("groupEditDialog"));
            auto* nameEdit = dlg->findChild<QLineEdit*>(QStringLiteral("groupNameEdit"));
            auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupSaveButton"));
            QVERIFY(nameEdit && saveBtn);
            nameEdit->setText(QStringLiteral("Renamed Expiring Folder"));
            saveBtn->click();
        });
        menu->close();
        editAction->trigger();
        QTRY_VERIFY(renamed);
    }

    saveDb = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveDb);
    saveDb->trigger();
    QTRY_VERIFY(!saveDb->isEnabled());
    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));
        Group* renamedGroup = nullptr;
        for (Group* child : db.rootGroup()->children()) {
            if (child && child->name() == QLatin1String("Renamed Expiring Folder")) {
                renamedGroup = child;
                break;
            }
        }
        QVERIFY(renamedGroup);
        QVERIFY(renamedGroup->timeInfo().expires());
        QCOMPARE(renamedGroup->timeInfo().expiryTime().toUTC(), originalGroupExpiryUtc);
    }

    // M1 part 2: Changing the expiry date in Edit Group dialog saves end-of-day 23:59:59 (NOT 00:00:00)
    const QDate newGroupExpiryDate(2027, 4, 10);
    {
        QPointer<QMenu> menu = openGroupMenu(QStringLiteral("Renamed Expiring Folder"));
        QVERIFY(menu);
        auto* editAction = menu->findChild<QAction*>(QStringLiteral("actionEditGroup"));
        QVERIFY(editAction);
        bool dateEdited = false;
        handleNextModalDialog([&dateEdited, newGroupExpiryDate](QDialog* dlg) {
            dateEdited = true;
            auto* expiryEdit = dlg->findChild<QDateEdit*>(QStringLiteral("groupExpiryEdit"));
            auto* saveBtn = dlg->findChild<QPushButton*>(QStringLiteral("groupSaveButton"));
            QVERIFY(expiryEdit && saveBtn);
            expiryEdit->setDate(newGroupExpiryDate);
            saveBtn->click();
        });
        menu->close();
        editAction->trigger();
        QTRY_VERIFY(dateEdited);
    }

    saveDb->trigger();
    QTRY_VERIFY(!saveDb->isEnabled());
    {
        Database db;
        QString err;
        QVERIFY2(db.open(path, m_key, &err), qPrintable(err));
        Group* editedGroup = nullptr;
        for (Group* child : db.rootGroup()->children()) {
            if (child && child->name() == QLatin1String("Renamed Expiring Folder")) {
                editedGroup = child;
                break;
            }
        }
        QVERIFY(editedGroup);
        QVERIFY(editedGroup->timeInfo().expires());
        QCOMPARE(editedGroup->timeInfo().expiryTime().toUTC(),
                 QDateTime(newGroupExpiryDate, QTime(23, 59, 59)).toUTC());
    }

    // L4: View mode shows full stored ISO date-time ("2026-05-17T10:30:00Z") with NO Unformatted badge,
    //     and Edit mode shows the timestamp notice while preserving it until date is explicitly edited.
    selectEntry(QStringLiteral("Concert Ticket"));
    {
        auto* viewEventDate = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Event Date"));
        QVERIFY(viewEventDate);
        QCOMPARE(viewEventDate->text(), QStringLiteral("2026-05-17T10:30:00Z"));
        QVERIFY(m_window->findChild<QLabel*>(QStringLiteral("viewFieldLegacyPill_Event Date")) == nullptr);
    }
    m_window->findChild<QPushButton*>(QStringLiteral("viewEditButton"))->click();
    QApplication::processEvents();
    {
        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* eventPicker = editor->findChild<IsoDatePickerWidget*>(QStringLiteral("editorTemplateField_Event Date"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(eventPicker && saveBtn);
        QCOMPARE(eventPicker->rawValue(), QStringLiteral("2026-05-17T10:30:00Z"));
        QVERIFY(eventPicker->legacyNoticeLabel()->isVisibleTo(editor));
        QVERIFY(eventPicker->legacyNoticeLabel()->text().contains(QStringLiteral("2026-05-17T10:30:00Z")));

        // Editing the date replaces the legacy timestamp with canonical YYYY-MM-DD
        eventPicker->dateEdit()->setDate(QDate(2026, 5, 18));
        QCOMPARE(eventPicker->rawValue(), QStringLiteral("2026-05-18"));
        QVERIFY(!eventPicker->legacyNoticeLabel()->isVisibleTo(editor));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());
    }
    {
        auto* viewEventDate = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Event Date"));
        QVERIFY(viewEventDate);
        QCOMPARE(viewEventDate->text(), QStringLiteral("2026-05-18"));
    }

    // L1 GUI end-to-end: New entry from Travel Pass template (Date field with legacy "05/29" default)
    // opens YearMonthPickerWidget and saves "2029-05" without validation disagreement.
    {
        auto* templateButton = m_window->findChild<QPushButton*>(QStringLiteral("newTemplateButton"));
        QVERIFY(templateButton && templateButton->menu());
        auto* templateMenu = templateButton->menu();
        QMetaObject::invokeMethod(templateMenu, "aboutToShow", Qt::DirectConnection);
        auto* travelAction = templateMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Travel Pass"));
        QVERIFY(travelAction);
        travelAction->trigger();
        QApplication::processEvents();

        auto* editor = m_window->findChild<EntryEditorWidget*>();
        QVERIFY(editor);
        auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"));
        auto* ymPicker =
            editor->findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_Expiration Date"));
        auto* saveBtn = editor->findChild<QPushButton*>(QStringLiteral("editorSave"));
        QVERIFY(titleEdit && ymPicker && saveBtn);
        QCOMPARE(ymPicker->rawValue(), QStringLiteral("2029-05"));
        titleEdit->setText(QStringLiteral("Commuter Pass"));
        saveBtn->click();
        QTRY_VERIFY(!m_window->findChild<EntryEditorWidget*>());

        auto* viewExp = m_window->findChild<QLabel*>(QStringLiteral("viewCustomField_Expiration Date"));
        QVERIFY(viewExp);
        QCOMPARE(viewExp->text(), QStringLiteral("05 / 2029"));
    }
}

void TestModernGui::testAutoTypeLockOnMinimize()
{
    auto* testPlatform = dynamic_cast<AutoTypePlatformTest*>(autoType()->platform());
    QVERIFY(testPlatform);

    const bool oldLockMin = config()->get(Config::Security_LockDatabaseMinimize).toBool();
    const bool oldAsk = config()->get(Config::Security_AutoTypeAsk).toBool();
    const int oldDelay = config()->get(Config::AutoTypeDelay).toInt();
    const int oldStartDelay = config()->get(Config::AutoTypeStartDelay).toInt();
    const auto restoreConfig = qScopeGuard([&] {
        config()->set(Config::Security_LockDatabaseMinimize, oldLockMin);
        config()->set(Config::Security_AutoTypeAsk, oldAsk);
        config()->set(Config::AutoTypeDelay, oldDelay);
        config()->set(Config::AutoTypeStartDelay, oldStartDelay);
        if (m_window) {
            m_window->showNormal();
            m_window->activateWindow();
        }
    });

    config()->set(Config::Security_LockDatabaseMinimize, true);
    config()->set(Config::Security_AutoTypeAsk, false);
    config()->set(Config::AutoTypeDelay, 1);
    config()->set(Config::AutoTypeStartDelay, 100);

    QUuid entryId;
    const QString path = createDisposableVault(QStringLiteral("autotype-lock-min.kdbx"), &entryId);
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host && host->activeDatabase());
    auto* entry = host->activeDatabase()->rootGroup()->findEntryByUuid(entryId);
    QVERIFY(entry);

    // 1. Entry-level Auto-Type completes the full sequence even with lock-on-minimize enabled, then locks afterward.
    testPlatform->clearActions();
    autoType()->performAutoTypeWithSequence(entry, QStringLiteral("hello"));
    QCOMPARE(testPlatform->actionChars(), QStringLiteral("hello"));
    QTRY_COMPARE(pages->currentIndex(), 0);

    // 2. Explicit lock() during an active Auto-Type still aborts immediately and prevents typing.
    m_window->showNormal();
    m_window->activateWindow();
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    entry = host->activeDatabase()->rootGroup()->findEntryByUuid(entryId);
    QVERIFY(entry);

    testPlatform->clearActions();
    QTimer::singleShot(250, m_window.get(), [this] { m_window->lock(); });
    autoType()->performAutoTypeWithSequence(entry, QStringLiteral("{DELAY 1200}hello"));
    QVERIFY(autoType()->isAborted());
    QVERIFY(testPlatform->actionChars().isEmpty());
    QCOMPARE(pages->currentIndex(), 0);

    // 3. Manual minimize outside Auto-Type still locks immediately.
    m_window->showNormal();
    m_window->activateWindow();
    m_window->openDatabase(path, QStringLiteral("disposable"));
    QTRY_COMPARE(pages->currentIndex(), 1);
    m_window->hideWindow();
    QCOMPARE(pages->currentIndex(), 0);
}

void TestModernGui::testDisconnectAllBrowsersCleansCreatedKeysAndMarksDirtyOnCancel()
{
#ifndef KPXC_FEATURE_BROWSER
    QSKIP("Browser integration disabled");
#else
    const bool oldBrowserEnabled = browserSettings()->isEnabled();
    const bool oldAutoSave = config()->get(Config::AutoSaveAfterEveryChange).toBool();
    const auto restore = qScopeGuard([&] {
        browserSettings()->setEnabled(oldBrowserEnabled);
        config()->set(Config::AutoSaveAfterEveryChange, oldAutoSave);
        MessageBox::setNextAnswer(MessageBox::NoButton);
    });
    browserSettings()->setEnabled(true);
    config()->set(Config::AutoSaveAfterEveryChange, false);

    QUuid entryId;
    const QString path = createDisposableVault(QStringLiteral("disconnect-browsers.kdbx"), &entryId);
    QVERIFY(!path.isEmpty());
    m_window->openDatabase(path, QStringLiteral("disposable"));
    auto* pages = m_window->findChild<QStackedWidget*>();
    QVERIFY(pages);
    QTRY_COMPARE(pages->currentIndex(), 1);

    auto* host = GuiFrontendHost::activeHost();
    QVERIFY(host && host->activeDatabase());
    auto db = host->activeDatabase();
    auto* cd = db->metadata()->customData();

    const QString key1 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("clientA"));
    const QString created1 = CustomData::getKeyWithPrefix(CustomData::Created, QStringLiteral("clientA"));
    const QString key2 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("clientB"));
    const QString created2 = CustomData::getKeyWithPrefix(CustomData::Created, QStringLiteral("clientB"));
    cd->set(key1, QStringLiteral("pubA"));
    cd->set(created1, QStringLiteral("2026-01-01T00:00:00Z"));
    cd->set(key2, QStringLiteral("pubB"));
    cd->set(created2, QStringLiteral("2026-01-02T00:00:00Z"));
    QVERIFY(m_window->save());
    QVERIFY(!db->isModified());

    auto* saveAction = m_window->findChild<QAction*>(QStringLiteral("actionSaveDatabase"));
    QVERIFY(saveAction);
    QVERIFY(!saveAction->isEnabled());

    // Open Database Settings, disconnect all browsers, then cancel via discard().
    m_window->openDatabaseSettings(0, 0);
    auto* settings = m_window->findChild<DatabaseSettingsDialog*>();
    QVERIFY(settings);
    QTRY_VERIFY(settings->isVisible());

    auto* disconnectBtn = settings->findChild<QPushButton*>(QStringLiteral("removeSharedEncryptionKeys"));
    QVERIFY(disconnectBtn);
    QVERIFY(disconnectBtn->isEnabled());

    MessageBox::setNextAnswer(MessageBox::Yes);
    QTimer infoDismissTimer;
    infoDismissTimer.setInterval(10);
    connect(&infoDismissTimer, &QTimer::timeout, this, [] {
        if (auto* msgBox = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            msgBox->accept();
        }
    });
    infoDismissTimer.start();
    disconnectBtn->click();
    infoDismissTimer.stop();

    QVERIFY(!cd->contains(key1));
    QVERIFY(!cd->contains(created1));
    QVERIFY(!cd->contains(key2));
    QVERIFY(!cd->contains(created2));
    const auto tombstones = CustomData::parseDeletedCustomData(cd->value(CustomData::DeletedCustomData));
    QVERIFY(tombstones.contains(key1));
    QVERIFY(tombstones.contains(created1));
    QVERIFY(tombstones.contains(key2));
    QVERIFY(tombstones.contains(created2));

    // Closing the dialog via Cancel still enables the Save action because the vault has unsaved edits.
    emit settings->rejected();
    QTRY_VERIFY(saveAction->isEnabled());
    QTRY_VERIFY(!m_window->findChild<DatabaseSettingsDialog*>());

    // With AutoSaveAfterEveryChange enabled, closing via Cancel persists the deletion automatically.
    config()->set(Config::AutoSaveAfterEveryChange, true);
    m_window->openDatabaseSettings(0, 0);
    settings = m_window->findChild<DatabaseSettingsDialog*>();
    QVERIFY(settings);
    QTRY_VERIFY(settings->isVisible());
    emit settings->rejected();
    QTRY_VERIFY(!db->isModified());
#endif
}

void TestModernGui::testMasterKeySyncConfirmationAndReporting()
{
    const QString serverPath = m_dir.filePath(QStringLiteral("key-sync-server.kdbx"));
    const QString localPath = m_dir.filePath(QStringLiteral("key-sync-local.kdbx"));
    const QString dlScriptPath = m_dir.filePath(QStringLiteral("key-sync-dl.sh"));
    const QString ulScriptPath = m_dir.filePath(QStringLiteral("key-sync-ul.sh"));

    auto writeScript = [](const QString& scriptPath, const QString& body) {
        QFile f(scriptPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return false;
        }
        f.write(body.toUtf8());
        f.close();
        return f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    };
    QVERIFY(writeScript(dlScriptPath, QStringLiteral("#!/bin/sh\ncp '%1' \"$1\"\n").arg(serverPath)));
    QVERIFY(writeScript(ulScriptPath, QStringLiteral("#!/bin/sh\ncp \"$1\" '%1'\n").arg(serverPath)));

    auto makeKey = [](const QString& pw) {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(pw));
        return key;
    };
    auto fastAes4 = []() {
        auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX4);
        kdf->setRounds(1);
        return kdf;
    };

    const auto keyOld = makeKey(QStringLiteral("old-key-pw"));
    const auto keyRemoteNew = makeKey(QStringLiteral("remote-new-pw"));
    const auto keyLocalNewer = makeKey(QStringLiteral("local-newer-pw"));

    auto localDb = QSharedPointer<Database>::create();
    localDb->changeKdf(fastAes4());
    QVERIFY(localDb->setKey(keyOld, true, true));
    auto* localEntry = new Entry;
    localEntry->setUuid(QUuid::createUuid());
    localEntry->setTitle(QStringLiteral("Shared Entry"));
    localEntry->setGroup(localDb->rootGroup());
    const QDateTime tOld = QDateTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC);
    localDb->metadata()->setDatabaseKeyChanged(tOld);
    QVERIFY(localDb->saveAs(localPath));

    {
        RemoteSettings remoteSettings(localDb);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("KeySync");
        params->downloadCommand = QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(dlScriptPath);
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("\"%1\" {TEMP_DATABASE}").arg(ulScriptPath);
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        RemoteSyncState::approveCommand(localPath, *params, localDb);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }
    QVERIFY(localDb->save());
    {
        RemoteSettings remoteSettings(localDb);
        const auto* params = remoteSettings.getRemoteParams(QStringLiteral("KeySync"));
        QVERIFY(params);
        RemoteSyncState::approveCommand(localPath, *params, localDb);
        qDeleteAll(remoteSettings.getAllRemoteParams());
    }

    // Create remote copy with a newer master key.
    QFile::remove(serverPath);
    QVERIFY(QFile::copy(localPath, serverPath));
    {
        Database serverDb;
        QVERIFY(serverDb.open(serverPath, keyOld));
        QVERIFY(serverDb.setKey(keyRemoteNew, false, true));
        serverDb.metadata()->setDatabaseKeyChanged(tOld.addSecs(60));
        QVERIFY(serverDb.save());
    }

    auto driveUnlockAndConfirm = [&](const QString& unlockPassword,
                                     bool acceptConfirm,
                                     const QString& expectedSubstring,
                                     bool& sawConfirmDialog) {
        sawConfirmDialog = false;
        auto* timer = new QTimer(this);
        timer->setInterval(10);
        auto unlocked = QSharedPointer<bool>::create(false);
        connect(timer, &QTimer::timeout, this, [&, timer, unlocked, unlockPassword, acceptConfirm, expectedSubstring] {
            QWidget* modal = QApplication::activeModalWidget();
            if (!modal) {
                return;
            }
            if (!*unlocked && modal->objectName() == QStringLiteral("classicUnlockDialog")) {
                auto* pwWidget = modal->findChild<QWidget*>(QStringLiteral("editPassword"));
                QVERIFY(pwWidget);
                auto* lineEdit = pwWidget->findChild<QLineEdit*>();
                QVERIFY(lineEdit);
                lineEdit->setText(unlockPassword);
                auto* buttonBox = modal->findChild<QDialogButtonBox*>(QStringLiteral("buttonBox"));
                QVERIFY(buttonBox);
                auto* okBtn = buttonBox->button(QDialogButtonBox::Ok);
                QVERIFY(okBtn);
                *unlocked = true;
                okBtn->click();
                return;
            }
            if (auto* box = qobject_cast<QMessageBox*>(modal)) {
                sawConfirmDialog = true;
                QCOMPARE(box->textFormat(), Qt::PlainText);
                QCOMPARE(box->icon(), QMessageBox::Warning);
                QCOMPARE(box->defaultButton(), box->button(QMessageBox::Cancel));
                QVERIFY2(box->text().contains(expectedSubstring), qPrintable(box->text()));
                timer->stop();
                auto* btn = box->button(acceptConfirm ? QMessageBox::Ok : QMessageBox::Cancel);
                QVERIFY(btn);
                btn->click();
            }
        });
        timer->start();
        return timer;
    };

    // 1. Cancel on UseRemote leaves local key unchanged.
    bool sawConfirm = false;
    QTimer* t1 =
        driveUnlockAndConfirm(QStringLiteral("remote-new-pw"), false, QStringLiteral("local database"), sawConfirm);
    const auto canceledRes = ClassicBridge::syncWithRemote(
        m_window.get(), localDb, QStringLiteral("KeySync"), [&](QString*) { return localDb->save(); });
    t1->stop();
    t1->deleteLater();
    QVERIFY(sawConfirm);
    QVERIFY(canceledRes.canceled);
    QVERIFY(!canceledRes.success);
    QVERIFY(!canceledRes.localKeyUpdated);
    QVERIFY(!canceledRes.remoteKeyUpdated);
    {
        Database check;
        QVERIFY(check.open(localPath, keyOld));
    }

    // 2. Accept on UseRemote updates local master key and sets localKeyUpdated.
    sawConfirm = false;
    QTimer* t2 =
        driveUnlockAndConfirm(QStringLiteral("remote-new-pw"), true, QStringLiteral("local database"), sawConfirm);
    const auto useRemoteRes = ClassicBridge::syncWithRemote(
        m_window.get(), localDb, QStringLiteral("KeySync"), [&](QString*) { return localDb->save(); });
    t2->stop();
    t2->deleteLater();
    QVERIFY(sawConfirm);
    QVERIFY2(useRemoteRes.success, qPrintable(useRemoteRes.errorMessage));
    QVERIFY(useRemoteRes.localKeyUpdated);
    QVERIFY(!useRemoteRes.remoteKeyUpdated);
    {
        Database check;
        QVERIFY(check.open(localPath, keyRemoteNew));
    }

    // 3. Accept on UseLocal updates remote master key and sets remoteKeyUpdated.
    QVERIFY(localDb->setKey(keyLocalNewer, false, true));
    localDb->metadata()->setDatabaseKeyChanged(tOld.addSecs(120));
    QVERIFY(localDb->save());
    sawConfirm = false;
    QTimer* t3 =
        driveUnlockAndConfirm(QStringLiteral("remote-new-pw"), true, QStringLiteral("remote server copy"), sawConfirm);
    const auto useLocalRes = ClassicBridge::syncWithRemote(
        m_window.get(), localDb, QStringLiteral("KeySync"), [&](QString*) { return localDb->save(); });
    t3->stop();
    t3->deleteLater();
    QVERIFY(sawConfirm);
    QVERIFY2(useLocalRes.success, qPrintable(useLocalRes.errorMessage));
    QVERIFY(!useLocalRes.localKeyUpdated);
    QVERIFY(useLocalRes.remoteKeyUpdated);
    {
        Database check;
        QVERIFY(check.open(serverPath, keyLocalNewer));
    }
}

#include "TestModernGui.moc"
