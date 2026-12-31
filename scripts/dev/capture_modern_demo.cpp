#include "config-keepassx-tests.h"
#include "core/Clock.h"
#include "core/Config.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "core/VaultSession.h"
#include "crypto/Crypto.h"
#include "gui/Application.h"
#include "gui/Clipboard.h"
#include "gui/remote/RemoteHandler.h"
#include "gui/remote/RemoteProcess.h"
#include "gui/remote/RemoteSettings.h"
#include "gui/remote/RemoteSyncState.h"
#include "gui2/DateFieldEditors.h"
#include "gui2/EntryEditorWidget.h"
#include "gui2/ModernReleaseUpdateHelper.h"
#include "gui2/ModernUpdateDialog.h"
#include "gui2/ModernWindow.h"
#include "gui2/PasswordGeneratorPanel.h"
#include "gui2/QuickUnlockDialog.h"
#include "gui2/TemplateEditorDialog.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include <QTabWidget>
#ifdef KPXC_FEATURE_SSHAGENT
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/OpenSSHKey.h"
#include "sshagent/OpenSSHKeyGen.h"
#endif

#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QBuffer>
#include <QCalendarWidget>
#include <QCheckBox>
#include <QComboBox>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QContextMenuEvent>
#include <QCursor>
#include <QDateEdit>
#include <QDialog>
#include <QDir>
#include <QFrame>
#include <QGroupBox>
#include <QImage>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSplitter>
#include <QStackedWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>

#include <optional>

namespace
{
    QTreeWidgetItem* findGroupByName(QTreeWidget* tree, const QString& name)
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
            if (item->text(0) == name) {
                return item;
            }
            for (int c = 0; c < item->childCount(); ++c) {
                stack.append(item->child(c));
            }
        }
        return nullptr;
    }

    QListWidgetItem* findEntryStartingWith(QListWidget* list, const QString& prefix)
    {
        if (!list) {
            return nullptr;
        }
        for (int i = 0; i < list->count(); ++i) {
            auto* item = list->item(i);
            if (item->text().startsWith(prefix)) {
                return item;
            }
        }
        return nullptr;
    }

    void pumpUi(int waitMs = 80)
    {
        QApplication::processEvents();
        QTest::qWait(waitMs);
        QApplication::processEvents();
    }

    struct CaptureRecorder
    {
        QString framesDir;
        int frameIndex = 0;

        void record(QWidget* widget, int count, int intervalMs = 200)
        {
            if (framesDir.isEmpty() || !widget) {
                pumpUi(count * intervalMs);
                return;
            }
            QDir().mkpath(framesDir);
            for (int i = 0; i < count; ++i) {
                pumpUi(intervalMs);
                const auto fileName =
                    QStringLiteral("%1/frame_%2.png").arg(framesDir).arg(frameIndex++, 4, 10, QLatin1Char('0'));
                widget->grab().save(fileName);
            }
        }

        void snap(QWidget* widget, const QString& path)
        {
            pumpUi(100);
            if (widget) {
                widget->grab().save(path);
            }
        }
    };

    QByteArray makeGitHubFaviconPng()
    {
        QImage img(32, 32, QImage::Format_ARGB32);
        img.fill(Qt::transparent);
        QPainter p(&img);
        p.setRenderHint(QPainter::Antialiasing, true);
        p.setBrush(QColor(QStringLiteral("#24292f")));
        p.setPen(Qt::NoPen);
        p.drawRoundedRect(1, 1, 30, 30, 8, 8);
        p.setPen(Qt::white);
        QFont font = p.font();
        font.setBold(true);
        font.setPointSize(10);
        p.setFont(font);
        p.drawText(QRect(0, 0, 32, 32), Qt::AlignCenter, QStringLiteral("GH"));
        p.end();

        QByteArray bytes;
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::WriteOnly);
        img.save(&buffer, "PNG");
        return bytes;
    }

    class DemoFailRemoteProcess final : public RemoteProcess
    {
    public:
        explicit DemoFailRemoteProcess(QObject* parent)
            : RemoteProcess(parent)
        {
        }

        void start(const QString&) override
        {
            m_exitCode = 1;
            m_errorOutput = QStringLiteral(
                "Connection timed out after 5000ms.\nCould not reach https://cloud.example.invalid/remote.php/dav.");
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
        int m_exitCode = 1;
        QString m_errorOutput;
    };

    QString createDemoVault(const QString& path)
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));

        auto db = QSharedPointer<Database>::create();
        if (!db->setKey(key)) {
            return QStringLiteral("Failed to set key");
        }
        db->rootGroup()->setName(QStringLiteral("Personal Vault"));

        auto* work = new Group();
        work->setUuid(QUuid::createUuid());
        work->setName(QStringLiteral("Work"));
        work->setIcon(48);
        work->setParent(db->rootGroup());

        auto* personal = new Group();
        personal->setUuid(QUuid::createUuid());
        personal->setName(QStringLiteral("Personal"));
        personal->setIcon(49);
        personal->setParent(db->rootGroup());

        auto* finance = new Group();
        finance->setUuid(QUuid::createUuid());
        finance->setName(QStringLiteral("Finance"));
        finance->setIcon(37);
        finance->setParent(db->rootGroup());

        const auto ghIconUuid = QUuid::createUuid();
        db->metadata()->addCustomIcon(ghIconUuid, makeGitHubFaviconPng(), QStringLiteral("github"));

        auto* github = new Entry();
        github->setUuid(QUuid::createUuid());
        github->setTitle(QStringLiteral("GitHub (Demo)"));
        github->setIcon(ghIconUuid);
        github->setUsername(QStringLiteral("dev@example.com"));
        github->setPassword(QStringLiteral("v9!K2#mQ7@pL4$xR8zT1wB5^yH3&cJ6*pD0(fG9)sA2_xE7+nM4=uK8/rV5?bC3~"));
        github->setUrl(QStringLiteral("https://github.com/example/demo"));
        github->setNotes(QStringLiteral("Disposable demo entry for KeePassWM."));
        github->setTags(QStringLiteral("Favorite, work, dev, 2fa"));
        github->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
        github->attributes()->set(QStringLiteral("Recovery PIN"), QStringLiteral("482910"), true);
        github->attributes()->set(QStringLiteral("SSH Key"), QStringLiteral("ed25519-demo"), false);
        github->attributes()->set(QStringLiteral("KP2A_URL_1"),
                                  QStringLiteral("https://gist.github.com/login?return_to=https%3A%2F%2Fgist.github.com"
                                                 "%2Fdemo%2F0123456789abcdef0123456789abcdef"));
        github->attributes()->set(QStringLiteral("AndroidApp1"), QStringLiteral("androidapp://com.github.android"));
        github->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("github.com"));
        github->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("dev@example.com"));
        github->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("pk_demo_gh_01"), true);
        github->attachments()->set(QStringLiteral("recovery-codes.txt"),
                                   QByteArrayLiteral("1142-8839\n5520-7741\n9031-2248\n"));
        github->setGroup(work);

        // Record one clean history revision on GitHub (Demo)
        github->beginUpdate();
        github->setNotes(QStringLiteral("Disposable demo entry for KeePassWM (updated)."));
        github->endUpdate();

        auto* cloud = new Entry();
        cloud->setUuid(QUuid::createUuid());
        cloud->setTitle(QStringLiteral("Cloud Console"));
        cloud->setIcon(3);
        cloud->setUsername(QStringLiteral("ops@example.org"));
        cloud->setPassword(QStringLiteral("C7$qM2!nB9@xT4#wP1kL"));
        cloud->setUrl(QStringLiteral("https://console.example.org"));
        cloud->setTags(QStringLiteral("work, infra"));
        cloud->setTotp(Totp::createSettings(QStringLiteral("JBSWY3DPEHPK3PXP")));
        cloud->setExpires(true);
        cloud->setExpiryTime(QDateTime::currentDateTimeUtc().addDays(21));
        cloud->setGroup(work);

        auto* legacy = new Entry();
        legacy->setUuid(QUuid::createUuid());
        legacy->setTitle(QStringLiteral("Legacy FTP"));
        legacy->setIcon(1);
        legacy->setUsername(QStringLiteral("ftp-ro"));
        legacy->setPassword(QStringLiteral("password123"));
        legacy->setTags(QStringLiteral("work, legacy"));
        legacy->setGroup(work);

        auto* stagingSftp = new Entry();
        stagingSftp->setUuid(QUuid::createUuid());
        stagingSftp->setTitle(QStringLiteral("Staging SFTP"));
        stagingSftp->setIcon(1);
        stagingSftp->setUsername(QStringLiteral("sftp-stage"));
        stagingSftp->setPassword(QStringLiteral("password123"));
        stagingSftp->setTags(QStringLiteral("work, legacy"));
        stagingSftp->setGroup(work);

        auto* expiredVpn = new Entry();
        expiredVpn->setUuid(QUuid::createUuid());
        expiredVpn->setTitle(QStringLiteral("Office VPN (Old)"));
        expiredVpn->setIcon(3);
        expiredVpn->setUsername(QStringLiteral("alex.demo"));
        expiredVpn->setPassword(QStringLiteral("VpnToken!847291"));
        expiredVpn->setExpires(true);
        expiredVpn->setExpiryTime(QDateTime::currentDateTimeUtc().addDays(-5));
        expiredVpn->setGroup(work);

        auto* wifiEntry = new Entry();
        wifiEntry->setUuid(QUuid::createUuid());
        wifiEntry->setTitle(QStringLiteral("Home Wi-Fi"));
        wifiEntry->setIcon(1);
        wifiEntry->setPassword(QStringLiteral("StudioMesh!2026"));
        wifiEntry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:wifi"));
        wifiEntry->attributes()->set(QStringLiteral("SSID"), QStringLiteral("Studio-5G"), false);
        wifiEntry->setGroup(personal);

        auto* email = new Entry();
        email->setUuid(QUuid::createUuid());
        email->setTitle(QStringLiteral("Email Account"));
        email->setIcon(19);
        email->setUsername(QStringLiteral("alex@example.net"));
        email->setPassword(QStringLiteral("P4@sW8!rT2#mN6$vB9xQ"));
        email->setUrl(QStringLiteral("https://mail.example.net"));
        email->setTags(QStringLiteral("personal"));
        email->attributes()->set(QStringLiteral("73b86_Mother's maiden name"), QStringLiteral("Smith"), false);
        email->attributes()->set(QStringLiteral("Additional Details_PIN"), QStringLiteral("1234"), true);
        email->attributes()->set(
            QStringLiteral("Contact Information_internal_email"), QStringLiteral("internal@example.net"), false);
        email->attributes()->set(QStringLiteral("c8e4d_cardholder name"), QStringLiteral("Alex Demo"), false);
        email->attributes()->set(QStringLiteral("c8e4d_expiry date"), QStringLiteral("09/28"), false);
        email->attributes()->set(QStringLiteral("c8e4d_number"), QStringLiteral("4539 1284 5509 8412"), false);
        email->attributes()->set(QStringLiteral("c8e4d_verification number"), QStringLiteral("742"), true);
        email->setGroup(personal);

        auto* templatesGroup = new Group();
        templatesGroup->setUuid(QUuid::createUuid());
        templatesGroup->setName(QStringLiteral("Templates"));
        templatesGroup->setIcon(48);
        templatesGroup->setParent(db->rootGroup());
        db->metadata()->setEntryTemplatesGroup(templatesGroup);

        auto* ccTemplate = new Entry();
        ccTemplate->setUuid(QUuid::createUuid());
        ccTemplate->setTitle(QStringLiteral("Credit Card"));
        ccTemplate->setIcon(66);
        ccTemplate->setGroup(templatesGroup);
        ccTemplate->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_Cardholder"), QStringLiteral("0"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_Cardholder"), QStringLiteral("Cardholder"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_Cardholder"), QStringLiteral("Inline"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_Card Number"), QStringLiteral("1"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_Card Number"), QStringLiteral("Card Number"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_Card Number"), QStringLiteral("Inline"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_Valid From"), QStringLiteral("2"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_Valid From"), QStringLiteral("Valid From"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_Valid From"), QStringLiteral("YearMonth"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_Expiration Date"), QStringLiteral("3"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_Expiration Date"), QStringLiteral("Expiration Date"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_Expiration Date"), QStringLiteral("YearMonth"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_CVV"), QStringLiteral("4"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_CVV"), QStringLiteral("CVV"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_CVV"), QStringLiteral("Protected Inline"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_position_PIN"), QStringLiteral("5"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_title_PIN"), QStringLiteral("PIN"));
        ccTemplate->attributes()->set(QStringLiteral("_etm_type_PIN"), QStringLiteral("Protected Inline"));

        auto* debitCard = new Entry();
        debitCard->setUuid(QUuid::createUuid());
        debitCard->setTitle(QStringLiteral("[Lloyds GBP] Debit"));
        debitCard->setIcon(66);
        debitCard->attributes()->set(QStringLiteral("_etm_template_uuid"),
                                     Tools::uuidToHex(ccTemplate->uuid()).toUpper());
        debitCard->attributes()->set(QStringLiteral("Cardholder"), QStringLiteral("ALEX DEMO"), false);
        debitCard->attributes()->set(QStringLiteral("Card Number"), QStringLiteral("4539 1284 5509 8412"), false);
        debitCard->attributes()->set(QStringLiteral("Valid From"), QStringLiteral("2024-09"), false);
        debitCard->attributes()->set(QStringLiteral("Expiration Date"), QStringLiteral("2028-09"), false);
        debitCard->attributes()->set(QStringLiteral("CVV"), QStringLiteral("742"), true);
        debitCard->attributes()->set(QStringLiteral("PIN"), QStringLiteral("5190"), true);
        debitCard->setTags(QStringLiteral("finance"));
        debitCard->setGroup(finance);

        auto* importedCcTemplate = new Entry();
        importedCcTemplate->setUuid(QUuid::createUuid());
        importedCcTemplate->setTitle(QStringLiteral("Credit card"));
        importedCcTemplate->setIcon(66);
        importedCcTemplate->setGroup(templatesGroup);
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_position_Number"), QStringLiteral("0"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_type_Number"), QStringLiteral("Inline"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_position_CVV"), QStringLiteral("1"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_type_CVV"), QStringLiteral("Protected Inline"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_position_PIN"), QStringLiteral("2"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_type_PIN"), QStringLiteral("Protected Inline"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_position_Card holder"), QStringLiteral("3"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_type_Card holder"), QStringLiteral("Inline"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_position_@exp_date"), QStringLiteral("4"));
        importedCcTemplate->attributes()->set(QStringLiteral("_etm_type_@exp_date"), QStringLiteral("Date"));

        auto* importedCard = new Entry();
        importedCard->setUuid(QUuid::createUuid());
        importedCard->setTitle(QStringLiteral("[Imported 1P] Visa"));
        importedCard->setIcon(66);
        importedCard->attributes()->set(QStringLiteral("_etm_template_uuid"),
                                        Tools::uuidToHex(importedCcTemplate->uuid()).toUpper());
        importedCard->attributes()->set(QStringLiteral("Number"), QStringLiteral("5555 4444 3333 2222"), false);
        importedCard->attributes()->set(QStringLiteral("CVV"), QStringLiteral("123"), true);
        importedCard->attributes()->set(QStringLiteral("PIN"), QStringLiteral("4567"), true);
        importedCard->attributes()->set(QStringLiteral("Card holder"), QStringLiteral("ALEX DEMO"), false);
        importedCard->attributes()->set(QStringLiteral("@exp_date"), QStringLiteral("202905"), false);
        importedCard->setTags(QStringLiteral("finance"));
        importedCard->setGroup(finance);

#ifdef KPXC_FEATURE_SSHAGENT
        auto* sshTemplate = new Entry();
        sshTemplate->setUuid(QUuid::createUuid());
        sshTemplate->setTitle(QStringLiteral("SSH Key"));
        sshTemplate->setIcon(30);
        sshTemplate->setGroup(templatesGroup);
        sshTemplate->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_position_Key Type"), QStringLiteral("0"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_title_Key Type"), QStringLiteral("Key Type"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_type_Key Type"), QStringLiteral("Inline"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_position_Fingerprint"), QStringLiteral("1"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_title_Fingerprint"), QStringLiteral("Fingerprint"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_type_Fingerprint"), QStringLiteral("Inline"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_position_Public Key"), QStringLiteral("2"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_title_Public Key"), QStringLiteral("Public Key"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_type_Public Key"), QStringLiteral("Multiline"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_position_Password"), QStringLiteral("3"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_title_Password"), QStringLiteral("Passphrase"));
        sshTemplate->attributes()->set(QStringLiteral("_etm_type_Password"), QStringLiteral("Protected Inline"));

        OpenSSHKey demoSshKey;
        if (OpenSSHKeyGen::generateEd25519(demoSshKey)) {
            demoSshKey.setComment(QStringLiteral("alex@workstation"));
            QString pemText = demoSshKey.privateKey();
            QByteArray pemBytes = pemText.toUtf8();
            pemText.fill(QChar(0));

            auto* deployKey = new Entry();
            deployKey->setUuid(QUuid::createUuid());
            deployKey->setTitle(QStringLiteral("GitHub Deploy Key"));
            deployKey->setIcon(30);
            deployKey->setUsername(QStringLiteral("git"));
            deployKey->setUrl(QStringLiteral("https://github.com"));
            deployKey->setTags(QStringLiteral("work, dev"));
            deployKey->attributes()->set(QStringLiteral("_etm_template_uuid"),
                                         Tools::uuidToHex(sshTemplate->uuid()).toUpper());
            deployKey->attributes()->set(QStringLiteral("Key Type"), demoSshKey.type(), false);
            deployKey->attributes()->set(QStringLiteral("Fingerprint"), demoSshKey.fingerprint(), false);
            deployKey->attributes()->set(QStringLiteral("Public Key"), demoSshKey.publicKey().trimmed(), false);
            deployKey->attachments()->set(QStringLiteral("id_ed25519"), pemBytes);
            pemBytes.fill('\0');

            KeeAgentSettings sshSettings;
            sshSettings.setAllowUseOfSshKey(true);
            sshSettings.setAddAtDatabaseOpen(true);
            sshSettings.setRemoveAtDatabaseClose(true);
            sshSettings.setSelectedType(QStringLiteral("attachment"));
            sshSettings.setAttachmentName(QStringLiteral("id_ed25519"));
            sshSettings.toEntry(deployKey);

            deployKey->setGroup(work);
        }
        demoSshKey.clearPrivate();
#endif

        RemoteSettings remoteSettings(db);
        auto* params = new RemoteParams;
        params->name = QStringLiteral("Nextcloud");
        params->downloadCommand = QStringLiteral("demo-download");
        params->downloadTimeoutMsec = 5000;
        params->uploadCommand = QStringLiteral("demo-upload");
        params->uploadTimeoutMsec = 5000;
        remoteSettings.addRemoteParams(params);
        remoteSettings.saveSettings();
        const auto paramsCleanup = qScopeGuard([&remoteSettings] { qDeleteAll(remoteSettings.getAllRemoteParams()); });

        QString error;
        if (!db->saveAs(path, Database::Atomic, {}, &error)) {
            return error;
        }
        RemoteSyncState::approveCommand(path, *params, db);
        return {};
    }
    void captureUpdateShots(ModernWindow& window,
                            CaptureRecorder& rec,
                            const QString& stablePng,
                            const QString& previewsPng,
                            const QString& bannerPng)
    {
#ifdef KPXC_FEATURE_UPDATES
        ModernReleaseUpdateHelper::ReleaseCatalog catalog;
        ModernReleaseUpdateHelper::ReleaseInfo stableNew;
        stableNew.channel = ModernReleaseUpdateHelper::ReleaseChannel::Stable;
        stableNew.tagName = QStringLiteral("2.8.0-wm.4");
        stableNew.versionName = QStringLiteral("2.8.0-wm.4");
        stableNew.buildNumber = 4;
        stableNew.commitSha = QStringLiteral("1111111222222233333333444444445555555566");
        stableNew.publishedAt = QDateTime::fromString(QStringLiteral("2026-12-20T12:00:00Z"), Qt::ISODate).toUTC();
        stableNew.htmlUrl =
            QUrl(QStringLiteral("https://github.com/wmdanor/keepasswm-desktop/releases/tag/2.8.0-wm.4"));
        stableNew.appImageAsset.name = QStringLiteral("KeePassWM-2.8.0-wm.4-x86_64.AppImage");
        stableNew.appImageAsset.size = 54 * 1024 * 1024;
        stableNew.hasSigningAssets = true;
        stableNew.installState = ModernReleaseUpdateHelper::ReleaseInstallState::UpdateAvailable;
        stableNew.bodyPlainSummary = QStringLiteral("Adds signed Ed25519 AppImage updates and PR preview installs.");

        ModernReleaseUpdateHelper::ReleaseInfo stableCur = stableNew;
        stableCur.tagName = QStringLiteral("2.8.0-wm.3");
        stableCur.versionName = QStringLiteral("2.8.0-wm.3");
        stableCur.buildNumber = 3;
        stableCur.commitSha = QStringLiteral("9704bf1");
        stableCur.installState = ModernReleaseUpdateHelper::ReleaseInstallState::Installed;
        stableCur.bodyPlainSummary = QStringLiteral("Current installed stable build.");

        ModernReleaseUpdateHelper::ReleaseInfo stableOld = stableNew;
        stableOld.tagName = QStringLiteral("2.8.0-wm.2");
        stableOld.versionName = QStringLiteral("2.8.0-wm.2");
        stableOld.buildNumber = 2;
        stableOld.commitSha = QStringLiteral("c487072");
        stableOld.installState = ModernReleaseUpdateHelper::ReleaseInstallState::OlderBuild;
        stableOld.bodyPlainSummary = QStringLiteral("Previous stable release available for rollback.");

        ModernReleaseUpdateHelper::ReleaseInfo preview;
        preview.channel = ModernReleaseUpdateHelper::ReleaseChannel::Preview;
        preview.tagName = QStringLiteral("pr-34");
        preview.prNumber = 34;
        preview.prTitle = QStringLiteral("Fix Wayland Auto-Type Shift Latch");
        preview.versionName = QStringLiteral("2.8.0-wm.0-pr.34.12");
        preview.buildNumber = 12;
        preview.commitSha = QStringLiteral("764d22d");
        preview.publishedAt = QDateTime::fromString(QStringLiteral("2026-12-20T14:00:00Z"), Qt::ISODate).toUTC();
        preview.htmlUrl = QUrl(QStringLiteral("https://github.com/wmdanor/keepasswm-desktop/pull/34"));
        preview.appImageAsset.name = QStringLiteral("KeePassWM-pr-34-x86_64.AppImage");
        preview.appImageAsset.size = 55 * 1024 * 1024;
        preview.hasSigningAssets = true;
        preview.installState = ModernReleaseUpdateHelper::ReleaseInstallState::SwitchChannel;
        preview.bodyPlainSummary = QStringLiteral("Fixes Shift-latching on KDE/KWin Wayland portals.");

        catalog.stableReleases = {stableNew, stableCur, stableOld};
        catalog.previewReleases = {preview};
        catalog.latestStable = stableNew;
        catalog.hasStableUpdate = true;

        ModernReleaseUpdateHelper::CurrentAppIdentity id;
        id.version = QStringLiteral("2.8.0-wm.3");
        id.buildNumber = 3;
        id.channel = QStringLiteral("stable");
        id.releaseTag = QStringLiteral("2.8.0-wm.3");
        id.commitSha = QStringLiteral("9704bf1");
        id.runningFromAppImage = true;
        id.appImageWritable = true;
        id.appImagePath = QStringLiteral("/home/user/Applications/KeePassWM.AppImage");
        id.pinnedEd25519PubKey = QByteArray(32, '\x42');
        id.pinnedPreviewEd25519PubKey = QByteArray(32, '\x43');
        id.arch = QStringLiteral("x86_64");

        QPointer<ModernUpdateDialog> dlg = new ModernUpdateDialog(&window, false);
        dlg->setCatalogForTesting(catalog, id);
        dlg->show();
        pumpUi(100);
        rec.snap(dlg.data(), stablePng);
        if (auto* tabs = dlg->findChild<QTabWidget*>(QStringLiteral("updateChannelTabs"))) {
            tabs->setCurrentIndex(1);
            pumpUi(100);
            rec.snap(dlg.data(), previewsPng);
        }
        dlg->close();
        delete dlg.data();
        pumpUi(60);

        QMetaObject::invokeMethod(&window,
                                  "showUpdateBanner",
                                  Qt::DirectConnection,
                                  Q_ARG(QString, QStringLiteral("2.8.0-wm.4")),
                                  Q_ARG(QString, QStringLiteral("2.8.0-wm.4")),
                                  Q_ARG(QString, QStringLiteral("Signed stable AppImage update is ready to install.")));
        pumpUi(100);
        rec.snap(&window, bannerPng);
        if (auto* dismissBtn = window.findChild<QPushButton*>(QStringLiteral("updateBannerDismissButton"))) {
            dismissBtn->click();
            pumpUi(60);
        }
#else
        Q_UNUSED(window);
        Q_UNUSED(rec);
        Q_UNUSED(stablePng);
        Q_UNUSED(previewsPng);
        Q_UNUSED(bannerPng);
#endif
    }

    bool isDescendantOfNamed(const QWidget* widget, const QString& ancestorName)
    {
        for (const QWidget* p = widget; p; p = p->parentWidget()) {
            if (p->objectName() == ancestorName) {
                return true;
            }
        }
        return false;
    }

    void auditWidgetLayout(QWidget* root, const QString& sceneName, QStringList& failures, bool expectThreePane = false)
    {
        if (!root || !root->isVisible()) {
            failures.append(QStringLiteral("[%1] Root widget is null or not visible").arg(sceneName));
            return;
        }
        pumpUi(40);
        const QSize rootSize = root->size();
        if (rootSize.width() <= 0 || rootSize.height() <= 0) {
            failures.append(QStringLiteral("[%1] Invalid root size %2x%3")
                                .arg(sceneName)
                                .arg(rootSize.width())
                                .arg(rootSize.height()));
            return;
        }

        // 1. Zero unexpected horizontal scrollbars or horizontal content overflow inside scroll areas.
        for (auto* area : root->findChildren<QAbstractScrollArea*>()) {
            if (!area->isVisible()) {
                continue;
            }
            const QString areaName = area->objectName().isEmpty() ? QString::fromLatin1(area->metaObject()->className())
                                                                  : area->objectName();
            // quickFilterChipScroll intentionally scrolls horizontally when many chips are present.
            if (areaName == QStringLiteral("quickFilterChipScroll")) {
                continue;
            }
            if (auto* hbar = area->horizontalScrollBar(); hbar && hbar->isVisible()) {
                failures.append(QStringLiteral("[%1] Unexpected visible horizontal scrollbar on '%2' (max=%3)")
                                    .arg(sceneName, areaName)
                                    .arg(hbar->maximum()));
            }
            if (auto* scroll = qobject_cast<QScrollArea*>(area); scroll && scroll->widget() && scroll->viewport()) {
                const int contentW = scroll->widget()->width();
                const int viewportW = scroll->viewport()->width();
                if (viewportW > 0 && contentW > viewportW + 2) {
                    failures.append(
                        QStringLiteral("[%1] Horizontal overflow in QScrollArea '%2': content=%3px > viewport=%4px")
                            .arg(sceneName, areaName)
                            .arg(contentW)
                            .arg(viewportW));
                }
            }
        }

        // 2. Three-pane splitter health on unlocked vault scenes.
        if (expectThreePane) {
            auto* splitter = root->findChild<QSplitter*>();
            if (!splitter || !splitter->isVisible()) {
                failures.append(
                    QStringLiteral("[%1] Missing visible QSplitter in three-pane vault view").arg(sceneName));
            } else {
                const auto sizes = splitter->sizes();
                if (sizes.size() < 3) {
                    failures.append(
                        QStringLiteral("[%1] Expected 3 splitter panes, found %2").arg(sceneName).arg(sizes.size()));
                } else {
                    for (int i = 0; i < 3; ++i) {
                        if (sizes.at(i) < 120) {
                            failures.append(QStringLiteral("[%1] Splitter pane %2 is crushed (%3px < 120px)")
                                                .arg(sceneName)
                                                .arg(i)
                                                .arg(sizes.at(i)));
                        }
                    }
                }
                const QPoint topLeft = splitter->mapTo(root, QPoint(0, 0));
                if (topLeft.x() + splitter->width() > root->width() + 2) {
                    failures.append(QStringLiteral("[%1] Splitter overflows window width (%2 > %3)")
                                        .arg(sceneName)
                                        .arg(topLeft.x() + splitter->width())
                                        .arg(root->width()));
                }
            }
        }

        // 3. No crushed (zero-sized) or horizontally clipped visible interactive controls.
        const auto checkControls = [&](const auto& widgets) {
            for (auto* w : widgets) {
                if (!w || !w->isVisible() || isDescendantOfNamed(w, QStringLiteral("quickFilterChipScroll"))) {
                    continue;
                }
                // Skip internal child buttons of QLineEdit/QSpinBox/QScrollBar/QComboBox.
                if (qobject_cast<QLineEdit*>(w->parentWidget()) || qobject_cast<QScrollBar*>(w->parentWidget())) {
                    continue;
                }
                const QString wName =
                    w->objectName().isEmpty() ? QString::fromLatin1(w->metaObject()->className()) : w->objectName();
                if (w->width() < 10 || w->height() < 10) {
                    failures.append(QStringLiteral("[%1] Crushed visible control '%2' (%3x%4)")
                                        .arg(sceneName, wName)
                                        .arg(w->width())
                                        .arg(w->height()));
                    continue;
                }
                const QWidget* clipHost = root;
                for (const QWidget* p = w->parentWidget(); p && p != root; p = p->parentWidget()) {
                    if (const auto* area = qobject_cast<const QAbstractScrollArea*>(p); area && area->viewport()) {
                        clipHost = area->viewport();
                        break;
                    }
                }
                const QPoint pos = w->mapTo(clipHost, QPoint(0, 0));
                const int rightEdge = pos.x() + w->width();
                if (pos.x() < -2 || rightEdge > clipHost->width() + 2) {
                    failures.append(QStringLiteral("[%1] Control '%2' clipped horizontally (x=%3..%4, host width=%5)")
                                        .arg(sceneName, wName)
                                        .arg(pos.x())
                                        .arg(rightEdge)
                                        .arg(clipHost->width()));
                }
            }
        };
        checkControls(root->findChildren<QPushButton*>());
        checkControls(root->findChildren<QLineEdit*>());
        checkControls(root->findChildren<QComboBox*>());
        checkControls(root->findChildren<QToolButton*>());
    }
} // namespace

int main(int argc, char* argv[])
{
    qputenv("KEEPASSXC_DISABLE_AUTO_UPDATE_CHECK", "1");
    Application app(argc, argv);
    app.setApplicationName(QStringLiteral("KeePassXC-DemoCapture"));
    app.setApplicationVersion(KEEPASSXC_VERSION);
    app.setQuitOnLastWindowClosed(false);
    app.setAttribute(Qt::AA_Use96Dpi, true);

    QCommandLineParser parser;
    parser.addHelpOption();
    QCommandLineOption themeOpt(
        QStringLiteral("theme"), QStringLiteral("light or dark"), QStringLiteral("theme"), QStringLiteral("light"));
    QCommandLineOption outOpt(QStringLiteral("out"), QStringLiteral("Output directory"), QStringLiteral("dir"));
    QCommandLineOption framesOpt(QStringLiteral("frames"), QStringLiteral("Frames directory"), QStringLiteral("dir"));
    QCommandLineOption checkLayoutOpt(
        QStringLiteral("check-layout"),
        QStringLiteral("Fail with non-zero exit code if layout/overflow/clipping checks detect regressions"));
    parser.addOption(themeOpt);
    parser.addOption(outOpt);
    parser.addOption(framesOpt);
    parser.addOption(checkLayoutOpt);
    parser.process(app);

    const auto theme = parser.value(themeOpt);
    const auto outDir = parser.value(outOpt);
    const auto framesDir = parser.value(framesOpt);
    const bool checkLayout = parser.isSet(checkLayoutOpt);
    QStringList layoutFailures;
    if (outDir.isEmpty()) {
        qWarning("--out is required");
        return 1;
    }
    QDir().mkpath(outDir);

    if (!Crypto::init()) {
        qWarning("Crypto::init failed");
        return 1;
    }

    QTemporaryDir tempDir;
    if (!tempDir.isValid()) {
        qWarning("Failed to create temp dir");
        return 1;
    }

    const auto cfgPath = tempDir.filePath(QStringLiteral("demo.ini"));
    Config::createConfigFromFile(cfgPath, cfgPath);
    config()->set(Config::GUI_ApplicationTheme, theme);
    config()->set(Config::GUI_Interface, QStringLiteral("modern"));
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->set(Config::AutoSaveOnExit, false);
    config()->set(Config::UseAtomicSaves, false);
    config()->set(Config::Security_ClearClipboard, true);
    config()->set(Config::Security_ClearClipboardTimeout, 10);
    config()->set(Config::Security_NoConfirmMoveEntryToRecycleBin, true);
    config()->set(Config::RememberLastDatabases, true);

    app.applyTheme();
    Application::bootstrap();

    const auto vaultPath = tempDir.filePath(QStringLiteral("DemoVault.kdbx"));
    const auto vaultError = createDemoVault(vaultPath);
    if (!vaultError.isEmpty()) {
        qWarning("Failed to create demo vault: %s", qPrintable(vaultError));
        return 1;
    }
    const auto secondVaultPath = tempDir.filePath(QStringLiteral("TeamVault.kdbx"));
    const auto secondError = createDemoVault(secondVaultPath);
    if (!secondError.isEmpty()) {
        qWarning("Failed to create second demo vault: %s", qPrintable(secondError));
        return 1;
    }
    {
        auto syncRec = RemoteSyncState::loadForDatabase(vaultPath);
        syncRec.lastProfile = QStringLiteral("Nextcloud");
        RemoteSyncState::ProfileRecord profRec = syncRec.profiles.value(QStringLiteral("Nextcloud"));
        profRec.lastSyncEpochSec = Clock::currentDateTimeUtc().toSecsSinceEpoch() - 300;
        profRec.syncedFileSha256 = RemoteSyncState::computeFileSha256(vaultPath);
        profRec.lastOutcome = QStringLiteral("pushed");
        syncRec.profiles.insert(QStringLiteral("Nextcloud"), profRec);
        RemoteSyncState::saveForDatabase(vaultPath, syncRec);
    }
    config()->set(Config::LastDatabases, QStringList{vaultPath, secondVaultPath});

    ModernWindow window(true);
    window.resize(1180, 740);
    window.show();
    window.activateWindow();
    Q_UNUSED(QTest::qWaitForWindowActive(&window));
    pumpUi(100);

    CaptureRecorder rec{framesDir};

    auto selectDemoEntry = [&window]() {
        auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"));
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (groups) {
            groups->expandAll();
            if (auto* allItems = findGroupByName(groups, QStringLiteral("All Items"))) {
                groups->setCurrentItem(allItems);
            }
        }
        pumpUi(60);
        if (entries) {
            entries->clearSelection();
            if (auto* ghItem = findEntryStartingWith(entries, QStringLiteral("GitHub (Demo)"))) {
                entries->setCurrentItem(ghItem, QItemSelectionModel::ClearAndSelect);
            }
        }
        pumpUi(80);
    };

    // Websites & apps card in the detail view and in the editor
    auto captureLinkShots = [&window, &rec](const QString& detailOut, const QString& editOut) {
        const auto snapScrolledTo = [&](const QString& name, const QString& outPath) {
            auto* target = window.findChild<QWidget*>(name);
            for (auto* p = target ? target->parentWidget() : nullptr; p; p = p->parentWidget()) {
                if (auto* scroll = qobject_cast<QScrollArea*>(p)) {
                    scroll->ensureWidgetVisible(target, 0, 220);
                    pumpUi(80);
                    break;
                }
            }
            rec.snap(&window, outPath);
        };
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (entries) {
            entries->clearSelection();
            if (auto* item = findEntryStartingWith(entries, QStringLiteral("GitHub (Demo)"))) {
                entries->setCurrentItem(item, QItemSelectionModel::ClearAndSelect);
            }
        }
        pumpUi(80);
        snapScrolledTo(QStringLiteral("viewLinkValue"), detailOut);
        if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
            editBtn->click();
        }
        pumpUi(80);
        snapScrolledTo(QStringLiteral("editorLinkInput"), editOut);
        if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
            cancelBtn->click();
        }
        pumpUi(60);
    };

    auto captureCustomFieldsEditShot = [&window, &rec](const QString& outPath) {
        auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"));
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (groups) {
            groups->expandAll();
            if (auto* allItems = findGroupByName(groups, QStringLiteral("All Items"))) {
                groups->setCurrentItem(allItems);
            }
        }
        pumpUi(60);
        if (entries) {
            entries->clearSelection();
            if (auto* emailItem = findEntryStartingWith(entries, QStringLiteral("Email Account"))) {
                entries->setCurrentItem(emailItem, QItemSelectionModel::ClearAndSelect);
            }
        }
        pumpUi(80);
        if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
            editBtn->click();
        }
        pumpUi(80);
        if (auto* editor = window.findChild<EntryEditorWidget*>()) {
            auto* list = editor->findChild<QListWidget*>(QStringLiteral("customFieldsList"));
            auto* listFrame = editor->findChild<QFrame*>(QStringLiteral("customFieldsListFrame"));
            if (auto* scroll = editor->findChild<QScrollArea*>()) {
                if (listFrame) {
                    scroll->ensureWidgetVisible(listFrame, 0, 24);
                    scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->value() + 40);
                }
            }
            pumpUi(80);
            if (list && list->count() >= 2) {
                list->setCurrentRow(1);
                pumpUi(40);
                const QPoint hoverPt = list->visualItemRect(list->item(0)).center();
                QCursor::setPos(list->viewport()->mapToGlobal(hoverPt));
                QTest::mouseMove(list->viewport(), hoverPt);
                list->viewport()->update();
            }
        }
        rec.snap(&window, outPath);
        if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
            cancelBtn->click();
        }
        pumpUi(60);
    };

#ifdef KPXC_FEATURE_SSHAGENT
    auto captureSshKeyShots = [&window,
                               &rec](const QString& detailOut, const QString& cardOut, const QString& editOut) {
        auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"));
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (groups) {
            groups->expandAll();
            if (auto* allItems = findGroupByName(groups, QStringLiteral("All Items"))) {
                groups->setCurrentItem(allItems);
            }
        }
        pumpUi(60);
        if (entries) {
            entries->clearSelection();
            if (auto* sshItem = findEntryStartingWith(entries, QStringLiteral("GitHub Deploy Key"))) {
                entries->setCurrentItem(sshItem, QItemSelectionModel::ClearAndSelect);
            }
        }
        pumpUi(80);
        rec.snap(&window, detailOut);
        if (auto* sshCard = window.findChild<QFrame*>(QStringLiteral("detailSshKeyCard"))) {
            QWidget* p = sshCard->parentWidget();
            while (p) {
                if (auto* scroll = qobject_cast<QScrollArea*>(p)) {
                    scroll->ensureWidgetVisible(sshCard, 0, 24);
                    scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
                    pumpUi(80);
                    break;
                }
                p = p->parentWidget();
            }
            rec.snap(&window, cardOut);
        }
        if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
            editBtn->click();
        }
        pumpUi(80);
        rec.snap(&window, editOut);
        if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
            cancelBtn->click();
        }
        pumpUi(60);
    };
#endif

    auto maybeAudit = [&](QWidget* target, const QString& scene, bool expectThreePane = false) {
        if (checkLayout) {
            auditWidgetLayout(target, scene, layoutFailures, expectThreePane);
        }
    };

    auto captureCardDateShots = [&window, &rec, &maybeAudit, &outDir](const QString& cardViewOut,
                                                                      const QString& cardEditOut,
                                                                      const QString& identityEditOut,
                                                                      const QString& themeTag) {
        auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"));
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (groups) {
            if (auto* allItems = findGroupByName(groups, QStringLiteral("All Items"))) {
                groups->setCurrentItem(allItems);
            }
        }
        pumpUi(60);
        if (entries) {
            if (auto* cardItem = findEntryStartingWith(entries, QStringLiteral("[Lloyds GBP] Debit"))) {
                entries->setCurrentItem(cardItem, QItemSelectionModel::ClearAndSelect);
                pumpUi(80);
                rec.snap(&window, cardViewOut);
                maybeAudit(&window, themeTag + QStringLiteral("/card_view/1180x740"), true);
                if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
                    editBtn->click();
                    pumpUi(80);
                    rec.snap(&window, cardEditOut);
                    maybeAudit(&window, themeTag + QStringLiteral("/card_edit/1180x740"), true);
                    if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
                        cancelBtn->click();
                        pumpUi(60);
                    }
                }
            }
            if (auto* importedItem = findEntryStartingWith(entries, QStringLiteral("[Imported 1P] Visa"))) {
                const QString suffix = (themeTag == QLatin1String("dark")) ? QStringLiteral("b") : QString();
                entries->setCurrentItem(importedItem, QItemSelectionModel::ClearAndSelect);
                pumpUi(80);
                rec.snap(&window,
                         outDir + QStringLiteral("/modern_29%1_imported_card_view_%2.png").arg(suffix, themeTag));
                maybeAudit(&window, themeTag + QStringLiteral("/imported_card_view/1180x740"), true);
                if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
                    editBtn->click();
                    pumpUi(80);
                    const QSize prevSize = window.size();
                    window.resize(960, 640);
                    pumpUi(100);
                    rec.snap(&window,
                             outDir
                                 + QStringLiteral("/modern_29%1_imported_card_edit_960_%2.png").arg(suffix, themeTag));
                    maybeAudit(&window, themeTag + QStringLiteral("/imported_card_edit/960x640"), true);
                    window.resize(prevSize);
                    pumpUi(80);
                    if (auto* ymPicker =
                            window.findChild<YearMonthPickerWidget*>(QStringLiteral("editorTemplateField_@exp_date"))) {
                        if (auto* yearCombo = ymPicker->yearCombo()) {
                            yearCombo->showPopup();
                            pumpUi(120);
                            QWidget* popup = yearCombo->view() ? yearCombo->view()->window() : nullptr;
                            if (popup && popup != &window && popup->isVisible()) {
                                qInfo("Year QComboBox popup (%s): %dx%d at (%d,%d), window=%dx%d",
                                      qPrintable(themeTag),
                                      popup->width(),
                                      popup->height(),
                                      popup->x(),
                                      popup->y(),
                                      window.width(),
                                      window.height());
                                QPixmap shot = window.grab();
                                const QPixmap popShot = popup->grab();
                                const QPoint popPos = window.mapFromGlobal(popup->pos());
                                QPainter painter(&shot);
                                painter.drawPixmap(popPos, popShot);
                                painter.end();
                                shot.save(
                                    outDir
                                    + QStringLiteral("/modern_29%1_year_combo_popup_%2.png").arg(suffix, themeTag));
                            }
                            yearCombo->hidePopup();
                            pumpUi(40);
                        }
                    }
                    if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
                        cancelBtn->click();
                        pumpUi(60);
                    }
                }
            }
        }
        if (auto* tmplBtn = window.findChild<QPushButton*>(QStringLiteral("newTemplateButton"))) {
            if (auto* tmplMenu = tmplBtn->menu()) {
                QMetaObject::invokeMethod(tmplMenu, "aboutToShow", Qt::DirectConnection);
                if (auto* idAct = tmplMenu->findChild<QAction*>(QStringLiteral("actionNewTemplate_Identity"))) {
                    idAct->trigger();
                    pumpUi(80);
                    rec.snap(&window, identityEditOut);
                    maybeAudit(&window, themeTag + QStringLiteral("/identity_edit/1180x740"), true);

                    // Activate Date of Birth IsoDatePickerWidget and open its QCalendarWidget popup for visual check
                    if (auto* dobPicker = window.findChild<IsoDatePickerWidget*>(
                            QStringLiteral("editorTemplateField_Date of Birth"))) {
                        if (auto* setBtn = dobPicker->setDateButton()) {
                            setBtn->click();
                            pumpUi(60);
                        }
                        if (auto* dateEdit = dobPicker->dateEdit()) {
                            const QPoint dropPos(dateEdit->width() - 10, dateEdit->height() / 2);
                            QTest::mouseClick(dateEdit, Qt::LeftButton, Qt::NoModifier, dropPos);
                            pumpUi(120);
                            auto* cal = dateEdit->calendarWidget();
                            QWidget* popup = (cal && cal->parentWidget() && cal->parentWidget()->isWindow())
                                                 ? cal->parentWidget()
                                                 : static_cast<QWidget*>(cal);
                            if (popup && !popup->isVisible()) {
                                popup->move(dateEdit->mapToGlobal(QPoint(0, dateEdit->height() + 2)));
                                popup->show();
                                pumpUi(120);
                            }
                            if (popup && popup->isVisible()) {
                                const QString suffix =
                                    (themeTag == QLatin1String("dark")) ? QStringLiteral("b") : QString();
                                QPixmap shot = window.grab();
                                const QPixmap popShot = popup->grab();
                                const QPoint popPos = window.mapFromGlobal(popup->pos());
                                QPainter painter(&shot);
                                painter.drawPixmap(popPos, popShot);
                                painter.end();
                                shot.save(outDir
                                          + QStringLiteral("/modern_28%1_calendar_popup_%2.png").arg(suffix, themeTag));
                                popup->hide();
                                pumpUi(40);
                            }
                        }
                    }

                    if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
                        QTimer::singleShot(80, []() {
                            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                                if (auto* discardBtn = box->button(QMessageBox::Discard)) {
                                    discardBtn->click();
                                } else {
                                    box->accept();
                                }
                            }
                        });
                        cancelBtn->click();
                        pumpUi(120);
                    }
                }
            }
        }
    };

    const auto snapTopMenu = [&](const QString& buttonName,
                                 const QString& subMenuObjectName,
                                 const QString& outPath,
                                 const QString& sceneLabel) {
        if (auto* btn = window.findChild<QPushButton*>(buttonName)) {
            if (auto* menu = btn->menu()) {
                menu->popup(btn->mapToGlobal(QPoint(0, btn->height())));
                pumpUi(80);
                QMenu* subMenu = subMenuObjectName.isEmpty() ? nullptr : menu->findChild<QMenu*>(subMenuObjectName);
                if (subMenu && subMenu->menuAction() && subMenu->menuAction()->isVisible()) {
                    menu->setActiveAction(subMenu->menuAction());
                    QTest::keyClick(menu, Qt::Key_Right);
                    pumpUi(150);
                } else {
                    for (auto* act : menu->actions()) {
                        if (!act->isSeparator() && act->isEnabled()) {
                            menu->setActiveAction(act);
                            break;
                        }
                    }
                    pumpUi(150);
                }

                QPixmap shot = window.grab();
                const QPixmap menuShot = menu->grab();
                const QPoint menuPos = window.mapFromGlobal(menu->pos());
                QPainter painter(&shot);
                painter.drawPixmap(menuPos, menuShot);
                if (subMenu && subMenu->isVisible()) {
                    const QRect menuGeo = menu->geometry();
                    const QRect subGeo = subMenu->geometry();
                    if (checkLayout && menuGeo.intersects(subGeo)) {
                        layoutFailures.append(
                            QStringLiteral("%1: submenu overlaps parent menu (parent=%2,%3 %4x%5 sub=%6,%7 %8x%9)")
                                .arg(sceneLabel)
                                .arg(menuGeo.x())
                                .arg(menuGeo.y())
                                .arg(menuGeo.width())
                                .arg(menuGeo.height())
                                .arg(subGeo.x())
                                .arg(subGeo.y())
                                .arg(subGeo.width())
                                .arg(subGeo.height()));
                    }
                    const QPixmap subShot = subMenu->grab();
                    painter.drawPixmap(window.mapFromGlobal(subMenu->pos()), subShot);
                } else if (checkLayout && !subMenuObjectName.isEmpty()) {
                    layoutFailures.append(
                        QStringLiteral("%1: expected submenu '%2' to be visible").arg(sceneLabel, subMenuObjectName));
                }
                painter.end();
                shot.save(outPath);
                if (subMenu) {
                    subMenu->close();
                }
                menu->close();
                pumpUi(60);
            }
        }
    };

    const auto snapEntryContextSubMenu = [&](const QString& outPath, const QString& sceneLabel) {
        auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"));
        if (!entries || entries->count() == 0) {
            return;
        }
        const QRect firstItemRect = entries->visualItemRect(entries->item(0));
        if (!firstItemRect.isValid()) {
            return;
        }
        QContextMenuEvent ctxEvent(
            QContextMenuEvent::Mouse, firstItemRect.center(), entries->viewport()->mapToGlobal(firstItemRect.center()));
        QApplication::sendEvent(entries->viewport(), &ctxEvent);
        pumpUi(100);
        auto* menu = window.findChild<QMenu*>(QStringLiteral("entryContextMenu"));
        if (!menu || !menu->isVisible()) {
            return;
        }
        QMenu* subMenu = nullptr;
        for (auto* act : menu->actions()) {
            if (act->menu() && act->text() == QStringLiteral("Move to Group")) {
                subMenu = act->menu();
                break;
            }
        }
        if (subMenu && subMenu->menuAction() && subMenu->menuAction()->isVisible()) {
            menu->setActiveAction(subMenu->menuAction());
            QTest::keyClick(menu, Qt::Key_Right);
            pumpUi(150);
        }
        QPixmap shot = window.grab();
        QPainter painter(&shot);
        painter.drawPixmap(window.mapFromGlobal(menu->pos()), menu->grab());
        if (subMenu && subMenu->isVisible()) {
            const QRect menuGeo = menu->geometry();
            const QRect subGeo = subMenu->geometry();
            if (checkLayout && (menuGeo.intersects(subGeo) || subGeo.left() <= menuGeo.right())) {
                layoutFailures.append(QStringLiteral("%1: right-opening submenu overlaps or failed to open right "
                                                     "(parent=%2,%3 %4x%5 sub=%6,%7 %8x%9)")
                                          .arg(sceneLabel)
                                          .arg(menuGeo.x())
                                          .arg(menuGeo.y())
                                          .arg(menuGeo.width())
                                          .arg(menuGeo.height())
                                          .arg(subGeo.x())
                                          .arg(subGeo.y())
                                          .arg(subGeo.width())
                                          .arg(subGeo.height()));
            }
            painter.drawPixmap(window.mapFromGlobal(subMenu->pos()), subMenu->grab());
        } else if (checkLayout) {
            layoutFailures.append(QStringLiteral("%1: expected Move to Group submenu to be visible").arg(sceneLabel));
        }
        painter.end();
        shot.save(outPath);
        if (subMenu) {
            subMenu->close();
        }
        menu->close();
        pumpUi(60);
    };

    if (theme == QStringLiteral("light")) {
        // 1. Unlock screen
        window.openDatabase(vaultPath);
        rec.snap(&window, outDir + QStringLiteral("/modern_01_unlock.png"));
        maybeAudit(&window, QStringLiteral("light/unlock/1180x740"));
        rec.record(&window, 6);

        // 2. Unlocked 3-pane vault + live TOTP + icons + filters
        window.openDatabase(vaultPath, QStringLiteral("disposable"));
        selectDemoEntry();
        rec.snap(&window, outDir + QStringLiteral("/modern_02_vault_light.png"));
        maybeAudit(&window, QStringLiteral("light/vault/1180x740"), true);
        snapTopMenu(QStringLiteral("appMenuButton"),
                    QStringLiteral("themeMenu"),
                    outDir + QStringLiteral("/modern_10c_theme_menu_light.png"),
                    QStringLiteral("light/menu-theme"));
        snapTopMenu(QStringLiteral("vaultMenuButton"),
                    QStringLiteral("recentDatabasesMenu"),
                    outDir + QStringLiteral("/modern_10d_vault_menu_light.png"),
                    QStringLiteral("light/vault-recent"));
        snapEntryContextSubMenu(outDir + QStringLiteral("/modern_10f_context_submenu_light.png"),
                                QStringLiteral("light/context-move"));
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            rec.snap(&window, outDir + QStringLiteral("/modern_02c_vault_compact_light.png"));
            maybeAudit(&window, QStringLiteral("light/vault/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }
        if (auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"))) {
            if (auto* foldersHdr = findGroupByName(groups, QStringLiteral("Folders"))) {
                groups->scrollToItem(foldersHdr);
                const QRect hdrRect = groups->visualItemRect(foldersHdr);
                if (!hdrRect.isEmpty()) {
                    QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, hdrRect.center());
                    pumpUi(80);
                    rec.snap(&window, outDir + QStringLiteral("/modern_02b_folders_expanded_light.png"));
                    QTest::mouseClick(groups->viewport(), Qt::LeftButton, Qt::NoModifier, hdrRect.center());
                    pumpUi(60);
                }
            }
        }
        if (auto* syncBtn = window.findChild<QPushButton*>(QStringLiteral("syncButton"))) {
            if (auto* menu = window.findChild<QMenu*>(QStringLiteral("syncMenu"))) {
                menu->popup(syncBtn->mapToGlobal(QPoint(0, syncBtn->height())));
                pumpUi(150);
                QPixmap shot = window.grab();
                const QPixmap menuShot = menu->grab();
                QPainter painter(&shot);
                painter.drawPixmap(window.mapFromGlobal(menu->pos()), menuShot);
                painter.end();
                shot.save(outDir + QStringLiteral("/modern_12_sync_menu_light.png"));
                menu->close();
                pumpUi(60);

                if (auto* setup = menu->findChild<QAction*>(QStringLiteral("actionSetupRemoteSync"))) {
                    setup->trigger();
                    pumpUi(150);
                    if (auto* page = window.findChild<QWidget*>(QStringLiteral("DatabaseSettingsWidgetRemote"))) {
                        rec.snap(page->window(), outDir + QStringLiteral("/modern_12b_sync_settings_light.png"));
                        page->window()->close();
                        pumpUi(60);
                    }
                }

                RemoteHandler::setRemoteProcessFunc(
                    [](QObject* parent) { return QScopedPointer<RemoteProcess>(new DemoFailRemoteProcess(parent)); });
                QMetaObject::invokeMethod(menu, "aboutToShow", Qt::DirectConnection);
                if (auto* syncAction = menu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"))) {
                    syncAction->click();
                }
                pumpUi(150);
                rec.snap(&window, outDir + QStringLiteral("/modern_15_sync_toast_light.png"));
                if (auto* dismissBtn = window.findChild<QPushButton*>(QStringLiteral("syncBannerDismissButton"))) {
                    dismissBtn->click();
                    pumpUi(60);
                }
                RemoteHandler::setRemoteProcessFunc(
                    [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });
            }
        }
        rec.record(&window, 10);

        // Showcase live sidebar filtering in walkthrough video
        if (auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"))) {
            if (auto* totpFilter = findGroupByName(groups, QStringLiteral("Two-Factor (2FA)"))) {
                groups->setCurrentItem(totpFilter);
                rec.record(&window, 5);
            }
            if (auto* devTag = findGroupByName(groups, QStringLiteral("dev"))) {
                groups->setCurrentItem(devTag);
                rec.record(&window, 5);
            }
        }
        selectDemoEntry();
        rec.record(&window, 4);

        // 3. Reveal password + protected custom field
        if (auto* pwReveal = window.findChild<QPushButton*>(QStringLiteral("viewPasswordReveal"))) {
            pwReveal->click();
        }
        if (auto* pinReveal = window.findChild<QPushButton*>(QStringLiteral("viewCustomReveal_Recovery PIN"))) {
            pinReveal->click();
        }
        rec.snap(&window, outDir + QStringLiteral("/modern_03_revealed_secrets.png"));
        maybeAudit(&window, QStringLiteral("light/revealed_secrets/1180x740"), true);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            maybeAudit(&window, QStringLiteral("light/revealed_secrets/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }
        rec.record(&window, 8);

        // 4. In-pane Edit mode
        if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
            editBtn->click();
        }
        rec.snap(&window, outDir + QStringLiteral("/modern_04_in_pane_edit.png"));
        maybeAudit(&window, QStringLiteral("light/in_pane_edit/1180x740"), true);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            rec.snap(&window, outDir + QStringLiteral("/modern_04e_in_pane_edit_compact_light.png"));
            maybeAudit(&window, QStringLiteral("light/in_pane_edit/960x640"), true);
            if (auto* editor = window.findChild<EntryEditorWidget*>()) {
                if (auto* expiryPreset = editor->findChild<QPushButton*>(QStringLiteral("editorExpiryPreset30d"))) {
                    if (auto* scroll = editor->findChild<QScrollArea*>()) {
                        scroll->ensureWidgetVisible(expiryPreset, 0, 120);
                        pumpUi(60);
                        rec.snap(&window, outDir + QStringLiteral("/modern_04f_in_pane_edit_compact_scroll_light.png"));
                        if (auto* vbar = scroll->verticalScrollBar()) {
                            vbar->setValue(0);
                        }
                        pumpUi(40);
                    }
                }
            }
            window.resize(1180, 740);
            pumpUi(60);
        }
        rec.record(&window, 10);

        // 5. Cancel and open + New entry with inline password generator drawer
        if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
            cancelBtn->click();
        }
        pumpUi(60);
        captureCustomFieldsEditShot(outDir + QStringLiteral("/modern_04b_custom_fields_light.png"));
        captureCardDateShots(outDir + QStringLiteral("/modern_25_card_view_light.png"),
                             outDir + QStringLiteral("/modern_26_card_edit_light.png"),
                             outDir + QStringLiteral("/modern_27_identity_dates_light.png"),
                             QStringLiteral("light"));
        captureLinkShots(outDir + QStringLiteral("/modern_04c_links_light.png"),
                         outDir + QStringLiteral("/modern_04d_links_edit_light.png"));
        selectDemoEntry();
        if (auto* newBtn = window.findChild<QPushButton*>(QStringLiteral("newEntryButton"))) {
            newBtn->click();
        }
        pumpUi(60);
        if (auto* editor = window.findChild<EntryEditorWidget*>()) {
            if (auto* titleEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTitle"))) {
                titleEdit->setFocus();
                QTest::keyClicks(titleEdit, QStringLiteral("Staging API"));
            }
            if (auto* userEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUsername"))) {
                userEdit->setFocus();
                QTest::keyClicks(userEdit, QStringLiteral("ci-bot@example.com"));
            }
            if (auto* urlEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorUrl"))) {
                urlEdit->setFocus();
                QTest::keyClicks(urlEdit, QStringLiteral("https://api.example.com"));
            }
            if (auto* tagsEdit = editor->findChild<QLineEdit*>(QStringLiteral("editorTags"))) {
                tagsEdit->setFocus();
                QTest::keyClicks(tagsEdit, QStringLiteral("work, dev"));
            }
            if (auto* genToggle = editor->findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"))) {
                genToggle->click();
            }
        }
        rec.snap(&window, outDir + QStringLiteral("/modern_05_new_entry_generator.png"));
        maybeAudit(&window, QStringLiteral("light/in_pane_edit_generator/1180x740"), true);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            if (auto* editor = window.findChild<EntryEditorWidget*>()) {
                if (auto* useBtn = editor->findChild<QPushButton*>(QStringLiteral("generatorUsePassword"))) {
                    if (auto* scroll = editor->findChild<QScrollArea*>()) {
                        scroll->ensureWidgetVisible(useBtn, 0, 24);
                        pumpUi(60);
                    }
                }
            }
            rec.snap(&window, outDir + QStringLiteral("/modern_05b_new_entry_generator_compact_light.png"));
            maybeAudit(&window, QStringLiteral("light/in_pane_edit_generator/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }
        rec.record(&window, 8);

        // 6. Regenerate, use password, save entry, duplicate, and lock
        if (auto* regenBtn = window.findChild<QPushButton*>(QStringLiteral("generatorRegenerate"))) {
            regenBtn->click();
        }
        rec.record(&window, 4);
        if (auto* useBtn = window.findChild<QPushButton*>(QStringLiteral("generatorUsePassword"))) {
            useBtn->click();
        }
        rec.record(&window, 4);
        if (auto* saveBtn = window.findChild<QPushButton*>(QStringLiteral("editorSave"))) {
            saveBtn->click();
        }
        rec.record(&window, 8);
        if (auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"))) {
            entries->setFocus();
            QTest::keyClick(entries, Qt::Key_D, Qt::ControlModifier);
        }
        rec.record(&window, 6);
        if (auto* lockAct = window.findChild<QAction*>(QStringLiteral("actionLockDatabase"))) {
            lockAct->trigger();
        }
        rec.record(&window, 6);

        // 7. Standalone Generator dialog
        window.openDatabase(vaultPath, QStringLiteral("disposable"));
        pumpUi(80);
        if (auto* genBtn = window.findChild<QPushButton*>(QStringLiteral("generatorButton"))) {
            genBtn->click();
        }
        pumpUi(150);
        if (auto* dlg = window.findChild<QDialog*>()) {
            const auto radios = dlg->findChildren<QRadioButton*>();
            if (VaultSession::isPassphraseAvailable() && radios.size() >= 2 && !radios.at(1)->isChecked()) {
                radios.at(1)->click();
                pumpUi(80);
            }
            dlg->adjustSize();
            rec.snap(dlg, outDir + QStringLiteral("/modern_06_standalone_generator.png"));
            dlg->accept();
            pumpUi(60);
        }
        if (auto* tmplBtn = window.findChild<QPushButton*>(QStringLiteral("newTemplateButton"))) {
            if (auto* tmplMenu = tmplBtn->menu()) {
                QMetaObject::invokeMethod(tmplMenu, "aboutToShow", Qt::DirectConnection);
                if (auto* manageAct = tmplMenu->findChild<QAction*>(QStringLiteral("actionManageTemplates"))) {
                    QTimer::singleShot(140, [&]() {
                        auto* mgr = window.findChild<TemplateManagerDialog*>();
                        if (!mgr) {
                            return;
                        }
                        if (auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"))) {
                            if (list->count() > 0) {
                                list->setCurrentRow(0);
                            }
                        }
                        pumpUi(80);
                        rec.snap(mgr, outDir + QStringLiteral("/modern_18b_template_manager_light.png"));
                        if (auto* editTmplBtn =
                                mgr->findChild<QPushButton*>(QStringLiteral("templateManagerEditButton"))) {
                            QTimer::singleShot(140, [&]() {
                                if (auto* ed = mgr->findChild<TemplateEditorDialog*>()) {
                                    if (auto* addDivBtn =
                                            ed->findChild<QPushButton*>(QStringLiteral("templateAddDividerButton"))) {
                                        addDivBtn->click();
                                        pumpUi(40);
                                        for (auto* le :
                                             ed->findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"))) {
                                            if (le->text().isEmpty()) {
                                                le->setText(QStringLiteral("Security Details"));
                                            }
                                        }
                                    }
                                    pumpUi(80);
                                    rec.snap(ed, outDir + QStringLiteral("/modern_16_template_editor_light.png"));
                                    ed->reject();
                                }
                                QTimer::singleShot(60, [mgr]() { mgr->reject(); });
                            });
                            editTmplBtn->click();
                        } else {
                            mgr->reject();
                        }
                    });
                    manageAct->trigger();
                    pumpUi(80);
                }
            }
        }
#ifdef KPXC_FEATURE_SSHAGENT
        captureSshKeyShots(outDir + QStringLiteral("/modern_20_ssh_key_detail_light.png"),
                           outDir + QStringLiteral("/modern_20c_ssh_key_card_light.png"),
                           outDir + QStringLiteral("/modern_21_ssh_key_edit_light.png"));
#endif
        captureUpdateShots(window,
                           rec,
                           outDir + QStringLiteral("/modern_22_updates_stable_light.png"),
                           outDir + QStringLiteral("/modern_23_updates_previews_light.png"),
                           outDir + QStringLiteral("/modern_24_update_banner_light.png"));
        if (auto* lockAct = window.findChild<QAction*>(QStringLiteral("actionLockDatabase"))) {
            lockAct->trigger();
            pumpUi(60);
        }
        {
            QPointer<QuickUnlockDialog> quickDlg = new QuickUnlockDialog(true);
            quickDlg->configure(
                vaultPath, QStringLiteral("Unlock database to perform Auto-Type"), {}, {}, std::nullopt, false);
            quickDlg->show();
            pumpUi(80);
            rec.snap(quickDlg.data(), outDir + QStringLiteral("/modern_19_quick_unlock_light.png"));
            if (quickDlg) {
                quickDlg->close();
                pumpUi(40);
            }
        }
    } else {
        // Dark theme captures
        window.openDatabase(vaultPath, QStringLiteral("disposable"));
        selectDemoEntry();
        rec.snap(&window, outDir + QStringLiteral("/modern_07_vault_dark.png"));
        maybeAudit(&window, QStringLiteral("dark/vault/1180x740"), true);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            rec.snap(&window, outDir + QStringLiteral("/modern_07c_vault_compact_dark.png"));
            maybeAudit(&window, QStringLiteral("dark/vault/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }

        if (auto* syncBtn = window.findChild<QPushButton*>(QStringLiteral("syncButton"))) {
            if (auto* menu = window.findChild<QMenu*>(QStringLiteral("syncMenu"))) {
                menu->popup(syncBtn->mapToGlobal(QPoint(0, syncBtn->height())));
                pumpUi(150);
                QPixmap shot = window.grab();
                const QPixmap menuShot = menu->grab();
                QPainter painter(&shot);
                painter.drawPixmap(window.mapFromGlobal(menu->pos()), menuShot);
                painter.end();
                shot.save(outDir + QStringLiteral("/modern_13_sync_menu_dark.png"));
                menu->close();
                pumpUi(60);
            }
        }

        if (auto* editBtn = window.findChild<QPushButton*>(QStringLiteral("viewEditButton"))) {
            editBtn->click();
        }
        pumpUi(80);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            rec.snap(&window, outDir + QStringLiteral("/modern_08e_edit_compact_dark.png"));
            maybeAudit(&window, QStringLiteral("dark/in_pane_edit/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }
        if (auto* genToggle = window.findChild<QPushButton*>(QStringLiteral("editorGenerateToggle"))) {
            genToggle->click();
        }
        rec.snap(&window, outDir + QStringLiteral("/modern_08_edit_dark.png"));
        maybeAudit(&window, QStringLiteral("dark/in_pane_edit_generator/1180x740"), true);
        if (checkLayout) {
            window.resize(960, 640);
            pumpUi(80);
            if (auto* editor = window.findChild<EntryEditorWidget*>()) {
                if (auto* useBtn = editor->findChild<QPushButton*>(QStringLiteral("generatorUsePassword"))) {
                    if (auto* scroll = editor->findChild<QScrollArea*>()) {
                        scroll->ensureWidgetVisible(useBtn, 0, 24);
                        pumpUi(60);
                    }
                }
            }
            rec.snap(&window, outDir + QStringLiteral("/modern_08f_edit_generator_compact_dark.png"));
            maybeAudit(&window, QStringLiteral("dark/in_pane_edit_generator/960x640"), true);
            window.resize(1180, 740);
            pumpUi(60);
        }

        if (auto* appSettingsAct = window.findChild<QAction*>(QStringLiteral("actionApplicationSettings"))) {
            appSettingsAct->trigger();
            pumpUi(200);
            auto* dlg = window.findChild<QDialog*>(QStringLiteral("classicAppSettingsDialog"));
            if (!dlg) {
                dlg = window.findChild<QDialog*>();
            }
            if (dlg && dlg->isVisible()) {
                if (auto* generalGroup = dlg->findChild<QGroupBox*>(QStringLiteral("generalGroup"))) {
                    QWidget* p = generalGroup->parentWidget();
                    while (p) {
                        if (auto* scroll = qobject_cast<QScrollArea*>(p)) {
                            scroll->ensureWidgetVisible(generalGroup, 0, 24);
                            scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
                            pumpUi(80);
                            break;
                        }
                        p = p->parentWidget();
                    }
                }
                rec.snap(dlg, outDir + QStringLiteral("/modern_09_settings_dark.png"));
                dlg->reject();
                pumpUi(60);
            }
        }

        snapTopMenu(QStringLiteral("appMenuButton"),
                    QStringLiteral("themeMenu"),
                    outDir + QStringLiteral("/modern_10_theme_menu_dark.png"),
                    QStringLiteral("dark/menu-theme"));
        snapTopMenu(QStringLiteral("vaultMenuButton"),
                    QStringLiteral("recentDatabasesMenu"),
                    outDir + QStringLiteral("/modern_10b_vault_menu_dark.png"),
                    QStringLiteral("dark/vault-recent"));
        snapEntryContextSubMenu(outDir + QStringLiteral("/modern_10e_context_submenu_dark.png"),
                                QStringLiteral("dark/context-move"));

        if (auto* cancelBtn = window.findChild<QPushButton*>(QStringLiteral("editorCancel"))) {
            QTimer discardTimer;
            discardTimer.setInterval(25);
            QObject::connect(&discardTimer, &QTimer::timeout, [&discardTimer]() {
                auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
                if (!box) {
                    for (auto* w : QApplication::topLevelWidgets()) {
                        if (auto* mb = qobject_cast<QMessageBox*>(w); mb && mb->isVisible()) {
                            box = mb;
                            break;
                        }
                    }
                }
                if (box) {
                    discardTimer.stop();
                    if (auto* discard = box->button(QMessageBox::Discard)) {
                        discard->click();
                    }
                }
            });
            discardTimer.start();
            cancelBtn->click();
            discardTimer.stop();
            pumpUi(80);
        }

        captureCustomFieldsEditShot(outDir + QStringLiteral("/modern_08b_custom_fields_dark.png"));
        captureLinkShots(outDir + QStringLiteral("/modern_08c_links_dark.png"),
                         outDir + QStringLiteral("/modern_08d_links_edit_dark.png"));

        if (auto* groups = window.findChild<QTreeWidget*>(QStringLiteral("groupTree"))) {
            if (auto* allItems = findGroupByName(groups, QStringLiteral("All Items"))) {
                groups->setCurrentItem(allItems);
                pumpUi(60);
            }
        }
        if (auto* entries = window.findChild<QListWidget*>(QStringLiteral("entryList"))) {
            if (auto* cardItem = findEntryStartingWith(entries, QStringLiteral("[Lloyds GBP]"))) {
                entries->setCurrentItem(cardItem);
                pumpUi(80);
                rec.snap(&window, outDir + QStringLiteral("/modern_11_credit_card_dark.png"));
            }
        }

        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new DemoFailRemoteProcess(parent)); });
        if (auto* menu = window.findChild<QMenu*>(QStringLiteral("syncMenu"))) {
            QMetaObject::invokeMethod(menu, "aboutToShow", Qt::DirectConnection);
            if (auto* syncAction = menu->findChild<QPushButton*>(QStringLiteral("syncPopoverActionButton"))) {
                syncAction->click();
            }
            pumpUi(150);
            rec.snap(&window, outDir + QStringLiteral("/modern_14_sync_error_dark.png"));
            if (auto* dismissBtn = window.findChild<QPushButton*>(QStringLiteral("syncBannerDismissButton"))) {
                dismissBtn->click();
                pumpUi(60);
            }
        }
        RemoteHandler::setRemoteProcessFunc(
            [](QObject* parent) { return QScopedPointer<RemoteProcess>(new RemoteProcess(parent)); });

        if (auto* tmplBtn = window.findChild<QPushButton*>(QStringLiteral("newTemplateButton"))) {
            if (auto* tmplMenu = tmplBtn->menu()) {
                QMetaObject::invokeMethod(tmplMenu, "aboutToShow", Qt::DirectConnection);
                if (auto* manageAct = tmplMenu->findChild<QAction*>(QStringLiteral("actionManageTemplates"))) {
                    QTimer::singleShot(140, [&]() {
                        auto* mgr = window.findChild<TemplateManagerDialog*>();
                        if (!mgr) {
                            return;
                        }
                        if (auto* list = mgr->findChild<QListWidget*>(QStringLiteral("templateManagerList"))) {
                            if (list->count() > 0) {
                                list->setCurrentRow(0);
                            }
                        }
                        pumpUi(80);
                        rec.snap(mgr, outDir + QStringLiteral("/modern_18_template_manager_dark.png"));
                        if (auto* editTmplBtn =
                                mgr->findChild<QPushButton*>(QStringLiteral("templateManagerEditButton"))) {
                            QTimer::singleShot(140, [&]() {
                                if (auto* ed = mgr->findChild<TemplateEditorDialog*>()) {
                                    if (auto* addDivBtn =
                                            ed->findChild<QPushButton*>(QStringLiteral("templateAddDividerButton"))) {
                                        addDivBtn->click();
                                        pumpUi(40);
                                        for (auto* le :
                                             ed->findChildren<QLineEdit*>(QStringLiteral("templateFieldLabelEdit"))) {
                                            if (le->text().isEmpty()) {
                                                le->setText(QStringLiteral("Security Details"));
                                            }
                                        }
                                    }
                                    pumpUi(80);
                                    rec.snap(ed, outDir + QStringLiteral("/modern_17_template_editor_dark.png"));
                                    ed->reject();
                                }
                                QTimer::singleShot(60, [mgr]() { mgr->reject(); });
                            });
                            editTmplBtn->click();
                        } else {
                            mgr->reject();
                        }
                    });
                    manageAct->trigger();
                    pumpUi(80);
                }
            }
        }

#ifdef KPXC_FEATURE_SSHAGENT
        captureSshKeyShots(outDir + QStringLiteral("/modern_20b_ssh_key_detail_dark.png"),
                           outDir + QStringLiteral("/modern_20d_ssh_key_card_dark.png"),
                           outDir + QStringLiteral("/modern_21b_ssh_key_edit_dark.png"));
#endif
        captureCardDateShots(outDir + QStringLiteral("/modern_25b_card_view_dark.png"),
                             outDir + QStringLiteral("/modern_26b_card_edit_dark.png"),
                             outDir + QStringLiteral("/modern_27b_identity_dates_dark.png"),
                             QStringLiteral("dark"));
        captureUpdateShots(window,
                           rec,
                           outDir + QStringLiteral("/modern_22b_updates_stable_dark.png"),
                           outDir + QStringLiteral("/modern_23b_updates_previews_dark.png"),
                           outDir + QStringLiteral("/modern_24b_update_banner_dark.png"));

        if (auto* lockAct = window.findChild<QAction*>(QStringLiteral("actionLockDatabase"))) {
            lockAct->trigger();
            pumpUi(60);
        }

        window.resize(1000, 660);
        window.openDatabase(vaultPath);
        pumpUi(60);
        for (auto* edit : window.findChildren<QLineEdit*>()) {
            if (edit->echoMode() == QLineEdit::Password && edit->objectName().isEmpty()) {
                edit->setText(QStringLiteral("wrong-password"));
                QTest::keyClick(edit, Qt::Key_Return);
                pumpUi(160);
                break;
            }
        }
        rec.snap(&window, outDir + QStringLiteral("/modern_01b_unlock_error_dark.png"));
        maybeAudit(&window, QStringLiteral("dark/unlock_error/1000x660"));

        {
            QPointer<QuickUnlockDialog> quickDlg = new QuickUnlockDialog(true);
            quickDlg->configure(vaultPath,
                                QStringLiteral("Unlock database to perform Auto-Type"),
                                QStringLiteral("/tmp/example-vault.keyx"),
                                {},
                                std::nullopt,
                                false);
            quickDlg->show();
            pumpUi(60);
            if (auto* optBtn = quickDlg->findChild<QPushButton*>(QStringLiteral("quickUnlockOptionsToggle"))) {
                optBtn->click();
                pumpUi(40);
            }
            quickDlg->setError(QStringLiteral("Invalid credentials were provided, please try again."));
            pumpUi(80);
            rec.snap(quickDlg.data(), outDir + QStringLiteral("/modern_19b_quick_unlock_dark.png"));
            if (quickDlg) {
                quickDlg->close();
                pumpUi(40);
            }
        }
    }

    clipboard()->clearCopiedText();
    if (checkLayout) {
        if (!layoutFailures.isEmpty()) {
            for (const auto& failure : layoutFailures) {
                qWarning("LAYOUT FAIL: %s", qPrintable(failure));
            }
            return 1;
        }
        qInfo("PASS [layout-audit] theme=%s: all checked scenes passed geometry/overflow assertions.",
              qPrintable(theme));
    }
    return 0;
}
