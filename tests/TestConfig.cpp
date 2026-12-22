/*
 *  Copyright (C) 2020 KeePassXC Team <team@keepassxc.org>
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

#include "TestConfig.h"

#include <QSettings>
#include <QTest>

#include "config-keepassx-tests.h"
#include "util/TemporaryFile.h"

QTEST_GUILESS_MAIN(TestConfig)

const QString oldTrueConfigPath = QString(KEEPASSX_TEST_DATA_DIR).append("/OutdatedConfig.ini");

void TestConfig::initTestCase()
{
    QLocale::setDefault(QLocale::c());
}

// upgrade config file with deprecated settings (all of which are set to non-default values)
void TestConfig::testUpgrade()
{
    TemporaryFile tempFile;

    QVERIFY(tempFile.copyFromFile(oldTrueConfigPath));
    Config::createConfigFromFile(tempFile.fileName());

    // value of new setting should be opposite the value of deprecated setting
    QVERIFY(!config()->get(Config::Security_PasswordsHidden).toBool());
    QVERIFY(config()->get(Config::Security_PasswordEmptyPlaceholder).toBool());

    tempFile.remove();
}

void TestConfig::testURLDoubleClickMigration()
{
    // Test migration from OpenURLOnDoubleClick to URLDoubleClickAction
    TemporaryFile tempFile;
    tempFile.open();

    // Create a config with old setting = true (open browser)
    QSettings oldConfig(tempFile.fileName(), QSettings::IniFormat);
    oldConfig.setValue("OpenURLOnDoubleClick", true);
    oldConfig.sync();
    tempFile.close();

    Config::createConfigFromFile(tempFile.fileName());

    // Should migrate to URLDoubleClickAction = 0 (open browser)
    QCOMPARE(config()->get(Config::URLDoubleClickAction).toInt(), 0);

    tempFile.remove();

    // Test migration from OpenURLOnDoubleClick = false (edit entry)
    TemporaryFile tempFile2;
    tempFile2.open();

    QSettings oldConfig2(tempFile2.fileName(), QSettings::IniFormat);
    oldConfig2.setValue("OpenURLOnDoubleClick", false);
    oldConfig2.sync();
    tempFile2.close();

    Config::createConfigFromFile(tempFile2.fileName());

    // Should migrate to URLDoubleClickAction = 2 (edit entry)
    QCOMPARE(config()->get(Config::URLDoubleClickAction).toInt(), 2);

    tempFile2.remove();
}

void TestConfig::testGuiInterfaceConfig()
{
    TemporaryFile tempFile;
    tempFile.open();
    tempFile.close();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->getDefault(Config::GUI_Interface).toString(), QStringLiteral("classic"));
    QCOMPARE(config()->get(Config::GUI_Interface).toString(), QStringLiteral("classic"));

    config()->set(Config::GUI_Interface, QStringLiteral("modern"));
    config()->sync();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->get(Config::GUI_Interface).toString(), QStringLiteral("modern"));

    tempFile.remove();
}

void TestConfig::testSshAgentManagedConfig()
{
    TemporaryFile tempFile;
    tempFile.open();
    tempFile.close();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->getDefault(Config::SSHAgent_UseManagedAgent).toBool(), false);
    QCOMPARE(config()->get(Config::SSHAgent_UseManagedAgent).toBool(), false);

    config()->set(Config::SSHAgent_UseManagedAgent, true);
    config()->sync();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->get(Config::SSHAgent_UseManagedAgent).toBool(), true);

    config()->set(Config::SSHAgent_UseManagedAgent, false);
    config()->sync();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->get(Config::SSHAgent_UseManagedAgent).toBool(), false);

    tempFile.remove();
}

void TestConfig::testModernUpdateConfig()
{
    TemporaryFile tempFile;
    tempFile.open();
    tempFile.close();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->getDefault(Config::GUI_ModernUpdateAutoCheck).toBool(), false);
    QCOMPARE(config()->get(Config::GUI_ModernUpdateAutoCheck).toBool(), false);
    QCOMPARE(config()->getDefault(Config::GUI_ModernUpdateLastCheckUtc).toLongLong(), 0LL);
    QCOMPARE(config()->getDefault(Config::GUI_ModernUpdateDismissedTag).toString(), QString());
    QCOMPARE(config()->getDefault(Config::GUI_ModernUpdateDownloadDir).toString(), QString());

    config()->set(Config::GUI_ModernUpdateAutoCheck, true);
    config()->set(Config::GUI_ModernUpdateLastCheckUtc, 1735000000000LL);
    config()->set(Config::GUI_ModernUpdateDismissedTag, QStringLiteral("2.8.0-modern-gui.4"));
    config()->set(Config::GUI_ModernUpdateDownloadDir, QStringLiteral("/home/user/Applications"));
    config()->sync();

    Config::createConfigFromFile(tempFile.fileName());
    QCOMPARE(config()->get(Config::GUI_ModernUpdateAutoCheck).toBool(), true);
    QCOMPARE(config()->get(Config::GUI_ModernUpdateLastCheckUtc).toLongLong(), 1735000000000LL);
    QCOMPARE(config()->get(Config::GUI_ModernUpdateDismissedTag).toString(), QStringLiteral("2.8.0-modern-gui.4"));
    QCOMPARE(config()->get(Config::GUI_ModernUpdateDownloadDir).toString(), QStringLiteral("/home/user/Applications"));

    tempFile.remove();
}
