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

#include "TestTranslator.h"

#include "core/Translator.h"

#include <QCoreApplication>
#include <QTest>

QTEST_GUILESS_MAIN(TestTranslator)

void TestTranslator::testAppName_data()
{
    QTest::addColumn<QString>("language");
    QTest::addColumn<QByteArray>("context");
    QTest::addColumn<QByteArray>("source");
    QTest::addColumn<QString>("expected");

    const QByteArray quit("Quit KeePassXC");
    QTest::newRow("English") << "en_US" << QByteArray("MainWindow") << quit << "Quit KeePassWM";
    QTest::newRow("Translated") << "de" << QByteArray("MainWindow") << quit << "KeePassWM beenden";
    QTest::newRow("Not in the translation files")
        << "de" << QByteArray("MainWindow") << QByteArray("New KeePassXC text") << "New KeePassWM text";
    QTest::newRow("Other text") << "en_US" << QByteArray("MainWindow") << QByteArray("&Settings") << "&Settings";

    const QByteArray extension("This is required for accessing your databases with KeePassXC-Browser");
    QTest::newRow("Upstream extension") << "en_US" << QByteArray("BrowserSettingsWidget") << extension
                                        << QString::fromUtf8(extension);
    const QByteArray credit("Special thanks from the KeePassXC team go to debfx for creating the original KeePassX.");
    QTest::newRow("Upstream credit") << "en_US" << QByteArray("AboutDialog") << credit << QString::fromUtf8(credit);
    const QByteArray latest("You have the latest version of KeePassXC");
    QTest::newRow("Upstream release") << "en_US" << QByteArray("UpdateCheckDialog") << latest
                                      << QString::fromUtf8(latest);
}

void TestTranslator::testAppName()
{
    QFETCH(QString, language);
    QFETCH(QByteArray, context);
    QFETCH(QByteArray, source);
    QFETCH(QString, expected);

    // Translators installed later are asked first
    Translator::installTranslators(language);
    QCOMPARE(QCoreApplication::translate(context.constData(), source.constData()), expected);
}
