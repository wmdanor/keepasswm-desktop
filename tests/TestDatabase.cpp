/*
 *  Copyright (C) 2025 KeePassXC Team <team@keepassxc.org>
 *  Copyright (C) 2017 Vladimir Svyatski <v.unreal@gmail.com>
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

#include "TestDatabase.h"

#include <QBuffer>
#include <QFile>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>

#include "config-keepassx-tests.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "crypto/Crypto.h"
#include "format/KdbxXmlReader.h"
#include "format/KeePass2.h"
#include "format/KeePass2Writer.h"
#include "streams/qtiocompressor.h"
#include "util/TemporaryFile.h"

#ifdef Q_OS_WIN
#include <QFileInfo>
#include <Windows.h>
#endif

QTEST_GUILESS_MAIN(TestDatabase)

static QString dbFileName = QStringLiteral(KEEPASSX_TEST_DATA_DIR).append("/NewDatabase.kdbx");

void TestDatabase::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
}

void TestDatabase::testOpen()
{
    auto db = QSharedPointer<Database>::create();
    QVERIFY(!db->isInitialized());
    QVERIFY(!db->isModified());

    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("a"));

    bool ok = db->open(dbFileName, key);
    QVERIFY(ok);

    QVERIFY(db->isInitialized());
    QVERIFY(!db->isModified());

    db->metadata()->setName("test");
    QVERIFY(db->isModified());
}

void TestDatabase::testSave()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("a"));

    QString error;
    bool ok = db->open(tempFile.fileName(), key, &error);
    QVERIFY(ok);

    // Test safe saves
    db->metadata()->setName("test");
    QVERIFY(db->isModified());
    QVERIFY2(db->save(Database::Atomic, {}, &error), error.toLatin1());
    QVERIFY(!db->isModified());

    // Test temp-file saves
    db->metadata()->setName("test2");
    QVERIFY2(db->save(Database::TempFile, QString(), &error), error.toLatin1());
    QVERIFY(!db->isModified());

    // Test direct-write saves
    db->metadata()->setName("test3");
    QVERIFY2(db->save(Database::DirectWrite, QString(), &error), error.toLatin1());
    QVERIFY(!db->isModified());

    // Test save backups
    TemporaryFile backupFile;
    auto backupFilePath = backupFile.fileName();
    db->metadata()->setName("test4");
    QVERIFY2(db->save(Database::Atomic, backupFilePath, &error), error.toLatin1());
    QVERIFY(!db->isModified());

    QVERIFY(QFile::exists(backupFilePath));
    QFile::remove(backupFilePath);
    QVERIFY(!QFile::exists(backupFilePath));
}

void TestDatabase::testSaveAs()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("a"));

    QString error;
    QVERIFY(db->open(tempFile.fileName(), key, &error));

    // Happy path case when try to save as new DB.
    QSignalSpy spyFilePathChanged(db.data(), SIGNAL(filePathChanged(const QString&, const QString&)));
    QString newDbFileName = QStringLiteral(KEEPASSX_TEST_DATA_DIR).append("/SaveAsNewDatabase.kdbx");
    QVERIFY2(db->saveAs(newDbFileName, Database::Atomic, QString(), &error), error.toLatin1());
    QVERIFY(!db->isModified());
    QCOMPARE(spyFilePathChanged.count(), 1);
    QVERIFY(QFile::exists(newDbFileName));
#ifdef Q_OS_WIN
    QVERIFY(!QFileInfo(newDbFileName).isHidden());
    SetFileAttributes(newDbFileName.toStdWString().c_str(), FILE_ATTRIBUTE_HIDDEN);
    QVERIFY2(db->saveAs(newDbFileName, Database::Atomic, QString(), &error), error.toLatin1());
    QVERIFY(QFileInfo(newDbFileName).isHidden());
#endif
    QFile::remove(newDbFileName);
    QVERIFY(!QFile::exists(newDbFileName));

    // Negative case when try to save not initialized DB.
    db->releaseData();
    QVERIFY2(!db->saveAs(newDbFileName, Database::Atomic, QString(), &error), error.toLatin1());
    QCOMPARE(error, QString("Could not save, database has not been initialized!"));
}

void TestDatabase::testSignals()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("a"));

    QSignalSpy spyFilePathChanged(db.data(), SIGNAL(filePathChanged(const QString&, const QString&)));
    QString error;
    bool ok = db->open(tempFile.fileName(), key, &error);
    QVERIFY(ok);
    QCOMPARE(spyFilePathChanged.count(), 1);

    QSignalSpy spyModified(db.data(), SIGNAL(modified()));
    db->metadata()->setName("test1");
    QTRY_COMPARE(spyModified.count(), 1);

    QSignalSpy spySaved(db.data(), SIGNAL(databaseSaved()));
    QVERIFY(db->save(Database::Atomic, {}, &error));
    QCOMPARE(spySaved.count(), 1);

    // Short delay to allow file system settling to reduce test failures
    Tools::wait(100);

    QSignalSpy spyFileChanged(db.data(), &Database::databaseFileChanged);
    QVERIFY(tempFile.copyFromFile(dbFileName));
    QTRY_COMPARE(spyFileChanged.count(), 1);
    QTRY_VERIFY(!db->isModified());

    db->metadata()->setName("test2");
    QTRY_VERIFY(db->isModified());

    QSignalSpy spyDiscarded(db.data(), SIGNAL(databaseDiscarded()));
    QVERIFY(db->open(tempFile.fileName(), key, &error));
    QCOMPARE(spyDiscarded.count(), 1);
}

void TestDatabase::testEmptyRecycleBinOnDisabled()
{
    QString filename = QString(KEEPASSX_TEST_DATA_DIR).append("/RecycleBinDisabled.kdbx");
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("123"));
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->open(filename, key, nullptr));

    QSignalSpy spyModified(db.data(), SIGNAL(modified()));

    db->emptyRecycleBin();
    // The database must be unmodified in this test after emptying the recycle bin.
    QTRY_COMPARE(spyModified.count(), 0);
}

void TestDatabase::testEmptyRecycleBinOnNotCreated()
{
    QString filename = QString(KEEPASSX_TEST_DATA_DIR).append("/RecycleBinNotYetCreated.kdbx");
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("123"));
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->open(filename, key, nullptr));

    QSignalSpy spyModified(db.data(), SIGNAL(modified()));

    db->emptyRecycleBin();
    // The database must be unmodified in this test after emptying the recycle bin.
    QTRY_COMPARE(spyModified.count(), 0);
}

void TestDatabase::testEmptyRecycleBinOnEmpty()
{
    QString filename = QString(KEEPASSX_TEST_DATA_DIR).append("/RecycleBinEmpty.kdbx");
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("123"));
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->open(filename, key, nullptr));

    QSignalSpy spyModified(db.data(), SIGNAL(modified()));

    db->emptyRecycleBin();
    // The database must be unmodified in this test after emptying the recycle bin.
    QTRY_COMPARE(spyModified.count(), 0);
}

void TestDatabase::testEmptyRecycleBinWithHierarchicalData()
{
    QString filename = QString(KEEPASSX_TEST_DATA_DIR).append("/RecycleBinWithData.kdbx");
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("123"));
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->open(filename, key, nullptr));

    QFile originalFile(filename);
    qint64 initialSize = originalFile.size();

    db->emptyRecycleBin();
    QVERIFY(db->metadata()->recycleBin());
    QVERIFY(db->metadata()->recycleBin()->entries().empty());
    QVERIFY(db->metadata()->recycleBin()->children().empty());

    QTemporaryFile afterCleanup;
    afterCleanup.open();

    KeePass2Writer writer;
    writer.writeDatabase(&afterCleanup, db.data());
    QVERIFY(afterCleanup.size() < initialSize);
}

void TestDatabase::testCustomIcons()
{
    Database db;

    QUuid uuid1 = QUuid::createUuid();
    QByteArray icon1("icon 1");
    Q_ASSERT(!icon1.isNull());
    db.metadata()->addCustomIcon(uuid1, icon1);
    Metadata::CustomIconData iconData = db.metadata()->customIcon(uuid1);
    QCOMPARE(iconData.data, icon1);
    QVERIFY(iconData.name.isNull());
    QVERIFY(iconData.lastModified.isNull());

    QUuid uuid2 = QUuid::createUuid();
    QByteArray icon2("icon 2");
    QDateTime date = QDateTime::currentDateTimeUtc();
    db.metadata()->addCustomIcon(uuid2, icon2, "Test", date);
    iconData = db.metadata()->customIcon(uuid2);
    QCOMPARE(iconData.data, icon2);
    QCOMPARE(iconData.name, QString("Test"));
    QCOMPARE(iconData.lastModified, date);
}

void TestDatabase::testExternallyModified()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("a"));

    QString error;
    QVERIFY(db->open(tempFile.fileName(), key, &error) == true);
    db->metadata()->setName("test2");
    QVERIFY(db->save(Database::Atomic, {}, &error));

    QSignalSpy spyFileChanged(db.data(), &Database::databaseFileChanged);
    QVERIFY(tempFile.copyFromFile(dbFileName));
    QTRY_COMPARE(spyFileChanged.count(), 1);
    // the first argument of the databaseFileChanged signal (triggeredBySave) should be false
    QVERIFY(spyFileChanged.at(0).length() == 1);
    QVERIFY(spyFileChanged.at(0).at(0).type() == QVariant::Bool);
    QVERIFY(spyFileChanged.at(0).at(0).toBool() == false);
    spyFileChanged.clear();
    // shouldn't be able to save due to external changes
    QVERIFY(db->save(Database::Atomic, {}, &error) == false);
    QApplication::processEvents();
    // save should have triggered another databaseFileChanged signal
    QVERIFY(spyFileChanged.count() >= 1);
    // the first argument of the databaseFileChanged signal (triggeredBySave) should be true
    QVERIFY(spyFileChanged.at(0).at(0).type() == QVariant::Bool);
    QVERIFY(spyFileChanged.at(0).at(0).toBool() == true);

    // should be able to overwrite externally modified changes when explicitly requested
    db->setIgnoreFileChangesUntilSaved(true);
    QVERIFY(db->save(Database::Atomic, {}, &error));
    // ignoreFileChangesUntilSaved should reset after save
    QVERIFY(db->ignoreFileChangesUntilSaved() == false);
}

void TestDatabase::testCustomAttributeKeys()
{
    // Check for:
    // - duplicate key
    // - key of protected fields
    // - recycled entry or group
    // - unicode
    // - sorting
    Database db;
    db.metadata()->setRecycleBinEnabled(true);
    QVERIFY(db.metadata()->recycleBinEnabled());

    auto root = db.rootGroup();
    QVERIFY(root);

    // Empty database
    db.updateCustomAttributeKeys();
    QCOMPARE(db.customAttributeKeys(), {});

    // Custom attributes of an entry in the root group
    auto entry1 = new Entry();
    entry1->setGroup(root);
    entry1->attributes()->set("Custom2", "value");
    entry1->attributes()->set("DuplicateKey", "value");
    entry1->attributes()->set("東京", "unicode1");

    // Custom attributes of an entry in a nested group
    auto group = new Group();
    group->setName("Nested");
    group->setParent(root);

    auto entry2 = new Entry();
    entry2->setGroup(group);
    entry2->attributes()->set("ProtectedKey", "value", true);
    entry2->attributes()->set("DuplicateKey", "value3");
    entry2->attributes()->set("Custom1", "value");
    entry2->attributes()->set("Naïve Café Österreich", "unicode2");
    entry2->attributes()->set("😀Emoji", "unicode3");

    auto entry3 = new Entry();
    entry3->setGroup(group);
    entry3->attributes()->set("Custom2", "another value");
    entry3->attributes()->set("customLowerCase", "value2");
    entry3->attributes()->set("Key with spaces", "test");

    // Entries in the recycle bin do not contribute
    auto recycledEntry = new Entry();
    recycledEntry->setGroup(root);
    recycledEntry->attributes()->set("RecycledKey", "value");
    recycledEntry->attributes()->set("RecycledKeyProtected", "value", true);
    db.recycleEntry(recycledEntry);

    auto groupRecycled = new Group();
    groupRecycled->setName("groupRecycled");
    groupRecycled->setParent(root);
    auto entryInRecycledGroup = new Entry();
    entryInRecycledGroup->setGroup(groupRecycled);
    entryInRecycledGroup->attributes()->set("RecycledKeyGroup", "value");
    db.recycleGroup(groupRecycled);

    // Check if recycledEntry and groupRecycled are actually recycled
    QVERIFY(recycledEntry->isRecycled());
    QVERIFY(groupRecycled->isRecycled());

    db.updateCustomAttributeKeys();

    QVERIFY(!db.customAttributeKeys().contains("RecycledKey"));
    QVERIFY(!db.customAttributeKeys().contains("RecycledKeyProtected"));
    QVERIFY(!db.customAttributeKeys().contains("RecycledKeyGroup"));

    const QStringList expectedKeys = {
        QStringLiteral("Custom1"),
        QStringLiteral("Custom2"),
        QStringLiteral("customLowerCase"),
        QStringLiteral("DuplicateKey"),
        QStringLiteral("Key with spaces"),
        QStringLiteral("Naïve Café Österreich"),
        QStringLiteral("ProtectedKey"),
        QStringLiteral("東京"),
        QStringLiteral("😀Emoji"),
    };

    QCOMPARE(db.customAttributeKeys(), expectedKeys);
}

void TestDatabase::testXmlImportNullRandomStreamAndCompressedBinaryCap()
{
    auto gzipBytes = [](const QByteArray& raw) {
        QByteArray compressed;
        QBuffer buf(&compressed);
        buf.open(QIODevice::WriteOnly);
        QtIOCompressor compressor(&buf);
        compressor.setStreamFormat(QtIOCompressor::GzipFormat);
        compressor.open(QIODevice::WriteOnly);
        compressor.write(raw);
        compressor.close();
        return compressed;
    };

    // 1. Protected string without random stream raises an error instead of crashing.
    const QByteArray protectedStringXml =
        QByteArrayLiteral("<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>"
                          "<Entry><UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>"
                          "<String><Key>Password</Key><Value Protected=\"True\">AAAA</Value></String>"
                          "</Entry></Group></Root></KeePassFile>");
    {
        QBuffer buf;
        buf.setData(protectedStringXml);
        buf.open(QIODevice::ReadOnly);
        Database db;
        KdbxXmlReader reader(KeePass2::FILE_VERSION_4);
        reader.readDatabase(&buf, &db, nullptr);
        QVERIFY(reader.hasError());
        QVERIFY(reader.errorString().contains(QStringLiteral("random stream"), Qt::CaseInsensitive));
    }

    // 2. Database::import() propagates both missing-file and missing-random-stream errors.
    {
        Database db;
        QString err;
        QVERIFY(!db.import(QStringLiteral("/nonexistent-keepasswm-test-file.xml"), &err));
        QVERIFY(!err.isEmpty());

        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString xmlPath = dir.filePath(QStringLiteral("protected.xml"));
        QFile xmlFile(xmlPath);
        QVERIFY(xmlFile.open(QIODevice::WriteOnly));
        QCOMPARE(xmlFile.write(protectedStringXml), protectedStringXml.size());
        xmlFile.close();

        err.clear();
        QVERIFY(!db.import(xmlPath, &err));
        QVERIFY(err.contains(QStringLiteral("random stream"), Qt::CaseInsensitive));
    }

    // 3. Protected binary without random stream raises an error instead of crashing.
    const QByteArray protectedBinaryXml = QByteArrayLiteral(
        "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Protected=\"True\">AAAA</Binary></Binaries></Meta>"
        "<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>");
    {
        QBuffer buf;
        buf.setData(protectedBinaryXml);
        buf.open(QIODevice::ReadOnly);
        Database db;
        KdbxXmlReader reader(KeePass2::FILE_VERSION_3);
        reader.readDatabase(&buf, &db, nullptr);
        QVERIFY(reader.hasError());
        QVERIFY(reader.errorString().contains(QStringLiteral("random stream"), Qt::CaseInsensitive));
    }

    // 4. Valid small compressed binary still imports cleanly.
    {
        const QByteArray gz = gzipBytes(QByteArrayLiteral("hello-keepasswm"));
        const QByteArray xml =
            QByteArrayLiteral("<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">") + gz.toBase64()
            + QByteArrayLiteral(
                "</Binary></Binaries></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>"
                "<Entry><UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>"
                "<Binary><Key>note.txt</Key><Value Ref=\"0\"/></Binary>"
                "</Entry></Group></Root></KeePassFile>");
        QBuffer buf;
        buf.setData(xml);
        buf.open(QIODevice::ReadOnly);
        Database db;
        KdbxXmlReader reader(KeePass2::FILE_VERSION_3);
        reader.readDatabase(&buf, &db, nullptr);
        QVERIFY2(!reader.hasError(), qPrintable(reader.errorString()));
        QCOMPARE(db.rootGroup()->entries().size(), 1);
        QCOMPARE(db.rootGroup()->entries().first()->attachments()->value(QStringLiteral("note.txt")),
                 QByteArrayLiteral("hello-keepasswm"));
    }

    // 5. Invalid gzip compressed binary raises an error.
    {
        const QByteArray xml =
            QByteArrayLiteral("<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">")
            + QByteArrayLiteral("not-valid-gzip").toBase64()
            + QByteArrayLiteral("</Binary></Binaries></Meta>"
                                "<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root>"
                                "</KeePassFile>");
        QBuffer buf;
        buf.setData(xml);
        buf.open(QIODevice::ReadOnly);
        Database db;
        KdbxXmlReader reader(KeePass2::FILE_VERSION_3);
        reader.readDatabase(&buf, &db, nullptr);
        QVERIFY(reader.hasError());
    }

    auto makeZeroGzipMiB = [](int mib) {
        QByteArray gz;
        QBuffer gzBuf(&gz);
        gzBuf.open(QIODevice::WriteOnly);
        QtIOCompressor compressor(&gzBuf);
        compressor.setStreamFormat(QtIOCompressor::GzipFormat);
        compressor.open(QIODevice::WriteOnly);
        const QByteArray zeroMiB(1024 * 1024, '\0');
        for (int i = 0; i < mib; ++i) {
            compressor.write(zeroMiB);
        }
        compressor.close();
        return gz;
    };

    // 6. Plain XML import rejects a single oversized compressed binary (>128 MiB uncompressed).
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QByteArray gz = makeZeroGzipMiB(129);
        const QByteArray xml =
            QByteArrayLiteral("<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">") + gz.toBase64()
            + QByteArrayLiteral("</Binary></Binaries></Meta>"
                                "<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root>"
                                "</KeePassFile>");
        const QString xmlPath = dir.filePath(QStringLiteral("single-oversized.xml"));
        QFile xmlFile(xmlPath);
        QVERIFY(xmlFile.open(QIODevice::WriteOnly));
        QCOMPARE(xmlFile.write(xml), xml.size());
        xmlFile.close();

        Database db;
        QString err;
        QVERIFY(!db.import(xmlPath, &err));
        QVERIFY(err.contains(QStringLiteral("maximum allowed size"), Qt::CaseInsensitive));
    }

    // 7. Plain XML import rejects cumulative oversized compressed binaries (3 x 90 MiB > 256 MiB).
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QByteArray gz90 = makeZeroGzipMiB(90).toBase64();
        QByteArray xml = QByteArrayLiteral("<KeePassFile><Meta><Binaries>");
        for (int i = 0; i < 3; ++i) {
            xml += QByteArrayLiteral("<Binary ID=\"") + QByteArray::number(i)
                   + QByteArrayLiteral("\" Compressed=\"True\">") + gz90 + QByteArrayLiteral("</Binary>");
        }
        xml += QByteArrayLiteral("</Binaries></Meta>"
                                 "<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root>"
                                 "</KeePassFile>");
        const QString xmlPath = dir.filePath(QStringLiteral("total-oversized.xml"));
        QFile xmlFile(xmlPath);
        QVERIFY(xmlFile.open(QIODevice::WriteOnly));
        QCOMPARE(xmlFile.write(xml), xml.size());
        xmlFile.close();

        Database db;
        QString err;
        QVERIFY(!db.import(xmlPath, &err));
        QVERIFY(err.contains(QStringLiteral("maximum allowed size"), Qt::CaseInsensitive));
    }

    // 8. Authenticated KDBX 3.1 vault save and reopen still succeeds with an attachment above the XML import cap.
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString vaultPath = dir.filePath(QStringLiteral("large-kdbx3.kdbx"));
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        const qint64 largeSize = 129LL * 1024 * 1024;
        {
            Database db;
            auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX3);
            QVERIFY(kdf);
            kdf->setRounds(1);
            QVERIFY(db.changeKdf(kdf));
            QVERIFY(db.setKey(key));
            auto* entry = new Entry();
            entry->setUuid(QUuid::createUuid());
            entry->setTitle(QStringLiteral("Large Attachment"));
            entry->attachments()->set(QStringLiteral("big.bin"), QByteArray(static_cast<qsizetype>(largeSize), '\0'));
            entry->setGroup(db.rootGroup());

            QString err;
            QVERIFY2(db.saveAs(vaultPath, Database::Atomic, {}, &err), qPrintable(err));
        }

        Database reopened;
        QString err;
        QVERIFY2(reopened.open(vaultPath, key, &err), qPrintable(err));
        QCOMPARE(reopened.formatVersion(), KeePass2::FILE_VERSION_3_1);
        QCOMPARE(reopened.rootGroup()->entries().size(), 1);
        QCOMPARE(
            qint64(reopened.rootGroup()->entries().first()->attachments()->value(QStringLiteral("big.bin")).size()),
            largeSize);
    }
}
