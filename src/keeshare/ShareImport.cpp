/*
 *  Copyright (C) 2019 KeePassXC Team <team@keepassxc.org>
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
#include "ShareImport.h"
#include "core/Merger.h"
#include "format/KeePass2Reader.h"
#include "keeshare/KeeShare.h"
#include "keys/PasswordKey.h"

#include <../minizip/unzip.h>
#include <QBuffer>
#include <QFile>
#include <QScopeGuard>

#include <cstring>

namespace
{
    constexpr qint64 MaxShareContainerBytes = 128LL * 1024 * 1024;

    QByteArray readZipFile(void* uf, bool* ok, QString* error)
    {
        if (ok) {
            *ok = false;
        }
        if (unzOpenCurrentFile(uf) != UNZ_OK) {
            if (error) {
                *error = ShareImport::tr("Unable to open entry in shared archive.");
            }
            return {};
        }

        bool closed = false;
        const auto closeGuard = qScopeGuard([&] {
            if (!closed) {
                closed = true;
                unzCloseCurrentFile(uf);
            }
        });

        QByteArray data;
        char buffer[8192];
        while (true) {
            const int bytes = unzReadCurrentFile(uf, buffer, sizeof(buffer));
            if (bytes < 0) {
                data.clear();
                if (error) {
                    *error = ShareImport::tr("Failed to read entry from shared archive.");
                }
                return {};
            }
            if (bytes == 0) {
                break;
            }
            if (bytes > MaxShareContainerBytes - data.size()) {
                data.clear();
                if (error) {
                    *error = ShareImport::tr("Shared archive entry exceeds maximum allowed size.");
                }
                return {};
            }
            data.append(buffer, bytes);
        }

        closed = true;
        if (unzCloseCurrentFile(uf) != UNZ_OK) {
            data.clear();
            if (error) {
                *error = ShareImport::tr("Shared archive entry failed integrity check.");
            }
            return {};
        }

        if (ok) {
            *ok = true;
        }
        return data;
    }
} // namespace

ShareObserver::Result ShareImport::containerInto(const QString& resolvedPath,
                                                 const KeeShareSettings::Reference& reference,
                                                 Group* targetGroup)
{
    QByteArray dbData;

    const QByteArray encodedPath = QFile::encodeName(resolvedPath);
    auto uf = unzOpen64(encodedPath.constData());
    if (uf) {
        const auto closeArchive = qScopeGuard([uf] { unzClose(uf); });
        // Open zip share, extract database portion, ignore signature file
        char zipFileName[256] = {};
        bool foundContainer = false;
        auto err = unzGoToFirstFile(uf);
        while (err == UNZ_OK) {
            std::memset(zipFileName, 0, sizeof(zipFileName));
            unz_file_info64 fileInfo{};
            if (unzGetCurrentFileInfo64(uf, &fileInfo, zipFileName, sizeof(zipFileName) - 1, nullptr, 0, nullptr, 0)
                != UNZ_OK) {
                return {reference.path,
                        ShareObserver::Result::Error,
                        ShareImport::tr("Failed to read shared archive directory.")};
            }
            if (fileInfo.size_filename < sizeof(zipFileName)
                && QString::fromUtf8(zipFileName, static_cast<qsizetype>(fileInfo.size_filename))
                           .compare(KeeShare::containerFileName())
                       == 0) {
                if (foundContainer) {
                    return {reference.path,
                            ShareObserver::Result::Error,
                            ShareImport::tr("Shared archive contains duplicate database entries.")};
                }
                if (fileInfo.uncompressed_size > static_cast<ZPOS64_T>(MaxShareContainerBytes)) {
                    return {reference.path,
                            ShareObserver::Result::Error,
                            ShareImport::tr("Shared archive entry exceeds maximum allowed size.")};
                }
                bool readOk = false;
                QString readError;
                dbData = readZipFile(uf, &readOk, &readError);
                if (!readOk) {
                    return {reference.path, ShareObserver::Result::Error, readError};
                }
                foundContainer = true;
            }
            err = unzGoToNextFile(uf);
        }
        if (err != UNZ_END_OF_LIST_OF_FILE) {
            return {reference.path,
                    ShareObserver::Result::Error,
                    ShareImport::tr("Shared archive directory is corrupted.")};
        }
        if (!foundContainer) {
            return {reference.path,
                    ShareObserver::Result::Error,
                    ShareImport::tr("Shared archive does not contain a database file.")};
        }
    } else {
        // Open KDBX file directly
        QFile file(resolvedPath);
        if (!file.open(QIODevice::ReadOnly)) {
            qCritical("Unable to open file %s.", qPrintable(reference.path));
            return {reference.path, ShareObserver::Result::Error, file.errorString()};
        }
        if (file.size() > MaxShareContainerBytes) {
            return {reference.path,
                    ShareObserver::Result::Error,
                    ShareImport::tr("Shared database exceeds maximum allowed size.")};
        }
        dbData = file.read(MaxShareContainerBytes + 1);
        if (file.error() != QFileDevice::NoError) {
            return {reference.path, ShareObserver::Result::Error, file.errorString()};
        }
        if (dbData.size() > MaxShareContainerBytes) {
            return {reference.path,
                    ShareObserver::Result::Error,
                    ShareImport::tr("Shared database exceeds maximum allowed size.")};
        }
        file.close();
    }

    QBuffer buffer(&dbData);
    buffer.open(QIODevice::ReadOnly);

    KeePass2Reader reader;
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(reference.password));
    auto sourceDb = QSharedPointer<Database>::create();
    sourceDb->setEmitModified(false);
    if (!reader.readDatabase(&buffer, key, sourceDb.data())) {
        qCritical("Error while parsing the database: %s", qPrintable(reader.errorString()));
        return {reference.path, ShareObserver::Result::Error, reader.errorString()};
    }
    sourceDb->setEmitModified(true);

    qDebug("Synchronize %s %s with %s",
           qPrintable(reference.path),
           qPrintable(targetGroup->name()),
           qPrintable(sourceDb->rootGroup()->name()));

    Merger merger(sourceDb->rootGroup(), targetGroup);
    merger.setForcedMergeMode(Group::Synchronize);
    merger.setSkipDatabaseCustomData(true);
    auto changelist = merger.merge();
    if (merger.hasError()) {
        qCritical("Error while merging shared database: %s", qPrintable(merger.lastError()));
        return {reference.path, ShareObserver::Result::Error, merger.lastError()};
    }
    if (!changelist.isEmpty()) {
        return {reference.path, ShareObserver::Result::Success, ShareImport::tr("Successful import")};
    }

    return {};
}
