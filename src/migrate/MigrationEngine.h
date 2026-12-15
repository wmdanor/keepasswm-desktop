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

#ifndef KEEPASSXC_MIGRATIONENGINE_H
#define KEEPASSXC_MIGRATIONENGINE_H

#include <QJsonObject>
#include <QList>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QUuid>

class CompositeKey;
class Database;

namespace Migration
{
    inline constexpr int SchemaVersion = 1;
    inline constexpr const char* ArchiveGroupName = "_Migration Archive";
    inline constexpr const char* AppliedPlansCustomDataKey = "KeePassXC.Migration.AppliedPlans";

    enum class AuthMode
    {
        Interactive,
        PasswordStdin,
        NoPassword,
        ExplicitKey
    };

    struct UnlockOptions
    {
        AuthMode authMode = AuthMode::Interactive;
        QString keyFilePath;
        bool quiet = false;
        QSharedPointer<const CompositeKey> explicitKey;
    };

    enum class EntryStatus
    {
        Candidate,
        Archived,
        Recycled,
        TemplateDefinition
    };

    struct CommandResult
    {
        int exitCode = 0;
        QJsonObject payload;
        QString errorMessage;
    };

    QUuid parseUuidFlexible(const QString& raw);
    QString formatUuid(const QUuid& uuid);
    QString formatUuidHex(const QUuid& uuid);

    QString computeDatabaseFingerprint(const Database& db);
    QString computeFileSha256(const QString& filePath, QString* error = nullptr);
    bool writeJsonFileAtomic0600(const QString& filePath, const QJsonObject& json, QString* error = nullptr);

    bool buildCompositeKey(const QString& dbDisplayName,
                           const UnlockOptions& auth,
                           QSharedPointer<const CompositeKey>& outKey,
                           QString* error = nullptr);
    QSharedPointer<Database>
    openDatabaseWithKey(const QString& dbPath, const QSharedPointer<const CompositeKey>& key, QString* error = nullptr);

    CommandResult scanDatabase(const QString& dbPath, const UnlockOptions& auth, bool redacted);
    CommandResult scanDatabaseObject(const QSharedPointer<Database>& db, const QString& fileSha256, bool redacted);

    CommandResult inspectEntries(const QString& dbPath,
                                 const UnlockOptions& auth,
                                 const QStringList& entryUuidStrings,
                                 bool allCandidates,
                                 bool redacted);
    CommandResult inspectEntriesObject(const QSharedPointer<Database>& db,
                                       const QStringList& entryUuidStrings,
                                       bool allCandidates,
                                       bool redacted);

    CommandResult exportTemplates(const QString& dbPath, const UnlockOptions& auth, bool builtinOnly, bool redacted);
    CommandResult exportTemplatesObject(const QSharedPointer<Database>& db, bool builtinOnly, bool redacted);
} // namespace Migration

#endif // KEEPASSXC_MIGRATIONENGINE_H
