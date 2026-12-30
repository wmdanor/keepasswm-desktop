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

#ifndef KEEPASSXC_VAULTSESSION_H
#define KEEPASSXC_VAULTSESSION_H

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QSet>
#include <QSharedPointer>
#include <QStringList>
#include <QUrl>
#include <QUuid>
#include <QVector>

#include <optional>

class ChallengeResponseKey;
class Database;
class Entry;
class Group;

class VaultSession : public QObject
{
    Q_OBJECT

public:
    struct GroupItem
    {
        QUuid id;
        QUuid parent;
        QString name;
        bool isRecycleBin = false;
        int iconNumber = 0;
        QUuid iconUuid;
        int entryCount = 0;
        bool isTemplatesGroup = false;
        QString notes;
        bool isRoot = false;
        bool isRecycled = false;
        bool canDelete = false;
        bool canRestore = false;

        int searchingEnabled = 0; // Group::TriState
        int autoTypeEnabled = 0; // Group::TriState
        bool parentSearchingResolved = true;
        bool parentAutoTypeResolved = true;
        QString defaultAutoTypeSequence;
        QString effectiveAutoTypeSequence;
        QString parentEffectiveAutoTypeSequence;
        bool expires = false;
        QDateTime expiryTime;

        int browserHideEntries = 0;
        int browserSkipAutoSubmit = 0;
        int browserOnlyHttpAuth = 0;
        int browserNotHttpAuth = 0;
        int browserOmitWww = 0;
        bool parentBrowserHideResolved = false;
        bool parentBrowserSkipAutoSubmitResolved = false;
        bool parentBrowserOnlyHttpAuthResolved = false;
        bool parentBrowserNotHttpAuthResolved = false;
        bool parentBrowserOmitWwwResolved = false;
        std::optional<QString> browserRestrictKey;
        QString parentBrowserRestrictKey;
    };

    struct GroupEdit
    {
        GroupEdit() = default;
        GroupEdit(QString name_,
                  QString notes_ = {},
                  std::optional<int> iconNumber_ = std::nullopt,
                  std::optional<QUuid> iconUuid_ = std::nullopt)
            : name(std::move(name_))
            , notes(std::move(notes_))
            , iconNumber(iconNumber_)
            , iconUuid(iconUuid_)
        {
        }

        QString name;
        QString notes;
        std::optional<int> iconNumber;
        std::optional<QUuid> iconUuid;
        std::optional<int> searchingEnabled;
        std::optional<int> autoTypeEnabled;
        std::optional<QString> defaultAutoTypeSequence;
        std::optional<bool> expires;
        std::optional<QDateTime> expiryTime;

        std::optional<int> browserHideEntries;
        std::optional<int> browserSkipAutoSubmit;
        std::optional<int> browserOnlyHttpAuth;
        std::optional<int> browserNotHttpAuth;
        std::optional<int> browserOmitWww;
        bool updateBrowserRestrictKey = false;
        std::optional<QString> browserRestrictKey;
    };

    struct EntryItem
    {
        QUuid id;
        QString title;
        QString username;
        bool hasTotp = false;
        bool recycled = false;
        int iconNumber = 0;
        QUuid iconUuid;
        QString url;
        QString groupName;
        QStringList tags;
        bool expired = false;
        bool hasAttachments = false;
        QDateTime creationTime;
        QDateTime lastModificationTime;
        QString templateName = {};
        QString templateId = {};
        QString subtitle = {};
        bool isFavorite = false;
        bool hasPasskey = false;
        bool expiringSoon = false;
    };

    enum class FieldType
    {
        Inline,
        ProtectedInline,
        Multiline,
        ProtectedMultiline,
        Url,
        Date,
        YearMonth,
        Divider
    };

    struct Field
    {
        QString key;
        QString label;
        QString value;
        bool protectedValue;
        bool hasValue;
        bool custom;
        bool canRename;
        bool fromTemplate = false;
        FieldType fieldType = FieldType::Inline;
        int templatePosition = -1;
        bool existsOnEntry = true;
    };

    struct TemplateField
    {
        QString key;
        QString label;
        FieldType type = FieldType::Inline;
        bool protectedValue = false;
        bool custom = true;
        int position = 0;
        QString defaultValue;
    };

    struct TemplateInfo
    {
        QString id;
        QUuid entryUuid;
        QString name;
        int iconNumber = 0;
        QUuid iconUuid;
        bool builtIn = false;
        QList<TemplateField> fields;
    };

    struct PasswordStrength
    {
        enum class Quality
        {
            Empty,
            Bad,
            Poor,
            Weak,
            Good,
            Excellent
        };

        Quality quality = Quality::Empty;
        double entropy = 0.0;
        int score = 0;
    };

    struct PasswordHealthTask
    {
        QUuid entryId;
        QByteArray passwordDigest;
        QString effectivePassword;
    };

    struct PasswordHealthResult
    {
        QUuid entryId;
        QByteArray passwordDigest;
        PasswordStrength strength;
    };

    struct TotpInfo
    {
        bool configured = false;
        bool valid = false;
        uint step = 30;
        uint digits = 6;
        bool steam = false;
        int algorithm = 0;
    };

    struct TotpCode
    {
        bool valid = false;
        QString code;
        uint remainingSeconds = 0;
        uint stepSeconds = 30;
        bool steam = false;
    };

    struct TotpEdit
    {
        enum class Action
        {
            Keep,
            Set,
            Remove
        };

        Action action = Action::Keep;
        QString secretOrUri;
        bool steam = false;
        bool custom = false;
        uint digits = 6;
        uint step = 30;
        int algorithm = 0;
    };

    struct CustomIconItem
    {
        QUuid id;
        QString name;
        QByteArray data;
    };

    struct AttachmentInfo
    {
        QString key;
        int size = 0;
    };

    struct HistoryEntryItem
    {
        int index = -1;
        QDateTime lastModificationTime;
        QString title;
        QString username;
        int size = 0;
        QStringList changedFields;
    };

    struct PasskeyInfo
    {
        bool present = false;
        QString relyingParty;
        QString username;
        QString credentialId;
    };

    // A website or Android app an entry belongs to, in addition to its main URL
    struct LinkItem
    {
        // Empty until the link is saved
        QString key;
        // The URL, or the package name of an app
        QString value;
        bool app = false;
        // The app was verified for a passkey, so its signing certificate is stored next to it
        bool verified = false;
    };

    struct AutoTypeAssociationItem
    {
        QString window;
        QString sequence;

        bool operator==(const AutoTypeAssociationItem& other) const
        {
            return window == other.window && sequence == other.sequence;
        }
    };

    struct EntryDetails
    {
        QString templateName;
        QUuid templateId;
        bool hasTemplateSchema = false;
        bool isTemplateDefinition = false;
        QList<TemplateField> templateSchemaFields;
        QUuid groupId;
        bool recycled = false;
        bool canRestore = false;
        QStringList tags;
        PasswordStrength passwordStrength;
        TotpInfo totp;
        PasskeyInfo passkey;
        QDateTime creationTime;
        QDateTime lastModificationTime;
        QList<Field> fields;
        QList<AttachmentInfo> attachments;
        QList<HistoryEntryItem> history;
        int iconNumber = 0;
        QUuid iconUuid;
        QString groupName;
        bool expires = false;
        bool expired = false;
        QDateTime expiryTime;
        bool autoTypeEnabled = true;
        bool groupAutoTypeEnabled = true;
        QString defaultAutoTypeSequence;
        QString effectiveAutoTypeSequence;
        QList<AutoTypeAssociationItem> autoTypeAssociations;
        bool browserHideEntry = false;
        bool browserSkipAutoSubmit = false;
        bool browserOnlyHttpAuth = false;
        bool browserNotHttpAuth = false;
        QList<LinkItem> links;
        bool isFavorite = false;
        bool expiringSoon = false;
    };

    struct TagItem
    {
        QString name;
        int count = 0;
    };

    struct VaultSummary
    {
        int totalEntries = 0;
        int favoriteEntries = 0;
        int loginEntries = 0;
        int totpEntries = 0;
        int passkeyEntries = 0;
        int weakEntries = 0;
        int reusedEntries = 0;
        int expiredEntries = 0;
        int expiringSoonEntries = 0;
        int recycledEntries = 0;
        QHash<QString, int> templateCounts;
    };

    enum class SmartFilter
    {
        None,
        AllItems,
        Favorites,
        Logins,
        WithTotp,
        Passkeys,
        Template,
        Weak,
        Reused,
        Expired,
        ExpiringSoon,
        Tag,
        RecycleBin
    };

    enum class SortOrder
    {
        Default,
        GroupOrder,
        TitleAsc,
        TitleDesc,
        ModifiedDesc,
        CreatedDesc
    };
    Q_ENUM(SortOrder)

    struct CloneOptions
    {
        bool renameTitle = true;
        bool referenceCredentials = false;
        bool includeHistory = false;
    };

    struct EntryFilter
    {
        SmartFilter smart = SmartFilter::None;
        QUuid groupId;
        QString tag;
        QString query;
        bool onlyWithTotp = false;
        bool onlyWithUrl = false;
        SortOrder sort = SortOrder::Default;
        QString templateId = {};
        // A regular entry that is listed even if it does not match, such as one that was just edited
        QUuid alwaysIncludeId = {};
    };

    struct EntryIndexRecord
    {
        EntryItem item;
        QUuid groupId;
        bool isRegular = false;
        bool isLogin = false;
        bool isRecycled = false;
        bool hasExpiry = false;
        QDateTime expiryTimeUtc;
        bool isWeakCached = false;
        bool isWeak = false;
        bool isReused = false;
        QString templateCanonicalId;
        QString templateNameLower;
        QString titleFolded;
    };

    struct VaultSnapshot
    {
        QVector<EntryIndexRecord> records;
        VaultSummary baseSummary;
        bool weakCountComplete = true;
        QList<TagItem> tagItems;
        QList<TemplateInfo> templates;
        QHash<QString, QString> templateCanonicalByIdUpper;
        QHash<QString, QString> templateCanonicalByNameLower;
        QHash<QString, QString> builtInIdToCanonicalId;
        QHash<QUuid, int> recordIndexById;
        QUuid recycleBinId;
    };

    struct CustomFieldEdit
    {
        std::optional<QString> originalKey;
        QString key;
        std::optional<QString> value;
        bool protect = false;
    };

    struct EntryEdit
    {
        QMap<QString, QString> standardFields;
        QList<CustomFieldEdit> customFields;
        bool rememberCustomFieldOrder = false;
        std::optional<QStringList> tags;
        TotpEdit totp;
        std::optional<QString> templateId;
        std::optional<int> iconNumber;
        std::optional<QUuid> iconUuid;
        std::optional<QUuid> groupId;
        std::optional<bool> expires;
        std::optional<QDateTime> expiryTime;
        std::optional<bool> autoTypeEnabled;
        std::optional<QString> defaultAutoTypeSequence;
        bool updateAutoTypeAssociations = false;
        QList<AutoTypeAssociationItem> autoTypeAssociations;
        bool updateBrowserSettings = false;
        bool browserHideEntry = false;
        bool browserSkipAutoSubmit = false;
        bool browserOnlyHttpAuth = false;
        bool browserNotHttpAuth = false;
        bool updateLinks = false;
        QList<LinkItem> links;
        QMap<QString, QByteArray> attachmentsToAdd;
        QStringList attachmentsToRemove;
    };

    // Parses what a user typed: a URL, or "androidapp://" followed by a package name
    static LinkItem parseLink(const QString& text);

    enum class ReferenceHandling
    {
        Keep,
        Overwrite
    };

    struct PasswordOptions
    {
        int length = 24;
        bool lower = true;
        bool upper = true;
        bool numbers = true;
        bool symbols = true;
        bool excludeLookAlike = true;
    };

    struct PassphraseOptions
    {
        int wordCount = 6;
        QString separator = QStringLiteral("-");
        int wordCase = 0;
        QString wordList;
    };

    struct WordListInfo
    {
        QString name;
        QString value;
        bool isCustom = false;
    };

    explicit VaultSession(QObject* parent = nullptr);
    ~VaultSession() override;

    bool unlock(const QString& path,
                const QString& password,
                const QString& keyFile,
                QString* error,
                const QSharedPointer<ChallengeResponseKey>& challengeResponseKey = {});
    bool adoptDatabase(const QSharedPointer<Database>& database, QString* error = nullptr);
    void lock();
    bool isUnlocked() const;
    bool isBusy() const;
    bool hasChanges() const;
    bool canEdit() const;
    bool recycleBinEnabled() const;
    QString filePath() const;

    /// Internal bridge returning the live Database for staged Classic dialogs.
    QSharedPointer<Database> legacyDatabase() const;
    Entry* legacyEntry(const QUuid& id) const;
    Group* legacyGroup(const QUuid& groupId) const;

    QList<GroupItem> groups() const;
    GroupItem groupDetails(const QUuid& groupId) const;
    QStringList browserKeys() const;
    QUuid createGroup(const QUuid& parentGroupId, const GroupEdit& edit, QString* error);
    bool updateGroup(const QUuid& groupId, const GroupEdit& edit, QString* error);
    QUuid cloneGroup(const QUuid& groupId, QString* error = nullptr);
    bool sortSubgroups(const QUuid& groupId, bool reverse, QString* error = nullptr);
    bool moveGroup(const QUuid& groupId, const QUuid& targetParentId, QString* error);
    bool recycleGroup(const QUuid& groupId, QString* error);
    bool restoreGroup(const QUuid& groupId, QString* error);
    bool deleteGroupPermanently(const QUuid& groupId, QString* error);
    bool emptyRecycleBin(QString* error);

    struct TemplateDefinitionEdit
    {
        QString name;
        int iconNumber = 0;
        std::optional<QUuid> iconUuid;
        QString notes;
        QList<TemplateField> fields;
    };

    QList<TemplateInfo> templates() const;
    static FieldType resolveEffectiveFieldType(FieldType baseType,
                                               bool isProtected,
                                               const QString& key,
                                               const QString& label,
                                               const QString& templateName,
                                               const QString& baselineValue = {});
    std::optional<TemplateDefinitionEdit> templateDetails(const QString& templateId) const;
    QUuid ensureTemplatesGroup(QString* error = nullptr);
    QUuid createTemplate(const TemplateDefinitionEdit& edit, QString* error = nullptr);
    bool updateTemplate(const QUuid& templateEntryId, const TemplateDefinitionEdit& edit, QString* error = nullptr);
    QUuid materializeBuiltInTemplate(const QString& builtInTemplateId, QString* error = nullptr);
    std::optional<TemplateDefinitionEdit> templateEditFromEntry(const QUuid& entryId) const;
    QUuid defaultCreateGroup(const QUuid& preferredGroup = {}) const;
    QString defaultUserName() const;
    QStringList tags() const;
    VaultSummary summary() const;
    VaultSummary summaryFast(bool* weakCountComplete = nullptr) const;
    QVector<PasswordHealthTask> uncachedPasswordTasks() const;
    void applyPasswordHealthResults(const QVector<PasswordHealthResult>& results);
    QList<TagItem> tagItems() const;

    QList<EntryItem> entries(const QUuid& group, const QString& query = {}) const;
    QList<EntryItem> entries(const EntryFilter& filter) const;
    QSharedPointer<const VaultSnapshot> snapshot() const;
    void invalidateSnapshot();
    static QString extractTextSearchQuery(const QString& rawQuery);
    QSet<QUuid> searchCandidateIds(const EntryFilter& filter) const;
    static QList<EntryItem> querySnapshot(const QSharedPointer<const VaultSnapshot>& snapshot,
                                          const EntryFilter& filter,
                                          const std::optional<QSet<QUuid>>& textSearchMatches = std::nullopt,
                                          const QDateTime& nowUtc = {});
    EntryDetails details(const QUuid& entry) const;
    QByteArray customIconData(const QUuid& iconUuid) const;
    QList<CustomIconItem> customIcons() const;
    QUuid addCustomIcon(const QByteArray& imageBytes, const QString& name = {}, QString* error = nullptr);
    QString fieldValue(const QUuid& entry, const QString& key) const;
    TotpCode totpCode(const QUuid& entry) const;
    QString totpUri(const QUuid& entryId) const;
    static TotpInfo parseTotpInput(const QString& secretOrUri, QString* error = nullptr);
    QUrl launchUrl(const QUuid& entry, QString* error = nullptr) const;

    QByteArray attachmentData(const QUuid& entryId, const QString& key) const;
    bool addAttachment(const QUuid& entryId, const QString& key, const QByteArray& data, QString* error);
    bool removeAttachment(const QUuid& entryId, const QString& key, QString* error);

    EntryDetails historyEntryDetails(const QUuid& entryId, int historyIndex) const;
    QString historyFieldValue(const QUuid& entryId, int historyIndex, const QString& key) const;
    bool restoreHistoryItem(const QUuid& entryId, int historyIndex, QString* error);
    bool deleteHistoryItem(const QUuid& entryId, int historyIndex, QString* error);
    bool clearHistory(const QUuid& entryId, QString* error);

    QUuid createEntry(const QUuid& group, const EntryEdit& edit, QString* error);
    bool updateEntry(const QUuid& entry, const EntryEdit& edit, QString* error);
    bool moveEntry(const QUuid& entryId, const QUuid& targetGroupId, QString* error);
    QUuid duplicateEntry(const QUuid& entry, QString* error);
    QUuid cloneEntry(const QUuid& entry, const CloneOptions& options, QString* error);
    bool moveEntryOrder(const QUuid& entryId, bool moveUp, QString* error);
    bool setTagForEntries(const QList<QUuid>& entryIds, const QString& tag, bool enabled, QString* error);
    static QString favoriteTagName();
    bool setFavorite(const QUuid& entryId, bool favorite, QString* error = nullptr);
    bool setFavorites(const QList<QUuid>& entryIds, bool favorite, QString* error = nullptr);
    int referenceCount(const QUuid& entry) const;
    bool recycleEntry(const QUuid& entry, QString* error);
    bool restoreEntry(const QUuid& entry, QString* error);
    bool deleteEntryPermanently(const QUuid& entry, ReferenceHandling references, QString* error);
    int moveEntries(const QList<QUuid>& entryIds, const QUuid& targetGroupId, QString* error = nullptr);
    int recycleEntries(const QList<QUuid>& entryIds, QString* error = nullptr);
    int restoreEntries(const QList<QUuid>& entryIds, QString* error = nullptr);
    int deleteEntriesPermanently(const QList<QUuid>& entryIds,
                                 ReferenceHandling references = ReferenceHandling::Keep,
                                 QString* error = nullptr);
    bool anyEntryHasReferences(const QList<QUuid>& entryIds) const;
    bool removePasskey(const QUuid& entryId, QString* error = nullptr);
    enum class ReloadStatus
    {
        Reloaded,
        Unchanged,
        Error
    };

    bool save(QString* error);
    bool saveAs(const QString& filePath, QString* error);
    bool saveBackup(const QString& filePath, QString* error);
    ReloadStatus reload(bool mergeLocalChanges, QString* error = nullptr);

    static PasswordStrength evaluatePassword(const QString& password);
    static QVector<PasswordHealthResult> evaluatePasswordBatch(QVector<PasswordHealthTask> tasks);
    // Securely zero a secret buffer before releasing it. Shared (copy-on-write) buffers are only released, never
    // detached-and-zeroed, because their storage is still owned by another live value (e.g. the Entry itself).
    static void scrubSecret(QString& value);
    static void scrubSecret(QByteArray& value);
    // HMAC-SHA256 of a password keyed with a random per-unlock secret. Used for the strength cache and reuse
    // detection so digests cannot be correlated across sessions or brute-forced offline without the session key.
    QByteArray sessionPasswordDigest(const QString& password) const;
    static PasswordOptions defaultPasswordOptions();
    static QString generatePassword(const PasswordOptions& options, QString* error = nullptr);
    static bool isPassphraseAvailable();
    static QList<WordListInfo> availableWordLists();
    static QString resolveWordListPath(const QString& value);
    static bool importCustomWordList(const QString& sourcePath,
                                     QString* importedValue,
                                     QString* error = nullptr,
                                     bool overwrite = false);
    static bool removeCustomWordList(const QString& value, QString* error = nullptr);
    static PassphraseOptions defaultPassphraseOptions();
    static PasswordStrength evaluatePassphrase(const PassphraseOptions& options);
    static QString generatePassphrase(const PassphraseOptions& options, QString* error = nullptr);

signals:
    void unlockedChanged(bool unlocked);
    void databaseReplaced();

private:
    QSharedPointer<const VaultSnapshot> buildSnapshot() const;
    void connectDatabaseSnapshotSignals();
    PasswordStrength
    cachedStrengthForEntry(const Entry& entry, bool computeIfMissing = true, bool* cacheHit = nullptr) const;
    void resetPasswordDigestState();

    QSharedPointer<Database> m_database;
    mutable QHash<QUuid, QPair<QByteArray, PasswordStrength>> m_strengthCache;
    QByteArray m_digestKey;
    mutable QSharedPointer<const VaultSnapshot> m_snapshotCache;
    QVector<QMetaObject::Connection> m_dbSnapshotConns;
    bool m_busy = false;
    bool m_lockPending = false;
};

#endif // KEEPASSXC_VAULTSESSION_H
