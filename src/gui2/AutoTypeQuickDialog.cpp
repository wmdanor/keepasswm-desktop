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

#include "AutoTypeQuickDialog.h"
#include "ModernTheme.h"

#include "core/Clock.h"
#include "core/Config.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntrySearcher.h"
#include "core/Group.h"
#include "gui/Clipboard.h"
#include "gui/GuiFrontend.h"
#include "gui/Icons.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCursor>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPushButton>
#include <QScreen>
#include <QSet>
#include <QShortcut>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QTextDocument>
#include <QUuid>
#include <QVBoxLayout>
#include <QWindow>

#include <algorithm>

namespace
{
    enum CopyFieldKind
    {
        CopyUsername = 1,
        CopyPassword,
        CopyTotp,
        CopyUrl
    };

    struct RecentState
    {
        QString searchText;
        QUuid entryUuid;
        QString sequence;
        QString windowTitle;
        bool allEntries = false;
        qint64 timestampMs = 0;
    };

    RecentState s_recentState;

    QString entryDisplayTitle(const Entry* entry)
    {
        if (!entry) {
            return {};
        }
        const QString resolved = entry->resolveMultiplePlaceholders(entry->title()).trimmed();
        return resolved.isEmpty() ? QObject::tr("(Untitled)") : resolved;
    }

    QString entryDisplaySubtitle(const Entry* entry, const QString& sequence, bool directMatch)
    {
        if (!entry) {
            return {};
        }
        QStringList parts;
        const QString user = entry->resolveMultiplePlaceholders(entry->username()).trimmed();
        if (!user.isEmpty()) {
            parts << user;
        }
        if (auto* group = entry->group()) {
            const QString groupName = group->name().trimmed();
            if (!groupName.isEmpty()) {
                parts << groupName;
            }
        }
        if (!sequence.isEmpty() && sequence != entry->effectiveAutoTypeSequence()) {
            parts << sequence;
        } else if (directMatch) {
            parts << QObject::tr("Matched");
        }
        return parts.join(QStringLiteral(" · "));
    }
} // namespace

AutoTypeQuickDialog::AutoTypeQuickDialog(QWidget* parent)
    : QDialog(parent)
{
    setObjectName(QStringLiteral("modernAutoTypeDialog"));
    setAttribute(Qt::WA_DeleteOnClose);
    setAttribute(Qt::WA_X11BypassTransientForHint);
    setWindowFlags((windowFlags() | Qt::Dialog | Qt::WindowStaysOnTopHint) & ~Qt::WindowContextHelpButtonHint);
    setWindowTitle(tr("Quick Auto-Type — KeePassWM"));
    setWindowIcon(icons()->applicationIcon());

    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(14, 14, 14, 14);
    outerLayout->setSpacing(10);

    auto* card = new QFrame(this);
    card->setObjectName(QStringLiteral("autoTypeCard"));
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(14, 12, 14, 12);
    cardLayout->setSpacing(10);

    // Top context bar
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(8);

    auto* titleLabel = new QLabel(tr("Quick Auto-Type"), card);
    titleLabel->setObjectName(QStringLiteral("sectionTitle"));
    titleLabel->setTextFormat(Qt::PlainText);
    headerRow->addWidget(titleLabel);

    m_contextLabel = new QLabel(card);
    m_contextLabel->setObjectName(QStringLiteral("autoTypeWindowContextLabel"));
    m_contextLabel->setTextFormat(Qt::PlainText);
    m_contextLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_contextLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    headerRow->addWidget(m_contextLabel, 1);

    cardLayout->addLayout(headerRow);

    // Search + Matches / All Entries toggle
    auto* searchRow = new QHBoxLayout();
    searchRow->setSpacing(8);

    m_searchInput = new QLineEdit(card);
    m_searchInput->setObjectName(QStringLiteral("autoTypeSearchInput"));
    m_searchInput->setPlaceholderText(tr("Search vault to Auto-Type…"));
    m_searchInput->setClearButtonEnabled(true);
    m_searchInput->addAction(icons()->icon(QStringLiteral("system-search")), QLineEdit::LeadingPosition);
    m_searchInput->installEventFilter(this);
    searchRow->addWidget(m_searchInput, 1);

    m_allEntriesButton = new QPushButton(tr("All entries"), card);
    m_allEntriesButton->setObjectName(QStringLiteral("autoTypeAllEntriesButton"));
    m_allEntriesButton->setCheckable(true);
    m_allEntriesButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_F));
    m_allEntriesButton->setToolTip(tr("Toggle searching all unlocked entries (Ctrl+F)"));
    searchRow->addWidget(m_allEntriesButton);

    cardLayout->addLayout(searchRow);

    // The list and the "no matches" message share one place, so the rest of the window does not move
    m_resultsStack = new QStackedWidget(card);

    // Match list using shared Modern EntryListDelegate
    m_entryList = new QListWidget(m_resultsStack);
    m_entryList->setObjectName(QStringLiteral("autoTypeEntryList"));
    m_entryList->setSelectionMode(QAbstractItemView::SingleSelection);
    m_entryList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_entryList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_entryList->setUniformItemSizes(true);
    m_entryList->setContextMenuPolicy(Qt::CustomContextMenu);
    m_entryList->setItemDelegate(new EntryListDelegate(m_entryList));
    m_entryList->installEventFilter(this);
    m_resultsStack->addWidget(m_entryList);

    m_emptyLabel = new QLabel(tr("No matching Auto-Type entries."), m_resultsStack);
    m_emptyLabel->setObjectName(QStringLiteral("emptyHint"));
    m_emptyLabel->setTextFormat(Qt::PlainText);
    m_emptyLabel->setAlignment(Qt::AlignCenter);
    m_resultsStack->addWidget(m_emptyLabel);
    cardLayout->addWidget(m_resultsStack, 1);

    // Footer action bar: Auto-Type primary row + Copy secondary row
    auto* actionBar = new QFrame(card);
    actionBar->setObjectName(QStringLiteral("autoTypeActionBar"));
    auto* actionLayout = new QVBoxLayout(actionBar);
    actionLayout->setContentsMargins(10, 10, 10, 10);
    actionLayout->setSpacing(8);

    auto* typeRow = new QHBoxLayout();
    typeRow->setSpacing(6);

    m_primaryAutoTypeButton =
        new QPushButton(icons()->icon(QStringLiteral("auto-type")), tr("Auto-Type  ↵"), actionBar);
    m_primaryAutoTypeButton->setObjectName(QStringLiteral("autoTypePrimaryButton"));
    m_primaryAutoTypeButton->setToolTip(tr("Execute the selected Auto-Type sequence (Return)"));
    typeRow->addWidget(m_primaryAutoTypeButton);

    m_typeUserButton = new QPushButton(tr("Type User"), actionBar);
    m_typeUserButton->setObjectName(QStringLiteral("autoTypeUserButton"));
    m_typeUserButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_1));
    m_typeUserButton->setToolTip(tr("Auto-Type {USERNAME} only (Ctrl+1)"));
    typeRow->addWidget(m_typeUserButton);

    m_typePassButton = new QPushButton(tr("Type Pass"), actionBar);
    m_typePassButton->setObjectName(QStringLiteral("autoTypePassButton"));
    m_typePassButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_2));
    m_typePassButton->setToolTip(tr("Auto-Type {PASSWORD} only (Ctrl+2)"));
    typeRow->addWidget(m_typePassButton);

    m_typeTotpButton = new QPushButton(tr("Type 2FA"), actionBar);
    m_typeTotpButton->setObjectName(QStringLiteral("autoTypeTotpButton"));
    m_typeTotpButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_3));
    m_typeTotpButton->setToolTip(tr("Auto-Type {TOTP} only (Ctrl+3)"));
    typeRow->addWidget(m_typeTotpButton);

    m_typeUrlButton = new QPushButton(tr("Type URL"), actionBar);
    m_typeUrlButton->setObjectName(QStringLiteral("autoTypeUrlButton"));
    m_typeUrlButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_4));
    m_typeUrlButton->setToolTip(tr("Auto-Type {URL} only (Ctrl+4)"));
    typeRow->addWidget(m_typeUrlButton);

#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    m_typeVirtualButton = new QPushButton(tr("Virtual"), actionBar);
    m_typeVirtualButton->setObjectName(QStringLiteral("autoTypeVirtualButton"));
    m_typeVirtualButton->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_5));
    m_typeVirtualButton->setToolTip(tr("Auto-Type using Virtual Keyboard (Ctrl+5)"));
    typeRow->addWidget(m_typeVirtualButton);
#endif

    typeRow->addStretch(1);
    actionLayout->addLayout(typeRow);

    auto* copyRow = new QHBoxLayout();
    copyRow->setSpacing(6);

    auto* copyCaption = new QLabel(tr("Copy:"), actionBar);
    copyCaption->setObjectName(QStringLiteral("autoTypeHintLabel"));
    copyCaption->setTextFormat(Qt::PlainText);
    copyRow->addWidget(copyCaption);

    m_copyUserButton = new QPushButton(icons()->icon(QStringLiteral("username-copy")), tr("User"), actionBar);
    m_copyUserButton->setObjectName(QStringLiteral("autoTypeCopyUserButton"));
    m_copyUserButton->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_1));
    m_copyUserButton->setToolTip(tr("Copy Username and close (Ctrl+Shift+1 / Ctrl+B)"));
    copyRow->addWidget(m_copyUserButton);

    m_copyPassButton = new QPushButton(icons()->icon(QStringLiteral("password-copy")), tr("Password"), actionBar);
    m_copyPassButton->setObjectName(QStringLiteral("autoTypeCopyPassButton"));
    m_copyPassButton->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_2));
    m_copyPassButton->setToolTip(tr("Copy Password and close (Ctrl+Shift+2 / Ctrl+C)"));
    copyRow->addWidget(m_copyPassButton);

    m_copyTotpButton = new QPushButton(icons()->icon(QStringLiteral("totp")), tr("2FA"), actionBar);
    m_copyTotpButton->setObjectName(QStringLiteral("autoTypeCopyTotpButton"));
    m_copyTotpButton->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_3));
    m_copyTotpButton->setToolTip(tr("Copy TOTP and close (Ctrl+Shift+3 / Ctrl+T)"));
    copyRow->addWidget(m_copyTotpButton);

    m_copyUrlButton = new QPushButton(icons()->icon(QStringLiteral("url-copy")), tr("URL"), actionBar);
    m_copyUrlButton->setObjectName(QStringLiteral("autoTypeCopyUrlButton"));
    m_copyUrlButton->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_4));
    m_copyUrlButton->setToolTip(tr("Copy URL and close (Ctrl+Shift+4 / Ctrl+U)"));
    copyRow->addWidget(m_copyUrlButton);

    copyRow->addStretch(1);

    m_cancelButton = new QPushButton(tr("Cancel"), actionBar);
    m_cancelButton->setObjectName(QStringLiteral("autoTypeCancelButton"));
    m_cancelButton->setToolTip(tr("Close without typing (Esc)"));
    copyRow->addWidget(m_cancelButton);

    actionLayout->addLayout(copyRow);

    auto* shortcutHint =
        new QLabel(tr("↑/↓ select  ·  ↵ Auto-Type  ·  Ctrl+1..4 Type field  ·  Ctrl+Shift+1..4 Copy field"), actionBar);
    shortcutHint->setObjectName(QStringLiteral("autoTypeHintLabel"));
    shortcutHint->setTextFormat(Qt::PlainText);
    shortcutHint->setWordWrap(true);
    actionLayout->addWidget(shortcutHint);

    cardLayout->addWidget(actionBar);
    outerLayout->addWidget(card);

    m_searchTimer.setSingleShot(true);
    m_searchTimer.setInterval(60);

    if (auto* host = GuiFrontendHost::activeHost()) {
        connect(host, &GuiFrontendHost::databaseLocked, this, &AutoTypeQuickDialog::abortOnLock);
    }

    connect(m_searchInput, &QLineEdit::textEdited, this, [this] { m_searchAutoSelected = false; });
    connect(m_searchInput, &QLineEdit::selectionChanged, this, [this] {
        if (m_searchAutoSelected && m_searchInput->selectedText() != m_searchInput->text()) {
            m_searchAutoSelected = false;
        }
    });
    connect(m_searchInput, &QLineEdit::textChanged, this, [this] { m_searchTimer.start(); });
    connect(&m_searchTimer, &QTimer::timeout, this, &AutoTypeQuickDialog::rebuildList);
    connect(m_allEntriesButton, &QPushButton::toggled, this, [this](bool) {
        if (!m_suppressScopeToggle) {
            m_autoSwitchedToAll = false;
            rebuildList();
        }
    });

    connect(m_entryList, &QListWidget::currentRowChanged, this, [this](int) { updateActionStates(); });
    connect(m_entryList, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem*) { activateCurrentMatch(); });
    connect(m_entryList, &QWidget::customContextMenuRequested, this, &AutoTypeQuickDialog::showItemContextMenu);

    connect(m_primaryAutoTypeButton, &QPushButton::clicked, this, &AutoTypeQuickDialog::activateCurrentMatch);
    connect(m_typeUserButton, &QPushButton::clicked, this, [this] {
        activateMatchWithSequence(QStringLiteral("{USERNAME}"));
    });
    connect(m_typePassButton, &QPushButton::clicked, this, [this] {
        activateMatchWithSequence(QStringLiteral("{PASSWORD}"));
    });
    connect(
        m_typeTotpButton, &QPushButton::clicked, this, [this] { activateMatchWithSequence(QStringLiteral("{TOTP}")); });
    connect(
        m_typeUrlButton, &QPushButton::clicked, this, [this] { activateMatchWithSequence(QStringLiteral("{URL}")); });
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    connect(m_typeVirtualButton, &QPushButton::clicked, this, [this] {
        m_virtualMode = true;
        activateCurrentMatch();
    });
#endif

    connect(m_copyUserButton, &QPushButton::clicked, this, [this] { copyFieldAndClose(CopyUsername); });
    connect(m_copyPassButton, &QPushButton::clicked, this, [this] { copyFieldAndClose(CopyPassword); });
    connect(m_copyTotpButton, &QPushButton::clicked, this, [this] { copyFieldAndClose(CopyTotp); });
    connect(m_copyUrlButton, &QPushButton::clicked, this, [this] { copyFieldAndClose(CopyUrl); });
    connect(m_cancelButton, &QPushButton::clicked, this, &QDialog::reject);

    // Extra Modern Copy shortcuts matching the main window conventions
    auto* copyUserShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_B), this);
    connect(copyUserShortcut, &QShortcut::activated, this, [this] {
        if (m_copyUserButton->isEnabled()) {
            copyFieldAndClose(CopyUsername);
        }
    });
    auto* copyTotpShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_T), this);
    connect(copyTotpShortcut, &QShortcut::activated, this, [this] {
        if (m_copyTotpButton->isEnabled()) {
            copyFieldAndClose(CopyTotp);
        }
    });
    auto* copyUrlShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_U), this);
    connect(copyUrlShortcut, &QShortcut::activated, this, [this] {
        if (m_copyUrlButton->isEnabled()) {
            copyFieldAndClose(CopyUrl);
        }
    });
    auto* copyPassShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_C), this);
    connect(copyPassShortcut, &QShortcut::activated, this, [this] {
        if (m_searchInput->hasFocus() && m_searchInput->hasSelectedText() && !m_searchAutoSelected) {
            m_searchInput->copy();
            return;
        }
        if (m_copyPassButton->isEnabled()) {
            copyFieldAndClose(CopyPassword);
        }
    });

    applyTheme();
}

AutoTypeQuickDialog::~AutoTypeQuickDialog() = default;

void AutoTypeQuickDialog::clearRecentState()
{
    s_recentState = {};
}

qint64 AutoTypeQuickDialog::recentStateTtlMs()
{
    const int configuredSec = config()->get(Config::GlobalAutoTypeRetypeTime).toInt();
    return std::max<qint64>(60, configuredSec) * 1000;
}

void AutoTypeQuickDialog::abortOnLock()
{
    m_stateSaved = true;
    clearRecentState();
    m_searchTimer.stop();
    if (m_searchInput) {
        const QSignalBlocker blocker(m_searchInput);
        m_searchInput->clear();
    }
    if (m_entryList) {
        m_entryList->clear();
    }
    m_directMatches.clear();
    m_displayed.clear();
    m_lastMatch = {};
    m_dbs.clear();
    m_onMatchActivated = {};
    reject();
    close();
}

void AutoTypeQuickDialog::saveRecentState(const Entry* explicitEntry, const QString& explicitSequence)
{
    m_stateSaved = true;
    const auto item = currentMatchItem();
    const Entry* entry = explicitEntry ? explicitEntry : item.entry.data();
    const QString sequence = explicitSequence.isEmpty() ? item.sequence : explicitSequence;
    const QString searchText = m_searchInput ? m_searchInput->text().trimmed() : QString();
    if (!entry && searchText.isEmpty()) {
        s_recentState = {};
        return;
    }
    s_recentState.searchText = searchText;
    s_recentState.entryUuid = entry ? entry->uuid() : QUuid();
    s_recentState.sequence = sequence;
    s_recentState.windowTitle = m_windowTitle;
    s_recentState.allEntries = m_allEntriesButton ? m_allEntriesButton->isChecked() : false;
    s_recentState.timestampMs = Clock::currentMilliSecondsSinceEpoch();
}

void AutoTypeQuickDialog::setMatches(const QList<QPair<Entry*, QString>>& matches,
                                     const QList<QSharedPointer<Database>>& dbs,
                                     const QPair<Entry*, QString>& lastMatch,
                                     const QString& windowTitle,
                                     const QString& search,
                                     MatchCallback onMatchActivated)
{
    m_directMatches.clear();
    m_directMatches.reserve(matches.size());
    for (const auto& match : matches) {
        if (match.first) {
            m_directMatches.append({QPointer<Entry>(match.first), match.second, true});
        }
    }
    m_dbs = dbs;
    m_lastMatch = {QPointer<Entry>(lastMatch.first), lastMatch.second, false};
    m_preferredEntryUuid = lastMatch.first ? lastMatch.first->uuid() : QUuid();
    m_preferredSequence = lastMatch.second;
    m_windowTitle = windowTitle.trimmed();
    m_onMatchActivated = std::move(onMatchActivated);
    m_autoSwitchedToAll = false;
    m_searchAutoSelected = false;
    m_stateSaved = false;

    if (m_windowTitle.isEmpty()) {
        m_contextLabel->setText(tr("All unlocked entries"));
        m_contextLabel->setToolTip(QString());
    } else {
        m_contextLabel->setText(
            m_contextLabel->fontMetrics().elidedText(tr("Target window: %1").arg(m_windowTitle), Qt::ElideRight, 340));
        m_contextLabel->setToolTip(Qt::mightBeRichText(m_windowTitle)
                                       ? QStringLiteral("<span>%1</span>").arg(m_windowTitle.toHtmlEscaped())
                                       : m_windowTitle);
    }

    QString effectiveSearch = search;
    bool restoredFromRecent = false;
    bool restoreAllEntries = false;

    const qint64 nowMs = Clock::currentMilliSecondsSinceEpoch();
    const bool hasRecent = (s_recentState.timestampMs > 0) && ((nowMs - s_recentState.timestampMs) >= 0)
                           && ((nowMs - s_recentState.timestampMs) <= recentStateTtlMs());
    const bool differentWindowWithDirectMatches = !m_directMatches.isEmpty() && !m_windowTitle.isEmpty()
                                                  && !s_recentState.windowTitle.isEmpty()
                                                  && s_recentState.windowTitle != m_windowTitle;

    if (search.isEmpty() && hasRecent && !differentWindowWithDirectMatches) {
        if (!s_recentState.searchText.isEmpty()) {
            effectiveSearch = s_recentState.searchText;
            restoredFromRecent = true;
        }
        if (!s_recentState.entryUuid.isNull()) {
            m_preferredEntryUuid = s_recentState.entryUuid;
            m_preferredSequence = s_recentState.sequence;
        }
        restoreAllEntries = s_recentState.allEntries;
    }

    const bool noDirectMatches = m_directMatches.isEmpty();
    m_allEntriesButton->setText(noDirectMatches ? tr("All entries")
                                                : tr("All entries (%1 match)").arg(m_directMatches.size()));
    m_allEntriesButton->setEnabled(!noDirectMatches);

    m_suppressScopeToggle = true;
    m_allEntriesButton->setChecked(noDirectMatches || !effectiveSearch.isEmpty() || restoreAllEntries);
    m_suppressScopeToggle = false;

    {
        QSignalBlocker blocker(m_searchInput);
        m_searchInput->setText(effectiveSearch);
    }

    rebuildList();

    if (restoredFromRecent && !m_searchInput->text().isEmpty()) {
        QSignalBlocker blocker(m_searchInput);
        m_searchInput->selectAll();
        m_searchAutoSelected = true;
    }
}

void AutoTypeQuickDialog::rebuildList()
{
    m_searchTimer.stop();
    const QString query = m_searchInput->text().trimmed();

    if (m_autoSwitchedToAll && query.isEmpty() && !m_directMatches.isEmpty()) {
        m_autoSwitchedToAll = false;
        m_suppressScopeToggle = true;
        m_allEntriesButton->setChecked(false);
        m_suppressScopeToggle = false;
    }

    m_displayed.clear();

    auto buildDirectList = [&]() {
        QVector<MatchItem> items;
        for (const auto& match : asConst(m_directMatches)) {
            if (!match.entry) {
                continue;
            }
            if (!query.isEmpty()) {
                const QString title = entryDisplayTitle(match.entry);
                const QString user = match.entry->resolveMultiplePlaceholders(match.entry->username());
                const QString url = match.entry->resolveMultiplePlaceholders(match.entry->url());
                const QString groupName = match.entry->group() ? match.entry->group()->name() : QString();
                if (!title.contains(query, Qt::CaseInsensitive) && !user.contains(query, Qt::CaseInsensitive)
                    && !url.contains(query, Qt::CaseInsensitive) && !groupName.contains(query, Qt::CaseInsensitive)
                    && !match.sequence.contains(query, Qt::CaseInsensitive)) {
                    continue;
                }
            }
            items.append(match);
        }
        return items;
    };

    if (!m_allEntriesButton->isChecked() && !m_directMatches.isEmpty()) {
        m_displayed = buildDirectList();
        if (m_displayed.isEmpty() && !query.isEmpty()) {
            m_autoSwitchedToAll = true;
            m_suppressScopeToggle = true;
            m_allEntriesButton->setChecked(true);
            m_suppressScopeToggle = false;
        }
    }

    if (m_allEntriesButton->isChecked() || m_directMatches.isEmpty()) {
        const QString searchPattern = query.isEmpty() ? QStringLiteral("*") : query;
        EntrySearcher searcher;
        const bool hideExpired = config()->get(Config::AutoTypeHideExpiredEntry).toBool();

        for (const auto& db : asConst(m_dbs)) {
            if (!db || !db->rootGroup()) {
                continue;
            }
            const auto found = searcher.search(searchPattern, db->rootGroup());
            for (auto* entry : found) {
                auto* group = entry ? entry->group() : nullptr;
                if (!group || !group->resolveAutoTypeEnabled() || !entry->autoTypeEnabled()) {
                    continue;
                }
                if (hideExpired && entry->isExpired()) {
                    continue;
                }
                QSet<QString> seenSequences;
                const QString defSequence = entry->effectiveAutoTypeSequence();
                if (!defSequence.isEmpty()) {
                    m_displayed.append({QPointer<Entry>(entry), defSequence, false});
                    seenSequences.insert(defSequence);
                }
                for (const auto& assoc : entry->autoTypeAssociations()->getAll()) {
                    if (!assoc.sequence.isEmpty() && !seenSequences.contains(assoc.sequence)) {
                        m_displayed.append({QPointer<Entry>(entry), assoc.sequence, false});
                        seenSequences.insert(assoc.sequence);
                    }
                }
            }
        }
    }

    // Sort cleanly alphabetically while prioritizing direct window matches first
    std::stable_sort(m_displayed.begin(), m_displayed.end(), [](const MatchItem& a, const MatchItem& b) {
        if (a.directMatch != b.directMatch) {
            return a.directMatch;
        }
        return entryDisplayTitle(a.entry).compare(entryDisplayTitle(b.entry), Qt::CaseInsensitive) < 0;
    });

    m_entryList->clear();
    int exactRow = -1;
    int uuidRow = -1;
    for (int i = 0; i < m_displayed.size(); ++i) {
        const auto& itemData = m_displayed.at(i);
        const Entry* entry = itemData.entry.data();
        if (!entry) {
            continue;
        }
        auto* listItem = new QListWidgetItem(entryDisplayTitle(entry), m_entryList);
        listItem->setData(Qt::UserRole, i);
        listItem->setData(ModernTheme::TitleRole, entryDisplayTitle(entry));
        listItem->setData(ModernTheme::SubtitleRole,
                          entryDisplaySubtitle(entry, itemData.sequence, itemData.directMatch));
        listItem->setData(ModernTheme::HasTotpRole, entry->hasValidTotp());
        listItem->setData(ModernTheme::ExpiredRole, entry->isExpired());
        listItem->setData(ModernTheme::IconPixmapRole, Icons::entryIconPixmap(entry));
        const int row = m_entryList->count() - 1;
        if (!m_preferredEntryUuid.isNull() && entry->uuid() == m_preferredEntryUuid) {
            if (uuidRow < 0) {
                uuidRow = row;
            }
            if (!m_preferredSequence.isEmpty() && itemData.sequence == m_preferredSequence) {
                exactRow = row;
            }
        }
    }

    const bool empty = (m_entryList->count() == 0);
    m_resultsStack->setCurrentWidget(empty ? static_cast<QWidget*>(m_emptyLabel) : m_entryList);

    if (!empty) {
        const int selectedRow = exactRow >= 0 ? exactRow : (uuidRow >= 0 ? uuidRow : 0);
        m_entryList->setCurrentRow(selectedRow);
        if (auto* current = m_entryList->item(selectedRow)) {
            m_entryList->scrollToItem(current, QAbstractItemView::PositionAtCenter);
        }
    }

    updateActionStates();
    m_searchInput->setFocus();
}

void AutoTypeQuickDialog::updateActionStates()
{
    const auto item = currentMatchItem();
    const Entry* entry = item.entry.data();
    const bool hasEntry = (entry != nullptr);

    m_primaryAutoTypeButton->setEnabled(hasEntry && !item.sequence.isEmpty());

    const bool hasUser = hasEntry && !entry->username().isEmpty();
    const bool hasPass = hasEntry && !entry->password().isEmpty();
    const bool hasTotp = hasEntry && entry->hasValidTotp();
    const bool hasUrl = hasEntry && !entry->url().isEmpty();

    m_typeUserButton->setEnabled(hasUser);
    m_typePassButton->setEnabled(hasPass);
    m_typeTotpButton->setEnabled(hasTotp);
    m_typeUrlButton->setEnabled(hasUrl);
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    if (m_typeVirtualButton) {
        m_typeVirtualButton->setEnabled(hasEntry && !item.sequence.isEmpty());
    }
#endif

    m_copyUserButton->setEnabled(hasUser);
    m_copyPassButton->setEnabled(hasPass);
    m_copyTotpButton->setEnabled(hasTotp);
    m_copyUrlButton->setEnabled(hasUrl);
}

void AutoTypeQuickDialog::moveSelection(int delta)
{
    const int count = m_entryList->count();
    if (count == 0) {
        return;
    }
    const int cur = std::max(0, m_entryList->currentRow());
    const int next = std::clamp(cur + delta, 0, count - 1);
    m_entryList->setCurrentRow(next);
}

int AutoTypeQuickDialog::currentDisplayedIndex() const
{
    auto* item = m_entryList->currentItem();
    if (!item) {
        return -1;
    }
    bool ok = false;
    const int idx = item->data(Qt::UserRole).toInt(&ok);
    return (ok && idx >= 0 && idx < m_displayed.size()) ? idx : -1;
}

AutoTypeQuickDialog::MatchItem AutoTypeQuickDialog::currentMatchItem() const
{
    const int idx = currentDisplayedIndex();
    if (idx < 0) {
        return {};
    }
    return m_displayed.at(idx);
}

void AutoTypeQuickDialog::activateCurrentMatch()
{
    const auto item = currentMatchItem();
    if (!item.entry) {
        return;
    }
    auto callback = m_onMatchActivated;
    const bool virtualMode = m_virtualMode;
    Entry* entry = item.entry.data();
    const QString sequence = item.sequence;
    saveRecentState(entry, sequence);
    m_accepted = true;
    releaseForTargetWindow();
    accept();
    if (callback) {
        callback({entry, sequence}, virtualMode);
    }
}

void AutoTypeQuickDialog::activateMatchWithSequence(const QString& sequence)
{
    const auto item = currentMatchItem();
    if (!item.entry || sequence.isEmpty()) {
        return;
    }
    auto callback = m_onMatchActivated;
    const bool virtualMode = m_virtualMode;
    Entry* entry = item.entry.data();
    saveRecentState(entry, sequence);
    m_accepted = true;
    releaseForTargetWindow();
    accept();
    if (callback) {
        callback({entry, sequence}, virtualMode);
    }
}

void AutoTypeQuickDialog::copyFieldAndClose(int fieldKind)
{
    auto* entry = currentMatchItem().entry.data();
    if (!entry) {
        return;
    }
    QString text;
    switch (fieldKind) {
    case CopyUsername:
        text = entry->resolveMultiplePlaceholders(entry->username());
        break;
    case CopyPassword:
        text = entry->resolveMultiplePlaceholders(entry->password());
        break;
    case CopyTotp:
        text = entry->totp();
        break;
    case CopyUrl:
        text = entry->resolveMultiplePlaceholders(entry->url());
        break;
    default:
        return;
    }
    if (!text.isEmpty()) {
        clipboard()->setText(text);
    }
    saveRecentState(entry);
    reject();
}

void AutoTypeQuickDialog::showItemContextMenu(const QPoint& pos)
{
    const auto item = currentMatchItem();
    if (!item.entry) {
        return;
    }
    auto* menu = new QMenu(this);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    ModernTheme::configureMenu(menu);

    ModernTheme::addMenuSectionHeader(menu, tr("Auto-Type"));

    menu->addAction(icons()->icon(QStringLiteral("auto-type")),
                    tr("Auto-Type Default"),
                    this,
                    &AutoTypeQuickDialog::activateCurrentMatch);
    auto* userType = menu->addAction(icons()->icon(QStringLiteral("auto-type")), tr("Type {USERNAME}"), this, [this] {
        activateMatchWithSequence(QStringLiteral("{USERNAME}"));
    });
    userType->setEnabled(m_typeUserButton->isEnabled());
    auto* passType = menu->addAction(icons()->icon(QStringLiteral("auto-type")), tr("Type {PASSWORD}"), this, [this] {
        activateMatchWithSequence(QStringLiteral("{PASSWORD}"));
    });
    passType->setEnabled(m_typePassButton->isEnabled());
    auto* totpType = menu->addAction(icons()->icon(QStringLiteral("auto-type")), tr("Type {TOTP}"), this, [this] {
        activateMatchWithSequence(QStringLiteral("{TOTP}"));
    });
    totpType->setEnabled(m_typeTotpButton->isEnabled());
    auto* urlType = menu->addAction(icons()->icon(QStringLiteral("auto-type")), tr("Type {URL}"), this, [this] {
        activateMatchWithSequence(QStringLiteral("{URL}"));
    });
    urlType->setEnabled(m_typeUrlButton->isEnabled());

    menu->addSeparator();
    ModernTheme::addMenuSectionHeader(menu, tr("Copy"));

    auto* userCopy = menu->addAction(icons()->icon(QStringLiteral("username-copy")), tr("Copy Username"), this, [this] {
        copyFieldAndClose(CopyUsername);
    });
    userCopy->setEnabled(m_copyUserButton->isEnabled());
    auto* passCopy = menu->addAction(icons()->icon(QStringLiteral("password-copy")), tr("Copy Password"), this, [this] {
        copyFieldAndClose(CopyPassword);
    });
    passCopy->setEnabled(m_copyPassButton->isEnabled());
    auto* totpCopy = menu->addAction(
        icons()->icon(QStringLiteral("totp")), tr("Copy TOTP"), this, [this] { copyFieldAndClose(CopyTotp); });
    totpCopy->setEnabled(m_copyTotpButton->isEnabled());
    auto* urlCopy = menu->addAction(
        icons()->icon(QStringLiteral("url-copy")), tr("Copy URL"), this, [this] { copyFieldAndClose(CopyUrl); });
    urlCopy->setEnabled(m_copyUrlButton->isEnabled());

    menu->popup(m_entryList->viewport()->mapToGlobal(pos));
}

bool AutoTypeQuickDialog::eventFilter(QObject* obj, QEvent* event)
{
    if (obj == m_searchInput && event->type() == QEvent::KeyPress) {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        switch (keyEvent->key()) {
        case Qt::Key_Up:
            moveSelection(-1);
            return true;
        case Qt::Key_Down:
            moveSelection(1);
            return true;
        case Qt::Key_PageUp:
            moveSelection(-5);
            return true;
        case Qt::Key_PageDown:
            moveSelection(5);
            return true;
        case Qt::Key_Return:
        case Qt::Key_Enter:
            activateCurrentMatch();
            return true;
        case Qt::Key_Escape:
            if (!m_searchInput->text().isEmpty()) {
                m_searchInput->clear();
            } else {
                reject();
            }
            return true;
        case Qt::Key_A:
            if (keyEvent->modifiers() == Qt::ControlModifier) {
                m_searchAutoSelected = false;
            }
            break;
        case Qt::Key_C:
            if (keyEvent->modifiers() == Qt::ControlModifier
                && (!m_searchInput->hasSelectedText() || m_searchAutoSelected)) {
                if (m_copyPassButton->isEnabled()) {
                    copyFieldAndClose(CopyPassword);
                }
                return true;
            }
            break;
        default:
            break;
        }
    } else if (obj == m_entryList && event->type() == QEvent::KeyPress) {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if (keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter) {
            activateCurrentMatch();
            return true;
        } else if (keyEvent->key() == Qt::Key_Escape) {
            reject();
            return true;
        }
    }
    return QDialog::eventFilter(obj, event);
}

void AutoTypeQuickDialog::applyTheme()
{
    if (m_applyingTheme) {
        return;
    }
    m_applyingTheme = true;
    const auto colors = ModernTheme::colors(QApplication::palette());
    const auto css = ModernTheme::buildStylesheet(colors);
    if (styleSheet() != css) {
        setStyleSheet(css);
    }
    m_applyingTheme = false;
}

void AutoTypeQuickDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (event && event->type() == QEvent::ApplicationPaletteChange) {
        applyTheme();
    }
}

void AutoTypeQuickDialog::setTransientOwner(QWidget* owner)
{
    m_transientOwner = owner;
    syncTransientParent();
}

void AutoTypeQuickDialog::reject()
{
    releaseForTargetWindow();
    QDialog::reject();
}

void AutoTypeQuickDialog::syncTransientParent()
{
    const bool ownerVisible = m_transientOwner && m_transientOwner->isVisible() && !m_transientOwner->isMinimized()
                              && m_transientOwner->windowHandle() != nullptr;
    const bool onWayland = QGuiApplication::platformName().startsWith(QStringLiteral("wayland"), Qt::CaseInsensitive);
    const bool attachTransient = ownerVisible
                                 && (onWayland || m_transientOwner->isActiveWindow()
                                     || m_transientOwner->windowFlags().testFlag(Qt::WindowStaysOnTopHint));
    setAttribute(Qt::WA_X11BypassTransientForHint, !attachTransient);
    if (attachTransient) {
        // Attach transientParent before mapping so Wayland (KWin) and active/AlwaysOnTop X11 windows
        // stack the popup above the visible app window without breaking X11 multi-workspace placement.
        winId();
        if (auto* handle = windowHandle()) {
            handle->setTransientParent(m_transientOwner->windowHandle());
        }
    } else if (auto* handle = windowHandle()) {
        handle->setTransientParent(nullptr);
    }
}

void AutoTypeQuickDialog::releaseForTargetWindow()
{
    if (auto* handle = windowHandle(); handle && handle->transientParent()) {
        handle->setTransientParent(nullptr);
    }
    lower();
    hide();
}

void AutoTypeQuickDialog::focusSearchInput(bool selectAll)
{
    if (!m_searchInput) {
        return;
    }
    m_searchInput->setFocus(Qt::ActiveWindowFocusReason);
    if (selectAll && !m_searchInput->text().isEmpty()) {
        QSignalBlocker blocker(m_searchInput);
        m_searchInput->selectAll();
        m_searchAutoSelected = true;
    }
}

void AutoTypeQuickDialog::showEvent(QShowEvent* event)
{
    const bool keepAutoSelect = m_searchAutoSelected && !m_searchInput->text().isEmpty();
    syncTransientParent();
    QDialog::showEvent(event);

    QSize size = config()->get(Config::GUI_AutoTypeSelectDialogSize).toSize();
    if (!size.isValid() || size.width() < 540 || size.height() < 380) {
        size = QSize(660, 470);
    }

    auto* screen = QApplication::screenAt(QCursor::pos());
    if (!screen && m_transientOwner) {
        screen = m_transientOwner->screen();
    }
    if (!screen) {
        screen = QApplication::primaryScreen();
    }
    if (screen) {
        const QRect avail = screen->availableGeometry();
        size.setWidth(std::min(size.width(), std::max(540, avail.width() - 32)));
        size.setHeight(std::min(size.height(), std::max(380, avail.height() - 32)));
        resize(size);
        const int x = avail.left() + (avail.width() - width()) / 2;
        const int y = avail.top() + std::max(32, (avail.height() - height()) / 4);
        move(x, y);
    } else {
        resize(size);
    }

    raise();
    activateWindow();
    focusSearchInput(keepAutoSelect);
    QTimer::singleShot(0, this, [this] {
        if (!isVisible()) {
            return;
        }
        if (!isActiveWindow()) {
            raise();
            activateWindow();
        }
        QWidget* focused = focusWidget();
        if (!focused || focused == this) {
            focusSearchInput(m_searchAutoSelected);
        }
    });
}

void AutoTypeQuickDialog::hideEvent(QHideEvent* event)
{
    if (!m_stateSaved) {
        saveRecentState();
    }
    if (auto* handle = windowHandle(); handle && handle->transientParent()) {
        handle->setTransientParent(nullptr);
    }
    if (width() >= 540 && height() >= 380) {
        config()->set(Config::GUI_AutoTypeSelectDialogSize, size());
    }
    QDialog::hideEvent(event);
}
