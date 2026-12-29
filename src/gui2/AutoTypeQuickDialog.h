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

#ifndef KEEPASSXC_AUTOTYPEQUICKDIALOG_H
#define KEEPASSXC_AUTOTYPEQUICKDIALOG_H

#include <QDialog>
#include <QList>
#include <QPair>
#include <QPointer>
#include <QSharedPointer>
#include <QTimer>
#include <QUuid>
#include <QVector>

#include <functional>

class Database;
class Entry;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QStackedWidget;

class AutoTypeQuickDialog final : public QDialog
{
    Q_OBJECT

public:
    using MatchCallback = std::function<void(const QPair<Entry*, QString>& match, bool virtualMode)>;

    explicit AutoTypeQuickDialog(QWidget* parent = nullptr);
    ~AutoTypeQuickDialog() override;

    void setMatches(const QList<QPair<Entry*, QString>>& matches,
                    const QList<QSharedPointer<Database>>& dbs,
                    const QPair<Entry*, QString>& lastMatch,
                    const QString& windowTitle,
                    const QString& search,
                    MatchCallback onMatchActivated);
    void setTransientOwner(QWidget* owner);
    void reject() override;

    static void clearRecentState();
    static qint64 recentStateTtlMs();

public slots:
    void abortOnLock();

protected:
    bool eventFilter(QObject* obj, QEvent* event) override;
    void changeEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;

private:
    struct MatchItem
    {
        QPointer<Entry> entry;
        QString sequence;
        bool directMatch = false;
    };

    void rebuildList();
    void updateActionStates();
    void moveSelection(int delta);
    int currentDisplayedIndex() const;
    MatchItem currentMatchItem() const;

    void activateCurrentMatch();
    void activateMatchWithSequence(const QString& sequence);
    void copyFieldAndClose(int fieldKind);
    void showItemContextMenu(const QPoint& pos);
    void applyTheme();
    void syncTransientParent();
    void releaseForTargetWindow();
    void focusSearchInput(bool selectAll);
    void saveRecentState(const Entry* explicitEntry = nullptr, const QString& explicitSequence = {});

    QList<MatchItem> m_directMatches;
    QList<QSharedPointer<Database>> m_dbs;
    MatchItem m_lastMatch;
    QUuid m_preferredEntryUuid;
    QString m_preferredSequence;
    QString m_windowTitle;
    MatchCallback m_onMatchActivated;
    QPointer<QWidget> m_transientOwner;

    QVector<MatchItem> m_displayed;
    bool m_autoSwitchedToAll = false;
    bool m_suppressScopeToggle = false;
    bool m_virtualMode = false;
    bool m_accepted = false;
    bool m_applyingTheme = false;
    bool m_searchAutoSelected = false;
    bool m_stateSaved = false;

    QTimer m_searchTimer;

    QLabel* m_contextLabel = nullptr;
    QLineEdit* m_searchInput = nullptr;
    QPushButton* m_allEntriesButton = nullptr;
    QListWidget* m_entryList = nullptr;
    QLabel* m_emptyLabel = nullptr;
    QStackedWidget* m_resultsStack = nullptr;

    QPushButton* m_primaryAutoTypeButton = nullptr;
    QPushButton* m_typeUserButton = nullptr;
    QPushButton* m_typePassButton = nullptr;
    QPushButton* m_typeTotpButton = nullptr;
    QPushButton* m_typeUrlButton = nullptr;
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    QPushButton* m_typeVirtualButton = nullptr;
#endif

    QPushButton* m_copyUserButton = nullptr;
    QPushButton* m_copyPassButton = nullptr;
    QPushButton* m_copyTotpButton = nullptr;
    QPushButton* m_copyUrlButton = nullptr;
    QPushButton* m_cancelButton = nullptr;
};

#endif // KEEPASSXC_AUTOTYPEQUICKDIALOG_H
