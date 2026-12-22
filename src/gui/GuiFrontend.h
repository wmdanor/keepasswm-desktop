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

#ifndef KEEPASSXC_GUIFRONTEND_H
#define KEEPASSXC_GUIFRONTEND_H

#include <QList>
#include <QObject>
#include <QPair>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>
#include <memory>

class Database;
class Entry;
class QDialog;
class QWidget;

struct GuiFrontendLaunchOptions
{
    QStringList files;
    QString keyFile;
    bool readPasswordFromStdin = false;
    bool allowScreenCapture = false;
    bool startMinimized = false;
};

struct GuiFrontendDescriptor
{
    QString id;
    QString displayName;
    std::function<std::unique_ptr<QWidget>(const GuiFrontendLaunchOptions&)> create;
};

class GuiFrontendRegistry
{
public:
    static QString classicId();

    static void registerFrontend(GuiFrontendDescriptor descriptor);
    static void unregisterFrontend(const QString& id);

    static QVector<GuiFrontendDescriptor> frontends();
    static const GuiFrontendDescriptor* find(const QString& id);
    static bool hasMultipleFrontends();

    static QString resolveId(const QString& envOverride, const QString& configuredId);
    static QString resolveId();
    static bool isOverriddenByEnv();
    static void persistId(const QString& id);

    static QString defaultAppId();
    static QString sanitizeAppId(const QString& candidate);
};

class GuiFrontendHost : public QObject
{
    Q_OBJECT

public:
    struct Callbacks
    {
        std::function<QWidget*()> window;
        std::function<bool()> isMinimized;
        std::function<bool()> isHidden;
        std::function<bool()> isMinimizedToSystemTray;
        std::function<void()> bringToFront;
        std::function<void()> minimizeOrHide;
        std::function<void()> showMinimized;
        std::function<void()> hideWindow;
        std::function<void()> lowerWindow;
        std::function<void()> closeModalWindow;
        std::function<bool()> isDatabaseOpened;
        std::function<QSharedPointer<Database>()> activeDatabase;
        std::function<QList<QSharedPointer<Database>>()> openDatabases;
        std::function<void()> lockDatabase;
        std::function<void()> notifyDatabaseMutated;
        std::function<QDialog*(const QList<QPair<Entry*, QString>>& matches,
                               const QList<QSharedPointer<Database>>& dbs,
                               const QPair<Entry*, QString>& lastMatch,
                               const QString& windowTitle,
                               const QString& search,
                               std::function<void(const QPair<Entry*, QString>&, bool)> onMatchActivated)>
            createAutoTypeDialog;
    };

    explicit GuiFrontendHost(Callbacks callbacks, QObject* parent = nullptr);
    ~GuiFrontendHost() override;

    static GuiFrontendHost* activeHost();
    static void setActiveHost(GuiFrontendHost* host);

    QWidget* window() const;
    bool isMinimized() const;
    bool isHidden() const;
    bool isMinimizedToSystemTray() const;
    void bringToFront();
    void minimizeOrHide();
    void showMinimized();
    void hideWindow();
    void lowerWindow();
    void closeModalWindow();
    bool isDatabaseOpened() const;
    QSharedPointer<Database> activeDatabase() const;
    QList<QSharedPointer<Database>> openDatabases() const;
    void lockDatabase();
    void notifyDatabaseMutated();
    bool hasAutoTypeDialogFactory() const;
    QDialog* createAutoTypeDialog(const QList<QPair<Entry*, QString>>& matches,
                                  const QList<QSharedPointer<Database>>& dbs,
                                  const QPair<Entry*, QString>& lastMatch,
                                  const QString& windowTitle,
                                  const QString& search,
                                  std::function<void(const QPair<Entry*, QString>&, bool)> onMatchActivated);

    void emitDatabaseUnlocked();
    void emitDatabaseLocked();
    void emitActiveDatabaseChanged();
    void emitDatabaseUnlockFinished(bool accepted);

signals:
    void databaseUnlocked();
    void databaseLocked();
    void activeDatabaseChanged();
    void databaseUnlockFinished(bool accepted);

private:
    Callbacks m_callbacks;
};

#endif // KEEPASSXC_GUIFRONTEND_H
