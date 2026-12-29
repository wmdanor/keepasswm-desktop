/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "BrowserHost.h"
#include "BrowserShared.h"

#include <QDebug>
#include <QJsonDocument>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>

#ifdef Q_OS_WIN
#include <fcntl.h>
#undef NOMINMAX
#define NOMINMAX
#include <windows.h>
#else
#include <sys/socket.h>
#endif

BrowserHost::BrowserHost(QObject* parent)
    : QObject(parent)
{
    m_localServer = new QLocalServer(this);
    m_localServer->setSocketOptions(QLocalServer::UserAccessOption);
    connect(m_localServer.data(), SIGNAL(newConnection()), this, SLOT(proxyConnected()));

    m_retryTimer = new QTimer(this);
    m_retryTimer->setSingleShot(true);
    connect(m_retryTimer, &QTimer::timeout, this, &BrowserHost::retryStart);
}

BrowserHost::~BrowserHost()
{
    stop();
}

void BrowserHost::start()
{
    m_wantListening = true;
    if (m_retryTimer) {
        m_retryTimer->stop();
    }
    if (m_localServer->isListening()) {
        m_retryAttempts = 0;
        return;
    }

    const QString serverPath = BrowserShared::localServerPath();
    if (m_localServer->listen(serverPath)) {
        m_retryAttempts = 0;
        return;
    }

    if (m_localServer->serverError() == QAbstractSocket::AddressInUseError) {
        QLocalSocket probe;
        probe.connectToServer(serverPath);
        const bool alive = probe.waitForConnected(150);
        if (alive) {
            probe.disconnectFromServer();
            probe.abort();
            qWarning() << "BrowserHost: socket in use by another instance:" << serverPath;
            if (m_wantListening && m_retryTimer && m_retryAttempts < 10) {
                ++m_retryAttempts;
                m_retryTimer->start(2000);
            }
            return;
        }
        const auto probeError = probe.error();
        probe.abort();
        if (probeError == QLocalSocket::ConnectionRefusedError || probeError == QLocalSocket::ServerNotFoundError
            || probeError == QLocalSocket::PeerClosedError) {
            QLocalServer::removeServer(serverPath);
            if (m_localServer->listen(serverPath)) {
                m_retryAttempts = 0;
                return;
            }
        }
    }

    qWarning() << "BrowserHost: failed to listen on" << serverPath << m_localServer->errorString();
}

void BrowserHost::stop()
{
    m_wantListening = false;
    m_retryAttempts = 0;
    if (m_retryTimer) {
        m_retryTimer->stop();
    }

    const auto sockets = m_socketList;
    m_socketList.clear();
    m_messageBuffer.clear();
    for (auto* socket : sockets) {
        if (!socket) {
            continue;
        }
        socket->disconnect(this);
        socket->disconnectFromServer();
        socket->close();
        socket->deleteLater();
    }
    if (m_localServer) {
        m_localServer->close();
    }
}

bool BrowserHost::isListening() const
{
    return m_localServer && m_localServer->isListening();
}

void BrowserHost::retryStart()
{
    if (m_wantListening && !isListening()) {
        start();
    }
}

void BrowserHost::proxyConnected()
{
    auto socket = m_localServer->nextPendingConnection();
    if (socket) {
        socket->setProperty("kpxcSocketDesc", static_cast<int>(socket->socketDescriptor()));
        m_socketList.append(socket);
        connect(socket, SIGNAL(readyRead()), this, SLOT(readProxyMessage()));
        connect(socket, SIGNAL(disconnected()), this, SLOT(proxyDisconnected()));
    }
}

void BrowserHost::readProxyMessage()
{
    auto* socket = qobject_cast<QLocalSocket*>(QObject::sender());
    if (!socket || socket->bytesAvailable() <= 0) {
        return;
    }

    socket->setReadBufferSize(BrowserShared::SOCKET_BUFFER_SIZE);
    int socketDesc = static_cast<int>(socket->socketDescriptor());
    if (socketDesc > 0) {
        socket->setProperty("kpxcSocketDesc", socketDesc);
        int max = BrowserShared::SOCKET_BUFFER_SIZE;
        setsockopt(socketDesc, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&max), sizeof(max));
    } else {
        socketDesc = socket->property("kpxcSocketDesc").toInt();
    }

    const auto messages = parseSocketData(socket->readAll(), socketDesc);
    QPointer<QLocalSocket> guardedSocket(socket);
    for (const auto& message : messages) {
        if (!guardedSocket || guardedSocket->state() != QLocalSocket::ConnectedState) {
            break;
        }
        if (!message.isEmpty()) {
            emit clientMessageReceived(guardedSocket.data(), message);
        }
    }
}

void BrowserHost::broadcastClientMessage(const QJsonObject& json)
{
    const auto reply(QJsonDocument(json).toJson(QJsonDocument::Compact));
    const auto sockets = m_socketList;
    for (const auto socket : sockets) {
        sendClientData(socket, reply);
    }
}

void BrowserHost::sendClientMessage(QLocalSocket* socket, const QJsonObject& json)
{
    const auto reply(QJsonDocument(json).toJson(QJsonDocument::Compact));
    sendClientData(socket, reply);
}

void BrowserHost::sendClientData(QLocalSocket* socket, const QString& data)
{
    if (socket && socket->isValid() && socket->state() == QLocalSocket::ConnectedState) {
        const auto arr = data.toUtf8();
        socket->write(arr.constData(), arr.length());
        socket->flush();
    }
}

// Parses coalesced messages
QList<QJsonObject>
BrowserHost::parseSocketData(const QByteArray& socketData, const int socketDesc, const qsizetype maxLength)
{
    QList<QJsonObject> messages;

    // Split, and put } back to the messages
    auto splittedSocketData = socketData.split('}');
    for (auto i = 0; i < splittedSocketData.size() - 1; ++i) {
        splittedSocketData[i].append('}');
    }

    for (const auto& data : splittedSocketData) {
        if (data.length() > 0) {
            const auto parsedMessage = parseMessage(data, socketDesc, maxLength);
            if (!parsedMessage.isEmpty()) {
                messages << parsedMessage;
            }
        }
    }

    return messages;
}

// Parses fragmented messages, or messages with garbage data
// The JSON data recevied is always just one object with keys & values. No nested objects, arrays etc. are present.
// Coalesced messages rely entirely on that message format.
QJsonObject BrowserHost::parseMessage(const QByteArray& socketData, const int socketDesc, const qsizetype maxLength)
{
    if (socketData.isEmpty() || maxLength <= 0) {
        return {};
    }

    // Ignore any garbage at the beginning and try to find the position where JSON data starts
    auto startPos = socketData.indexOf('{');
    if (startPos < 0) {
        // Allow -1 because message can be fragmented. Set startPos back to 0.
        startPos = 0;
    }

    QByteArray message = socketData.mid(startPos);
    bool combinedWithBuffer = false;

    for (int attempt = 0; attempt < 2; ++attempt) {
        if (message.size() > maxLength) {
            qWarning() << "Fragmented message exceeded the maximum allowed length.";
            m_messageBuffer.remove(socketDesc);
            return {};
        }

        QJsonParseError error;
        auto json = QJsonDocument::fromJson(message, &error);
        if (!json.isNull()) {
            m_messageBuffer.remove(socketDesc);
            return json.object();
        }

        qWarning() << "Failed to read proxy message: " << error.error << error.errorString();

        // First fragmented message (or still-incomplete combined buffer): store partial object up to maxLength
        // only when truncation happens at the end of the buffer (not a syntax error mid-payload).
        if ((error.error == QJsonParseError::UnterminatedObject || error.error == QJsonParseError::UnterminatedArray
             || error.error == QJsonParseError::UnterminatedString)
            && error.offset >= message.size() && message.startsWith('{')) {
            m_messageBuffer.insert(socketDesc, message);
            return {};
        }

        // Handle non-fragmented object followed by trailing garbage.
        if (error.error == QJsonParseError::GarbageAtEnd && error.offset > 0) {
            const auto parsedMessage = message.left(error.offset);
            if (parsedMessage.startsWith('{')) {
                QJsonParseError trimError;
                json = QJsonDocument::fromJson(parsedMessage, &trimError);
                if (!json.isNull() && trimError.error == QJsonParseError::NoError) {
                    m_messageBuffer.remove(socketDesc);
                    return json.object();
                }
            }
        }

        // Combine with a previously buffered fragment at most once, consuming it to prevent unbounded recursion.
        if (combinedWithBuffer) {
            m_messageBuffer.remove(socketDesc);
            return {};
        }

        const bool canCombine =
            error.error == QJsonParseError::IllegalValue || error.error == QJsonParseError::IllegalNumber
            || error.error == QJsonParseError::GarbageAtEnd || error.error == QJsonParseError::UnterminatedObject
            || error.error == QJsonParseError::UnterminatedArray || error.error == QJsonParseError::UnterminatedString;
        if (!canCombine) {
            m_messageBuffer.remove(socketDesc);
            return {};
        }

        QByteArray previousBuffer = m_messageBuffer.take(socketDesc);
        if (previousBuffer.isEmpty()) {
            return {};
        }

        if (previousBuffer.size() > maxLength - message.size()) {
            qWarning() << "Combined fragmented messages exceeded the maximum allowed length.";
            return {};
        }

        previousBuffer.append(message);
        message = std::move(previousBuffer);
        combinedWithBuffer = true;
    }

    return {};
}

void BrowserHost::proxyDisconnected()
{
    auto socket = qobject_cast<QLocalSocket*>(QObject::sender());
    if (!socket) {
        return;
    }
    const int socketDesc = socket->property("kpxcSocketDesc").toInt();
    if (socketDesc > 0) {
        m_messageBuffer.remove(socketDesc);
    }
    m_socketList.removeOne(socket);
    socket->deleteLater();
}
