/*
 *  Copyright (C) 2025 KeePassXC Team <team@keepassxc.org>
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

#include "NativeMessagingProxy.h"
#include "browser/BrowserShared.h"

#include <QCoreApplication>
#include <QFuture>
#include <QtConcurrent/qtconcurrentrun.h>

#include <iostream>

#ifdef Q_OS_WIN
#include <fcntl.h>
#include <io.h>
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

NativeMessagingProxy::NativeMessagingProxy()
    : QObject()
{
    connect(this,
            &NativeMessagingProxy::stdinMessage,
            this,
            &NativeMessagingProxy::transferStdinMessage,
            Qt::QueuedConnection);

    setupStandardInput();
    setupLocalSocket();
}

bool NativeMessagingProxy::readStdinMessage(std::istream& in, QByteArray& msg)
{
    msg.clear();
    quint32 length = 0;
    in.read(reinterpret_cast<char*>(&length), sizeof(length));
    if (!in.good() || in.gcount() != static_cast<std::streamsize>(sizeof(length))) {
        return false;
    }

    if (length == 0 || length > static_cast<quint32>(BrowserShared::SOCKET_BUFFER_SIZE)) {
        return false;
    }

    msg = QByteArray(static_cast<qsizetype>(length), '\0');
    in.read(msg.data(), msg.size());
    if (!in.good() || in.gcount() != static_cast<std::streamsize>(msg.size())) {
        msg.clear();
        return false;
    }

    return true;
}

void NativeMessagingProxy::setupStandardInput()
{
#ifdef Q_OS_WIN
#ifdef Q_CC_MSVC
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#else
    setmode(fileno(stdin), _O_BINARY);
    setmode(fileno(stdout), _O_BINARY);
#endif
#endif

    auto res = QtConcurrent::run([this] {
        while (std::cin.good()) {
            if (std::cin.peek() != EOF) {
                QByteArray msg;
                // Drop truncated or invalid frames and close the proxy cleanly.
                if (!readStdinMessage(std::cin, msg)) {
                    break;
                }
                emit stdinMessage(msg);
            }
            QThread::msleep(100);
        }
        QCoreApplication::quit();
    });
}

void NativeMessagingProxy::transferStdinMessage(const QByteArray& msg)
{
    if (m_localSocket && m_localSocket->state() == QLocalSocket::ConnectedState) {
        m_localSocket->write(msg);
        m_localSocket->flush();
    }
}

void NativeMessagingProxy::setupLocalSocket()
{
    m_localSocket.reset(new QLocalSocket());
    m_localSocket->connectToServer(BrowserShared::localServerPath());
    m_localSocket->setReadBufferSize(BrowserShared::SOCKET_BUFFER_SIZE);
    int socketDesc = m_localSocket->socketDescriptor();
    if (socketDesc) {
        int max = BrowserShared::SOCKET_BUFFER_SIZE;
        setsockopt(socketDesc, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&max), sizeof(max));
    }

    connect(m_localSocket.data(), SIGNAL(readyRead()), this, SLOT(transferSocketMessage()));
    connect(m_localSocket.data(), SIGNAL(disconnected()), this, SLOT(socketDisconnected()));
}

void NativeMessagingProxy::transferSocketMessage()
{
    m_socketBuffer.append(m_localSocket->readAll());

    // The browser closes the connection when it receives anything other than one whole JSON message
    const auto messages = BrowserShared::takeCompleteMessages(m_socketBuffer);
    for (const auto& msg : messages) {
        // Explicitly write the message length as 1 byte chunks
        uint len = msg.size();
        std::cout.write(reinterpret_cast<char*>(&len), sizeof(len));

        // Write the message and flush the stream
        std::cout.write(msg.constData(), msg.size());
        std::cout.flush();
    }

    // Browsers accept at most 1 MiB, so the rest of this message could never be delivered
    if (m_socketBuffer.size() > 2 * BrowserShared::SOCKET_BUFFER_SIZE) {
        QCoreApplication::quit();
    }
}

void NativeMessagingProxy::socketDisconnected()
{
    // Shutdown the proxy when disconnected from the application
    QCoreApplication::quit();
}
