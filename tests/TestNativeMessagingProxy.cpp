/*
 *  Copyright (C) 2026 KeePassWM Contributors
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

#include <QTest>

#include "browser/BrowserShared.h"
#include "proxy/NativeMessagingProxy.h"

#include <cstring>
#include <sstream>
#include <string>

namespace
{
    std::string frameBytes(quint32 len, const std::string& payload)
    {
        std::string out(sizeof(len), '\0');
        std::memcpy(out.data(), &len, sizeof(len));
        out += payload;
        return out;
    }
} // namespace

class TestNativeMessagingProxy : public QObject
{
    Q_OBJECT

private slots:
    void testValidFrame();
    void testTruncatedHeader();
    void testZeroLengthRejected();
    void testOversizedLengthRejected();
    void testTruncatedPayloadRejected();
    void testMaxAllowedSizeAccepted();
};

void TestNativeMessagingProxy::testValidFrame()
{
    const std::string payload = R"({"action":"ping"})";
    const std::string data = frameBytes(static_cast<quint32>(payload.size()), payload) + frameBytes(2, "{}");
    std::istringstream in(data, std::ios::binary);

    QByteArray msg;
    QVERIFY(NativeMessagingProxy::readStdinMessage(in, msg));
    QCOMPARE(msg, QByteArray::fromStdString(payload));

    QVERIFY(NativeMessagingProxy::readStdinMessage(in, msg));
    QCOMPARE(msg, QByteArrayLiteral("{}"));

    QVERIFY(!NativeMessagingProxy::readStdinMessage(in, msg));
    QVERIFY(msg.isEmpty());
}

void TestNativeMessagingProxy::testTruncatedHeader()
{
    for (size_t n = 0; n < sizeof(quint32); ++n) {
        std::istringstream in(std::string(n, '\x01'), std::ios::binary);
        QByteArray msg(QByteArrayLiteral("stale"));
        QVERIFY(!NativeMessagingProxy::readStdinMessage(in, msg));
        QVERIFY(msg.isEmpty());
    }
}

void TestNativeMessagingProxy::testZeroLengthRejected()
{
    std::istringstream in(frameBytes(0, ""), std::ios::binary);
    QByteArray msg(QByteArrayLiteral("stale"));
    QVERIFY(!NativeMessagingProxy::readStdinMessage(in, msg));
    QVERIFY(msg.isEmpty());
}

void TestNativeMessagingProxy::testOversizedLengthRejected()
{
    const quint32 tooBig = static_cast<quint32>(BrowserShared::SOCKET_BUFFER_SIZE) + 1;
    std::istringstream in1(frameBytes(tooBig, ""), std::ios::binary);
    QByteArray msg;
    QVERIFY(!NativeMessagingProxy::readStdinMessage(in1, msg));
    QVERIFY(msg.isEmpty());

    std::istringstream in2(frameBytes(0xFFFFFFFFu, ""), std::ios::binary);
    QVERIFY(!NativeMessagingProxy::readStdinMessage(in2, msg));
    QVERIFY(msg.isEmpty());
}

void TestNativeMessagingProxy::testTruncatedPayloadRejected()
{
    std::istringstream in(frameBytes(100, "short"), std::ios::binary);
    QByteArray msg(QByteArrayLiteral("stale"));
    QVERIFY(!NativeMessagingProxy::readStdinMessage(in, msg));
    QVERIFY(msg.isEmpty());
}

void TestNativeMessagingProxy::testMaxAllowedSizeAccepted()
{
    const std::string payload(static_cast<size_t>(BrowserShared::SOCKET_BUFFER_SIZE), 'x');
    std::istringstream in(frameBytes(static_cast<quint32>(payload.size()), payload), std::ios::binary);
    QByteArray msg;
    QVERIFY(NativeMessagingProxy::readStdinMessage(in, msg));
    QCOMPARE(msg.size(), BrowserShared::SOCKET_BUFFER_SIZE);
}

QTEST_GUILESS_MAIN(TestNativeMessagingProxy)
#include "TestNativeMessagingProxy.moc"
