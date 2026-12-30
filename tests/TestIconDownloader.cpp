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

#include "TestIconDownloader.h"

#include <QBuffer>
#include <QTest>

#include "core/Config.h"
#include "gui/IconDownloader.h"

QTEST_GUILESS_MAIN(TestIconDownloader)

void TestIconDownloader::initTestCase()
{
    QLocale::setDefault(QLocale::c());
}

void TestIconDownloader::testIconDownloader()
{
    QFETCH(QString, url);
    QFETCH(QStringList, expectation);
    config()->set(Config::Security_IconDownloadFallback, false);

    IconDownloader downloader;
    downloader.setUrl(url);
    QStringList resolved_urls;
    for (const auto& resolved_url : downloader.m_urlsToTry) {
        resolved_urls.push_back(resolved_url.toString());
    }

    QCOMPARE(resolved_urls, expectation);
}

void TestIconDownloader::testIconDownloader_data()
{
    QTest::addColumn<QString>("url");
    QTest::addColumn<QStringList>("expectation");

    const QString keepassxc_favicon("https://keepassxc.org/favicon.ico");

    QTest::newRow("Invalid URL") << "http:sk/s.com" << QStringList{};
    QTest::newRow("Unsupported schema") << "ftp://google.com" << QStringList{};
    QTest::newRow("Missing schema") << "keepassxc.org" << QStringList{"https://keepassxc.org/favicon.ico"};
    QTest::newRow("Missing host") << "https:///register" << QStringList{};
    QTest::newRow("URL with path") << "https://keepassxc.org/register/here/"
                                   << QStringList{"https://keepassxc.org/register/here/favicon.ico", keepassxc_favicon};
    QTest::newRow("URL with path and query")
        << "https://keepassxc.org/register/here?login=me"
        << QStringList{"https://keepassxc.org/register/favicon.ico", keepassxc_favicon};
    QTest::newRow("URL with port") << "https://keepassxc.org:8080"
                                   << QStringList{"https://keepassxc.org:8080/favicon.ico"};
    QTest::newRow("2nd level domain") << "https://login.keepassxc.org"
                                      << QStringList{"https://login.keepassxc.org/favicon.ico", keepassxc_favicon};
    QTest::newRow("2nd level domain with additional fields")
        << "https://user:password@login.keepassxc.org:2021?test#1"
        << QStringList{"https://user:password@login.keepassxc.org:2021/favicon.ico",
                       "https://user:password@keepassxc.org:2021/favicon.ico",
                       keepassxc_favicon};
    QTest::newRow("2nd level domain (.co.uk special case), with subdomain")
        << "https://login.keepassxc.co.uk"
        << QStringList{"https://login.keepassxc.co.uk/favicon.ico", "https://keepassxc.co.uk/favicon.ico"};
    QTest::newRow("2nd level domain .co.uk special case")
        << "https://keepassxc.co.uk" << QStringList{"https://keepassxc.co.uk/favicon.ico"};
    QTest::newRow("2nd level domain with several subdomains")
        << "https://de.login.keepassxc.org"
        << QStringList{"https://de.login.keepassxc.org/favicon.ico", keepassxc_favicon};
    QTest::newRow("Raw IP with schema") << "https://134.130.155.184"
                                        << QStringList{"https://134.130.155.184/favicon.ico"};
    QTest::newRow("Raw IP") << "134.130.155.184" << QStringList{"https://134.130.155.184/favicon.ico"};
    QTest::newRow("Raw IP with schema and path")
        << "https://134.130.155.184/with/path/"
        << QStringList{"https://134.130.155.184/with/path/favicon.ico", "https://134.130.155.184/favicon.ico"};
    QTest::newRow("Raw IP with schema (https), path, and port")
        << "https://134.130.155.184:8080/test/"
        << QStringList{"https://134.130.155.184:8080/test/favicon.ico", "https://134.130.155.184:8080/favicon.ico"};
    QTest::newRow("Raw IP with schema (http), path, and port")
        << "134.130.155.184:8080/test/"
        << QStringList{"https://134.130.155.184:8080/test/favicon.ico", "https://134.130.155.184:8080/favicon.ico"};
    QTest::newRow("URL with username and password")
        << "https://user:password@keepassxc.org" << QStringList{"https://user:password@keepassxc.org/favicon.ico"};
    QTest::newRow("URL with username and password, several subdomains")
        << "https://user:password@de.login.keepassxc.org"
        << QStringList{"https://user:password@de.login.keepassxc.org/favicon.ico",
                       "https://user:password@keepassxc.org/favicon.ico",
                       "https://keepassxc.org/favicon.ico"};
    QTest::newRow("Raw IPv6 with schema")
        << "https://[2001:db8::1]" << QStringList{"https://[2001:db8::1]/favicon.ico"};
    QTest::newRow("Raw IPv6 with schema and port")
        << "https://[2001:db8::1]:8080" << QStringList{"https://[2001:db8::1]:8080/favicon.ico"};
    QTest::newRow("Raw IP with username and password")
        << "https://user:password@134.130.155.184" << QStringList{"https://user:password@134.130.155.184/favicon.ico"};
    QTest::newRow("Relative path should be preserved")
        << "https://test.com/rel-path/"
        << QStringList{"https://test.com/rel-path/favicon.ico", "https://test.com/favicon.ico"};
}

void TestIconDownloader::testFallbackSkipsPrivateAndIpHosts()
{
    config()->set(Config::Security_IconDownloadFallback, true);

    const QStringList privateAndIpUrls = {
        QStringLiteral("https://192.168.1.1/admin"),
        QStringLiteral("https://127.0.0.1:8443"),
        QStringLiteral("https://134.130.155.184"),
        QStringLiteral("https://134.130.155.184./"),
        QStringLiteral("https://[::1]/"),
        QStringLiteral("https://127.0.0.1./"),
        QStringLiteral("https://192.168.1.1./"),
        QStringLiteral("https://100.64.0.1/"),
        QStringLiteral("https://[fd12:3456::1]/"),
        QStringLiteral("https://[::ffff:192.168.1.1]/"),
        QStringLiteral("https://[64:ff9b::192.168.1.1]/"),
        QStringLiteral("https://[2002:c0a8:0101::1]/"),
        QStringLiteral("https://[2002:7f00:0001::1]/"),
        QStringLiteral("https://nas.local"),
        QStringLiteral("https://router.lan"),
        QStringLiteral("https://svc.internal"),
        QStringLiteral("https://box.home.arpa"),
        QStringLiteral("https://intranet"),
        QStringLiteral("https://localhost"),
    };
    for (const auto& entryUrl : privateAndIpUrls) {
        IconDownloader downloader;
        downloader.setUrl(entryUrl);
        for (const auto& candidate : downloader.m_urlsToTry) {
            QVERIFY2(candidate.host() != QLatin1String("icons.duckduckgo.com"),
                     qPrintable(QStringLiteral("Leaked %1 to DuckDuckGo").arg(entryUrl)));
        }
    }

    IconDownloader publicDownloader;
    publicDownloader.setUrl(QStringLiteral("https://login.example.com"));
    QVERIFY(!publicDownloader.m_urlsToTry.isEmpty());
    QCOMPARE(publicDownloader.m_urlsToTry.first().host(), QStringLiteral("icons.duckduckgo.com"));
    config()->set(Config::Security_IconDownloadFallback, false);
}

void TestIconDownloader::testRedirectPolicy()
{
    const QUrl httpsOrigin(QStringLiteral("https://example.com/favicon.ico"));
    const QUrl httpOrigin(QStringLiteral("http://example.com/favicon.ico"));
    const QUrl privateOrigin(QStringLiteral("https://192.168.1.1/favicon.ico"));
    const QUrl privateHttpOrigin(QStringLiteral("http://192.168.1.1/favicon.ico"));

    QVERIFY(IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://cdn.example.com/icon.png"))));
    QVERIFY(IconDownloader::isAllowedRedirect(httpOrigin, QUrl(QStringLiteral("https://example.com/favicon.ico"))));
    QVERIFY(IconDownloader::isAllowedRedirect(httpOrigin, QUrl(QStringLiteral("http://cdn.example.com/favicon.ico"))));

    // Block unsafe schemes, HTTPS downgrade, and SSRF into private/loopback/local/CGNAT/ULA/NAT64/6to4 hosts
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("file:///etc/passwd"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("qrc:/icons/app.png"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("data:image/png;base64,AAAA"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("http://example.com/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://127.0.0.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://127.0.0.1./favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://10.0.0.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://172.16.0.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://192.168.1.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://192.168.1.1./favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://100.64.0.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin,
                                               QUrl(QStringLiteral("https://169.254.169.254/latest/meta-data"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[::ffff:127.0.0.1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[::ffff:192.168.1.1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[fc00::1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[fd12:3456::1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[fec0::1]/icon"))));
    QVERIFY(
        !IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[64:ff9b::192.168.1.1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[2002:c0a8:0101::1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[2002:7f00:0001::1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[2002:6440:0001::1]/icon"))));
    QVERIFY(IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://[2002:8682:9bb8::1]/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://nas.local/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(httpsOrigin, QUrl(QStringLiteral("https://intranet/favicon.ico"))));

    // Same private host/port redirect & standard HTTP->HTTPS upgrade allowed; cross-host or cross-port blocked
    QVERIFY(
        IconDownloader::isAllowedRedirect(privateOrigin, QUrl(QStringLiteral("https://192.168.1.1/static/icon.png"))));
    QVERIFY(
        IconDownloader::isAllowedRedirect(privateHttpOrigin, QUrl(QStringLiteral("https://192.168.1.1/favicon.ico"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(privateOrigin, QUrl(QStringLiteral("https://192.168.1.1:8080/icon"))));
    QVERIFY(!IconDownloader::isAllowedRedirect(privateOrigin, QUrl(QStringLiteral("https://127.0.0.1/icon.png"))));
}

void TestIconDownloader::testParseImageRejectsSvgAndOversized()
{
    IconDownloader downloader;

    // SVG must be rejected
    QByteArray svgBytes(
        R"(<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><rect width="32" height="32" fill="red"/></svg>)");
    QVERIFY(downloader.parseImage(svgBytes).isNull());

    // Valid small PNG must succeed
    QImage sample(16, 16, QImage::Format_ARGB32);
    sample.fill(Qt::blue);
    QByteArray pngBytes;
    {
        QBuffer buf(&pngBytes);
        QVERIFY(buf.open(QIODevice::WriteOnly));
        QVERIFY(sample.save(&buf, "PNG"));
    }
    const QImage parsed = downloader.parseImage(pngBytes);
    QVERIFY(!parsed.isNull());
    QCOMPARE(parsed.size(), QSize(16, 16));

    // Oversized image dimensions (> 2048x2048) must be rejected
    QImage oversized(2049, 16, QImage::Format_ARGB32);
    oversized.fill(Qt::red);
    QByteArray bigPngBytes;
    {
        QBuffer buf(&bigPngBytes);
        QVERIFY(buf.open(QIODevice::WriteOnly));
        QVERIFY(oversized.save(&buf, "PNG"));
    }
    QVERIFY(downloader.parseImage(bigPngBytes).isNull());

    // Payload exceeding MAX_DOWNLOAD_BYTES must be rejected
    QByteArray hugePayload(IconDownloader::MAX_DOWNLOAD_BYTES + 1, '\0');
    QVERIFY(downloader.parseImage(hugePayload).isNull());
}
