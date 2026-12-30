/*
 *  Copyright (C) 2023 KeePassXC Team <team@keepassxc.org>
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

#include "IconDownloader.h"
#include "core/Config.h"
#include "gui/UrlTools.h"
#include "networking/NetworkManager.h"

#include <QBuffer>
#include <QHostAddress>
#include <QImageReader>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSet>

#include <algorithm>

#define MAX_REDIRECTS 5

namespace
{
    bool isAllowedRasterFormat(const QByteArray& format)
    {
        static const QSet<QByteArray> allowedFormats = {
            QByteArrayLiteral("ico"),
            QByteArrayLiteral("png"),
            QByteArrayLiteral("jpg"),
            QByteArrayLiteral("jpeg"),
            QByteArrayLiteral("gif"),
            QByteArrayLiteral("bmp"),
            QByteArrayLiteral("webp"),
        };
        return allowedFormats.contains(format.toLower());
    }
} // namespace

IconDownloader::IconDownloader(QObject* parent)
    : QObject(parent)
    , m_reply(nullptr)
    , m_redirects(0)
{
    m_timeout.setSingleShot(true);
    connect(&m_timeout, SIGNAL(timeout()), SLOT(abortDownload()));
}

IconDownloader::~IconDownloader()
{
    abortDownload();
}

bool IconDownloader::isPrivateOrLocalHost(const QString& host)
{
    QString normalized = host.trimmed().toLower();
    while (normalized.endsWith(QLatin1Char('.'))) {
        normalized.chop(1);
    }
    if (normalized.isEmpty()) {
        return true;
    }

    if (normalized.startsWith(QLatin1Char('[')) && normalized.endsWith(QLatin1Char(']'))) {
        normalized = normalized.mid(1, normalized.size() - 2);
    }

    QHostAddress address;
    if (address.setAddress(normalized)) {
        if (address.protocol() == QAbstractSocket::IPv6Protocol) {
            bool converted = false;
            const quint32 ipv4 = address.toIPv4Address(&converted);
            if (converted) {
                address = QHostAddress(ipv4);
            } else if (address.isInSubnet(QHostAddress(QStringLiteral("64:ff9b::")), 96)) {
                // RFC 6052 well-known NAT64 prefix embeds IPv4 in the final 32 bits
                const Q_IPV6ADDR raw = address.toIPv6Address();
                const quint32 embeddedV4 =
                    (quint32(raw[12]) << 24) | (quint32(raw[13]) << 16) | (quint32(raw[14]) << 8) | quint32(raw[15]);
                address = QHostAddress(embeddedV4);
            } else if (address.isInSubnet(QHostAddress(QStringLiteral("2002::")), 16)) {
                // RFC 3056 6to4 prefix embeds IPv4 in bytes 2..5
                const Q_IPV6ADDR raw = address.toIPv6Address();
                const quint32 embeddedV4 =
                    (quint32(raw[2]) << 24) | (quint32(raw[3]) << 16) | (quint32(raw[4]) << 8) | quint32(raw[5]);
                address = QHostAddress(embeddedV4);
            }
        }

        if (!address.isGlobal() || address.isUniqueLocalUnicast() || address.isSiteLocal()) {
            return true;
        }

        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            // Block RFC 1918, CGNAT, loopback, link-local, documentation, benchmark, multicast, and reserved IPv4
            // ranges.
            static const QVector<QPair<QHostAddress, int>> nonGlobalV4 = {
                {QHostAddress(QStringLiteral("0.0.0.0")), 8},
                {QHostAddress(QStringLiteral("10.0.0.0")), 8},
                {QHostAddress(QStringLiteral("100.64.0.0")), 10},
                {QHostAddress(QStringLiteral("127.0.0.0")), 8},
                {QHostAddress(QStringLiteral("169.254.0.0")), 16},
                {QHostAddress(QStringLiteral("172.16.0.0")), 12},
                {QHostAddress(QStringLiteral("192.0.0.0")), 24},
                {QHostAddress(QStringLiteral("192.0.2.0")), 24},
                {QHostAddress(QStringLiteral("192.168.0.0")), 16},
                {QHostAddress(QStringLiteral("198.18.0.0")), 15},
                {QHostAddress(QStringLiteral("198.51.100.0")), 24},
                {QHostAddress(QStringLiteral("203.0.113.0")), 24},
                {QHostAddress(QStringLiteral("224.0.0.0")), 4},
                {QHostAddress(QStringLiteral("240.0.0.0")), 4},
            };
            for (const auto& subnet : nonGlobalV4) {
                if (address.isInSubnet(subnet.first, subnet.second)) {
                    return true;
                }
            }
            return false;
        }

        // Block unspecified, loopback, local NAT64, ULA, link-local, deprecated site-local, and multicast IPv6 ranges.
        static const QVector<QPair<QHostAddress, int>> nonGlobalV6 = {
            {QHostAddress(QStringLiteral("::")), 128},
            {QHostAddress(QStringLiteral("::1")), 128},
            {QHostAddress(QStringLiteral("64:ff9b:1::")), 48},
            {QHostAddress(QStringLiteral("fc00::")), 7},
            {QHostAddress(QStringLiteral("fe80::")), 10},
            {QHostAddress(QStringLiteral("fec0::")), 10},
            {QHostAddress(QStringLiteral("ff00::")), 8},
        };
        for (const auto& subnet : nonGlobalV6) {
            if (address.isInSubnet(subnet.first, subnet.second)) {
                return true;
            }
        }
        return false;
    }

    // Reject single-label intranet hostnames and well-known private/local DNS suffixes.
    if (!normalized.contains(QLatin1Char('.'))) {
        return true;
    }

    static const QStringList localSuffixes = {
        QStringLiteral(".local"),
        QStringLiteral(".localhost"),
        QStringLiteral(".internal"),
        QStringLiteral(".lan"),
        QStringLiteral(".home.arpa"),
        QStringLiteral(".localdomain"),
    };
    if (normalized == QLatin1String("localhost")) {
        return true;
    }
    for (const auto& suffix : localSuffixes) {
        if (normalized.endsWith(suffix)) {
            return true;
        }
    }
    return false;
}

bool IconDownloader::isAllowedRedirect(const QUrl& fromUrl, const QUrl& toUrl)
{
    if (!fromUrl.isValid() || !toUrl.isValid() || toUrl.isRelative() || toUrl.host().isEmpty()) {
        return false;
    }

    const QString fromScheme = fromUrl.scheme().toLower();
    const QString toScheme = toUrl.scheme().toLower();
    if (fromScheme == QLatin1String("https")) {
        if (toScheme != QLatin1String("https")) {
            return false;
        }
    } else if (fromScheme == QLatin1String("http")) {
        if (toScheme != QLatin1String("https") && toScheme != QLatin1String("http")) {
            return false;
        }
    } else {
        return false;
    }

    // NOTE: This check inspects the redirect target's host string only and intentionally avoids synchronous
    // DNS resolution (which would block the UI thread and could bypass configured HTTP proxies). A public
    // hostname whose DNS record resolves to a private IP is therefore not caught here.
    if (isPrivateOrLocalHost(toUrl.host())) {
        if (!isPrivateOrLocalHost(fromUrl.host()) || toUrl.host().compare(fromUrl.host(), Qt::CaseInsensitive) != 0) {
            return false;
        }
        const int fromDefaultPort = (fromScheme == QLatin1String("https")) ? 443 : 80;
        const int toDefaultPort = (toScheme == QLatin1String("https")) ? 443 : 80;
        const int fromPort = fromUrl.port(fromDefaultPort);
        const int toPort = toUrl.port(toDefaultPort);
        const bool isStandardHttpsUpgrade = (fromScheme == QLatin1String("http") && toScheme == QLatin1String("https")
                                             && fromPort == 80 && toPort == 443);
        if (!isStandardHttpsUpgrade && fromPort != toPort) {
            return false;
        }
    }

    return true;
}

void IconDownloader::setUrl(const QString& entryUrl)
{
    m_url = entryUrl;
    QUrl url = QUrl::fromUserInput(m_url);
    if (!url.isValid() || url.host().isEmpty()) {
        return;
    }

    m_redirects = 0;
    m_urlsToTry.clear();

    // Fall back to https if no scheme is specified
    // fromUserInput defaults to http. Hence, we need to replace the default scheme should we detect that it has
    // been added by fromUserInput
    if (!entryUrl.startsWith(url.scheme())) {
        url.setScheme("https");
    } else if (url.scheme() != "https" && url.scheme() != "http") {
        return;
    }

    // Remove query string - if any
    if (url.hasQuery()) {
        url.setQuery(QString());
    }
    // Remove fragment - if any
    if (url.hasFragment()) {
        url.setFragment(QString());
    }

    QString fullyQualifiedDomain = url.host();

    // Determine if host portion of URL is an IP address. This must not resolve the
    // host name, as a blocking DNS lookup would freeze the UI.
    QString strippedHost = fullyQualifiedDomain;
    while (strippedHost.endsWith(QLatin1Char('.'))) {
        strippedHost.chop(1);
    }
    const bool hostIsIp = UrlTools::isIpAddress(strippedHost);

    // Determine the second-level domain, if available
    QString secondLevelDomain;
    if (!hostIsIp) {
        secondLevelDomain = UrlTools::getBaseDomainFromUrl(url.toString());
    }

    // Start with the "fallback" url (if enabled) for public domain names only;
    // never leak raw IP addresses, single-label intranet hosts, or local domains to a third-party service.
    if (config()->get(Config::Security_IconDownloadFallback).toBool() && !hostIsIp
        && !isPrivateOrLocalHost(fullyQualifiedDomain)) {
        QUrl fallbackUrl = QUrl("https://icons.duckduckgo.com");
        fallbackUrl.setPath("/ip3/" + QUrl::toPercentEncoding(fullyQualifiedDomain) + ".ico");
        m_urlsToTry.append(fallbackUrl);

        // Also try a direct pull of the second-level domain (if possible)
        if (!secondLevelDomain.isEmpty() && fullyQualifiedDomain != secondLevelDomain
            && !isPrivateOrLocalHost(secondLevelDomain)) {
            fallbackUrl.setPath("/ip3/" + QUrl::toPercentEncoding(secondLevelDomain) + ".ico");
            m_urlsToTry.append(fallbackUrl);
        }
    }

    // Add a pull that preserves the query if there is one.
    if (!url.path().isEmpty()) {
        // Appends /favicon.ico to the last segment of the path.
        // stem/something/ will become stem/something/favicon.ico, and stem/something will become stem/favicon.ico
        m_urlsToTry.append(url.resolved(QUrl("./favicon.ico")));
    }

    // Add a direct pull of the website's own favicon.ico file
    QUrl favicon_url = url;
    favicon_url.setPath("/favicon.ico");
    m_urlsToTry.append(favicon_url);

    // Also try a direct pull of the second-level domain (if possible)
    if (!hostIsIp && fullyQualifiedDomain != secondLevelDomain && !secondLevelDomain.isEmpty()) {
        favicon_url.setHost(secondLevelDomain);
        m_urlsToTry.append(favicon_url);
        if (!favicon_url.userInfo().isEmpty() || favicon_url.port() != -1) {
            // Remove additional fields from the URL as a fallback. Keep only host and scheme
            // Fragment and query have been removed earlier
            favicon_url.setPort(-1);
            favicon_url.setUserInfo(QString());
            m_urlsToTry.append(favicon_url);
        }
    }
}

void IconDownloader::download()
{
    if (m_urlsToTry.isEmpty()) {
        return;
    }

    if (!m_timeout.isActive()) {
        int timeout = config()->get(Config::FaviconDownloadTimeout).toInt();
        m_timeout.start(timeout * 1000);

        // Use the first URL to start the download process
        // If a favicon is not found, the next URL will be tried
        fetchFavicon(m_urlsToTry.takeFirst());
    }
}

void IconDownloader::abortDownload()
{
    if (m_reply) {
        m_reply->abort();
    }
}

void IconDownloader::fetchFavicon(const QUrl& url)
{
    m_bytesReceived.clear();
    m_fetchUrl = url;

    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    m_reply = getNetMgr()->get(request);

    connect(m_reply, &QNetworkReply::finished, this, &IconDownloader::fetchFinished);
    connect(m_reply, &QIODevice::readyRead, this, &IconDownloader::fetchReadyRead);
}

void IconDownloader::fetchReadyRead()
{
    if (!m_reply) {
        return;
    }

    const qsizetype remaining = MAX_DOWNLOAD_BYTES - m_bytesReceived.size();
    if (remaining <= 0) {
        m_bytesReceived.clear();
        abortDownload();
        return;
    }

    const QByteArray chunk = m_reply->read(remaining + 1);
    if (chunk.size() > remaining) {
        m_bytesReceived.clear();
        abortDownload();
        return;
    }

    m_bytesReceived.append(chunk);
}

void IconDownloader::fetchFinished()
{
    QImage image;
    QString url = m_url;

    bool error = (m_reply->error() != QNetworkReply::NoError);
    QUrl redirectTarget = UrlTools::getRedirectTarget(m_reply);

    m_reply->deleteLater();
    m_reply = nullptr;

    if (!error) {
        if (redirectTarget.isValid()) {
            // Redirected, validate target scheme/host and follow up to MAX_REDIRECTS.
            if (redirectTarget.isRelative()) {
                redirectTarget = m_fetchUrl.resolved(redirectTarget);
            }
            if (m_redirects < MAX_REDIRECTS && isAllowedRedirect(m_fetchUrl, redirectTarget)) {
                m_redirects++;
                fetchFavicon(redirectTarget);
                return;
            }
        } else {
            // No redirect, and we theoretically have some icon data now.
            image = parseImage(m_bytesReceived);
        }
    }

    if (!image.isNull()) {
        // Valid icon received
        m_timeout.stop();
        emit finished(url, image);
    } else if (!m_urlsToTry.empty()) {
        // Try the next url
        m_redirects = 0;
        fetchFavicon(m_urlsToTry.takeFirst());
    } else {
        // No icon found
        m_timeout.stop();
        emit finished(url, image);
    }
}

/**
 * Parse fetched image bytes.
 *
 * Parses the given byte array into a QImage. Unlike QImage::loadFromData(), this method
 * tries to extract the highest resolution image from .ICO files while rejecting non-raster
 * formats (such as SVG) and oversized images.
 *
 * @param imageBytes raw image bytes
 * @return parsed image
 */
QImage IconDownloader::parseImage(QByteArray& imageBytes) const
{
    if (imageBytes.isEmpty() || imageBytes.size() > MAX_DOWNLOAD_BYTES) {
        return {};
    }

    QBuffer buff(&imageBytes);
    buff.open(QIODevice::ReadOnly);
    QImageReader reader(&buff);

    const QByteArray detectedFormat = reader.format();
    if (!isAllowedRasterFormat(detectedFormat)) {
        return {};
    }

    auto readBoundedFrame = [&]() -> QImage {
        const QSize frameSize = reader.size();
        if (frameSize.isValid()
            && (frameSize.width() <= 0 || frameSize.height() <= 0 || frameSize.width() > MAX_IMAGE_DIMENSION
                || frameSize.height() > MAX_IMAGE_DIMENSION)) {
            return {};
        }
        QImage candidate = reader.read();
        if (candidate.isNull() || candidate.width() > MAX_IMAGE_DIMENSION || candidate.height() > MAX_IMAGE_DIMENSION) {
            return {};
        }
        return candidate;
    };

    const int frameCount = reader.imageCount();
    if (frameCount <= 0) {
        return readBoundedFrame();
    }

    const int boundedFrames = std::min(frameCount, MAX_IMAGE_FRAMES);
    QImage img;
    for (int i = 0; i < boundedFrames; ++i) {
        const QSize frameSize = reader.size();
        const bool withinBounds =
            !frameSize.isValid()
            || (frameSize.width() > 0 && frameSize.height() > 0 && frameSize.width() <= MAX_IMAGE_DIMENSION
                && frameSize.height() <= MAX_IMAGE_DIMENSION);
        if (withinBounds && (img.isNull() || frameSize.width() > img.size().width())) {
            const QImage candidate = readBoundedFrame();
            if (!candidate.isNull() && (img.isNull() || candidate.width() > img.size().width())) {
                img = candidate;
            }
        }
        if (!reader.jumpToNextImage()) {
            break;
        }
    }

    return img;
}
