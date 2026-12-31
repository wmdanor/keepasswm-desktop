/*
 *  Copyright (C) 2018 Toni Spets <toni.spets@iki.fi>
 *  Copyright (C) 2018 KeePassXC Team <team@keepassxc.org>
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

#include "ASN1Key.h"
#include "BinaryStream.h"
#include "OpenSSHKey.h"

#include <QScopeGuard>

#include <botan/ber_dec.h>
#include <botan/bigint.h>
#include <botan/mem_ops.h>

namespace
{
    void scrubByteArray(QByteArray& bytes)
    {
        if (!bytes.isEmpty() && bytes.isDetached()) {
            Botan::secure_scrub_memory(bytes.data(), static_cast<size_t>(bytes.size()));
        }
        bytes.clear();
    }

    void scrubByteArrayList(QList<QByteArray>& items)
    {
        for (auto& item : items) {
            scrubByteArray(item);
        }
        items.clear();
    }

    // Decode SEQUENCE { INTEGER 0, INTEGER... } and return the integers as SSH mpint payloads.
    // Returns an empty list if the data is truncated, malformed, or does not hold exactly count integers.
    QList<QByteArray> readIntegers(const QByteArray& ba, int count)
    {
        QList<QByteArray> integers;
        bool ok = false;
        const auto scrubOnFailure = qScopeGuard([&] {
            if (!ok) {
                scrubByteArrayList(integers);
            }
        });
        try {
            Botan::BER_Decoder decoder(reinterpret_cast<const uint8_t*>(ba.constData()), ba.size());
#ifdef WITH_BOTAN3
            auto sequence = decoder.start_sequence();
#else
            auto sequence = decoder.start_cons(Botan::SEQUENCE);
#endif
            sequence.decode_and_check<size_t>(0, "Unsupported private key version");
            for (int i = 0; i < count; ++i) {
                Botan::BigInt value;
                sequence.decode(value);
                if (value.is_negative() || value.is_zero()) {
                    return {};
                }
                // A leading zero byte keeps the value positive when its top bit is set
                const int padding = value.bits() % 8 == 0 ? 1 : 0;
                QByteArray integer(static_cast<int>(value.bytes()) + padding, '\0');
                value.binary_encode(reinterpret_cast<uint8_t*>(integer.data()) + padding, value.bytes());
                integers.append(std::move(integer));
            }
            // Data after the sequence is allowed because decrypted keys still carry their cipher padding
            sequence.verify_end();
            ok = true;
            return integers;
        } catch (const std::exception&) {
            return {};
        }
    }
} // namespace

bool ASN1Key::parseDSA(QByteArray& ba, OpenSSHKey& key)
{
    auto integers = readIntegers(ba, 5);
    const auto scrubIntegers = qScopeGuard([&integers] { scrubByteArrayList(integers); });
    if (integers.isEmpty()) {
        return false;
    }
    const auto &p = integers[0], &q = integers[1], &g = integers[2], &y = integers[3], &x = integers[4];

    QByteArray publicData;
    BinaryStream publicDataStream(&publicData);
    publicDataStream.writeString(p);
    publicDataStream.writeString(q);
    publicDataStream.writeString(g);
    publicDataStream.writeString(y);

    QByteArray privateData;
    const auto scrubPrivateData = qScopeGuard([&privateData] { scrubByteArray(privateData); });
    BinaryStream privateDataStream(&privateData);
    privateDataStream.writeString(p);
    privateDataStream.writeString(q);
    privateDataStream.writeString(g);
    privateDataStream.writeString(y);
    privateDataStream.writeString(x);

    key.setType("ssh-dss");
    key.setPublicData(publicData);
    key.setPrivateData(privateData);
    key.setComment("");
    return true;
}

bool ASN1Key::parseRSA(QByteArray& ba, OpenSSHKey& key)
{
    // n, e, d, p, q, d mod (p - 1), d mod (q - 1), q^-1 mod p
    auto integers = readIntegers(ba, 8);
    const auto scrubIntegers = qScopeGuard([&integers] { scrubByteArrayList(integers); });
    if (integers.isEmpty()) {
        return false;
    }
    const auto &n = integers[0], &e = integers[1], &d = integers[2], &p = integers[3], &q = integers[4],
               &qinv = integers[7];

    // Note: To properly calculate the key fingerprint, e and n are reversed per RFC 4253
    QByteArray publicData;
    BinaryStream publicDataStream(&publicData);
    publicDataStream.writeString(e);
    publicDataStream.writeString(n);

    QByteArray privateData;
    const auto scrubPrivateData = qScopeGuard([&privateData] { scrubByteArray(privateData); });
    BinaryStream privateDataStream(&privateData);
    privateDataStream.writeString(n);
    privateDataStream.writeString(e);
    privateDataStream.writeString(d);
    privateDataStream.writeString(qinv);
    privateDataStream.writeString(p);
    privateDataStream.writeString(q);

    key.setType("ssh-rsa");
    key.setPublicData(publicData);
    key.setPrivateData(privateData);
    key.setComment("");
    return true;
}
