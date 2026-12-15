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

#include "MigrationEngine.h"

#include "cli/Utils.h"
#include "config-keepassx.h"
#include "core/Bootstrap.h"
#include "crypto/Crypto.h"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

#include <cstdlib>

namespace
{
    bool containsCliPasswordOption(int argc, char** argv)
    {
        for (int i = 1; i < argc; ++i) {
            const QString arg = QString::fromLocal8Bit(argv[i]);
            if (arg == QLatin1String("-p") || arg == QLatin1String("--password")
                || arg.startsWith(QLatin1String("--password="))) {
                return true;
            }
        }
        return false;
    }

    void printUsage()
    {
        Utils::STDOUT << QObject::tr("Usage: keepassxc-migrate <command> [options]\n\n"
                                     "Commands:\n"
                                     "  scan       Export a read-only JSON inventory and field frequency summary.\n"
                                     "  inspect    Inspect structural metadata for one or more entries by UUID.\n"
                                     "  templates  Export supported entry template definitions and field rules.\n"
                                     "  preview    Dry-run validate a migration plan without writing a database.\n"
                                     "  apply      Execute a validated batch migration plan to a new KDBX file.\n"
                                     "  validate   Compare source, target, and migration plan for completeness.\n\n"
                                     "Run 'keepassxc-migrate <command> --help' for command options.\n")
                      << Qt::flush;
    }

    void addCommonAuthOptions(QCommandLineParser& parser)
    {
        parser.addOption(QCommandLineOption({QStringLiteral("k"), QStringLiteral("key-file")},
                                            QObject::tr("Key file path for unlocking the database."),
                                            QStringLiteral("path")));
        parser.addOption(QCommandLineOption(QStringLiteral("no-password"),
                                            QObject::tr("Unlock without a master password (use with --key-file).")));
        parser.addOption(
            QCommandLineOption(QStringLiteral("password-stdin"),
                               QObject::tr("Read the master password as a single line from standard input.")));
        parser.addOption(QCommandLineOption({QStringLiteral("q"), QStringLiteral("quiet")},
                                            QObject::tr("Suppress interactive password prompts on stderr.")));
    }

    bool extractAuthOptions(const QCommandLineParser& parser, Migration::UnlockOptions& out, QString* error)
    {
        const bool noPassword = parser.isSet(QStringLiteral("no-password"));
        const bool passwordStdin = parser.isSet(QStringLiteral("password-stdin"));
        if (noPassword && passwordStdin) {
            if (error) {
                *error = QObject::tr("Options --no-password and --password-stdin cannot be used together.");
            }
            return false;
        }
        out.authMode = noPassword
                           ? Migration::AuthMode::NoPassword
                           : (passwordStdin ? Migration::AuthMode::PasswordStdin : Migration::AuthMode::Interactive);
        out.keyFilePath = parser.value(QStringLiteral("key-file"));
        out.quiet = parser.isSet(QStringLiteral("quiet"));
        return true;
    }

    bool loadUuidsFromFile(const QString& path, QStringList& outUuids, QString* error)
    {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            if (error) {
                *error = QObject::tr("Failed to open UUID list file %1: %2").arg(path, file.errorString());
            }
            return false;
        }
        const QByteArray raw = file.readAll();
        const QByteArray trimmed = raw.trimmed();
        if (trimmed.startsWith('[')) {
            QJsonParseError jerr;
            const QJsonDocument doc = QJsonDocument::fromJson(trimmed, &jerr);
            if (jerr.error != QJsonParseError::NoError || !doc.isArray()) {
                if (error) {
                    *error = QObject::tr("Invalid JSON array in UUID file %1: %2").arg(path, jerr.errorString());
                }
                return false;
            }
            for (const auto& val : doc.array()) {
                if (!val.isString()) {
                    if (error) {
                        *error = QObject::tr("JSON UUID array in %1 must contain only strings.").arg(path);
                    }
                    return false;
                }
                const QString s = val.toString().trimmed();
                if (!s.isEmpty()) {
                    outUuids.append(s);
                }
            }
            return true;
        }

        const QString text = QString::fromUtf8(raw);
        const QStringList tokens = text.split(QRegularExpression(QStringLiteral("[\\s,;]+")), Qt::SkipEmptyParts);
        for (const QString& token : tokens) {
            outUuids.append(token.trimmed());
        }
        return true;
    }

    int emitResult(const Migration::CommandResult& res, const QString& outputJsonPath)
    {
        if (!res.payload.isEmpty()) {
            if (!outputJsonPath.isEmpty()) {
                QString writeErr;
                if (!Migration::writeJsonFileAtomic0600(outputJsonPath, res.payload, &writeErr)) {
                    Utils::STDERR << writeErr << Qt::endl;
                    return 2;
                }
            }
            const QByteArray jsonBytes = QJsonDocument(res.payload).toJson(QJsonDocument::Indented);
            Utils::STDOUT << QString::fromUtf8(jsonBytes) << Qt::flush;
        }
        if (!res.errorMessage.isEmpty()) {
            Utils::STDERR << res.errorMessage << Qt::endl;
        }
        return res.exitCode;
    }

    int runScan(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Export a read-only database inventory and field frequency report."));
        parser.addPositionalArgument(QStringLiteral("database"), QObject::tr("Path to input KDBX database."));
        addCommonAuthOptions(parser);
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Write JSON inventory atomically (0600) to <path>."),
                                           QStringLiteral("path"));
        const QCommandLineOption redactedOpt(
            QStringLiteral("redacted"), QObject::tr("Pseudonymize titles, group names, custom field names, and tags."));
        parser.addOption(outputOpt);
        parser.addOption(redactedOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }
        const QStringList pos = parser.positionalArguments();
        if (pos.size() != 1) {
            Utils::STDERR << QObject::tr("scan requires exactly one <database> positional argument.") << Qt::endl;
            return 2;
        }

        Migration::UnlockOptions auth;
        QString err;
        if (!extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        const auto res = Migration::scanDatabase(pos.at(0), auth, parser.isSet(redactedOpt));
        return emitResult(res, parser.value(outputOpt));
    }

    int runInspect(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Inspect detailed secret-free structural metadata for one or more entries."));
        parser.addPositionalArgument(QStringLiteral("database"), QObject::tr("Path to input KDBX database."));
        addCommonAuthOptions(parser);
        const QCommandLineOption uuidOpt({QStringLiteral("u"), QStringLiteral("uuid")},
                                         QObject::tr("Entry UUID to inspect (repeatable or comma-separated)."),
                                         QStringLiteral("uuid"));
        const QCommandLineOption uuidsFileOpt(
            QStringLiteral("uuids-file"),
            QObject::tr("File containing entry UUIDs (JSON array or whitespace/newline-separated)."),
            QStringLiteral("path"));
        const QCommandLineOption allCandidatesOpt(
            QStringLiteral("all-candidates"),
            QObject::tr("Inspect all migration-eligible candidate entries in one invocation."));
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Write JSON inspection output atomically (0600) to <path>."),
                                           QStringLiteral("path"));
        const QCommandLineOption redactedOpt(
            QStringLiteral("redacted"), QObject::tr("Pseudonymize titles, group names, custom field names, and tags."));
        parser.addOption(uuidOpt);
        parser.addOption(uuidsFileOpt);
        parser.addOption(allCandidatesOpt);
        parser.addOption(outputOpt);
        parser.addOption(redactedOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }
        const QStringList pos = parser.positionalArguments();
        if (pos.size() < 1) {
            Utils::STDERR << QObject::tr("inspect requires <database> and at least one entry UUID or --all-candidates.")
                          << Qt::endl;
            return 2;
        }

        Migration::UnlockOptions auth;
        QString err;
        if (!extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        QStringList uuidStrings;
        for (const QString& raw : parser.values(uuidOpt)) {
            for (const QString& part : raw.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
                const QString trimmed = part.trimmed();
                if (!trimmed.isEmpty()) {
                    uuidStrings.append(trimmed);
                }
            }
        }
        if (parser.isSet(uuidsFileOpt)) {
            if (!loadUuidsFromFile(parser.value(uuidsFileOpt), uuidStrings, &err)) {
                Utils::STDERR << err << Qt::endl;
                return 2;
            }
        }
        for (int i = 1; i < pos.size(); ++i) {
            uuidStrings.append(pos.at(i).trimmed());
        }

        const auto res = Migration::inspectEntries(
            pos.at(0), auth, uuidStrings, parser.isSet(allCandidatesOpt), parser.isSet(redactedOpt));
        return emitResult(res, parser.value(outputOpt));
    }

    int runTemplates(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Export supported KeePassXC template definitions and field metadata."));
        parser.addPositionalArgument(
            QStringLiteral("database"),
            QObject::tr("Optional path to KDBX database (omit or pass --builtin-only for built-in templates)."),
            QStringLiteral("[database]"));
        addCommonAuthOptions(parser);
        const QCommandLineOption builtinOnlyOpt(
            QStringLiteral("builtin-only"),
            QObject::tr("Export only built-in templates without unlocking a database."));
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Write JSON templates schema atomically (0600) to <path>."),
                                           QStringLiteral("path"));
        const QCommandLineOption redactedOpt(
            QStringLiteral("redacted"),
            QObject::tr("Pseudonymize custom database template names and custom field names."));
        parser.addOption(builtinOnlyOpt);
        parser.addOption(outputOpt);
        parser.addOption(redactedOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }
        const QStringList pos = parser.positionalArguments();
        if (pos.size() > 1) {
            Utils::STDERR << QObject::tr("templates accepts at most one [database] positional argument.") << Qt::endl;
            return 2;
        }

        const bool builtinOnly = parser.isSet(builtinOnlyOpt) || pos.isEmpty();
        Migration::UnlockOptions auth;
        QString err;
        if (!builtinOnly && !extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        const QString dbPath = pos.isEmpty() ? QString() : pos.at(0);
        const auto res = Migration::exportTemplates(dbPath, auth, builtinOnly, parser.isSet(redactedOpt));
        return emitResult(res, parser.value(outputOpt));
    }

    int runPreview(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Dry-run validate a migration plan without modifying any database."));
        parser.addPositionalArgument(QStringLiteral("database"), QObject::tr("Path to input KDBX database."));
        addCommonAuthOptions(parser);
        const QCommandLineOption planOpt(QStringLiteral("plan"),
                                         QObject::tr("Path to JSON migration plan file (required)."),
                                         QStringLiteral("path"));
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Write JSON preview output atomically (0600) to <path>."),
                                           QStringLiteral("path"));
        parser.addOption(planOpt);
        parser.addOption(outputOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }
        const QStringList pos = parser.positionalArguments();
        if (pos.size() != 1) {
            Utils::STDERR << QObject::tr("preview requires exactly one <database> positional argument.") << Qt::endl;
            return 2;
        }
        const QString planPath = parser.value(planOpt);
        if (!parser.isSet(planOpt) || planPath.trimmed().isEmpty()) {
            Utils::STDERR << QObject::tr("preview requires --plan <path>.") << Qt::endl;
            return 2;
        }

        Migration::UnlockOptions auth;
        QString err;
        if (!extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        const auto res = Migration::previewMigration(pos.at(0), planPath, auth);
        return emitResult(res, parser.value(outputOpt));
    }

    int runApply(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Execute a validated batch migration plan and write a new encrypted KDBX file."));
        parser.addPositionalArgument(QStringLiteral("database"), QObject::tr("Path to input KDBX database."));
        addCommonAuthOptions(parser);
        const QCommandLineOption planOpt(QStringLiteral("plan"),
                                         QObject::tr("Path to JSON migration plan file (required)."),
                                         QStringLiteral("path"));
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Path to new encrypted output KDBX file (required)."),
                                           QStringLiteral("new-kdbx-path"));
        const QCommandLineOption reportOpt(
            QStringLiteral("report"),
            QObject::tr("Write JSON execution report atomically (0600) to <path> on commit."),
            QStringLiteral("json-path"));
        parser.addOption(planOpt);
        parser.addOption(outputOpt);
        parser.addOption(reportOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }
        const QStringList pos = parser.positionalArguments();
        if (pos.size() != 1) {
            Utils::STDERR << QObject::tr("apply requires exactly one <database> positional argument.") << Qt::endl;
            return 2;
        }
        const QString planPath = parser.value(planOpt);
        if (!parser.isSet(planOpt) || planPath.trimmed().isEmpty()) {
            Utils::STDERR << QObject::tr("apply requires --plan <path>.") << Qt::endl;
            return 2;
        }
        const QString outputDbPath = parser.value(outputOpt);
        if (!parser.isSet(outputOpt) || outputDbPath.trimmed().isEmpty()) {
            Utils::STDERR << QObject::tr("apply requires -o/--output <new-kdbx-path>.") << Qt::endl;
            return 2;
        }

        Migration::UnlockOptions auth;
        QString err;
        if (!extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        const auto res = Migration::applyMigration(pos.at(0), planPath, outputDbPath, auth);
        const QString reportPath = (res.exitCode == 0) ? parser.value(reportOpt) : QString();
        return emitResult(res, reportPath);
    }

    int runValidate(const QStringList& subArgs)
    {
        QCommandLineParser parser;
        parser.setApplicationDescription(
            QObject::tr("Programmatically compare source database, target database, and migration plan."));
        parser.addPositionalArgument(QStringLiteral("source-database"),
                                     QObject::tr("Path to source KDBX (or pass --source and --target)."),
                                     QStringLiteral("[source-database]"));
        parser.addPositionalArgument(QStringLiteral("target-database"),
                                     QObject::tr("Path to target KDBX (or pass --source and --target)."),
                                     QStringLiteral("[target-database]"));
        addCommonAuthOptions(parser);
        const QCommandLineOption sourceOpt(
            QStringLiteral("source"), QObject::tr("Path to source KDBX database."), QStringLiteral("path"));
        const QCommandLineOption targetOpt(
            QStringLiteral("target"), QObject::tr("Path to target KDBX database."), QStringLiteral("path"));
        const QCommandLineOption planOpt(QStringLiteral("plan"),
                                         QObject::tr("Path to JSON migration plan file (required)."),
                                         QStringLiteral("path"));
        const QCommandLineOption outputOpt({QStringLiteral("o"), QStringLiteral("output")},
                                           QObject::tr("Write JSON validation report atomically (0600) to <path>."),
                                           QStringLiteral("path"));
        parser.addOption(sourceOpt);
        parser.addOption(targetOpt);
        parser.addOption(planOpt);
        parser.addOption(outputOpt);
        parser.addHelpOption();

        if (!parser.parse(subArgs)) {
            Utils::STDERR << parser.errorText() << Qt::endl;
            return 2;
        }
        if (parser.isSet(QStringLiteral("help"))) {
            Utils::STDOUT << parser.helpText() << Qt::flush;
            return 0;
        }

        const QStringList pos = parser.positionalArguments();
        const bool hasSourceOpt = parser.isSet(sourceOpt);
        const bool hasTargetOpt = parser.isSet(targetOpt);
        QString sourcePath;
        QString targetPath;
        if (hasSourceOpt || hasTargetOpt) {
            if (!hasSourceOpt || !hasTargetOpt || !pos.isEmpty()) {
                Utils::STDERR << QObject::tr(
                    "validate accepts either --source <src> --target <dst> "
                    "or two positional <source-database> <target-database> arguments, not mixed.")
                              << Qt::endl;
                return 2;
            }
            sourcePath = parser.value(sourceOpt);
            targetPath = parser.value(targetOpt);
        } else if (pos.size() == 2) {
            sourcePath = pos.at(0);
            targetPath = pos.at(1);
        } else {
            Utils::STDERR << QObject::tr("validate requires --source <src> --target <dst> "
                                         "or two positional <source-database> <target-database> arguments.")
                          << Qt::endl;
            return 2;
        }
        if (sourcePath.trimmed().isEmpty() || targetPath.trimmed().isEmpty()) {
            Utils::STDERR << QObject::tr("validate source and target database paths must be non-empty.") << Qt::endl;
            return 2;
        }

        const QString planPath = parser.value(planOpt);
        if (!parser.isSet(planOpt) || planPath.trimmed().isEmpty()) {
            Utils::STDERR << QObject::tr("validate requires --plan <path>.") << Qt::endl;
            return 2;
        }

        Migration::UnlockOptions auth;
        QString err;
        if (!extractAuthOptions(parser, auth, &err)) {
            Utils::STDERR << err << Qt::endl;
            return 2;
        }

        const auto res = Migration::validateMigration(sourcePath, targetPath, planPath, auth);
        return emitResult(res, parser.value(outputOpt));
    }
} // namespace

int main(int argc, char** argv)
{
    if (containsCliPasswordOption(argc, argv)) {
        Utils::setDefaultTextStreams();
        Utils::STDERR << QObject::tr("Error: master passwords must never be passed on the command line. "
                                     "Use the interactive prompt or --password-stdin instead.")
                      << Qt::endl;
        return 2;
    }

    if (!Crypto::init()) {
        qWarning("Fatal error while testing cryptographic functions: %s", qPrintable(Crypto::errorString()));
        return EXIT_FAILURE;
    }

    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("keepassxc-migrate"));
    QCoreApplication::setApplicationVersion(KEEPASSXC_VERSION);
    QObject::connect(&app, &QCoreApplication::destroyed, &app, [] { Utils::resetTextStreams(); });

#ifdef QT_NO_DEBUG
    Bootstrap::disableCoreDumps();
#endif
    Bootstrap::setupSearchPaths();
    Utils::setDefaultTextStreams();

    QStringList arguments;
    arguments.reserve(argc);
    for (int i = 0; i < argc; ++i) {
        arguments << QString::fromLocal8Bit(argv[i]);
    }

    if (arguments.size() < 2) {
        printUsage();
        return 2;
    }

    const QString first = arguments.at(1);
    if (first == QLatin1String("-h") || first == QLatin1String("--help")) {
        printUsage();
        return 0;
    }
    if (first == QLatin1String("-v") || first == QLatin1String("--version")) {
        Utils::STDOUT << QStringLiteral("keepassxc-migrate ") << KEEPASSXC_VERSION << Qt::endl;
        return 0;
    }

    // Preserve argv[0]-style program name for QCommandLineParser in subcommand handlers
    QStringList subArgs = arguments.mid(1);
    subArgs[0] = arguments.at(0) + QLatin1Char(' ') + first;

    if (first == QLatin1String("scan")) {
        return runScan(subArgs);
    }
    if (first == QLatin1String("inspect")) {
        return runInspect(subArgs);
    }
    if (first == QLatin1String("templates")) {
        return runTemplates(subArgs);
    }
    if (first == QLatin1String("preview")) {
        return runPreview(subArgs);
    }
    if (first == QLatin1String("apply")) {
        return runApply(subArgs);
    }
    if (first == QLatin1String("validate")) {
        return runValidate(subArgs);
    }

    Utils::STDERR << QObject::tr("Unknown command '%1'.").arg(first) << Qt::endl;
    printUsage();
    return 2;
}
