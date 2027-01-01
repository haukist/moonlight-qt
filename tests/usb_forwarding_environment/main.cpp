#include "../../app/backend/usbforwardingenvironment.h"
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    using Env = UsbForwardingEnvironment;
    if (!Env::readinessError(Env::Ready).isEmpty()) return 1;
    for (auto state : {Env::Checking, Env::NotInstalled, Env::ServiceStopped,
                       Env::DriverStopped, Env::CheckFailed}) {
        if (Env::readinessError(state).isEmpty()) return 2;
    }
    if (Env::readinessError(Env::DriverStopped) ==
        Env::readinessError(Env::ServiceStopped)) return 3;
    if (app.arguments().contains(QStringLiteral("--require-ready")) &&
        Env::probeServices() != Env::Ready) return 4;

    QTemporaryDir sandbox;
    if (!sandbox.isValid())
        return 5;
    const QDir root(sandbox.path());
    const QString trustedRoot = root.filePath(QStringLiteral("Program Files"));
    const QString siblingPrefixRoot = root.filePath(QStringLiteral("Program Files Evil"));
    const QString untrustedDir = root.filePath(QStringLiteral("Downloads"));
    if (!QDir().mkpath(QDir(trustedRoot).filePath(QStringLiteral("usbipd-win"))) ||
        !QDir().mkpath(siblingPrefixRoot) || !QDir().mkpath(untrustedDir))
        return 6;

    const auto createFile = [](const QString& path) {
        QFile f(path);
        return f.open(QIODevice::WriteOnly) && f.write("stub") == 4;
    };
    const QString goodExe = QDir(trustedRoot).filePath(QStringLiteral("usbipd-win/usbipd.exe"));
    const QString evilPrefixExe = QDir(siblingPrefixRoot).filePath(QStringLiteral("usbipd.exe"));
    const QString untrustedExe = QDir(untrustedDir).filePath(QStringLiteral("usbipd.exe"));
    if (!createFile(goodExe) || !createFile(evilPrefixExe) || !createFile(untrustedExe))
        return 7;

    const QStringList roots{ trustedRoot };
    if (!Env::isTrustedUsbipdPath(goodExe, roots))
        return 8;
    if (Env::isTrustedUsbipdPath(evilPrefixExe, roots))
        return 9;
    if (Env::isTrustedUsbipdPath(untrustedExe, roots))
        return 10;
    if (Env::isTrustedUsbipdPath(trustedRoot, roots))
        return 11;
#ifdef Q_OS_UNIX
    const QString symlinkExe = QDir(trustedRoot).filePath(QStringLiteral("usbipd-win/link.exe"));
    if (!QFile::link(untrustedExe, symlinkExe))
        return 12;
    if (Env::isTrustedUsbipdPath(symlinkExe, roots))
        return 13;
#endif

    qInfo()
        << "PASS readiness errors, trusted usbipd path checks; optional live SCM readiness probe";
    return 0;
}
