#pragma once

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QString>

namespace BoxArtPath {

inline bool isSafeHostUuid(const QString& uuid)
{
    static const QRegularExpression pattern(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\\z"));
    return pattern.match(uuid).hasMatch();
}

inline QString cacheDirName(const QString& uuid)
{
    if (uuid.isEmpty()) {
        return {};
    }
    return QString::fromLatin1(
        QCryptographicHash::hash(uuid.toUtf8(), QCryptographicHash::Sha256).toHex());
}

inline bool isUnsafeLink(const QFileInfo& info)
{
    return info.isSymLink()
#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
           || info.isJunction()
#endif
        ;
}

inline bool isDirectChildDirectory(const QDir& baseDir, const QString& childPath)
{
    const QFileInfo baseInfo(baseDir.absolutePath());
    const QFileInfo childInfo(childPath);
    if (!baseInfo.exists() || !baseInfo.isDir() || isUnsafeLink(baseInfo)) {
        return false;
    }
    if (!childInfo.exists() || !childInfo.isDir() || isUnsafeLink(childInfo)) {
        return false;
    }

    const QString baseCanonical = baseInfo.canonicalFilePath();
    const QString childCanonical = childInfo.canonicalFilePath();
    if (baseCanonical.isEmpty() || childCanonical.isEmpty() || childCanonical == baseCanonical) {
        return false;
    }

    return QFileInfo(childCanonical).dir().canonicalPath() == baseCanonical;
}

inline QString filePathFor(const QDir& baseDir, const QString& uuid, int appId)
{
    const QString subdir = cacheDirName(uuid);
    if (subdir.isEmpty()) {
        return {};
    }

    QDir dir = baseDir;
    if (!dir.exists() && !dir.mkpath(QStringLiteral("."))) {
        return {};
    }

    const QString subdirPath = dir.filePath(subdir);
    const QFileInfo existing(subdirPath);
    if (existing.exists()) {
        if (!isDirectChildDirectory(dir, subdirPath)) {
            return {};
        }
    } else if (!dir.mkdir(subdir) || !isDirectChildDirectory(dir, subdirPath)) {
        return {};
    }

    return QDir(subdirPath).filePath(QString::number(appId) + QStringLiteral(".png"));
}

inline void removeSafeChildDir(const QDir& baseDir, const QString& childName)
{
    if (!isSafeHostUuid(childName)) {
        return;
    }

    const QString targetPath = baseDir.filePath(childName);
    if (!isDirectChildDirectory(baseDir, targetPath)) {
        return;
    }

    QDir(targetPath).removeRecursively();
}

inline void deleteCacheFor(const QDir& baseDir, const QString& uuid)
{
    if (uuid.isEmpty()) {
        return;
    }

    const QString hashed = cacheDirName(uuid);
    removeSafeChildDir(baseDir, hashed);

    // Clean up legacy <uuid> cache directories only when uuid is a safe single path component.
    if (isSafeHostUuid(uuid) && uuid != hashed) {
        removeSafeChildDir(baseDir, uuid);
    }
}

} // namespace BoxArtPath
