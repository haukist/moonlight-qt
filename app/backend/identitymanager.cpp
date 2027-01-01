#include "identitymanager.h"
#include "utils.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>

#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/rand.h>

#if defined(Q_OS_WIN) && !defined(Q_OS_WINRT)
#include <windows.h>
#include <wincrypt.h>
#elif defined(Q_OS_UNIX)
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define SER_UNIQUEID "uniqueid"
#define SER_CERT "certificate"
#define SER_KEY "key"
#define SER_KEY_STORAGE "key_storage"
#define SER_KEY_DPAPI "key_dpapi"
#define SER_KEY_KEYCHAIN_ACCOUNT "key_keychain_account"

#ifdef Q_OS_MACOS
namespace IdentityKeychain {
QByteArray readPrivateKey(const QString& account);
bool writePrivateKey(const QString& account, const QByteArray& value);
bool removePrivateKey(const QString& account);
}
#endif

namespace {

void cleanseByteArray(QByteArray& bytes)
{
    if (!bytes.isEmpty()) {
        OPENSSL_cleanse(bytes.data(), static_cast<size_t>(bytes.size()));
        bytes.clear();
    }
}

#if defined(Q_OS_WIN) && !defined(Q_OS_WINRT)

QByteArray dpapiEntropy(const QByteArray& pemCert)
{
    return QCryptographicHash::hash(
        QByteArrayLiteral("MoonlightClientIdentityKeyV1:") + pemCert,
        QCryptographicHash::Sha256);
}

QByteArray dpapiTransform(const QByteArray& pemCert, QByteArray inputBytes, bool encrypt)
{
    if (pemCert.isEmpty() || inputBytes.isEmpty()) {
        return {};
    }

    QByteArray entropyBytes = dpapiEntropy(pemCert);
    DATA_BLOB entropy{
        static_cast<DWORD>(entropyBytes.size()),
        reinterpret_cast<BYTE*>(entropyBytes.data())
    };
    DATA_BLOB input{
        static_cast<DWORD>(inputBytes.size()),
        reinterpret_cast<BYTE*>(inputBytes.data())
    };
    DATA_BLOB output{};

    BOOL ok = encrypt
        ? CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr,
                           CRYPTPROTECT_UI_FORBIDDEN, &output)
        : CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &output);
    cleanseByteArray(inputBytes);
    cleanseByteArray(entropyBytes);

    if (!ok || output.pbData == nullptr) {
        return {};
    }

    QByteArray result(reinterpret_cast<const char*>(output.pbData),
                      static_cast<int>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

bool saveProtectedPrivateKey(QSettings& settings,
                             const QByteArray& pemCert,
                             const QByteArray& privateKey)
{
    QByteArray protectedBlob = dpapiTransform(pemCert, privateKey, true);
    if (protectedBlob.isEmpty()) {
        qCritical() << "Failed to encrypt client private key with DPAPI";
        return false;
    }

    settings.setValue(SER_KEY_DPAPI, protectedBlob);
    settings.setValue(SER_KEY_STORAGE, QStringLiteral("dpapi"));
    settings.remove(SER_KEY);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

QByteArray loadProtectedPrivateKey(const QSettings& settings, const QByteArray& pemCert)
{
    const QString storage = settings.value(SER_KEY_STORAGE).toString();
    if (storage != QStringLiteral("dpapi") && !settings.contains(SER_KEY_DPAPI)) {
        return {};
    }
    const QByteArray protectedBlob = settings.value(SER_KEY_DPAPI).toByteArray();
    if (protectedBlob.isEmpty()) {
        return {};
    }
    return dpapiTransform(pemCert, protectedBlob, false);
}

#elif defined(Q_OS_UNIX)

constexpr qint64 kMaxPrivateKeyFileBytes = 64 * 1024;

QString privateKeyFilePath(const QSettings& settings)
{
    const QString settingsFile = settings.fileName();
#if defined(Q_OS_DARWIN)
    const bool useSiblingFile = !settingsFile.isEmpty() && settings.format() == QSettings::IniFormat;
#else
    const bool useSiblingFile = !settingsFile.isEmpty();
#endif
    if (useSiblingFile) {
        QFileInfo info(settingsFile);
        QString baseName = info.completeBaseName();
        if (baseName.isEmpty()) {
            baseName = QStringLiteral("client-identity");
        }
        return info.dir().filePath(baseName + QStringLiteral(".key"));
    }

    QString configDir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    if (configDir.isEmpty()) {
        configDir = QDir::homePath() + QStringLiteral("/.config/moonlight");
    }
    return QDir(configDir).filePath(QStringLiteral("client-identity.key"));
}

bool savePrivateKeyToFile(const QString& path, const QByteArray& privateKey)
{
    if (path.isEmpty() || privateKey.isEmpty()) {
        return false;
    }

    QFileInfo targetInfo(path);
    if (!QDir().mkpath(targetInfo.dir().absolutePath())) {
        qWarning() << "Failed to create directory for client private key";
        return false;
    }

    const QByteArray encodedTarget = QFile::encodeName(path);
    struct stat st {};
    if (::lstat(encodedTarget.constData(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            qWarning() << "Refusing to overwrite non-regular client private key path:" << path;
            return false;
        }
    }
    else if (errno != ENOENT) {
        qWarning() << "Failed to stat client private key path:" << path;
        return false;
    }

    unsigned char randomSuffix[16];
    if (RAND_bytes(randomSuffix, sizeof(randomSuffix)) != 1) {
        qWarning() << "Failed to generate random temporary filename suffix for private key";
        return false;
    }
    const QString tmpPath = path + QStringLiteral(".tmp.") +
        QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(randomSuffix),
                                       sizeof(randomSuffix)).toHex());
    const QByteArray encodedTmp = QFile::encodeName(tmpPath);

    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = ::open(encodedTmp.constData(), flags, 0600);
    if (fd < 0) {
        qWarning() << "Failed to create temporary client private key file";
        return false;
    }

    bool ok = (::fchmod(fd, 0600) == 0);
    qint64 offset = 0;
    while (ok && offset < privateKey.size()) {
        ssize_t written = ::write(fd,
                                  privateKey.constData() + offset,
                                  static_cast<size_t>(privateKey.size() - offset));
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        offset += static_cast<qint64>(written);
    }

    if (ok && ::fsync(fd) != 0) {
        ok = false;
    }
    if (::close(fd) != 0) {
        ok = false;
    }

    if (ok) {
        struct stat finalSt {};
        if (::lstat(encodedTarget.constData(), &finalSt) == 0 && !S_ISREG(finalSt.st_mode)) {
            qWarning() << "Refusing to replace non-regular client private key path:" << path;
            ok = false;
        }
    }

    if (!ok || ::rename(encodedTmp.constData(), encodedTarget.constData()) != 0) {
        ::unlink(encodedTmp.constData());
        return false;
    }

    return true;
}

QByteArray loadPrivateKeyFromFile(const QString& path)
{
    if (path.isEmpty()) {
        return {};
    }

    const QByteArray encodedPath = QFile::encodeName(path);
    int flags = O_RDONLY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = ::open(encodedPath.constData(), flags);
    if (fd < 0) {
        return {};
    }

    struct stat st {};
    if (::fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() ||
        st.st_size <= 0 ||
        st.st_size > kMaxPrivateKeyFileBytes) {
        ::close(fd);
        return {};
    }

    if ((st.st_mode & 0077) != 0) {
        qWarning() << "Tightening overly permissive permissions on client private key file";
        ::fchmod(fd, 0600);
    }

    QByteArray result;
    result.reserve(static_cast<int>(st.st_size));
    char buf[4096];
    while (result.size() < kMaxPrivateKeyFileBytes) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            cleanseByteArray(result);
            OPENSSL_cleanse(buf, sizeof(buf));
            ::close(fd);
            return {};
        }
        if (n == 0) {
            break;
        }
        if (result.size() + n > kMaxPrivateKeyFileBytes) {
            cleanseByteArray(result);
            OPENSSL_cleanse(buf, sizeof(buf));
            ::close(fd);
            return {};
        }
        result.append(buf, static_cast<int>(n));
    }

    OPENSSL_cleanse(buf, sizeof(buf));
    ::close(fd);
    return result;
}

#ifdef Q_OS_MACOS
QString keychainAccountName()
{
    QString org = QCoreApplication::organizationName();
    QString app = QCoreApplication::applicationName();
    if (org.isEmpty()) {
        org = QStringLiteral("Moonlight");
    }
    if (app.isEmpty()) {
        app = QStringLiteral("Moonlight");
    }
    return org + QStringLiteral("/") + app + QStringLiteral("/client-identity-key");
}
#endif

bool saveProtectedPrivateKey(QSettings& settings,
                             const QByteArray& pemCert,
                             const QByteArray& privateKey)
{
    Q_UNUSED(pemCert);
#ifdef Q_OS_MACOS
    if (settings.format() != QSettings::IniFormat) {
        const QString account = keychainAccountName();
        if (IdentityKeychain::writePrivateKey(account, privateKey)) {
            settings.setValue(SER_KEY_STORAGE, QStringLiteral("keychain"));
            settings.setValue(SER_KEY_KEYCHAIN_ACCOUNT, account);
            settings.remove(SER_KEY);
            settings.sync();
            return settings.status() == QSettings::NoError;
        }
        qWarning() << "Falling back to owner-only key file after macOS Keychain write failure";
    }
#endif

    if (!savePrivateKeyToFile(privateKeyFilePath(settings), privateKey)) {
        return false;
    }

    settings.setValue(SER_KEY_STORAGE, QStringLiteral("file"));
    settings.remove(SER_KEY_KEYCHAIN_ACCOUNT);
    settings.remove(SER_KEY);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

QByteArray loadProtectedPrivateKey(const QSettings& settings, const QByteArray& pemCert)
{
    Q_UNUSED(pemCert);
    const QString storage = settings.value(SER_KEY_STORAGE).toString();
#ifdef Q_OS_MACOS
    if (storage == QStringLiteral("keychain")) {
        QString account = settings.value(SER_KEY_KEYCHAIN_ACCOUNT).toString();
        if (account.isEmpty()) {
            account = keychainAccountName();
        }
        return IdentityKeychain::readPrivateKey(account);
    }
#endif
    if (storage == QStringLiteral("file")) {
        return loadPrivateKeyFromFile(privateKeyFilePath(settings));
    }
    return {};
}

#else

bool saveProtectedPrivateKey(QSettings& settings,
                             const QByteArray& pemCert,
                             const QByteArray& privateKey)
{
    Q_UNUSED(pemCert);
    settings.setValue(SER_KEY, privateKey);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

QByteArray loadProtectedPrivateKey(const QSettings& settings, const QByteArray& pemCert)
{
    Q_UNUSED(pemCert);
    return settings.value(SER_KEY).toByteArray();
}

#endif

} // namespace

IdentityManager* IdentityManager::s_Im = nullptr;

IdentityManager*
IdentityManager::get()
{
    // This will always be called first on the main thread,
    // so it's safe to initialize without locks.
    if (s_Im == nullptr) {
        s_Im = new IdentityManager();
    }

    return s_Im;
}

#ifdef IDENTITY_MANAGER_TEST
void
IdentityManager::resetForTesting()
{
    delete s_Im;
    s_Im = nullptr;
}
#endif

IdentityManager::~IdentityManager()
{
    cleanseByteArray(m_CachedPrivateKey);
}

void IdentityManager::createCredentials(QSettings& settings)
{
    X509* cert = X509_new();
    THROW_BAD_ALLOC_IF_NULL(cert);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY* pk = EVP_RSA_gen(2048);
    THROW_BAD_ALLOC_IF_NULL(pk);
#else
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    THROW_BAD_ALLOC_IF_NULL(ctx);

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);

    // pk must be initialized on input
    EVP_PKEY* pk = NULL;
    EVP_PKEY_keygen(ctx, &pk);

    EVP_PKEY_CTX_free(ctx);
    THROW_BAD_ALLOC_IF_NULL(pk);
#endif

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 0);
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 60 * 60 * 24 * 365 * 20); // 20 yrs
#else
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 60 * 60 * 24 * 365 * 20); // 20 yrs
#endif

    X509_set_pubkey(cert, pk);

    X509_NAME* name = X509_NAME_new();
    THROW_BAD_ALLOC_IF_NULL(name);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<unsigned char *>(const_cast<char*>("NVIDIA GameStream Client")),
                               -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);

    X509_sign(cert, pk, EVP_sha256());

    BIO* biokey = BIO_new(BIO_s_mem());
    THROW_BAD_ALLOC_IF_NULL(biokey);
    PEM_write_bio_PrivateKey(biokey, pk, NULL, NULL, 0, NULL, NULL);

    BIO* biocert = BIO_new(BIO_s_mem());
    THROW_BAD_ALLOC_IF_NULL(biocert);
    PEM_write_bio_X509(biocert, cert);

    BUF_MEM* mem;
    BIO_get_mem_ptr(biokey, &mem);
    cleanseByteArray(m_CachedPrivateKey);
    m_CachedPrivateKey = QByteArray(mem->data, (int)mem->length);
    if (mem->data != nullptr && mem->length > 0) {
        OPENSSL_cleanse(mem->data, mem->length);
    }
    m_CachedSslKey = QSslKey();

    BIO_get_mem_ptr(biocert, &mem);
    m_CachedPemCert = QByteArray(mem->data, (int)mem->length);
    m_CachedSslCert = QSslCertificate();

    X509_free(cert);
    EVP_PKEY_free(pk);
    BIO_free(biokey);
    BIO_free(biocert);

    // Check that the new keypair is valid before persisting it
    if (getSslCertificate().isNull()) {
        qFatal("Newly generated certificate is unreadable");
    }
    if (getSslKey().isNull()) {
        qFatal("Newly generated private key is unreadable");
    }

    settings.setValue(SER_CERT, m_CachedPemCert);
    if (!saveProtectedPrivateKey(settings, m_CachedPemCert, m_CachedPrivateKey)) {
        settings.remove(SER_KEY);
        settings.sync();
        qCritical() << "Failed to persist client private key in protected storage";
        return;
    }

    qInfo() << "Wrote new identity credentials to protected storage";
}

IdentityManager::IdentityManager()
{
    QSettings settings;

    m_CachedPemCert = settings.value(SER_CERT).toByteArray();
    bool loadedFromLegacyPlaintext = false;
    if (!m_CachedPemCert.isEmpty()) {
        m_CachedPrivateKey = loadProtectedPrivateKey(settings, m_CachedPemCert);
    }
    if (m_CachedPrivateKey.isEmpty()) {
        QByteArray legacyKey = settings.value(SER_KEY).toByteArray();
        if (!legacyKey.isEmpty()) {
            m_CachedPrivateKey = std::move(legacyKey);
            loadedFromLegacyPlaintext = true;
        }
    }

    if (m_CachedPemCert.isEmpty() || m_CachedPrivateKey.isEmpty()) {
        qInfo() << "No existing credentials found";
        createCredentials(settings);
    }
    else if (getSslCertificate().isNull()) {
        qWarning() << "Certificate is unreadable";
        createCredentials(settings);
    }
    else if (getSslKey().isNull()) {
        qWarning() << "Private key is unreadable";
        createCredentials(settings);
    }
    else if (loadedFromLegacyPlaintext) {
        if (saveProtectedPrivateKey(settings, m_CachedPemCert, m_CachedPrivateKey)) {
            qInfo() << "Migrated legacy plaintext client private key to protected storage";
        }
        else {
            qWarning() << "Failed to migrate legacy plaintext client private key; retaining existing settings";
        }
    }
    else if (settings.contains(SER_KEY)) {
        settings.remove(SER_KEY);
        settings.sync();
    }

    // We should have valid credentials now. If not, we're screwed
    if (getSslCertificate().isNull()) {
        qFatal("Certificate is unreadable");
    }
    if (getSslKey().isNull()) {
        qFatal("Private key is unreadable");
    }

    // Load the unique ID from settings
    m_CachedUniqueId = settings.value(SER_UNIQUEID).toString();
    if (!m_CachedUniqueId.isEmpty()) {
        qInfo() << "Loaded unique ID from settings:" << m_CachedUniqueId;
    }
    else {
        // Generate a new unique ID in base 16
        uint64_t uid;
        RAND_bytes(reinterpret_cast<unsigned char*>(&uid), sizeof(uid));
        m_CachedUniqueId = QString::number(uid, 16);

        qInfo() << "Generated new unique ID:" << m_CachedUniqueId;

        settings.setValue(SER_UNIQUEID, m_CachedUniqueId);
    }
}

QSslCertificate
IdentityManager::getSslCertificate()
{
    if (m_CachedSslCert.isNull()) {
        m_CachedSslCert = QSslCertificate(m_CachedPemCert);
    }
    return m_CachedSslCert;
}

QSslKey
IdentityManager::getSslKey()
{
    if (m_CachedSslKey.isNull()) {
        // This seemingly useless const_cast is required for old OpenSSL headers
        // where BIO_new_mem_buf's parameter is not declared const like those on
        // the Steam Link hardware.
        BIO* bio = BIO_new_mem_buf(const_cast<char*>(m_CachedPrivateKey.constData()),
                                   m_CachedPrivateKey.size());
        THROW_BAD_ALLOC_IF_NULL(bio);

        EVP_PKEY* pk = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pk == nullptr) {
            return m_CachedSslKey;
        }

        bio = BIO_new(BIO_s_mem());
        THROW_BAD_ALLOC_IF_NULL(bio);

        // We must write out our PEM in the old PKCS1 format for SecureTransport
        // on macOS/iOS to be able to read it.
#ifdef Q_OS_DARWIN
        PEM_write_bio_PrivateKey_traditional(bio, pk, nullptr, nullptr, 0, nullptr, 0);
#else
        PEM_write_bio_PrivateKey(bio, pk, nullptr, nullptr, 0, nullptr, 0);
#endif

        BUF_MEM* mem;
        BIO_get_mem_ptr(bio, &mem);
        QByteArray keyPem(mem->data, (int)mem->length);
        if (mem->data != nullptr && mem->length > 0) {
            OPENSSL_cleanse(mem->data, mem->length);
        }
        m_CachedSslKey = QSslKey(keyPem,
                                 getSslCertificate().publicKey().algorithm());
        cleanseByteArray(keyPem);

        BIO_free(bio);
        EVP_PKEY_free(pk);
    }
    return m_CachedSslKey;
}

QSslConfiguration
IdentityManager::getSslConfig()
{
    QSslConfiguration sslConfig(QSslConfiguration::defaultConfiguration());
    sslConfig.setLocalCertificate(getSslCertificate());
    sslConfig.setPrivateKey(getSslKey());
    return sslConfig;
}

QString
IdentityManager::getUniqueId()
{
    return m_CachedUniqueId;
}

QByteArray
IdentityManager::getCertificate()
{
    return m_CachedPemCert;
}

QByteArray
IdentityManager::getPrivateKey()
{
    return m_CachedPrivateKey;
}
