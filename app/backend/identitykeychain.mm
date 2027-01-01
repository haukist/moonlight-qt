#include <QByteArray>
#include <QDebug>
#include <QString>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

namespace IdentityKeychain {

static NSDictionary* baseQuery(const QString& account)
{
    return @{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : @"Moonlight Client Identity",
        (__bridge id)kSecAttrAccount : account.toNSString()
    };
}

QByteArray readPrivateKey(const QString& account)
{
    @autoreleasepool {
        NSMutableDictionary* query =
            [NSMutableDictionary dictionaryWithDictionary:baseQuery(account)];
        query[(__bridge id)kSecReturnData] = @YES;
        query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef result = nullptr;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status != errSecSuccess || result == nullptr) {
            if (result != nullptr) {
                CFRelease(result);
            }
            return {};
        }
        QByteArray value = QByteArray::fromCFData(static_cast<CFDataRef>(result));
        CFRelease(result);
        return value;
    }
}

bool writePrivateKey(const QString& account, const QByteArray& value)
{
    @autoreleasepool {
        NSDictionary* query = baseQuery(account);
        NSData* data = [NSData dataWithBytes:value.constData()
                                      length:static_cast<NSUInteger>(value.size())];
        NSDictionary* update = @{
            (__bridge id)kSecValueData : data,
            (__bridge id)
            kSecAttrAccessible : (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        };
        OSStatus status =
            SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)update);
        if (status == errSecItemNotFound) {
            NSMutableDictionary* entry = [NSMutableDictionary dictionaryWithDictionary:query];
            [entry addEntriesFromDictionary:update];
            status = SecItemAdd((__bridge CFDictionaryRef)entry, nullptr);
        }
        if (status != errSecSuccess) {
            qWarning() << "Failed to save client private key to macOS Keychain:" << status;
        }
        return status == errSecSuccess;
    }
}

bool removePrivateKey(const QString& account)
{
    @autoreleasepool {
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)baseQuery(account));
        if (status != errSecSuccess && status != errSecItemNotFound) {
            qWarning() << "Failed to remove client private key from macOS Keychain:" << status;
        }
        return status == errSecSuccess || status == errSecItemNotFound;
    }
}

} // namespace IdentityKeychain
