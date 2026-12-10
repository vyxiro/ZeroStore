import Foundation
import Security

/// Bridges Rust's `KeychainStore` UniFFI callback interface to Apple's `Security.framework`
/// Keychain (`kSecClassGenericPassword`, accessible after first unlock for `BGAppRefreshTask`
/// and Shortcuts `AppIntents` silent refreshes).
final class KeychainBridge: KeychainStore, @unchecked Sendable {
    private let service = "dev.zerostore.keychain"

    func getBytes(key: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw ZeroStoreError.Keychain(message: "SecItemCopyMatching failed with OSStatus \(status)")
        }
        return item as? Data
    }

    func setBytes(key: String, value: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]

        let attributes: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }

        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = value
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw ZeroStoreError.Keychain(message: "SecItemAdd failed with OSStatus \(addStatus)")
            }
            return
        }

        throw ZeroStoreError.Keychain(message: "SecItemUpdate failed with OSStatus \(updateStatus)")
    }

    func deleteKey(key: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ZeroStoreError.Keychain(message: "SecItemDelete failed with OSStatus \(status)")
        }
    }
}
