import Foundation
import Security

/// Abstraction over Keychain storage to enable deterministic in-memory unit testing.
public protocol KeychainStoring: Sendable {
    func save(data: Data, forAccount account: String) throws
    func retrieve(forAccount account: String) throws -> Data
    func delete(account: String) throws
    func contains(account: String) -> Bool
}

/// Secure, native Apple Keychain storage engine.
/// Configured with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// to guarantee keys and tokens never leave the physical device via iCloud backups.
public final class KeychainManager: KeychainStoring, Sendable {

    public static let shared = KeychainManager()

    public enum KeychainError: Error, LocalizedError, Equatable {
        case itemNotFound
        case duplicateItem
        case unexpectedStatus(OSStatus)
        case invalidData

        public var errorDescription: String? {
            switch self {
            case .itemNotFound:
                return "The requested item was not found in the Keychain."
            case .duplicateItem:
                return "An item with this key already exists in the Keychain."
            case .unexpectedStatus(let status):
                return "Keychain operation failed with OSStatus \(status)."
            case .invalidData:
                return "The data stored in the Keychain could not be parsed."
            }
        }
    }

    private let service: String

    public init(service: String = "com.handshake.security") {
        self.service = service
    }

    // MARK: - Generic Password / Data Storage

    /// Saves or updates raw data in the Keychain under the specified account key.
    /// Attempts SecItemUpdate first and only calls SecItemAdd when the item does not exist,
    /// avoiding destructive delete-then-add data loss on failure.
    public func save(data: Data, forAccount account: String) throws {
        let searchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributesToUpdate: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(searchQuery as CFDictionary, attributesToUpdate as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(updateStatus)
        }

        var addQuery = searchQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeychainError.unexpectedStatus(addStatus)
        }
    }

    /// Retrieves raw data from the Keychain for the specified account key.
    public func retrieve(forAccount account: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw KeychainError.invalidData
            }
            return data
        case errSecItemNotFound:
            throw KeychainError.itemNotFound
        default:
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// Deletes the item for the specified account key from the Keychain.
    public func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// Checks whether an item exists for the specified account key.
    public func contains(account: String) -> Bool {
        do {
            _ = try retrieve(forAccount: account)
            return true
        } catch {
            return false
        }
    }
}
