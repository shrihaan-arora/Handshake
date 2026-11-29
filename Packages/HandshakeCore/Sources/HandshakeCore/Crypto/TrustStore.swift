import Foundation
import CryptoKit

/// Thread-safe persistent store for trusted peer devices.
/// Persists records securely via Keychain Services, ensuring trusted device identities
/// survive application restarts without cloud dependence.
public actor TrustStore {

    private let keychain: any KeychainStoring
    private let storageAccount: String
    private var records: [UUID: TrustRecord] = [:]

    public init(
        keychain: any KeychainStoring = KeychainManager.shared,
        storageAccount: String = "com.handshake.truststore"
    ) {
        self.keychain = keychain
        self.storageAccount = storageAccount
        self.records = Self.loadFromKeychain(keychain: keychain, account: storageAccount)
    }

    // MARK: - Normalization & Persistence Helpers

    private static func normalizedKey(_ publicKeyHex: String) -> String {
        publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private static func loadFromKeychain(keychain: any KeychainStoring, account: String) -> [UUID: TrustRecord] {
        guard let data = try? keychain.retrieve(forAccount: account),
              let decoded = try? JSONDecoder().decode([TrustRecord].self, from: data) else {
            return [:]
        }
        var dict: [UUID: TrustRecord] = [:]
        for var record in decoded {
            // Ensure in-memory records never retain legacy inline PSK after migration.
            if let hex = record.preSharedKeyHex, let pskData = Data(hexString: hex), pskData.count == 32 {
                let pskAccount = "\(account).psk.\(record.id.uuidString)"
                if !keychain.contains(account: pskAccount) {
                    try? keychain.save(data: pskData, forAccount: pskAccount)
                }
                record.preSharedKeyHex = nil
            }
            dict[record.id] = record
        }
        return dict
    }

    private func saveToKeychain() throws {
        let array = records.values.sorted {
            if $0.pairedAt != $1.pairedAt { return $0.pairedAt < $1.pairedAt }
            return $0.id.uuidString < $1.id.uuidString
        }
        let data = try JSONEncoder().encode(array)
        try keychain.save(data: data, forAccount: storageAccount)
    }

    // MARK: - Key Management (Keychain-Isolated Master Secrets)

    private func pskAccount(forPeerId id: UUID) -> String {
        "\(storageAccount).psk.\(id.uuidString)"
    }

    /// Stores the pairwise master secret in dedicated Keychain storage.
    public func savePreSharedKey(_ psk: SymmetricKey, forPeerId id: UUID) throws {
        let keyData = psk.withUnsafeBytes { Data($0) }
        try keychain.save(data: keyData, forAccount: pskAccount(forPeerId: id))
    }

    /// Retrieves the pairwise master secret from Keychain storage.
    public func retrievePreSharedKey(forPeerId id: UUID) -> SymmetricKey? {
        if let record = records[id], record.isRevoked {
            return nil
        }
        if let keyData = try? keychain.retrieve(forAccount: pskAccount(forPeerId: id)), keyData.count == 32 {
            return SymmetricKey(data: keyData)
        }
        // Legacy fallback if migrated record had it
        if let record = records[id], let hex = record.preSharedKeyHex, let data = Data(hexString: hex), data.count == 32 {
            return SymmetricKey(data: data)
        }
        return nil
    }

    /// Retrieves the pairwise master secret for a given peer public key.
    public func retrievePreSharedKey(forPublicKeyHex publicKeyHex: String) -> SymmetricKey? {
        guard let record = getRecord(publicKeyHex: publicKeyHex), !record.isRevoked else { return nil }
        return retrievePreSharedKey(forPeerId: record.id)
    }

    /// Securely deletes the pairwise master secret from Keychain upon revocation or removal.
    public func deletePreSharedKey(forPeerId id: UUID) {
        try? keychain.delete(account: pskAccount(forPeerId: id))
    }

    // MARK: - Query & Mutation

    /// Stores a new trusted device record or updates an existing one,
    /// deduplicating any prior records sharing the same normalized public key.
    public func addOrUpdate(_ record: TrustRecord) throws {
        let previousRecords = records
        let targetKey = Self.normalizedKey(record.peer.publicKeyHex)

        var sanitized = record
        sanitized.preSharedKeyHex = nil

        if let pskHex = record.preSharedKeyHex, let pskData = Data(hexString: pskHex), pskData.count == 32 {
            try savePreSharedKey(SymmetricKey(data: pskData), forPeerId: record.id)
        }

        let supersededIds = records.values
            .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey && $0.id != sanitized.id }
            .map { $0.id }

        for oldId in supersededIds {
            records.removeValue(forKey: oldId)
        }
        records[sanitized.id] = sanitized

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            throw error
        }

        for oldId in supersededIds {
            deletePreSharedKey(forPeerId: oldId)
        }
    }

    /// Retrieves a trust record by the peer's record ID.
    public func getRecord(id: UUID) -> TrustRecord? {
        records[id]
    }

    /// Deterministically retrieves the authoritative trust record for a normalized public key.
    /// Fails closed: if any record for this public key is revoked, returns a revoked record.
    public func getRecord(publicKeyHex: String) -> TrustRecord? {
        let targetKey = Self.normalizedKey(publicKeyHex)
        let matching = records.values
            .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey }
            .sorted {
                if $0.pairedAt != $1.pairedAt { return $0.pairedAt < $1.pairedAt }
                return $0.id.uuidString < $1.id.uuidString
            }
        if let revoked = matching.first(where: { $0.isRevoked }) {
            return revoked
        }
        return matching.last
    }

    /// Verifies if a given device public key is trusted and not revoked.
    /// Fails closed if any record matching the normalized public key is revoked.
    public func isDeviceTrusted(publicKeyHex: String) -> Bool {
        let targetKey = Self.normalizedKey(publicKeyHex)
        let matching = records.values.filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey }
        guard !matching.isEmpty else { return false }
        return matching.allSatisfy { !$0.isRevoked }
    }

    /// Marks the trusted device and all duplicate records sharing its public key as revoked,
    /// preventing future command authorization and deleting all associated PSKs.
    public func revoke(id: UUID) throws {
        guard let target = records[id] else { return }
        let previousRecords = records
        let targetKey = Self.normalizedKey(target.peer.publicKeyHex)

        let matchingIds = records.values
            .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey }
            .map { $0.id }

        for matchId in matchingIds {
            if var rec = records[matchId] {
                rec.revoke()
                records[matchId] = rec
            }
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            throw error
        }

        for matchId in matchingIds {
            deletePreSharedKey(forPeerId: matchId)
        }
    }

    /// Completely removes a device record (and any duplicate records for its key) from the trust store.
    public func remove(id: UUID) throws {
        let previousRecords = records
        let matchingIds: [UUID]
        if let target = records[id] {
            let targetKey = Self.normalizedKey(target.peer.publicKeyHex)
            matchingIds = records.values
                .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey }
                .map { $0.id }
        } else {
            matchingIds = [id]
        }

        for matchId in matchingIds {
            records.removeValue(forKey: matchId)
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            throw error
        }

        for matchId in matchingIds {
            deletePreSharedKey(forPeerId: matchId)
        }
    }

    /// Updates the last seen timestamp of an active peer connection.
    public func updateLastSeen(id: UUID, date: Date = Date()) throws {
        guard var record = records[id] else { return }
        let previousRecords = records
        record.lastSeenAt = date
        records[id] = record
        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            throw error
        }
    }

    /// Returns all registered trust records.
    public func allRecords() -> [TrustRecord] {
        Array(records.values)
    }

    /// Removes all records (e.g. for factory reset or test isolation).
    public func removeAll() throws {
        let previousRecords = records
        let allIds = Array(records.keys)
        records.removeAll()
        do {
            try keychain.delete(account: storageAccount)
        } catch {
            records = previousRecords
            throw error
        }
        for id in allIds {
            deletePreSharedKey(forPeerId: id)
        }
    }
}
