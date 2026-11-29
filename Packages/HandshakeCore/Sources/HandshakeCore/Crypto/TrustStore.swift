import Foundation
import CryptoKit
import OSLog

/// Thread-safe persistent store for trusted peer devices.
/// Persists records securely via Keychain Services, ensuring trusted device identities
/// survive application restarts without cloud dependence.
public actor TrustStore {

    public enum TrustStoreError: Error, LocalizedError, Equatable {
        case legacyMigrationFailed(UUID)
        case legacyPSKMismatch(UUID)
        case rollbackFailed(UUID)
        case pendingPSKDeletionFailed(UUID)
        case deletionJournalPersistenceFailed
        case storageRetrievalFailed
        case storageCorrupted

        public var errorDescription: String? {
            switch self {
            case .legacyMigrationFailed(let id):
                return "Failed to migrate legacy PSK for trust record \(id.uuidString) into dedicated Keychain storage."
            case .legacyPSKMismatch(let id):
                return "Legacy inline PSK for trust record \(id.uuidString) does not match existing Keychain PSK data."
            case .rollbackFailed(let id):
                return "Persistence failed and Keychain PSK rollback failed for trust record \(id.uuidString)."
            case .pendingPSKDeletionFailed(let id):
                return "Cannot re-pair trust record \(id.uuidString) while its previous PSK deletion is still pending."
            case .deletionJournalPersistenceFailed:
                return "Failed to persist the Keychain PSK deletion journal."
            case .storageRetrievalFailed:
                return "Failed to retrieve trust store metadata from Keychain."
            case .storageCorrupted:
                return "Stored trust store metadata in Keychain is corrupted and cannot be decoded."
            }
        }
    }

    private static let logger = Logger(subsystem: "com.handshake.security", category: "TrustStore")

    private let keychain: any KeychainStoring
    private let storageAccount: String
    private var records: [UUID: TrustRecord] = [:]
    private var failedMigrationRecordIds: Set<UUID> = []
    private var mismatchedLegacyRecordIds: Set<UUID> = []
    private var failedRollbackRecordIds: Set<UUID> = []
    private var pendingPSKDeletionRecordIds: Set<UUID> = []
    private var initialLoadError: TrustStoreError?

    public init(
        keychain: any KeychainStoring = KeychainManager.shared,
        storageAccount: String = "com.handshake.truststore"
    ) {
        self.keychain = keychain
        self.storageAccount = storageAccount
        let loaded = Self.loadFromKeychain(keychain: keychain, account: storageAccount)
        self.records = loaded.records
        self.failedMigrationRecordIds = loaded.failedMigrationRecordIds
        self.mismatchedLegacyRecordIds = loaded.mismatchedLegacyRecordIds
        self.failedRollbackRecordIds = loaded.failedRollbackRecordIds
        self.pendingPSKDeletionRecordIds = loaded.pendingPSKDeletionRecordIds
        self.initialLoadError = loaded.loadError
    }

    // MARK: - Normalization & Persistence Helpers

    private static func normalizedKey(_ publicKeyHex: String) -> String {
        publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private static func quarantineAccount(for storageAccount: String) -> String {
        "\(storageAccount).quarantine"
    }

    private static func deletionJournalAccount(for storageAccount: String) -> String {
        "\(storageAccount).psk_deletion_journal"
    }

    private struct LoadedState {
        var records: [UUID: TrustRecord]
        var failedMigrationRecordIds: Set<UUID>
        var mismatchedLegacyRecordIds: Set<UUID>
        var failedRollbackRecordIds: Set<UUID>
        var pendingPSKDeletionRecordIds: Set<UUID>
        var loadError: TrustStoreError?
    }

    private enum MigrationOutcome {
        case migrated
        case failed
        case mismatched
    }

    private static func attemptLegacyPSKMigration(
        pskData: Data,
        pskAccount: String,
        keychain: any KeychainStoring
    ) -> MigrationOutcome {
        do {
            let existingPSK = try keychain.retrieve(forAccount: pskAccount)
            if existingPSK.count == 32 && existingPSK == pskData {
                return .migrated
            }
            return .mismatched
        } catch KeychainManager.KeychainError.itemNotFound {
            do {
                try keychain.save(data: pskData, forAccount: pskAccount)
                return .migrated
            } catch {
                return .failed
            }
        } catch {
            return .failed
        }
    }

    private static func loadFromKeychain(keychain: any KeychainStoring, account: String) -> LoadedState {
        let quarantinedIds: Set<UUID>
        do {
            let quarantineData = try keychain.retrieve(forAccount: quarantineAccount(for: account))
            do {
                quarantinedIds = Set(try JSONDecoder().decode([UUID].self, from: quarantineData))
            } catch {
                return LoadedState(
                    records: [:],
                    failedMigrationRecordIds: [],
                    mismatchedLegacyRecordIds: [],
                    failedRollbackRecordIds: [],
                    pendingPSKDeletionRecordIds: [],
                    loadError: .storageCorrupted
                )
            }
        } catch KeychainManager.KeychainError.itemNotFound {
            quarantinedIds = []
        } catch {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: [],
                pendingPSKDeletionRecordIds: [],
                loadError: .storageRetrievalFailed
            )
        }

        let pendingDeletionIds: Set<UUID>
        do {
            let journalData = try keychain.retrieve(forAccount: deletionJournalAccount(for: account))
            do {
                pendingDeletionIds = Set(try JSONDecoder().decode([UUID].self, from: journalData))
            } catch {
                return LoadedState(
                    records: [:],
                    failedMigrationRecordIds: [],
                    mismatchedLegacyRecordIds: [],
                    failedRollbackRecordIds: [],
                    pendingPSKDeletionRecordIds: [],
                    loadError: .storageCorrupted
                )
            }
        } catch KeychainManager.KeychainError.itemNotFound {
            pendingDeletionIds = []
        } catch {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: [],
                pendingPSKDeletionRecordIds: [],
                loadError: .storageRetrievalFailed
            )
        }

        let data: Data
        do {
            data = try keychain.retrieve(forAccount: account)
        } catch KeychainManager.KeychainError.itemNotFound {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: quarantinedIds,
                pendingPSKDeletionRecordIds: pendingDeletionIds,
                loadError: nil
            )
        } catch {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: quarantinedIds,
                pendingPSKDeletionRecordIds: pendingDeletionIds,
                loadError: .storageRetrievalFailed
            )
        }

        let decoded: [TrustRecord]
        do {
            decoded = try JSONDecoder().decode([TrustRecord].self, from: data)
        } catch {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: quarantinedIds,
                pendingPSKDeletionRecordIds: pendingDeletionIds,
                loadError: .storageCorrupted
            )
        }

        var dict: [UUID: TrustRecord] = [:]
        var failedIds: Set<UUID> = []
        var mismatchedIds: Set<UUID> = []

        for var record in decoded {
            if let hex = record.preSharedKeyHex, let pskData = Data(hexString: hex), pskData.count == 32 {
                let pskAccount = "\(account).psk.\(record.id.uuidString)"
                switch attemptLegacyPSKMigration(pskData: pskData, pskAccount: pskAccount, keychain: keychain) {
                case .migrated:
                    record.preSharedKeyHex = nil
                case .failed:
                    failedIds.insert(record.id)
                case .mismatched:
                    mismatchedIds.insert(record.id)
                }
            }
            dict[record.id] = record
        }
        return LoadedState(
            records: dict,
            failedMigrationRecordIds: failedIds,
            mismatchedLegacyRecordIds: mismatchedIds,
            failedRollbackRecordIds: quarantinedIds,
            pendingPSKDeletionRecordIds: pendingDeletionIds,
            loadError: nil
        )
    }

    private func ensureStoreLoaded() throws {
        guard let loadError = initialLoadError else { return }
        switch loadError {
        case .storageCorrupted:
            throw TrustStoreError.storageCorrupted
        case .storageRetrievalFailed:
            let reloaded = Self.loadFromKeychain(keychain: keychain, account: storageAccount)
            if let err = reloaded.loadError {
                self.initialLoadError = err
                throw err
            }
            self.records = reloaded.records
            self.failedMigrationRecordIds = reloaded.failedMigrationRecordIds
            self.mismatchedLegacyRecordIds = reloaded.mismatchedLegacyRecordIds
            self.failedRollbackRecordIds = reloaded.failedRollbackRecordIds
            self.pendingPSKDeletionRecordIds = reloaded.pendingPSKDeletionRecordIds
            self.initialLoadError = nil
        default:
            throw loadError
        }
    }

    private func retryPendingLegacyMigrations() throws {
        if let mismatchId = mismatchedLegacyRecordIds.first(where: { records[$0] != nil }) {
            throw TrustStoreError.legacyPSKMismatch(mismatchId)
        }
        for id in Array(failedMigrationRecordIds) {
            guard var record = records[id],
                  let hex = record.preSharedKeyHex,
                  let pskData = Data(hexString: hex),
                  pskData.count == 32 else {
                failedMigrationRecordIds.remove(id)
                continue
            }
            switch Self.attemptLegacyPSKMigration(
                pskData: pskData,
                pskAccount: pskAccount(forPeerId: id),
                keychain: keychain
            ) {
            case .migrated:
                record.preSharedKeyHex = nil
                records[id] = record
                failedMigrationRecordIds.remove(id)
            case .mismatched:
                failedMigrationRecordIds.remove(id)
                mismatchedLegacyRecordIds.insert(id)
                throw TrustStoreError.legacyPSKMismatch(id)
            case .failed:
                throw TrustStoreError.legacyMigrationFailed(id)
            }
        }
    }

    private func persistQuarantineIds() {
        let account = Self.quarantineAccount(for: storageAccount)
        if failedRollbackRecordIds.isEmpty {
            do {
                try keychain.delete(account: account)
            } catch {
                Self.logger.error("Failed to clear TrustStore quarantine state: \(error.localizedDescription, privacy: .public)")
            }
            return
        }
        do {
            let sorted = Array(failedRollbackRecordIds).sorted { $0.uuidString < $1.uuidString }
            let data = try JSONEncoder().encode(sorted)
            try keychain.save(data: data, forAccount: account)
        } catch {
            Self.logger.error("Failed to persist TrustStore quarantine state: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func persistDeletionJournal() throws {
        let account = Self.deletionJournalAccount(for: storageAccount)
        if pendingPSKDeletionRecordIds.isEmpty {
            try keychain.delete(account: account)
            return
        }
        let sorted = Array(pendingPSKDeletionRecordIds).sorted { $0.uuidString < $1.uuidString }
        let data = try JSONEncoder().encode(sorted)
        try keychain.save(data: data, forAccount: account)
    }

    private func performPSKDeletion(forPeerId id: UUID) -> (deleted: Bool, journalPersisted: Bool) {
        do {
            try keychain.delete(account: pskAccount(forPeerId: id))
            if pendingPSKDeletionRecordIds.contains(id) {
                pendingPSKDeletionRecordIds.remove(id)
                do {
                    try persistDeletionJournal()
                } catch {
                    pendingPSKDeletionRecordIds.insert(id)
                    Self.logger.error("Failed to clear peer \(id.uuidString, privacy: .public) from PSK deletion journal: \(error.localizedDescription, privacy: .public)")
                    return (true, false)
                }
            }
            return (true, true)
        } catch {
            pendingPSKDeletionRecordIds.insert(id)
            Self.logger.error("Failed to delete PSK Keychain item for peer \(id.uuidString, privacy: .public): \(error.localizedDescription, privacy: .public)")
            do {
                try persistDeletionJournal()
                return (false, true)
            } catch {
                Self.logger.error("Failed to persist PSK deletion journal for peer \(id.uuidString, privacy: .public): \(error.localizedDescription, privacy: .public)")
                return (false, false)
            }
        }
    }

    private func deletePreSharedKeysOrThrowOnJournalFailure(forPeerIds ids: [UUID]) throws {
        var journalFailure = false
        for id in ids {
            let outcome = performPSKDeletion(forPeerId: id)
            if !outcome.journalPersisted {
                journalFailure = true
            }
        }
        if journalFailure {
            throw TrustStoreError.deletionJournalPersistenceFailed
        }
    }

    private func resolvePendingDeletionBeforeRePairing(forPeerId id: UUID) throws {
        guard pendingPSKDeletionRecordIds.contains(id) else { return }
        do {
            try keychain.delete(account: pskAccount(forPeerId: id))
        } catch {
            Self.logger.error("Blocked re-pairing for peer \(id.uuidString, privacy: .public) because pending PSK deletion failed: \(error.localizedDescription, privacy: .public)")
            throw TrustStoreError.pendingPSKDeletionFailed(id)
        }
        pendingPSKDeletionRecordIds.remove(id)
        do {
            try persistDeletionJournal()
        } catch {
            pendingPSKDeletionRecordIds.insert(id)
            Self.logger.error("Failed to update PSK deletion journal before re-pairing peer \(id.uuidString, privacy: .public): \(error.localizedDescription, privacy: .public)")
            throw TrustStoreError.deletionJournalPersistenceFailed
        }
    }

    private func retryPendingPSKDeletions() throws {
        var journalFailure = false
        for id in Array(pendingPSKDeletionRecordIds) {
            if let existing = records[id], !existing.isRevoked {
                // Active records must never have their PSK deleted by a stale retry
                continue
            }
            let outcome = performPSKDeletion(forPeerId: id)
            if !outcome.journalPersisted {
                journalFailure = true
            }
        }
        if journalFailure {
            throw TrustStoreError.deletionJournalPersistenceFailed
        }
    }

    private func saveToKeychain() throws {
        try ensureStoreLoaded()
        try retryPendingLegacyMigrations()
        let array = records.values.sorted {
            if $0.pairedAt != $1.pairedAt { return $0.pairedAt < $1.pairedAt }
            return $0.id.uuidString < $1.id.uuidString
        }
        let data = try JSONEncoder().encode(array)
        try keychain.save(data: data, forAccount: storageAccount)
        try retryPendingPSKDeletions()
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
    /// Returns nil if the TrustRecord does not exist, is revoked, or has a mismatched/inconsistent PSK.
    public func retrievePreSharedKey(forPeerId id: UUID) -> SymmetricKey? {
        guard let record = records[id], !record.isRevoked else {
            return nil
        }
        guard !mismatchedLegacyRecordIds.contains(id),
              !failedRollbackRecordIds.contains(id),
              !pendingPSKDeletionRecordIds.contains(id) else {
            return nil
        }
        let targetKey = Self.normalizedKey(record.peer.publicKeyHex)
        if records.values.contains(where: { Self.normalizedKey($0.peer.publicKeyHex) == targetKey && $0.isRevoked }) {
            return nil
        }
        do {
            let keyData = try keychain.retrieve(forAccount: pskAccount(forPeerId: id))
            return keyData.count == 32 ? SymmetricKey(data: keyData) : nil
        } catch KeychainManager.KeychainError.itemNotFound {
            // Legacy fallback only when PSK item is confirmed missing and no mismatch exists
            if let hex = record.preSharedKeyHex, let data = Data(hexString: hex), data.count == 32 {
                return SymmetricKey(data: data)
            }
            return nil
        } catch {
            // Fail closed on unexpected Keychain retrieval errors
            return nil
        }
    }

    /// Retrieves the pairwise master secret for a given peer public key.
    public func retrievePreSharedKey(forPublicKeyHex publicKeyHex: String) -> SymmetricKey? {
        guard let record = getRecord(publicKeyHex: publicKeyHex), !record.isRevoked else { return nil }
        return retrievePreSharedKey(forPeerId: record.id)
    }

    /// Returns peer IDs whose Keychain PSK deletion previously failed and is pending retry.
    public func pendingPSKDeletionIds() -> Set<UUID> {
        pendingPSKDeletionRecordIds
    }

    /// Securely deletes the pairwise master secret from Keychain upon revocation or removal.
    /// Returns true only when both Keychain deletion and deletion-journal cleanup are confirmed.
    @discardableResult
    public func deletePreSharedKey(forPeerId id: UUID) -> Bool {
        let outcome = performPSKDeletion(forPeerId: id)
        return outcome.deleted && outcome.journalPersisted
    }

    // MARK: - Query & Mutation

    /// Stores a new trusted device record or updates an existing one,
    /// deduplicating any prior records sharing the same normalized public key.
    public func addOrUpdate(_ record: TrustRecord) throws {
        try ensureStoreLoaded()
        try resolvePendingDeletionBeforeRePairing(forPeerId: record.id)
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let previousPendingDeletionIds = pendingPSKDeletionRecordIds
        let targetKey = Self.normalizedKey(record.peer.publicKeyHex)

        var sanitized = record
        sanitized.preSharedKeyHex = nil

        let newPSKData: Data?
        if let pskHex = record.preSharedKeyHex, let pskData = Data(hexString: pskHex), pskData.count == 32 {
            newPSKData = pskData
        } else {
            newPSKData = nil
        }

        let priorPSKData: Data?
        if newPSKData != nil {
            do {
                priorPSKData = try keychain.retrieve(forAccount: pskAccount(forPeerId: record.id))
            } catch KeychainManager.KeychainError.itemNotFound {
                priorPSKData = nil
            } catch {
                throw error
            }
        } else {
            priorPSKData = nil
        }

        if let pskData = newPSKData {
            try savePreSharedKey(SymmetricKey(data: pskData), forPeerId: record.id)
        }

        let supersededIds = records.values
            .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey && $0.id != sanitized.id }
            .map { $0.id }

        for oldId in supersededIds {
            records.removeValue(forKey: oldId)
            failedMigrationRecordIds.remove(oldId)
            mismatchedLegacyRecordIds.remove(oldId)
            failedRollbackRecordIds.remove(oldId)
        }
        failedMigrationRecordIds.remove(sanitized.id)
        mismatchedLegacyRecordIds.remove(sanitized.id)
        failedRollbackRecordIds.remove(sanitized.id)
        pendingPSKDeletionRecordIds.remove(sanitized.id)
        records[sanitized.id] = sanitized

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            pendingPSKDeletionRecordIds = previousPendingDeletionIds
            if newPSKData != nil {
                do {
                    if let prior = priorPSKData {
                        try keychain.save(data: prior, forAccount: pskAccount(forPeerId: record.id))
                    } else {
                        try keychain.delete(account: pskAccount(forPeerId: record.id))
                    }
                } catch {
                    failedRollbackRecordIds.insert(record.id)
                    persistQuarantineIds()
                    throw TrustStoreError.rollbackFailed(record.id)
                }
            }
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }

        try deletePreSharedKeysOrThrowOnJournalFailure(forPeerIds: supersededIds)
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
        try ensureStoreLoaded()
        guard let target = records[id] else { return }
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let targetKey = Self.normalizedKey(target.peer.publicKeyHex)

        let matchingIds = records.values
            .filter { Self.normalizedKey($0.peer.publicKeyHex) == targetKey }
            .map { $0.id }

        for matchId in matchingIds {
            if var rec = records[matchId] {
                rec.revoke()
                rec.preSharedKeyHex = nil
                records[matchId] = rec
            }
            failedMigrationRecordIds.remove(matchId)
            mismatchedLegacyRecordIds.remove(matchId)
            failedRollbackRecordIds.remove(matchId)
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }

        try deletePreSharedKeysOrThrowOnJournalFailure(forPeerIds: matchingIds)
    }

    /// Completely removes a device record (and any duplicate records for its key) from the trust store.
    public func remove(id: UUID) throws {
        try ensureStoreLoaded()
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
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
            failedMigrationRecordIds.remove(matchId)
            mismatchedLegacyRecordIds.remove(matchId)
            failedRollbackRecordIds.remove(matchId)
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }

        try deletePreSharedKeysOrThrowOnJournalFailure(forPeerIds: matchingIds)
    }

    /// Updates the last seen timestamp of an active peer connection.
    public func updateLastSeen(id: UUID, date: Date = Date()) throws {
        try ensureStoreLoaded()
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
        try ensureStoreLoaded()
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let allIds = Array(Set(records.keys).union(pendingPSKDeletionRecordIds))
        records.removeAll()
        failedMigrationRecordIds.removeAll()
        mismatchedLegacyRecordIds.removeAll()
        failedRollbackRecordIds.removeAll()
        do {
            try keychain.delete(account: storageAccount)
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            throw error
        }
        persistQuarantineIds()
        try deletePreSharedKeysOrThrowOnJournalFailure(forPeerIds: allIds)
    }
}
