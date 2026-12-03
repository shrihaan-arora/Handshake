import Foundation
import CryptoKit
import OSLog

/// Thread-safe persistent store for trusted peer devices.
/// Persists records securely via Keychain Services, ensuring trusted device identities
/// survive application restarts without cloud dependence.
public actor TrustStore {

    public enum TrustStoreError: Error, LocalizedError, Equatable {
        case revokedRecordCannotBeReactivated
        case legacyMigrationFailed(UUID)
        case legacyPSKMismatch(UUID)
        case rollbackFailed(UUID)
        case pendingPSKDeletionFailed(UUID)
        case deletionJournalPersistenceFailed
        case storageRetrievalFailed
        case storageCorrupted

        public var errorDescription: String? {
            switch self {
            case .revokedRecordCannotBeReactivated:
                return "A revoked trust record cannot be reactivated in place. Complete a new approved pairing to establish a new record."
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
    private var approvedPostRevocationIds: Set<UUID> = []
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
        self.approvedPostRevocationIds = loaded.approvedPostRevocationIds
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

    private static func postRevocationRepairAccount(for storageAccount: String) -> String {
        "\(storageAccount).post_revocation_repairs"
    }

    private struct LoadedState {
        var records: [UUID: TrustRecord]
        var failedMigrationRecordIds: Set<UUID>
        var mismatchedLegacyRecordIds: Set<UUID>
        var failedRollbackRecordIds: Set<UUID>
        var pendingPSKDeletionRecordIds: Set<UUID>
        var approvedPostRevocationIds: Set<UUID>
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

    private static func loadUUIDSet(account: String, keychain: any KeychainStoring) -> Result<Set<UUID>, TrustStoreError> {
        do {
            let data = try keychain.retrieve(forAccount: account)
            do {
                return .success(Set(try JSONDecoder().decode([UUID].self, from: data)))
            } catch {
                return .failure(.storageCorrupted)
            }
        } catch KeychainManager.KeychainError.itemNotFound {
            return .success([])
        } catch {
            return .failure(.storageRetrievalFailed)
        }
    }

    private static func loadFromKeychain(keychain: any KeychainStoring, account: String) -> LoadedState {
        func emptyError(_ err: TrustStoreError) -> LoadedState {
            LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: [],
                pendingPSKDeletionRecordIds: [],
                approvedPostRevocationIds: [],
                loadError: err
            )
        }

        let quarantinedIds: Set<UUID>
        switch loadUUIDSet(account: quarantineAccount(for: account), keychain: keychain) {
        case .success(let ids): quarantinedIds = ids
        case .failure(let err): return emptyError(err)
        }

        let pendingDeletionIds: Set<UUID>
        switch loadUUIDSet(account: deletionJournalAccount(for: account), keychain: keychain) {
        case .success(let ids): pendingDeletionIds = ids
        case .failure(let err): return emptyError(err)
        }

        let repairIds: Set<UUID>
        switch loadUUIDSet(account: postRevocationRepairAccount(for: account), keychain: keychain) {
        case .success(let ids): repairIds = ids
        case .failure(let err): return emptyError(err)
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
                approvedPostRevocationIds: repairIds,
                loadError: nil
            )
        } catch {
            return LoadedState(
                records: [:],
                failedMigrationRecordIds: [],
                mismatchedLegacyRecordIds: [],
                failedRollbackRecordIds: quarantinedIds,
                pendingPSKDeletionRecordIds: pendingDeletionIds,
                approvedPostRevocationIds: repairIds,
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
                approvedPostRevocationIds: repairIds,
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
        let consolidated = consolidateLegacyActiveDuplicates(dict)
        return LoadedState(
            records: consolidated,
            failedMigrationRecordIds: failedIds,
            mismatchedLegacyRecordIds: mismatchedIds,
            failedRollbackRecordIds: quarantinedIds,
            pendingPSKDeletionRecordIds: pendingDeletionIds,
            approvedPostRevocationIds: repairIds,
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
            self.approvedPostRevocationIds = reloaded.approvedPostRevocationIds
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

    private func persistUUIDSet(_ ids: Set<UUID>, account: String, label: String) {
        if ids.isEmpty {
            do {
                try keychain.delete(account: account)
            } catch {
                Self.logger.error("Failed to clear TrustStore \(label, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
            return
        }
        do {
            let sorted = Array(ids).sorted { $0.uuidString < $1.uuidString }
            let data = try JSONEncoder().encode(sorted)
            try keychain.save(data: data, forAccount: account)
        } catch {
            Self.logger.error("Failed to persist TrustStore \(label, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    private func persistQuarantineIds() {
        persistUUIDSet(failedRollbackRecordIds, account: Self.quarantineAccount(for: storageAccount), label: "quarantine state")
    }

    private func persistApprovedPostRevocationIds() {
        persistUUIDSet(approvedPostRevocationIds, account: Self.postRevocationRepairAccount(for: storageAccount), label: "post-revocation repair state")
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

    private func runPostCommitPSKCleanup(deletingPeerIds: [UUID] = []) throws {
        let pendingToRetry = Array(pendingPSKDeletionRecordIds.subtracting(deletingPeerIds))
        var journalFailure = false

        for id in deletingPeerIds {
            if !performPSKDeletion(forPeerId: id).journalPersisted {
                journalFailure = true
            }
        }

        for id in pendingToRetry {
            if let existing = records[id], !existing.isRevoked {
                // Active records must never have their PSK deleted by a stale retry
                continue
            }
            if !performPSKDeletion(forPeerId: id).journalPersisted {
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

    private func saveToKeychain() throws {
        try ensureStoreLoaded()
        try retryPendingLegacyMigrations()
        let array = records.values.sorted {
            if $0.pairedAt != $1.pairedAt { return $0.pairedAt < $1.pairedAt }
            return $0.id.uuidString < $1.id.uuidString
        }
        let data = try JSONEncoder().encode(array)
        try keychain.save(data: data, forAccount: storageAccount)
    }

    private func records(matchingPublicKeyHex publicKeyHex: String) -> [TrustRecord] {
        let normalized = Self.normalizedKey(publicKeyHex)
        return records.values.filter { Self.normalizedKey($0.peer.publicKeyHex) == normalized }
    }

    private static func recordsByNewestFirst(_ candidates: [TrustRecord]) -> [TrustRecord] {
        candidates.sorted {
            if $0.pairedAt != $1.pairedAt { return $0.pairedAt > $1.pairedAt }
            if $0.lastSeenAt != $1.lastSeenAt { return $0.lastSeenAt > $1.lastSeenAt }
            return $0.id.uuidString < $1.id.uuidString
        }
    }

    private static func consolidateLegacyActiveDuplicates(_ source: [UUID: TrustRecord]) -> [UUID: TrustRecord] {
        var consolidated = source
        let fullPublicKeys = Set(source.values.map { normalizedKey($0.peer.publicKeyHex) })

        for publicKey in fullPublicKeys {
            let active = recordsByNewestFirst(
                consolidated.values.filter {
                    normalizedKey($0.peer.publicKeyHex) == publicKey && $0.isActive
                }
            )
            guard let canonical = active.first, active.count > 1 else { continue }

            let timestamp = Date()
            for duplicate in active.dropFirst() {
                var superseded = duplicate
                superseded.markSuperseded(by: canonical.id, at: timestamp)
                consolidated[superseded.id] = superseded
            }
        }
        return consolidated
    }

    // MARK: - Key Management (Keychain-Isolated Master Secrets)

    private func pskAccount(forPeerId id: UUID) -> String {
        "\(storageAccount).psk.\(id.uuidString)"
    }

    /// Stores the pairwise master secret in dedicated Keychain storage.
    /// Enforces initial store loading and resolves any pending PSK deletion before writing.
    public func savePreSharedKey(_ psk: SymmetricKey, forPeerId id: UUID) throws {
        try ensureStoreLoaded()
        try resolvePendingDeletionBeforeRePairing(forPeerId: id)
        let keyData = psk.withUnsafeBytes { Data($0) }
        try keychain.save(data: keyData, forAccount: pskAccount(forPeerId: id))
    }

    /// Retrieves the pairwise master secret from Keychain storage.
    /// Returns nil if the TrustRecord does not exist, is revoked, or has a mismatched/inconsistent PSK.
    public func retrievePreSharedKey(forPeerId id: UUID) -> SymmetricKey? {
        guard let record = records[id], record.isActive else {
            return nil
        }
        guard !mismatchedLegacyRecordIds.contains(id),
              !failedRollbackRecordIds.contains(id),
              !pendingPSKDeletionRecordIds.contains(id) else {
            return nil
        }
        guard let authoritative = authoritativeActiveRecord(forPublicKeyHex: record.peer.publicKeyHex),
              authoritative.id == id,
              Self.normalizedKey(authoritative.peer.publicKeyHex) == Self.normalizedKey(record.peer.publicKeyHex) else {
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
            print("[SecureDiag][TrustStore] PSK itemNotFound in Keychain for peerId=\(id.uuidString.prefix(8))")
            return nil
        } catch {
            // Fail closed on unexpected Keychain retrieval errors
            print("[SecureDiag][TrustStore] PSK Keychain retrieval failed for peerId=\(id.uuidString.prefix(8)): \(error.localizedDescription)")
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
    /// preserving V1's superseded/revoked lifecycle while enforcing fail-closed
    /// deduplication, rollback/quarantine preservation, and Keychain atomicity.
    @discardableResult
    public func addOrUpdate(_ record: TrustRecord) throws -> TrustRecord {
        try ensureStoreLoaded()
        if let existing = records[record.id], existing.isRevoked, !record.isRevoked {
            throw TrustStoreError.revokedRecordCannotBeReactivated
        }

        let targetKey = Self.normalizedKey(record.peer.publicKeyHex)
        let activeMatches = Self.recordsByNewestFirst(
            records(matchingPublicKeyHex: record.peer.publicKeyHex).filter(\.isActive)
        )
        let canonicalId: UUID
        if record.preSharedKeyHex == nil,
           records[record.id] == nil,
           let canonicalActive = activeMatches.first {
            // Preserve V1 canonical ID when updating metadata without rotating PSK
            canonicalId = canonicalActive.id
        } else {
            canonicalId = record.id
        }

        try resolvePendingDeletionBeforeRePairing(forPeerId: canonicalId)

        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let previousPendingDeletionIds = pendingPSKDeletionRecordIds
        let previousApprovedPostRevocationIds = approvedPostRevocationIds

        let sanitized = TrustRecord(
            id: canonicalId,
            peer: record.peer,
            pairedAt: record.pairedAt,
            lastSeenAt: record.lastSeenAt,
            isRevoked: record.isRevoked,
            revokedAt: record.revokedAt,
            supersededAt: record.supersededAt,
            supersededByRecordId: record.supersededByRecordId,
            authorizedCapabilities: record.authorizedCapabilities,
            preSharedKeyHex: nil
        )

        let newPSKData: Data?
        if let pskHex = record.preSharedKeyHex, let pskData = Data(hexString: pskHex), pskData.count == 32 {
            newPSKData = pskData
        } else {
            newPSKData = nil
        }

        let priorPSKData: Data?
        if newPSKData != nil {
            do {
                priorPSKData = try keychain.retrieve(forAccount: pskAccount(forPeerId: canonicalId))
            } catch KeychainManager.KeychainError.itemNotFound {
                priorPSKData = nil
            } catch {
                throw error
            }
        } else {
            priorPSKData = nil
        }

        if let pskData = newPSKData {
            try savePreSharedKey(SymmetricKey(data: pskData), forPeerId: canonicalId)
        }

        let matching = records(matchingPublicKeyHex: targetKey)
        let existingRevoked = matching.filter(\.isRevoked)
        let nonRevokedDuplicates = matching.filter { $0.id != canonicalId && !$0.isRevoked }.map(\.id)
        let removeSupersededRecordsFromStore = (newPSKData != nil)
        let supersededTimestamp = Date()

        for oldId in nonRevokedDuplicates {
            if removeSupersededRecordsFromStore {
                records.removeValue(forKey: oldId)
            } else if var oldRec = records[oldId], oldRec.isActive {
                oldRec.markSuperseded(by: canonicalId, at: supersededTimestamp)
                records[oldId] = oldRec
            }
            failedMigrationRecordIds.remove(oldId)
            mismatchedLegacyRecordIds.remove(oldId)
            failedRollbackRecordIds.remove(oldId)
            approvedPostRevocationIds.remove(oldId)
        }

        failedMigrationRecordIds.remove(canonicalId)
        mismatchedLegacyRecordIds.remove(canonicalId)
        failedRollbackRecordIds.remove(canonicalId)
        pendingPSKDeletionRecordIds.remove(canonicalId)

        if sanitized.isRevoked {
            for match in matching {
                approvedPostRevocationIds.remove(match.id)
            }
            approvedPostRevocationIds.remove(canonicalId)
        } else if !existingRevoked.isEmpty {
            approvedPostRevocationIds.insert(canonicalId)
        }

        records[canonicalId] = sanitized

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            pendingPSKDeletionRecordIds = previousPendingDeletionIds
            approvedPostRevocationIds = previousApprovedPostRevocationIds
            if newPSKData != nil {
                do {
                    if let prior = priorPSKData {
                        try keychain.save(data: prior, forAccount: pskAccount(forPeerId: canonicalId))
                    } else {
                        try keychain.delete(account: pskAccount(forPeerId: canonicalId))
                    }
                } catch {
                    failedRollbackRecordIds.insert(canonicalId)
                    persistQuarantineIds()
                    throw TrustStoreError.rollbackFailed(canonicalId)
                }
            }
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }
        if approvedPostRevocationIds != previousApprovedPostRevocationIds {
            persistApprovedPostRevocationIds()
        }

        try runPostCommitPSKCleanup(deletingPeerIds: nonRevokedDuplicates)
        return sanitized
    }

    /// Retrieves a trust record by the peer's record ID.
    public func getRecord(id: UUID) -> TrustRecord? {
        records[id]
    }

    private func isApprovedPostRevocation(_ active: TrustRecord, revokedSiblings: [TrustRecord]) -> Bool {
        if revokedSiblings.isEmpty || approvedPostRevocationIds.contains(active.id) {
            return true
        }
        // Fail closed if any revoked sibling lacks a revocation timestamp.
        let revocationDates = revokedSiblings.compactMap(\.revokedAt)
        guard revocationDates.count == revokedSiblings.count,
              let latestRevocation = revocationDates.max() else {
            return false
        }
        return active.pairedAt > latestRevocation
    }

    private func authoritativeActiveRecord(forPublicKeyHex publicKeyHex: String) -> TrustRecord? {
        let matches = records(matchingPublicKeyHex: publicKeyHex)
        let revokedMatches = Self.recordsByNewestFirst(matches.filter(\.isRevoked))
        let activeMatches = Self.recordsByNewestFirst(matches.filter(\.isActive))
        guard let active = activeMatches.first,
              isApprovedPostRevocation(active, revokedSiblings: revokedMatches) else {
            return nil
        }
        return active
    }

    /// Deterministically retrieves the authoritative trust record for a normalized public key.
    /// Fails closed on legacy partial revocation while preserving V1 approved post-revocation re-pairings.
    public func getRecord(publicKeyHex: String) -> TrustRecord? {
        let matches = records(matchingPublicKeyHex: publicKeyHex)
        let revokedMatches = Self.recordsByNewestFirst(matches.filter(\.isRevoked))
        let activeMatches = Self.recordsByNewestFirst(matches.filter(\.isActive))

        if let active = activeMatches.first,
           isApprovedPostRevocation(active, revokedSiblings: revokedMatches) {
            return active
        }
        return revokedMatches.first
    }

    /// Verifies if a given device public key is trusted and active (neither revoked nor superseded).
    public func isDeviceTrusted(publicKeyHex: String) -> Bool {
        guard let record = getRecord(publicKeyHex: publicKeyHex) else { return false }
        return record.isActive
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
        let previousApprovedPostRevocationIds = approvedPostRevocationIds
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
            approvedPostRevocationIds.remove(matchId)
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            approvedPostRevocationIds = previousApprovedPostRevocationIds
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }
        if approvedPostRevocationIds != previousApprovedPostRevocationIds {
            persistApprovedPostRevocationIds()
        }

        try runPostCommitPSKCleanup(deletingPeerIds: matchingIds)
    }

    /// Completely removes a device record (and any duplicate records for its key) from the trust store.
    public func remove(id: UUID) throws {
        try ensureStoreLoaded()
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let previousApprovedPostRevocationIds = approvedPostRevocationIds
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
            approvedPostRevocationIds.remove(matchId)
        }

        do {
            try saveToKeychain()
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            approvedPostRevocationIds = previousApprovedPostRevocationIds
            throw error
        }

        if failedRollbackRecordIds != previousFailedRollbackIds {
            persistQuarantineIds()
        }
        if approvedPostRevocationIds != previousApprovedPostRevocationIds {
            persistApprovedPostRevocationIds()
        }

        try runPostCommitPSKCleanup(deletingPeerIds: matchingIds)
    }

    /// Updates the last seen timestamp of an active peer connection.
    private var lastPersistedSeenAt: [UUID: Date] = [:]

    /// Updates the `lastSeenAt` timestamp for an active trusted device.
    /// When `persistInterval > 0`, updates memory immediately and throttles Keychain writes
    /// to avoid `securityd` IPC contention during high-frequency streaming commands.
    public func updateLastSeen(id: UUID, date: Date = Date(), persistInterval: TimeInterval = 0) throws {
        try ensureStoreLoaded()
        guard var record = records[id], record.isActive else { return }
        if persistInterval > 0,
           let lastPersisted = lastPersistedSeenAt[id],
           date.timeIntervalSince(lastPersisted) < persistInterval {
            record.lastSeenAt = date
            records[id] = record
            return
        }
        let previousRecords = records
        record.lastSeenAt = date
        records[id] = record
        do {
            try saveToKeychain()
            lastPersistedSeenAt[id] = date
        } catch {
            records = previousRecords
            throw error
        }
        try runPostCommitPSKCleanup()
    }

    /// Returns all registered trust records.
    public func allRecords() -> [TrustRecord] {
        records.values.sorted {
            let lhsRank = $0.isActive ? 0 : ($0.isRevoked ? 1 : 2)
            let rhsRank = $1.isActive ? 0 : ($1.isRevoked ? 1 : 2)
            if lhsRank != rhsRank { return lhsRank < rhsRank }
            if $0.pairedAt != $1.pairedAt { return $0.pairedAt > $1.pairedAt }
            return $0.id.uuidString < $1.id.uuidString
        }
    }

    /// Removes all records (e.g. for factory reset or test isolation).
    public func removeAll() throws {
        try ensureStoreLoaded()
        let previousRecords = records
        let previousFailedIds = failedMigrationRecordIds
        let previousMismatchedIds = mismatchedLegacyRecordIds
        let previousFailedRollbackIds = failedRollbackRecordIds
        let previousApprovedPostRevocationIds = approvedPostRevocationIds
        let allIds = Array(Set(records.keys).union(pendingPSKDeletionRecordIds))
        records.removeAll()
        failedMigrationRecordIds.removeAll()
        mismatchedLegacyRecordIds.removeAll()
        failedRollbackRecordIds.removeAll()
        approvedPostRevocationIds.removeAll()
        do {
            try keychain.delete(account: storageAccount)
        } catch {
            records = previousRecords
            failedMigrationRecordIds = previousFailedIds
            mismatchedLegacyRecordIds = previousMismatchedIds
            failedRollbackRecordIds = previousFailedRollbackIds
            approvedPostRevocationIds = previousApprovedPostRevocationIds
            throw error
        }
        persistQuarantineIds()
        persistApprovedPostRevocationIds()
        try runPostCommitPSKCleanup(deletingPeerIds: allIds)
    }
}
