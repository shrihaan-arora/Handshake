import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int = 0
    func increment() { lock.lock(); value += 1; lock.unlock() }
    func get() -> Int { lock.lock(); defer { lock.unlock() }; return value }
}

private final class InMemoryKeychainStore: KeychainStoring, @unchecked Sendable {
    enum MockError: Error {
        case simulatedWriteFailure
        case simulatedUpdateFailure
        case simulatedAddFailure
        case simulatedRetrieveFailure
        case simulatedDeleteFailure
    }

    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    private var updateAttempts: [String: Int] = [:]
    var failOnSaveAccount: String?
    var failOnUpdateAccount: String?
    var failOnUpdateAttempt: [String: Int] = [:]
    var failOnAddAccount: String?
    var failOnRetrieveAccount: String?
    var failOnDeleteAccount: String?
    var failOnDeleteAccounts: Set<String> = []

    func save(data: Data, forAccount account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if failOnSaveAccount == account {
            throw MockError.simulatedWriteFailure
        }
        // Model real KeychainManager.save: SecItemUpdate if present, else SecItemAdd
        if storage[account] != nil {
            let attempt = (updateAttempts[account] ?? 0) + 1
            updateAttempts[account] = attempt
            if failOnUpdateAccount == account || failOnUpdateAttempt[account] == attempt {
                throw MockError.simulatedUpdateFailure
            }
            storage[account] = data
        } else {
            if failOnAddAccount == account {
                throw MockError.simulatedAddFailure
            }
            storage[account] = data
        }
    }

    func retrieve(forAccount account: String) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        if failOnRetrieveAccount == account {
            throw MockError.simulatedRetrieveFailure
        }
        guard let data = storage[account] else {
            throw KeychainManager.KeychainError.itemNotFound
        }
        return data
    }

    func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if failOnDeleteAccount == account || failOnDeleteAccounts.contains(account) {
            throw MockError.simulatedDeleteFailure
        }
        storage.removeValue(forKey: account)
    }

    func contains(account: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return storage[account] != nil
    }
}

final class SecurityRemediationPhase1Tests: XCTestCase {

    private func makeSyntheticIdentity(
        displayName: String,
        deviceType: DeviceType,
        publicKeyHex: String? = nil
    ) -> DeviceIdentity {
        let keyHex = publicKeyHex ?? P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        return DeviceIdentity(
            publicKeyHex: keyHex,
            displayName: displayName,
            deviceType: deviceType,
            modelIdentifier: deviceType == .mac ? "Mac15,3" : "iPhone16,1",
            systemVersion: deviceType == .mac ? "15.0" : "18.0"
        )
    }

    // MARK: - A. Pairwise PSK Exposure Regression Tests

    func testPairingCompletionNeverSerializesSyntheticPSK() throws {
        let syntheticPSK = SymmetricKey(size: .bits256)
        let syntheticPSKHex = syntheticPSK.withUnsafeBytes { Data($0).hexString }
        XCTAssertEqual(syntheticPSKHex.count, 64)

        let peer = makeSyntheticIdentity(displayName: "Synthetic iPhone", deviceType: .iPhone)
        let unsanitizedRecord = TrustRecord(
            peer: peer,
            isRevoked: false,
            authorizedCapabilities: [.lockScreen, .sleep],
            preSharedKeyHex: syntheticPSKHex
        )

        let completion = PairingCompletion(
            invitationId: UUID(),
            isSuccessful: true,
            hostApprovalSignatureHex: "deadbeef",
            establishedTrustRecord: unsanitizedRecord
        )
        let wrapped = PairingMessage.completion(completion)

        let completionData = try JSONEncoder().encode(completion)
        let wrappedData = try JSONEncoder().encode(wrapped)

        let completionJSON = try XCTUnwrap(String(data: completionData, encoding: .utf8))
        let wrappedJSON = try XCTUnwrap(String(data: wrappedData, encoding: .utf8))

        XCTAssertFalse(completionJSON.contains("preSharedKeyHex"))
        XCTAssertFalse(completionJSON.contains(syntheticPSKHex))
        XCTAssertFalse(wrappedJSON.contains("preSharedKeyHex"))
        XCTAssertFalse(wrappedJSON.contains(syntheticPSKHex))

        let decodedCompletion = try JSONDecoder().decode(PairingCompletion.self, from: completionData)
        XCTAssertNil(decodedCompletion.establishedTrustRecord?.preSharedKeyHex)

        let decodedWrapped = try JSONDecoder().decode(PairingMessage.self, from: wrappedData)
        guard case .completion(let inner) = decodedWrapped else {
            return XCTFail("Expected .completion case")
        }
        XCTAssertNil(inner.establishedTrustRecord?.preSharedKeyHex)
    }

    func testEndToEndPairingSanitizesCompletionAndPreservesLocalKeychainPSKs() async throws {
        let hostKC = InMemoryKeychainStore()
        let clientKC = InMemoryKeychainStore()

        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.host",
            displayName: "Synthetic Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: hostKC
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.client",
            displayName: "Synthetic iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone16,1",
            systemVersion: "18.0",
            preferSecureEnclave: false,
            keychain: clientKC
        )

        let hostTrustStore = TrustStore(keychain: hostKC, storageAccount: "test.host.truststore")
        let clientTrustStore = TrustStore(keychain: clientKC, storageAccount: "test.client.truststore")

        let hostSession = HostPairingSession(hostIdentity: hostIdentity, localPort: 5894, hostAddress: "127.0.0.1")
        let clientSession = try ClientPairingSession(invitation: hostSession.invitation, clientIdentity: clientIdentity)

        let req = await clientSession.createRequest()
        let (resp, _) = try await hostSession.processRequest(req)
        _ = try await clientSession.processResponse(resp)
        let conf = try await clientSession.createConfirmation(isApproved: true)

        let (completion, _) = try await hostSession.processConfirmation(conf, trustStore: hostTrustStore)
        let encodedCompletion = try JSONEncoder().encode(completion)
        let encodedJSON = try XCTUnwrap(String(data: encodedCompletion, encoding: .utf8))

        XCTAssertNil(completion.establishedTrustRecord?.preSharedKeyHex)
        XCTAssertFalse(encodedJSON.contains("preSharedKeyHex"))

        // Receiving side derives and persists its matching PSK independently from completion
        let decodedCompletion = try JSONDecoder().decode(PairingCompletion.self, from: encodedCompletion)
        _ = try await clientSession.completePairing(decodedCompletion, trustStore: clientTrustStore)

        let hostPSK = await hostTrustStore.retrievePreSharedKey(forPublicKeyHex: clientIdentity.identity.publicKeyHex)
        let clientPSK = await clientTrustStore.retrievePreSharedKey(forPublicKeyHex: hostIdentity.identity.publicKeyHex)

        let hostPSKData = try XCTUnwrap(hostPSK).withUnsafeBytes { Data($0) }
        let clientPSKData = try XCTUnwrap(clientPSK).withUnsafeBytes { Data($0) }
        XCTAssertEqual(hostPSKData.count, 32)
        XCTAssertEqual(hostPSKData, clientPSKData)
        XCTAssertFalse(encodedJSON.contains(hostPSKData.hexString))
    }

    // MARK: - B. TrustStore Duplicate-Key Revocation Bypass Regression Tests

    func testLegacyDuplicateRecordsRevokeAllAndDeleteAllPSKs() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.legacy.truststore"
        let baseKeyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let peer1 = makeSyntheticIdentity(displayName: "Phone A", deviceType: .iPhone, publicKeyHex: baseKeyHex)
        let peer2 = makeSyntheticIdentity(displayName: "Phone B", deviceType: .iPhone, publicKeyHex: "  \(baseKeyHex.uppercased())  ")

        let id1 = UUID()
        let id2 = UUID()
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try kc.save(data: psk1, forAccount: "\(account).psk.\(id1.uuidString)")
        try kc.save(data: psk2, forAccount: "\(account).psk.\(id2.uuidString)")

        let legacyRecords = [
            TrustRecord(id: id1, peer: peer1, isRevoked: false, authorizedCapabilities: [.lockScreen]),
            TrustRecord(id: id2, peer: peer2, isRevoked: false, authorizedCapabilities: [.lockScreen])
        ]
        try kc.save(data: try JSONEncoder().encode(legacyRecords), forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)
        let trustedBefore = await store.isDeviceTrusted(publicKeyHex: baseKeyHex)
        XCTAssertTrue(trustedBefore)

        try await store.revoke(id: id1)

        let trustedLower = await store.isDeviceTrusted(publicKeyHex: baseKeyHex)
        let trustedUpper = await store.isDeviceTrusted(publicKeyHex: baseKeyHex.uppercased())
        XCTAssertFalse(trustedLower)
        XCTAssertFalse(trustedUpper)

        let r1 = await store.getRecord(id: id1)
        let r2 = await store.getRecord(id: id2)
        XCTAssertEqual(r1?.isRevoked, true)
        XCTAssertEqual(r2?.isRevoked, true)

        let fetched1 = await store.retrievePreSharedKey(forPeerId: id1)
        let fetched2 = await store.retrievePreSharedKey(forPeerId: id2)
        let fetchedByKey = await store.retrievePreSharedKey(forPublicKeyHex: baseKeyHex)
        XCTAssertNil(fetched1)
        XCTAssertNil(fetched2)
        XCTAssertNil(fetchedByKey)
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(id1.uuidString)"))
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(id2.uuidString)"))
    }

    func testAddOrUpdateDeduplicatesRepeatedPairingAndRevocationIsIdempotent() async throws {
        let kc = InMemoryKeychainStore()
        let store = TrustStore(keychain: kc, storageAccount: "test.dedup.truststore")

        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let psk2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }

        let rec1 = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "iPhone 1", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: psk1
        )
        let rec2 = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "iPhone 2", deviceType: .iPhone, publicKeyHex: keyHex.uppercased()),
            preSharedKeyHex: psk2
        )

        try await store.addOrUpdate(rec1)
        try await store.addOrUpdate(rec2)

        let all = await store.allRecords()
        XCTAssertEqual(all.count, 1)
        XCTAssertEqual(all.first?.id, rec2.id)
        XCTAssertFalse(kc.contains(account: "test.dedup.truststore.psk.\(rec1.id.uuidString)"))
        XCTAssertTrue(kc.contains(account: "test.dedup.truststore.psk.\(rec2.id.uuidString)"))

        // Repeated revocation
        try await store.revoke(id: rec2.id)
        try await store.revoke(id: rec2.id)

        let trustedAfter = await store.isDeviceTrusted(publicKeyHex: keyHex)
        let pskAfter = await store.retrievePreSharedKey(forPeerId: rec2.id)
        XCTAssertFalse(trustedAfter)
        XCTAssertNil(pskAfter)
    }

    func testLegacyPartialRevocationFailsClosedOnLoad() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.partial.legacy"
        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString

        let revokedRec = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Revoked", deviceType: .iPhone, publicKeyHex: keyHex),
            isRevoked: true,
            revokedAt: Date()
        )
        let activeSibling = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Sibling", deviceType: .iPhone, publicKeyHex: keyHex.uppercased()),
            pairedAt: Date().addingTimeInterval(-60),
            isRevoked: false
        )
        try kc.save(data: try JSONEncoder().encode([revokedRec, activeSibling]), forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)
        let trusted = await store.isDeviceTrusted(publicKeyHex: keyHex)
        let record = await store.getRecord(publicKeyHex: keyHex)
        XCTAssertFalse(trusted)
        XCTAssertEqual(record?.isRevoked, true)
    }

    func testLegacyPostRevocationPairingSelectsNewerActiveRecord() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.post-revocation.legacy"
        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let revokedAt = Date().addingTimeInterval(-60)

        let revokedRecord = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Old iPhone", deviceType: .iPhone, publicKeyHex: keyHex),
            pairedAt: revokedAt.addingTimeInterval(-60),
            isRevoked: true,
            revokedAt: revokedAt
        )
        let repairedRecord = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Re-paired iPhone", deviceType: .iPhone, publicKeyHex: keyHex.uppercased()),
            pairedAt: revokedAt.addingTimeInterval(60)
        )
        try kc.save(data: try JSONEncoder().encode([revokedRecord, repairedRecord]), forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)
        let selected = await store.getRecord(publicKeyHex: keyHex)
        let trusted = await store.isDeviceTrusted(publicKeyHex: keyHex)
        let historical = await store.getRecord(id: revokedRecord.id)

        XCTAssertEqual(selected?.id, repairedRecord.id)
        XCTAssertTrue(trusted)
        XCTAssertTrue(historical?.isRevoked ?? false)
    }

    func testLegacyPostRevocationActiveRecordRetrievesExistingPSKAndBlocksRevokedSiblings() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.post-revocation.psk-retrieval"
        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let revokedAt1 = Date().addingTimeInterval(-120)
        let revokedAt2 = Date().addingTimeInterval(-60)

        let revoked1 = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Old iPhone 1", deviceType: .iPhone, publicKeyHex: keyHex),
            pairedAt: revokedAt1.addingTimeInterval(-60),
            isRevoked: true,
            revokedAt: revokedAt1
        )
        let revoked2 = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Old iPhone 2", deviceType: .iPhone, publicKeyHex: keyHex),
            pairedAt: revokedAt2.addingTimeInterval(-30),
            isRevoked: true,
            revokedAt: revokedAt2
        )
        let activeRecord = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Re-paired iPhone", deviceType: .iPhone, publicKeyHex: keyHex.uppercased()),
            pairedAt: revokedAt2.addingTimeInterval(30)
        )

        let activePSKData = Data(repeating: 0xAB, count: 32)
        let staleRevokedPSKData = Data(repeating: 0xCD, count: 32)
        try kc.save(data: try JSONEncoder().encode([revoked1, revoked2, activeRecord]), forAccount: account)
        try kc.save(data: activePSKData, forAccount: "\(account).psk.\(activeRecord.id.uuidString)")
        try kc.save(data: staleRevokedPSKData, forAccount: "\(account).psk.\(revoked2.id.uuidString)")

        let store = TrustStore(keychain: kc, storageAccount: account)
        let retrievedActiveById = await store.retrievePreSharedKey(forPeerId: activeRecord.id)
        let retrievedActiveByKey = await store.retrievePreSharedKey(forPublicKeyHex: keyHex)
        let retrievedRevoked1 = await store.retrievePreSharedKey(forPeerId: revoked1.id)
        let retrievedRevoked2 = await store.retrievePreSharedKey(forPeerId: revoked2.id)

        XCTAssertEqual(retrievedActiveById?.withUnsafeBytes { Data($0) }, activePSKData)
        XCTAssertEqual(retrievedActiveByKey?.withUnsafeBytes { Data($0) }, activePSKData)
        XCTAssertNil(retrievedRevoked1)
        XCTAssertNil(retrievedRevoked2)

        // Keychain retrieval failures remain safely handled (fail closed)
        kc.failOnRetrieveAccount = "\(account).psk.\(activeRecord.id.uuidString)"
        let failedRetrieval = await store.retrievePreSharedKey(forPeerId: activeRecord.id)
        XCTAssertNil(failedRetrieval)
    }

    func testPostRevocationFailsClosedForPreRevocationAndMissingRevocationTimestamp() async throws {
        // 1. Pre-revocation active sibling (pairedAt <= revokedAt) without explicit approval remains rejected
        let kc1 = InMemoryKeychainStore()
        let account1 = "test.post-revocation.pre-revocation-rejected"
        let keyHex1 = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let revokedAt = Date().addingTimeInterval(-60)

        let revokedRec = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Revoked", deviceType: .iPhone, publicKeyHex: keyHex1),
            pairedAt: revokedAt.addingTimeInterval(-120),
            isRevoked: true,
            revokedAt: revokedAt
        )
        let preRevocationActive = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Pre-Revocation Active", deviceType: .iPhone, publicKeyHex: keyHex1),
            pairedAt: revokedAt
        )
        try kc1.save(data: try JSONEncoder().encode([revokedRec, preRevocationActive]), forAccount: account1)
        try kc1.save(data: Data(repeating: 0x11, count: 32), forAccount: "\(account1).psk.\(preRevocationActive.id.uuidString)")

        let store1 = TrustStore(keychain: kc1, storageAccount: account1)
        let selected1 = await store1.getRecord(publicKeyHex: keyHex1)
        let psk1 = await store1.retrievePreSharedKey(forPeerId: preRevocationActive.id)
        XCTAssertEqual(selected1?.isRevoked, true)
        XCTAssertNil(psk1)

        // 2. Missing revocation timestamp on any revoked sibling fails closed unless explicitly approved
        let kc2 = InMemoryKeychainStore()
        let account2 = "test.post-revocation.missing-timestamp"
        let keyHex2 = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString

        let revokedWithoutTimestamp = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Revoked No Timestamp", deviceType: .iPhone, publicKeyHex: keyHex2),
            pairedAt: Date().addingTimeInterval(-120),
            isRevoked: true,
            revokedAt: nil
        )
        let newerActive = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Newer Active", deviceType: .iPhone, publicKeyHex: keyHex2),
            pairedAt: Date()
        )
        try kc2.save(data: try JSONEncoder().encode([revokedWithoutTimestamp, newerActive]), forAccount: account2)
        try kc2.save(data: Data(repeating: 0x22, count: 32), forAccount: "\(account2).psk.\(newerActive.id.uuidString)")

        let store2 = TrustStore(keychain: kc2, storageAccount: account2)
        let selected2 = await store2.getRecord(publicKeyHex: keyHex2)
        let psk2 = await store2.retrievePreSharedKey(forPeerId: newerActive.id)
        XCTAssertEqual(selected2?.isRevoked, true)
        XCTAssertNil(psk2)

        // 3. Explicitly approved post-revocation record continues working even if a historical sibling lacks revokedAt
        try kc2.save(data: try JSONEncoder().encode([newerActive.id]), forAccount: "\(account2).post_revocation_repairs")
        let store2Approved = TrustStore(keychain: kc2, storageAccount: account2)
        let selected2Approved = await store2Approved.getRecord(publicKeyHex: keyHex2)
        let psk2Approved = await store2Approved.retrievePreSharedKey(forPeerId: newerActive.id)
        XCTAssertEqual(selected2Approved?.id, newerActive.id)
        XCTAssertEqual(psk2Approved?.withUnsafeBytes { Data($0) }, Data(repeating: 0x22, count: 32))
    }

    func testPersistenceFailureRollsBackInMemoryState() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.rollback"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let rec = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        )
        try await store.addOrUpdate(rec)

        kc.failOnSaveAccount = account
        do {
            try await store.revoke(id: rec.id)
            XCTFail("Expected simulated write failure")
        } catch {
            // Expected rollback
        }

        let stillTrusted = await store.isDeviceTrusted(publicKeyHex: keyHex)
        XCTAssertTrue(stillTrusted)
    }

    // MARK: - C. Legacy Inline PSK Migration & removeAll() Regression Tests

    func testLegacyInlinePSKMigrationAndRevocationCleanup() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.legacy.inline.migration"
        let id = UUID()
        let peer = makeSyntheticIdentity(displayName: "Legacy iPhone", deviceType: .iPhone)
        let syntheticPSK = SymmetricKey(size: .bits256)
        let syntheticPSKData = syntheticPSK.withUnsafeBytes { Data($0) }
        let syntheticPSKHex = syntheticPSKData.hexString

        // Seed legacy JSON containing inline preSharedKeyHex directly into mock Keychain
        let encoder = JSONEncoder()
        let peerData = try encoder.encode(peer)
        let peerJSON = try XCTUnwrap(String(data: peerData, encoding: .utf8))
        let legacyJSON = """
        [
          {
            "id": "\(id.uuidString)",
            "peer": \(peerJSON),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["lock_screen", "sleep"],
            "preSharedKeyHex": "\(syntheticPSKHex)"
          }
        ]
        """
        try kc.save(data: XCTUnwrap(legacyJSON.data(using: .utf8)), forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)

        // 1. Legacy record loads successfully and PSK is migrated to separate Keychain account
        let loaded = await store.getRecord(id: id)
        XCTAssertNotNil(loaded)
        XCTAssertNil(loaded?.preSharedKeyHex)
        XCTAssertTrue(kc.contains(account: "\(account).psk.\(id.uuidString)"))

        // 2. retrievePreSharedKey returns the original synthetic PSK
        let retrievedPSK = await store.retrievePreSharedKey(forPeerId: id)
        let retrievedData = try XCTUnwrap(retrievedPSK).withUnsafeBytes { Data($0) }
        XCTAssertEqual(retrievedData, syntheticPSKData)

        // 3. Subsequent serialized TrustRecord data does not expose preSharedKeyHex
        try await store.updateLastSeen(id: id, date: Date())
        let reencodedStoreData = try kc.retrieve(forAccount: account)
        let reencodedStoreJSON = try XCTUnwrap(String(data: reencodedStoreData, encoding: .utf8))
        XCTAssertFalse(reencodedStoreJSON.contains("preSharedKeyHex"))
        XCTAssertFalse(reencodedStoreJSON.contains(syntheticPSKHex))

        // 4. Revocation deletes the migrated PSK
        try await store.revoke(id: id)
        let pskAfterRevoke = await store.retrievePreSharedKey(forPeerId: id)
        let trustedAfterRevoke = await store.isDeviceTrusted(publicKeyHex: peer.publicKeyHex)
        XCTAssertNil(pskAfterRevoke)
        XCTAssertFalse(trustedAfterRevoke)
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(id.uuidString)"))
    }

    func testRemoveAllDeletesStorageAccountAndPSKs() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.removeall.success"
        let store = TrustStore(keychain: kc, storageAccount: account)

        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let pskHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let rec = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: pskHex
        )
        try await store.addOrUpdate(rec)
        XCTAssertTrue(kc.contains(account: account))
        XCTAssertTrue(kc.contains(account: "\(account).psk.\(rec.id.uuidString)"))

        try await store.removeAll()

        let remaining = await store.allRecords()
        XCTAssertTrue(remaining.isEmpty)
        XCTAssertFalse(kc.contains(account: account))
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(rec.id.uuidString)"))

        let reloaded = TrustStore(keychain: kc, storageAccount: account)
        let reloadedRecords = await reloaded.allRecords()
        XCTAssertTrue(reloadedRecords.isEmpty)
    }

    func testRemoveAllFailureRollsBackInMemoryState() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.removeall.failure"
        let store = TrustStore(keychain: kc, storageAccount: account)

        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let pskHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let rec = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: pskHex
        )
        try await store.addOrUpdate(rec)

        kc.failOnDeleteAccount = account
        do {
            try await store.removeAll()
            XCTFail("Expected simulated delete failure")
        } catch {
            // Expected rollback
        }

        let remaining = await store.allRecords()
        let trusted = await store.isDeviceTrusted(publicKeyHex: keyHex)
        let psk = await store.retrievePreSharedKey(forPeerId: rec.id)
        XCTAssertEqual(remaining.count, 1)
        XCTAssertTrue(trusted)
        XCTAssertNotNil(psk)
    }

    // MARK: - D. PR #1 Review Regression Tests (Migration Failure, Stale PSKs, Atomic Rollback)

    func testLegacyMigrationSaveFailureRetainsLegacyPSKAndBlocksOverwrite() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.legacy.save.fail"
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let peer = makeSyntheticIdentity(displayName: "Legacy Phone", deviceType: .iPhone)
        let syntheticPSKData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let syntheticPSKHex = syntheticPSKData.hexString

        let peerJSON = try XCTUnwrap(String(data: try JSONEncoder().encode(peer), encoding: .utf8))
        let legacyJSON = """
        [
          {
            "id": "\(id.uuidString)",
            "peer": \(peerJSON),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["lock_screen"],
            "preSharedKeyHex": "\(syntheticPSKHex)"
          }
        ]
        """
        try kc.save(data: XCTUnwrap(legacyJSON.data(using: .utf8)), forAccount: account)
        kc.failOnSaveAccount = pskAccount

        let store = TrustStore(keychain: kc, storageAccount: account)

        // Legacy PSK must not be discarded when Keychain save fails
        let loaded = await store.getRecord(id: id)
        XCTAssertEqual(loaded?.preSharedKeyHex, syntheticPSKHex)
        XCTAssertFalse(kc.contains(account: pskAccount))

        let fallbackPSK = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(fallbackPSK?.withUnsafeBytes { Data($0) }, syntheticPSKData)

        // Updating metadata must fail rather than overwriting the only persistent copy of the PSK
        do {
            try await store.updateLastSeen(id: id, date: Date())
            XCTFail("Expected legacyMigrationFailed error")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .legacyMigrationFailed(id))
        }
        let persistedJSONAfterFail = try XCTUnwrap(String(data: try kc.retrieve(forAccount: account), encoding: .utf8))
        XCTAssertTrue(persistedJSONAfterFail.contains(syntheticPSKHex))

        // Once Keychain save recovers, updateLastSeen retries migration cleanly and strips inline PSK
        kc.failOnSaveAccount = nil
        try await store.updateLastSeen(id: id, date: Date())
        XCTAssertTrue(kc.contains(account: pskAccount))
        let migratedRecord = await store.getRecord(id: id)
        XCTAssertNil(migratedRecord?.preSharedKeyHex)
        let persistedJSONAfterRecovery = try XCTUnwrap(String(data: try kc.retrieve(forAccount: account), encoding: .utf8))
        XCTAssertFalse(persistedJSONAfterRecovery.contains(syntheticPSKHex))
    }

    func testLegacyMigrationMismatchedExistingPSKBlocksOverwriteAndFailsClosed() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.legacy.mismatch"
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let peer = makeSyntheticIdentity(displayName: "Mismatch Phone", deviceType: .iPhone)
        let legacyPSKData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let differentPSKData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        let peerJSON = try XCTUnwrap(String(data: try JSONEncoder().encode(peer), encoding: .utf8))
        let legacyJSON = """
        [
          {
            "id": "\(id.uuidString)",
            "peer": \(peerJSON),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["lock_screen"],
            "preSharedKeyHex": "\(legacyPSKData.hexString)"
          }
        ]
        """
        try kc.save(data: XCTUnwrap(legacyJSON.data(using: .utf8)), forAccount: account)
        try kc.save(data: differentPSKData, forAccount: pskAccount)

        let store = TrustStore(keychain: kc, storageAccount: account)

        // Fails closed on mismatched PSK and preserves inline legacy copy
        let retrieved = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(retrieved)
        let loaded = await store.getRecord(id: id)
        XCTAssertEqual(loaded?.preSharedKeyHex, legacyPSKData.hexString)

        do {
            try await store.updateLastSeen(id: id, date: Date())
            XCTFail("Expected legacyPSKMismatch error")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .legacyPSKMismatch(id))
        }
        let persistedJSON = try XCTUnwrap(String(data: try kc.retrieve(forAccount: account), encoding: .utf8))
        XCTAssertTrue(persistedJSON.contains(legacyPSKData.hexString))
    }

    func testRetrievePreSharedKeyRejectsMissingRevokedRemovedAndDuplicateOrphanedPSKs() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.stale.psk"
        let store = TrustStore(keychain: kc, storageAccount: account)

        // 1. Missing TrustRecord with an existing PSK Keychain item
        let orphanId = UUID()
        let orphanPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try kc.save(data: orphanPSK, forAccount: "\(account).psk.\(orphanId.uuidString)")
        let orphanResult = await store.retrievePreSharedKey(forPeerId: orphanId)
        XCTAssertNil(orphanResult)

        // 2. Removed record where PSK deletion fails
        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let removedId = UUID()
        let removedPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let rec = TrustRecord(
            id: removedId,
            peer: makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: removedPSK
        )
        try await store.addOrUpdate(rec)
        kc.failOnDeleteAccount = "\(account).psk.\(removedId.uuidString)"
        try await store.remove(id: removedId)
        XCTAssertTrue(kc.contains(account: "\(account).psk.\(removedId.uuidString)"))
        let removedResult = await store.retrievePreSharedKey(forPeerId: removedId)
        XCTAssertNil(removedResult)
        kc.failOnDeleteAccount = nil

        // 3. Duplicate identity cleanup where old PSK deletion fails
        let oldId = UUID()
        let newId = UUID()
        let oldPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let newPSKData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try await store.addOrUpdate(TrustRecord(
            id: oldId,
            peer: makeSyntheticIdentity(displayName: "Phone Old", deviceType: .iPhone, publicKeyHex: keyHex),
            preSharedKeyHex: oldPSK
        ))
        kc.failOnDeleteAccount = "\(account).psk.\(oldId.uuidString)"
        try await store.addOrUpdate(TrustRecord(
            id: newId,
            peer: makeSyntheticIdentity(displayName: "Phone New", deviceType: .iPhone, publicKeyHex: keyHex.uppercased()),
            preSharedKeyHex: newPSKData.hexString
        ))
        XCTAssertTrue(kc.contains(account: "\(account).psk.\(oldId.uuidString)"))
        let oldResult = await store.retrievePreSharedKey(forPeerId: oldId)
        let newResult = await store.retrievePreSharedKey(forPeerId: newId)
        XCTAssertNil(oldResult)
        XCTAssertEqual(newResult?.withUnsafeBytes { Data($0) }, newPSKData)

        // 4. Revoked TrustRecord
        kc.failOnDeleteAccount = nil
        try await store.revoke(id: newId)
        let revokedResult = await store.retrievePreSharedKey(forPeerId: newId)
        XCTAssertNil(revokedResult)
    }

    func testAddOrUpdateFailureRollsBackBothRecordsAndKeychainPSK() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.atomic.addorupdate"
        let store = TrustStore(keychain: kc, storageAccount: account)

        let keyHex = P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString
        let peer = makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone, publicKeyHex: keyHex)
        let id = UUID()
        let psk1Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1Data.hexString))

        // Case 1: Updating existing record with new PSK fails on metadata save -> restores psk1Data
        kc.failOnSaveAccount = account
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2Data.hexString))
            XCTFail("Expected simulated write failure")
        } catch {
            // Expected rollback
        }
        let restoredPSK = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(restoredPSK?.withUnsafeBytes { Data($0) }, psk1Data)

        // Case 2: Adding new record fails on metadata save -> deletes orphaned new PSK
        let newId = UUID()
        do {
            try await store.addOrUpdate(TrustRecord(
                id: newId,
                peer: makeSyntheticIdentity(displayName: "New Phone", deviceType: .iPhone),
                preSharedKeyHex: psk2Data.hexString
            ))
            XCTFail("Expected simulated write failure")
        } catch {
            // Expected rollback
        }
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(newId.uuidString)"))
        let missingNew = await store.getRecord(id: newId)
        XCTAssertNil(missingNew)
    }

    // MARK: - E. Final Review Regression Tests (Keychain Atomicity & Fail-Closed Direct Path)

    func testKeychainSaveUpdateFailurePreservesExistingPSK() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.update.preserve"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let peer = makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone)
        let psk1Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1Data.hexString))

        // Simulate SecItemUpdate failure on existing item: must NOT delete psk1Data
        kc.failOnUpdateAccount = pskAccount
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2Data.hexString))
            XCTFail("Expected simulatedUpdateFailure")
        } catch {
            // Expected
        }
        kc.failOnUpdateAccount = nil

        let preserved = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(preserved?.withUnsafeBytes { Data($0) }, psk1Data)
    }

    func testAddOrUpdateRetrievalFailureAndNewPSKInsertionFailureAndRollbackFailure() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.atomicity.errors"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let peer = makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone)
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let psk1Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        // 1. New PSK insertion (SecItemAdd) failure -> no record added
        kc.failOnAddAccount = pskAccount
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1Data.hexString))
            XCTFail("Expected simulatedAddFailure")
        } catch {
            // Expected
        }
        kc.failOnAddAccount = nil
        let recordAfterAddFail = await store.getRecord(id: id)
        XCTAssertNil(recordAfterAddFail)

        // Seed valid record
        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1Data.hexString))

        // 2. Non-itemNotFound retrieval failure -> aborts before mutating Keychain or records
        kc.failOnRetrieveAccount = pskAccount
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2Data.hexString))
            XCTFail("Expected simulatedRetrieveFailure")
        } catch {
            // Expected
        }
        kc.failOnRetrieveAccount = nil
        let pskAfterRetrieveFail = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(pskAfterRetrieveFail?.withUnsafeBytes { Data($0) }, psk1Data)

        // 3. Metadata save failure + PSK rollback failure -> throws rollbackFailed and fails closed
        // Previous updates to pskAccount: 0 (initial was add); next forward update is attempt 1, rollback update is attempt 2.
        kc.failOnSaveAccount = account
        kc.failOnUpdateAttempt[pskAccount] = 2
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2Data.hexString))
            XCTFail("Expected rollbackFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .rollbackFailed(id))
        }
        kc.failOnSaveAccount = nil
        kc.failOnUpdateAttempt.removeAll()

        let pskAfterRollbackFail = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(pskAfterRollbackFail)
    }

    func testHandshakeServerDirectEnvelopeFailsClosedOnMissingAndMismatchedPSK() async throws {
        let hostKC = InMemoryKeychainStore()
        let clientKC = InMemoryKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "server.host",
            displayName: "Server Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: hostKC
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "server.client",
            displayName: "Server iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone16,1",
            systemVersion: "18.0",
            preferSecureEnclave: false,
            keychain: clientKC
        )

        // Case 1: Missing PSK on host (client tries SHA256(publicKey) fallback via preSharedKeyHex: nil)
        let missingAccount = "test.server.missing.psk"
        let missingStore = TrustStore(keychain: hostKC, storageAccount: missingAccount)
        try await missingStore.addOrUpdate(TrustRecord(
            id: UUID(),
            peer: clientIdentity.identity,
            isRevoked: false,
            authorizedCapabilities: [.lockScreen, .ping]
        ))

        let port1: UInt16 = 5911
        let executedOnMissing = LockedCounter()
        let server1 = HandshakeServer(
            port: port1,
            serviceType: "_hs-test1._tcp",
            hostIdentity: hostIdentity,
            trustStore: missingStore
        ) { _, _ in
            executedOnMissing.increment()
            return .executed
        }
        try await server1.start()
        defer { Task { await server1.stop() } }
        try await Task.sleep(nanoseconds: 150_000_000)

        let client1 = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint1 = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port1)!)
        do {
            _ = try await client1.sendCommand(
                .ping,
                to: endpoint1,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                preSharedKeyHex: nil,
                useFreshSession: false
            )
            XCTFail("Expected missing PSK direct command to be rejected")
        } catch {
            // Expected rejection
        }
        XCTAssertEqual(executedOnMissing.get(), 0)

        // Case 2: Mismatched legacy PSK on host
        let mismatchAccount = "test.server.mismatch.psk"
        let mismatchId = UUID()
        let legacyPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let differentPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let peerJSON = try XCTUnwrap(String(data: try JSONEncoder().encode(clientIdentity.identity), encoding: .utf8))
        let legacyJSON = """
        [
          {
            "id": "\(mismatchId.uuidString)",
            "peer": \(peerJSON),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["ping"],
            "preSharedKeyHex": "\(legacyPSK.hexString)"
          }
        ]
        """
        try hostKC.save(data: XCTUnwrap(legacyJSON.data(using: .utf8)), forAccount: mismatchAccount)
        try hostKC.save(data: differentPSK, forAccount: "\(mismatchAccount).psk.\(mismatchId.uuidString)")
        let mismatchStore = TrustStore(keychain: hostKC, storageAccount: mismatchAccount)

        let port2: UInt16 = 5912
        let executedOnMismatch = LockedCounter()
        let server2 = HandshakeServer(
            port: port2,
            serviceType: "_hs-test2._tcp",
            hostIdentity: hostIdentity,
            trustStore: mismatchStore
        ) { _, _ in
            executedOnMismatch.increment()
            return .executed
        }
        try await server2.start()
        defer { Task { await server2.stop() } }
        try await Task.sleep(nanoseconds: 150_000_000)

        let client2 = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint2 = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port2)!)
        do {
            _ = try await client2.sendCommand(
                .ping,
                to: endpoint2,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                preSharedKeyHex: legacyPSK.hexString,
                useFreshSession: false
            )
            XCTFail("Expected mismatched legacy PSK command to be rejected")
        } catch {
            // Expected rejection
        }
        XCTAssertEqual(executedOnMismatch.get(), 0)
    }

    func testHandshakeServerAuthenticSessionWorksAndRevokedDeviceRejected() async throws {
        let hostKC = InMemoryKeychainStore()
        let clientKC = InMemoryKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "auth.host",
            displayName: "Auth Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: hostKC
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "auth.client",
            displayName: "Auth iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone16,1",
            systemVersion: "18.0",
            preferSecureEnclave: false,
            keychain: clientKC
        )

        let store = TrustStore(keychain: hostKC, storageAccount: "test.server.auth")
        let sharedPSKHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let recordId = UUID()
        try await store.addOrUpdate(TrustRecord(
            id: recordId,
            peer: clientIdentity.identity,
            isRevoked: false,
            authorizedCapabilities: [.ping],
            preSharedKeyHex: sharedPSKHex
        ))

        let port: UInt16 = 5913
        let execCount = LockedCounter()
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-test3._tcp",
            hostIdentity: hostIdentity,
            trustStore: store
        ) { _, _ in
            execCount.increment()
            return .executed
        }
        try await server.start()
        defer { Task { await server.stop() } }
        try await Task.sleep(nanoseconds: 150_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        let ack = try await client.sendCommand(
            .ping,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            preSharedKeyHex: sharedPSKHex,
            useFreshSession: true
        )
        XCTAssertEqual(ack.status, .executed)
        XCTAssertEqual(execCount.get(), 1)

        // Revoke and verify subsequent command is rejected
        try await store.revoke(id: recordId)
        do {
            _ = try await client.sendCommand(
                .ping,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                preSharedKeyHex: sharedPSKHex,
                useFreshSession: true
            )
            XCTFail("Expected revoked device to be rejected")
        } catch {
            // Expected rejection
        }
        XCTAssertEqual(execCount.get(), 1)
    }

    func testHandshakeServerDirectEnvelopeWithValidAndIncorrectPSK() async throws {
        let hostKC = InMemoryKeychainStore()
        let clientKC = InMemoryKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "direct.compat.host",
            displayName: "Compat Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: hostKC
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "direct.compat.client",
            displayName: "Compat iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone16,1",
            systemVersion: "18.0",
            preferSecureEnclave: false,
            keychain: clientKC
        )

        let store = TrustStore(keychain: hostKC, storageAccount: "test.server.direct.compat")
        let sharedPSKHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        let wrongPSKHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }

        try await store.addOrUpdate(TrustRecord(
            id: UUID(),
            peer: clientIdentity.identity,
            isRevoked: false,
            authorizedCapabilities: [.ping],
            preSharedKeyHex: sharedPSKHex
        ))

        let port: UInt16 = 5914
        let execCount = LockedCounter()
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-test4._tcp",
            hostIdentity: hostIdentity,
            trustStore: store
        ) { _, _ in
            execCount.increment()
            return .executed
        }
        try await server.start()
        defer { Task { await server.stop() } }
        try await Task.sleep(nanoseconds: 150_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        // Valid pairwise PSK with useFreshSession: false succeeds
        let ack = try await client.sendCommand(
            .ping,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            preSharedKeyHex: sharedPSKHex,
            useFreshSession: false
        )
        XCTAssertEqual(ack.status, .executed)
        XCTAssertEqual(execCount.get(), 1)

        // Incorrect PSK with useFreshSession: false fails
        do {
            _ = try await client.sendCommand(
                .ping,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                preSharedKeyHex: wrongPSKHex,
                useFreshSession: false
            )
            XCTFail("Expected direct envelope with incorrect PSK to fail")
        } catch {
            // Expected rejection
        }
        XCTAssertEqual(execCount.get(), 1)
    }

    // MARK: - F. Migration Retrieval Error & Safe Retry Regression Tests

    func testLegacyMigrationUnexpectedRetrieveErrorDoesNotOverwriteAndRetriesSafely() async throws {
        // Case 1: Existing matching PSK is temporarily inaccessible on load -> never overwritten, recovers cleanly
        let kc1 = InMemoryKeychainStore()
        let account1 = "test.migration.retrieve.err.match"
        let id1 = UUID()
        let pskAccount1 = "\(account1).psk.\(id1.uuidString)"
        let peer1 = makeSyntheticIdentity(displayName: "Phone 1", deviceType: .iPhone)
        let pskData1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        let peerJSON1 = try XCTUnwrap(String(data: try JSONEncoder().encode(peer1), encoding: .utf8))
        let legacyJSON1 = """
        [
          {
            "id": "\(id1.uuidString)",
            "peer": \(peerJSON1),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["lock_screen"],
            "preSharedKeyHex": "\(pskData1.hexString)"
          }
        ]
        """
        try kc1.save(data: XCTUnwrap(legacyJSON1.data(using: .utf8)), forAccount: account1)
        try kc1.save(data: pskData1, forAccount: pskAccount1)
        kc1.failOnRetrieveAccount = pskAccount1
        kc1.failOnUpdateAccount = pskAccount1 // Ensure save would fail if mistakenly attempted

        let store1 = TrustStore(keychain: kc1, storageAccount: account1)

        // Preserves inline PSK and fails closed on retrievePreSharedKey while Keychain is inaccessible
        let loaded1 = await store1.getRecord(id: id1)
        XCTAssertEqual(loaded1?.preSharedKeyHex, pskData1.hexString)
        let blockedPSK1 = await store1.retrievePreSharedKey(forPeerId: id1)
        XCTAssertNil(blockedPSK1)

        do {
            try await store1.updateLastSeen(id: id1, date: Date())
            XCTFail("Expected legacyMigrationFailed while retrieve fails")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .legacyMigrationFailed(id1))
        }

        // Recover retrieval: retry compares existing PSK, sees match, clears inline PSK without overwriting
        kc1.failOnRetrieveAccount = nil
        try await store1.updateLastSeen(id: id1, date: Date())
        let recoveredRecord1 = await store1.getRecord(id: id1)
        XCTAssertNil(recoveredRecord1?.preSharedKeyHex)
        let recoveredPSK1 = await store1.retrievePreSharedKey(forPeerId: id1)
        XCTAssertEqual(recoveredPSK1?.withUnsafeBytes { Data($0) }, pskData1)

        // Case 2: Existing mismatched PSK is temporarily inaccessible on load -> retry detects mismatch instead of overwriting!
        let kc2 = InMemoryKeychainStore()
        let account2 = "test.migration.retrieve.err.mismatch"
        let id2 = UUID()
        let pskAccount2 = "\(account2).psk.\(id2.uuidString)"
        let peer2 = makeSyntheticIdentity(displayName: "Phone 2", deviceType: .iPhone)
        let legacyPSK2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let existingDifferentPSK2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        let peerJSON2 = try XCTUnwrap(String(data: try JSONEncoder().encode(peer2), encoding: .utf8))
        let legacyJSON2 = """
        [
          {
            "id": "\(id2.uuidString)",
            "peer": \(peerJSON2),
            "pairedAt": 0,
            "lastSeenAt": 0,
            "isRevoked": false,
            "authorizedCapabilities": ["lock_screen"],
            "preSharedKeyHex": "\(legacyPSK2.hexString)"
          }
        ]
        """
        try kc2.save(data: XCTUnwrap(legacyJSON2.data(using: .utf8)), forAccount: account2)
        try kc2.save(data: existingDifferentPSK2, forAccount: pskAccount2)
        kc2.failOnRetrieveAccount = pskAccount2

        let store2 = TrustStore(keychain: kc2, storageAccount: account2)
        kc2.failOnRetrieveAccount = nil

        do {
            try await store2.updateLastSeen(id: id2, date: Date())
            XCTFail("Expected legacyPSKMismatch on retry")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .legacyPSKMismatch(id2))
        }
        // Existing PSK item must NOT have been overwritten by legacyPSK2
        XCTAssertEqual(try kc2.retrieve(forAccount: pskAccount2), existingDifferentPSK2)
        let blockedPSK2 = await store2.retrievePreSharedKey(forPeerId: id2)
        XCTAssertNil(blockedPSK2)
    }

    // MARK: - G. Initial Storage Load Failure & Rollback Quarantine Tests

    func testInaccessibleStorageBlocksOverwriteAndRecoversSafely() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.storage.inaccessible"
        let existingPeer = makeSyntheticIdentity(displayName: "Existing Mac", deviceType: .mac)
        let existingId = UUID()
        let existingPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try kc.save(data: existingPSK, forAccount: "\(account).psk.\(existingId.uuidString)")
        let existingRecord = TrustRecord(id: existingId, peer: existingPeer, authorizedCapabilities: [.ping])
        let originalData = try JSONEncoder().encode([existingRecord])
        try kc.save(data: originalData, forAccount: account)

        // Simulate Keychain temporarily locked/inaccessible on TrustStore init
        kc.failOnRetrieveAccount = account
        let store = TrustStore(keychain: kc, storageAccount: account)

        // Mutations must fail and NEVER overwrite existing stored records
        let newPeer = makeSyntheticIdentity(displayName: "New iPhone", deviceType: .iPhone)
        let newRecord = TrustRecord(
            id: UUID(),
            peer: newPeer,
            preSharedKeyHex: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        )
        do {
            try await store.addOrUpdate(newRecord)
            XCTFail("Expected storageRetrievalFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .storageRetrievalFailed)
        }

        // Recover Keychain access: verify original stored data was not overwritten, then retry mutation
        kc.failOnRetrieveAccount = nil
        XCTAssertEqual(try kc.retrieve(forAccount: account), originalData)
        try await store.addOrUpdate(newRecord)

        let all = await store.allRecords()
        XCTAssertEqual(all.count, 2)
        let existingTrusted = await store.isDeviceTrusted(publicKeyHex: existingPeer.publicKeyHex)
        let newTrusted = await store.isDeviceTrusted(publicKeyHex: newPeer.publicKeyHex)
        XCTAssertTrue(existingTrusted)
        XCTAssertTrue(newTrusted)
    }

    func testCorruptedStorageBlocksMutationsAndPreservesStoredData() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.storage.corrupted"
        let corruptedBytes = Data("not-valid-truststore-json{{{".utf8)
        try kc.save(data: corruptedBytes, forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)
        let allOnLoad = await store.allRecords()
        XCTAssertTrue(allOnLoad.isEmpty)

        let candidate = TrustRecord(
            id: UUID(),
            peer: makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone),
            preSharedKeyHex: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }
        )
        for op: () async throws -> Void in [
            { try await store.addOrUpdate(candidate) },
            { try await store.remove(id: candidate.id) },
            { try await store.revoke(id: candidate.id) },
            { try await store.removeAll() }
        ] {
            do {
                try await op()
                XCTFail("Expected storageCorrupted")
            } catch let err as TrustStore.TrustStoreError {
                XCTAssertEqual(err, .storageCorrupted)
            }
        }
        XCTAssertEqual(try kc.retrieve(forAccount: account), corruptedBytes)
    }

    func testQuarantinedRecordPreservesQuarantineAfterFailedUpdate() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.quarantine.preserved"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let peer = makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone)
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1.hexString))

        // Force rollback failure to quarantine id
        kc.failOnSaveAccount = account
        kc.failOnUpdateAttempt[pskAccount] = 2
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2.hexString))
            XCTFail("Expected rollbackFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .rollbackFailed(id))
        }
        kc.failOnUpdateAttempt.removeAll()
        let quarantinedPSK = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(quarantinedPSK)

        // Subsequent failed update (with nil PSK) must preserve quarantine rather than clearing failedRollbackRecordIds
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: nil))
            XCTFail("Expected simulatedWriteFailure")
        } catch {
            // Expected save failure
        }
        kc.failOnSaveAccount = nil

        let stillQuarantined = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(stillQuarantined)
    }

    func testQuarantinedRecordPersistsAcrossRestartAndClearsOnRePairing() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.quarantine.restart"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let peer = makeSyntheticIdentity(displayName: "Phone", deviceType: .iPhone)
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk3 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1.hexString))

        kc.failOnSaveAccount = account
        kc.failOnUpdateAttempt[pskAccount] = 2
        do {
            try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk2.hexString))
            XCTFail("Expected rollbackFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .rollbackFailed(id))
        }
        kc.failOnUpdateAttempt.removeAll()
        kc.failOnSaveAccount = nil

        // Simulate full process restart: new TrustStore instance loading from same Keychain
        let restartedStore = TrustStore(keychain: kc, storageAccount: account)
        let pskAfterRestart = await restartedStore.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(pskAfterRestart)

        // Valid re-pairing clears quarantine and persists cleanly across subsequent restart
        try await restartedStore.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk3.hexString))
        let pskAfterRePair = await restartedStore.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(pskAfterRePair?.withUnsafeBytes { Data($0) }, psk3)

        let restartedStore2 = TrustStore(keychain: kc, storageAccount: account)
        let pskAfterSecondRestart = await restartedStore2.retrievePreSharedKey(forPeerId: id)
        XCTAssertEqual(pskAfterSecondRestart?.withUnsafeBytes { Data($0) }, psk3)
    }

    func testDeletePreSharedKeyFailureIsObservableAndRetriesSafely() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.psk.delete.retry"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let peer = makeSyntheticIdentity(displayName: "Revoked Peer", deviceType: .iPhone)
        let id = UUID()
        let pskAccount = "\(account).psk.\(id.uuidString)"
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(id: id, peer: peer, preSharedKeyHex: psk1.hexString))

        kc.failOnDeleteAccount = pskAccount
        try await store.revoke(id: id)

        let pendingAfterRevoke = await store.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterRevoke.contains(id))
        let directDeleteResult = await store.deletePreSharedKey(forPeerId: id)
        XCTAssertFalse(directDeleteResult)
        let blockedPSK = await store.retrievePreSharedKey(forPeerId: id)
        XCTAssertNil(blockedPSK)

        // Recover Keychain deletion and trigger another store save; pending orphaned PSK must be cleaned up
        kc.failOnDeleteAccount = nil
        let otherPeer = makeSyntheticIdentity(displayName: "Other Peer", deviceType: .mac)
        try await store.addOrUpdate(TrustRecord(id: UUID(), peer: otherPeer, preSharedKeyHex: psk1.hexString))

        let pendingAfterRetry = await store.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterRetry.isEmpty)
        XCTAssertFalse(kc.contains(account: pskAccount))
    }

    // MARK: - H. Persistent PSK Deletion Journal Tests

    func testFailedPSKDeletionPersistsJournalAndRecoversAcrossRestartAndClearsOnRetry() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.journal.persist.restart"
        let journalAccount = "\(account).psk_deletion_journal"
        let store1 = TrustStore(keychain: kc, storageAccount: account)
        let id1 = UUID()
        let id2 = UUID()
        let psk1 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let psk2 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store1.addOrUpdate(TrustRecord(id: id1, peer: makeSyntheticIdentity(displayName: "Peer1", deviceType: .iPhone), preSharedKeyHex: psk1.hexString))
        try await store1.addOrUpdate(TrustRecord(id: id2, peer: makeSyntheticIdentity(displayName: "Peer2", deviceType: .mac), preSharedKeyHex: psk2.hexString))

        // Fail deletion for both id1 and id2 simultaneously
        kc.failOnDeleteAccounts = [
            "\(account).psk.\(id1.uuidString)",
            "\(account).psk.\(id2.uuidString)"
        ]
        try await store1.revoke(id: id1)
        try await store1.remove(id: id2)

        // 1. Journal persisted with only UUIDs (never PSK material)
        let journalData = try kc.retrieve(forAccount: journalAccount)
        let journalString = String(data: journalData, encoding: .utf8) ?? ""
        XCTAssertFalse(journalString.contains(psk1.hexString))
        XCTAssertFalse(journalString.contains(psk2.hexString))
        let persistedIds = Set(try JSONDecoder().decode([UUID].self, from: journalData))
        XCTAssertEqual(persistedIds, [id1, id2])

        // 2. Restart recovers pending IDs
        let restartedStore = TrustStore(keychain: kc, storageAccount: account)
        let recoveredPending = await restartedStore.pendingPSKDeletionIds()
        XCTAssertEqual(recoveredPending, [id1, id2])
        let blocked1 = await restartedStore.retrievePreSharedKey(forPeerId: id1)
        let blocked2 = await restartedStore.retrievePreSharedKey(forPeerId: id2)
        XCTAssertNil(blocked1)
        XCTAssertNil(blocked2)

        // 3 & 4. Restore Keychain access; subsequent store save retries and clears persistent journal
        kc.failOnDeleteAccounts.removeAll()
        let peer3 = makeSyntheticIdentity(displayName: "Peer3", deviceType: .iPhone)
        try await restartedStore.addOrUpdate(TrustRecord(id: UUID(), peer: peer3, preSharedKeyHex: psk1.hexString))

        let pendingAfterRecovery = await restartedStore.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterRecovery.isEmpty)
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(id1.uuidString)"))
        XCTAssertFalse(kc.contains(account: "\(account).psk.\(id2.uuidString)"))
        XCTAssertFalse(kc.contains(account: journalAccount))
    }

    func testSameUUIDRePairingFailsClosedWhileOldDeletionPendingAndProtectsNewPSK() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.journal.repairing"
        let store1 = TrustStore(keychain: kc, storageAccount: account)
        let sharedId = UUID()
        let pskAccount = "\(account).psk.\(sharedId.uuidString)"
        let oldPeer = makeSyntheticIdentity(displayName: "Old Peer", deviceType: .iPhone)
        let oldPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let newPSK = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        try await store1.addOrUpdate(TrustRecord(id: sharedId, peer: oldPeer, preSharedKeyHex: oldPSK.hexString))
        kc.failOnDeleteAccount = pskAccount
        try await store1.remove(id: sharedId)

        // Restart while old deletion is still failing
        let restartedStore = TrustStore(keychain: kc, storageAccount: account)
        let newPeer = makeSyntheticIdentity(displayName: "Re-paired Peer", deviceType: .iPhone)
        do {
            try await restartedStore.addOrUpdate(TrustRecord(id: sharedId, peer: newPeer, preSharedKeyHex: newPSK.hexString))
            XCTFail("Expected pendingPSKDeletionFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .pendingPSKDeletionFailed(sharedId))
        }
        // Old PSK was not overwritten and pending journal entry was not blindly cleared
        XCTAssertEqual(try kc.retrieve(forAccount: pskAccount), oldPSK)
        let stillPending = await restartedStore.pendingPSKDeletionIds()
        XCTAssertEqual(stillPending, [sharedId])

        // Restore deletion capability, re-pair with same UUID, and trigger subsequent retry
        kc.failOnDeleteAccount = nil
        try await restartedStore.addOrUpdate(TrustRecord(id: sharedId, peer: newPeer, preSharedKeyHex: newPSK.hexString))

        let pendingAfterRePair = await restartedStore.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterRePair.isEmpty)
        let retrievedNewPSK = await restartedStore.retrievePreSharedKey(forPeerId: sharedId)
        XCTAssertEqual(retrievedNewPSK?.withUnsafeBytes { Data($0) }, newPSK)

        // Trigger another store save + restart: newly provisioned PSK must NEVER be deleted
        try await restartedStore.addOrUpdate(TrustRecord(id: UUID(), peer: makeSyntheticIdentity(displayName: "Other", deviceType: .mac), preSharedKeyHex: oldPSK.hexString))
        let restartedStore2 = TrustStore(keychain: kc, storageAccount: account)
        let persistedNewPSK = await restartedStore2.retrievePreSharedKey(forPeerId: sharedId)
        XCTAssertEqual(persistedNewPSK?.withUnsafeBytes { Data($0) }, newPSK)
    }

    func testDeletionJournalRetrievalFailureAndCorruptionFailClosedAndIdempotentRetries() async throws {
        // 6. Journal retrieval failure does not silently become an empty journal
        let kc1 = InMemoryKeychainStore()
        let account1 = "test.journal.retrieve.fail"
        let journal1 = "\(account1).psk_deletion_journal"
        let id1 = UUID()
        try kc1.save(data: try JSONEncoder().encode([id1]), forAccount: journal1)
        kc1.failOnRetrieveAccount = journal1

        let store1 = TrustStore(keychain: kc1, storageAccount: account1)
        let candidate = TrustRecord(id: UUID(), peer: makeSyntheticIdentity(displayName: "Peer", deviceType: .iPhone), preSharedKeyHex: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString })
        do {
            try await store1.addOrUpdate(candidate)
            XCTFail("Expected storageRetrievalFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .storageRetrievalFailed)
        }

        // Recover journal retrieval: pending ID is recovered and cleared idempotently when PSK is absent
        kc1.failOnRetrieveAccount = nil
        try await store1.addOrUpdate(candidate)
        let pending1 = await store1.pendingPSKDeletionIds()
        XCTAssertTrue(pending1.isEmpty)
        XCTAssertFalse(kc1.contains(account: journal1))

        // 7. Corrupted journal data blocks unsafe mutations
        let kc2 = InMemoryKeychainStore()
        let account2 = "test.journal.corrupt"
        let journal2 = "\(account2).psk_deletion_journal"
        let corruptedBytes = Data("corrupt-journal-{{{".utf8)
        try kc2.save(data: corruptedBytes, forAccount: journal2)
        let store2 = TrustStore(keychain: kc2, storageAccount: account2)
        do {
            try await store2.addOrUpdate(candidate)
            XCTFail("Expected storageCorrupted")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .storageCorrupted)
        }
        XCTAssertEqual(try kc2.retrieve(forAccount: journal2), corruptedBytes)

        // 8. Journal persistence failure is surfaced and handled fail-closed
        let kc3 = InMemoryKeychainStore()
        let account3 = "test.journal.save.fail"
        let journal3 = "\(account3).psk_deletion_journal"
        let store3 = TrustStore(keychain: kc3, storageAccount: account3)
        let id3 = UUID()
        let psk3 = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try await store3.addOrUpdate(TrustRecord(id: id3, peer: makeSyntheticIdentity(displayName: "Peer3", deviceType: .iPhone), preSharedKeyHex: psk3.hexString))

        kc3.failOnDeleteAccount = "\(account3).psk.\(id3.uuidString)"
        kc3.failOnSaveAccount = journal3
        do {
            try await store3.revoke(id: id3)
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }
        let pending3 = await store3.pendingPSKDeletionIds()
        XCTAssertEqual(pending3, [id3])
        let blocked3 = await store3.retrievePreSharedKey(forPeerId: id3)
        XCTAssertNil(blocked3)

        // 9. Repeated deletion retries are idempotent even when item is already absent
        kc3.failOnDeleteAccount = nil
        kc3.failOnSaveAccount = nil
        let retry1 = await store3.deletePreSharedKey(forPeerId: id3)
        let retry2 = await store3.deletePreSharedKey(forPeerId: id3)
        XCTAssertTrue(retry1)
        XCTAssertTrue(retry2)
        let pendingAfterIdempotentRetries = await store3.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterIdempotentRetries.isEmpty)
        XCTAssertFalse(kc3.contains(account: journal3))
    }

    // MARK: - I. Metadata Transaction Consistency & PSK Write Guard Tests

    func testPostCommitJournalFailureDoesNotDesynchronizeMetadataOrPSKsAcrossMutationsAndRestarts() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.tx.consistency"
        let journalAccount = "\(account).psk_deletion_journal"
        let store = TrustStore(keychain: kc, storageAccount: account)

        // Seed a pending deletion journal entry for idPending
        let idPending = UUID()
        let pskPending = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try await store.addOrUpdate(TrustRecord(id: idPending, peer: makeSyntheticIdentity(displayName: "Pending", deviceType: .iPhone), preSharedKeyHex: pskPending.hexString))
        kc.failOnDeleteAccount = "\(account).psk.\(idPending.uuidString)"
        try await store.remove(id: idPending)

        // Force post-commit journal deletion failure when clearing the last pending ID
        kc.failOnDeleteAccount = journalAccount

        // 1. addOrUpdate commits recA + pskA, surfaces deletionJournalPersistenceFailed, keeps in-memory/Keychain consistent
        let recAId = UUID()
        let peerA = makeSyntheticIdentity(displayName: "PeerA", deviceType: .iPhone)
        let pskA = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let recA = TrustRecord(id: recAId, peer: peerA, preSharedKeyHex: pskA.hexString)
        do {
            try await store.addOrUpdate(recA)
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }
        let trustedA = await store.isDeviceTrusted(publicKeyHex: peerA.publicKeyHex)
        let retrievedPSKA = await store.retrievePreSharedKey(forPeerId: recAId)
        XCTAssertTrue(trustedA)
        XCTAssertEqual(retrievedPSKA?.withUnsafeBytes { Data($0) }, pskA)

        // Restart check after addOrUpdate post-commit journal error
        let restarted1 = TrustStore(keychain: kc, storageAccount: account)
        let restartedTrustedA = await restarted1.isDeviceTrusted(publicKeyHex: peerA.publicKeyHex)
        let restartedPSKA = await restarted1.retrievePreSharedKey(forPeerId: recAId)
        XCTAssertTrue(restartedTrustedA)
        XCTAssertEqual(restartedPSKA?.withUnsafeBytes { Data($0) }, pskA)

        // 2. updateLastSeen commits timestamp in memory and Keychain despite post-commit journal failure
        let updatedDate = Date(timeIntervalSince1970: 1_800_000_000)
        do {
            try await restarted1.updateLastSeen(id: recAId, date: updatedDate)
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }
        let inMemRecA = await restarted1.getRecord(id: recAId)
        XCTAssertEqual(inMemRecA?.lastSeenAt.timeIntervalSince1970 ?? 0, updatedDate.timeIntervalSince1970, accuracy: 0.001)
        let restarted2 = TrustStore(keychain: kc, storageAccount: account)
        let persistedRecA = await restarted2.getRecord(id: recAId)
        XCTAssertEqual(persistedRecA?.lastSeenAt.timeIntervalSince1970 ?? 0, updatedDate.timeIntervalSince1970, accuracy: 0.001)

        // 3. revoke commits revocation in memory and Keychain (never un-revoked in memory) despite post-commit journal failure
        do {
            try await restarted2.revoke(id: recAId)
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }
        let trustedAfterRevoke = await restarted2.isDeviceTrusted(publicKeyHex: peerA.publicKeyHex)
        let revokedRecA = await restarted2.getRecord(id: recAId)
        let pskAfterRevoke = await restarted2.retrievePreSharedKey(forPeerId: recAId)
        XCTAssertFalse(trustedAfterRevoke)
        XCTAssertEqual(revokedRecA?.isRevoked, true)
        XCTAssertNil(pskAfterRevoke)
        let restarted3 = TrustStore(keychain: kc, storageAccount: account)
        let restartedRevoked = await restarted3.getRecord(id: recAId)
        XCTAssertEqual(restartedRevoked?.isRevoked, true)

        // 4. remove commits removal in memory and Keychain despite post-commit journal failure
        do {
            try await restarted3.remove(id: recAId)
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }
        let removedInMem = await restarted3.getRecord(id: recAId)
        XCTAssertNil(removedInMem)
        let restarted4 = TrustStore(keychain: kc, storageAccount: account)
        let removedOnRestart = await restarted4.getRecord(id: recAId)
        XCTAssertNil(removedOnRestart)
    }

    func testSavePreSharedKeyCannotBypassPendingDeletionOrStoreLoadFailure() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.savepsk.invariant"
        let store = TrustStore(keychain: kc, storageAccount: account)
        let peerId = UUID()
        let pskAccount = "\(account).psk.\(peerId.uuidString)"
        let oldPSK = SymmetricKey(size: .bits256)
        let newPSK = SymmetricKey(size: .bits256)
        let oldData = oldPSK.withUnsafeBytes { Data($0) }
        let newData = newPSK.withUnsafeBytes { Data($0) }

        try await store.addOrUpdate(TrustRecord(
            id: peerId,
            peer: makeSyntheticIdentity(displayName: "Peer", deviceType: .iPhone),
            preSharedKeyHex: oldData.hexString
        ))

        kc.failOnDeleteAccount = pskAccount
        try await store.remove(id: peerId)

        // Direct call to public savePreSharedKey while pending deletion fails cannot overwrite old PSK or clear journal
        do {
            try await store.savePreSharedKey(newPSK, forPeerId: peerId)
            XCTFail("Expected pendingPSKDeletionFailed")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .pendingPSKDeletionFailed(peerId))
        }
        XCTAssertEqual(try kc.retrieve(forAccount: pskAccount), oldData)
        let pending = await store.pendingPSKDeletionIds()
        XCTAssertEqual(pending, [peerId])

        // Corrupted/inaccessible store also blocks direct savePreSharedKey calls
        kc.failOnDeleteAccount = nil
        let kcFail = InMemoryKeychainStore()
        let failAccount = "test.savepsk.corrupt"
        try kcFail.save(data: Data("bad-json{{{".utf8), forAccount: failAccount)
        let corruptStore = TrustStore(keychain: kcFail, storageAccount: failAccount)
        do {
            try await corruptStore.savePreSharedKey(newPSK, forPeerId: UUID())
            XCTFail("Expected storageCorrupted")
        } catch let err as TrustStore.TrustStoreError {
            XCTAssertEqual(err, .storageCorrupted)
        }

        // Once old deletion succeeds, savePreSharedKey resolves the journal entry and writes newPSK safely
        try await store.savePreSharedKey(newPSK, forPeerId: peerId)
        let pendingAfterSave = await store.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterSave.isEmpty)
        XCTAssertEqual(try kc.retrieve(forAccount: pskAccount), newData)
    }

    func testRemoveAllPreservesMetadataDeletionAndSurvivesJournalCleanupFailureAcrossRestart() async throws {
        let kc = InMemoryKeychainStore()
        let account = "test.removeall.journal.fail"
        let journalAccount = "\(account).psk_deletion_journal"
        let store = TrustStore(keychain: kc, storageAccount: account)

        // 1. Create a trusted peer and store its PSK
        let peerId = UUID()
        let peer = makeSyntheticIdentity(displayName: "Peer", deviceType: .iPhone)
        let pskAccount = "\(account).psk.\(peerId.uuidString)"
        let psk = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try await store.addOrUpdate(TrustRecord(id: peerId, peer: peer, preSharedKeyHex: psk.hexString))

        // 2. Cause PSK deletion to fail so its UUID enters the persistent deletion journal
        kc.failOnDeleteAccount = pskAccount
        try await store.revoke(id: peerId)
        let pendingAfterRevoke = await store.pendingPSKDeletionIds()
        XCTAssertEqual(pendingAfterRevoke, [peerId])
        XCTAssertTrue(kc.contains(account: journalAccount))

        // 3. Restore PSK deletion, but force deletion-journal cleanup to fail during removeAll()
        kc.failOnDeleteAccount = journalAccount
        do {
            try await store.removeAll()
            XCTFail("Expected deletionJournalPersistenceFailed")
        } catch let err as TrustStore.TrustStoreError {
            // 4. Verify removeAll() reports the journal failure
            XCTAssertEqual(err, .deletionJournalPersistenceFailed)
        }

        // 5. Verify trust metadata remains deleted in memory and in Keychain
        let inMemoryAfterRemoveAll = await store.allRecords()
        XCTAssertTrue(inMemoryAfterRemoveAll.isEmpty)
        XCTAssertFalse(kc.contains(account: account))
        XCTAssertFalse(kc.contains(account: pskAccount))

        // 6. Simulate application restart with a new TrustStore instance
        let restartedStore = TrustStore(keychain: kc, storageAccount: account)

        // 7. Verify the pending deletion journal entry survives
        let recordsAfterRestart = await restartedStore.allRecords()
        let pendingAfterRestart = await restartedStore.pendingPSKDeletionIds()
        XCTAssertTrue(recordsAfterRestart.isEmpty)
        XCTAssertEqual(pendingAfterRestart, [peerId])

        // 8. Restore Keychain access and verify pending deletion retries and clears safely
        kc.failOnDeleteAccount = nil
        let cleared = await restartedStore.deletePreSharedKey(forPeerId: peerId)
        XCTAssertTrue(cleared)
        let pendingAfterCleanup = await restartedStore.pendingPSKDeletionIds()
        XCTAssertTrue(pendingAfterCleanup.isEmpty)
        XCTAssertFalse(kc.contains(account: journalAccount))
    }
}
