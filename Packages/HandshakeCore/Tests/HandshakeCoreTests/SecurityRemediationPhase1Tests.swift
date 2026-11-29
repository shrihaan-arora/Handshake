import XCTest
import CryptoKit
@testable import HandshakeCore

private final class InMemoryKeychainStore: KeychainStoring, @unchecked Sendable {
    enum MockError: Error {
        case simulatedWriteFailure
        case simulatedDeleteFailure
    }

    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    var failOnSaveAccount: String?
    var failOnDeleteAccount: String?

    func save(data: Data, forAccount account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if failOnSaveAccount == account {
            throw MockError.simulatedWriteFailure
        }
        storage[account] = data
    }

    func retrieve(forAccount account: String) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let data = storage[account] else {
            throw KeychainManager.KeychainError.itemNotFound
        }
        return data
    }

    func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if failOnDeleteAccount == account {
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

    func testLegacyPartialRevocationFailsClosedOnLoad() async {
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
            isRevoked: false
        )
        try? kc.save(data: try JSONEncoder().encode([revokedRec, activeSibling]), forAccount: account)

        let store = TrustStore(keychain: kc, storageAccount: account)
        let trusted = await store.isDeviceTrusted(publicKeyHex: keyHex)
        let record = await store.getRecord(publicKeyHex: keyHex)
        XCTAssertFalse(trusted)
        XCTAssertEqual(record?.isRevoked, true)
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
}
