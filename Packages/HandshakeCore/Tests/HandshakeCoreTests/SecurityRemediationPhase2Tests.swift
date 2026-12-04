import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

final class SecurityRemediationPhase2Tests: XCTestCase {

    private final class InMemoryKeychain: KeychainStoring, @unchecked Sendable {
        private let lock = NSLock()
        private var store: [String: Data] = [:]

        func save(data: Data, forAccount account: String) throws {
            lock.lock(); defer { lock.unlock() }
            store[account] = data
        }

        func retrieve(forAccount account: String) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let d = store[account] else { throw KeychainManager.KeychainError.itemNotFound }
            return d
        }

        func delete(account: String) throws {
            lock.lock(); defer { lock.unlock() }
            store.removeValue(forKey: account)
        }

        func contains(account: String) -> Bool {
            lock.lock(); defer { lock.unlock() }
            return store[account] != nil
        }
    }

    private func makeTestDB() throws -> (DatabaseManager, CommandLogRepository, PairingEventRepository, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hs-p2-sec-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dbURL = dir.appendingPathComponent("test.sqlite")
        let db = try DatabaseManager(path: dbURL.path)
        return (db, CommandLogRepository(dbManager: db), PairingEventRepository(dbManager: db), dir)
    }

    // MARK: - 1. TCP CommandAcknowledgment Pinning, CommandId, and Freshness

    func testTCPClientRejectsUnpinnedWrongCommandIdAndStaleAcknowledgment() async throws {
        let trustedHost = try CryptoIdentity.createNew(label: "p2.host", displayName: "Trusted Mac", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let attackerHost = try CryptoIdentity.createNew(label: "p2.attacker", displayName: "Evil Mac", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let client = try CryptoIdentity.createNew(label: "p2.client", displayName: "iPhone", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)

        enum AckMode: Sendable { case unpinnedKey, wrongCommandId, staleTimestamp }

        func runCase(_ mode: AckMode, port: UInt16) async throws {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
            let queue = DispatchQueue(label: "p2.ack.\(port)")

            listener.newConnectionHandler = { conn in
                conn.start(queue: queue)
                Task {
                    defer { conn.cancel() }
                    let initData = try await NetworkFraming.receive(from: conn, timeoutSeconds: 5.0)
                    let sessionInit = try JSONDecoder().decode(SessionInitiation.self, from: initData)

                    let hostEph = EphemeralKeyExchange()
                    let placeholder = SessionResponse(id: sessionInit.id, hostIdentity: trustedHost.identity, hostEphemeralPublicKeyHex: hostEph.publicKeyHex)
                    let sig = try trustedHost.sign(data: placeholder.signablePayload)
                    let resp = SessionResponse(id: sessionInit.id, timestampMilliseconds: placeholder.timestampMilliseconds, hostIdentity: trustedHost.identity, hostEphemeralPublicKeyHex: hostEph.publicKeyHex, signatureHex: sig.hexString)
                    try await NetworkFraming.send(data: try JSONEncoder().encode(resp), over: conn)

                    let envData = try await NetworkFraming.receive(from: conn, timeoutSeconds: 5.0)
                    let env = try JSONDecoder().decode(CommandEnvelope.self, from: envData)
                    let shared = try hostEph.computeSharedSecret(peerEphemeralPublicKeyHex: sessionInit.clientEphemeralPublicKeyHex)
                    let transcript = sessionInit.signablePayload + resp.signablePayload
                    let keys = SessionKeyDerivation.deriveKeys(sharedSecret: shared, sessionId: sessionInit.id, transcript: transcript, masterPSK: psk)
                    let counter = SequenceCounter()
                    let cmd = try await SecureChannel.open(
                        envelope: env,
                        sessionKey: keys.clientToHostKey,
                        trustedSenderPublicKeyHex: client.identity.publicKeyHex,
                        expectedRecipientPublicKeyHex: trustedHost.identity.publicKeyHex,
                        sequenceCounter: counter,
                        expectedNonceSalt: keys.clientNonceSalt
                    )

                    let ackSigner: CryptoIdentity
                    let ackCmdId: UUID
                    let ackTs: Int64
                    let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                    switch mode {
                    case .unpinnedKey:
                        ackSigner = attackerHost
                        ackCmdId = cmd.id
                        ackTs = nowMs
                    case .wrongCommandId:
                        ackSigner = trustedHost
                        ackCmdId = UUID()
                        ackTs = nowMs
                    case .staleTimestamp:
                        ackSigner = trustedHost
                        ackCmdId = cmd.id
                        ackTs = nowMs - 120_000
                    }

                    let ackPlaceholder = CommandAcknowledgment(commandId: ackCmdId, status: .executed, timestampMilliseconds: ackTs, hostIdentity: ackSigner.identity)
                    let ackSig = try ackSigner.sign(data: ackPlaceholder.signablePayload)
                    let ack = CommandAcknowledgment(commandId: ackCmdId, status: .executed, timestampMilliseconds: ackTs, hostIdentity: ackSigner.identity, signatureHex: ackSig.hexString)
                    try await NetworkFraming.send(data: try JSONEncoder().encode(ack), over: conn)
                }
            }
            listener.start(queue: queue)
            defer { listener.cancel() }
            try await Task.sleep(nanoseconds: 100_000_000)

            let hc = HandshakeClient(clientIdentity: client)
            let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
            do {
                _ = try await hc.sendCommand(.ping, to: endpoint, trustedHostPublicKeyHex: trustedHost.identity.publicKeyHex, masterPSK: psk, useFreshSession: true)
                XCTFail("Expected invalidAcknowledgment for mode \(mode)")
            } catch HandshakeClient.ClientError.invalidAcknowledgment {
                // Expected
            }
        }

        try await runCase(.unpinnedKey, port: 5971)
        try await runCase(.wrongCommandId, port: 5972)
        try await runCase(.staleTimestamp, port: 5973)
    }

    // MARK: - 2. Pre-Auth Audit DB Pollution

    func testPreAuthPairingAndSessionRejectionsDoNotPolluteAuditDB() async throws {
        let kc = InMemoryKeychain()
        let host = try CryptoIdentity.createNew(label: "p2.db.host", displayName: "DB Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let attacker = try CryptoIdentity.createNew(label: "p2.db.attacker", displayName: "EvilSpoofedDevice", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let trustStore = TrustStore(keychain: kc, storageAccount: "p2.db.ts")
        let (_, cmdRepo, pairRepo, dir) = try makeTestDB()
        defer { try? FileManager.default.removeItem(at: dir) }

        let port: UInt16 = 5974
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-p2db._tcp",
            hostIdentity: host,
            trustStore: trustStore,
            commandLogRepository: cmdRepo,
            pairingEventRepository: pairRepo,
            executionHandler: { _, _ in .executed }
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
        let hc = HandshakeClient(clientIdentity: attacker)
        let psk = SymmetricKey(size: .bits256)

        // 1. Unauthenticated SessionInitiation (unknown peer)
        for _ in 0..<5 {
            _ = try? await hc.sendCommand(.ping, to: endpoint, trustedHostPublicKeyHex: host.identity.publicKeyHex, masterPSK: psk, useFreshSession: true)
        }

        // 2. Unauthenticated PairingRequest with no active pairing session
        let conn = NWConnection(to: endpoint, using: .tcp)
        conn.start(queue: DispatchQueue(label: "p2.db.pair"))
        defer { conn.cancel() }
        let eph = EphemeralKeyExchange()
        let req = PairingRequest(invitationId: UUID(), clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: eph.publicKeyHex, nonceProofHex: "deadbeef")
        try await NetworkFraming.send(data: try JSONEncoder().encode(req), over: conn)
        _ = try? await NetworkFraming.receive(from: conn, timeoutSeconds: 2.0)

        let cmdLogs = try cmdRepo.fetchRecent(limit: 100)
        let pairEvents = try pairRepo.fetchRecent(limit: 100)
        XCTAssertTrue(cmdLogs.isEmpty, "Pre-auth rejections must not insert into command_logs; got \(cmdLogs.count)")
        XCTAssertTrue(pairEvents.isEmpty, "Pre-auth pairing requests must not insert into pairing_events; got \(pairEvents.count)")
    }

    // MARK: - 3. Unauthenticated PairingRequest Must Not Destroy Active Session or Overwrite SAS

    func testUnauthenticatedAndConcurrentPairingRequestsDoNotDestroyOrOverwriteActiveSession() async throws {
        let kc = InMemoryKeychain()
        let host = try CryptoIdentity.createNew(label: "p2.pair.host", displayName: "Pair Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let legit = try CryptoIdentity.createNew(label: "p2.pair.legit", displayName: "Legit iPhone", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let attacker = try CryptoIdentity.createNew(label: "p2.pair.attacker", displayName: "Attacker", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let trustStore = TrustStore(keychain: kc, storageAccount: "p2.pair.ts")

        let port: UInt16 = 5975
        let server = HandshakeServer(port: port, serviceType: "_hs-p2pair._tcp", hostIdentity: host, trustStore: trustStore) { _, _ in .executed }
        try await server.start()
        defer { Task { await server.stop() } }

        let session = HostPairingSession(hostIdentity: host, localPort: port, serviceName: "Pair Host", hostAddress: "127.0.0.1")
        let invitation = session.invitation
        await server.setActivePairingSession(session) { _, _ in true }

        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)

        // Attacker sends bogus PairingRequest with wrong invitationId
        let attackerConn = NWConnection(to: endpoint, using: .tcp)
        attackerConn.start(queue: DispatchQueue(label: "p2.pair.atk"))
        defer { attackerConn.cancel() }
        let atkEph = EphemeralKeyExchange()
        let badReq = PairingRequest(invitationId: UUID(), clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: atkEph.publicKeyHex, nonceProofHex: "bad")
        try await NetworkFraming.send(data: try JSONEncoder().encode(badReq), over: attackerConn)
        _ = try? await NetworkFraming.receive(from: attackerConn, timeoutSeconds: 2.0)

        // Legitimate client must STILL be able to pair using the untouched active session
        let clientTrustStore = TrustStore(keychain: kc, storageAccount: "p2.pair.client.ts")
        let hc = HandshakeClient(clientIdentity: legit)
        let established = try await hc.pair(with: invitation, trustStore: clientTrustStore, onSASDerived: { _ in true })
        XCTAssertEqual(established.peer.id, host.identity.id)

        // Concurrent request overwrite check on HostPairingSession directly
        let session2 = HostPairingSession(hostIdentity: host, localPort: port, serviceName: "Pair Host", hostAddress: "127.0.0.1")
        let inv2 = session2.invitation
        let legitEph = EphemeralKeyExchange()
        let legitReq = PairingRequest(invitationId: inv2.id, clientIdentity: legit.identity, clientEphemeralPublicKeyHex: legitEph.publicKeyHex, nonceProofHex: inv2.nonce)
        _ = try await session2.processRequest(legitReq)

        let secondReq = PairingRequest(invitationId: inv2.id, clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: atkEph.publicKeyHex, nonceProofHex: inv2.nonce)
        do {
            _ = try await session2.processRequest(secondReq)
            XCTFail("Expected concurrent PairingRequest to be rejected without overwriting active request")
        } catch {
            // Expected
        }
    }

    // MARK: - 4. Pre-Auth SessionInitiation Flood Must Not Evict Valid Session IDs

    func testPreAuthSessionInitFloodDoesNotEvictValidSessionId() async throws {
        let kc = InMemoryKeychain()
        let host = try CryptoIdentity.createNew(label: "p2.flood.host", displayName: "Flood Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let legit = try CryptoIdentity.createNew(label: "p2.flood.legit", displayName: "Legit iPhone", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let attacker = try CryptoIdentity.createNew(label: "p2.flood.attacker", displayName: "Attacker", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "p2.flood.ts")
        try await trustStore.addOrUpdate(TrustRecord(peer: legit.identity, authorizedCapabilities: [.sleep], preSharedKeyHex: pskHex))

        let bleHost = BLEPeripheralHost(hostIdentity: host, trustStore: trustStore) { _, _ in .executed }

        // Legitimate client establishes a valid SessionInitiation S1
        let s1Id = UUID()
        let legitEph = EphemeralKeyExchange()
        let s1Placeholder = SessionInitiation(id: s1Id, clientIdentity: legit.identity, clientEphemeralPublicKeyHex: legitEph.publicKeyHex)
        let s1Sig = try legit.sign(data: s1Placeholder.signablePayload)
        let s1 = SessionInitiation(id: s1Id, timestampMilliseconds: s1Placeholder.timestampMilliseconds, clientIdentity: legit.identity, clientEphemeralPublicKeyHex: legitEph.publicKeyHex, signatureHex: s1Sig.hexString)
        let s1Data = try JSONEncoder().encode(s1)

        final class ResponseBox: @unchecked Sendable {
            var count = 0
        }
        let s1Resp = ResponseBox()
        await bleHost.processInboundFrame(s1Data, fromCentralId: UUID()) { _ in s1Resp.count += 1 }
        XCTAssertEqual(s1Resp.count, 1)

        // Attacker floods 1,050 unauthenticated SessionInitiations with random UUIDs
        let atkEph = EphemeralKeyExchange()
        for _ in 0..<1050 {
            let badInit = SessionInitiation(id: UUID(), clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: atkEph.publicKeyHex, signatureHex: "00")
            let badData = try JSONEncoder().encode(badInit)
            await bleHost.processInboundFrame(badData, fromCentralId: UUID()) { _ in }
        }

        // Replaying S1 must STILL be rejected!
        let replayResp = ResponseBox()
        await bleHost.processInboundFrame(s1Data, fromCentralId: UUID()) { _ in replayResp.count += 1 }
        XCTAssertEqual(replayResp.count, 0, "Valid sessionId S1 was evicted by pre-auth SessionInitiation flood!")
    }

    // MARK: - 5. NetworkFraming Timeout Must Not Hang on Silent Socket

    func testNetworkFramingReceiveTimeoutReturnsPromptlyOnSilentSocket() async throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let port: UInt16 = 5976
        let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
        let queue = DispatchQueue(label: "p2.timeout")
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            // Intentionally silent
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        let conn = NWConnection(to: .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!), using: .tcp)
        conn.start(queue: queue)
        defer { conn.cancel() }

        let start = Date()
        do {
            _ = try await NetworkFraming.receive(from: conn, timeoutSeconds: 0.25)
            XCTFail("Expected FramingError.connectionTimeout")
        } catch NetworkFraming.FramingError.connectionTimeout {
            let elapsed = Date().timeIntervalSince(start)
            XCTAssertLessThan(elapsed, 1.5, "receive(timeoutSeconds:) hung instead of returning promptly: \(elapsed)s")
        }
    }
}
