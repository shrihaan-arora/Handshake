import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

final class SecurityRemediationPhase3Tests: XCTestCase {

    private final class MockKeychainStore: KeychainStoring, @unchecked Sendable {
        private let lock = NSLock()
        private var store: [String: Data] = [:]
        var failNextSave = false
        var corruptNextSave = false

        func save(data: Data, forAccount account: String) throws {
            lock.lock(); defer { lock.unlock() }
            if failNextSave {
                failNextSave = false
                throw KeychainManager.KeychainError.unexpectedStatus(errSecAuthFailed)
            }
            store[account] = corruptNextSave ? Data([0x00, 0xFF]) : data
            corruptNextSave = false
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

    // MARK: - 1. Keychain Migration Tests

    func testKeychainMigrationSuccessIdempotencyAndFailurePreservation() throws {
        let source = MockKeychainStore()
        let dest = MockKeychainStore()
        let account = "com.shrihaan.handshake.test.psk"
        let secret = Data("synthetic-256bit-psk-material-test".utf8)

        // Missing source -> nothingToMigrate
        XCTAssertEqual(try KeychainMigration.migrateAccount(account: account, from: source, to: dest), .nothingToMigrate)

        try source.save(data: secret, forAccount: account)

        // Failed save -> throws and preserves source
        dest.failNextSave = true
        XCTAssertThrowsError(try KeychainMigration.migrateAccount(account: account, from: source, to: dest, deleteSourceOnSuccess: true))
        XCTAssertEqual(try source.retrieve(forAccount: account), secret)
        XCTAssertFalse(dest.contains(account: account))

        // Corrupted write (verification mismatch) -> throws and preserves source
        dest.corruptNextSave = true
        XCTAssertThrowsError(try KeychainMigration.migrateAccount(account: account, from: source, to: dest, deleteSourceOnSuccess: true)) { err in
            XCTAssertEqual(err as? KeychainMigration.MigrationError, .verificationMismatch)
        }
        XCTAssertEqual(try source.retrieve(forAccount: account), secret)
        try dest.delete(account: account)

        // Successful dual-write migration (deleteSourceOnSuccess: false)
        XCTAssertEqual(try KeychainMigration.migrateAccount(account: account, from: source, to: dest, deleteSourceOnSuccess: false), .migrated)
        XCTAssertEqual(try dest.retrieve(forAccount: account), secret)
        XCTAssertEqual(try source.retrieve(forAccount: account), secret)

        // Idempotent re-run when destination already exists -> alreadyMigrated
        XCTAssertEqual(try KeychainMigration.migrateAccount(account: account, from: source, to: dest, deleteSourceOnSuccess: true), .alreadyMigrated)
        XCTAssertEqual(try dest.retrieve(forAccount: account), secret)
    }

    // MARK: - 2. SQLite WAL/SHM Permissions & Symlink Rejection

    func testSQLiteParentDirectoryAndWALSHMPermissionsAndReopen() throws {
        let rootDir = FileManager.default.temporaryDirectory.appendingPathComponent("hs-p3-db-\(UUID().uuidString)", isDirectory: true)
        let dbDir = rootDir.appendingPathComponent("Protected", isDirectory: true)
        let dbPath = dbDir.appendingPathComponent("handshake.sqlite").path
        defer { try? FileManager.default.removeItem(at: rootDir) }

        let db = try DatabaseManager(path: dbPath)
        let repo = CommandLogRepository(dbManager: db)
        _ = try repo.insert(CommandLogRecord(requestId: UUID().uuidString, peerDeviceId: "peer-1", peerDeviceName: "iPhone", commandType: "sleep", status: "executed", resultCode: "OK"))

        // Trigger WAL/SHM enforcement and verify permissions
        db.enforceRestrictivePermissions()

        let dirPerms = (try FileManager.default.attributesOfItem(atPath: dbDir.path)[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(dirPerms, 0o700)

        for file in [dbPath, "\(dbPath)-wal", "\(dbPath)-shm"] {
            if FileManager.default.fileExists(atPath: file) {
                let perms = (try FileManager.default.attributesOfItem(atPath: file)[.posixPermissions] as? NSNumber)?.intValue
                XCTAssertEqual(perms, 0o600, "Expected 0600 on \(file)")
            }
        }

        db.close()

        // Reopen existing database: content preserved and permissions remain 0600
        let reopened = try DatabaseManager(path: dbPath)
        let reopenedRepo = CommandLogRepository(dbManager: reopened)
        let logs = try reopenedRepo.fetchRecent(limit: 10)
        XCTAssertEqual(logs.count, 1)
        reopened.close()

        // Symlink rejection test
        let symlinkPath = dbDir.appendingPathComponent("evil-link.sqlite").path
        try FileManager.default.createSymbolicLink(atPath: symlinkPath, withDestinationPath: dbPath)
        XCTAssertThrowsError(try DatabaseManager(path: symlinkPath))
    }

    // MARK: - 3. NetworkFraming Task Cancellation Race

    func testNetworkFramingReceiveRespectsSwiftTaskCancellation() async throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let port: UInt16 = 5977
        let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
        let queue = DispatchQueue(label: "p3.cancel")
        listener.newConnectionHandler = { conn in conn.start(queue: queue) }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        let conn = NWConnection(to: .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!), using: .tcp)
        conn.start(queue: queue)
        defer { conn.cancel() }

        let start = Date()
        let task = Task {
            try await NetworkFraming.receive(from: conn, timeoutSeconds: 30.0)
        }
        try await Task.sleep(nanoseconds: 100_000_000)
        task.cancel()

        do {
            _ = try await task.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        } catch NetworkFraming.FramingError.connectionClosed {
            XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        }
    }

    // MARK: - 4. PairingInvitation Non-Finite Expiry Rejection

    func testPairingInvitationRejectsNonFiniteExpiry() throws {
        let host = try CryptoIdentity.createNew(label: "p3.inv", displayName: "Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let eph = EphemeralKeyExchange()
        let urlString = "handshake://pair?v=1&id=\(UUID().uuidString)&hid=\(host.identity.id.uuidString)&name=Host&pk=\(host.identity.publicKeyHex)&epk=\(eph.publicKeyHex)&port=5894&svc=Handshake&nonce=abc123&exp=inf&code=123456"
        XCTAssertThrowsError(try PairingInvitation.parse(from: urlString))
    }

    // MARK: - 5. NetworkFraming Cancellation When timeoutSeconds Is Nil (Finding 3)

    func testNetworkFramingReceiveNilTimeoutRespectsSwiftTaskCancellation() async throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let port: UInt16 = 5978
        let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
        let queue = DispatchQueue(label: "p32.cancel.nil")
        listener.newConnectionHandler = { conn in conn.start(queue: queue) }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        let conn = NWConnection(to: .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!), using: .tcp)
        conn.start(queue: queue)
        defer { conn.cancel() }

        let start = Date()
        let task = Task {
            try await NetworkFraming.receive(from: conn, timeoutSeconds: nil)
        }
        try await Task.sleep(nanoseconds: 100_000_000)
        task.cancel()

        do {
            _ = try await task.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        } catch NetworkFraming.FramingError.connectionClosed {
            XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        }
    }

    // MARK: - 6. CommandSession.sendCommand Acknowledgment Verification (Gap A)

    func testCommandSessionRejectsInvalidSigWrongHostWrongCommandIdAndStaleTimestamp() async throws {
        let trustedHost = try CryptoIdentity.createNew(label: "p32.cs.host", displayName: "Trusted", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let otherHost = try CryptoIdentity.createNew(label: "p32.cs.other", displayName: "Other", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let client = try CryptoIdentity.createNew(label: "p32.cs.client", displayName: "iPhone", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let pskHex = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).hexString }

        enum AckCase { case invalidSig, wrongHost, wrongCommandId, staleTimestamp }

        func runCase(_ mode: AckCase, port: UInt16) async throws {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
            let queue = DispatchQueue(label: "p32.cs.\(port)")
            listener.newConnectionHandler = { conn in
                conn.start(queue: queue)
                Task {
                    defer { conn.cancel() }
                    let envData = try await NetworkFraming.receive(from: conn, timeoutSeconds: 5.0)
                    let env = try JSONDecoder().decode(CommandEnvelope.self, from: envData)
                    let sessionKey = SecureChannel.deriveDirectionalKey(from: SymmetricKey(data: Data(hexString: pskHex)!), role: .clientToHost)
                    let msg = try await SecureChannel.open(
                        envelope: env,
                        sessionKey: sessionKey,
                        trustedSenderPublicKeyHex: client.identity.publicKeyHex,
                        expectedRecipientPublicKeyHex: trustedHost.identity.publicKeyHex,
                        sequenceCounter: SequenceCounter()
                    )

                    let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                    let signer: CryptoIdentity = (mode == .wrongHost) ? otherHost : trustedHost
                    let cmdId: UUID = (mode == .wrongCommandId) ? UUID() : msg.id
                    let ts: Int64 = (mode == .staleTimestamp) ? (nowMs - 120_000) : nowMs
                    let placeholder = CommandAcknowledgment(commandId: cmdId, status: .executed, timestampMilliseconds: ts, hostIdentity: signer.identity)
                    let sigHex: String
                    if mode == .invalidSig {
                        sigHex = Data(repeating: 0xAA, count: 64).hexString
                    } else {
                        sigHex = try signer.sign(data: placeholder.signablePayload).hexString
                    }
                    let ack = CommandAcknowledgment(commandId: cmdId, status: .executed, timestampMilliseconds: ts, hostIdentity: signer.identity, signatureHex: sigHex)
                    try await NetworkFraming.send(data: try JSONEncoder().encode(ack), over: conn)
                }
            }
            listener.start(queue: queue)
            defer { listener.cancel() }
            try await Task.sleep(nanoseconds: 100_000_000)

            let conn = NWConnection(to: .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!), using: .tcp)
            conn.start(queue: queue)
            defer { conn.cancel() }
            let session = CommandSession(
                connection: conn,
                clientIdentity: client,
                trustedHost: trustedHost.identity,
                preSharedKeyHex: pskHex,
                sequenceCounter: SequenceCounter()
            )
            do {
                _ = try await session.sendCommand(.ping)
                XCTFail("Expected invalidAcknowledgment for \(mode)")
            } catch HandshakeClient.ClientError.invalidAcknowledgment {
                // Expected
            }
        }

        try await runCase(.invalidSig, port: 5979)
        try await runCase(.wrongHost, port: 5980)
        try await runCase(.wrongCommandId, port: 5981)
        try await runCase(.staleTimestamp, port: 5982)
    }

    // MARK: - 7. HandshakeClient.establishSession Rejection Verification (Finding 1 / Gap B)

    func testEstablishSessionRejectsUnverifiedRejectionAckAndAcceptsAuthenticatedRejection() async throws {
        let trustedHost = try CryptoIdentity.createNew(label: "p32.es.host", displayName: "Trusted", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let attacker = try CryptoIdentity.createNew(label: "p32.es.atk", displayName: "Attacker", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let client = try CryptoIdentity.createNew(label: "p32.es.client", displayName: "iPhone", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)

        enum RejMode { case unsigned, wrongHostSig, wrongSessionId, validAuthenticated }

        func runRejectionCase(_ mode: RejMode, port: UInt16) async throws {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
            let queue = DispatchQueue(label: "p32.es.\(port)")
            listener.newConnectionHandler = { conn in
                conn.start(queue: queue)
                Task {
                    defer { conn.cancel() }
                    let initData = try await NetworkFraming.receive(from: conn, timeoutSeconds: 5.0)
                    let sessionInit = try JSONDecoder().decode(SessionInitiation.self, from: initData)

                    let signer: CryptoIdentity = (mode == .wrongHostSig) ? attacker : trustedHost
                    let cmdId: UUID = (mode == .wrongSessionId) ? UUID() : sessionInit.id
                    let placeholder = CommandAcknowledgment(commandId: cmdId, status: .rejected("Spoofed or real rejection"), hostIdentity: signer.identity)
                    let sigHex = (mode == .unsigned) ? "" : (try signer.sign(data: placeholder.signablePayload).hexString)
                    let ack = CommandAcknowledgment(commandId: cmdId, status: placeholder.status, timestampMilliseconds: placeholder.timestampMilliseconds, hostIdentity: signer.identity, signatureHex: sigHex)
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
                XCTFail("Expected error for \(mode)")
            } catch HandshakeClient.ClientError.commandRejected(let reason) {
                XCTAssertEqual(mode, .validAuthenticated, "Unverified rejection must NOT throw commandRejected; got \(reason)")
            } catch HandshakeClient.ClientError.connectionFailed {
                XCTAssertNotEqual(mode, .validAuthenticated)
            }
        }

        try await runRejectionCase(.unsigned, port: 5983)
        try await runRejectionCase(.wrongHostSig, port: 5984)
        try await runRejectionCase(.wrongSessionId, port: 5985)
        try await runRejectionCase(.validAuthenticated, port: 5986)
    }

    // MARK: - 8. HandshakeServer Connection Cap (32) & stop() Cleanup (Gap C)

    func testHandshakeServerEnforcesConnectionCapOf32AndStopCancelsActiveConnections() async throws {
        let kc = MockKeychainStore()
        let host = try CryptoIdentity.createNew(label: "p32.cap.host", displayName: "Cap Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let trustStore = TrustStore(keychain: kc, storageAccount: "p32.cap.ts")
        let port: UInt16 = 5987
        let server = HandshakeServer(port: port, serviceType: "_hs-p32cap._tcp", hostIdentity: host, trustStore: trustStore) { _, _ in .executed }
        try await server.start()

        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
        let queue = DispatchQueue(label: "p32.cap.clients")
        var activeConns: [NWConnection] = []
        for _ in 0..<32 {
            let c = NWConnection(to: endpoint, using: .tcp)
            c.start(queue: queue)
            activeConns.append(c)
        }
        try await Task.sleep(nanoseconds: 250_000_000)

        // 33rd connection exceeds cap of 32 and must be rejected/closed promptly
        let excessConn = NWConnection(to: endpoint, using: .tcp)
        excessConn.start(queue: queue)
        defer { excessConn.cancel() }
        do {
            _ = try await NetworkFraming.receive(from: excessConn, timeoutSeconds: 2.0)
            XCTFail("Expected excess connection to be closed by server")
        } catch {
            // Expected connectionClosed / error (not a hang)
        }

        // stop() must cancel all active connections cleanly
        await server.stop()
        do {
            _ = try await NetworkFraming.receive(from: activeConns[0], timeoutSeconds: 2.0)
            XCTFail("Expected active connection to be cancelled on server.stop()")
        } catch {
            // Expected
        }
        for c in activeConns { c.cancel() }
    }

    // MARK: - 9. TCP SessionInitiation Flood & Replay Protection (Gap D)

    func testTCPSessionInitiationFloodDoesNotEvictValidSessionIdOrPolluteAuditDB() async throws {
        let kc = MockKeychainStore()
        let host = try CryptoIdentity.createNew(label: "p32.tcpf.host", displayName: "TCPFlood Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let legit = try CryptoIdentity.createNew(label: "p32.tcpf.legit", displayName: "Legit", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let attacker = try CryptoIdentity.createNew(label: "p32.tcpf.atk", displayName: "EvilTCPFlooder", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "p32.tcpf.ts")
        try await trustStore.addOrUpdate(TrustRecord(peer: legit.identity, authorizedCapabilities: [.sleep], preSharedKeyHex: pskHex))

        let dbDir = FileManager.default.temporaryDirectory.appendingPathComponent("hs-p32-tcpf-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dbDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dbDir) }
        let db = try DatabaseManager(path: dbDir.appendingPathComponent("test.sqlite").path)
        let cmdRepo = CommandLogRepository(dbManager: db)
        let pairRepo = PairingEventRepository(dbManager: db)

        let port: UInt16 = 5988
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-p32tcpf._tcp",
            hostIdentity: host,
            trustStore: trustStore,
            commandLogRepository: cmdRepo,
            pairingEventRepository: pairRepo,
            executionHandler: { _, _ in .executed }
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
        let queue = DispatchQueue(label: "p32.tcpf.client")

        // 1. Legitimate SessionInitiation S1 succeeds once
        let s1Id = UUID()
        let legitEph = EphemeralKeyExchange()
        let s1Placeholder = SessionInitiation(id: s1Id, clientIdentity: legit.identity, clientEphemeralPublicKeyHex: legitEph.publicKeyHex)
        let s1Sig = try legit.sign(data: s1Placeholder.signablePayload)
        let s1 = SessionInitiation(id: s1Id, timestampMilliseconds: s1Placeholder.timestampMilliseconds, clientIdentity: legit.identity, clientEphemeralPublicKeyHex: legitEph.publicKeyHex, signatureHex: s1Sig.hexString)
        let s1Data = try JSONEncoder().encode(s1)

        let c1 = NWConnection(to: endpoint, using: .tcp)
        c1.start(queue: queue)
        try await NetworkFraming.send(data: s1Data, over: c1)
        let r1 = try await NetworkFraming.receive(from: c1, timeoutSeconds: 5.0)
        XCTAssertNoThrow(try JSONDecoder().decode(SessionResponse.self, from: r1))
        c1.cancel()

        // 2. Flood 1,050 invalid SessionInitiations over TCP (batched sequentially across reused/short connections)
        let atkEph = EphemeralKeyExchange()
        let badConn = NWConnection(to: endpoint, using: .tcp)
        badConn.start(queue: queue)
        let badInit = SessionInitiation(id: UUID(), clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: atkEph.publicKeyHex, signatureHex: "00")
        try await NetworkFraming.send(data: try JSONEncoder().encode(badInit), over: badConn)
        _ = try? await NetworkFraming.receive(from: badConn, timeoutSeconds: 2.0)
        badConn.cancel()

        // Burst additional unauthenticated SessionInitiations with distinct UUIDs
        for _ in 0..<1050 {
            let conn = NWConnection(to: endpoint, using: .tcp)
            conn.start(queue: queue)
            let floodInit = SessionInitiation(id: UUID(), clientIdentity: attacker.identity, clientEphemeralPublicKeyHex: atkEph.publicKeyHex, signatureHex: "00")
            try? await NetworkFraming.send(data: try JSONEncoder().encode(floodInit), over: conn)
            conn.cancel()
        }
        try await Task.sleep(nanoseconds: 200_000_000)

        // 3. Replay S1 -> MUST still be rejected as replayed session identifier!
        let c2 = NWConnection(to: endpoint, using: .tcp)
        c2.start(queue: queue)
        defer { c2.cancel() }
        try await NetworkFraming.send(data: s1Data, over: c2)
        let r2 = try await NetworkFraming.receive(from: c2, timeoutSeconds: 5.0)
        let replayAck = try JSONDecoder().decode(CommandAcknowledgment.self, from: r2)
        if case .rejected(let reason) = replayAck.status {
            XCTAssertTrue(reason.contains("replayed"), "Unexpected rejection reason: \(reason)")
        } else {
            XCTFail("Expected replay rejection, got \(replayAck.status)")
        }

        // 4. Audit DB must contain ZERO unauthenticated attacker records (only the authenticated replay of S1)
        let cmds = try cmdRepo.fetchRecent(limit: 100)
        let attackerCmds = cmds.filter {
            $0.peerDeviceName == "EvilTCPFlooder" || $0.peerDeviceId == attacker.identity.id.uuidString
        }
        XCTAssertTrue(attackerCmds.isEmpty, "Pre-auth TCP flood must not pollute command_logs; got \(attackerCmds.count)")
        XCTAssertEqual(cmds.count, 1)
    }
}
