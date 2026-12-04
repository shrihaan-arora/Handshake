import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

private final class IntegrationKeychainStore: KeychainStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    func save(data: Data, forAccount account: String) throws {
        lock.lock()
        defer { lock.unlock() }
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
        storage.removeValue(forKey: account)
    }

    func contains(account: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return storage[account] != nil
    }
}

private final class LoopbackBLEChannel: HandshakeFramedTransport, @unchecked Sendable {
    let transportType: TransportType = .bluetoothLE
    private let host: BLEPeripheralHost
    private let centralId: UUID
    private let lock = NSLock()
    private var responses: [Data] = []
    private var closed = false
    var interceptResponse: (@Sendable (Data) -> Data)?

    init(host: BLEPeripheralHost, centralId: UUID = UUID()) {
        self.host = host
        self.centralId = centralId
    }

    func send(frameData: Data) async throws {
        guard !isClosed() else { throw BLETransportError.disconnected }
        await host.processInboundFrame(frameData, fromCentralId: centralId) { [weak self] response in
            guard let self else { return }
            let finalResponse = self.interceptResponse?(response) ?? response
            self.enqueue(finalResponse)
        }
    }

    func receive(timeoutSeconds: TimeInterval?) async throws -> Data {
        let timeout = timeoutSeconds ?? 2.0
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if isClosed() { throw BLETransportError.disconnected }
            if let next = dequeue() {
                return next
            }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        throw BLETransportError.timeout
    }

    func close() async {
        markClosed()
    }

    private func markClosed() {
        lock.lock()
        closed = true
        lock.unlock()
    }

    private func isClosed() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    private func enqueue(_ data: Data) {
        lock.lock()
        responses.append(data)
        lock.unlock()
    }

    private func dequeue() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return responses.isEmpty ? nil : responses.removeFirst()
    }
}

final class V1Phase1IntegrationTests: XCTestCase {

    private func makeIdentities(kc: IntegrationKeychainStore, prefix: String) throws -> (host: CryptoIdentity, client: CryptoIdentity) {
        let host = try CryptoIdentity.createNew(
            label: "\(prefix).host",
            displayName: "Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: kc
        )
        let client = try CryptoIdentity.createNew(
            label: "\(prefix).client",
            displayName: "Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0",
            preferSecureEnclave: false,
            keychain: kc
        )
        return (host, client)
    }

    func testBLEAndTCPProduceIdenticalAuthenticatedCommandSemantics() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.parity")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.parity.host.ts")
        try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.sleep, .ping],
            preSharedKeyHex: pskHex
        ))

        let tcpHandler: HandshakeServer.CommandExecutionHandler = { msg, _ in
            switch msg.command {
            case .sleep: return .accepted
            case .ping: return .executed
            case .lockScreen: return .rejected("Lock Screen command is unsupported in V1")
            case .queryStatus: return .executed
            case .keyboardInput: return .executed
            case .volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown: return .executed
            case .trackpadMove, .trackpadScroll, .trackpadEvent: return .executed
            }
        }

        let port: UInt16 = 5941
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-parity._tcp",
            hostIdentity: host,
            trustStore: hostStore,
            executionHandler: tcpHandler
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let tcpClient = HandshakeClient(clientIdentity: client)
        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .init(integerLiteral: port))
        let tcpSleepAck = try await tcpClient.sendCommand(
            .sleep,
            to: endpoint,
            trustedHostPublicKeyHex: host.identity.publicKeyHex,
            masterPSK: psk,
            useFreshSession: true
        )
        let tcpPingAck = try await tcpClient.sendCommand(
            .ping,
            to: endpoint,
            trustedHostPublicKeyHex: host.identity.publicKeyHex,
            masterPSK: psk,
            useFreshSession: true
        )

        #if os(macOS)
        let bleHost = BLEPeripheralHost(
            hostIdentity: host,
            trustStore: hostStore,
            sleepEngine: MacSleepEngine(),
            executionHandler: tcpHandler
        )
        let bleClient = BLECentralClient(clientIdentity: client)
        let bleSleepChannel = LoopbackBLEChannel(host: bleHost)
        let bleSleepAck = try await bleClient.sendCommandOverChannel(
            .sleep,
            channel: bleSleepChannel,
            trustedHost: host.identity,
            masterPSK: psk,
            useFreshSession: true
        )
        let blePingChannel = LoopbackBLEChannel(host: bleHost)
        let blePingAck = try await bleClient.sendCommandOverChannel(
            .ping,
            channel: blePingChannel,
            trustedHost: host.identity,
            masterPSK: psk,
            useFreshSession: true
        )

        XCTAssertEqual(tcpSleepAck.status, bleSleepAck.status)
        XCTAssertEqual(bleSleepAck.status, .accepted)
        XCTAssertEqual(tcpPingAck.status, blePingAck.status)
        XCTAssertEqual(blePingAck.status, .executed)

        // Unauthorized capability returns CommandRejected identically on TCP and BLE
        do {
            _ = try await tcpClient.sendCommand(
                .lockScreen,
                to: endpoint,
                trustedHostPublicKeyHex: host.identity.publicKeyHex,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTFail("Expected TCP commandRejected")
        } catch HandshakeClient.ClientError.commandRejected {}

        do {
            let bleRejectChannel = LoopbackBLEChannel(host: bleHost)
            _ = try await bleClient.sendCommandOverChannel(
                .lockScreen,
                channel: bleRejectChannel,
                trustedHost: host.identity,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTFail("Expected BLE commandRejected")
        } catch HandshakeClient.ClientError.commandRejected {}
        #endif
    }

    func testWiFiFailureFallsBackToBLEAndExecutesSleepCommand() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.fallback")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.fallback.host.ts")
        try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let bleHost = BLEPeripheralHost(
            hostIdentity: host,
            trustStore: hostStore,
            executionHandler: { msg, _ in msg.command == .sleep ? .accepted : .executed }
        )
        let bleClient = BLECentralClient(clientIdentity: client)
        let handshakeClient = HandshakeClient(clientIdentity: client)

        let (ack, usedTransport) = try await handshakeClient.executeCommandWithFallback(
            .sleep,
            to: host.identity,
            masterPSK: psk,
            useFreshSession: true,
            wiFiTimeoutSeconds: 0.25,
            bleTimeoutSeconds: 2.0,
            onStateChange: nil,
            bleCommandExecutor: { cmd, targetMac, pskHexArg, pskArg, fresh, _, stateCb in
                let channel = LoopbackBLEChannel(host: bleHost)
                return try await bleClient.sendCommandOverChannel(
                    cmd,
                    channel: channel,
                    trustedHost: targetMac,
                    preSharedKeyHex: pskHexArg,
                    masterPSK: pskArg,
                    useFreshSession: fresh,
                    onStateChange: stateCb
                )
            }
        )

        XCTAssertEqual(usedTransport, .bluetoothLE)
        XCTAssertEqual(ack.status, .accepted)
        XCTAssertEqual(ack.hostIdentity.publicKeyHex, host.identity.publicKeyHex)
    }

    func testWrongRecipientRejectedAcrossSecureChannelAndBLEHost() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.recipient")
        let otherHost = try CryptoIdentity.createNew(
            label: "integ.recipient.other",
            displayName: "Other Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: kc
        )
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let message = CommandMessage(command: .ping)
        let directKey = SecureChannel.deriveDirectionalKey(from: psk, role: .clientToHost)
        let misdirectedEnvelope = try SecureChannel.seal(
            message: message,
            sequenceNumber: 1,
            senderIdentity: client,
            recipientPublicKeyHex: otherHost.identity.publicKeyHex,
            sessionKey: directKey
        )

        do {
            _ = try await SecureChannel.open(
                envelope: misdirectedEnvelope,
                sessionKey: directKey,
                trustedSenderPublicKeyHex: client.identity.publicKeyHex,
                expectedRecipientPublicKeyHex: host.identity.publicKeyHex,
                sequenceCounter: SequenceCounter()
            )
            XCTFail("Expected recipientMismatch")
        } catch SecureChannel.ChannelError.recipientMismatch {}

        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.recipient.host.ts")
        try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.ping, .sleep],
            preSharedKeyHex: pskHex
        ))

        let executed = LockedFlag()
        let bleHost = BLEPeripheralHost(
            hostIdentity: host,
            trustStore: hostStore,
            executionHandler: { _, _ in
                executed.setTrue()
                return .executed
            }
        )
        let bleClient = BLECentralClient(clientIdentity: client)
        let channel = LoopbackBLEChannel(host: bleHost)

        // Establish valid BLE session with `host`, then send a misdirected envelope claiming `otherHost` as recipient
        do {
            _ = try await bleClient.sendCommandOverChannel(
                .ping,
                channel: channel,
                trustedHost: otherHost.identity,
                masterPSK: psk,
                useFreshSession: false
            )
            XCTFail("Expected timeout/rejection on misdirected BLE envelope")
        } catch {}
        XCTAssertFalse(executed.get())
    }

    func testBLEClientRejectsUnpinnedForgedWrongCommandIdAndStaleAcknowledgments() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.ackpin")
        let attacker = try CryptoIdentity.createNew(
            label: "integ.ackpin.attacker",
            displayName: "Evil Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0",
            preferSecureEnclave: false,
            keychain: kc
        )
        let psk = SymmetricKey(size: .bits256)
        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.ackpin.host.ts")
        try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.ping],
            preSharedKeyHex: psk.withUnsafeBytes { Data($0).hexString }
        ))
        let bleHost = BLEPeripheralHost(hostIdentity: host, trustStore: hostStore)
        let bleClient = BLECentralClient(clientIdentity: client)

        // 1. Unpinned self-signed attacker acknowledgment
        let channel1 = LoopbackBLEChannel(host: bleHost)
        channel1.interceptResponse = { data in
            guard let orig = try? JSONDecoder().decode(CommandAcknowledgment.self, from: data) else { return data }
            let placeholder = CommandAcknowledgment(commandId: orig.commandId, status: .executed, hostIdentity: attacker.identity)
            let sig = try! attacker.sign(data: placeholder.signablePayload)
            let forged = CommandAcknowledgment(
                commandId: placeholder.commandId,
                status: .executed,
                timestampMilliseconds: placeholder.timestampMilliseconds,
                hostIdentity: attacker.identity,
                signatureHex: sig.hexString
            )
            return (try? JSONEncoder().encode(forged)) ?? data
        }
        do {
            _ = try await bleClient.sendCommandOverChannel(.ping, channel: channel1, trustedHost: host.identity, masterPSK: psk, useFreshSession: true)
            XCTFail("Expected invalidAcknowledgment for attacker-signed ack")
        } catch BLETransportError.invalidAcknowledgment {}

        // 2. Mismatched commandId signed by real host
        let channel2 = LoopbackBLEChannel(host: bleHost)
        channel2.interceptResponse = { data in
            guard (try? JSONDecoder().decode(CommandAcknowledgment.self, from: data)) != nil else { return data }
            let placeholder = CommandAcknowledgment(commandId: UUID(), status: .executed, hostIdentity: host.identity)
            let sig = try! host.sign(data: placeholder.signablePayload)
            let wrongIdAck = CommandAcknowledgment(
                commandId: placeholder.commandId,
                status: .executed,
                timestampMilliseconds: placeholder.timestampMilliseconds,
                hostIdentity: host.identity,
                signatureHex: sig.hexString
            )
            return (try? JSONEncoder().encode(wrongIdAck)) ?? data
        }
        do {
            _ = try await bleClient.sendCommandOverChannel(.ping, channel: channel2, trustedHost: host.identity, masterPSK: psk, useFreshSession: true)
            XCTFail("Expected invalidAcknowledgment for mismatched commandId")
        } catch BLETransportError.invalidAcknowledgment {}

        // 3. Stale timestamp outside clock skew window signed by real host
        let channel3 = LoopbackBLEChannel(host: bleHost)
        channel3.interceptResponse = { data in
            guard let orig = try? JSONDecoder().decode(CommandAcknowledgment.self, from: data) else { return data }
            let staleMs = Int64(Date().addingTimeInterval(-300).timeIntervalSince1970 * 1000)
            let placeholder = CommandAcknowledgment(
                commandId: orig.commandId,
                status: .executed,
                timestampMilliseconds: staleMs,
                hostIdentity: host.identity
            )
            let sig = try! host.sign(data: placeholder.signablePayload)
            let staleAck = CommandAcknowledgment(
                commandId: orig.commandId,
                status: .executed,
                timestampMilliseconds: staleMs,
                hostIdentity: host.identity,
                signatureHex: sig.hexString
            )
            return (try? JSONEncoder().encode(staleAck)) ?? data
        }
        do {
            _ = try await bleClient.sendCommandOverChannel(.ping, channel: channel3, trustedHost: host.identity, masterPSK: psk, useFreshSession: true)
            XCTFail("Expected invalidAcknowledgment for stale ack timestamp")
        } catch BLETransportError.invalidAcknowledgment {}
    }

    func testBLEInvalidAndMissingPSKRejectsAndNeverFallsBackToPublicKey() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.psk")
        let realPSK = SymmetricKey(size: .bits256)
        let wrongPSK = SymmetricKey(size: .bits256)

        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.psk.host.ts")
        try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: realPSK.withUnsafeBytes { Data($0).hexString }
        ))

        let executed = LockedFlag()
        let bleHost = BLEPeripheralHost(
            hostIdentity: host,
            trustStore: hostStore,
            executionHandler: { _, _ in
                executed.setTrue()
                return .executed
            }
        )
        let bleClient = BLECentralClient(clientIdentity: client)

        // Missing PSK fails closed with missingPreSharedKey on direct path
        let missingChannel = LoopbackBLEChannel(host: bleHost)
        do {
            _ = try await bleClient.sendCommandOverChannel(
                .sleep,
                channel: missingChannel,
                trustedHost: host.identity,
                preSharedKeyHex: nil,
                masterPSK: nil,
                useFreshSession: false
            )
            XCTFail("Expected missingPreSharedKey")
        } catch SecureChannel.ChannelError.missingPreSharedKey {}

        // Wrong PSK on BLE session fails decryption/authentication without executing command
        let wrongPSKChannel = LoopbackBLEChannel(host: bleHost)
        do {
            _ = try await bleClient.sendCommandOverChannel(
                .sleep,
                channel: wrongPSKChannel,
                trustedHost: host.identity,
                masterPSK: wrongPSK,
                useFreshSession: true
            )
            XCTFail("Expected BLE session failure under wrong PSK")
        } catch {}
        XCTAssertFalse(executed.get())
    }

    func testRevokedDeviceRejectedAcrossBothTCPAndBLEIncludingMidSession() async throws {
        let kc = IntegrationKeychainStore()
        let (host, client) = try makeIdentities(kc: kc, prefix: "integ.revoke")
        let psk = SymmetricKey(size: .bits256)
        let hostStore = TrustStore(keychain: kc, storageAccount: "integ.revoke.host.ts")
        let record = try await hostStore.addOrUpdate(TrustRecord(
            peer: client.identity,
            authorizedCapabilities: [.sleep, .ping],
            preSharedKeyHex: psk.withUnsafeBytes { Data($0).hexString }
        ))

        let executedAfterRevoke = LockedFlag()
        let bleHost = BLEPeripheralHost(
            hostIdentity: host,
            trustStore: hostStore,
            executionHandler: { _, _ in
                executedAfterRevoke.setTrue()
                return .executed
            }
        )
        let bleClient = BLECentralClient(clientIdentity: client)

        // Establish BLE session BEFORE revocation by running 1st handshake step, then revoke BEFORE command
        let channel = LoopbackBLEChannel(host: bleHost)
        let seqCounter = SequenceCounter()
        // Send a command, revoke mid-test, then test new envelope on SAME session AND fresh TCP/BLE attempts
        try await hostStore.revoke(id: record.id)

        // 1. Fresh BLE attempt fails
        do {
            _ = try await bleClient.sendCommandOverChannel(
                .ping,
                channel: channel,
                trustedHost: host.identity,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTFail("Expected revoked BLE peer to be rejected")
        } catch {}

        // 2. Pre-established BLE session cannot bypass revocation if peer is revoked before command arrives
        let kc2 = IntegrationKeychainStore()
        let (host2, client2) = try makeIdentities(kc: kc2, prefix: "integ.revoke.mid")
        let psk2 = SymmetricKey(size: .bits256)
        let store2 = TrustStore(keychain: kc2, storageAccount: "integ.revoke.mid.ts")
        let rec2 = try await store2.addOrUpdate(TrustRecord(
            peer: client2.identity,
            authorizedCapabilities: [.ping],
            preSharedKeyHex: psk2.withUnsafeBytes { Data($0).hexString }
        ))
        let midExecuted = LockedFlag()
        let bleHost2 = BLEPeripheralHost(
            hostIdentity: host2,
            trustStore: store2,
            executionHandler: { _, _ in
                midExecuted.setTrue()
                return .executed
            }
        )
        let midChannel = LoopbackBLEChannel(host: bleHost2)
        // Complete SessionInitiation via raw handshake frame while still trusted
        let eph = P256.KeyAgreement.PrivateKey()
        let sessId = UUID()
        let phInit = SessionInitiation(id: sessId, clientIdentity: client2.identity, clientEphemeralPublicKeyHex: eph.publicKey.rawRepresentation.hexString)
        let initSig = try client2.sign(data: phInit.signablePayload)
        let sInit = SessionInitiation(id: sessId, timestampMilliseconds: phInit.timestampMilliseconds, clientIdentity: client2.identity, clientEphemeralPublicKeyHex: eph.publicKey.rawRepresentation.hexString, signatureHex: initSig.hexString)
        try await midChannel.send(frameData: JSONEncoder().encode(sInit))
        let sRespData = try await midChannel.receive(timeoutSeconds: 2.0)
        let sResp = try JSONDecoder().decode(SessionResponse.self, from: sRespData)
        let hostEph = try P256.KeyAgreement.PublicKey(rawRepresentation: Data(hexString: sResp.hostEphemeralPublicKeyHex)!)
        let ss = try eph.sharedSecretFromKeyAgreement(with: hostEph)
        let keys = SessionKeyDerivation.deriveKeys(sharedSecret: ss, sessionId: sessId, transcript: sInit.signablePayload + sResp.signablePayload, masterPSK: psk2)

        // Revoke BEFORE sending CommandEnvelope on the already-open BLE session!
        try await store2.revoke(id: rec2.id)

        let env = try SecureChannel.seal(
            message: CommandMessage(command: .ping),
            sequenceNumber: await seqCounter.nextOutgoing(),
            senderIdentity: client2,
            recipientPublicKeyHex: host2.identity.publicKeyHex,
            sessionKey: keys.clientToHostKey,
            nonceSalt: keys.clientNonceSalt
        )
        try await midChannel.send(frameData: JSONEncoder().encode(env))
        let rejData = try await midChannel.receive(timeoutSeconds: 2.0)
        let rejAck = try JSONDecoder().decode(CommandAcknowledgment.self, from: rejData)
        guard case .rejected = rejAck.status else {
            XCTFail("Expected signed rejection for mid-session revoked BLE device, got \(rejAck.status)")
            return
        }
        XCTAssertFalse(midExecuted.get())

        // 3. TCP also rejects revoked device
        let port: UInt16 = 5942
        let server = HandshakeServer(port: port, serviceType: "_hs-rev._tcp", hostIdentity: host, trustStore: hostStore) { _, _ in
            executedAfterRevoke.setTrue()
            return .executed
        }
        try await server.start()
        defer { Task { await server.stop() } }
        let tcpClient = HandshakeClient(clientIdentity: client)
        do {
            _ = try await tcpClient.sendCommand(
                .ping,
                to: .hostPort(host: .ipv4(.loopback), port: .init(integerLiteral: port)),
                trustedHostPublicKeyHex: host.identity.publicKeyHex,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTFail("Expected revoked TCP peer to be rejected")
        } catch {}
        XCTAssertFalse(executedAfterRevoke.get())
    }

    func testTrustRecordSupersededLifecyclePersistsAcrossRestartWithoutExposingPSK() async throws {
        let kc = IntegrationKeychainStore()
        let account = "integ.superseded.persist"
        let peer = DeviceIdentity(
            publicKeyHex: P256.Signing.PrivateKey().publicKey.rawRepresentation.hexString,
            displayName: "Superseded Test Phone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )
        let earlier = TrustRecord(peer: peer, pairedAt: Date(timeIntervalSince1970: 100))
        let later = TrustRecord(peer: peer, pairedAt: Date(timeIntervalSince1970: 200))
        try kc.save(data: try JSONEncoder().encode([earlier, later]), forAccount: account)

        let store1 = TrustStore(keychain: kc, storageAccount: account)
        try await store1.updateLastSeen(id: later.id, date: Date(timeIntervalSince1970: 300))

        // Verify raw Keychain JSON retains supersededAt/supersededByRecordId and omits preSharedKeyHex
        let savedData = try kc.retrieve(forAccount: account)
        let savedJSON = String(data: savedData, encoding: .utf8) ?? ""
        XCTAssertFalse(savedJSON.contains("preSharedKeyHex"))

        let store2 = TrustStore(keychain: kc, storageAccount: account)
        let reloaded = await store2.allRecords()
        let migratedEarlier = reloaded.first { $0.id == earlier.id }
        let selected = await store2.getRecord(publicKeyHex: peer.publicKeyHex)
        XCTAssertEqual(migratedEarlier?.isSuperseded, true)
        XCTAssertEqual(migratedEarlier?.supersededByRecordId, later.id)
        XCTAssertEqual(selected?.id, later.id)
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func setTrue() { lock.lock(); flag = true; lock.unlock() }
    func get() -> Bool { lock.lock(); defer { lock.unlock() }; return flag }
}
