import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

private final class TrackpadTestKeychainStore: KeychainStoring, @unchecked Sendable {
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

private final class TrackpadMockBLEChannel: HandshakeFramedTransport, @unchecked Sendable {
    let transportType: TransportType = .bluetoothLE
    private let host: BLEPeripheralHost
    private let centralId: UUID
    private let lock = NSLock()
    private var responses: [Data] = []
    private var sentFrames: [Data] = []
    private var closed = false

    init(host: BLEPeripheralHost, centralId: UUID = UUID()) {
        self.host = host
        self.centralId = centralId
    }

    var capturedSentFrames: [Data] {
        lock.lock()
        defer { lock.unlock() }
        return sentFrames
    }

    func send(frameData: Data) async throws {
        guard !isClosed() else { throw BLETransportError.disconnected }
        recordSent(frameData)
        await host.processInboundFrame(frameData, fromCentralId: centralId) { [weak self] response in
            self?.enqueue(response)
        }
    }

    private func recordSent(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        sentFrames.append(data)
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

    func close() {
        lock.lock()
        defer { lock.unlock() }
        closed = true
    }

    private func isClosed() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    private func enqueue(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        responses.append(data)
    }

    private func dequeue() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return responses.isEmpty ? nil : responses.removeFirst()
    }
}

private final class TrackpadEventRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _events: [TrackpadPayload] = []
    private var _keyboardPayloads: [KeyboardPayload] = []
    private var _acksSentCount: Int = 0

    var events: [TrackpadPayload] {
        lock.lock()
        defer { lock.unlock() }
        return _events
    }

    var keyboardPayloads: [KeyboardPayload] {
        lock.lock()
        defer { lock.unlock() }
        return _keyboardPayloads
    }

    func recordTrackpad(_ payload: TrackpadPayload) {
        lock.lock()
        defer { lock.unlock() }
        _events.append(payload)
    }

    func recordKeyboard(_ payload: KeyboardPayload) {
        lock.lock()
        defer { lock.unlock() }
        _keyboardPayloads.append(payload)
    }
}

final class TrackpadFeatureTests: XCTestCase {

    // MARK: - 1. Payload Serialization, Clamping & Validation

    func testTrackpadPayloadEncodingClampingAndInvalidInputRejection() {
        let move = TrackpadPayload(
            action: .moveRelative,
            dx: 1200.0,
            dy: -900.0,
            sequenceNumber: 1,
            sessionId: "tp-sess-1"
        )
        XCTAssertEqual(move.dx, TrackpadPayload.maxMoveDelta)
        XCTAssertEqual(move.dy, -TrackpadPayload.maxMoveDelta)

        let decodedMove = TrackpadPayload.from(parameters: move.toParameters())
        XCTAssertEqual(decodedMove?.action, .moveRelative)
        XCTAssertEqual(decodedMove?.dx, 500.0)
        XCTAssertEqual(decodedMove?.dy, -500.0)
        XCTAssertEqual(decodedMove?.sequenceNumber, 1)
        XCTAssertEqual(decodedMove?.sessionId, "tp-sess-1")

        let scroll = TrackpadPayload(
            action: .scroll,
            scrollX: 999.0,
            scrollY: -999.0,
            sequenceNumber: 2,
            sessionId: "tp-sess-1"
        )
        XCTAssertEqual(scroll.scrollX, TrackpadPayload.maxScrollDelta)
        XCTAssertEqual(scroll.scrollY, -TrackpadPayload.maxScrollDelta)

        // Reject NaN / Infinity / missing fields
        XCTAssertNil(TrackpadPayload.from(parameters: [
            "tp_a": "m", "tp_x": "nan", "tp_y": "1.0", "tp_seq": "1", "tp_sid": "s1"
        ]))
        XCTAssertNil(TrackpadPayload.from(parameters: [
            "tp_a": "m", "tp_x": "inf", "tp_y": "1.0", "tp_seq": "1", "tp_sid": "s1"
        ]))
        XCTAssertNil(TrackpadPayload.from(parameters: [
            "tp_a": "s", "tp_sx": "nan", "tp_sy": "2.0", "tp_seq": "1", "tp_sid": "s1"
        ]))
        // Click without button must fail
        XCTAssertNil(TrackpadPayload.from(parameters: [
            "tp_a": "c", "tp_seq": "1", "tp_sid": "s1"
        ]))
        // Empty sessionId must fail
        XCTAssertNil(TrackpadPayload.from(parameters: [
            "tp_a": "m", "tp_x": "1.0", "tp_y": "1.0", "tp_seq": "1", "tp_sid": ""
        ]))
    }

    // MARK: - 2. Motion Coalescer

    func testMotionCoalescerAccumulatesAndHandlesDirectionReversals() {
        var coalescer = TrackpadMotionCoalescer()
        XCTAssertFalse(coalescer.hasPendingMove)
        XCTAssertFalse(coalescer.hasPendingScroll)

        // Sub-threshold noise stays below drain threshold
        coalescer.accumulateMove(dx: 0.01, dy: -0.01, captureNs: 100)
        XCTAssertFalse(coalescer.hasPendingMove)
        XCTAssertNil(coalescer.drainMove())

        // Rapid direction reversal partially cancels cleanly
        coalescer.accumulateMove(dx: 15.0, dy: 8.0, captureNs: 200)
        coalescer.accumulateMove(dx: -5.0, dy: -12.0, captureNs: 300)
        let drainedMove = coalescer.drainMove()
        XCTAssertNotNil(drainedMove)
        XCTAssertEqual(drainedMove?.dx ?? 0, 10.01, accuracy: 0.001)
        XCTAssertEqual(drainedMove?.dy ?? 0, -4.01, accuracy: 0.001)
        XCTAssertEqual(drainedMove?.captureNs, 300)
        XCTAssertNil(coalescer.drainMove())

        // Scroll coalescing
        coalescer.accumulateScroll(sx: 3.0, sy: -10.0, captureNs: 400)
        coalescer.accumulateScroll(sx: -1.5, sy: -5.0, captureNs: 500)
        let drainedScroll = coalescer.drainScroll()
        XCTAssertEqual(drainedScroll?.sx ?? 0, 1.5, accuracy: 0.001)
        XCTAssertEqual(drainedScroll?.sy ?? 0, -15.0, accuracy: 0.001)
        XCTAssertEqual(drainedScroll?.captureNs, 500)
    }

    // MARK: - 3. MacTrackpadInjector Behavior & Guards

    #if os(macOS)
    func testMacTrackpadInjectorDragReleaseAllDeduplicationAndPermissionGuard() async {
        // 3a. Accessibility permission denied when AXIsProcessTrusted() == false
        let deniedInjector = MacTrackpadInjector(
            customHandler: nil,
            accessibilityChecker: { false }
        )
        let deniedResult = await deniedInjector.inject(
            payload: TrackpadPayload(action: .moveRelative, dx: 5, dy: 5, sequenceNumber: 1, sessionId: "s1")
        )
        if case .permissionDenied = deniedResult {
            // Expected
        } else {
            XCTFail("Expected .permissionDenied when accessibilityChecker returns false, got \(deniedResult)")
        }

        // 3b. Drag state, deduplication, and releaseAllButtons()
        let recorder = TrackpadEventRecorder()
        let injector = MacTrackpadInjector(
            customHandler: { payload in
                recorder.recordTrackpad(payload)
                return true
            },
            accessibilityChecker: { true }
        )

        let downRes = await injector.inject(
            payload: TrackpadPayload(action: .buttonDown, button: .left, sequenceNumber: 10, sessionId: "sessA")
        )
        XCTAssertEqual(downRes, .executed)
        let heldAfterDown = await injector.currentHeldButtons()
        XCTAssertEqual(heldAfterDown, [.left])

        // Duplicate reliable sequence ignored
        let dupRes = await injector.inject(
            payload: TrackpadPayload(action: .buttonDown, button: .left, sequenceNumber: 10, sessionId: "sessA")
        )
        XCTAssertEqual(dupRes, .duplicateIgnored(10))

        // Move while dragging
        let moveRes = await injector.inject(
            payload: TrackpadPayload(action: .moveRelative, dx: 20, dy: -10, sequenceNumber: 1, sessionId: "sessA")
        )
        XCTAssertEqual(moveRes, .executed)

        // Fail-safe releaseAllButtons clears held state
        await injector.releaseAllButtons()
        let heldAfterRelease = await injector.currentHeldButtons()
        XCTAssertTrue(heldAfterRelease.isEmpty)

        // New session resets sequence floor so sequence 10 is accepted again
        let newSessionClick = await injector.inject(
            payload: TrackpadPayload(action: .click, button: .right, sequenceNumber: 10, sessionId: "sessB")
        )
        XCTAssertEqual(newSessionClick, .executed)

        XCTAssertEqual(recorder.events.map(\.action), [.buttonDown, .moveRelative, .releaseAllButtons, .click])
    }
    #endif

    // MARK: - 4. BLE Loopback: Fast Path, Reliable Clicks, Mode Switch, Replay & Revocation

    func testBLETrackpadFastPathKeyboardReuseReplayAndRevocation() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.ble.host",
            displayName: "Mac Host",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.ble.client",
            displayName: "iPhone Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.ble.ts")
        let trustRecord = TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput, .trackpadMove, .trackpadScroll, .trackpadEvent],
            preSharedKeyHex: pskHex
        )
        try await trustStore.addOrUpdate(trustRecord)

        let recorder = TrackpadEventRecorder()
        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                if message.command == .keyboardInput,
                   let kb = KeyboardPayload.from(parameters: message.parameters) {
                    recorder.recordKeyboard(kb)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = TrackpadMockBLEChannel(host: bleHost)

        // 1. Authenticate session once via reliable keyboard command
        let kbPayload = KeyboardPayload(action: .insert, text: "hi", sequenceNumber: 1)
        let kbAck = try await bleClient.sendCommandOverChannel(
            .keyboardInput,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: kbPayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        XCTAssertEqual(kbAck.status, .executed)

        // 2. Switch to trackpad mode WITHOUT reconnecting and send unacknowledged move & scroll
        // Install channel as activeChannel by verifying sendUnacknowledgedTrackpadCommand works when activeChannel is set,
        // or test directly through sendUnacknowledgedTrackpadCommand after establishing session on channel.
        // Note: sendCommandOverChannel uses the passed channel; let's attach `channel` via `sendUnacknowledgedTrackpadCommand`?
        // Wait: `sendCommandOverChannel` doesn't set `activeChannel`, so we verify both:
        // (a) `sendCommandOverChannel` for reliable `.trackpadEvent` click & drag on the SAME authenticated session (`useFreshSession: false`),
        let downPayload = TrackpadPayload(action: .buttonDown, button: .left, sequenceNumber: 1, sessionId: "ble-tp-1")
        let downAck = try await bleClient.sendCommandOverChannel(
            .trackpadEvent,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: downPayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        XCTAssertEqual(downAck.status, .executed)

        // (b) Send reliable buttonUp on the SAME cached session without reconnecting
        let upPayload = TrackpadPayload(action: .buttonUp, button: .left, sequenceNumber: 4, sessionId: "ble-tp-1")
        let upAck = try await bleClient.sendCommandOverChannel(
            .trackpadEvent,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: upPayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        XCTAssertEqual(upAck.status, .executed)

        // (c) Inject unacknowledged fast-path move & scroll frames on the same channel (simulating Write Without Response)
        let session = bleClient.getActiveSession(forHostPublicKeyHex: hostIdentity.identity.publicKeyHex)
        XCTAssertNotNil(session, "Session must remain cached across keyboard/trackpad mode switches")

        let movePayload = TrackpadPayload(action: .moveRelative, dx: 18.5, dy: -6.25, sequenceNumber: 2, sessionId: "ble-tp-1")
        let moveMsg = CommandMessage(command: .trackpadMove, timestamp: Date(), validityWindowSeconds: 5.0, parameters: movePayload.toParameters())
        let moveEnvelope = try SecureChannel.seal(
            message: moveMsg,
            sequenceNumber: 10,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: hostIdentity.identity.publicKeyHex,
            sessionKey: session!.clientToHostKey,
            nonceSalt: session!.clientToHostNonceSalt
        )
        let moveFrame = try JSONEncoder().encode(moveEnvelope)
        try await channel.send(frameData: moveFrame)

        let scrollPayload = TrackpadPayload(action: .scroll, scrollX: 0, scrollY: -12.0, sequenceNumber: 3, sessionId: "ble-tp-1")
        let scrollMsg = CommandMessage(command: .trackpadScroll, timestamp: Date(), validityWindowSeconds: 5.0, parameters: scrollPayload.toParameters())
        let scrollEnvelope = try SecureChannel.seal(
            message: scrollMsg,
            sequenceNumber: 11,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: hostIdentity.identity.publicKeyHex,
            sessionKey: session!.clientToHostKey,
            nonceSalt: session!.clientToHostNonceSalt
        )
        try await channel.send(frameData: try JSONEncoder().encode(scrollEnvelope))

        // Verify unacknowledged move/scroll produced NO extra ACK responses (only kbAck, downAck, upAck + initial handshake)
        XCTAssertEqual(recorder.keyboardPayloads.count, 1)
        XCTAssertEqual(recorder.events.map(\.action), [.buttonDown, .buttonUp, .moveRelative, .scroll])
        XCTAssertEqual(recorder.events[2].dx, 18.5, accuracy: 0.01)
        XCTAssertEqual(recorder.events[3].scrollY, -12.0, accuracy: 0.01)

        // 3. Replay attack on fast-path frame must be rejected (sequence 10 already consumed)
        try await channel.send(frameData: moveFrame)
        XCTAssertEqual(recorder.events.count, 4, "Replayed fast-path trackpad frame must not execute")

        // 4. Revoked peer must be rejected even on cached BLE session
        try await trustStore.revoke(id: trustRecord.id)
        let postRevokeMsg = CommandMessage(
            command: .trackpadMove,
            timestamp: Date(),
            validityWindowSeconds: 5.0,
            parameters: TrackpadPayload(action: .moveRelative, dx: 5, dy: 5, sequenceNumber: 5, sessionId: "ble-tp-1").toParameters()
        )
        let postRevokeEnv = try SecureChannel.seal(
            message: postRevokeMsg,
            sequenceNumber: 12,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: hostIdentity.identity.publicKeyHex,
            sessionKey: session!.clientToHostKey,
            nonceSalt: session!.clientToHostNonceSalt
        )
        try await channel.send(frameData: try JSONEncoder().encode(postRevokeEnv))
        XCTAssertEqual(recorder.events.count, 4, "Revoked peer trackpad command must not execute")
    }

    // MARK: - 5. Wi-Fi (TCP) End-to-End Trackpad Execution

    func testWiFiTrackpadEndToEndExecution() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.wifi.host",
            displayName: "WiFi Mac Host",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.wifi.client",
            displayName: "WiFi iPhone Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.wifi.ts")
        let trustRecord = TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput, .trackpadMove, .trackpadScroll, .trackpadEvent],
            preSharedKeyHex: pskHex
        )
        try await trustStore.addOrUpdate(trustRecord)

        let recorder = TrackpadEventRecorder()
        let port: UInt16 = 5957
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-tp-test._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                return .rejected("Unexpected")
            }
        )
        try await server.start()
        try await Task.sleep(nanoseconds: 250_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        let moveAck = try await client.sendCommand(
            .trackpadMove,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            parameters: TrackpadPayload(action: .moveRelative, dx: 12, dy: 9, sequenceNumber: 1, sessionId: "wifi-tp").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(moveAck.status, .executed)

        let clickAck = try await client.sendCommand(
            .trackpadEvent,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            parameters: TrackpadPayload(action: .click, button: .left, sequenceNumber: 2, sessionId: "wifi-tp").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(clickAck.status, .executed)

        await server.stop()
        XCTAssertEqual(recorder.events.map(\.action), [.moveRelative, .click])
    }

    // MARK: - 5b. Persistent Wi-Fi Trackpad Session Reuse

    func testPersistentWiFiTrackpadSessionReusesSingleTCPConnectionAndHandshake() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.pwifi.host",
            displayName: "Persistent WiFi Mac",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.pwifi.client",
            displayName: "Persistent WiFi iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.pwifi.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput, .trackpadMove, .trackpadScroll, .trackpadEvent],
            preSharedKeyHex: pskHex
        ))

        let recorder = TrackpadEventRecorder()
        let port: UInt16 = 5958
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-tp-pwifi._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                return .rejected("Unexpected")
            }
        )
        try await server.start()
        try await Task.sleep(nanoseconds: 250_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        try await client.ensurePersistentWiFiSession(
            toEndpoint: endpoint,
            trustedHost: hostIdentity.identity,
            masterPSK: psk
        )
        let isActiveBefore = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertTrue(isActiveBefore)

        for i in 1...8 {
            let ack = try await client.sendTrackpadOverPersistentWiFi(
                .trackpadMove,
                toEndpoint: endpoint,
                trustedHost: hostIdentity.identity,
                parameters: TrackpadPayload(action: .moveRelative, dx: Double(i), dy: -Double(i), sequenceNumber: UInt64(i), sessionId: "pwifi-1").toParameters(),
                masterPSK: psk
            )
            XCTAssertEqual(ack.status, .executed)
        }
        let scrollAck = try await client.sendTrackpadOverPersistentWiFi(
            .trackpadScroll,
            toEndpoint: endpoint,
            trustedHost: hostIdentity.identity,
            parameters: TrackpadPayload(action: .scroll, scrollX: 0, scrollY: -5.0, sequenceNumber: 9, sessionId: "pwifi-1").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(scrollAck.status, .executed)
        let clickAck = try await client.sendTrackpadOverPersistentWiFi(
            .trackpadEvent,
            toEndpoint: endpoint,
            trustedHost: hostIdentity.identity,
            parameters: TrackpadPayload(action: .click, button: .left, sequenceNumber: 10, sessionId: "pwifi-1").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(clickAck.status, .executed)

        let isActiveAfter = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertTrue(isActiveAfter, "Persistent Wi-Fi session must remain active across repeated frames")
        await client.disconnectPersistentWiFiSession()
        let isActivePostDisconnect = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertFalse(isActivePostDisconnect)

        await server.stop()
        XCTAssertEqual(recorder.events.count, 10)
        XCTAssertEqual(recorder.events.last?.action, .click)
    }

    // MARK: - 5c. BLE Probe Authorization vs Ping Rejection

    func testBLETrackpadProbeAuthorizedWhileDiagnosticsPingRemainsRejected() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.probe.host",
            displayName: "Mac Probe Host",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.probe.client",
            displayName: "iPhone Probe Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        // Default pairing grants [.sleep] (not .ping)
        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.probe.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let recorder = TrackpadEventRecorder()
        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                return .executed
            }
        )

        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = TrackpadMockBLEChannel(host: bleHost)

        // 1. .ping must still be rejected when only .sleep is authorized
        do {
            _ = try await bleClient.sendCommandOverChannel(
                .ping,
                channel: channel,
                trustedHost: hostIdentity.identity,
                parameters: [:],
                masterPSK: psk,
                useFreshSession: true,
                reuseActiveSession: true
            )
            XCTFail("Expected .ping to be rejected when not in authorizedCapabilities")
        } catch HandshakeClient.ClientError.commandRejected(let reason) {
            XCTAssertTrue(reason.contains("Diagnostics Ping"))
        }

        // 2. Non-mutating .trackpadEvent(.releaseAllButtons) probe must succeed and cache session
        let probePayload = TrackpadPayload(action: .releaseAllButtons, sequenceNumber: 0, sessionId: "ble-probe")
        let probeAck = try await bleClient.sendCommandOverChannel(
            .trackpadEvent,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: probePayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        XCTAssertEqual(probeAck.status, .executed)
        XCTAssertNotNil(bleClient.getActiveSession(forHostPublicKeyHex: hostIdentity.identity.publicKeyHex))
        XCTAssertEqual(recorder.events.map(\.action), [.releaseAllButtons])
    }

    // MARK: - 5d. Wi-Fi Cancellation & Concurrent Establishment Safety

    func testPersistentWiFiCancelledEstablishmentNeverStoresSession() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.cancel.host",
            displayName: "Cancel WiFi Mac",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.cancel.client",
            displayName: "Cancel WiFi iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.cancel.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let port: UInt16 = 5959
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-tp-cancel._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { _, _ in .executed }
        )
        try await server.start()
        try await Task.sleep(nanoseconds: 200_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        let task = Task {
            try await client.ensurePersistentWiFiSession(
                toEndpoint: endpoint,
                trustedHost: hostIdentity.identity,
                masterPSK: psk
            )
        }
        task.cancel()
        do {
            try await task.value
        } catch {
            // Expected CancellationError or connection cancellation
        }

        let isActive = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertFalse(isActive, "Cancelled establishment must never store an active Wi-Fi session")
        await server.stop()
    }

    func testConcurrentWiFiSessionEstablishmentCoalescesSafely() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.conc.host",
            displayName: "Concurrent WiFi Mac",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.conc.client",
            displayName: "Concurrent WiFi iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.conc.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let recorder = TrackpadEventRecorder()
        let port: UInt16 = 5960
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-tp-conc._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                return .rejected("Unexpected")
            }
        )
        try await server.start()
        try await Task.sleep(nanoseconds: 200_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<5 {
                group.addTask {
                    try await client.ensurePersistentWiFiSession(
                        toEndpoint: endpoint,
                        trustedHost: hostIdentity.identity,
                        masterPSK: psk
                    )
                }
            }
            try await group.waitForAll()
        }

        let isActive = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertTrue(isActive)

        let moveAck = try await client.sendTrackpadOverPersistentWiFi(
            .trackpadMove,
            toEndpoint: endpoint,
            trustedHost: hostIdentity.identity,
            parameters: TrackpadPayload(action: .moveRelative, dx: 4, dy: 4, sequenceNumber: 1, sessionId: "conc-1").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(moveAck.status, .executed)
        await client.disconnectPersistentWiFiSession()
        await server.stop()
        XCTAssertEqual(recorder.events.count, 1)
    }

    // MARK: - 6. TrackpadPerfMetrics Percentiles

    func testTrackpadPerfMetricsPercentiles() {
        let metrics = TrackpadPerfMetrics(maxSamples: 100)
        XCTAssertEqual(metrics.summary().count, 0)

        for ms in 1...100 {
            metrics.record(durationNs: UInt64(ms) * 1_000_000)
        }
        let summary = metrics.summary()
        XCTAssertEqual(summary.count, 100)
        XCTAssertGreaterThanOrEqual(summary.p50Ms, 49.0)
        XCTAssertLessThanOrEqual(summary.p50Ms, 51.0)
        XCTAssertGreaterThanOrEqual(summary.p95Ms, 94.0)
        XCTAssertGreaterThanOrEqual(summary.p99Ms, 98.0)

        metrics.reset()
        XCTAssertEqual(metrics.summary().count, 0)
    }

    // MARK: - 7. Phase 2.1 Performance & Backpressure Safety

    func testRapidMovementBurstsCoalesceWithZeroStaleBacklog() {
        var coalescer = TrackpadMotionCoalescer()
        for i in 1...200 {
            let sign = (i % 4 == 0) ? -1.0 : 1.0
            coalescer.accumulateMove(dx: 2.0 * sign, dy: 1.0 * sign, captureNs: UInt64(i * 1_000_000))
        }
        // 150 positive (+2/+1) and 50 negative (-2/-1) -> net +200/+100
        let drained = coalescer.drainMove()
        XCTAssertNotNil(drained)
        XCTAssertEqual(drained?.dx ?? 0, 200.0, accuracy: 0.001)
        XCTAssertEqual(drained?.dy ?? 0, 100.0, accuracy: 0.001)
        XCTAssertEqual(drained?.captureNs, 200_000_000)
        // Zero stale backlog after single drain
        XCTAssertFalse(coalescer.hasPendingMove)
        XCTAssertNil(coalescer.drainMove())
    }

    func testBLEBackpressureIsNonBlockingAndNeverStalls150ms() async throws {
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.bp.client",
            displayName: "Backpressure Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )
        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        XCTAssertFalse(bleClient.isReadyForUnacknowledgedWrite)

        let startNs = DispatchTime.now().uptimeNanoseconds
        do {
            try await bleClient.sendUnacknowledgedFrame(Data([0x01, 0x02, 0x03]))
            XCTFail("Expected non-writable peripheral to fail immediately")
        } catch let err as BLETransportError {
            XCTAssertTrue(err == .characteristicNotFound || err == .backpressure)
        }
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds &- startNs) / 1_000_000.0
        XCTAssertLessThan(elapsedMs, 50.0, "Backpressure / unwritable check must return immediately without 150ms timeout")
    }

    #if os(macOS)
    func testClicksDuringMovementAndDisconnectDuringDragReleaseSafety() async {
        let recorder = TrackpadEventRecorder()
        let injector = MacTrackpadInjector(
            customHandler: { payload in
                recorder.recordTrackpad(payload)
                return true
            },
            accessibilityChecker: { true }
        )

        _ = await injector.inject(payload: TrackpadPayload(action: .moveRelative, dx: 10, dy: 5, sequenceNumber: 1, sessionId: "drag-1"))
        _ = await injector.inject(payload: TrackpadPayload(action: .buttonDown, button: .left, sequenceNumber: 1, sessionId: "drag-1"))
        _ = await injector.inject(payload: TrackpadPayload(action: .moveRelative, dx: 25, dy: 15, sequenceNumber: 2, sessionId: "drag-1"))
        let heldMidDrag = await injector.currentHeldButtons()
        XCTAssertEqual(heldMidDrag, [.left])

        // Simulate disconnect during active drag
        await injector.releaseAllButtons()
        let heldPostDisconnect = await injector.currentHeldButtons()
        XCTAssertTrue(heldPostDisconnect.isEmpty)
        XCTAssertEqual(recorder.events.map(\.action), [.moveRelative, .buttonDown, .moveRelative, .releaseAllButtons])
    }
    #endif

    // MARK: - 8. Phase 2.3 Binary Trackpad Fast Path Protocol & BLE Integration

    func testBinaryTrackpadFrameRoundTripSizeAndSingleChunkFraming() throws {
        XCTAssertEqual(TrackpadBinaryFrame.wireSize, 39)
        let sessionId = UUID()
        let key = SymmetricKey(size: .bits256)
        let salt = Data([0x11, 0x22, 0x33, 0x44])

        let moveFrame = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 24.5,
            dy: -13.2,
            sequenceNumber: 1,
            trackpadSequence: 42,
            sessionId: sessionId,
            sessionKey: key,
            nonceSalt: salt
        )
        XCTAssertEqual(moveFrame.count, 39)
        XCTAssertEqual(moveFrame.first, TrackpadBinaryFrame.magicByte)

        // With BLEPacketFraming (5-byte header + 39-byte payload = 44 bytes), fits in 1 GATT write at >= 44B MTU
        let chunksAt180 = try BLEPacketFraming.chunk(frame: moveFrame, maxChunkSize: 180)
        XCTAssertEqual(chunksAt180.count, 1)
        XCTAssertEqual(chunksAt180[0].count, 44)
    }

    func testBinaryTrackpadFrameSecurityTamperWrongKeyWrongSessionReplayAndMalformed() async throws {
        let sessionId = UUID()
        let otherSessionId = UUID()
        let key = SymmetricKey(size: .bits256)
        let wrongKey = SymmetricKey(size: .bits256)
        let salt = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let seqCounter = SequenceCounter()

        let validMove = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 12.3,
            dy: -4.7,
            sequenceNumber: 1,
            trackpadSequence: 10,
            sessionId: sessionId,
            sessionKey: key,
            nonceSalt: salt
        )

        // 1. Valid open succeeds
        let decoded = try await TrackpadBinaryFrame.open(
            validMove,
            sessionId: sessionId,
            sessionKey: key,
            nonceSalt: salt,
            sequenceCounter: seqCounter
        )
        XCTAssertEqual(decoded.frameType, .moveRelative)
        XCTAssertEqual(decoded.dx, 12.3, accuracy: 0.05)
        XCTAssertEqual(decoded.dy, -4.7, accuracy: 0.05)
        XCTAssertEqual(decoded.sequenceNumber, 1)
        XCTAssertEqual(decoded.trackpadSequence, 10)

        // 2. Replay rejected
        do {
            _ = try await TrackpadBinaryFrame.open(validMove, sessionId: sessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Replayed binary frame must be rejected")
        } catch TrackpadBinaryFrame.FrameError.replayDetected(1) {}

        // 3. Tampered ciphertext & tampered tag rejected
        var tamperedCT = try TrackpadBinaryFrame.seal(frameType: .scroll, dx: 1.0, dy: -2.0, sequenceNumber: 2, sessionId: sessionId, sessionKey: key, nonceSalt: salt)
        tamperedCT[16] ^= 0xFF
        do {
            _ = try await TrackpadBinaryFrame.open(tamperedCT, sessionId: sessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Tampered ciphertext must fail authentication")
        } catch TrackpadBinaryFrame.FrameError.authenticationFailed {}

        var tamperedTag = try TrackpadBinaryFrame.seal(frameType: .scroll, dx: 1.0, dy: -2.0, sequenceNumber: 3, sessionId: sessionId, sessionKey: key, nonceSalt: salt)
        tamperedTag[TrackpadBinaryFrame.wireSize - 1] ^= 0x01
        do {
            _ = try await TrackpadBinaryFrame.open(tamperedTag, sessionId: sessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Tampered tag must fail authentication")
        } catch TrackpadBinaryFrame.FrameError.authenticationFailed {}

        // 4. Wrong session & wrong key rejected
        let frame4 = try TrackpadBinaryFrame.seal(frameType: .moveRelative, dx: 5, dy: 5, sequenceNumber: 4, sessionId: sessionId, sessionKey: key, nonceSalt: salt)
        do {
            _ = try await TrackpadBinaryFrame.open(frame4, sessionId: otherSessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Wrong session must be rejected")
        } catch TrackpadBinaryFrame.FrameError.sessionMismatch {}

        do {
            _ = try await TrackpadBinaryFrame.open(frame4, sessionId: sessionId, sessionKey: wrongKey, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Wrong key must fail authentication")
        } catch TrackpadBinaryFrame.FrameError.authenticationFailed {}

        // 5. Invalid lengths, headers, non-finite values, and sequence overflow
        XCTAssertThrowsError(try TrackpadBinaryFrame.seal(frameType: .moveRelative, dx: .nan, dy: 1, sequenceNumber: 5, sessionId: sessionId, sessionKey: key, nonceSalt: salt))
        XCTAssertThrowsError(try TrackpadBinaryFrame.seal(frameType: .moveRelative, dx: 1, dy: 1, sequenceNumber: UInt64.max, sessionId: sessionId, sessionKey: key, nonceSalt: salt))

        do {
            _ = try await TrackpadBinaryFrame.open(Data([0x48, 0x02]), sessionId: sessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Short frame must fail")
        } catch TrackpadBinaryFrame.FrameError.invalidLength(2) {}

        var badType = frame4
        badType[2] = 0x7F
        do {
            _ = try await TrackpadBinaryFrame.open(badType, sessionId: sessionId, sessionKey: key, nonceSalt: salt, sequenceCounter: seqCounter)
            XCTFail("Invalid frameType must fail")
        } catch TrackpadBinaryFrame.FrameError.invalidFrameType(0x7F) {}

        // 6. Nonce uniqueness across sequences and reconnect salts
        let n1 = SecureChannel.makeDeterministicNonce(salt: salt, sequenceNumber: 1)
        let n2 = SecureChannel.makeDeterministicNonce(salt: salt, sequenceNumber: 2)
        let n3 = SecureChannel.makeDeterministicNonce(salt: Data([0x01, 0x02, 0x03, 0x04]), sequenceNumber: 1)
        XCTAssertNotEqual(Data(n1), Data(n2))
        XCTAssertNotEqual(Data(n1), Data(n3))
    }

    func testBLEBinaryFastPathEndToEndOverMockChannelWithReplayAndRevocation() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.bin.host",
            displayName: "Binary Mac Host",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.bin.client",
            displayName: "Binary iPhone Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustRecord = TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        )
        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.bin.ts")
        try await trustStore.addOrUpdate(trustRecord)

        let recorder = TrackpadEventRecorder()
        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isTrackpadControl,
                   let payload = TrackpadPayload.from(parameters: message.parameters) {
                    recorder.recordTrackpad(payload)
                    return .executed
                }
                return .rejected("Unexpected")
            }
        )

        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = TrackpadMockBLEChannel(host: bleHost)

        // 1. Authenticate session via non-mutating .releaseAllButtons probe
        let probeAck = try await bleClient.sendCommandOverChannel(
            .trackpadEvent,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: TrackpadPayload(action: .releaseAllButtons, sequenceNumber: 0, sessionId: "bin-init").toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        XCTAssertEqual(probeAck.status, .executed)

        let session = bleClient.getActiveSession(forHostPublicKeyHex: hostIdentity.identity.publicKeyHex)!
        let binMove = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 19.2,
            dy: -8.4,
            sequenceNumber: 20,
            trackpadSequence: 1,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        try await channel.send(frameData: binMove)

        let binScroll = try TrackpadBinaryFrame.seal(
            frameType: .scroll,
            dx: 0.0,
            dy: -6.5,
            sequenceNumber: 21,
            trackpadSequence: 2,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        try await channel.send(frameData: binScroll)

        XCTAssertEqual(recorder.events.count, 3)
        XCTAssertEqual(recorder.events[1].action, .moveRelative)
        XCTAssertEqual(recorder.events[1].dx, 19.2, accuracy: 0.05)
        XCTAssertEqual(recorder.events[2].action, .scroll)
        XCTAssertEqual(recorder.events[2].scrollY, -6.5, accuracy: 0.05)

        // Replay must be ignored
        try await channel.send(frameData: binMove)
        XCTAssertEqual(recorder.events.count, 3)

        // Revoked peer must be rejected
        try await trustStore.revoke(id: trustRecord.id)
        let postRevoke = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 5.0,
            dy: 5.0,
            sequenceNumber: 22,
            trackpadSequence: 3,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        try await channel.send(frameData: postRevoke)
        XCTAssertEqual(recorder.events.count, 3)

        let diag = bleHost.binaryTrackpadRxDiagnosticsSnapshot()
        XCTAssertEqual(diag.binaryFramesReceived, 4)
        XCTAssertEqual(diag.decodedFrames, 3)
        XCTAssertEqual(diag.dispatchedToInjector, 2)
        XCTAssertEqual(diag.cgEventPostAttempts, 2)
        XCTAssertEqual(diag.replayAndSessionTagRejections, 1)
        XCTAssertEqual(diag.trustStoreAndCapabilityRejections, 1)
        XCTAssertEqual(diag.receiveToInjectLatency.count, 2)
        XCTAssertEqual(diag.lastRejectionReason, "trust_revoked_or_inactive")
    }

    func testMacBinaryTrackpadRxDiagnosticsAuthAndMissingSessionClassification() async throws {
        let kc = TrackpadTestKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tp.diag.host",
            displayName: "Diag Mac Host",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tp.diag.client",
            displayName: "Diag iPhone Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tp.diag.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { _, _ in .failed("Accessibility permission required") }
        )
        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = TrackpadMockBLEChannel(host: bleHost)

        // 1. Before session exists -> missingOrExpiredSessionRejections
        let preSessionFrame = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 1,
            dy: 1,
            sequenceNumber: 1,
            sessionId: UUID(),
            sessionKey: psk,
            nonceSalt: Data([0x01, 0x02, 0x03, 0x04])
        )
        try await channel.send(frameData: preSessionFrame)
        XCTAssertEqual(bleHost.binaryTrackpadRxDiagnosticsSnapshot().missingOrExpiredSessionRejections, 1)

        // 2. Establish session via .releaseAllButtons probe
        _ = try await bleClient.sendCommandOverChannel(
            .trackpadEvent,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: TrackpadPayload(action: .releaseAllButtons, sequenceNumber: 0, sessionId: "diag-init").toParameters(),
            masterPSK: psk,
            useFreshSession: true,
            reuseActiveSession: true
        )
        let session = bleClient.getActiveSession(forHostPublicKeyHex: hostIdentity.identity.publicKeyHex)!

        // 3. Tampered auth tag -> authenticationFailures
        var tampered = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 3,
            dy: 4,
            sequenceNumber: 20,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        tampered[TrackpadBinaryFrame.wireSize - 1] ^= 0xFF
        try await channel.send(frameData: tampered)
        XCTAssertEqual(bleHost.binaryTrackpadRxDiagnosticsSnapshot().authenticationFailures, 1)

        // 4. Valid frame when injector reports permission denied -> injectorPermissionDenied
        let validFrame = try TrackpadBinaryFrame.seal(
            frameType: .moveRelative,
            dx: 3,
            dy: 4,
            sequenceNumber: 21,
            trackpadSequence: 1,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        try await channel.send(frameData: validFrame)
        let snap = bleHost.binaryTrackpadRxDiagnosticsSnapshot()
        XCTAssertEqual(snap.injectorPermissionDenied, 1)
        XCTAssertEqual(snap.lastRejectionReason, "injector_permission_denied")
    }

    func testPointerAccelerationCurveAndDiagonalConsistency() {
        let slowGain = TrackpadPointerAccelerator.gain(forSpeedPtPerSec: 30.0, sensitivity: 1.6)
        let normalGain = TrackpadPointerAccelerator.gain(forSpeedPtPerSec: 230.0, sensitivity: 1.6)
        let fastGain = TrackpadPointerAccelerator.gain(forSpeedPtPerSec: 1600.0, sensitivity: 1.6)

        XCTAssertEqual(slowGain, 0.70 * 1.6, accuracy: 0.0001)
        XCTAssertGreaterThan(normalGain, slowGain)
        XCTAssertGreaterThan(fastGain, normalGain)
        XCTAssertEqual(fastGain, 3.60 * 1.6, accuracy: 0.0001)

        var accelerator = TrackpadPointerAccelerator()
        let first = accelerator.accelerate(dx: 3.0, dy: 4.0, sensitivity: 1.6, timestampNs: 1_000_000_000)
        let second = accelerator.accelerate(dx: 12.0, dy: 16.0, sensitivity: 1.6, timestampNs: 1_016_000_000)

        XCTAssertEqual(first.dy / first.dx, 4.0 / 3.0, accuracy: 0.0001)
        XCTAssertEqual(second.dy / second.dx, 4.0 / 3.0, accuracy: 0.0001)
    }

    func testCoalescerTracksCoalescedSampleCount() {
        var coalescer = TrackpadMotionCoalescer()
        coalescer.accumulateMove(dx: 2.0, dy: 1.0, captureNs: 100)
        XCTAssertEqual(coalescer.coalescedSampleCount, 0)
        coalescer.accumulateMove(dx: 3.0, dy: 2.0, captureNs: 200)
        coalescer.accumulateMove(dx: 1.5, dy: -0.5, captureNs: 300)
        XCTAssertEqual(coalescer.coalescedSampleCount, 2)
        let drained = coalescer.drainMove()
        XCTAssertEqual(drained?.dx ?? 0, 6.5, accuracy: 0.0001)
        XCTAssertEqual(drained?.dy ?? 0, 2.5, accuracy: 0.0001)
    }

    func testMultiTouchSystemGestureDetectorThresholdsAndSingleFire() {
        var detector = TrackpadMultiTouchGestureDetector()

        // 1-finger and 2-finger never trigger system gestures
        XCTAssertNil(detector.update(fingerCount: 1, centroidX: 100, centroidY: 200, timestampNs: 1_000_000_000))
        XCTAssertNil(detector.update(fingerCount: 2, centroidX: 100, centroidY: 100, timestampNs: 1_100_000_000))

        // 3-finger upward swipe triggers Mission Control exactly once
        XCTAssertNil(detector.update(fingerCount: 3, centroidX: 150, centroidY: 300, timestampNs: 2_000_000_000))
        XCTAssertEqual(
            detector.update(fingerCount: 3, centroidX: 152, centroidY: 220, timestampNs: 2_120_000_000),
            .missionControl
        )
        // Continued upward movement in same gesture does not re-fire
        XCTAssertNil(detector.update(fingerCount: 3, centroidX: 152, centroidY: 140, timestampNs: 2_200_000_000))

        // Reset allows next gesture; slow drift does not fire
        detector.reset()
        XCTAssertNil(detector.update(fingerCount: 3, centroidX: 150, centroidY: 300, timestampNs: 3_000_000_000))
        XCTAssertNil(detector.update(fingerCount: 3, centroidX: 150, centroidY: 230, timestampNs: 4_500_000_000))

        // 4-finger swipe left triggers spaceLeft once
        detector.reset()
        XCTAssertNil(detector.update(fingerCount: 4, centroidX: 250, centroidY: 200, timestampNs: 5_000_000_000))
        XCTAssertEqual(
            detector.update(fingerCount: 4, centroidX: 160, centroidY: 205, timestampNs: 5_150_000_000),
            .spaceLeft
        )
        XCTAssertNil(detector.update(fingerCount: 4, centroidX: 100, centroidY: 205, timestampNs: 5_220_000_000))

        // 4-finger swipe right triggers spaceRight once
        detector.reset()
        XCTAssertNil(detector.update(fingerCount: 4, centroidX: 120, centroidY: 200, timestampNs: 6_000_000_000))
        XCTAssertEqual(
            detector.update(fingerCount: 4, centroidX: 210, centroidY: 202, timestampNs: 6_150_000_000),
            .spaceRight
        )
    }

    func testSystemGesturePayloadRoundTripAndInjectorDeduplication() async {
        for action in [TrackpadPayload.Action.missionControl, .spaceLeft, .spaceRight] {
            let payload = TrackpadPayload(action: action, sequenceNumber: 42, sessionId: "sess-1")
            let decoded = TrackpadPayload.from(parameters: payload.toParameters())
            XCTAssertEqual(decoded?.action, action)
            XCTAssertEqual(decoded?.sequenceNumber, 42)
        }

        final class Counter: @unchecked Sendable {
            var actions: [TrackpadPayload.Action] = []
        }
        let counter = Counter()
        let injector = MacTrackpadInjector(
            customHandler: { payload in
                counter.actions.append(payload.action)
                return true
            },
            accessibilityChecker: { true }
        )

        let mc = TrackpadPayload(action: .missionControl, sequenceNumber: 1, sessionId: "s1")
        let sl = TrackpadPayload(action: .spaceLeft, sequenceNumber: 2, sessionId: "s1")
        let sr = TrackpadPayload(action: .spaceRight, sequenceNumber: 3, sessionId: "s1")

        let r1 = await injector.inject(payload: mc)
        let r1Dup = await injector.inject(payload: mc)
        let r2 = await injector.inject(payload: sl)
        let r3 = await injector.inject(payload: sr)

        XCTAssertEqual(r1, .executed)
        XCTAssertEqual(r1Dup, .duplicateIgnored(1))
        XCTAssertEqual(r2, .executed)
        XCTAssertEqual(r3, .executed)
        XCTAssertEqual(counter.actions, [.missionControl, .spaceLeft, .spaceRight])
    }
}
