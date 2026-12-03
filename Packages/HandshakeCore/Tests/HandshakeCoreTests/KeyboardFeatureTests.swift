import XCTest
import CryptoKit
import Network
#if os(macOS)
import CoreGraphics
#endif
@testable import HandshakeCore

private final class MockKeyboardKeychainStore: KeychainStoring, @unchecked Sendable {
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

private final class MockBLEChannel: HandshakeFramedTransport, @unchecked Sendable {
    let transportType: TransportType = .bluetoothLE
    private let host: BLEPeripheralHost
    private let centralId: UUID
    private let lock = NSLock()
    private var responses: [Data] = []
    private var closed = false

    init(host: BLEPeripheralHost, centralId: UUID = UUID()) {
        self.host = host
        self.centralId = centralId
    }

    func send(frameData: Data) async throws {
        guard !isClosed() else { throw BLETransportError.disconnected }
        await host.processInboundFrame(frameData, fromCentralId: centralId) { [weak self] response in
            self?.enqueue(response)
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

private final class TestRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _payloads: [KeyboardPayload] = []
    private var _actions: [String] = []

    var payloads: [KeyboardPayload] {
        lock.lock()
        defer { lock.unlock() }
        return _payloads
    }

    var actions: [String] {
        lock.lock()
        defer { lock.unlock() }
        return _actions
    }

    func record(_ payload: KeyboardPayload) {
        lock.lock()
        defer { lock.unlock() }
        _payloads.append(payload)
    }

    func recordAction(_ action: String) {
        lock.lock()
        defer { lock.unlock() }
        _actions.append(action)
    }
}

final class KeyboardFeatureTests: XCTestCase {

    // MARK: - 1. Payload Serialization & Deserialization

    func testKeyboardPayloadSerializationRoundTrip() throws {
        let payload = KeyboardPayload(
            action: .insert,
            text: "Hello, World! 123",
            deleteCount: 1,
            sequenceNumber: 42,
            timestamp: Date()
        )

        // Test direct JSON serialization
        let jsonData = try JSONEncoder().encode(payload)
        let decoded = try JSONDecoder().decode(KeyboardPayload.self, from: jsonData)

        XCTAssertEqual(payload.action, decoded.action)
        XCTAssertEqual(payload.text, decoded.text)
        XCTAssertEqual(payload.deleteCount, decoded.deleteCount)
        XCTAssertEqual(payload.sequenceNumber, decoded.sequenceNumber)

        // Test parameter dictionary conversion for CommandMessage embedding
        let params = payload.toParameters()
        guard let fromParams = KeyboardPayload.from(parameters: params) else {
            XCTFail("Failed to decode KeyboardPayload from parameters")
            return
        }

        XCTAssertEqual(fromParams.action, .insert)
        XCTAssertEqual(fromParams.text, "Hello, World! 123")
        XCTAssertEqual(fromParams.sequenceNumber, 42)
    }

    // MARK: - 2. Unicode and Special Characters

    func testKeyboardPayloadUnicodeAndSpecialCharacters() throws {
        let testStrings = [
            "Emojis: 🎉 👋 🚀 💻 🛡️",
            "Accents: à é î ô ù ç ñ ü",
            "Non-Latin: 日本語 中文 한국어 العربية עברית",
            "Punctuation & Symbols: !@#$%^&*()_+-=[]{}|;':\",./<>?`~\\",
            "Whitespace & Control: \n \t \r \n\n\t"
        ]

        for (idx, str) in testStrings.enumerated() {
            let payload = KeyboardPayload(
                action: .insert,
                text: str,
                sequenceNumber: UInt64(idx + 1)
            )

            let params = payload.toParameters()
            guard let extracted = KeyboardPayload.from(parameters: params) else {
                XCTFail("Failed to extract Unicode string: \(str)")
                continue
            }

            XCTAssertEqual(extracted.text, str)
            XCTAssertEqual(extracted.sequenceNumber, UInt64(idx + 1))
        }
    }

    // MARK: - 3. Delete Action & Count Clamping

    func testKeyboardPayloadDeleteAction() throws {
        let deletePayload = KeyboardPayload(
            action: .delete,
            deleteCount: 5,
            sequenceNumber: 10
        )

        let params = deletePayload.toParameters()
        guard let extracted = KeyboardPayload.from(parameters: params) else {
            XCTFail("Failed to extract delete payload")
            return
        }

        XCTAssertEqual(extracted.action, .delete)
        XCTAssertEqual(extracted.deleteCount, 5)
        XCTAssertEqual(extracted.sequenceNumber, 10)
        XCTAssertNil(extracted.text)

        // Test clamping: negative or zero count clamps to 1; > 100 clamps to 100
        let zeroCount = KeyboardPayload(action: .delete, deleteCount: 0)
        XCTAssertEqual(zeroCount.deleteCount, 1)

        let hugeCount = KeyboardPayload(action: .delete, deleteCount: 500)
        XCTAssertEqual(hugeCount.deleteCount, 100)
    }

    // MARK: - 4. Empty and Malformed Inputs

    func testKeyboardPayloadMalformedHandling() {
        // Missing action
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_text": "hello"]))

        // Invalid action string
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "invalid_action", "kb_text": "hello"]))

        // Insert action without text parameter
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "insert"]))

        // Empty text insert
        let emptyPayload = KeyboardPayload(action: .insert, text: "")
        XCTAssertEqual(emptyPayload.text, "")
        let emptyParams = emptyPayload.toParameters()
        let extractedEmpty = KeyboardPayload.from(parameters: emptyParams)
        XCTAssertEqual(extractedEmpty?.text, "")

        // Extra large text exceeding maxInsertLength is safely clamped
        let massiveString = String(repeating: "A", count: 10_000)
        let clampedPayload = KeyboardPayload(action: .insert, text: massiveString)
        XCTAssertEqual(clampedPayload.text?.count, KeyboardPayload.maxInsertLength)
    }

    // MARK: - 5. CommandMessage Integration Round-Trip

    func testCommandMessageWithKeyboardPayloadEmbedding() throws {
        let payload = KeyboardPayload(
            action: .insert,
            text: "Type this into Mac 🖥️",
            sequenceNumber: 7
        )

        let message = CommandMessage(
            command: .keyboardInput,
            parameters: payload.toParameters()
        )

        let data = try JSONEncoder().encode(message)
        let decodedMessage = try JSONDecoder().decode(CommandMessage.self, from: data)

        XCTAssertEqual(decodedMessage.command, .keyboardInput)
        let extractedPayload = KeyboardPayload.from(parameters: decodedMessage.parameters)
        XCTAssertNotNil(extractedPayload)
        XCTAssertEqual(extractedPayload?.text, "Type this into Mac 🖥️")
        XCTAssertEqual(extractedPayload?.sequenceNumber, 7)
    }

    // MARK: - 6. MacKeyboardInjector Duplicate Rejection

    #if os(macOS)
    func testMacKeyboardInjectorReplayAndDuplicatePrevention() async {
        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            recorder.record(payload)
            return true
        })

        let p1 = KeyboardPayload(action: .insert, text: "A", sequenceNumber: 1)
        let res1 = await injector.inject(payload: p1)
        XCTAssertEqual(res1, .executed)
        XCTAssertEqual(recorder.payloads.count, 1)

        // Same sequence re-injected -> must be duplicateIgnored
        let res1Duplicate = await injector.inject(payload: p1)
        XCTAssertEqual(res1Duplicate, .duplicateIgnored(1))
        XCTAssertEqual(recorder.payloads.count, 1) // Handler was NOT invoked again

        // Next sequence -> executed
        let p2 = KeyboardPayload(action: .insert, text: "B", sequenceNumber: 2)
        let res2 = await injector.inject(payload: p2)
        XCTAssertEqual(res2, .executed)
        XCTAssertEqual(recorder.payloads.count, 2)

        // Older sequence -> duplicateIgnored
        let resOlder = await injector.inject(payload: p1)
        XCTAssertEqual(resOlder, .duplicateIgnored(1))
        XCTAssertEqual(recorder.payloads.count, 2)
    }

    func testMacKeyboardInjectorCustomHandlerReceivesAllEvents() async {
        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            switch payload.action {
            case .insert:
                recorder.recordAction("insert:\(payload.text ?? "")")
            case .delete:
                recorder.recordAction("delete:\(payload.deleteCount)")
            case .specialKey, .keyDown, .keyUp, .releaseAllKeys:
                recorder.recordAction("\(payload.action.rawValue):\(payload.specialKey?.rawValue ?? "")")
            }
            return true
        })

        _ = await injector.inject(payload: KeyboardPayload(action: .insert, text: "H", sequenceNumber: 1))
        _ = await injector.inject(payload: KeyboardPayload(action: .insert, text: "i", sequenceNumber: 2))
        _ = await injector.inject(payload: KeyboardPayload(action: .delete, deleteCount: 1, sequenceNumber: 3))
        _ = await injector.inject(payload: KeyboardPayload(action: .insert, text: "o", sequenceNumber: 4))

        XCTAssertEqual(recorder.actions, [
            "insert:H",
            "insert:i",
            "delete:1",
            "insert:o"
        ])
    }
    #endif

    // MARK: - 7. End-to-End TCP Server Keystroke Processing

    func testEndToEndTCPServerProcessesKeyboardCommand() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.keyboard.host",
            displayName: "Test Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.keyboard.client",
            displayName: "Test Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.keyboard.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let recorder = TestRecorder()
        let port: UInt16 = 5948
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-kb._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, peer in
                if message.command == .keyboardInput,
                   let payload = KeyboardPayload.from(parameters: message.parameters) {
                    recorder.record(payload)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        try await server.start()
        defer {
            Task { await server.stop() }
        }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        let testPayload = KeyboardPayload(
            action: .insert,
            text: "Autonomous Overnight Typing Test 🚀",
            sequenceNumber: 1
        )

        let ack = try await client.sendCommand(
            .keyboardInput,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            parameters: testPayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true
        )

        XCTAssertEqual(ack.status, CommandAcknowledgment.ExecutionStatus.executed)
        XCTAssertEqual(recorder.payloads.count, 1)
        XCTAssertEqual(recorder.payloads.first?.text, "Autonomous Overnight Typing Test 🚀")
        XCTAssertEqual(recorder.payloads.first?.sequenceNumber, 1)
    }

    // MARK: - 8. End-to-End BLE Channel Keystroke Processing

    func testEndToEndBLEChannelProcessesKeyboardCommand() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.ble.kb.host",
            displayName: "BLE Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.ble.kb.client",
            displayName: "BLE Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.ble.kb.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let recorder = TestRecorder()
        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, peer in
                if message.command == .keyboardInput,
                   let payload = KeyboardPayload.from(parameters: message.parameters) {
                    recorder.record(payload)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = MockBLEChannel(host: bleHost)

        let testPayload = KeyboardPayload(
            action: .insert,
            text: "BLE Direct Typing ⌨️",
            sequenceNumber: 10
        )

        let ack = try await bleClient.sendCommandOverChannel(
            .keyboardInput,
            channel: channel,
            trustedHost: hostIdentity.identity,
            parameters: testPayload.toParameters(),
            masterPSK: psk,
            useFreshSession: true
        )

        XCTAssertEqual(ack.status, CommandAcknowledgment.ExecutionStatus.executed)
        XCTAssertEqual(recorder.payloads.count, 1)
        XCTAssertEqual(recorder.payloads.first?.text, "BLE Direct Typing ⌨️")
    }

    // MARK: - 9. Unauthorized Device Rejected for Keyboard Input

    func testUnauthorizedDeviceRejectedForKeyboardInput() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.unauth.host",
            displayName: "Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.unauth.client",
            displayName: "Restricted Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        // Authorize ONLY .ping (neither .sleep nor .keyboardInput)
        let trustStore = TrustStore(keychain: kc, storageAccount: "test.unauth.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.ping],
            preSharedKeyHex: pskHex
        ))

        let port: UInt16 = 5949
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-unauth._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { _, _ in .executed }
        )

        try await server.start()
        defer {
            Task { await server.stop() }
        }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        let payload = KeyboardPayload(action: .insert, text: "Unauthorized keystroke")

        do {
            _ = try await client.sendCommand(
                .keyboardInput,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true
            )
            XCTFail("Server must reject keyboardInput when unauthorized")
        } catch let HandshakeClient.ClientError.commandRejected(reason) {
            XCTAssertTrue(reason.contains("not authorized"))
        }
    }

    // MARK: - 10. Phase 2 Special Key & Modifier Serialization

    func testSpecialKeyAndModifierPayloadSerialization() throws {
        for (index, key) in KeyboardPayload.SpecialKey.allCases.enumerated() {
            let payload = KeyboardPayload(
                action: .specialKey,
                specialKey: key,
                modifiers: [.command, .shift],
                sequenceNumber: UInt64(index + 1)
            )
            let params = payload.toParameters()
            guard let decoded = KeyboardPayload.from(parameters: params) else {
                XCTFail("Failed to decode specialKey payload for \(key.rawValue)")
                return
            }
            XCTAssertEqual(decoded.action, .specialKey)
            XCTAssertEqual(decoded.specialKey, key)
            XCTAssertEqual(decoded.modifiers, [.command, .shift])
            XCTAssertEqual(decoded.sequenceNumber, UInt64(index + 1))
        }

        // Test keyDown, keyUp, releaseAllKeys
        let down = KeyboardPayload(action: .keyDown, specialKey: .option, sequenceNumber: 100)
        let up = KeyboardPayload(action: .keyUp, specialKey: .option, sequenceNumber: 101)
        let releaseAll = KeyboardPayload(action: .releaseAllKeys, sequenceNumber: 102)

        XCTAssertEqual(KeyboardPayload.from(parameters: down.toParameters())?.action, .keyDown)
        XCTAssertEqual(KeyboardPayload.from(parameters: down.toParameters())?.specialKey, .option)
        XCTAssertEqual(KeyboardPayload.from(parameters: up.toParameters())?.action, .keyUp)
        XCTAssertEqual(KeyboardPayload.from(parameters: releaseAll.toParameters())?.action, .releaseAllKeys)
    }

    func testSpecialKeyMalformedValidation() {
        // specialKey / keyDown / keyUp without kb_key must fail
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "special_key"]))
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "key_down"]))
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "key_up"]))

        // Unknown special key must fail
        XCTAssertNil(KeyboardPayload.from(parameters: ["kb_action": "special_key", "kb_key": "nonexistent_key"]))

        // Unknown modifier must fail
        XCTAssertNil(KeyboardPayload.from(parameters: [
            "kb_action": "special_key",
            "kb_key": "escape",
            "kb_modifiers": "command,bogus"
        ]))
    }

    // MARK: - 11. macOS Virtual Key Code & Modifier Flag Mapping

    #if os(macOS)
    func testMacVirtualKeyCodeAndFlagMapping() {
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .escape), 0x35)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .tab), 0x30)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .returnKey), 0x24)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .delete), 0x33)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .leftArrow), 0x7B)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .rightArrow), 0x7C)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .downArrow), 0x7D)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: .upArrow), 0x7E)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: KeyboardPayload.SpecialKey.command), 0x37)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: KeyboardPayload.SpecialKey.shift), 0x38)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: KeyboardPayload.SpecialKey.option), 0x3A)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: KeyboardPayload.SpecialKey.control), 0x3B)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: KeyboardPayload.SpecialKey.fn), 0x3F)

        // ANSI shortcut characters
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("a")), 0x00)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("c")), 0x08)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("v")), 0x09)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("z")), 0x06)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("s")), 0x01)
        XCTAssertEqual(MacKeyboardInjector.virtualKeyCode(for: Character("C")), 0x08)

        // Modifier CGEventFlags
        XCTAssertEqual(MacKeyboardInjector.eventFlag(for: .command), .maskCommand)
        XCTAssertEqual(MacKeyboardInjector.eventFlag(for: .control), .maskControl)
        XCTAssertEqual(MacKeyboardInjector.eventFlag(for: .option), .maskAlternate)
        XCTAssertEqual(MacKeyboardInjector.eventFlag(for: .shift), .maskShift)
        XCTAssertEqual(MacKeyboardInjector.eventFlag(for: .fn), .maskSecondaryFn)
    }

    // MARK: - 12. Modifier Combinations & ReleaseAllKeys State Cleanup

    func testModifierCombinationsAndMultipleModifiers() async {
        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            recorder.record(payload)
            return true
        })

        let combos: [KeyboardPayload] = [
            KeyboardPayload(action: .insert, text: "c", modifiers: [.command], sequenceNumber: 1),
            KeyboardPayload(action: .insert, text: "v", modifiers: [.command], sequenceNumber: 2),
            KeyboardPayload(action: .insert, text: "z", modifiers: [.command], sequenceNumber: 3),
            KeyboardPayload(action: .insert, text: "a", modifiers: [.command], sequenceNumber: 4),
            KeyboardPayload(action: .insert, text: "s", modifiers: [.command], sequenceNumber: 5),
            KeyboardPayload(action: .specialKey, specialKey: .leftArrow, modifiers: [.option], sequenceNumber: 6),
            KeyboardPayload(action: .specialKey, specialKey: .rightArrow, modifiers: [.control], sequenceNumber: 7),
            KeyboardPayload(action: .specialKey, specialKey: .upArrow, modifiers: [.shift], sequenceNumber: 8),
            KeyboardPayload(action: .insert, text: "z", modifiers: [.command, .shift], sequenceNumber: 9)
        ]

        for combo in combos {
            let result = await injector.inject(payload: combo)
            XCTAssertEqual(result, .executed)
        }

        XCTAssertEqual(recorder.payloads.count, combos.count)
        XCTAssertEqual(recorder.payloads[0].modifiers, [.command])
        XCTAssertEqual(recorder.payloads[5].specialKey, .leftArrow)
        XCTAssertEqual(recorder.payloads[5].modifiers, [.option])
        XCTAssertEqual(recorder.payloads[8].modifiers, [.command, .shift])

        // One-shot combinations must never leave modifiers held
        let held = await injector.currentHeldModifiers()
        XCTAssertTrue(held.isEmpty)
    }

    func testKeyDownKeyUpAndReleaseAllKeysCleanup() async {
        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            recorder.record(payload)
            return true
        })

        // Press Command and Option down
        _ = await injector.inject(payload: KeyboardPayload(action: .keyDown, specialKey: .command, sequenceNumber: 1))
        _ = await injector.inject(payload: KeyboardPayload(action: .keyDown, specialKey: .option, sequenceNumber: 2))
        var held = await injector.currentHeldModifiers()
        XCTAssertEqual(held, [.command, .option])

        // Release Option
        _ = await injector.inject(payload: KeyboardPayload(action: .keyUp, specialKey: .option, sequenceNumber: 3))
        held = await injector.currentHeldModifiers()
        XCTAssertEqual(held, [.command])

        // Simulate connection loss / session cleanup via releaseAllKeys()
        let cleanupResult = await injector.releaseAllKeys()
        XCTAssertEqual(cleanupResult, .executed)
        held = await injector.currentHeldModifiers()
        XCTAssertTrue(held.isEmpty)
        let heldKeys = await injector.currentHeldKeys()
        XCTAssertTrue(heldKeys.isEmpty)

        // Also test releaseAllKeys received over protocol
        _ = await injector.inject(payload: KeyboardPayload(action: .keyDown, specialKey: .shift, sequenceNumber: 4))
        _ = await injector.inject(payload: KeyboardPayload(action: .keyDown, specialKey: .leftArrow, sequenceNumber: 5))
        _ = await injector.inject(payload: KeyboardPayload(action: .releaseAllKeys, sequenceNumber: 6))

        let finalHeldMods = await injector.currentHeldModifiers()
        let finalHeldKeys = await injector.currentHeldKeys()
        XCTAssertTrue(finalHeldMods.isEmpty)
        XCTAssertTrue(finalHeldKeys.isEmpty)
    }
    #endif

    // MARK: - 13. End-to-End TCP Special Key & Modifier Combination

    func testEndToEndTCPSpecialKeyAndModifierCombination() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.phase2.host",
            displayName: "Phase 2 Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.phase2.client",
            displayName: "Phase 2 Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.phase2.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let recorder = TestRecorder()
        let port: UInt16 = 5950
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-kb2._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command == .keyboardInput,
                   let payload = KeyboardPayload.from(parameters: message.parameters) {
                    recorder.record(payload)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        let cmdCopy = KeyboardPayload(action: .insert, text: "c", modifiers: [.command], sequenceNumber: 1)
        let optLeft = KeyboardPayload(action: .specialKey, specialKey: .leftArrow, modifiers: [.option], sequenceNumber: 2)
        let escKey = KeyboardPayload(action: .specialKey, specialKey: .escape, sequenceNumber: 3)

        for payload in [cmdCopy, optLeft, escKey] {
            let ack = try await client.sendCommand(
                .keyboardInput,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true
            )
            XCTAssertEqual(ack.status, CommandAcknowledgment.ExecutionStatus.executed)
        }

        XCTAssertEqual(recorder.payloads.count, 3)
        XCTAssertEqual(recorder.payloads[0].text, "c")
        XCTAssertEqual(recorder.payloads[0].modifiers, [.command])
        XCTAssertEqual(recorder.payloads[1].specialKey, .leftArrow)
        XCTAssertEqual(recorder.payloads[1].modifiers, [.option])
        XCTAssertEqual(recorder.payloads[2].specialKey, .escape)
    }

    // MARK: - 14. Cross-Restart Session Sequence Reset

    #if os(macOS)
    func testKeyboardSessionResetAcrossAppRestarts() async {
        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            recorder.record(payload)
            return true
        })

        let sessionA = UUID().uuidString
        let sessionB = UUID().uuidString

        let r1 = await injector.inject(payload: KeyboardPayload(action: .insert, text: "A", sequenceNumber: 1, sessionId: sessionA))
        let r2 = await injector.inject(payload: KeyboardPayload(action: .insert, text: "B", sequenceNumber: 2, sessionId: sessionA))
        let rDup = await injector.inject(payload: KeyboardPayload(action: .insert, text: "B", sequenceNumber: 2, sessionId: sessionA))

        XCTAssertEqual(r1, .executed)
        XCTAssertEqual(r2, .executed)
        XCTAssertEqual(rDup, .duplicateIgnored(2))

        // Simulate iPhone app restart (new session ID starting back at seq=1)
        let rRestart1 = await injector.inject(payload: KeyboardPayload(action: .insert, text: "C", sequenceNumber: 1, sessionId: sessionB))
        let rRestart2 = await injector.inject(payload: KeyboardPayload(action: .insert, text: "D", sequenceNumber: 2, sessionId: sessionB))

        XCTAssertEqual(rRestart1, .executed)
        XCTAssertEqual(rRestart2, .executed)
        XCTAssertEqual(recorder.payloads.map(\.text), ["A", "B", "C", "D"])
    }

    // MARK: - 15. End-to-End 6-Step Diagnostic Sequence (A, Hello, Backspace, Return, Escape, Cmd+A)

    func testEndToEndDiagnosticTestSequence() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.diagseq.host",
            displayName: "Diag Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.diagseq.client",
            displayName: "Diag Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        // Also test V1 backward compatibility: trust record only listing [.sleep]
        let trustStore = TrustStore(keychain: kc, storageAccount: "test.diagseq.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep],
            preSharedKeyHex: pskHex
        ))

        let recorder = TestRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            recorder.record(payload)
            return true
        })

        let port: UInt16 = 5951
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-diag._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                guard message.command == .keyboardInput,
                      let payload = KeyboardPayload.from(parameters: message.parameters) else {
                    return .rejected("Malformed keyboard payload")
                }
                let result = await injector.inject(payload: payload)
                switch result {
                case .executed, .duplicateIgnored:
                    return .executed
                case .permissionDenied(let reason), .failed(let reason):
                    return .failed(reason)
                }
            }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )
        let sessionId = UUID().uuidString

        let sequence: [KeyboardPayload] = [
            KeyboardPayload(action: .insert, text: "A", sequenceNumber: 1, sessionId: sessionId),
            KeyboardPayload(action: .insert, text: "Hello", sequenceNumber: 2, sessionId: sessionId),
            KeyboardPayload(action: .delete, deleteCount: 1, sequenceNumber: 3, sessionId: sessionId),
            KeyboardPayload(action: .specialKey, specialKey: .returnKey, sequenceNumber: 4, sessionId: sessionId),
            KeyboardPayload(action: .specialKey, specialKey: .escape, sequenceNumber: 5, sessionId: sessionId),
            KeyboardPayload(action: .insert, text: "a", modifiers: [.command], sequenceNumber: 6, sessionId: sessionId)
        ]

        for payload in sequence {
            let ack = try await client.sendCommand(
                .keyboardInput,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true
            )
            XCTAssertEqual(ack.status, CommandAcknowledgment.ExecutionStatus.executed)
        }

        XCTAssertEqual(recorder.payloads.count, 6)
        XCTAssertEqual(recorder.payloads[0].text, "A")
        XCTAssertEqual(recorder.payloads[1].text, "Hello")
        XCTAssertEqual(recorder.payloads[2].action, .delete)
        XCTAssertEqual(recorder.payloads[3].specialKey, .returnKey)
        XCTAssertEqual(recorder.payloads[4].specialKey, .escape)
        XCTAssertEqual(recorder.payloads[5].text, "a")
        XCTAssertEqual(recorder.payloads[5].modifiers, [.command])
    }

    // MARK: - 16. Controlled AEAD Diagnostic Test (V1 + Keyboard + Disconnect/Reconnect)

    func testControlledAEADLifecycleWithReconnect() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.aead.host",
            displayName: "AEAD Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.aead.client",
            displayName: "AEAD Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.aead.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .ping, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let recorder = TestRecorder()
        let port: UInt16 = 5952
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-aead._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command == .ping {
                    return .executed
                }
                if message.command == .keyboardInput,
                   let payload = KeyboardPayload.from(parameters: message.parameters) {
                    recorder.record(payload)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        // Round 1: Fresh connection -> V1 ping -> "A" -> "Hello" -> consecutive events
        func runSequence(sessionId: String) async throws {
            let pingAck = try await client.sendCommand(
                .ping,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTAssertEqual(pingAck.status, .executed)

            let events = [
                KeyboardPayload(action: .insert, text: "A", sequenceNumber: 1, sessionId: sessionId),
                KeyboardPayload(action: .insert, text: "Hello", sequenceNumber: 2, sessionId: sessionId),
                KeyboardPayload(action: .insert, text: " ", sequenceNumber: 3, sessionId: sessionId),
                KeyboardPayload(action: .insert, text: "World", sequenceNumber: 4, sessionId: sessionId)
            ]
            for ev in events {
                let ack = try await client.sendCommand(
                    .keyboardInput,
                    to: endpoint,
                    trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                    parameters: ev.toParameters(),
                    masterPSK: psk,
                    useFreshSession: true
                )
                XCTAssertEqual(ack.status, .executed)
            }
        }

        // Round 1
        try await runSequence(sessionId: UUID().uuidString)

        // Simulate disconnect and server restart (reconnect)
        await server.stop()
        try await Task.sleep(nanoseconds: 100_000_000)
        try await server.start()

        // Round 2 after reconnect
        try await runSequence(sessionId: UUID().uuidString)

        XCTAssertEqual(recorder.payloads.count, 8)
        XCTAssertEqual(recorder.payloads.map(\.text), ["A", "Hello", " ", "World", "A", "Hello", " ", "World"])
    }

    // MARK: - 17. AEAD Failure Reproduction When Mac PSK Is Missing/Mismatched

    func testAEADFailureAffectsBothV1AndKeyboardWhenMacPSKMissing() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.aeadfail.host",
            displayName: "AEAD Fail Host",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.aeadfail.client",
            displayName: "AEAD Fail Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let clientPSK = SymmetricKey(size: .bits256)

        // Mac TrustStore has active record WITHOUT accessible PSK (simulates Keychain ACL block)
        let trustStore = TrustStore(keychain: kc, storageAccount: "test.aeadfail.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .ping, .keyboardInput],
            preSharedKeyHex: nil
        ))

        let port: UInt16 = 5953
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-aeadfail._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { _, _ in .executed }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        // 1. V1 .ping fails closed at SessionInitiation with explicit missing-PSK rejection
        do {
            _ = try await client.sendCommand(
                .ping,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                masterPSK: clientPSK,
                useFreshSession: true
            )
            XCTFail("Expected missing-PSK session rejection for V1 ping")
        } catch let HandshakeClient.ClientError.commandRejected(reason) {
            XCTAssertTrue(reason.contains("Missing or invalid pre-shared key"), "Unexpected reason: \(reason)")
        }

        // 2. Keyboard command fails closed at SessionInitiation with explicit missing-PSK rejection
        let kbPayload = KeyboardPayload(action: .insert, text: "A", sequenceNumber: 1, sessionId: UUID().uuidString)
        do {
            _ = try await client.sendCommand(
                .keyboardInput,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                parameters: kbPayload.toParameters(),
                masterPSK: clientPSK,
                useFreshSession: true
            )
            XCTFail("Expected missing-PSK session rejection for keyboardInput")
        } catch let HandshakeClient.ClientError.commandRejected(reason) {
            XCTAssertTrue(reason.contains("Missing or invalid pre-shared key"), "Unexpected reason: \(reason)")
        }
    }

    func testMacKeyboardInjectorPermissionDeniedDoesNotAdvanceSequence() async {
        let injector = MacKeyboardInjector(accessibilityChecker: { false })
        let payload = KeyboardPayload(
            action: .insert,
            text: "A",
            modifiers: [.command],
            sequenceNumber: 7,
            sessionId: "perm-test-session"
        )

        let result = await injector.inject(payload: payload)
        guard case .permissionDenied = result else {
            return XCTFail("Expected .permissionDenied, got \(result)")
        }
        let lastSeq = await injector.currentLastProcessedSequence()
        let heldMods = await injector.currentHeldModifiers()
        let heldKeys = await injector.currentHeldKeys()
        XCTAssertEqual(lastSeq, 0, "Permission-blocked command must not advance lastProcessedSequence")
        XCTAssertTrue(heldMods.isEmpty)
        XCTAssertTrue(heldKeys.isEmpty)

        let releaseResult = await injector.releaseAllKeys()
        guard case .permissionDenied = releaseResult else {
            return XCTFail("Expected .permissionDenied from releaseAllKeys when untrusted, got \(releaseResult)")
        }
    }

    func testMacSystemControlEngineMappingAndPermissionGuard() async {
        XCTAssertEqual(MacSystemControlEngine.mediaKeyCode(for: .volumeUp), .soundUp)
        XCTAssertEqual(MacSystemControlEngine.mediaKeyCode(for: .volumeDown), .soundDown)
        XCTAssertEqual(MacSystemControlEngine.mediaKeyCode(for: .volumeMute), .mute)
        XCTAssertEqual(MacSystemControlEngine.mediaKeyCode(for: .brightnessUp), .brightnessUp)
        XCTAssertEqual(MacSystemControlEngine.mediaKeyCode(for: .brightnessDown), .brightnessDown)
        XCTAssertNil(MacSystemControlEngine.mediaKeyCode(for: .keyboardInput))
        XCTAssertNil(MacSystemControlEngine.mediaKeyCode(for: .sleep))

        final class MediaCommandRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var recorded: [CommandType] = []
            func append(_ command: CommandType) {
                lock.lock()
                recorded.append(command)
                lock.unlock()
            }
        }

        let recorder = MediaCommandRecorder()
        let engine = MacSystemControlEngine(
            customHandler: { command in
                recorder.append(command)
                return true
            },
            accessibilityChecker: { true }
        )

        let commands: [CommandType] = [.volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown]
        for command in commands {
            let result = await engine.execute(command)
            XCTAssertEqual(result, .executed)
        }
        XCTAssertEqual(recorder.recorded, commands)

        let unsupportedResult = await engine.execute(.keyboardInput)
        guard case .unsupportedCommand = unsupportedResult else {
            return XCTFail("Expected .unsupportedCommand for .keyboardInput, got \(unsupportedResult)")
        }

        let deniedRecorder = MediaCommandRecorder()
        let deniedEngine = MacSystemControlEngine(
            customHandler: { command in
                deniedRecorder.append(command)
                return true
            },
            accessibilityChecker: { false }
        )
        let deniedResult = await deniedEngine.execute(.volumeUp)
        guard case .permissionDenied = deniedResult else {
            return XCTFail("Expected .permissionDenied when accessibility is false, got \(deniedResult)")
        }
        XCTAssertTrue(deniedRecorder.recorded.isEmpty)
    }
    #endif

    // MARK: - 14. System Media Control (Volume & Brightness) Routing

    func testSystemMediaControlCommandTypeMetadata() {
        let mediaCommands: [(CommandType, String)] = [
            (.volumeUp, "volume_up"),
            (.volumeDown, "volume_down"),
            (.volumeMute, "volume_mute"),
            (.brightnessUp, "brightness_up"),
            (.brightnessDown, "brightness_down")
        ]

        for (command, expectedRaw) in mediaCommands {
            XCTAssertEqual(command.rawValue, expectedRaw)
            XCTAssertTrue(command.isSystemMediaControl)
            XCTAssertFalse(command.isImpactful)
        }

        XCTAssertFalse(CommandType.keyboardInput.isSystemMediaControl)
        XCTAssertFalse(CommandType.sleep.isSystemMediaControl)
    }

    func testEndToEndWiFiSystemMediaControlRouting() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.wifi.media.host",
            displayName: "Media Host Mac",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.wifi.media.client",
            displayName: "Media Client iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.wifi.media.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        final class CommandRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var commands: [CommandType] = []
            func append(_ command: CommandType) {
                lock.lock()
                commands.append(command)
                lock.unlock()
            }
        }

        let recorder = CommandRecorder()
        let port: UInt16 = 5958
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-media._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isSystemMediaControl {
                    recorder.append(message.command)
                    return .executed
                }
                return .rejected("Unexpected command")
            }
        )

        try await server.start()
        defer {
            Task { await server.stop() }
        }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        let expected: [CommandType] = [.volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown]
        for command in expected {
            let ack = try await client.sendCommand(
                command,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                masterPSK: psk,
                useFreshSession: true
            )
            XCTAssertEqual(ack.status, .executed)
        }
        XCTAssertEqual(recorder.commands, expected)
    }

    func testEndToEndBLERepeatedSystemMediaControlAndDisconnectCleanup() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.ble.media.host",
            displayName: "BLE Media Host",
            deviceType: .mac,
            modelIdentifier: "Mac15,3",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.ble.media.client",
            displayName: "BLE Media Client",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.ble.media.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        final class MediaState: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var commands: [CommandType] = []
            private(set) var disconnectCount = 0
            func append(_ command: CommandType) {
                lock.lock()
                commands.append(command)
                lock.unlock()
            }
            func markDisconnected() {
                lock.lock()
                disconnectCount += 1
                lock.unlock()
            }
        }

        let state = MediaState()
        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                if message.command.isSystemMediaControl {
                    state.append(message.command)
                    return .executed
                }
                return .rejected("Unexpected command")
            },
            onDisconnect: {
                state.markDisconnected()
            }
        )

        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = MockBLEChannel(host: bleHost)

        let sequence: [CommandType] = [.volumeUp, .volumeUp, .volumeUp, .volumeMute, .brightnessUp, .brightnessUp, .brightnessDown]
        for command in sequence {
            let ack = try await bleClient.sendCommandOverChannel(
                command,
                channel: channel,
                trustedHost: hostIdentity.identity,
                masterPSK: psk,
                useFreshSession: true,
                reuseActiveSession: true
            )
            XCTAssertEqual(ack.status, .executed)
        }
        XCTAssertEqual(state.commands, sequence)

        bleClient.disconnect()
        XCTAssertEqual(bleClient.metricsSnapshot().pendingCommands, 0)
        _ = state.disconnectCount
    }

    // MARK: - 15. ReliableKeyboardQueue & Reconnection Losslessness (Workstream A/B/C)

    func testReliableQueuePreserves20CharsDuringReconnectionAndRecoversInExactOrder() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(label: "test.rq20.host", displayName: "RQ20 Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let clientIdentity = try CryptoIdentity.createNew(label: "test.rq20.client", displayName: "RQ20 Client", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.rq20.ts")
        try await trustStore.addOrUpdate(TrustRecord(peer: clientIdentity.identity, authorizedCapabilities: [.sleep, .keyboardInput], preSharedKeyHex: pskHex))

        final class StringRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var output = ""
            func append(_ s: String) { lock.lock(); output.append(s); lock.unlock() }
        }
        let recorder = StringRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            if payload.action == .insert, let t = payload.text { recorder.append(t) }
            return true
        }, accessibilityChecker: { true })

        let bleHost = BLEPeripheralHost(hostIdentity: hostIdentity, trustStore: trustStore) { msg, _ in
            guard msg.command == .keyboardInput, let kb = KeyboardPayload.from(parameters: msg.parameters) else { return .rejected("bad") }
            return await injector.inject(payload: kb).isSuccess ? .executed : .failed("fail")
        }
        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = MockBLEChannel(host: bleHost)

        var queue = ReliableKeyboardQueue()
        let input20 = "abcdefghijklmnopqrst" // 20 chars
        let sessionId = UUID().uuidString
        for (idx, ch) in input20.enumerated() {
            XCTAssertTrue(queue.enqueue(KeyboardPayload(action: .insert, text: String(ch), sequenceNumber: UInt64(idx + 1), sessionId: sessionId)))
        }

        // Simulate 2 transient failures (first batch enters temporarilyCongested -> reconnecting)
        let firstAttempt = queue.nextPayloadToSend()
        XCTAssertNotNil(firstAttempt)
        queue.markInFlightTransientFailure()
        XCTAssertEqual(queue.transportState, .temporarilyCongested)
        queue.markInFlightTransientFailure()
        XCTAssertEqual(queue.transportState, .reconnecting)

        // Same in-flight payload must be returned verbatim (no loss, no merge)
        XCTAssertEqual(queue.nextPayloadToSend(), firstAttempt)
        queue.markAuthenticated(transport: .bluetoothLE)
        XCTAssertEqual(queue.transportState, .resumingQueuedInput(pendingCount: queue.pendingEventCount))

        // Drain all queued items over BLE
        while let payload = queue.nextPayloadToSend() {
            let ack = try await bleClient.sendCommandOverChannel(
                .keyboardInput,
                channel: channel,
                trustedHost: hostIdentity.identity,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true,
                reuseActiveSession: true
            )
            queue.markInFlightAcknowledged(status: ack.status, transport: .bluetoothLE)
        }

        XCTAssertEqual(recorder.output, input20)
        XCTAssertEqual(queue.confirmedText, input20)
        XCTAssertFalse(queue.hasPendingWork)
    }

    func testReliableQueuePreserves100CharsAcrossRepeatedReconnectsAndLostAckDeduplication() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(label: "test.rq100.host", displayName: "RQ100 Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let clientIdentity = try CryptoIdentity.createNew(label: "test.rq100.client", displayName: "RQ100 Client", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.rq100.ts")
        try await trustStore.addOrUpdate(TrustRecord(peer: clientIdentity.identity, authorizedCapabilities: [.sleep, .keyboardInput], preSharedKeyHex: pskHex))

        final class StringRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var output = ""
            private(set) var injectionCount = 0
            func append(_ s: String) { lock.lock(); output.append(s); injectionCount += 1; lock.unlock() }
        }
        let recorder = StringRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            if payload.action == .insert, let t = payload.text { recorder.append(t) }
            return true
        }, accessibilityChecker: { true })

        let bleHost = BLEPeripheralHost(hostIdentity: hostIdentity, trustStore: trustStore) { msg, _ in
            guard msg.command == .keyboardInput, let kb = KeyboardPayload.from(parameters: msg.parameters) else { return .rejected("bad") }
            return await injector.inject(payload: kb).isSuccess ? .executed : .failed("fail")
        }
        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let channel = MockBLEChannel(host: bleHost)

        var queue = ReliableKeyboardQueue()
        let input100 = (0..<100).map { String(UnicodeScalar(97 + ($0 % 26))!) }.joined()
        let sessionId = UUID().uuidString
        for (idx, ch) in input100.enumerated() {
            XCTAssertTrue(queue.enqueue(KeyboardPayload(action: .insert, text: String(ch), sequenceNumber: UInt64(idx + 1), sessionId: sessionId)))
        }

        var step = 0
        while let payload = queue.nextPayloadToSend() {
            step += 1
            // Send to BLEHost (Mac executes it!)
            let ack = try await bleClient.sendCommandOverChannel(
                .keyboardInput,
                channel: channel,
                trustedHost: hostIdentity.identity,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true,
                reuseActiveSession: true
            )
            // On steps 2 and 5, simulate ACK lost after Mac already executed the command,
            // followed by repeated reconnect failures before retrying the exact same payload!
            if step == 2 || step == 5 {
                queue.markInFlightTransientFailure()
                queue.markInFlightTransientFailure()
                XCTAssertEqual(queue.transportState, .reconnecting)
                XCTAssertEqual(queue.nextPayloadToSend(), payload, "Uncertain command must retry verbatim")
                continue
            }
            queue.markInFlightAcknowledged(status: ack.status, transport: .bluetoothLE)
        }

        // Exact 100-char order preserved with ZERO duplicate text despite lost ACKs & retries
        XCTAssertEqual(recorder.output, input100)
        XCTAssertEqual(queue.confirmedText, input100)
        XCTAssertFalse(queue.hasPendingWork)
    }

    func testReliableQueueWiFiRecoveryAndSingleWorkerSemantics() async throws {
        let kc = MockKeyboardKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(label: "test.rqwifi.host", displayName: "RQWiFi Host", deviceType: .mac, modelIdentifier: "Mac15,3", systemVersion: "15.0")
        let clientIdentity = try CryptoIdentity.createNew(label: "test.rqwifi.client", displayName: "RQWiFi Client", deviceType: .iPhone, modelIdentifier: "iPhone17,5", systemVersion: "18.0")
        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.rqwifi.ts")
        try await trustStore.addOrUpdate(TrustRecord(peer: clientIdentity.identity, authorizedCapabilities: [.sleep, .keyboardInput], preSharedKeyHex: pskHex))

        final class StringRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private(set) var output = ""
            func append(_ s: String) { lock.lock(); output.append(s); lock.unlock() }
        }
        let recorder = StringRecorder()
        let injector = MacKeyboardInjector(customHandler: { payload in
            if payload.action == .insert, let t = payload.text { recorder.append(t) }
            return true
        }, accessibilityChecker: { true })

        let port: UInt16 = 5959
        let server = HandshakeServer(port: port, serviceType: "_hs-rqwifi._tcp", hostIdentity: hostIdentity, trustStore: trustStore) { msg, _ in
            guard msg.command == .keyboardInput, let kb = KeyboardPayload.from(parameters: msg.parameters) else { return .rejected("bad") }
            return await injector.inject(payload: kb).isSuccess ? .executed : .failed("fail")
        }
        try await server.start()
        defer { Task { await server.stop() } }

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)

        var queue = ReliableKeyboardQueue()
        let phrase = "wifi-recovery-check"
        let sessionId = UUID().uuidString
        for (idx, ch) in phrase.enumerated() {
            XCTAssertTrue(queue.enqueue(KeyboardPayload(action: .insert, text: String(ch), sequenceNumber: UInt64(idx + 1), sessionId: sessionId)))
        }

        // Calling nextPayloadToSend() twice before acking returns the exact same single in-flight item
        let p1 = queue.nextPayloadToSend()
        let p2 = queue.nextPayloadToSend()
        XCTAssertEqual(p1, p2)

        while let payload = queue.nextPayloadToSend() {
            let ack = try await client.sendCommand(
                .keyboardInput,
                to: endpoint,
                trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
                parameters: payload.toParameters(),
                masterPSK: psk,
                useFreshSession: true
            )
            queue.markInFlightAcknowledged(status: ack.status, transport: .localWiFi)
        }

        XCTAssertEqual(recorder.output, phrase)
        XCTAssertEqual(queue.confirmedText, phrase)
        XCTAssertEqual(queue.transportState, .connected(.localWiFi))
    }

    func testInputStreamScrollFollowAndClearBehaviour() {
        var scrollState = InputStreamScrollState()
        XCTAssertTrue(scrollState.isAutoFollowEnabled)

        // User is at bottom (bottomMaxY within viewport + tolerance) -> stays in auto-follow
        scrollState.updateViewportMetrics(bottomMaxY: 118, viewportHeight: 120)
        XCTAssertTrue(scrollState.isAutoFollowEnabled)

        // User scrolls upward (bottomMaxY moves well below viewport) -> disables auto-follow
        scrollState.updateViewportMetrics(bottomMaxY: 260, viewportHeight: 120)
        XCTAssertFalse(scrollState.isAutoFollowEnabled)

        // User scrolls back down to bottom -> resumes auto-follow
        scrollState.updateViewportMetrics(bottomMaxY: 125, viewportHeight: 120)
        XCTAssertTrue(scrollState.isAutoFollowEnabled)

        // Manual pause + Clear action while stream is populated
        scrollState.pauseAutoFollow()
        XCTAssertFalse(scrollState.isAutoFollowEnabled)

        var queue = ReliableKeyboardQueue()
        _ = queue.enqueue(KeyboardPayload(action: .insert, text: "hello", sequenceNumber: 1, sessionId: "s1"))
        _ = queue.nextPayloadToSend()
        queue.markInFlightAcknowledged(status: .executed, transport: .bluetoothLE)
        XCTAssertEqual(queue.confirmedText, "hello")

        queue.clearConfirmedText()
        scrollState.resumeAutoFollow()
        XCTAssertEqual(queue.confirmedText, "")
        XCTAssertTrue(scrollState.isAutoFollowEnabled)
    }

    func testPresentationSnapshotShowsPendingInFlightAndDeliveredWithoutDuplication() {
        var queue = ReliableKeyboardQueue()
        let sessionId = "ui-snap-session"

        // 1. Newly typed characters appear immediately in queuedText before transmission
        for (idx, ch) in "hello".enumerated() {
            XCTAssertTrue(queue.enqueue(KeyboardPayload(action: .insert, text: String(ch), sequenceNumber: UInt64(idx + 1), sessionId: sessionId)))
        }
        var snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "")
        XCTAssertEqual(snap.inFlightText, "")
        XCTAssertEqual(snap.queuedText, "hello")
        XCTAssertEqual(snap.combinedText, "hello")
        XCTAssertEqual(snap.pendingCharacterCount, 5)

        // 2. Dequeue moves "hello" into inFlightText (appears exactly once, not in queuedText)
        let inFlight1 = queue.nextPayloadToSend()
        XCTAssertEqual(inFlight1?.text, "hello")
        snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "")
        XCTAssertEqual(snap.inFlightText, "hello")
        XCTAssertEqual(snap.queuedText, "")
        XCTAssertEqual(snap.combinedText, "hello")

        // 3. Reconnection failure keeps inFlightText visible; new typing appends to queuedText
        queue.markInFlightTransientFailure()
        queue.markInFlightTransientFailure()
        XCTAssertEqual(queue.transportState, .reconnecting)
        for (idx, ch) in " world".enumerated() {
            XCTAssertTrue(queue.enqueue(KeyboardPayload(action: .insert, text: String(ch), sequenceNumber: UInt64(idx + 6), sessionId: sessionId)))
        }
        snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "")
        XCTAssertEqual(snap.inFlightText, "hello")
        XCTAssertEqual(snap.queuedText, " world")
        XCTAssertEqual(snap.combinedText, "hello world")
        XCTAssertEqual(snap.pendingCharacterCount, 11)

        // 4. First ACK transitions "hello" from inFlight -> delivered without duplication
        queue.markInFlightAcknowledged(status: .executed, transport: .bluetoothLE)
        snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "hello")
        XCTAssertEqual(snap.inFlightText, "")
        XCTAssertEqual(snap.queuedText, " world")
        XCTAssertEqual(snap.combinedText, "hello world")

        // 5. Second send + ACK completes queue -> all text is delivered, pending is empty
        let inFlight2 = queue.nextPayloadToSend()
        XCTAssertEqual(inFlight2?.text, " world")
        snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "hello")
        XCTAssertEqual(snap.inFlightText, " world")
        XCTAssertEqual(snap.queuedText, "")
        XCTAssertEqual(snap.combinedText, "hello world")

        queue.markInFlightAcknowledged(status: .executed, transport: .bluetoothLE)
        snap = queue.presentationSnapshot()
        XCTAssertEqual(snap.deliveredText, "hello world")
        XCTAssertEqual(snap.inFlightText, "")
        XCTAssertEqual(snap.queuedText, "")
        XCTAssertEqual(snap.pendingCharacterCount, 0)
        XCTAssertEqual(snap.transportState, .connected(.bluetoothLE))

        // 6. Clear action clears delivered text cleanly
        queue.clearConfirmedText()
        snap = queue.presentationSnapshot()
        XCTAssertTrue(snap.isEmpty)
    }
}
