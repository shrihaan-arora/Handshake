import XCTest
import CryptoKit
import Network
@testable import HandshakeCore

private final class TransportSelKeychainStore: KeychainStoring, @unchecked Sendable {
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

private final class TransportSelMockBLEChannel: HandshakeFramedTransport, @unchecked Sendable {
    let transportType: TransportType = .bluetoothLE
    private let host: BLEPeripheralHost
    private let centralId = UUID()
    private let lock = NSLock()
    private var responses: [Data] = []
    private var closed = false

    init(host: BLEPeripheralHost) {
        self.host = host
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

final class TransportSelectionTests: XCTestCase {

    func testManualPreferenceEnforcedNoSilentFallbackAndAutomaticPriority() async throws {
        let kc = TransportSelKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tsel.host",
            displayName: "TSel Mac",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tsel.client",
            displayName: "TSel iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tsel.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let bleHost = BLEPeripheralHost(
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            sleepEngine: MacSleepEngine(),
            executionHandler: { _, _ in .executed }
        )
        let bleClient = BLECentralClient(clientIdentity: clientIdentity)
        let client = HandshakeClient(clientIdentity: clientIdentity)

        let bleExecutor: HandshakeClient.BLECommandExecutor = { cmd, targetMac, pskHexArg, pskArg, fresh, _, stateCb in
            let channel = TransportSelMockBLEChannel(host: bleHost)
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

        let failingBLEExecutor: HandshakeClient.BLECommandExecutor = { _, _, _, _, _, _, _ in
            throw HandshakeClient.ClientError.connectionFailed("BLE unavailable")
        }

        // 1. Default automatic mode with Wi-Fi down -> falls back to Bluetooth LE for Sleep & Keyboard
        XCTAssertEqual(client.currentTransportPreference(), .automatic)
        let (sleepAckBLE, sleepTransportBLE) = try await client.executeCommandWithFallback(
            .sleep,
            to: hostIdentity.identity,
            masterPSK: psk,
            wiFiTimeoutSeconds: 0.2,
            bleTimeoutSeconds: 2.0,
            onStateChange: nil,
            bleCommandExecutor: bleExecutor
        )
        XCTAssertEqual(sleepTransportBLE, .bluetoothLE)
        XCTAssertEqual(sleepAckBLE.status, .accepted)

        let kbParams = KeyboardPayload(action: .insert, text: "a", sequenceNumber: 1, sessionId: "tsel-1").toParameters()
        let (kbAckBLE, kbTransportBLE) = try await client.executeCommandWithFallback(
            .keyboardInput,
            to: hostIdentity.identity,
            parameters: kbParams,
            masterPSK: psk,
            wiFiTimeoutSeconds: 0.2,
            bleTimeoutSeconds: 2.0,
            onStateChange: nil,
            bleCommandExecutor: bleExecutor
        )
        XCTAssertEqual(kbTransportBLE, .bluetoothLE)
        XCTAssertEqual(kbAckBLE.status, .executed)

        // 2. Manual Wi-Fi selection when Wi-Fi is down -> MUST NOT silently fall back to BLE
        client.setTransportPreference(.localWiFi)
        do {
            _ = try await client.executeCommandWithFallback(
                .sleep,
                to: hostIdentity.identity,
                masterPSK: psk,
                wiFiTimeoutSeconds: 0.2,
                bleTimeoutSeconds: 2.0,
                onStateChange: nil,
                bleCommandExecutor: bleExecutor
            )
            XCTFail("Manual Wi-Fi preference must not silently fall back to BLE")
        } catch {
            // Expected failure
        }

        // 3. Manual Bluetooth selection when BLE fails -> MUST NOT silently fall back to Wi-Fi
        client.setTransportPreference(.bluetoothLE)
        do {
            _ = try await client.executeCommandWithFallback(
                .sleep,
                to: hostIdentity.identity,
                masterPSK: psk,
                wiFiTimeoutSeconds: 0.2,
                bleTimeoutSeconds: 2.0,
                onStateChange: nil,
                bleCommandExecutor: failingBLEExecutor
            )
            XCTFail("Manual Bluetooth preference must not silently fall back to Wi-Fi")
        } catch {
            // Expected failure
        }

        // 4. Reverting to automatic recovers using available BLE
        client.setTransportPreference(.automatic)
        let (recoveredAck, recoveredTransport) = try await client.executeCommandWithFallback(
            .keyboardInput,
            to: hostIdentity.identity,
            parameters: KeyboardPayload(action: .insert, text: "b", sequenceNumber: 2, sessionId: "tsel-1").toParameters(),
            masterPSK: psk,
            wiFiTimeoutSeconds: 0.2,
            bleTimeoutSeconds: 2.0,
            onStateChange: nil,
            bleCommandExecutor: bleExecutor
        )
        XCTAssertEqual(recoveredTransport, .bluetoothLE)
        XCTAssertEqual(recoveredAck.status, .executed)
    }

    func testManualPreferenceWiFiOnlyAndSwitchingOverLiveServer() async throws {
        let kc = TransportSelKeychainStore()
        let hostIdentity = try CryptoIdentity.createNew(
            label: "test.tsel.wifi.host",
            displayName: "TSel WiFi Mac",
            deviceType: .mac,
            modelIdentifier: "Mac16,1",
            systemVersion: "15.0"
        )
        let clientIdentity = try CryptoIdentity.createNew(
            label: "test.tsel.wifi.client",
            displayName: "TSel WiFi iPhone",
            deviceType: .iPhone,
            modelIdentifier: "iPhone17,5",
            systemVersion: "18.0"
        )

        let psk = SymmetricKey(size: .bits256)
        let pskHex = psk.withUnsafeBytes { Data($0).hexString }

        let trustStore = TrustStore(keychain: kc, storageAccount: "test.tsel.wifi.ts")
        try await trustStore.addOrUpdate(TrustRecord(
            peer: clientIdentity.identity,
            authorizedCapabilities: [.sleep, .keyboardInput],
            preSharedKeyHex: pskHex
        ))

        let port: UInt16 = 5961
        let server = HandshakeServer(
            port: port,
            serviceType: "_hs-tsel._tcp",
            hostIdentity: hostIdentity,
            trustStore: trustStore,
            executionHandler: { message, _ in
                message.command == .sleep ? .accepted : .executed
            }
        )
        try await server.start()
        try await Task.sleep(nanoseconds: 250_000_000)

        let client = HandshakeClient(clientIdentity: clientIdentity)
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)

        // Wi-Fi persistent session + keyboard + sleep commands
        try await client.ensurePersistentWiFiSession(
            toEndpoint: endpoint,
            trustedHost: hostIdentity.identity,
            masterPSK: psk
        )
        let isWiFiActive = await client.hasActivePersistentWiFiSession(for: hostIdentity.identity)
        XCTAssertTrue(isWiFiActive)

        client.setTransportPreference(.localWiFi)
        let sleepAck = try await client.sendCommand(
            .sleep,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            masterPSK: psk
        )
        XCTAssertEqual(sleepAck.status, .accepted)

        let kbAck = try await client.sendCommand(
            .keyboardInput,
            to: endpoint,
            trustedHostPublicKeyHex: hostIdentity.identity.publicKeyHex,
            parameters: KeyboardPayload(action: .insert, text: "hi", sequenceNumber: 1, sessionId: "tsel-w").toParameters(),
            masterPSK: psk
        )
        XCTAssertEqual(kbAck.status, .executed)

        await client.disconnectPersistentWiFiSession()
        await server.stop()
    }
}
