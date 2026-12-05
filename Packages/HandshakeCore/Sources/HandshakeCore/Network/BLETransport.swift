import Foundation
@preconcurrency import CoreBluetooth
import CryptoKit

/// Aggregated, privacy-safe BLE transport diagnostics (timings and counters only; never logs keys or text).
public struct BLETransportMetricsSnapshot: Sendable, Equatable {
    public let totalCommands: Int
    public let sessionReuseCount: Int
    public let sessionEstablishCount: Int
    public let reconnectCount: Int
    public let writeFailures: Int
    public let timeouts: Int
    public let frameReassemblyFailures: Int
    public let pendingCommands: Int
    public let maxQueueDepth: Int
    public let lastSlotWaitMs: Double
    public let lastWriteMs: Double
    public let lastAckWaitMs: Double
    public let lastEndToEndMs: Double
    public let lastSuccessToFirstFailureMs: Double?
}

/// Thread-safe, privacy-safe diagnostics for macOS binary trackpad frame reception and injection.
public struct BinaryTrackpadRxDiagnosticsSnapshot: Sendable, Equatable {
    public let binaryFramesReceived: Int
    public let decodedFrames: Int
    public let missingOrExpiredSessionRejections: Int
    public let authenticationFailures: Int
    public let replayAndSessionTagRejections: Int
    public let malformedFrameRejections: Int
    public let trustStoreAndCapabilityRejections: Int
    public let dispatchedToInjector: Int
    public let injectorPermissionDenied: Int
    public let cgEventPostAttempts: Int
    public let cgEventPostFailures: Int
    public let lastRejectionReason: String?
    public let receiveToInjectLatency: TrackpadPerfMetrics.PercentileSummary
}

/// Shared BLE constants for the Handshake peer protocol.
public enum BLEConstants {
    public static let serviceUUIDString = "A67D5894-0409-411B-8233-000000000001"
    public static let commandCharacteristicUUIDString = "A67D5894-0409-411B-8233-000000000002"
    public static let ackCharacteristicUUIDString = "A67D5894-0409-411B-8233-000000000003"

    public static var serviceUUID: CBUUID { CBUUID(string: serviceUUIDString) }
    public static var commandCharacteristicUUID: CBUUID { CBUUID(string: commandCharacteristicUUIDString) }
    public static var ackCharacteristicUUID: CBUUID { CBUUID(string: ackCharacteristicUUIDString) }
    public static let maxChunkSize: Int = 180
}

/// Errors occurring during CoreBluetooth peer operations.
public enum BLETransportError: Error, LocalizedError, Equatable {
    case bluetoothPoweredOff
    case bluetoothUnauthorized
    case bluetoothUnsupported
    case scanningTimedOut
    case connectionFailed(String)
    case serviceNotFound
    case characteristicNotFound
    case transferFailed(String)
    case invalidAcknowledgment
    case disconnected
    case timeout
    case backpressure

    public var errorDescription: String? {
        switch self {
        case .bluetoothPoweredOff:
            return "Bluetooth is turned off. Please enable Bluetooth in Settings."
        case .bluetoothUnauthorized:
            return "Bluetooth permission has not been granted."
        case .bluetoothUnsupported:
            return "Bluetooth Low Energy is not supported on this device."
        case .scanningTimedOut:
            return "Scanning timed out. Ensure Handshake companion is active on your Mac."
        case .connectionFailed(let msg):
            return "Bluetooth connection failed: \(msg)"
        case .serviceNotFound:
            return "Handshake BLE service not found on peripheral."
        case .characteristicNotFound:
            return "Handshake BLE characteristics not found on peripheral."
        case .transferFailed(let msg):
            return "Bluetooth data transfer failed: \(msg)"
        case .invalidAcknowledgment:
            return "Mac acknowledgment failed digital signature verification."
        case .disconnected:
            return "Bluetooth peripheral disconnected unexpectedly."
        case .timeout:
            return "Bluetooth operation timed out."
        case .backpressure:
            return "Bluetooth write buffer busy; coalescing motion."
        }
    }
}

// MARK: - BLE Peripheral Host (Mac Companion)

#if os(macOS)
/// Mac companion BLE peripheral host that advertises and processes incoming commands over BLE.
/// Operates in parallel with the local TCP server to guarantee connectivity when devices are on different Wi-Fi networks.
public final class BLEPeripheralHost: NSObject, CBPeripheralManagerDelegate, @unchecked Sendable {

    private struct PendingSleep: Sendable {
        let commandId: UUID
        let clientPublicKeyHex: String
    }

    private let hostIdentity: CryptoIdentity
    private let trustStore: TrustStore
    private let sleepEngine: MacSleepEngine
    private let commandLogRepository: CommandLogRepository?
    private let pairingEventRepository: PairingEventRepository?
    private let deviceSessionRepository: DeviceSessionRepository?
    private let executionHandler: HandshakeServer.CommandExecutionHandler

    private var peripheralManager: CBPeripheralManager?
    private var commandChar: CBMutableCharacteristic?
    private var ackChar: CBMutableCharacteristic?
    private var isAdvertising: Bool = false

    private let lock = NSLock()
    private let reassembler = BLEPacketFraming.Reassembler()
    private var activeReassemblyCentralId: UUID? = nil
    private var reassemblyLastChunkAt: Date? = nil
    private let reassemblyTimeoutSeconds: TimeInterval = 10.0
    private var activeSession: EstablishedSession? = nil
    private var seenSessionIds: [UUID: Date] = [:]
    private var seenCommandIds: [UUID: Date] = [:]
    private let replayCacheLimit: Int = 512
    private var pendingSleep: PendingSleep? = nil
    private var connectedCentral: CBCentral? = nil
    private var readyToUpdateContinuation: CheckedContinuation<Void, Never>? = nil

    private var activePairingSession: HostPairingSession? = nil
    private var pairingApprovalHandler: HandshakeServer.PairingApprovalHandler? = nil
    private var macApprovalContinuation: CheckedContinuation<Bool, Never>? = nil
    private var isMacApproved: Bool? = nil
    private let onDisconnect: (@Sendable () -> Void)?
    private var isProcessingInboundFrame: Bool = false
    private var pendingInboundFrames: [(Data, CBCentral, UInt64)] = []

    // Privacy-safe binary trackpad receive diagnostics
    private var rxBinaryFramesCount: Int = 0
    private var rxDecodedFramesCount: Int = 0
    private var rxMissingOrExpiredSessionCount: Int = 0
    private var rxAuthFailureCount: Int = 0
    private var rxReplayOrSessionTagRejectCount: Int = 0
    private var rxMalformedFrameRejectCount: Int = 0
    private var rxTrustOrCapabilityRejectCount: Int = 0
    private var rxDispatchedToInjectorCount: Int = 0
    private var rxInjectorPermissionDeniedCount: Int = 0
    private var rxCGEventPostAttemptsCount: Int = 0
    private var rxCGEventPostFailuresCount: Int = 0
    private var rxLastRejectionReason: String? = nil
    private let rxReceiveToInjectMetrics = TrackpadPerfMetrics()
    private var lastTrustSeenUpdateNs: UInt64 = 0

    private func shouldUpdateTrustLastSeen(nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if lastTrustSeenUpdateNs == 0 || (nowNs &- lastTrustSeenUpdateNs) >= 5_000_000_000 {
            lastTrustSeenUpdateNs = nowNs
            return true
        }
        return false
    }

    public func binaryTrackpadRxDiagnosticsSnapshot() -> BinaryTrackpadRxDiagnosticsSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return BinaryTrackpadRxDiagnosticsSnapshot(
            binaryFramesReceived: rxBinaryFramesCount,
            decodedFrames: rxDecodedFramesCount,
            missingOrExpiredSessionRejections: rxMissingOrExpiredSessionCount,
            authenticationFailures: rxAuthFailureCount,
            replayAndSessionTagRejections: rxReplayOrSessionTagRejectCount,
            malformedFrameRejections: rxMalformedFrameRejectCount,
            trustStoreAndCapabilityRejections: rxTrustOrCapabilityRejectCount,
            dispatchedToInjector: rxDispatchedToInjectorCount,
            injectorPermissionDenied: rxInjectorPermissionDeniedCount,
            cgEventPostAttempts: rxCGEventPostAttemptsCount,
            cgEventPostFailures: rxCGEventPostFailuresCount,
            lastRejectionReason: rxLastRejectionReason,
            receiveToInjectLatency: rxReceiveToInjectMetrics.summary()
        )
    }

    public init(
        hostIdentity: CryptoIdentity,
        trustStore: TrustStore,
        sleepEngine: MacSleepEngine = MacSleepEngine(),
        commandLogRepository: CommandLogRepository? = nil,
        pairingEventRepository: PairingEventRepository? = nil,
        deviceSessionRepository: DeviceSessionRepository? = nil,
        executionHandler: @escaping HandshakeServer.CommandExecutionHandler = { _, _ in .executed },
        onDisconnect: (@Sendable () -> Void)? = nil
    ) {
        self.hostIdentity = hostIdentity
        self.trustStore = trustStore
        self.sleepEngine = sleepEngine
        self.commandLogRepository = commandLogRepository
        self.pairingEventRepository = pairingEventRepository
        self.deviceSessionRepository = deviceSessionRepository
        self.executionHandler = executionHandler
        self.onDisconnect = onDisconnect
        super.init()
    }

    public func start() {
        lock.lock()
        defer { lock.unlock() }
        guard peripheralManager == nil else { return }

        let queue = DispatchQueue(label: "com.handshake.ble.peripheral", qos: .userInitiated)
        peripheralManager = CBPeripheralManager(delegate: self, queue: queue)
    }

    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        if let manager = peripheralManager {
            if manager.isAdvertising {
                manager.stopAdvertising()
            }
            manager.removeAllServices()
            peripheralManager = nil
        }
        isAdvertising = false
        reassembler.reset()
        activeReassemblyCentralId = nil
        reassemblyLastChunkAt = nil
        pendingInboundFrames.removeAll()
        isProcessingInboundFrame = false
        activeSession = nil
        pendingSleep = nil
        connectedCentral = nil
        let readyCont = readyToUpdateContinuation
        readyToUpdateContinuation = nil
        readyCont?.resume()
    }

    public var advertising: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isAdvertising
    }

    private func setAdvertising(_ value: Bool) {
        lock.lock()
        defer { lock.unlock() }
        isAdvertising = value
    }

    private func setSession(_ session: EstablishedSession?) {
        lock.lock()
        defer { lock.unlock() }
        activeSession = session
    }

    private func getSession() -> EstablishedSession? {
        lock.lock()
        defer { lock.unlock() }
        return activeSession
    }

    private func setPendingSleep(commandId: UUID, clientPublicKeyHex: String) {
        lock.lock()
        defer { lock.unlock() }
        pendingSleep = PendingSleep(commandId: commandId, clientPublicKeyHex: clientPublicKeyHex)
    }

    /// Atomically consumes the one pending sleep request. This is the single
    /// authority that may invoke IOPMSleepSystem for a BLE command.
    private func takePendingSleep(commandId: UUID? = nil, clientPublicKeyHex: String? = nil) -> PendingSleep? {
        lock.lock()
        defer { lock.unlock() }
        guard let pendingSleep else { return nil }
        if let commandId, pendingSleep.commandId != commandId { return nil }
        if let clientPublicKeyHex, pendingSleep.clientPublicKeyHex != clientPublicKeyHex { return nil }
        self.pendingSleep = nil
        return pendingSleep
    }

    private func validateAndRecordReplayId(_ id: UUID, in cache: inout [UUID: Date], maxEntries: Int) -> Bool {
        let now = Date()
        let cutoff = now.addingTimeInterval(-300)
        cache = cache.filter { $0.value >= cutoff }
        if cache[id] != nil {
            return false
        }
        if cache.count >= maxEntries, let oldestKey = cache.min(by: { $0.value < $1.value })?.key {
            cache.removeValue(forKey: oldestKey)
        }
        cache[id] = now
        return true
    }

    private func validateAndRecordSessionId(_ sessionId: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return validateAndRecordReplayId(sessionId, in: &seenSessionIds, maxEntries: replayCacheLimit)
    }

    private func validateAndRecordCommandId(_ commandId: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return validateAndRecordReplayId(commandId, in: &seenCommandIds, maxEntries: replayCacheLimit)
    }

    private func setCentral(_ central: CBCentral?) {
        lock.lock()
        let readyCont = (central == nil) ? readyToUpdateContinuation : nil
        if central == nil {
            readyToUpdateContinuation = nil
            reassembler.reset()
            activeReassemblyCentralId = nil
            reassemblyLastChunkAt = nil
            pendingInboundFrames.removeAll()
            activeSession = nil
        }
        connectedCentral = central
        lock.unlock()
        readyCont?.resume()
        if central == nil {
            onDisconnect?()
        }
    }

    private func isCentralSubscribed() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return connectedCentral != nil && peripheralManager != nil && ackChar != nil
    }

    private func registerReadyContinuation(_ cont: CheckedContinuation<Void, Never>) {
        lock.lock()
        defer { lock.unlock() }
        readyToUpdateContinuation = cont
    }

    private func takeReadyContinuation() -> CheckedContinuation<Void, Never>? {
        lock.lock()
        defer { lock.unlock() }
        let cont = readyToUpdateContinuation
        readyToUpdateContinuation = nil
        return cont
    }

    public func setActivePairingSession(_ session: HostPairingSession?, approvalHandler: HandshakeServer.PairingApprovalHandler? = nil) {
        lock.lock()
        defer { lock.unlock() }
        self.activePairingSession = session
        self.pairingApprovalHandler = approvalHandler
        self.isMacApproved = nil
        if let cont = macApprovalContinuation {
            macApprovalContinuation = nil
            cont.resume(returning: false)
        }
        if let s = session {
            print("[BLEPeripheralHost] Active pairing session registered over BLE: id=\(s.invitation.id)")
        } else {
            print("[BLEPeripheralHost] Active pairing session cleared over BLE.")
        }
    }

    private func getPairingSession() -> HostPairingSession? {
        lock.lock()
        defer { lock.unlock() }
        return activePairingSession
    }

    private func getPairingApprovalHandler() -> HandshakeServer.PairingApprovalHandler? {
        lock.lock()
        defer { lock.unlock() }
        return pairingApprovalHandler
    }

    private func registerMacApprovalContinuation(_ cont: CheckedContinuation<Bool, Never>) {
        lock.lock()
        defer { lock.unlock() }
        if let decision = isMacApproved {
            cont.resume(returning: decision)
        } else {
            macApprovalContinuation = cont
        }
    }

    private func notifyMacApprovalDecision(_ approved: Bool) {
        lock.lock()
        defer { lock.unlock() }
        isMacApproved = approved
        if let cont = macApprovalContinuation {
            macApprovalContinuation = nil
            cont.resume(returning: approved)
        }
    }

    // MARK: - CBPeripheralManagerDelegate

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        if peripheral.state == .poweredOn {
            setupServices(peripheral)
        } else {
            setAdvertising(false)
        }
    }

    private func setupServices(_ peripheral: CBPeripheralManager) {
        let cmdChar = CBMutableCharacteristic(
            type: BLEConstants.commandCharacteristicUUID,
            properties: [.write, .writeWithoutResponse],
            value: nil,
            permissions: [.writeable]
        )

        let respChar = CBMutableCharacteristic(
            type: BLEConstants.ackCharacteristicUUID,
            properties: [.notify, .indicate, .read],
            value: nil,
            permissions: [.readable]
        )

        let service = CBMutableService(type: BLEConstants.serviceUUID, primary: true)
        service.characteristics = [cmdChar, respChar]

        self.commandChar = cmdChar
        self.ackChar = respChar

        peripheral.removeAllServices()
        peripheral.add(service)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        if let error = error {
            print("[BLEPeripheralHost] Error adding GATT service: \(error.localizedDescription)")
            return
        }
        let advertisementData: [String: Any] = [
            CBAdvertisementDataServiceUUIDsKey: [BLEConstants.serviceUUID],
            CBAdvertisementDataLocalNameKey: hostIdentity.identity.displayName
        ]
        peripheral.startAdvertising(advertisementData)
        setAdvertising(true)
        print("[BLEPeripheralHost] Added service \(BLEConstants.serviceUUIDString) and started advertising as '\(hostIdentity.identity.displayName)'")
    }

    public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error = error {
            print("[BLEPeripheralHost] Advertising failed to start: \(error.localizedDescription)")
        } else {
            print("[BLEPeripheralHost] Advertising active on 2.4 GHz CoreBluetooth GATT")
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
        print("[BLEPeripheralHost] Central connected and subscribed: \(central.identifier)")
        setCentral(central)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didUnsubscribeFrom characteristic: CBCharacteristic) {
        print("[BLEPeripheralHost] Central unsubscribed: \(central.identifier)")
        setCentral(nil)
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        takeReadyContinuation()?.resume()
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for request in requests {
            if request.characteristic.uuid == BLEConstants.commandCharacteristicUUID, let data = request.value {
                let isBinaryTrackpadSlice = data.count == 44 && data[data.startIndex + 5] == TrackpadBinaryFrame.magicByte
                if !isBinaryTrackpadSlice {
                    print("[BLEPeripheralHost] Received GATT write slice: \(data.count) bytes from central \(request.central.identifier)")
                }
                let now = Date()
                lock.lock()
                if let activeId = activeReassemblyCentralId,
                   (activeId != request.central.identifier ||
                    now.timeIntervalSince(reassemblyLastChunkAt ?? now) > reassemblyTimeoutSeconds) {
                    reassembler.reset()
                    activeReassemblyCentralId = nil
                    reassemblyLastChunkAt = nil
                }
                if activeReassemblyCentralId == nil {
                    activeReassemblyCentralId = request.central.identifier
                }
                reassemblyLastChunkAt = now
                lock.unlock()

                do {
                    if let completeFrame = try reassembler.processChunk(data) {
                        lock.lock()
                        activeReassemblyCentralId = nil
                        reassemblyLastChunkAt = nil
                        lock.unlock()
                        let central = request.central
                        enqueueInboundFrame(completeFrame, from: central)
                    }
                } catch {
                    print("[BLEPeripheralHost] Framing error during chunk processing: \(error)")
                    lock.lock()
                    activeReassemblyCentralId = nil
                    reassemblyLastChunkAt = nil
                    lock.unlock()
                    reassembler.reset()
                }
            }
            peripheral.respond(to: request, withResult: .success)
        }
    }

    // MARK: - Inbound Frame Dispatcher

    private func enqueueInboundFrame(_ rawData: Data, from central: CBCentral) {
        let rxTimestampNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        pendingInboundFrames.append((rawData, central, rxTimestampNs))
        guard !isProcessingInboundFrame else {
            lock.unlock()
            return
        }
        isProcessingInboundFrame = true
        lock.unlock()

        Task { [weak self] in
            guard let self else { return }
            while true {
                self.lock.lock()
                guard !self.pendingInboundFrames.isEmpty else {
                    self.isProcessingInboundFrame = false
                    self.lock.unlock()
                    break
                }
                let (nextFrame, nextCentral, nextRxNs) = self.pendingInboundFrames.removeFirst()
                self.lock.unlock()
                await self.handleCompleteInboundFrame(nextFrame, from: nextCentral, rxTimestampNs: nextRxNs)
            }
        }
    }

    private func handleCompleteInboundFrame(_ rawData: Data, from central: CBCentral, rxTimestampNs: UInt64) async {
        await processInboundFrame(rawData, fromCentralId: central.identifier, rxTimestampNs: rxTimestampNs) { [weak self] responseData in
            guard let self else { return }
            try await self.sendFramedResponse(responseData, to: central)
        }
    }

    func processInboundFrame(
        _ rawData: Data,
        fromCentralId centralId: UUID,
        rxTimestampNs: UInt64 = DispatchTime.now().uptimeNanoseconds,
        respond: @escaping @Sendable (Data) async throws -> Void
    ) async {
        // 0. Compact Binary Trackpad Fast Path (39 bytes, magic byte 0x48 'H')
        if rawData.first == TrackpadBinaryFrame.magicByte {
            await handleBinaryTrackpadFrame(rawData, rxTimestampNs: rxTimestampNs)
            return
        }

        // 1. SessionInitiation Handshake
        if let sessionInit = try? JSONDecoder().decode(SessionInitiation.self, from: rawData) {
            await handleSessionInitiation(sessionInit, centralId: centralId, respond: respond)
            return
        }

        // 2. Encrypted CommandEnvelope
        if let envelope = try? JSONDecoder().decode(CommandEnvelope.self, from: rawData) {
            await handleCommandEnvelope(envelope, centralId: centralId, respond: respond)
            return
        }

        // 3. CommandReceipt (Two-stage sleep confirmation)
        if let receipt = try? JSONDecoder().decode(CommandReceipt.self, from: rawData) {
            await handleCommandReceipt(receipt)
            return
        }

        // 4. PairingRequest. Its invitation ID must match the QR invitation
        // currently displayed on the Mac; BLE never supplies an invitation.
        if let pairingReq = try? JSONDecoder().decode(PairingRequest.self, from: rawData) {
            await handlePairingRequest(pairingReq, centralId: centralId, respond: respond)
            return
        }

        // 5. PairingConfirmation
        if let pairingConfirm = try? JSONDecoder().decode(PairingConfirmation.self, from: rawData) {
            await handlePairingConfirmation(pairingConfirm, respond: respond)
            return
        }
    }

    private func handlePairingRequest(
        _ pairingReq: PairingRequest,
        centralId: UUID,
        respond: @escaping @Sendable (Data) async throws -> Void
    ) async {
        guard let hostSession = getPairingSession() else {
            print("[BLEPeripheralHost] PairingRequest received but no active pairing session on Mac.")
            let rejection = CommandAcknowledgment(
                commandId: pairingReq.invitationId,
                status: .rejected("No active pairing session on Mac. Open pairing screen on Mac."),
                hostIdentity: hostIdentity.identity
            )
            if let rejData = try? JSONEncoder().encode(rejection) {
                try? await respond(rejData)
            }
            return
        }

        do {
            let (response, derivedSAS) = try await hostSession.processRequest(pairingReq)
            _ = try? self.pairingEventRepository?.insert(PairingEventRecord(
                peerDeviceId: pairingReq.clientIdentity.id.uuidString,
                peerDeviceName: pairingReq.clientIdentity.displayName,
                eventType: "ble_pairing_requested",
                result: "success"
            ))

            // 1. Send PairingResponse to client over BLE
            let respData = try JSONEncoder().encode(response)
            try await respond(respData)
            print("[BLEPeripheralHost] Dispatched PairingResponse to central \(centralId) over BLE")

            // 2. Concurrently invoke Mac bilateral approval handler
            if let handler = getPairingApprovalHandler() {
                Task {
                    let approved = await handler(pairingReq.clientIdentity, derivedSAS)
                    self.notifyMacApprovalDecision(approved)
                }
            } else {
                self.notifyMacApprovalDecision(true)
            }
        } catch {
            print("[BLEPeripheralHost] PairingRequest processing error: \(error)")
            let rejection = CommandAcknowledgment(
                commandId: pairingReq.invitationId,
                status: .rejected("Pairing request failed: \(error.localizedDescription)"),
                hostIdentity: hostIdentity.identity
            )
            if let rejData = try? JSONEncoder().encode(rejection) {
                try? await respond(rejData)
            }
        }
    }

    private func handlePairingConfirmation(
        _ pairingConfirm: PairingConfirmation,
        respond: @escaping @Sendable (Data) async throws -> Void
    ) async {
        guard let hostSession = getPairingSession() else {
            print("[BLEPeripheralHost] PairingConfirmation received without active session.")
            return
        }

        guard pairingConfirm.isApproved else {
            print("[BLEPeripheralHost] Client rejected pairing confirmation.")
            let failedComp = PairingCompletion(
                invitationId: pairingConfirm.invitationId,
                isSuccessful: false,
                hostApprovalSignatureHex: ""
            )
            if let compData = try? JSONEncoder().encode(failedComp) {
                try? await respond(compData)
            }
            setActivePairingSession(nil)
            return
        }

        // Wait for Mac user approval decision with timeout (60 seconds)
        let approved = await withCheckedContinuation { continuation in
            registerMacApprovalContinuation(continuation)
        }

        guard approved else {
            print("[BLEPeripheralHost] Mac user rejected pairing confirmation.")
            let failedComp = PairingCompletion(
                invitationId: pairingConfirm.invitationId,
                isSuccessful: false,
                hostApprovalSignatureHex: ""
            )
            if let compData = try? JSONEncoder().encode(failedComp) {
                try? await respond(compData)
            }
            setActivePairingSession(nil)
            return
        }

        do {
            let (completion, trustRecord) = try await hostSession.processConfirmation(pairingConfirm, trustStore: self.trustStore)
            let compData = try JSONEncoder().encode(completion)
            try await respond(compData)
            print("[BLEPeripheralHost] BLE Pairing completed successfully! TrustRecord pinned for \(trustRecord.peer.displayName)")
            _ = try? self.pairingEventRepository?.insert(PairingEventRecord(
                peerDeviceId: trustRecord.peer.id.uuidString,
                peerDeviceName: trustRecord.peer.displayName,
                eventType: "ble_pairing_completed",
                result: "success"
            ))
            setActivePairingSession(nil)
        } catch {
            print("[BLEPeripheralHost] Error completing pairing confirmation: \(error)")
            let failedComp = PairingCompletion(
                invitationId: pairingConfirm.invitationId,
                isSuccessful: false,
                hostApprovalSignatureHex: ""
            )
            if let compData = try? JSONEncoder().encode(failedComp) {
                try? await respond(compData)
            }
            setActivePairingSession(nil)
        }
    }

    private func handleSessionInitiation(
        _ sessionInit: SessionInitiation,
        centralId: UUID,
        respond: @escaping @Sendable (Data) async throws -> Void
    ) async {
        guard HandshakeTime.isTimestampValid(sessionInit.timestampMilliseconds) else { return }

        guard let trustRecord = await trustStore.getRecord(publicKeyHex: sessionInit.clientIdentity.publicKeyHex),
              !trustRecord.isRevoked,
              trustRecord.isActive else { return }

        guard sessionInit.clientIdentity.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                == trustRecord.peer.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return
        }

        guard let clientSigData = Data(hexString: sessionInit.signatureHex),
              CryptoIdentity.verify(
                signatureRaw: clientSigData,
                for: sessionInit.signablePayload,
                publicKeyHex: trustRecord.peer.publicKeyHex
              ) else { return }

        do {
            let hostEphemeralKey = P256.KeyAgreement.PrivateKey()
            let hostEphemeralHex = hostEphemeralKey.publicKey.rawRepresentation.hexString

            guard let clientEphemeralBytes = Data(hexString: sessionInit.clientEphemeralPublicKeyHex),
                  let clientEphemeralKey = try? P256.KeyAgreement.PublicKey(rawRepresentation: clientEphemeralBytes) else {
                return
            }

            let sharedSecret = try hostEphemeralKey.sharedSecretFromKeyAgreement(with: clientEphemeralKey)
            guard let masterPSK = await trustStore.retrievePreSharedKey(forPeerId: trustRecord.id) else {
                print("[SecureDiag][BLEHost] Rejecting sessionId=\(sessionInit.id.uuidString.prefix(8)): missing masterPSK for peerRecordId=\(trustRecord.id.uuidString.prefix(8))")
                return // SEC-02 fail closed; persisted records intentionally omit PSKs.
            }
            guard validateAndRecordSessionId(sessionInit.id) else { return }
            print("[SecureDiag][BLEHost] sessionId=\(sessionInit.id.uuidString.prefix(8)) peerRecordId=\(trustRecord.id.uuidString.prefix(8)) hasMasterPSK=true transport=bluetooth_le")

            let placeholder = SessionResponse(
                id: sessionInit.id,
                hostIdentity: hostIdentity.identity,
                hostEphemeralPublicKeyHex: hostEphemeralHex
            )
            var transcript = sessionInit.signablePayload
            transcript.append(placeholder.signablePayload)

            let keys = SessionKeyDerivation.deriveKeys(
                sharedSecret: sharedSecret,
                sessionId: sessionInit.id,
                transcript: transcript,
                masterPSK: masterPSK
            )

            // Bind session to canonical TrustRecord peer identity (not unpinned request fields)
            let establishedSession = EstablishedSession(
                sessionId: sessionInit.id,
                peer: trustRecord.peer,
                clientToHostKey: keys.clientToHostKey,
                hostToClientKey: keys.hostToClientKey,
                clientToHostNonceSalt: keys.clientNonceSalt,
                hostToClientNonceSalt: keys.hostNonceSalt
            )

            setSession(establishedSession)

            let sig = try hostIdentity.sign(data: placeholder.signablePayload)
            let response = SessionResponse(
                id: sessionInit.id,
                timestampMilliseconds: placeholder.timestampMilliseconds,
                hostIdentity: hostIdentity.identity,
                hostEphemeralPublicKeyHex: hostEphemeralHex,
                signatureHex: sig.hexString
            )

            let respData = try JSONEncoder().encode(response)
            try await respond(respData)

            _ = try? self.deviceSessionRepository?.insert(DeviceSessionRecord(
                peerDeviceId: trustRecord.peer.id.uuidString,
                sessionStartedAt: DatabaseManager.iso8601String(),
                status: "active_ble"
            ))
        } catch {
            // Fail closed on handshake errors
        }
    }

    private func recordBinaryRxOutcome(
        receivedIncrement: Bool = false,
        decodedIncrement: Bool = false,
        missingSessionIncrement: Bool = false,
        authFailureIncrement: Bool = false,
        replayOrSessionTagIncrement: Bool = false,
        malformedIncrement: Bool = false,
        trustOrCapIncrement: Bool = false,
        dispatchedIncrement: Bool = false,
        permDeniedIncrement: Bool = false,
        cgPostAttemptIncrement: Bool = false,
        cgPostFailureIncrement: Bool = false,
        rejectionReason: String? = nil,
        rxToInjectNs: UInt64? = nil,
        forceLog: Bool = false
    ) {
        lock.lock()
        if receivedIncrement { rxBinaryFramesCount += 1 }
        if decodedIncrement { rxDecodedFramesCount += 1 }
        if missingSessionIncrement { rxMissingOrExpiredSessionCount += 1 }
        if authFailureIncrement { rxAuthFailureCount += 1 }
        if replayOrSessionTagIncrement { rxReplayOrSessionTagRejectCount += 1 }
        if malformedIncrement { rxMalformedFrameRejectCount += 1 }
        if trustOrCapIncrement { rxTrustOrCapabilityRejectCount += 1 }
        if dispatchedIncrement { rxDispatchedToInjectorCount += 1 }
        if permDeniedIncrement { rxInjectorPermissionDeniedCount += 1 }
        if cgPostAttemptIncrement { rxCGEventPostAttemptsCount += 1 }
        if cgPostFailureIncrement { rxCGEventPostFailuresCount += 1 }
        if let rejectionReason { rxLastRejectionReason = rejectionReason }
        let snap = BinaryTrackpadRxDiagnosticsSnapshot(
            binaryFramesReceived: rxBinaryFramesCount,
            decodedFrames: rxDecodedFramesCount,
            missingOrExpiredSessionRejections: rxMissingOrExpiredSessionCount,
            authenticationFailures: rxAuthFailureCount,
            replayAndSessionTagRejections: rxReplayOrSessionTagRejectCount,
            malformedFrameRejections: rxMalformedFrameRejectCount,
            trustStoreAndCapabilityRejections: rxTrustOrCapabilityRejectCount,
            dispatchedToInjector: rxDispatchedToInjectorCount,
            injectorPermissionDenied: rxInjectorPermissionDeniedCount,
            cgEventPostAttempts: rxCGEventPostAttemptsCount,
            cgEventPostFailures: rxCGEventPostFailuresCount,
            lastRejectionReason: rxLastRejectionReason,
            receiveToInjectLatency: rxReceiveToInjectMetrics.summary()
        )
        lock.unlock()

        if let rxToInjectNs {
            rxReceiveToInjectMetrics.record(durationNs: rxToInjectNs)
        }

        let shouldLog = forceLog || (snap.binaryFramesReceived == 1) || (snap.binaryFramesReceived > 0 && snap.binaryFramesReceived % 30 == 0)
        if shouldLog {
            let lat = rxReceiveToInjectMetrics.summary()
            print(String(
                format: "[TrackpadPerf][MacRx] rx=%d dec=%d sessRej=%d authFail=%d replayRej=%d malformRej=%d trustRej=%d disp=%d permDen=%d cgAttempt=%d cgFail=%d rxToInj(n=%d p50=%.2f p95=%.2f p99=%.2f)ms lastErr=%@",
                snap.binaryFramesReceived,
                snap.decodedFrames,
                snap.missingOrExpiredSessionRejections,
                snap.authenticationFailures,
                snap.replayAndSessionTagRejections,
                snap.malformedFrameRejections,
                snap.trustStoreAndCapabilityRejections,
                snap.dispatchedToInjector,
                snap.injectorPermissionDenied,
                snap.cgEventPostAttempts,
                snap.cgEventPostFailures,
                lat.count, lat.p50Ms, lat.p95Ms, lat.p99Ms,
                snap.lastRejectionReason ?? "none"
            ))
        }
    }

    private func handleBinaryTrackpadFrame(_ rawData: Data, rxTimestampNs: UInt64) async {
        recordBinaryRxOutcome(receivedIncrement: true)
        guard let session = getSession(), !session.isExpired() else {
            recordBinaryRxOutcome(missingSessionIncrement: true, rejectionReason: "missing_or_expired_session", forceLog: true)
            return
        }
        do {
            let decoded = try await TrackpadBinaryFrame.open(
                rawData,
                sessionId: session.sessionId,
                sessionKey: session.clientToHostKey,
                nonceSalt: session.clientToHostNonceSalt,
                sequenceCounter: session.incomingSequenceCounter
            )
            recordBinaryRxOutcome(decodedIncrement: true)

            guard let trustRecord = await trustStore.getRecord(publicKeyHex: session.peer.publicKeyHex),
                  !trustRecord.isRevoked,
                  trustRecord.isActive else {
                setSession(nil)
                recordBinaryRxOutcome(trustOrCapIncrement: true, rejectionReason: "trust_revoked_or_inactive", forceLog: true)
                return
            }

            let commandType = decoded.frameType.commandType
            let isAuthorized = trustRecord.authorizedCapabilities.contains(commandType) ||
                trustRecord.authorizedCapabilities.contains(.sleep) ||
                trustRecord.authorizedCapabilities.contains(.keyboardInput)
            guard isAuthorized else {
                recordBinaryRxOutcome(trustOrCapIncrement: true, rejectionReason: "capability_unauthorized", forceLog: true)
                return
            }

            if shouldUpdateTrustLastSeen() {
                try? await trustStore.updateLastSeen(id: trustRecord.id, persistInterval: 30.0)
            }

            let payload: TrackpadPayload
            switch decoded.frameType {
            case .moveRelative:
                payload = TrackpadPayload(
                    action: .moveRelative,
                    dx: decoded.dx,
                    dy: decoded.dy,
                    sequenceNumber: UInt64(decoded.trackpadSequence),
                    sessionId: session.sessionId.uuidString,
                    captureTimestampNs: rxTimestampNs
                )
            case .scroll:
                payload = TrackpadPayload(
                    action: .scroll,
                    scrollX: decoded.dx,
                    scrollY: decoded.dy,
                    sequenceNumber: UInt64(decoded.trackpadSequence),
                    sessionId: session.sessionId.uuidString,
                    captureTimestampNs: rxTimestampNs
                )
            }
            let message = CommandMessage(
                command: commandType,
                timestamp: Date(),
                validityWindowSeconds: 5.0,
                parameters: payload.toParameters()
            )
            let execStatus = await executionHandler(message, trustRecord.peer)
            let rxToInjectNs = DispatchTime.now().uptimeNanoseconds &- rxTimestampNs

            switch execStatus {
            case .executed, .accepted, .authenticated, .authorized, .sleepRequestIssued, .physicalSleepObserved, .received:
                recordBinaryRxOutcome(
                    dispatchedIncrement: true,
                    cgPostAttemptIncrement: true,
                    rxToInjectNs: rxToInjectNs
                )
            case .failed(let reason):
                if reason.lowercased().contains("accessibility") || reason.lowercased().contains("permission") {
                    recordBinaryRxOutcome(
                        dispatchedIncrement: true,
                        permDeniedIncrement: true,
                        rejectionReason: "injector_permission_denied",
                        rxToInjectNs: rxToInjectNs,
                        forceLog: true
                    )
                } else {
                    recordBinaryRxOutcome(
                        dispatchedIncrement: true,
                        cgPostAttemptIncrement: true,
                        cgPostFailureIncrement: true,
                        rejectionReason: "cg_event_failed",
                        rxToInjectNs: rxToInjectNs,
                        forceLog: true
                    )
                }
            case .rejected(let reason):
                recordBinaryRxOutcome(
                    dispatchedIncrement: true,
                    cgPostFailureIncrement: true,
                    rejectionReason: "injector_rejected_\(reason.prefix(24))",
                    rxToInjectNs: rxToInjectNs,
                    forceLog: true
                )
            }
        } catch let frameErr as TrackpadBinaryFrame.FrameError {
            switch frameErr {
            case .authenticationFailed:
                recordBinaryRxOutcome(authFailureIncrement: true, rejectionReason: "auth_failed", forceLog: true)
            case .replayDetected:
                recordBinaryRxOutcome(replayOrSessionTagIncrement: true, rejectionReason: "replay_detected", forceLog: true)
            case .sessionMismatch:
                recordBinaryRxOutcome(replayOrSessionTagIncrement: true, rejectionReason: "session_mismatch", forceLog: true)
            case .invalidLength, .invalidMagic, .unsupportedVersion, .invalidFrameType, .nonFiniteValue, .sequenceOverflow:
                recordBinaryRxOutcome(malformedIncrement: true, rejectionReason: "malformed_frame", forceLog: true)
            }
        } catch {
            recordBinaryRxOutcome(malformedIncrement: true, rejectionReason: "unexpected_decode_error", forceLog: true)
        }
    }

    private func handleCommandEnvelope(
        _ envelope: CommandEnvelope,
        centralId: UUID,
        respond: @escaping @Sendable (Data) async throws -> Void
    ) async {
        guard let session = getSession(), !session.isExpired() else { return }

        do {
            let message = try await SecureChannel.open(
                envelope: envelope,
                sessionKey: session.clientToHostKey,
                trustedSenderPublicKeyHex: session.peer.publicKeyHex,
                expectedRecipientPublicKeyHex: hostIdentity.identity.publicKeyHex,
                sequenceCounter: session.incomingSequenceCounter,
                expectedNonceSalt: session.clientToHostNonceSalt
            )

            guard validateAndRecordCommandId(message.id) else {
                let placeholder = CommandAcknowledgment(
                    commandId: message.id,
                    status: .rejected("Duplicate command request ID rejected."),
                    hostIdentity: hostIdentity.identity
                )
                let sig = try hostIdentity.sign(data: placeholder.signablePayload)
                let rejection = CommandAcknowledgment(
                    commandId: message.id,
                    status: placeholder.status,
                    timestampMilliseconds: placeholder.timestampMilliseconds,
                    hostIdentity: hostIdentity.identity,
                    signatureHex: sig.hexString
                )
                if let rejData = try? JSONEncoder().encode(rejection) {
                    try? await respond(rejData)
                }
                return
            }

            guard let trustRecord = await trustStore.getRecord(publicKeyHex: session.peer.publicKeyHex),
                  !trustRecord.isRevoked,
                  trustRecord.isActive else {
                setSession(nil)
                let placeholder = CommandAcknowledgment(
                    commandId: message.id,
                    status: .rejected("Device trust has been revoked or key is missing."),
                    hostIdentity: hostIdentity.identity
                )
                let sig = try hostIdentity.sign(data: placeholder.signablePayload)
                let rejection = CommandAcknowledgment(
                    commandId: message.id,
                    status: placeholder.status,
                    timestampMilliseconds: placeholder.timestampMilliseconds,
                    hostIdentity: hostIdentity.identity,
                    signatureHex: sig.hexString
                )
                if let rejData = try? JSONEncoder().encode(rejection) {
                    try? await respond(rejData)
                }
                return
            }

            // For high-frequency keyboard input over an already-authenticated session,
            // TrustStore's in-memory revocation check above enforces immediate revocation
            // without incurring per-keystroke Keychain IPC. Non-keyboard commands always
            // re-verify Keychain PSK presence directly.
            if message.command != .keyboardInput && !message.command.isTrackpadControl,
               await trustStore.retrievePreSharedKey(forPeerId: trustRecord.id) == nil {
                setSession(nil)
                let placeholder = CommandAcknowledgment(
                    commandId: message.id,
                    status: .rejected("Device trust has been revoked or key is missing."),
                    hostIdentity: hostIdentity.identity
                )
                let sig = try hostIdentity.sign(data: placeholder.signablePayload)
                let rejection = CommandAcknowledgment(
                    commandId: message.id,
                    status: placeholder.status,
                    timestampMilliseconds: placeholder.timestampMilliseconds,
                    hostIdentity: hostIdentity.identity,
                    signatureHex: sig.hexString
                )
                if let rejData = try? JSONEncoder().encode(rejection) {
                    try? await respond(rejData)
                }
                return
            }

            let isAuthorized = trustRecord.authorizedCapabilities.contains(message.command) ||
                ((message.command == .keyboardInput || message.command.isSystemMediaControl || message.command.isTrackpadControl) &&
                 (trustRecord.authorizedCapabilities.contains(.sleep) ||
                  trustRecord.authorizedCapabilities.contains(.keyboardInput)))
            guard isAuthorized else {
                let placeholder = CommandAcknowledgment(
                    commandId: message.id,
                    status: .rejected("Command \(message.command.displayName) not authorized for this device."),
                    hostIdentity: hostIdentity.identity
                )
                let sig = try hostIdentity.sign(data: placeholder.signablePayload)
                let rejection = CommandAcknowledgment(
                    commandId: message.id,
                    status: placeholder.status,
                    timestampMilliseconds: placeholder.timestampMilliseconds,
                    hostIdentity: hostIdentity.identity,
                    signatureHex: sig.hexString
                )
                if let rejData = try? JSONEncoder().encode(rejection) {
                    try? await respond(rejData)
                }
                return
            }

            if shouldUpdateTrustLastSeen() {
                try? await trustStore.updateLastSeen(id: trustRecord.id, persistInterval: 30.0)
            }
            if message.command.isTrackpadControl && !message.command.isUnacknowledgedFastPath {
                print("[TrackpadDiag][MacBLE] received cmd=\(message.command.rawValue) seq=\(message.parameters["tp_seq"] ?? "nil") action=\(message.parameters["tp_a"] ?? "nil") fastPath=false")
            }
            _ = await executionHandler(message, trustRecord.peer)

            if message.command.isUnacknowledgedFastPath {
                return
            }

            let status: CommandAcknowledgment.ExecutionStatus = message.command == .sleep ? .accepted : .executed
            let placeholder = CommandAcknowledgment(commandId: message.id, status: status, hostIdentity: hostIdentity.identity)
            let sig = try hostIdentity.sign(data: placeholder.signablePayload)
            let ack = CommandAcknowledgment(
                commandId: message.id,
                status: status,
                timestampMilliseconds: placeholder.timestampMilliseconds,
                hostIdentity: hostIdentity.identity,
                signatureHex: sig.hexString
            )

            let ackData = try JSONEncoder().encode(ack)
            try await respond(ackData)

            _ = try? self.commandLogRepository?.insert(CommandLogRecord(
                requestId: message.id.uuidString,
                peerDeviceId: session.peer.id.uuidString,
                peerDeviceName: session.peer.displayName,
                commandType: message.command.rawValue,
                receivedAt: DatabaseManager.iso8601String(),
                status: message.command == .sleep ? "accepted" : "executed",
                resultCode: message.command == .sleep ? "ACCEPTED" : "SUCCESS_BLE"
            ))

            // Sleep is intentionally deferred until a signed receipt arrives, or
            // the bounded fallback expires. `takePendingSleep` makes both paths
            // mutually exclusive, preventing duplicate IOKit calls.
            if message.command == .sleep && status == .accepted {
                setPendingSleep(commandId: message.id, clientPublicKeyHex: session.peer.publicKeyHex)
                Task {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    guard let pending = self.takePendingSleep(commandId: message.id) else { return }
                    self.issueSleep(commandId: pending.commandId)
                }
            }
        } catch {
            // Drop invalid/unauthenticated commands
        }
    }

    private func handleCommandReceipt(_ receipt: CommandReceipt) async {
        guard let session = getSession(), !session.isExpired(),
              HandshakeTime.isTimestampValid(receipt.timestampMilliseconds),
              receipt.clientIdentity.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                == session.peer.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else { return }
        guard let sigData = Data(hexString: receipt.signatureHex),
              CryptoIdentity.verify(
                signatureRaw: sigData,
                for: receipt.signablePayload,
                publicKeyHex: session.peer.publicKeyHex
              ) else { return }

        guard let pending = takePendingSleep(
            commandId: receipt.commandId,
            clientPublicKeyHex: session.peer.publicKeyHex
        ) else { return }

        // Receipt was signed by the paired client for this exact command.
        try? await Task.sleep(nanoseconds: 100_000_000)
        issueSleep(commandId: pending.commandId)
    }

    private func issueSleep(commandId: UUID) {
        let result = sleepEngine.triggerSleep()
        let completion = DatabaseManager.iso8601String()
        switch result {
        case .sleepInitiated:
            try? commandLogRepository?.updateCompletion(
                requestId: commandId.uuidString,
                status: "sleep_request_issued",
                completedAt: completion,
                resultCode: "SLEEP_REQUEST_ISSUED",
                errorMessage: nil
            )
        case .failed(let reason):
            try? commandLogRepository?.updateCompletion(
                requestId: commandId.uuidString,
                status: "failed",
                completedAt: completion,
                resultCode: "FAILED",
                errorMessage: reason
            )
        case .sleepNotSupported:
            try? commandLogRepository?.updateCompletion(
                requestId: commandId.uuidString,
                status: "failed",
                completedAt: completion,
                resultCode: "UNSUPPORTED",
                errorMessage: "System sleep is not supported on this Mac"
            )
        default:
            break
        }
    }

    // MARK: - Outbound GATT Notification Sending

    private func sendFramedResponse(_ data: Data, to central: CBCentral) async throws {
        guard let ackChar = self.ackChar, let manager = self.peripheralManager else {
            throw BLETransportError.characteristicNotFound
        }

        let maxChunk = max(20, central.maximumUpdateValueLength)
        let chunks = try BLEPacketFraming.chunk(frame: data, maxChunkSize: maxChunk)

        for chunk in chunks {
            var sent = manager.updateValue(chunk, for: ackChar, onSubscribedCentrals: [central])
            while !sent {
                guard isCentralSubscribed() else {
                    throw BLETransportError.disconnected
                }
                await withCheckedContinuation { cont in
                    self.registerReadyContinuation(cont)
                }
                guard isCentralSubscribed() else {
                    throw BLETransportError.disconnected
                }
                sent = manager.updateValue(chunk, for: ackChar, onSubscribedCentrals: [central])
            }
        }
    }
}
#endif

// MARK: - BLE Central Client (iPhone)

/// Represents a Mac companion discovered over Bluetooth Low Energy.
public struct DiscoveredBLEHost: Identifiable, Sendable, Equatable {
    public var id: UUID { peripheral.identifier }
    public let peripheral: CBPeripheral
    public let name: String
    public let rssi: Int

    public init(peripheral: CBPeripheral, name: String, rssi: Int) {
        self.peripheral = peripheral
        self.name = name
        self.rssi = rssi
    }

    public static func == (lhs: DiscoveredBLEHost, rhs: DiscoveredBLEHost) -> Bool {
        lhs.peripheral.identifier == rhs.peripheral.identifier
    }
}

/// iPhone BLE central client that scans for Mac companion, establishes GATT connection,
/// exchanges mutual ephemeral cryptographic sessions, and issues authenticated commands.
public final class BLECentralClient: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate, @unchecked Sendable {

    private let clientIdentity: CryptoIdentity
    private let sequenceCounter: SequenceCounter
    private let queue: DispatchQueue

    private var centralManager: CBCentralManager?
    private var connectedPeripheral: CBPeripheral?
    private var commandChar: CBCharacteristic?
    private var ackChar: CBCharacteristic?

    private var scanContinuation: CheckedContinuation<CBPeripheral, Error>?
    private var connectContinuation: CheckedContinuation<Void, Error>?
    private var charDiscoveryContinuation: CheckedContinuation<Void, Error>?
    private var notifyContinuation: CheckedContinuation<Void, Error>?
    private var writeContinuation: CheckedContinuation<Void, Error>?
    private var frameContinuation: CheckedContinuation<Data, Error>?
    private var discoveryHandler: (@Sendable (DiscoveredBLEHost) -> Void)? = nil

    private let reassembler = BLEPacketFraming.Reassembler()
    private let lock = NSLock()
    private var activeSession: EstablishedSession? = nil
    private var activeSessionHostKeyHex: String? = nil
    private var isCommandInFlight: Bool = false
    private var commandWaiters: [CheckedContinuation<Void, Never>] = []
    private var pendingReceivedFrames: [Data] = []
    private var pendingReceiveError: Error? = nil
    private var withoutResponseReadyContinuation: CheckedContinuation<Void, Error>? = nil
    private var isUnacknowledgedWriteInFlight: Bool = false
    private var writeWithoutResponseReadyHandler: (@Sendable () -> Void)? = nil

    public let trackpadSealMetrics = TrackpadPerfMetrics()
    public let trackpadBLEWriteMetrics = TrackpadPerfMetrics()

    public var isReadyForUnacknowledgedWrite: Bool {
        lock.lock()
        let peripheral = connectedPeripheral
        let inFlight = isUnacknowledgedWriteInFlight
        lock.unlock()
        guard let peripheral, !inFlight else { return false }
        return peripheral.canSendWriteWithoutResponse
    }

    public func setWriteWithoutResponseReadyHandler(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        writeWithoutResponseReadyHandler = handler
        lock.unlock()
    }

    // Privacy-safe aggregated metrics (no text, keys, or secrets)
    private var metricTotalCommands: Int = 0
    private var metricSessionReuseCount: Int = 0
    private var metricSessionEstablishCount: Int = 0
    private var metricReconnectCount: Int = 0
    private var metricWriteFailures: Int = 0
    private var metricTimeouts: Int = 0
    private var metricFrameReassemblyFailures: Int = 0
    private var metricMaxQueueDepth: Int = 0
    private var metricLastSlotWaitMs: Double = 0
    private var metricLastWriteMs: Double = 0
    private var metricLastAckWaitMs: Double = 0
    private var metricLastEndToEndMs: Double = 0
    private var metricLastSuccessNs: UInt64? = nil
    private var metricLastSuccessToFirstFailureMs: Double? = nil

    public func metricsSnapshot() -> BLETransportMetricsSnapshot {
        lock.lock()
        defer { lock.unlock() }
        let pending = (isCommandInFlight ? 1 : 0) + commandWaiters.count
        return BLETransportMetricsSnapshot(
            totalCommands: metricTotalCommands,
            sessionReuseCount: metricSessionReuseCount,
            sessionEstablishCount: metricSessionEstablishCount,
            reconnectCount: metricReconnectCount,
            writeFailures: metricWriteFailures,
            timeouts: metricTimeouts,
            frameReassemblyFailures: metricFrameReassemblyFailures,
            pendingCommands: pending,
            maxQueueDepth: metricMaxQueueDepth,
            lastSlotWaitMs: metricLastSlotWaitMs,
            lastWriteMs: metricLastWriteMs,
            lastAckWaitMs: metricLastAckWaitMs,
            lastEndToEndMs: metricLastEndToEndMs,
            lastSuccessToFirstFailureMs: metricLastSuccessToFirstFailureMs
        )
    }

    public init(
        clientIdentity: CryptoIdentity,
        sequenceCounter: SequenceCounter = SequenceCounter()
    ) {
        self.clientIdentity = clientIdentity
        self.sequenceCounter = sequenceCounter
        self.queue = DispatchQueue(label: "com.handshake.ble.central", qos: .userInitiated)
        super.init()
    }

    // MARK: - Lock Helpers

    private func setScanContinuation(_ cont: CheckedContinuation<CBPeripheral, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        scanContinuation = cont
    }

    private func takeScanContinuation() -> CheckedContinuation<CBPeripheral, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = scanContinuation
        scanContinuation = nil
        return c
    }

    private func setConnectContinuation(_ cont: CheckedContinuation<Void, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        connectContinuation = cont
    }

    private func takeConnectContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = connectContinuation
        connectContinuation = nil
        return c
    }

    private func setCharDiscoveryContinuation(_ cont: CheckedContinuation<Void, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        charDiscoveryContinuation = cont
    }

    private func takeCharDiscoveryContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = charDiscoveryContinuation
        charDiscoveryContinuation = nil
        return c
    }

    private func setNotifyContinuation(_ cont: CheckedContinuation<Void, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        notifyContinuation = cont
    }

    private func takeNotifyContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = notifyContinuation
        notifyContinuation = nil
        return c
    }

    private func setWriteContinuation(_ cont: CheckedContinuation<Void, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        writeContinuation = cont
    }

    private func takeWriteContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = writeContinuation
        writeContinuation = nil
        return c
    }

    private func setWithoutResponseReadyContinuation(_ cont: CheckedContinuation<Void, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        withoutResponseReadyContinuation = cont
    }

    private func takeWithoutResponseReadyContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = withoutResponseReadyContinuation
        withoutResponseReadyContinuation = nil
        return c
    }

    private func setFrameContinuation(_ cont: CheckedContinuation<Data, Error>?) {
        lock.lock()
        defer { lock.unlock() }
        frameContinuation = cont
    }

    private func takeFrameContinuation() -> CheckedContinuation<Data, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = frameContinuation
        frameContinuation = nil
        return c
    }

    private func setDiscoveryHandler(_ handler: (@Sendable (DiscoveredBLEHost) -> Void)?) {
        lock.lock()
        defer { lock.unlock() }
        discoveryHandler = handler
    }

    private func getDiscoveryHandler() -> (@Sendable (DiscoveredBLEHost) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return discoveryHandler
    }

    private func normalizedKey(_ hex: String) -> String {
        hex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private func ensureCentralManager() -> CBCentralManager {
        lock.lock()
        defer { lock.unlock() }
        if let existing = centralManager {
            return existing
        }
        let manager = CBCentralManager(delegate: self, queue: queue)
        centralManager = manager
        return manager
    }

    public func isConnectedAndReady() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return connectedPeripheral?.state == .connected && commandChar != nil && ackChar != nil
    }

    public func hasActiveAuthenticatedSession(forHostPublicKeyHex hostKeyHex: String) -> Bool {
        let targetKey = normalizedKey(hostKeyHex)
        lock.lock()
        defer { lock.unlock() }
        guard connectedPeripheral?.state == .connected,
              commandChar != nil,
              ackChar != nil,
              let session = activeSession,
              !session.isExpired(),
              activeSessionHostKeyHex == targetKey else {
            return false
        }
        return true
    }

    func getActiveSession(forHostPublicKeyHex hostKeyHex: String) -> EstablishedSession? {
        let targetKey = normalizedKey(hostKeyHex)
        lock.lock()
        defer { lock.unlock() }
        guard let session = activeSession,
              !session.isExpired(),
              activeSessionHostKeyHex == targetKey else {
            return nil
        }
        return session
    }

    private func setActiveSession(_ session: EstablishedSession?, forHostPublicKeyHex hostKeyHex: String?) {
        lock.lock()
        defer { lock.unlock() }
        activeSession = session
        activeSessionHostKeyHex = hostKeyHex.map(normalizedKey)
    }

    private func acquireCommandSlot() async -> Double {
        let startNs = DispatchTime.now().uptimeNanoseconds
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            lock.lock()
            if !isCommandInFlight {
                isCommandInFlight = true
                let depth = 1 + commandWaiters.count
                if depth > metricMaxQueueDepth { metricMaxQueueDepth = depth }
                lock.unlock()
                cont.resume()
            } else {
                commandWaiters.append(cont)
                let depth = 1 + commandWaiters.count
                if depth > metricMaxQueueDepth { metricMaxQueueDepth = depth }
                lock.unlock()
            }
        }
        let waitMs = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000.0
        lock.lock()
        metricLastSlotWaitMs = waitMs
        lock.unlock()
        return waitMs
    }

    private func releaseCommandSlot() {
        lock.lock()
        if !commandWaiters.isEmpty {
            let next = commandWaiters.removeFirst()
            lock.unlock()
            next.resume()
        } else {
            isCommandInFlight = false
            lock.unlock()
        }
    }

    // MARK: - Discovery & Connection

    /// Scans for nearby Mac companion devices advertising the Handshake GATT service.
    public func scanForNearbyHosts(
        timeoutSeconds: TimeInterval = 6.0,
        onDiscovered: @escaping @Sendable (DiscoveredBLEHost) -> Void
    ) async throws {
        let cm = ensureCentralManager()
        try await waitForPoweredOn(timeoutSeconds: 3.0)

        setDiscoveryHandler(onDiscovered)
        cm.scanForPeripherals(withServices: [BLEConstants.serviceUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])

        try await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))

        setDiscoveryHandler(nil)
        cm.stopScan()
    }

    /// Connects directly to an identified peripheral and discovers characteristics.
    public func connectToPeripheral(_ peripheral: CBPeripheral, timeoutSeconds: TimeInterval = 6.0) async throws {
        let cm = ensureCentralManager()
        try await waitForPoweredOn(timeoutSeconds: 2.5)
        lock.lock()
        metricReconnectCount += 1
        lock.unlock()

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            setConnectContinuation(continuation)
            self.lock.lock()
            self.connectedPeripheral = peripheral
            self.lock.unlock()

            peripheral.delegate = self
            cm.connect(peripheral, options: nil)

            queue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeConnectContinuation() {
                    cont.resume(throwing: BLETransportError.connectionFailed("Connection timed out"))
                }
            }
        }

        try await discoverCharacteristicsAndSubscribe(on: peripheral, timeoutSeconds: timeoutSeconds)
    }

    /// Carries the mandatory QR-validated pairing invitation over Bluetooth LE.
    /// BLE discovery is used only to locate a transport; it never supplies pairing
    /// material or authenticates the Mac.
    public func pairOverBLE(
        peripheral: CBPeripheral,
        invitation: PairingInvitation,
        trustStore: TrustStore,
        timeoutSeconds: TimeInterval = 10.0,
        onStageChange: (@Sendable (PairingStage) -> Void)? = nil,
        onSASDerived: @escaping @Sendable (String) async -> Bool
    ) async throws -> TrustRecord {
        let endpointName = peripheral.name ?? "Mac Companion (BLE)"
        onStageChange?(.connectingSocket(endpoint: endpointName))

        // 1. Establish GATT connection and subscribe to notifications
        try await connectToPeripheral(peripheral, timeoutSeconds: timeoutSeconds)

        let channel = makeTransportChannel()

        guard !invitation.isExpired() else {
            throw PairingError.invitationExpired
        }

        // 2. Initialize from the invitation the user scanned from this Mac.
        onStageChange?(.exchangingEphemeralKeys)
        let clientSession = try ClientPairingSession(
            invitation: invitation,
            clientIdentity: self.clientIdentity
        )

        // 3. Send PairingRequest
        let request = await clientSession.createRequest()
        let reqData = try JSONEncoder().encode(request)
        try await channel.send(frameData: reqData)

        onStageChange?(.waitingForMacResponse)

        // 4. Receive PairingResponse
        let respBytes = try await channel.receive(timeoutSeconds: 15.0)

        // Check if Mac returned a rejection acknowledgment
        if let ack = try? JSONDecoder().decode(CommandAcknowledgment.self, from: respBytes) {
            let rejectionMsg: String
            if case .rejected(let reason) = ack.status {
                rejectionMsg = reason
            } else {
                rejectionMsg = "Pairing request was declined by the Mac."
            }
            throw PairingError.handshakeFailed(rejectionMsg)
        }

        let response = try JSONDecoder().decode(PairingResponse.self, from: respBytes)

        // 5. Process response & derive SAS code independently
        onStageChange?(.derivingVerificationCode)
        let sasCode = try await clientSession.processResponse(response)

        // 6. Request user explicit approval over derived SAS code
        onStageChange?(.waitingForMutualConfirmation(sasCode: sasCode))
        let approved = await onSASDerived(sasCode)
        guard approved else {
            let rejectConfirm = try await clientSession.createConfirmation(isApproved: false)
            let rejectData = try JSONEncoder().encode(rejectConfirm)
            try? await channel.send(frameData: rejectData)
            disconnect()
            onStageChange?(.pairingFailed(reason: "Pairing was rejected on this device."))
            throw PairingError.unapproved
        }

        // 7. Send approved PairingConfirmation
        onStageChange?(.sendingConfirmation)
        let confirmation = try await clientSession.createConfirmation(isApproved: true)
        let confirmData = try JSONEncoder().encode(confirmation)
        try await channel.send(frameData: confirmData)

        // 8. Receive PairingCompletion
        let compBytes = try await channel.receive(timeoutSeconds: 30.0)
        let completion = try JSONDecoder().decode(PairingCompletion.self, from: compBytes)
        guard completion.isSuccessful else {
            throw PairingError.handshakeFailed("Pairing was rejected on the Mac screen.")
        }

        // 9. Complete pairing and pin host in TrustStore
        let establishedRecord = try await clientSession.completePairing(completion, trustStore: trustStore)
        onStageChange?(.pairingCompleted(peer: invitation.hostIdentity))

        return establishedRecord
    }

    private func existingConnectedPeripheral() -> CBPeripheral? {
        lock.lock()
        defer { lock.unlock() }
        guard let existing = connectedPeripheral,
              existing.state == .connected,
              commandChar != nil,
              ackChar != nil else {
            return nil
        }
        return existing
    }

    /// Discovers and connects to the Mac companion over Bluetooth Low Energy with timeout.
    /// Reuses an existing active peripheral connection when already connected and subscribed.
    public func discoverAndConnect(
        targetPeerPublicKeyHex: String? = nil,
        timeoutSeconds: TimeInterval = 5.0
    ) async throws -> CBPeripheral {
        if let existing = existingConnectedPeripheral() {
            return existing
        }

        let cm = ensureCentralManager()
        try await waitForPoweredOn(timeoutSeconds: 2.5)
        print("[TrackpadDiag][BLE] central_powered_on")
        lock.lock()
        metricReconnectCount += 1
        lock.unlock()

        // 1. Scan for peripheral
        print("[TrackpadDiag][BLE] scan_started")
        let peripheral = try await withCheckedThrowingContinuation { continuation in
            setScanContinuation(continuation)
            cm.scanForPeripherals(withServices: [BLEConstants.serviceUUID], options: nil)

            queue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeScanContinuation() {
                    cm.stopScan()
                    cont.resume(throwing: BLETransportError.scanningTimedOut)
                }
            }
        }
        print("[TrackpadDiag][BLE] scan_found_peripheral")

        // 2. Connect to discovered peripheral
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            setConnectContinuation(continuation)
            self.lock.lock()
            self.connectedPeripheral = peripheral
            self.lock.unlock()

            peripheral.delegate = self
            cm.connect(peripheral, options: nil)

            queue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeConnectContinuation() {
                    cont.resume(throwing: BLETransportError.connectionFailed("Connection timed out"))
                }
            }
        }
        print("[TrackpadDiag][BLE] peripheral_connected")

        // 3. Discover characteristics & subscribe to notifications
        try await discoverCharacteristicsAndSubscribe(on: peripheral, timeoutSeconds: timeoutSeconds)
        print("[TrackpadDiag][BLE] gatt_subscribed")

        return peripheral
    }

    private func waitForPoweredOn(timeoutSeconds: TimeInterval) async throws {
        let start = Date()
        while let cm = centralManager, cm.state != .poweredOn {
            if cm.state == .poweredOff { throw BLETransportError.bluetoothPoweredOff }
            if cm.state == .unauthorized { throw BLETransportError.bluetoothUnauthorized }
            if cm.state == .unsupported { throw BLETransportError.bluetoothUnsupported }
            if Date().timeIntervalSince(start) > timeoutSeconds {
                throw BLETransportError.scanningTimedOut
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
    }

    private func discoverCharacteristicsAndSubscribe(on peripheral: CBPeripheral, timeoutSeconds: TimeInterval) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            setCharDiscoveryContinuation(continuation)
            peripheral.discoverServices([BLEConstants.serviceUUID])

            queue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeCharDiscoveryContinuation() {
                    cont.resume(throwing: BLETransportError.serviceNotFound)
                }
            }
        }

        guard let ack = ackChar else {
            throw BLETransportError.characteristicNotFound
        }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            setNotifyContinuation(continuation)
            peripheral.setNotifyValue(true, for: ack)

            queue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeNotifyContinuation() {
                    cont.resume(throwing: BLETransportError.transferFailed("Notification subscription timed out"))
                }
            }
        }
    }

    // MARK: - Framed Transport Channel

    public func makeTransportChannel() -> HandshakeFramedTransport {
        BLEFramedChannel(client: self)
    }

    public func sendFrame(_ frame: Data) async throws {
        guard let peripheral = connectedPeripheral, let char = commandChar else {
            throw BLETransportError.characteristicNotFound
        }

        let maxWrite = min(peripheral.maximumWriteValueLength(for: .withResponse), 512)
        let chunks = try BLEPacketFraming.chunk(frame: frame, maxChunkSize: maxWrite)

        for chunk in chunks {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                setWriteContinuation(continuation)
                peripheral.writeValue(chunk, for: char, type: .withResponse)

                queue.asyncAfter(deadline: .now() + 8.0) { [weak self] in
                    guard let self = self else { return }
                    if let cont = self.takeWriteContinuation() {
                        cont.resume(throwing: BLETransportError.timeout)
                    }
                }
            }
        }
    }

    /// Sends a frame over GATT Write Without Response, non-blocking at frame start:
    /// if CoreBluetooth's write buffer is full or another unacknowledged write is in flight,
    /// immediately throws `BLETransportError.backpressure` so the caller coalesces motion
    /// instead of stalling 150ms. Mid-frame chunks wait on `peripheralIsReady`.
    public func sendUnacknowledgedFrame(_ frame: Data) async throws {
        let (peripheral, char) = try acquireUnacknowledgedWriteSlot()
        defer { releaseUnacknowledgedWriteSlot() }

        let runtimeMaxWrite = peripheral.maximumWriteValueLength(for: .withoutResponse)
        let maxWrite = max(20, min(runtimeMaxWrite, 512))
        let chunks = try BLEPacketFraming.chunk(frame: frame, maxChunkSize: maxWrite)
        let writeStartNs = DispatchTime.now().uptimeNanoseconds

        if frame.first == TrackpadBinaryFrame.magicByte, trackpadBLEWriteMetrics.summary().count == 0 {
            print("[TrackpadPerf][BLE] binaryFrameBytes=\(frame.count) framedBytes=\(chunks.reduce(0) { $0 + $1.count }) runtimeMaxWrite=\(runtimeMaxWrite) chunksPerMove=\(chunks.count)")
        }

        for (index, chunk) in chunks.enumerated() {
            if index > 0 && !peripheral.canSendWriteWithoutResponse {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    setWithoutResponseReadyContinuation(continuation)
                    if peripheral.canSendWriteWithoutResponse,
                       let cont = takeWithoutResponseReadyContinuation() {
                        cont.resume()
                        return
                    }
                    queue.asyncAfter(deadline: .now() + 0.25) { [weak self] in
                        if let cont = self?.takeWithoutResponseReadyContinuation() {
                            cont.resume(throwing: BLETransportError.backpressure)
                        }
                    }
                }
            }
            peripheral.writeValue(chunk, for: char, type: .withoutResponse)
        }
        trackpadBLEWriteMetrics.record(durationNs: DispatchTime.now().uptimeNanoseconds &- writeStartNs)
    }

    private func acquireUnacknowledgedWriteSlot() throws -> (CBPeripheral, CBCharacteristic) {
        lock.lock()
        defer { lock.unlock() }
        guard let peripheral = connectedPeripheral, let char = commandChar else {
            throw BLETransportError.characteristicNotFound
        }
        guard !isUnacknowledgedWriteInFlight, peripheral.canSendWriteWithoutResponse else {
            throw BLETransportError.backpressure
        }
        isUnacknowledgedWriteInFlight = true
        return (peripheral, char)
    }

    private func releaseUnacknowledgedWriteSlot() {
        lock.lock()
        isUnacknowledgedWriteInFlight = false
        lock.unlock()
    }

    /// Seals and dispatches an unacknowledged trackpad motion/scroll command over an
    /// already-authenticated BLE session without acquiring the blocking ACK slot.
    public func sendUnacknowledgedTrackpadCommand(
        _ commandType: CommandType,
        trustedHost: DeviceIdentity,
        parameters: [String: String]
    ) async throws {
        guard commandType.isUnacknowledgedFastPath else {
            throw BLETransportError.transferFailed("Command \(commandType.rawValue) requires acknowledged delivery")
        }
        guard let payload = TrackpadPayload.from(parameters: parameters) else {
            throw BLETransportError.transferFailed("Invalid trackpad payload parameters")
        }

        let frameType: TrackpadBinaryFrame.FrameType
        let deltaX: Double
        let deltaY: Double
        switch commandType {
        case .trackpadMove:
            frameType = .moveRelative
            deltaX = payload.dx
            deltaY = payload.dy
        case .trackpadScroll:
            frameType = .scroll
            deltaX = payload.scrollX
            deltaY = payload.scrollY
        default:
            throw BLETransportError.transferFailed("Command \(commandType.rawValue) requires acknowledged delivery")
        }

        try await sendUnacknowledgedTrackpadBinary(
            frameType: frameType,
            dx: deltaX,
            dy: deltaY,
            trackpadSequence: UInt32(truncatingIfNeeded: payload.sequenceNumber),
            trustedHost: trustedHost
        )
    }

    /// Zero-dictionary binary fast path: seals and transmits a compact 39-byte trackpad frame
    /// directly without `[String: String]` allocation or string formatting/parsing.
    public func sendUnacknowledgedTrackpadBinary(
        frameType: TrackpadBinaryFrame.FrameType,
        dx: Double,
        dy: Double,
        trackpadSequence: UInt32,
        trustedHost: DeviceIdentity
    ) async throws {
        guard let session = getActiveSession(forHostPublicKeyHex: trustedHost.publicKeyHex),
              !session.isExpired() else {
            throw BLETransportError.disconnected
        }
        guard isReadyForUnacknowledgedWrite else {
            throw BLETransportError.backpressure
        }

        let sealStartNs = DispatchTime.now().uptimeNanoseconds
        let seq = await sequenceCounter.nextOutgoing()
        let binaryFrame = try TrackpadBinaryFrame.seal(
            frameType: frameType,
            dx: dx,
            dy: dy,
            sequenceNumber: seq,
            trackpadSequence: trackpadSequence,
            sessionId: session.sessionId,
            sessionKey: session.clientToHostKey,
            nonceSalt: session.clientToHostNonceSalt
        )
        trackpadSealMetrics.record(durationNs: DispatchTime.now().uptimeNanoseconds &- sealStartNs)
        try await sendUnacknowledgedFrame(binaryFrame)
    }

    private func setOrConsumeFrameContinuation(_ cont: CheckedContinuation<Data, Error>) -> Result<Data, Error>? {
        lock.lock()
        defer { lock.unlock() }
        if !pendingReceivedFrames.isEmpty {
            return .success(pendingReceivedFrames.removeFirst())
        }
        if let err = pendingReceiveError {
            pendingReceiveError = nil
            return .failure(err)
        }
        frameContinuation = cont
        return nil
    }

    private func deliverReceivedFrame(_ frame: Data) {
        lock.lock()
        if let cont = frameContinuation {
            frameContinuation = nil
            lock.unlock()
            cont.resume(returning: frame)
        } else {
            pendingReceivedFrames.append(frame)
            lock.unlock()
        }
    }

    private func deliverReceiveError(_ error: Error) {
        lock.lock()
        if let cont = frameContinuation {
            frameContinuation = nil
            lock.unlock()
            cont.resume(throwing: error)
        } else {
            pendingReceiveError = error
            lock.unlock()
        }
    }

    public func receiveFrame(timeoutSeconds: TimeInterval? = 10.0) async throws -> Data {
        let timeout = timeoutSeconds ?? 10.0
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            if let buffered = setOrConsumeFrameContinuation(continuation) {
                continuation.resume(with: buffered)
                return
            }

            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                guard let self = self else { return }
                if let cont = self.takeFrameContinuation() {
                    cont.resume(throwing: BLETransportError.timeout)
                }
            }
        }
    }

    public func sendCommand(
        _ commandType: CommandType,
        to peripheral: CBPeripheral,
        trustedHost: DeviceIdentity,
        parameters: [String: String] = [:],
        preSharedKeyHex: String? = nil,
        masterPSK: SymmetricKey? = nil,
        useFreshSession: Bool = true,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> CommandAcknowledgment {
        let _ = await acquireCommandSlot()
        defer { releaseCommandSlot() }
        let channel = makeTransportChannel()
        return try await sendCommandOverChannel(
            commandType,
            channel: channel,
            trustedHost: trustedHost,
            parameters: parameters,
            preSharedKeyHex: preSharedKeyHex,
            masterPSK: masterPSK,
            useFreshSession: useFreshSession,
            reuseActiveSession: true,
            onStateChange: onStateChange
        )
    }

    func sendCommandOverChannel(
        _ commandType: CommandType,
        channel: HandshakeFramedTransport,
        trustedHost: DeviceIdentity,
        parameters: [String: String] = [:],
        preSharedKeyHex: String? = nil,
        masterPSK: SymmetricKey? = nil,
        useFreshSession: Bool = true,
        reuseActiveSession: Bool = false,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> CommandAcknowledgment {
        let cmdStartNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        metricTotalCommands += 1
        lock.unlock()

        onStateChange?(.connectingSecurely)

        // 1. Resolve pairwise master PSK (never derive from public keys)
        let resolvedMasterPSK: SymmetricKey?
        if let masterPSK {
            resolvedMasterPSK = masterPSK
        } else if let hex = preSharedKeyHex, let pskData = Data(hexString: hex), pskData.count == 32 {
            resolvedMasterPSK = SymmetricKey(data: pskData)
        } else {
            resolvedMasterPSK = nil
        }

        // 2. Session handshake (reusing unexpired authenticated session when permitted) or direct directional PSK
        onStateChange?(.verifyingDevice)
        let sessionKey: SymmetricKey
        let nonceSalt: Data?

        if useFreshSession {
            if reuseActiveSession,
               let cached = getActiveSession(forHostPublicKeyHex: trustedHost.publicKeyHex) {
                lock.lock()
                metricSessionReuseCount += 1
                lock.unlock()
                sessionKey = cached.clientToHostKey
                nonceSalt = cached.clientToHostNonceSalt
                onStateChange?(.connected(transport: .bluetoothLE, peer: cached.peer))
            } else {
                lock.lock()
                metricSessionEstablishCount += 1
                lock.unlock()
                let session = try await performBLESharesSessionHandshake(
                    channel: channel,
                    trustedHostPublicKeyHex: trustedHost.publicKeyHex,
                    masterPSK: resolvedMasterPSK
                )
                if reuseActiveSession {
                    setActiveSession(session, forHostPublicKeyHex: trustedHost.publicKeyHex)
                }
                sessionKey = session.clientToHostKey
                nonceSalt = session.clientToHostNonceSalt
                onStateChange?(.connected(transport: .bluetoothLE, peer: session.peer))
            }
        } else {
            guard let directPSK = resolvedMasterPSK else {
                throw SecureChannel.ChannelError.missingPreSharedKey
            }
            sessionKey = SecureChannel.deriveDirectionalKey(from: directPSK, role: .clientToHost)
            nonceSalt = nil
        }

        // 3. Prepare & seal CommandMessage
        let commandMessage = CommandMessage(
            command: commandType,
            timestamp: Date(),
            validityWindowSeconds: 30.0,
            parameters: parameters
        )
        let seq = await sequenceCounter.nextOutgoing()
        let envelope = try SecureChannel.seal(
            message: commandMessage,
            sequenceNumber: seq,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: trustedHost.publicKeyHex,
            sessionKey: sessionKey,
            nonceSalt: nonceSalt
        )

        // 4. Transmit envelope
        onStateChange?(.sendingCommand(commandType))
        let envelopeData = try JSONEncoder().encode(envelope)
        let writeStartNs = DispatchTime.now().uptimeNanoseconds
        do {
            try await channel.send(frameData: envelopeData)
        } catch {
            let writeMs = Double(DispatchTime.now().uptimeNanoseconds - writeStartNs) / 1_000_000.0
            let nowNs = DispatchTime.now().uptimeNanoseconds
            lock.lock()
            metricLastWriteMs = writeMs
            metricWriteFailures += 1
            if (error as? BLETransportError) == .timeout { metricTimeouts += 1 }
            if let lastOk = metricLastSuccessNs, metricLastSuccessToFirstFailureMs == nil {
                metricLastSuccessToFirstFailureMs = Double(nowNs - lastOk) / 1_000_000.0
            }
            lock.unlock()
            if reuseActiveSession {
                setActiveSession(nil, forHostPublicKeyHex: nil)
            }
            throw error
        }
        let writeMs = Double(DispatchTime.now().uptimeNanoseconds - writeStartNs) / 1_000_000.0
        lock.lock()
        metricLastWriteMs = writeMs
        lock.unlock()

        onStateChange?(.executingCommand(commandType))

        // 5. Await signed acknowledgment
        let ackStartNs = DispatchTime.now().uptimeNanoseconds
        let ackTimeout: TimeInterval = (commandType == .keyboardInput) ? 5.0 : 8.0
        let ackData: Data
        do {
            ackData = try await channel.receive(timeoutSeconds: ackTimeout)
        } catch {
            let ackMs = Double(DispatchTime.now().uptimeNanoseconds - ackStartNs) / 1_000_000.0
            let nowNs = DispatchTime.now().uptimeNanoseconds
            lock.lock()
            metricLastAckWaitMs = ackMs
            if (error as? BLETransportError) == .timeout { metricTimeouts += 1 }
            if let lastOk = metricLastSuccessNs, metricLastSuccessToFirstFailureMs == nil {
                metricLastSuccessToFirstFailureMs = Double(nowNs - lastOk) / 1_000_000.0
            }
            lock.unlock()
            if reuseActiveSession {
                setActiveSession(nil, forHostPublicKeyHex: nil)
            }
            throw error
        }
        let ackMs = Double(DispatchTime.now().uptimeNanoseconds - ackStartNs) / 1_000_000.0
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let totalMs = Double(nowNs - cmdStartNs) / 1_000_000.0
        lock.lock()
        metricLastAckWaitMs = ackMs
        metricLastEndToEndMs = totalMs
        metricLastSuccessNs = nowNs
        metricLastSuccessToFirstFailureMs = nil
        let reuseCount = metricSessionReuseCount
        let estCount = metricSessionEstablishCount
        let maxDepth = metricMaxQueueDepth
        let slotMs = metricLastSlotWaitMs
        lock.unlock()
        print(String(format: "[BLEPerf] cmd=%@ slotMs=%.1f writeMs=%.1f ackMs=%.1f totalMs=%.1f maxQueue=%d reuse=%d est=%d", commandType.rawValue, slotMs, writeMs, ackMs, totalMs, maxDepth, reuseCount, estCount))
        let ack = try JSONDecoder().decode(CommandAcknowledgment.self, from: ackData)

        // 6. Verify acknowledgment commandId, freshness, pinned host key, and ECDSA signature
        let expectedHostKey = trustedHost.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let ackHostKey = ack.hostIdentity.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard ack.commandId == commandMessage.id,
              HandshakeTime.isTimestampValid(ack.timestampMilliseconds),
              ackHostKey == expectedHostKey,
              let sigData = Data(hexString: ack.signatureHex),
              CryptoIdentity.verify(
                signatureRaw: sigData,
                for: ack.signablePayload,
                publicKeyHex: trustedHost.publicKeyHex
              ) else {
            if reuseActiveSession {
                setActiveSession(nil, forHostPublicKeyHex: nil)
            }
            onStateChange?(.commandFailed(reason: "Invalid Mac cryptographic signature over BLE"))
            throw BLETransportError.invalidAcknowledgment
        }

        // 7. Two-stage Sleep Handshake
        if commandType == .sleep && ack.status == .accepted {
            let receiptPlaceholder = CommandReceipt(commandId: commandMessage.id, clientIdentity: clientIdentity.identity)
            let sig = try clientIdentity.sign(data: receiptPlaceholder.signablePayload)
            let signedReceipt = CommandReceipt(
                commandId: commandMessage.id,
                timestampMilliseconds: receiptPlaceholder.timestampMilliseconds,
                clientIdentity: clientIdentity.identity,
                signatureHex: sig.hexString
            )
            let receiptData = try JSONEncoder().encode(signedReceipt)
            try await channel.send(frameData: receiptData)
        }

        // 8. Mirror TCP command status semantics
        switch ack.status {
        case .received, .authenticated, .authorized, .accepted, .sleepRequestIssued, .physicalSleepObserved, .executed:
            onStateChange?(.commandCompleted(commandType))
            onStateChange?(.commandAccepted(commandType))
            return ack
        case .rejected(let reason):
            if reuseActiveSession {
                setActiveSession(nil, forHostPublicKeyHex: nil)
            }
            onStateChange?(.commandFailed(reason: reason))
            throw HandshakeClient.ClientError.commandRejected(reason)
        case .failed(let reason):
            onStateChange?(.commandFailed(reason: reason))
            throw HandshakeClient.ClientError.executionFailed(reason)
        }
    }

    private func performBLESharesSessionHandshake(
        channel: HandshakeFramedTransport,
        trustedHostPublicKeyHex: String,
        masterPSK: SymmetricKey?
    ) async throws -> EstablishedSession {
        guard let psk = masterPSK else {
            throw HandshakeClient.ClientError.connectionFailed("Pre-shared key missing or invalid (SEC-02)")
        }

        let clientEphemeralKey = P256.KeyAgreement.PrivateKey()
        let clientEphemeralHex = clientEphemeralKey.publicKey.rawRepresentation.hexString
        let sessionId = UUID()

        let placeholderInit = SessionInitiation(
            id: sessionId,
            clientIdentity: clientIdentity.identity,
            clientEphemeralPublicKeyHex: clientEphemeralHex
        )
        let clientSig = try clientIdentity.sign(data: placeholderInit.signablePayload)
        let sessionInit = SessionInitiation(
            id: sessionId,
            timestampMilliseconds: placeholderInit.timestampMilliseconds,
            clientIdentity: clientIdentity.identity,
            clientEphemeralPublicKeyHex: clientEphemeralHex,
            signatureHex: clientSig.hexString
        )

        let initData = try JSONEncoder().encode(sessionInit)
        try await channel.send(frameData: initData)

        let respData = try await channel.receive(timeoutSeconds: 5.0)
        let sessionResp = try JSONDecoder().decode(SessionResponse.self, from: respData)

        let expectedHostKey = trustedHostPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let respHostKey = sessionResp.hostIdentity.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard sessionResp.id == sessionId,
              HandshakeTime.isTimestampValid(sessionResp.timestampMilliseconds),
              respHostKey == expectedHostKey,
              let hostSigData = Data(hexString: sessionResp.signatureHex),
              CryptoIdentity.verify(
                signatureRaw: hostSigData,
                for: sessionResp.signablePayload,
                publicKeyHex: trustedHostPublicKeyHex
              ) else {
            throw HandshakeClient.ClientError.invalidAcknowledgment
        }

        guard let hostEphemeralBytes = Data(hexString: sessionResp.hostEphemeralPublicKeyHex),
              let hostEphemeralKey = try? P256.KeyAgreement.PublicKey(rawRepresentation: hostEphemeralBytes) else {
            throw HandshakeClient.ClientError.connectionFailed("Invalid host ephemeral public key")
        }

        let sharedSecret = try clientEphemeralKey.sharedSecretFromKeyAgreement(with: hostEphemeralKey)
        var transcript = sessionInit.signablePayload
        transcript.append(sessionResp.signablePayload)

        let keys = SessionKeyDerivation.deriveKeys(
            sharedSecret: sharedSecret,
            sessionId: sessionId,
            transcript: transcript,
            masterPSK: psk
        )

        return EstablishedSession(
            sessionId: sessionId,
            peer: sessionResp.hostIdentity,
            clientToHostKey: keys.clientToHostKey,
            hostToClientKey: keys.hostToClientKey,
            clientToHostNonceSalt: keys.clientNonceSalt,
            hostToClientNonceSalt: keys.hostNonceSalt
        )
    }

    public func disconnect() {
        let scanCont = takeScanContinuation()
        let connectCont = takeConnectContinuation()
        let charCont = takeCharDiscoveryContinuation()
        let notifyCont = takeNotifyContinuation()
        let writeCont = takeWriteContinuation()
        let woCont = takeWithoutResponseReadyContinuation()
        let frameCont = takeFrameContinuation()

        lock.lock()
        let p = connectedPeripheral
        let cm = centralManager
        connectedPeripheral = nil
        commandChar = nil
        ackChar = nil
        activeSession = nil
        activeSessionHostKeyHex = nil
        pendingReceivedFrames.removeAll()
        pendingReceiveError = nil
        reassembler.reset()
        lock.unlock()

        if let p, let cm {
            cm.cancelPeripheralConnection(p)
        }
        scanCont?.resume(throwing: BLETransportError.disconnected)
        connectCont?.resume(throwing: BLETransportError.disconnected)
        charCont?.resume(throwing: BLETransportError.disconnected)
        notifyCont?.resume(throwing: BLETransportError.disconnected)
        writeCont?.resume(throwing: BLETransportError.disconnected)
        woCont?.resume(throwing: BLETransportError.disconnected)
        frameCont?.resume(throwing: BLETransportError.disconnected)
    }

    // MARK: - CBCentralManagerDelegate

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        print("[BLECentralClient] CBCentralManager state updated: \(central.state.rawValue)")
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        let name = peripheral.name ?? (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? "Mac"
        print("[BLECentralClient] Discovered Handshake peripheral: '\(name)' (\(peripheral.identifier)), RSSI: \(RSSI)")

        let host = DiscoveredBLEHost(peripheral: peripheral, name: name, rssi: RSSI.intValue)
        getDiscoveryHandler()?(host)

        if let cont = takeScanContinuation() {
            central.stopScan()
            cont.resume(returning: peripheral)
        }
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        print("[BLECentralClient] Connected to peripheral: \(peripheral.identifier)")
        takeConnectContinuation()?.resume()
    }

    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        print("[BLECentralClient] Failed to connect to peripheral: \(error?.localizedDescription ?? "unknown error")")
        takeConnectContinuation()?.resume(throwing: BLETransportError.connectionFailed(error?.localizedDescription ?? "Failed to connect"))
    }

    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        print("[BLECentralClient] Peripheral disconnected: \(peripheral.identifier), error=\(String(describing: error))")
        let charCont = takeCharDiscoveryContinuation()
        let notifyCont = takeNotifyContinuation()
        let writeCont = takeWriteContinuation()
        let woCont = takeWithoutResponseReadyContinuation()
        let frameCont = takeFrameContinuation()
        lock.lock()
        connectedPeripheral = nil
        commandChar = nil
        ackChar = nil
        activeSession = nil
        activeSessionHostKeyHex = nil
        pendingReceivedFrames.removeAll()
        pendingReceiveError = nil
        reassembler.reset()
        lock.unlock()
        charCont?.resume(throwing: BLETransportError.disconnected)
        notifyCont?.resume(throwing: BLETransportError.disconnected)
        writeCont?.resume(throwing: BLETransportError.disconnected)
        woCont?.resume(throwing: BLETransportError.disconnected)
        frameCont?.resume(throwing: BLETransportError.disconnected)
    }

    // MARK: - CBPeripheralDelegate

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let error = error {
            print("[BLECentralClient] Failed to discover services: \(error.localizedDescription)")
            takeCharDiscoveryContinuation()?.resume(throwing: error)
            return
        }

        guard let services = peripheral.services,
              let service = services.first(where: { $0.uuid == BLEConstants.serviceUUID }) else {
            print("[BLECentralClient] Target service \(BLEConstants.serviceUUIDString) not found on peripheral")
            takeCharDiscoveryContinuation()?.resume(throwing: BLETransportError.serviceNotFound)
            return
        }

        print("[BLECentralClient] Target service discovered. Discovering characteristics...")
        peripheral.discoverCharacteristics([BLEConstants.commandCharacteristicUUID, BLEConstants.ackCharacteristicUUID], for: service)
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        if let error = error {
            print("[BLECentralClient] Error discovering characteristics: \(error.localizedDescription)")
            takeCharDiscoveryContinuation()?.resume(throwing: error)
            return
        }

        guard let chars = service.characteristics else {
            takeCharDiscoveryContinuation()?.resume(throwing: BLETransportError.characteristicNotFound)
            return
        }

        for char in chars {
            if char.uuid == BLEConstants.commandCharacteristicUUID {
                self.commandChar = char
            } else if char.uuid == BLEConstants.ackCharacteristicUUID {
                self.ackChar = char
            }
        }

        print("[BLECentralClient] Characteristics discovered: commandChar=\(commandChar != nil), ackChar=\(ackChar != nil)")
        if commandChar != nil && ackChar != nil {
            takeCharDiscoveryContinuation()?.resume()
        } else {
            takeCharDiscoveryContinuation()?.resume(throwing: BLETransportError.characteristicNotFound)
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        if let error = error {
            print("[BLECentralClient] Notification subscription error: \(error.localizedDescription)")
            takeNotifyContinuation()?.resume(throwing: error)
        } else {
            print("[BLECentralClient] Notification subscription active on characteristic \(characteristic.uuid)")
            takeNotifyContinuation()?.resume()
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        if let error = error {
            takeWriteContinuation()?.resume(throwing: BLETransportError.transferFailed(error.localizedDescription))
        } else {
            takeWriteContinuation()?.resume()
        }
    }

    public func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        takeWithoutResponseReadyContinuation()?.resume()
        lock.lock()
        let handler = writeWithoutResponseReadyHandler
        lock.unlock()
        handler?()
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard characteristic.uuid == BLEConstants.ackCharacteristicUUID, let data = characteristic.value else { return }

        do {
            if let frame = try reassembler.processChunk(data) {
                deliverReceivedFrame(frame)
            }
        } catch {
            reassembler.reset()
            lock.lock()
            metricFrameReassemblyFailures += 1
            lock.unlock()
            deliverReceiveError(error)
        }
    }
}

// MARK: - BLE Framed Channel

private final class BLEFramedChannel: HandshakeFramedTransport, @unchecked Sendable {
    let transportType: TransportType = .bluetoothLE
    private let client: BLECentralClient

    init(client: BLECentralClient) {
        self.client = client
    }

    func send(frameData: Data) async throws {
        try await client.sendFrame(frameData)
    }

    func receive(timeoutSeconds: TimeInterval? = nil) async throws -> Data {
        try await client.receiveFrame(timeoutSeconds: timeoutSeconds)
    }

    func close() async {
        client.disconnect()
    }
}
