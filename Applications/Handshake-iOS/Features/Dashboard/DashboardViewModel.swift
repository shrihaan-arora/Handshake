import Foundation
import SwiftUI
import UIKit
import CryptoKit
import HandshakeCore

@MainActor
public final class DashboardViewModel: ObservableObject {
    @Published public var connectionState: ConnectionState = .disconnected
    @Published public var pairedMac: DeviceIdentity?
    @Published public var securityStatus: SecurityStatus = .unconfigured
    @Published public var isPairingSheetPresented: Bool = false
    @Published public var isBLEPairingSheetPresented: Bool = false
    @Published public var isConnectionDiagnosticsPresented: Bool = false
    @Published public var isSecurityAuditPresented: Bool = false
    @Published public var isForgetConfirmationPresented: Bool = false
    @Published public var alertMessage: String? = nil
    @Published public var alertTitle: String = "Handshake"
    @Published public var isExecutingCommand: Bool = false

    // MARK: - Transport Selector State
    public enum TransportOptionState: Equatable, Sendable {
        case active
        case available
        case unavailable
        case switching
    }

    @Published public var transportPreference: TransportPreference = .automatic
    @Published public var activeTransport: TransportType? = nil
    @Published public var wifiTransportOptionState: TransportOptionState = .unavailable
    @Published public var bleTransportOptionState: TransportOptionState = .unavailable
    @Published public var isSwitchingTransport: Bool = false
    @Published public var transportSwitchError: String? = nil
    private var transportProbeTask: Task<Void, Never>? = nil

    // MARK: - Activity & Diagnostics State (Local-Only, Privacy-Safe)
    public struct DiagnosticActivityEvent: Identifiable, Equatable, Sendable {
        public enum Category: String, Sendable {
            case connection = "Connection"
            case transportSwitch = "Transport"
            case command = "Command"
            case error = "Error"
        }

        public let id: UUID
        public let timestamp: Date
        public let category: Category
        public let summary: String

        public init(id: UUID = UUID(), timestamp: Date = Date(), category: Category, summary: String) {
            self.id = id
            self.timestamp = timestamp
            self.category = category
            self.summary = summary
        }
    }

    @Published public private(set) var diagnosticTimeline: [DiagnosticActivityEvent] = []
    @Published public private(set) var sessionConnectedAt: Date? = nil
    @Published public private(set) var lastSuccessfulCommunicationAt: Date? = nil
    @Published public private(set) var commandSuccessCount: Int = 0
    @Published public private(set) var commandFailureCount: Int = 0
    @Published public private(set) var lastDiagnosticError: String? = nil

    // MARK: - Remote Keyboard & Trackpad State
    public enum RemoteInputMode: String, CaseIterable, Identifiable, Sendable {
        case keyboard = "Keyboard"
        case trackpad = "Trackpad"
        public var id: String { rawValue }
    }

    @Published public var isKeyboardModePresented: Bool = false
    @Published public var activeRemoteInputMode: RemoteInputMode = .keyboard
    @Published public var trackpadSensitivity: Double = 1.6
    @Published public var isTrackpadDragging: Bool = false
    @Published public var keyboardRecentTextPreview: String = ""
    @Published public var keyboardStreamSnapshot = ReliableKeyboardQueue.PresentationSnapshot()
    @Published public var keyboardPendingCharacterCount: Int = 0
    @Published public var keyboardTransmissionStatus: String = "Ready to type"
    @Published public var keyboardIsTransmitting: Bool = false
    @Published public var keyboardTransmissionHasError: Bool = false
    @Published public var keyboardTransportState: KeyboardTransportState = .unavailable("Not connected")
    @Published public var activeKeyboardModifiers: Set<KeyboardPayload.Modifier> = []
    private var keyboardQueue = ReliableKeyboardQueue()
    private var isDispatchingKeyboardEvent: Bool = false
    private var keyboardRetryTask: Task<Void, Never>?
    private var keyboardSequenceNumber: UInt64 = 0
    private var keyboardSessionId: String = UUID().uuidString
    private var trackpadCoalescer = TrackpadMotionCoalescer()
    private var trackpadAccelerator = TrackpadPointerAccelerator()
    private var trackpadFlushTask: Task<Void, Never>?
    private var trackpadSequenceNumber: UInt64 = 0
    private var trackpadSessionId: String = UUID().uuidString
    private var isFlushingTrackpadMotion: Bool = false
    private var trackpadHeldButtons: Set<TrackpadPayload.MouseButton> = []
    public let trackpadLatencyMetrics = TrackpadPerfMetrics()

    // MARK: - Bluetooth LE First-Time Pairing State
    @Published public var discoveredBLEHosts: [DiscoveredBLEHost] = []
    @Published public var isScanningBLE: Bool = false
    @Published public var blePairingStage: PairingStage = .notStarted
    @Published public var blePairingError: String? = nil
    @Published public var bleDerivedSAS: String? = nil
    @Published public var selectedBLEHost: DiscoveredBLEHost? = nil
    private var bleSASApprovalContinuation: CheckedContinuation<Bool, Never>? = nil

    public enum CommandExecutionStage: Equatable, Sendable {
        case idle
        case sending(CommandType)
        case executing(CommandType)
        case completed(CommandType, String)
        case failed(CommandType, String)

        public var stageLabel: String {
            switch self {
            case .idle: return ""
            case .sending: return "Sending"
            case .executing: return "Executing"
            case .completed: return "Completed"
            case .failed: return "Failed"
            }
        }

        public var command: CommandType? {
            switch self {
            case .idle: return nil
            case .sending(let cmd), .executing(let cmd), .completed(let cmd, _), .failed(let cmd, _):
                return cmd
            }
        }
    }

    @Published public var commandStage: CommandExecutionStage = .idle

    private var clientIdentity: CryptoIdentity?
    private let trustStore: TrustStore
    private var activeTrustRecord: TrustRecord?
    private var cachedMasterPSK: SymmetricKey?
    private var cachedMasterPSKRecordId: UUID?
    private var repeatingControlTask: Task<Void, Never>?
    private var activeRepeatingCommand: CommandType?
    private var trackpadSessionSetupTask: Task<TransportType?, Never>?
    private var trackpadGeneratedMoves: Int = 0
    private var trackpadCoalescedDrains: Int = 0
    private var trackpadAcceptedByCB: Int = 0
    private var trackpadBackpressureSkips: Int = 0
    private var trackpadBackpressurePendingWake: Bool = false
    private let sequenceCounter = SequenceCounter()
    private var client: HandshakeClient?

    public init() {
        self.trustStore = TrustStore(storageAccount: "com.shrihaan.handshake.ios.truststore")
        self.connectionState = .disconnected
        self.securityStatus = .unconfigured
        if ProcessInfo.processInfo.arguments.contains("-openScanner") {
            self.isPairingSheetPresented = true
        }

        Task {
            await initializeIdentityAndTrust()
        }
    }

    private func initializeIdentityAndTrust() async {
        do {
            let identity = try CryptoIdentity.loadOrCreate(
                label: "com.shrihaan.handshake.ios.identity",
                displayName: UIDevice.current.name,
                deviceType: .iPhone,
                modelIdentifier: "iPhone16,1",
                systemVersion: UIDevice.current.systemVersion
            )
            self.clientIdentity = identity
            self.client = HandshakeClient(clientIdentity: identity, sequenceCounter: sequenceCounter)

            let records = await trustStore.allRecords()
            if let candidate = records.first(where: { $0.isActive }),
               let verifiedActive = await trustStore.getRecord(publicKeyHex: candidate.peer.publicKeyHex),
               verifiedActive.isActive {
                self.activeTrustRecord = verifiedActive
                self.pairedMac = verifiedActive.peer
                self.securityStatus = SecurityStatus(
                    trustLevel: .paired,
                    isHardwareBacked: identity.isHardwareBacked,
                    isTransportEncrypted: true,
                    isApplicationEncrypted: true,
                    isReplayGuarded: true,
                    zeroCloudEnforced: true,
                    lastAuditedDate: Date()
                )
                self.refreshTransportAvailability()
            } else {
                self.activeTrustRecord = nil
                self.pairedMac = nil
                self.cachedMasterPSK = nil
                self.cachedMasterPSKRecordId = nil
                self.securityStatus = SecurityStatus(
                    trustLevel: .unverified,
                    isHardwareBacked: identity.isHardwareBacked,
                    isTransportEncrypted: false,
                    isApplicationEncrypted: false,
                    isReplayGuarded: false,
                    zeroCloudEnforced: true,
                    lastAuditedDate: nil
                )
            }
        } catch {
            self.alertTitle = "Identity Error"
            self.alertMessage = "Failed to initialize cryptographic identity: \(error.localizedDescription)"
        }
    }

    // MARK: - Command Execution

    @available(*, deprecated, message: "Lock Screen is unsupported in V1; Sleep Mac is the primary control action.")
    public func handleLockMacTapped() {
        alertTitle = "Action Unavailable"
        alertMessage = "Lock Screen is unsupported in V1. Use Sleep Mac instead."
    }

    public func handleSleepMacTapped() {
        guard !isExecutingCommand else { return }
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            alertTitle = "No Paired Mac"
            alertMessage = "Please pair with your Mac before sending commands."
            return
        }

        isExecutingCommand = true
        commandStage = .sending(.sleep)
        connectionState = .discovering

        Task {
            defer {
                self.isExecutingCommand = false
                Task {
                    try? await Task.sleep(nanoseconds: 3_500_000_000)
                    await MainActor.run {
                        if !self.isExecutingCommand {
                            self.commandStage = .idle
                            self.connectionState = .disconnected
                        }
                    }
                }
            }

            do {
                let masterPSK = await self.trustStore.retrievePreSharedKey(forPeerId: trustRecord.id)
                guard let masterPSK else {
                    throw HandshakeClient.ClientError.connectionFailed("Pairing key is missing from this iPhone. Re-pair only if the Mac also no longer recognizes this device.")
                }
                let stateCallback: @Sendable (ConnectionState) -> Void = { [weak self] state in
                    Task { @MainActor in
                        self?.connectionState = state
                        switch state {
                        case .sendingCommand(let cmd):
                            self?.commandStage = .sending(cmd)
                        case .executingCommand(let cmd):
                            self?.commandStage = .executing(cmd)
                        case .commandCompleted(let cmd):
                            self?.commandStage = .completed(cmd, "Confirmed on Mac")
                        case .commandFailed(let reason):
                            self?.commandStage = .failed(.sleep, reason)
                        default:
                            break
                        }
                    }
                }

                // Execute command using Wi-Fi first, falling back automatically to Bluetooth LE
                let (ack, transport) = try await client.executeCommandWithFallback(
                    .sleep,
                    to: mac,
                    masterPSK: masterPSK,
                    wiFiTimeoutSeconds: 2.5,
                    bleTimeoutSeconds: 5.0,
                    onStateChange: stateCallback
                )

                switch ack.status {
                case .accepted:
                    self.activeTransport = transport
                    self.syncTransportOptionStates(
                        wifiAvailable: transport == .localWiFi || self.wifiTransportOptionState != .unavailable,
                        bleAvailable: transport == .bluetoothLE || self.bleTransportOptionState != .unavailable,
                        active: transport
                    )
                    self.recordCommandOutcome(command: "Sleep Mac", transport: transport, succeeded: true)
                    self.commandStage = .completed(.sleep, "Sleep request accepted (\(transport.rawValue))")
                    self.connectionState = .commandCompleted(.sleep)
                    self.alertTitle = "Sleep Request Accepted"
                    self.alertMessage = "\(mac.displayName) accepted the sleep request over \(transport.rawValue). The Mac may disconnect before physical sleep can be observed."
                case .received, .authenticated, .authorized, .sleepRequestIssued, .physicalSleepObserved, .executed:
                    self.commandStage = .failed(.sleep, "Unexpected sleep acknowledgement state")
                    self.connectionState = .commandFailed(reason: "Unexpected sleep acknowledgement state")
                    self.alertTitle = "Sleep Status Uncertain"
                    self.alertMessage = "The Mac returned an unexpected status; no physical-sleep claim was made."
                case .rejected(let reason):
                    self.recordCommandOutcome(command: "Sleep Mac", transport: transport, succeeded: false, errorMessage: reason)
                    self.commandStage = .failed(.sleep, "Rejected: \(reason)")
                    self.connectionState = .commandFailed(reason: "Mac rejected sleep: \(reason)")
                    self.alertTitle = "Command Rejected"
                    self.alertMessage = "Mac rejected sleep: \(reason)"
                case .failed(let reason):
                    self.recordCommandOutcome(command: "Sleep Mac", transport: transport, succeeded: false, errorMessage: reason)
                    self.commandStage = .failed(.sleep, reason)
                    self.connectionState = .commandFailed(reason: "Mac failed to sleep: \(reason)")
                    self.alertTitle = "Sleep Failed"
                    self.alertMessage = "Mac failed to sleep: \(reason)"
                }
            } catch let netErr as HandshakeClient.ClientError {
                let errReason: String
                switch netErr {
                case .macNotFound, .timeout:
                    errReason = "Discovery timed out. Ensure your Mac is nearby and Handshake is open."
                    self.connectionState = .macUnavailable(reason: errReason)
                    self.alertTitle = "Mac Unavailable"
                    self.alertMessage = "Could not discover \(mac.displayName) over local Wi-Fi or Bluetooth LE. Verify Handshake is running on your Mac."
                case .connectionFailed(let details):
                    errReason = "Connection failed: \(details)"
                    // A discovered peer can still reject or fail a fresh secure
                    // session (for example, if its locally stored pairing key is
                    // missing).  That is not evidence that the Mac is absent, so
                    // preserve the diagnostic state instead of showing the
                    // misleading "Mac Unavailable" banner.
                    self.connectionState = .commandFailed(reason: errReason)
                    self.alertTitle = "Connection Failed"
                    self.alertMessage = details
                case .invalidAcknowledgment:
                    errReason = "Security failure: Mac response failed signature verification."
                    self.connectionState = .commandFailed(reason: errReason)
                    self.alertTitle = "Security Failure"
                    self.alertMessage = "The response from \(mac.displayName) failed cryptographic verification."
                default:
                    errReason = netErr.localizedDescription
                    self.connectionState = .commandFailed(reason: errReason)
                    self.alertTitle = "Command Failed"
                    self.alertMessage = errReason
                }
                self.commandStage = .failed(.sleep, errReason)
            } catch {
                self.commandStage = .failed(.sleep, error.localizedDescription)
                self.connectionState = .commandFailed(reason: error.localizedDescription)
                self.alertTitle = "Command Failed"
                self.alertMessage = error.localizedDescription
            }
        }
    }

    // MARK: - Remote Keyboard Actions

    public func handleOpenKeyboardTapped() {
        guard pairedMac != nil, activeTrustRecord != nil else {
            alertTitle = "No Paired Mac"
            alertMessage = "Please pair with your Mac before opening the remote keyboard."
            return
        }
        keyboardSessionId = UUID().uuidString
        keyboardSequenceNumber = 0
        trackpadSessionId = UUID().uuidString
        trackpadSequenceNumber = 0
        trackpadCoalescer.reset()
        trackpadFlushTask?.cancel()
        trackpadFlushTask = nil
        trackpadHeldButtons.removeAll()
        isTrackpadDragging = false
        keyboardRetryTask?.cancel()
        keyboardRetryTask = nil
        keyboardQueue.resetAll()
        syncKeyboardPresentationState()
        keyboardTransmissionHasError = false
        keyboardTransmissionStatus = "Ready to type"
        if case .connected(let transport, _) = connectionState {
            keyboardTransportState = .connected(transport)
        } else {
            keyboardTransportState = .unavailable("Connecting on first keystroke")
        }
        print("[KeyboardDiag][iPhone] Opened Remote Keyboard session=\(keyboardSessionId.prefix(8)) target=\(pairedMac?.displayName ?? "-")")
        isKeyboardModePresented = true
    }

    public func handleKeyboardDismissTapped() {
        stopRepeatingSystemControl()
        trackpadSessionSetupTask?.cancel()
        trackpadSessionSetupTask = nil
        handleTrackpadCancelled()
        isKeyboardModePresented = false
        activeKeyboardModifiers.removeAll()
        keyboardRetryTask?.cancel()
        keyboardRetryTask = nil
        keyboardQueue.resetAll()
        syncKeyboardPresentationState()
        isDispatchingKeyboardEvent = false
        keyboardIsTransmitting = false
        keyboardTransmissionHasError = false
        keyboardTransmissionStatus = "Ready to type"
        dispatchReleaseAllKeysIfConnected(disconnectAfter: true)
        if let client {
            client.setBLEWriteReadyHandler(nil)
            Task {
                await client.disconnectPersistentWiFiSession()
            }
        }
    }

    // MARK: - Low-Latency Trackpad Controls

    /// Switches between Keyboard and Trackpad modes without disconnecting or reconnecting BLE.
    public func setRemoteInputMode(_ mode: RemoteInputMode) {
        print("[TrackpadDiag][iOS] mode_selected mode=\(mode.rawValue) prev=\(activeRemoteInputMode.rawValue) hasMac=\(pairedMac != nil) hasClient=\(client != nil) hasTrust=\(activeTrustRecord != nil)")
        guard activeRemoteInputMode != mode else { return }
        if activeRemoteInputMode == .trackpad {
            handleTrackpadCancelled()
        }
        activeRemoteInputMode = mode
        if mode == .trackpad {
            guard let mac = pairedMac,
                  let client = client,
                  let trustRecord = activeTrustRecord else {
                print("[TrackpadDiag][iOS] mode_aborted reason=missing_state mac=\(pairedMac != nil) client=\(client != nil) trust=\(activeTrustRecord != nil)")
                keyboardTransmissionHasError = true
                keyboardTransmissionStatus = "Trackpad unavailable: Mac not paired/ready"
                return
            }
            client.setBLEWriteReadyHandler { [weak self] in
                Task { @MainActor [weak self] in
                    self?.handleTrackpadBLEWriteReady()
                }
            }
            if client.hasActivePersistentBLESession(for: mac) {
                keyboardTransportState = .connected(.bluetoothLE)
                keyboardTransmissionHasError = false
                keyboardTransmissionStatus = "Trackpad (Bluetooth LE)"
                print("[TrackpadDiag][iOS] mode_switch=trackpad reused=bluetooth_le")
            } else {
                keyboardTransmissionHasError = false
                keyboardTransmissionStatus = "Connecting trackpad…"
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    _ = await self.ensureTrackpadTransportSession(for: mac, client: client, trustRecord: trustRecord)
                }
            }
        }
    }

    public func handleTrackpadMove(dx: Double, dy: Double) {
        guard dx.isFinite, dy.isFinite else { return }
        trackpadGeneratedMoves += 1
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let accelerated = trackpadAccelerator.accelerate(
            dx: dx,
            dy: dy,
            sensitivity: trackpadSensitivity,
            timestampNs: nowNs
        )
        trackpadCoalescer.accumulateMove(dx: accelerated.dx, dy: accelerated.dy, captureNs: nowNs)
        scheduleTrackpadFlushIfNeeded()
    }

    public func handleTrackpadScroll(sx: Double, sy: Double) {
        guard sx.isFinite, sy.isFinite else { return }
        trackpadGeneratedMoves += 1
        trackpadCoalescer.accumulateScroll(sx: sx, sy: sy)
        scheduleTrackpadFlushIfNeeded()
    }

    private func handleTrackpadBLEWriteReady() {
        guard isKeyboardModePresented, activeRemoteInputMode == .trackpad else { return }
        if trackpadBackpressurePendingWake || trackpadCoalescer.hasPendingMove || trackpadCoalescer.hasPendingScroll {
            trackpadBackpressurePendingWake = false
            scheduleTrackpadFlushIfNeeded()
        }
    }

    public func handleTrackpadTap(button: TrackpadPayload.MouseButton) {
        flushPendingMotionBeforeButtonEvent()
        dispatchReliableTrackpadEvent(action: .click, button: button)
    }

    public func handleTrackpadSystemGesture(_ action: TrackpadPayload.Action) {
        guard action.isSystemGesture else { return }
        flushPendingMotionBeforeButtonEvent()
        dispatchReliableTrackpadEvent(action: action, button: nil)
    }

    public func handleTrackpadButtonDown(_ button: TrackpadPayload.MouseButton) {
        flushPendingMotionBeforeButtonEvent()
        trackpadHeldButtons.insert(button)
        isTrackpadDragging = !trackpadHeldButtons.isEmpty
        dispatchReliableTrackpadEvent(action: .buttonDown, button: button)
    }

    public func handleTrackpadButtonUp(_ button: TrackpadPayload.MouseButton) {
        flushPendingMotionBeforeButtonEvent()
        trackpadHeldButtons.remove(button)
        isTrackpadDragging = !trackpadHeldButtons.isEmpty
        dispatchReliableTrackpadEvent(action: .buttonUp, button: button)
    }

    public func handleTrackpadCancelled() {
        trackpadFlushTask?.cancel()
        trackpadFlushTask = nil
        trackpadCoalescer.reset()
        trackpadAccelerator.reset()
        if !trackpadHeldButtons.isEmpty {
            trackpadHeldButtons.removeAll()
            isTrackpadDragging = false
            dispatchReliableTrackpadEvent(action: .releaseAllButtons, button: nil)
        }
    }

    private func flushPendingMotionBeforeButtonEvent() {
        guard let mac = pairedMac, let client = client,
              let move = trackpadCoalescer.drainMove() else { return }
        trackpadSequenceNumber &+= 1
        let payload = TrackpadPayload(
            action: .moveRelative,
            dx: move.dx,
            dy: move.dy,
            sequenceNumber: trackpadSequenceNumber,
            sessionId: trackpadSessionId,
            captureTimestampNs: move.captureNs
        )
        let params = payload.toParameters()
        let trustRecord = activeTrustRecord
        Task {
            client.setBLEWriteReadyHandler { [weak self] in
                Task { @MainActor [weak self] in
                    self?.handleTrackpadBLEWriteReady()
                }
            }
            if client.hasActivePersistentBLESession(for: mac) {
                _ = await client.sendUnacknowledgedTrackpadMotion(.trackpadMove, to: mac, parameters: params)
            } else if await client.hasActivePersistentWiFiSession(for: mac),
                      let trustRecord,
                      let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id) {
                _ = try? await client.sendTrackpadOverPersistentWiFi(.trackpadMove, to: mac, parameters: params, masterPSK: masterPSK)
            }
        }
    }

    private func scheduleTrackpadFlushIfNeeded() {
        guard !isFlushingTrackpadMotion, trackpadFlushTask == nil else { return }
        trackpadFlushTask = Task { @MainActor [weak self] in
            guard let self else { return }
            self.isFlushingTrackpadMotion = true
            defer {
                self.isFlushingTrackpadMotion = false
                self.trackpadFlushTask = nil
                if !self.trackpadBackpressurePendingWake,
                   (self.trackpadCoalescer.hasPendingMove || self.trackpadCoalescer.hasPendingScroll) {
                    self.scheduleTrackpadFlushIfNeeded()
                }
            }

            while !Task.isCancelled && self.isKeyboardModePresented && self.activeRemoteInputMode == .trackpad {
                guard let mac = self.pairedMac, let client = self.client, let trustRecord = self.activeTrustRecord else {
                    break
                }

                // Non-blocking latest-movement-wins: if BLE write buffer is full, keep
                // accumulating deltas in trackpadCoalescer and wake on peripheralIsReady.
                if client.hasActivePersistentBLESession(for: mac) && !client.isBLEFastPathWritable(for: mac) {
                    self.trackpadBackpressureSkips += 1
                    self.trackpadBackpressurePendingWake = true
                    break
                }

                let tickStartNs = DispatchTime.now().uptimeNanoseconds
                let move = self.trackpadCoalescer.drainMove()
                let scroll = self.trackpadCoalescer.drainScroll()
                if move == nil && scroll == nil {
                    break
                }
                self.trackpadCoalescedDrains += 1

                if let move {
                    let result = await self.transmitTrackpadMotion(
                        command: .trackpadMove,
                        payload: TrackpadPayload(
                            action: .moveRelative,
                            dx: move.dx,
                            dy: move.dy,
                            sequenceNumber: self.nextTrackpadSeq(),
                            sessionId: self.trackpadSessionId,
                            captureTimestampNs: move.captureNs
                        ),
                        mac: mac,
                        client: client,
                        trustRecord: trustRecord
                    )
                    if result == .backpressure {
                        self.trackpadCoalescer.accumulateMove(dx: move.dx, dy: move.dy, captureNs: move.captureNs)
                        self.trackpadBackpressureSkips += 1
                        self.trackpadBackpressurePendingWake = true
                        break
                    }
                }

                if let scroll {
                    let result = await self.transmitTrackpadMotion(
                        command: .trackpadScroll,
                        payload: TrackpadPayload(
                            action: .scroll,
                            scrollX: scroll.sx,
                            scrollY: scroll.sy,
                            sequenceNumber: self.nextTrackpadSeq(),
                            sessionId: self.trackpadSessionId,
                            captureTimestampNs: scroll.captureNs
                        ),
                        mac: mac,
                        client: client,
                        trustRecord: trustRecord
                    )
                    if result == .backpressure {
                        self.trackpadCoalescer.accumulateScroll(sx: scroll.sx, sy: scroll.sy, captureNs: scroll.captureNs)
                        self.trackpadBackpressureSkips += 1
                        self.trackpadBackpressurePendingWake = true
                        break
                    }
                }

                let elapsedNs = DispatchTime.now().uptimeNanoseconds &- tickStartNs
                let targetFrameNs: UInt64 = 4_000_000
                if elapsedNs < targetFrameNs {
                    let remainingNs = targetFrameNs &- elapsedNs
                    if remainingNs > 500_000 {
                        try? await Task.sleep(nanoseconds: remainingNs)
                    }
                }
            }
        }
    }

    private func nextTrackpadSeq() -> UInt64 {
        trackpadSequenceNumber &+= 1
        return trackpadSequenceNumber
    }

    @discardableResult
    private func transmitTrackpadMotion(
        command: CommandType,
        payload: TrackpadPayload,
        mac: DeviceIdentity,
        client: HandshakeClient,
        trustRecord: TrustRecord
    ) async -> HandshakeClient.TrackpadMotionSendResult {
        if client.hasActivePersistentBLESession(for: mac) {
            let frameType: TrackpadBinaryFrame.FrameType = (command == .trackpadScroll) ? .scroll : .moveRelative
            let deltaX = (command == .trackpadScroll) ? payload.scrollX : payload.dx
            let deltaY = (command == .trackpadScroll) ? payload.scrollY : payload.dy
            let result = await client.sendUnacknowledgedTrackpadBinary(
                frameType,
                dx: deltaX,
                dy: deltaY,
                trackpadSequence: UInt32(truncatingIfNeeded: payload.sequenceNumber),
                to: mac
            )
            if result == .sent {
                trackpadAcceptedByCB += 1
                let elapsedNs = DispatchTime.now().uptimeNanoseconds &- payload.captureTimestampNs
                trackpadLatencyMetrics.record(durationNs: elapsedNs)
                if trackpadAcceptedByCB % 120 == 0 {
                    let e2e = trackpadLatencyMetrics.summary()
                    let bleStats = client.bleTrackpadMetricsSummary()
                    print(String(format: "[TrackpadPerf][iOS] gen=%d drain=%d coalesced=%d cbAcc=%d bpSkip=%d e2e(p50=%.2f p95=%.2f p99=%.2f)ms seal(p50=%.2f p95=%.2f)ms cbWrite(p50=%.2f p95=%.2f)ms",
                                 trackpadGeneratedMoves, trackpadCoalescedDrains, trackpadCoalescer.coalescedSampleCount, trackpadAcceptedByCB, trackpadBackpressureSkips,
                                 e2e.p50Ms, e2e.p95Ms, e2e.p99Ms,
                                 bleStats.seal.p50Ms, bleStats.seal.p95Ms,
                                 bleStats.bleWrite.p50Ms, bleStats.bleWrite.p95Ms))
                }
                return .sent
            }
            if result == .backpressure {
                return .backpressure
            }
        }

        let params = payload.toParameters()

        if await client.hasActivePersistentWiFiSession(for: mac) {
            guard let masterPSK = await resolveActiveMasterPSK(forPeerId: trustRecord.id) else {
                keyboardTransmissionHasError = true
                keyboardTransmissionStatus = "Trackpad unavailable: missing pairing key"
                return .unavailable
            }
            do {
                _ = try await client.sendTrackpadOverPersistentWiFi(
                    command,
                    to: mac,
                    parameters: params,
                    masterPSK: masterPSK
                )
                connectionState = .connected(transport: .localWiFi, peer: mac)
                keyboardTransportState = .connected(.localWiFi)
                keyboardTransmissionHasError = false
                let elapsedNs = DispatchTime.now().uptimeNanoseconds &- payload.captureTimestampNs
                trackpadLatencyMetrics.record(durationNs: elapsedNs)
                return .sent
            } catch {
                print("[TrackpadDiag][iOS] motion stage=persistent_wifi_error cmd=\(command.rawValue) seq=\(payload.sequenceNumber) error=\(error.localizedDescription)")
                keyboardTransmissionHasError = true
                keyboardTransmissionStatus = "Trackpad error: \(error.localizedDescription)"
                return .unavailable
            }
        }

        // Neither persistent transport is established yet: establish BLE once (or persistent Wi-Fi fallback).
        guard let transport = await ensureTrackpadTransportSession(for: mac, client: client, trustRecord: trustRecord) else {
            return .unavailable
        }
        if transport == .bluetoothLE {
            let result = await client.sendUnacknowledgedTrackpadMotionWithResult(command, to: mac, parameters: params)
            if result == .sent {
                trackpadAcceptedByCB += 1
                let elapsedNs = DispatchTime.now().uptimeNanoseconds &- payload.captureTimestampNs
                trackpadLatencyMetrics.record(durationNs: elapsedNs)
            }
            return result
        } else if let masterPSK = await resolveActiveMasterPSK(forPeerId: trustRecord.id) {
            do {
                _ = try await client.sendTrackpadOverPersistentWiFi(
                    command,
                    to: mac,
                    parameters: params,
                    masterPSK: masterPSK
                )
                let elapsedNs = DispatchTime.now().uptimeNanoseconds &- payload.captureTimestampNs
                trackpadLatencyMetrics.record(durationNs: elapsedNs)
                return .sent
            } catch {
                keyboardTransmissionHasError = true
                keyboardTransmissionStatus = "Trackpad error: \(error.localizedDescription)"
                return .unavailable
            }
        }
        return .unavailable
    }

    private func ensureTrackpadTransportSession(
        for mac: DeviceIdentity,
        client: HandshakeClient,
        trustRecord: TrustRecord
    ) async -> TransportType? {
        if client.hasActivePersistentBLESession(for: mac) {
            print("[TrackpadDiag][iOS] session_reused transport=bluetooth_le")
            return .bluetoothLE
        }
        if await client.hasActivePersistentWiFiSession(for: mac) {
            print("[TrackpadDiag][iOS] session_reused transport=local_wifi")
            return .localWiFi
        }
        if let existingTask = trackpadSessionSetupTask {
            return await existingTask.value
        }

        let setupTask = Task<TransportType?, Never> { @MainActor [weak self] in
            guard let self, !Task.isCancelled else { return nil }
            print("[TrackpadDiag][iOS] session_requested target=\(mac.publicKeyHex.prefix(8))")
            guard let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id) else {
                print("[TrackpadDiag][iOS] session_aborted reason=missing_master_psk peerRecord=\(trustRecord.id.uuidString.prefix(8))")
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Trackpad unavailable: missing pairing key"
                return nil
            }
            guard !Task.isCancelled else { return nil }

            print("[TrackpadDiag][iOS] ble_attempt_started")
            if await client.ensurePersistentBLESession(for: mac, masterPSK: masterPSK) {
                guard !Task.isCancelled, self.isKeyboardModePresented, self.activeRemoteInputMode == .trackpad else {
                    return nil
                }
                self.trackpadCoalescer.reset()
                self.connectionState = .connected(transport: .bluetoothLE, peer: mac)
                self.keyboardTransportState = .connected(.bluetoothLE)
                self.keyboardTransmissionHasError = false
                self.keyboardTransmissionStatus = "Trackpad (Bluetooth LE)"
                print("[TrackpadDiag][iOS] session_ready transport=bluetooth_le")
                return .bluetoothLE
            }
            guard !Task.isCancelled else { return nil }

            print("[TrackpadDiag][iOS] wifi_fallback_started")
            do {
                try await client.ensurePersistentWiFiSession(for: mac, masterPSK: masterPSK)
                guard !Task.isCancelled,
                      self.isKeyboardModePresented,
                      self.activeRemoteInputMode == .trackpad,
                      await client.hasActivePersistentWiFiSession(for: mac) else {
                    await client.disconnectPersistentWiFiSession()
                    return nil
                }
                self.trackpadCoalescer.reset()
                self.connectionState = .connected(transport: .localWiFi, peer: mac)
                self.keyboardTransportState = .connected(.localWiFi)
                self.keyboardTransmissionHasError = false
                self.keyboardTransmissionStatus = "Trackpad (Local Wi-Fi)"
                print("[TrackpadDiag][iOS] session_ready transport=local_wifi")
                return .localWiFi
            } catch {
                guard !Task.isCancelled else {
                    print("[TrackpadDiag][iOS] session_cancelled")
                    return nil
                }
                self.keyboardTransportState = .unavailable("Trackpad unavailable")
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Trackpad unavailable: \(error.localizedDescription)"
                print("[TrackpadDiag][iOS] session_failed reason=\(error.localizedDescription)")
                return nil
            }
        }

        trackpadSessionSetupTask = setupTask
        let result = await setupTask.value
        trackpadSessionSetupTask = nil
        return result
    }

    private func dispatchReliableTrackpadEvent(action: TrackpadPayload.Action, button: TrackpadPayload.MouseButton?) {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else { return }
        let seq = nextTrackpadSeq()
        let payload = TrackpadPayload(
            action: action,
            button: button,
            sequenceNumber: seq,
            sessionId: trackpadSessionId
        )
        let params = payload.toParameters()
        Task { @MainActor in
            guard let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id) else {
                print("[TrackpadDiag][iOS] event stage=missing_psk action=\(action.rawValue) seq=\(seq)")
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Trackpad unavailable: missing pairing key"
                return
            }
            guard let transport = await self.ensureTrackpadTransportSession(for: mac, client: client, trustRecord: trustRecord) else {
                return
            }
            do {
                let ack: CommandAcknowledgment
                let usedTransport: TransportType
                if transport == .bluetoothLE {
                    let res = try await client.executeCommandWithFallback(
                        .trackpadEvent,
                        to: mac,
                        parameters: params,
                        masterPSK: masterPSK,
                        wiFiTimeoutSeconds: 1.2,
                        bleTimeoutSeconds: 4.0,
                        onStateChange: nil
                    )
                    ack = res.acknowledgment
                    usedTransport = res.transport
                } else {
                    ack = try await client.sendTrackpadOverPersistentWiFi(
                        .trackpadEvent,
                        to: mac,
                        parameters: params,
                        masterPSK: masterPSK
                    )
                    usedTransport = .localWiFi
                }
                print("[TrackpadDiag][iOS] event stage=sent action=\(action.rawValue) seq=\(seq) transport=\(usedTransport.rawValue) ack=\(ack.status)")
                self.connectionState = .connected(transport: usedTransport, peer: mac)
                self.keyboardTransportState = .connected(usedTransport)
                self.keyboardTransmissionHasError = false
                self.keyboardTransmissionStatus = "Trackpad (\(usedTransport.rawValue))"
            } catch {
                print("[TrackpadDiag][iOS] event stage=error action=\(action.rawValue) seq=\(seq) error=\(error.localizedDescription)")
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Trackpad error: \(error.localizedDescription)"
            }
        }
    }

    // MARK: - System Volume & Brightness Controls

    public func handleSystemControlTapped(_ command: CommandType) {
        guard command.isSystemMediaControl else { return }
        dispatchSystemControl(command)
    }

    public func startRepeatingSystemControl(_ command: CommandType) {
        guard command.isSystemMediaControl, command != .volumeMute else { return }
        if activeRepeatingCommand == command, repeatingControlTask != nil {
            return
        }
        stopRepeatingSystemControl()
        activeRepeatingCommand = command
        dispatchSystemControl(command)
        repeatingControlTask = Task { [weak self] in
            // Initial hold delay before auto-repeat (~320 ms), then 140 ms repeat interval
            try? await Task.sleep(nanoseconds: 320_000_000)
            while !Task.isCancelled {
                guard let self, self.isKeyboardModePresented, self.activeRepeatingCommand == command else { break }
                self.dispatchSystemControl(command)
                try? await Task.sleep(nanoseconds: 140_000_000)
            }
        }
    }

    public func stopRepeatingSystemControl() {
        repeatingControlTask?.cancel()
        repeatingControlTask = nil
        activeRepeatingCommand = nil
    }

    private func dispatchSystemControl(_ command: CommandType) {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            keyboardTransmissionHasError = true
            keyboardTransmissionStatus = "Disconnected: No paired Mac"
            return
        }

        Task {
            let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id)
            guard let masterPSK else {
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Pairing key missing on iPhone"
                return
            }

            do {
                let (ack, transport) = try await client.executeCommandWithFallback(
                    command,
                    to: mac,
                    masterPSK: masterPSK,
                    wiFiTimeoutSeconds: 1.2,
                    bleTimeoutSeconds: 5.0,
                    onStateChange: nil
                )
                self.connectionState = .connected(transport: transport, peer: mac)
                switch ack.status {
                case .executed, .accepted:
                    self.recordCommandOutcome(command: "Keyboard input", transport: transport, succeeded: true)
                    self.keyboardTransmissionHasError = false
                    self.keyboardTransmissionStatus = "\(command.displayName) (\(transport.rawValue))"
                case .rejected(let reason):
                    self.stopRepeatingSystemControl()
                    self.cachedMasterPSK = nil
                    self.cachedMasterPSKRecordId = nil
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Rejected: \(reason)"
                case .failed(let reason):
                    self.stopRepeatingSystemControl()
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "\(command.displayName) failed: \(reason)"
                default:
                    self.keyboardTransmissionHasError = false
                    self.keyboardTransmissionStatus = "\(command.displayName) (\(transport.rawValue))"
                }
            } catch {
                self.stopRepeatingSystemControl()
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = "Control failed: \(error.localizedDescription)"
            }
        }
    }

    public func clearKeyboardPreview() {
        keyboardQueue.clearConfirmedText()
        syncKeyboardPresentationState()
    }

    public func toggleKeyboardModifier(_ modifier: KeyboardPayload.Modifier) {
        if activeKeyboardModifiers.contains(modifier) {
            activeKeyboardModifiers.remove(modifier)
        } else {
            activeKeyboardModifiers.insert(modifier)
        }
    }

    private func syncKeyboardPresentationState() {
        let snapshot = keyboardQueue.presentationSnapshot()
        keyboardStreamSnapshot = snapshot
        keyboardRecentTextPreview = snapshot.deliveredText
        keyboardPendingCharacterCount = snapshot.pendingCharacterCount
        keyboardTransportState = snapshot.transportState
    }

    private func reconnectingStatusText() -> String {
        let count = keyboardQueue.pendingCharacterCount
        if count > 0 {
            return "Reconnecting — \(count) \(count == 1 ? "character" : "characters") queued"
        }
        return "Reconnecting transport..."
    }

    private func enqueueKeyboardPayload(_ payload: KeyboardPayload) {
        let accepted = keyboardQueue.enqueue(payload)
        syncKeyboardPresentationState()
        if !accepted {
            keyboardTransmissionHasError = true
            keyboardTransmissionStatus = "Queue full — wait for connection to catch up"
            return
        }
        if case .reconnecting = keyboardTransportState {
            keyboardTransmissionStatus = reconnectingStatusText()
        } else if case .temporarilyCongested = keyboardTransportState {
            keyboardTransmissionStatus = reconnectingStatusText()
        }
        // If a delayed retry is waiting, let that single worker resume or trigger immediately if idle
        if !isDispatchingKeyboardEvent && keyboardRetryTask == nil {
            processNextKeyboardEvent()
        }
    }

    private func resolveActiveMasterPSK(forPeerId peerId: UUID) async -> SymmetricKey? {
        if cachedMasterPSKRecordId == peerId, let cached = cachedMasterPSK {
            return cached
        }
        let fetched = await trustStore.retrievePreSharedKey(forPeerId: peerId)
        if let fetched {
            cachedMasterPSK = fetched
            cachedMasterPSKRecordId = peerId
        }
        return fetched
    }

    public func handleSpecialKeyTapped(_ specialKey: KeyboardPayload.SpecialKey) {
        let modifiers = orderedActiveModifiers()
        activeKeyboardModifiers.removeAll()

        keyboardSequenceNumber &+= 1
        let payload = KeyboardPayload(
            action: .specialKey,
            specialKey: specialKey,
            modifiers: modifiers,
            sequenceNumber: keyboardSequenceNumber,
            sessionId: keyboardSessionId
        )
        print("[KeyboardDiag][iPhone] Stage 2 queued specialKey=\(specialKey.rawValue) mods=\(modifiers.map(\.rawValue)) seq=\(keyboardSequenceNumber)")
        enqueueKeyboardPayload(payload)
    }

    public func handleReleaseAllKeysTapped() {
        stopRepeatingSystemControl()
        activeKeyboardModifiers.removeAll()
        keyboardRetryTask?.cancel()
        keyboardRetryTask = nil
        keyboardQueue.resetAll()
        keyboardPendingCharacterCount = 0
        dispatchReleaseAllKeysIfConnected()
        keyboardTransmissionHasError = false
        keyboardTransmissionStatus = "Released all keys"
    }

    private func dispatchReleaseAllKeysIfConnected(disconnectAfter: Bool = false) {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            if disconnectAfter {
                self.client?.disconnectBLE()
            }
            return
        }
        keyboardSequenceNumber &+= 1
        let payload = KeyboardPayload(
            action: .releaseAllKeys,
            sequenceNumber: keyboardSequenceNumber,
            sessionId: keyboardSessionId
        )
        Task {
            defer {
                if disconnectAfter {
                    client.disconnectBLE()
                }
            }
            guard let masterPSK = await self.trustStore.retrievePreSharedKey(forPeerId: trustRecord.id) else { return }
            _ = try? await client.executeCommandWithFallback(
                .keyboardInput,
                to: mac,
                parameters: payload.toParameters(),
                masterPSK: masterPSK,
                wiFiTimeoutSeconds: 1.5,
                bleTimeoutSeconds: 2.5,
                onStateChange: nil
            )
        }
    }

    private func orderedActiveModifiers() -> [KeyboardPayload.Modifier] {
        KeyboardPayload.Modifier.allCases.filter { activeKeyboardModifiers.contains($0) }
    }

    public func handleKeyboardInsert(text: String) {
        guard !text.isEmpty else { return }
        let modifiers = orderedActiveModifiers()
        activeKeyboardModifiers.removeAll()

        keyboardSequenceNumber &+= 1
        let payload = KeyboardPayload(
            action: .insert,
            text: text,
            modifiers: modifiers,
            sequenceNumber: keyboardSequenceNumber,
            sessionId: keyboardSessionId
        )
        print("[KeyboardDiag][iPhone] Stage 2 queued insert len=\(text.count) mods=\(modifiers.map(\.rawValue)) seq=\(keyboardSequenceNumber)")
        enqueueKeyboardPayload(payload)
    }

    public func handleKeyboardDelete() {
        let modifiers = orderedActiveModifiers()
        activeKeyboardModifiers.removeAll()

        keyboardSequenceNumber &+= 1
        let payload = KeyboardPayload(
            action: .delete,
            modifiers: modifiers,
            deleteCount: 1,
            sequenceNumber: keyboardSequenceNumber,
            sessionId: keyboardSessionId
        )
        print("[KeyboardDiag][iPhone] Stage 2 queued delete mods=\(modifiers.map(\.rawValue)) seq=\(keyboardSequenceNumber)")
        enqueueKeyboardPayload(payload)
    }

    private func processNextKeyboardEvent() {
        guard !isDispatchingKeyboardEvent else { return }
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            keyboardTransmissionHasError = true
            keyboardTransmissionStatus = "Disconnected: No paired Mac"
            activeKeyboardModifiers.removeAll()
            keyboardRetryTask?.cancel()
            keyboardRetryTask = nil
            keyboardQueue.resetAll()
            keyboardPendingCharacterCount = 0
            keyboardTransportState = keyboardQueue.transportState
            print("[KeyboardDiag][iPhone] Stage 3 aborted: pairedMac=\(pairedMac != nil) client=\(client != nil) trust=\(activeTrustRecord != nil)")
            return
        }

        guard let eventToSend = keyboardQueue.nextPayloadToSend() else {
            keyboardIsTransmitting = false
            syncKeyboardPresentationState()
            return
        }

        keyboardRetryTask?.cancel()
        keyboardRetryTask = nil
        isDispatchingKeyboardEvent = true
        keyboardIsTransmitting = true
        syncKeyboardPresentationState()
        let params = eventToSend.toParameters()
        print("[KeyboardDiag][iPhone] Stage 3-5 transmitting action=\(eventToSend.action.rawValue) seq=\(eventToSend.sequenceNumber) session=\(keyboardSessionId.prefix(8)) params=\(params.keys.sorted())")

        Task {
            var shouldScheduleDelayedRetry = false
            defer {
                self.isDispatchingKeyboardEvent = false
                self.keyboardPendingCharacterCount = self.keyboardQueue.pendingCharacterCount
                self.keyboardIsTransmitting = self.keyboardQueue.hasPendingWork
                if shouldScheduleDelayedRetry {
                    self.scheduleKeyboardRetry()
                } else if self.keyboardQueue.hasPendingWork && self.isKeyboardModePresented {
                    self.processNextKeyboardEvent()
                }
            }

            do {
                let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id)
                guard let masterPSK else {
                    self.keyboardQueue.markTerminalRejection("Pairing key missing on iPhone")
                    self.keyboardTransportState = self.keyboardQueue.transportState
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Pairing key missing on iPhone"
                    print("[KeyboardDiag][iPhone] Stage 5 error: missing PSK for trustRecord=\(trustRecord.id)")
                    return
                }

                let (ack, transport) = try await client.executeCommandWithFallback(
                    .keyboardInput,
                    to: mac,
                    parameters: params,
                    masterPSK: masterPSK,
                    wiFiTimeoutSeconds: 1.2,
                    bleTimeoutSeconds: 5.0,
                    onStateChange: { state in
                        Task { @MainActor in
                            self.connectionState = state
                            switch state {
                            case .connecting, .reconnecting:
                                self.keyboardTransportState = .reconnecting
                            case .connected(let t, _):
                                self.keyboardQueue.markAuthenticated(transport: t)
                                self.syncKeyboardPresentationState()
                                if self.keyboardQueue.hasPendingWork {
                                    self.keyboardTransmissionHasError = false
                                    self.keyboardTransmissionStatus = "Resuming queued input"
                                }
                            case .disconnected:
                                if self.keyboardQueue.hasPendingWork {
                                    self.keyboardTransportState = .reconnecting
                                }
                            default:
                                break
                            }
                        }
                    }
                )

                print("[KeyboardDiag][iPhone] Stage 6-7 ack status=\(ack.status) transport=\(transport.rawValue) seq=\(eventToSend.sequenceNumber)")
                self.connectionState = .connected(transport: transport, peer: mac)
                self.keyboardQueue.markInFlightAcknowledged(status: ack.status, transport: transport)
                self.syncKeyboardPresentationState()

                switch ack.status {
                case .executed, .accepted:
                    self.recordCommandOutcome(command: "Keyboard input", transport: transport, succeeded: true)
                    self.keyboardTransmissionHasError = false
                    let modPrefix = eventToSend.modifiers.isEmpty ? "" : "\(eventToSend.modifiers.map(\.symbol).joined())+"
                    let label: String
                    switch eventToSend.action {
                    case .insert:
                        let preview = eventToSend.text ?? ""
                        let safe = preview.count > 12 ? "\(preview.prefix(10))..." : preview
                        label = eventToSend.modifiers.isEmpty
                            ? "Typed '\(safe)' (\(transport.rawValue))"
                            : "Shortcut \(modPrefix)\(safe.uppercased()) (\(transport.rawValue))"
                    case .delete:
                        label = "\(modPrefix)Delete ⌫ (\(transport.rawValue))"
                    case .specialKey:
                        label = "\(modPrefix)\(eventToSend.specialKey?.rawValue ?? "key") (\(transport.rawValue))"
                    case .keyDown:
                        label = "Down \(eventToSend.specialKey?.rawValue ?? "key") (\(transport.rawValue))"
                    case .keyUp:
                        label = "Up \(eventToSend.specialKey?.rawValue ?? "key") (\(transport.rawValue))"
                    case .releaseAllKeys:
                        label = "Released all keys (\(transport.rawValue))"
                    }
                    self.keyboardTransmissionStatus = label
                case .rejected(let reason):
                    self.cachedMasterPSK = nil
                    self.cachedMasterPSKRecordId = nil
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Rejected by Mac: \(reason)"
                case .failed(let reason):
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Failed: \(reason)"
                default:
                    self.keyboardTransmissionHasError = false
                    self.keyboardTransmissionStatus = "Sent (\(transport.rawValue))"
                }
            } catch let clientErr as HandshakeClient.ClientError {
                switch clientErr {
                case .commandRejected, .invalidAcknowledgment:
                    self.cachedMasterPSK = nil
                    self.cachedMasterPSKRecordId = nil
                    self.activeKeyboardModifiers.removeAll()
                    self.keyboardQueue.markTerminalRejection(clientErr.localizedDescription)
                    self.syncKeyboardPresentationState()
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Rejected: \(clientErr.localizedDescription)"
                case .executionFailed(let reason):
                    self.keyboardQueue.markInFlightAcknowledged(status: .failed(reason), transport: .bluetoothLE)
                    self.syncKeyboardPresentationState()
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = "Failed: \(reason)"
                case .macNotFound, .timeout, .connectionFailed:
                    // Transient link/congestion error: preserve inFlightPayload & queue for ordered recovery
                    self.keyboardQueue.markInFlightTransientFailure()
                    self.syncKeyboardPresentationState()
                    self.keyboardTransmissionHasError = true
                    self.keyboardTransmissionStatus = self.reconnectingStatusText()
                    shouldScheduleDelayedRetry = true
                }
                print("[KeyboardDiag][iPhone] Stage 5-6 transient/client error: \(clientErr.localizedDescription)")
            } catch {
                self.keyboardQueue.markInFlightTransientFailure()
                self.syncKeyboardPresentationState()
                self.keyboardTransmissionHasError = true
                self.keyboardTransmissionStatus = self.reconnectingStatusText()
                shouldScheduleDelayedRetry = true
                print("[KeyboardDiag][iPhone] Stage 5-6 FAILED: \(error.localizedDescription)")
            }
        }
    }

    private func scheduleKeyboardRetry() {
        guard isKeyboardModePresented, keyboardQueue.hasPendingWork, keyboardRetryTask == nil else { return }
        let delayNs = keyboardQueue.retryDelayNanoseconds()
        keyboardRetryTask = Task { @MainActor [weak self] in
            if delayNs > 0 {
                try? await Task.sleep(nanoseconds: delayNs)
            }
            guard let self, !Task.isCancelled else { return }
            self.keyboardRetryTask = nil
            if self.isKeyboardModePresented && self.keyboardQueue.hasPendingWork {
                self.processNextKeyboardEvent()
            }
        }
    }

    public func handlePairNewDeviceTapped() {
        self.isPairingSheetPresented = true
    }

    public func handlePairViaBluetoothTapped() {
        // Initial pairing is always QR initiated. BLE is chosen automatically as
        // the transport after the scanned invitation's direct TCP path fails.
        self.isPairingSheetPresented = true
    }

    public func handleConnectionDiagnosticsTapped() {
        self.isConnectionDiagnosticsPresented = true
    }

    public func startBLEDiscovery() {
        guard let client = self.client else { return }
        self.discoveredBLEHosts = []
        self.isScanningBLE = true
        self.blePairingStage = .notStarted
        self.blePairingError = nil
        self.bleDerivedSAS = nil

        Task {
            do {
                try await client.scanForNearbyBLEHosts(timeoutSeconds: 8.0) { [weak self] host in
                    Task { @MainActor in
                        guard let self = self else { return }
                        if !self.discoveredBLEHosts.contains(where: { $0.id == host.id }) {
                            self.discoveredBLEHosts.append(host)
                        }
                    }
                }
            } catch {
                await MainActor.run {
                    self.blePairingError = error.localizedDescription
                }
            }
            await MainActor.run {
                self.isScanningBLE = false
            }
        }
    }

    public func pairWithSelectedBLEHost(_ host: DiscoveredBLEHost) {
        self.selectedBLEHost = host
        self.blePairingError = "Scan the Mac's QR invitation first. Bluetooth is selected automatically if its TCP endpoint cannot be reached."
    }

    public func approveBLEPairing() {
        bleSASApprovalContinuation?.resume(returning: true)
        bleSASApprovalContinuation = nil
    }

    public func rejectBLEPairing() {
        bleSASApprovalContinuation?.resume(returning: false)
        bleSASApprovalContinuation = nil
        self.blePairingStage = .pairingFailed(reason: "Pairing was rejected on this device.")
    }

    public func dismissBLEPairing() {
        bleSASApprovalContinuation?.resume(returning: false)
        bleSASApprovalContinuation = nil
        self.isBLEPairingSheetPresented = false
        self.blePairingStage = .notStarted
        self.bleDerivedSAS = nil
        self.selectedBLEHost = nil
    }

    public func executePairing(
        invitation: PairingInvitation,
        onStageChange: (@Sendable (PairingStage) -> Void)? = nil,
        onSASDerived: @escaping @Sendable (String) async -> Bool
    ) async throws -> TrustRecord {
        guard let client = self.client, let identity = self.clientIdentity else {
            throw HandshakeClient.ClientError.connectionFailed("Cryptographic client uninitialized")
        }
        do {
            return try await client.pair(
                with: invitation,
                trustStore: self.trustStore,
                onStageChange: onStageChange,
                onSASDerived: onSASDerived
            )
        } catch {
            // The QR invitation remains authoritative; BLE only replaces an
            // unreachable TCP carrier for the same signed pairing transcript.
            let bleClient = BLECentralClient(clientIdentity: identity, sequenceCounter: sequenceCounter)
            defer { bleClient.disconnect() }
            let peripheral = try await bleClient.discoverAndConnect(timeoutSeconds: 6.0)
            return try await bleClient.pairOverBLE(
                peripheral: peripheral,
                invitation: invitation,
                trustStore: trustStore,
                timeoutSeconds: 12.0,
                onStageChange: onStageChange,
                onSASDerived: onSASDerived
            )
        }
    }

    // MARK: - Activity & Diagnostics Helpers

    public func bleTransportMetricsSnapshot() -> BLETransportMetricsSnapshot? {
        client?.bleTransportMetricsSnapshot()
    }

    private func recordDiagnosticEvent(category: DiagnosticActivityEvent.Category, summary: String) {
        let entry = DiagnosticActivityEvent(category: category, summary: summary)
        diagnosticTimeline.insert(entry, at: 0)
        if diagnosticTimeline.count > 50 {
            diagnosticTimeline.removeLast(diagnosticTimeline.count - 50)
        }
    }

    private func recordCommandOutcome(
        command: String,
        transport: TransportType?,
        succeeded: Bool,
        errorMessage: String? = nil
    ) {
        if succeeded {
            commandSuccessCount += 1
            lastSuccessfulCommunicationAt = Date()
            if sessionConnectedAt == nil {
                sessionConnectedAt = Date()
            }
            recordDiagnosticEvent(
                category: .command,
                summary: "\(command) delivered via \(transportLabel(transport))"
            )
        } else {
            commandFailureCount += 1
            let reason = errorMessage ?? "Command failed"
            lastDiagnosticError = reason
            recordDiagnosticEvent(
                category: .error,
                summary: "\(command) failed: \(reason)"
            )
        }
    }

    // MARK: - Transport Selection & Availability

    private func syncTransportOptionStates(wifiAvailable: Bool, bleAvailable: Bool, active: TransportType?) {
        activeTransport = active
        switch active {
        case .localWiFi:
            wifiTransportOptionState = .active
            bleTransportOptionState = bleAvailable ? .available : .unavailable
        case .bluetoothLE:
            wifiTransportOptionState = wifiAvailable ? .available : .unavailable
            bleTransportOptionState = .active
        case .hybrid, nil:
            wifiTransportOptionState = wifiAvailable ? .available : .unavailable
            bleTransportOptionState = bleAvailable ? .available : .unavailable
        }
    }

    private func transportLabel(_ transport: TransportType?) -> String {
        switch transport {
        case .localWiFi: return "Wi-Fi"
        case .bluetoothLE: return "Bluetooth"
        case .hybrid: return "Hybrid"
        case nil: return "existing connection"
        }
    }

    public func refreshTransportAvailability() {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            syncTransportOptionStates(wifiAvailable: false, bleAvailable: false, active: nil)
            return
        }
        guard !isSwitchingTransport else { return }
        transportProbeTask?.cancel()
        transportProbeTask = Task { @MainActor [weak self] in
            guard let self, !Task.isCancelled else { return }
            let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id)

            // 1. Probe Wi-Fi (Primary)
            var wifiReady = await client.hasActivePersistentWiFiSession(for: mac)
            if !wifiReady {
                do {
                    _ = try await client.discoverMac(serviceType: "_handshake._tcp", targetPeer: mac, timeoutSeconds: 1.8)
                    wifiReady = true
                } catch {
                    wifiReady = false
                }
            }
            guard !Task.isCancelled else { return }

            // 2. Check Bluetooth LE (Secondary)
            var bleReady = client.hasActivePersistentBLESession(for: mac)
            if !bleReady, !wifiReady, let masterPSK {
                bleReady = await client.ensurePersistentBLESession(for: mac, masterPSK: masterPSK, timeoutSeconds: 3.5)
            }
            guard !Task.isCancelled else { return }

            let resolvedActive: TransportType?
            switch self.transportPreference {
            case .automatic:
                // Mandatory priority: Wi-Fi primary, Bluetooth secondary
                if wifiReady {
                    resolvedActive = .localWiFi
                } else if bleReady {
                    resolvedActive = .bluetoothLE
                } else {
                    resolvedActive = nil
                }
            case .localWiFi:
                resolvedActive = wifiReady ? .localWiFi : nil
            case .bluetoothLE:
                // Respect manual Bluetooth selection even if Wi-Fi returns
                resolvedActive = bleReady ? .bluetoothLE : nil
            }

            self.syncTransportOptionStates(wifiAvailable: wifiReady, bleAvailable: bleReady, active: resolvedActive)
            if let resolvedActive {
                if self.sessionConnectedAt == nil {
                    self.sessionConnectedAt = Date()
                }
                self.connectionState = .connected(transport: resolvedActive, peer: mac)
                self.recordDiagnosticEvent(
                    category: .connection,
                    summary: "Transport ready: \(self.transportLabel(resolvedActive)) (Wi-Fi \(wifiReady ? "up" : "down"), BLE \(bleReady ? "up" : "down"))"
                )
            } else {
                self.sessionConnectedAt = nil
                if self.connectionState != .disconnected {
                    self.connectionState = .disconnected
                }
                self.recordDiagnosticEvent(category: .connection, summary: "No active transport available")
            }
        }
    }

    public func selectTransport(_ target: TransportType) {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else {
            transportSwitchError = "Pair a Mac before selecting a transport."
            return
        }
        guard !isSwitchingTransport, !isExecutingCommand else { return }
        let targetPref: TransportPreference = (target == .localWiFi) ? .localWiFi : .bluetoothLE
        if activeTransport == target && transportPreference == targetPref {
            return
        }

        let previousTransport = activeTransport
        let previousState = connectionState
        let previousPref = client.currentTransportPreference()
        let previousWifiOpt = wifiTransportOptionState
        let previousBleOpt = bleTransportOptionState

        isSwitchingTransport = true
        transportSwitchError = nil
        if target == .localWiFi {
            wifiTransportOptionState = .switching
        } else {
            bleTransportOptionState = .switching
        }

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isSwitchingTransport = false
            }

            guard let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id) else {
                self.wifiTransportOptionState = previousWifiOpt
                self.bleTransportOptionState = previousBleOpt
                self.transportSwitchError = "Pairing key missing on iPhone."
                return
            }

            // Establish & authenticate target transport BEFORE making it active; never disconnect existing working transport first.
            if target == .localWiFi {
                do {
                    try await client.ensurePersistentWiFiSession(for: mac, masterPSK: masterPSK, timeoutSeconds: 2.5)
                    self.transportPreference = .localWiFi
                    client.setTransportPreference(.localWiFi)
                    let bleAvailable = client.hasActivePersistentBLESession(for: mac) || previousBleOpt == .active || previousBleOpt == .available
                    self.syncTransportOptionStates(wifiAvailable: true, bleAvailable: bleAvailable, active: .localWiFi)
                    self.connectionState = .connected(transport: .localWiFi, peer: mac)
                    self.keyboardTransportState = .connected(.localWiFi)
                    if self.sessionConnectedAt == nil { self.sessionConnectedAt = Date() }
                    self.lastSuccessfulCommunicationAt = Date()
                    self.recordDiagnosticEvent(category: .transportSwitch, summary: "Switched to Wi-Fi (authenticated)")
                } catch {
                    // Retain existing working connection on failure
                    self.transportPreference = previousPref
                    client.setTransportPreference(previousPref)
                    self.connectionState = previousState
                    let retainedLabel = self.transportLabel(previousTransport)
                    self.syncTransportOptionStates(
                        wifiAvailable: false,
                        bleAvailable: previousTransport == .bluetoothLE || previousBleOpt == .available || previousBleOpt == .active,
                        active: previousTransport
                    )
                    let msg = "Could not switch to Wi-Fi (\(error.localizedDescription)). Retained \(retainedLabel)."
                    self.transportSwitchError = msg
                    self.lastDiagnosticError = msg
                    self.recordDiagnosticEvent(category: .error, summary: msg)
                }
            } else {
                let authenticated = await client.ensurePersistentBLESession(for: mac, masterPSK: masterPSK, timeoutSeconds: 4.0)
                if authenticated {
                    self.transportPreference = .bluetoothLE
                    client.setTransportPreference(.bluetoothLE)
                    let wifiAvailable = (await client.hasActivePersistentWiFiSession(for: mac)) || previousWifiOpt == .active || previousWifiOpt == .available
                    self.syncTransportOptionStates(wifiAvailable: wifiAvailable, bleAvailable: true, active: .bluetoothLE)
                    self.connectionState = .connected(transport: .bluetoothLE, peer: mac)
                    self.keyboardTransportState = .connected(.bluetoothLE)
                    if self.sessionConnectedAt == nil { self.sessionConnectedAt = Date() }
                    self.lastSuccessfulCommunicationAt = Date()
                    self.recordDiagnosticEvent(category: .transportSwitch, summary: "Switched to Bluetooth (authenticated)")
                } else {
                    self.transportPreference = previousPref
                    client.setTransportPreference(previousPref)
                    self.connectionState = previousState
                    let retainedLabel = self.transportLabel(previousTransport)
                    self.syncTransportOptionStates(
                        wifiAvailable: previousTransport == .localWiFi || previousWifiOpt == .available || previousWifiOpt == .active,
                        bleAvailable: false,
                        active: previousTransport
                    )
                    let msg = "Could not switch to Bluetooth LE. Retained \(retainedLabel)."
                    self.transportSwitchError = msg
                    self.lastDiagnosticError = msg
                    self.recordDiagnosticEvent(category: .error, summary: msg)
                }
            }
        }
    }

    public func resetTransportPreferenceToAutomatic() {
        transportPreference = .automatic
        transportSwitchError = nil
        client?.setTransportPreference(.automatic)
        refreshTransportAvailability()
    }

    // MARK: - Disconnect & Reconnect Lifecycle

    public func handleDisconnectTapped() {
        guard !isExecutingCommand else { return }
        guard connectionState != .disconnected && connectionState != .disconnecting else { return }

        stopRepeatingSystemControl()
        transportProbeTask?.cancel()
        transportProbeTask = nil
        transportPreference = .automatic
        transportSwitchError = nil
        client?.setTransportPreference(.automatic)
        connectionState = .disconnecting
        client?.disconnectBLE()
        if let client {
            Task {
                await client.disconnectPersistentWiFiSession()
            }
        }

        Task {
            // Simulated brief grace to flush any pending network buffers and release ephemeral session keys
            try? await Task.sleep(nanoseconds: 250_000_000)
            await MainActor.run {
                self.sessionConnectedAt = nil
                self.syncTransportOptionStates(wifiAvailable: false, bleAvailable: false, active: nil)
                self.connectionState = .disconnected
                self.recordDiagnosticEvent(category: .connection, summary: "Session disconnected by user")
                self.alertTitle = "Disconnected"
                self.alertMessage = "Session terminated. Pairing records remain preserved for quick reconnection."
            }
        }
    }

    public func handleReconnectTapped() {
        guard let mac = pairedMac, let client = client, let trustRecord = activeTrustRecord else { return }
        guard !isExecutingCommand else { return }

        stopRepeatingSystemControl()
        transportSwitchError = nil
        connectionState = .reconnecting

        Task {
            let masterPSK = await self.resolveActiveMasterPSK(forPeerId: trustRecord.id)
            // Respect manual preference if still in session; otherwise Wi-Fi primary then BLE secondary
            if self.transportPreference != .bluetoothLE {
                do {
                    if let masterPSK {
                        try await client.ensurePersistentWiFiSession(for: mac, masterPSK: masterPSK, timeoutSeconds: 2.5)
                    } else {
                        _ = try await client.discoverMac(serviceType: "_handshake._tcp", targetPeer: mac, timeoutSeconds: 2.5)
                    }
                    let bleAvailable = client.hasActivePersistentBLESession(for: mac)
                    await MainActor.run {
                        self.syncTransportOptionStates(wifiAvailable: true, bleAvailable: bleAvailable, active: .localWiFi)
                        self.connectionState = .connected(transport: .localWiFi, peer: mac)
                    }
                    return
                } catch {
                    if self.transportPreference == .localWiFi {
                        await MainActor.run {
                            self.syncTransportOptionStates(wifiAvailable: false, bleAvailable: false, active: nil)
                            self.connectionState = .connectionFailed(reason: "Mac companion not found on local Wi-Fi.")
                        }
                        return
                    }
                }
            }

            // Secondary / Manual Bluetooth LE
            await MainActor.run {
                self.connectionState = .connecting(transport: .bluetoothLE)
            }
            if let masterPSK, await client.ensurePersistentBLESession(for: mac, masterPSK: masterPSK, timeoutSeconds: 4.0) {
                await MainActor.run {
                    self.syncTransportOptionStates(wifiAvailable: false, bleAvailable: true, active: .bluetoothLE)
                    self.connectionState = .connected(transport: .bluetoothLE, peer: mac)
                }
            } else {
                await MainActor.run {
                    self.syncTransportOptionStates(wifiAvailable: false, bleAvailable: false, active: nil)
                    self.connectionState = .connectionFailed(reason: "Mac companion not found on local Wi-Fi or Bluetooth LE.")
                }
            }
        }
    }

    public func handleForgetDeviceTapped() {
        self.isForgetConfirmationPresented = true
    }

    public func confirmForgetDevice() {
        guard let record = activeTrustRecord else { return }
        Task {
            try? await trustStore.revoke(id: record.id)
            await MainActor.run {
                self.activeTrustRecord = nil
                self.pairedMac = nil
                self.cachedMasterPSK = nil
                self.cachedMasterPSKRecordId = nil
                self.connectionState = .disconnected
                self.securityStatus = SecurityStatus(
                    trustLevel: .unverified,
                    isHardwareBacked: self.clientIdentity?.isHardwareBacked ?? false,
                    isTransportEncrypted: false,
                    isApplicationEncrypted: false,
                    isReplayGuarded: false,
                    zeroCloudEnforced: true,
                    lastAuditedDate: nil
                )
                self.alertTitle = "Device Forgotten"
                self.alertMessage = "Device trust revoked. You will need to scan a new pairing QR code to reconnect."
            }
        }
    }

    public func handlePairingCompleted(record: TrustRecord) {
        self.activeTrustRecord = record
        self.pairedMac = record.peer
        self.cachedMasterPSK = nil
        self.cachedMasterPSKRecordId = nil
        self.securityStatus = SecurityStatus(
            trustLevel: .paired,
            isHardwareBacked: clientIdentity?.isHardwareBacked ?? false,
            isTransportEncrypted: true,
            isApplicationEncrypted: true,
            isReplayGuarded: true,
            zeroCloudEnforced: true,
            lastAuditedDate: Date()
        )
        self.connectionState = .connected(transport: .localWiFi, peer: record.peer)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            self.isPairingSheetPresented = false
        }
        self.alertTitle = "Pairing Successful"
        self.alertMessage = "\(record.peer.displayName) has been cryptographically paired and pinned."
    }

    public func handleSecurityAuditTapped() {
        self.isSecurityAuditPresented = true
    }

    public func dismissNotice() {
        self.alertMessage = nil
    }
}
