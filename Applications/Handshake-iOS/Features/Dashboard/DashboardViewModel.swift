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

    // MARK: - Remote Keyboard State
    @Published public var isKeyboardModePresented: Bool = false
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
                    self.commandStage = .failed(.sleep, "Rejected: \(reason)")
                    self.connectionState = .commandFailed(reason: "Mac rejected sleep: \(reason)")
                    self.alertTitle = "Command Rejected"
                    self.alertMessage = "Mac rejected sleep: \(reason)"
                case .failed(let reason):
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

    // MARK: - Disconnect & Reconnect Lifecycle

    public func handleDisconnectTapped() {
        guard !isExecutingCommand else { return }
        guard connectionState != .disconnected && connectionState != .disconnecting else { return }

        stopRepeatingSystemControl()
        connectionState = .disconnecting
        client?.disconnectBLE()

        Task {
            // Simulated brief grace to flush any pending network buffers and release ephemeral session keys
            try? await Task.sleep(nanoseconds: 250_000_000)
            await MainActor.run {
                self.connectionState = .disconnected
                self.alertTitle = "Disconnected"
                self.alertMessage = "Session terminated. Pairing records remain preserved for quick reconnection."
            }
        }
    }

    public func handleReconnectTapped() {
        guard let mac = pairedMac, let client = client, let identity = clientIdentity else { return }
        guard !isExecutingCommand else { return }

        stopRepeatingSystemControl()
        connectionState = .reconnecting
        client.disconnectBLE()

        Task {
            // 1. Probe local Wi-Fi first
            do {
                _ = try await client.discoverMac(
                    serviceType: "_handshake._tcp",
                    targetPeer: mac,
                    timeoutSeconds: 2.5
                )
                await MainActor.run {
                    self.connectionState = .connected(transport: .localWiFi, peer: mac)
                }
                return
            } catch {
                // Wi-Fi unreachable, attempt BLE discovery
            }

            // 2. Probe Bluetooth LE
            await MainActor.run {
                self.connectionState = .connecting(transport: .bluetoothLE)
            }

            let bleClient = BLECentralClient(clientIdentity: identity, sequenceCounter: sequenceCounter)
            defer {
                bleClient.disconnect()
            }

            do {
                _ = try await bleClient.discoverAndConnect(
                    targetPeerPublicKeyHex: mac.publicKeyHex,
                    timeoutSeconds: 4.0
                )
                await MainActor.run {
                    self.connectionState = .connected(transport: .bluetoothLE, peer: mac)
                }
            } catch {
                await MainActor.run {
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
