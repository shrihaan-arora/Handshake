import Foundation
import SwiftUI
import AppKit
import HandshakeCore

@MainActor
public final class MacDashboardViewModel: ObservableObject {

    // MARK: - Published Dashboard State

    @Published public var isAvailableForControl: Bool = true
    @Published public var connectionState: ConnectionState = .disconnected
    @Published public var trustedDevices: [TrustRecord] = []
    @Published public var isPairingSheetPresented: Bool = false
    @Published public var activeInvitation: PairingInvitation?
    @Published public var securityStatus: SecurityStatus = .unconfigured
    @Published public var recentAuditEvents: [String] = []

    @Published public var pairingState: MacPairingState = .idle
    @Published public var commandLogs: [CommandLogRecord] = []
    @Published public var isAuditHistorySheetPresented: Bool = false

    // MARK: - Keyboard Permission State

    @Published public var isAccessibilityTrusted: Bool =
        MacKeyboardInjector.isAccessibilityTrusted()

    @Published public var isEventPostingAllowed: Bool =
        CGPreflightPostEventAccess()

    public var areKeyboardPermissionsGranted: Bool {
        isAccessibilityTrusted && isEventPostingAllowed
    }

    // MARK: - Pairing State

    public enum MacPairingState: Equatable {
        case idle
        case advertising(invitation: PairingInvitation)
        case awaitingApproval(client: DeviceIdentity, sasCode: String)
        case completed(client: DeviceIdentity)
        case failed(reason: String)

        public static func == (
            lhs: MacPairingState,
            rhs: MacPairingState
        ) -> Bool {
            switch (lhs, rhs) {
            case (.idle, .idle):
                return true

            case (.advertising(let a), .advertising(let b)):
                return a.id == b.id

            case (.awaitingApproval(let a, let s1),
                  .awaitingApproval(let b, let s2)):
                return a.id == b.id && s1 == s2

            case (.completed(let a), .completed(let b)):
                return a.id == b.id

            case (.failed(let a), .failed(let b)):
                return a == b

            default:
                return false
            }
        }
    }

    // MARK: - Private Properties

    private var pairingDecisionContinuation:
        CheckedContinuation<Bool, Never>? = nil

    private var hostIdentity: CryptoIdentity?

    private let trustStore: TrustStore

    private var server: HandshakeServer?
    private var bleHost: BLEPeripheralHost?

    private var activeHostPairingSession: HostPairingSession? = nil

    private let sleepEngine = MacSleepEngine()
    private let keyboardInjector = MacKeyboardInjector()
    private let systemControlEngine = MacSystemControlEngine()
    private let trackpadInjector = MacTrackpadInjector()

    private let dbManager: DatabaseManager?
    private let commandLogRepository: CommandLogRepository?
    private let pairingEventRepository: PairingEventRepository?
    private let deviceSessionRepository: DeviceSessionRepository?

    private var activationObserver: NSObjectProtocol?
    private var lastCommandLogRefreshTime: Date = .distantPast

    // MARK: - Initialization

    public init() {

        self.trustStore = TrustStore(
            storageAccount: "com.shrihaan.handshake.mac.truststore"
        )

        self.connectionState = .disconnected
        self.securityStatus = .unconfigured

        self.recentAuditEvents = [
            "Handshake V1 Companion Initialized",
            "Zero cloud infrastructure: local peer-to-peer transport only"
        ]

        do {
            let db = try DatabaseManager()

            self.dbManager = db
            self.commandLogRepository = CommandLogRepository(dbManager: db)
            self.pairingEventRepository = PairingEventRepository(dbManager: db)
            self.deviceSessionRepository = DeviceSessionRepository(dbManager: db)

        } catch {

            print("Failed to initialize database manager: \(error)")

            self.dbManager = nil
            self.commandLogRepository = nil
            self.pairingEventRepository = nil
            self.deviceSessionRepository = nil
        }

        refreshAccessibilityStatus()
        refreshCommandLogs()

        activationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in

            Task { @MainActor in
                self?.refreshAccessibilityStatus()
            }
        }

        Task {
            await initializeIdentityAndTrust()
        }
    }

    deinit {
        if let observer = activationObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    // MARK: - Identity & Trust Initialization

    private func initializeIdentityAndTrust() async {

        do {

            let identity = try CryptoIdentity.loadOrCreate(
                label: "com.shrihaan.handshake.mac.identity",
                displayName: Host.current().localizedName ?? "MacBook",
                deviceType: .mac,
                modelIdentifier: "Mac15,3",
                systemVersion: ProcessInfo.processInfo.operatingSystemVersionString
            )

            self.hostIdentity = identity

            let records = await trustStore.allRecords()

            self.trustedDevices = records

            self.securityStatus = records.isEmpty
                ? SecurityStatus(
                    trustLevel: .unverified,
                    isHardwareBacked: identity.isHardwareBacked,
                    isTransportEncrypted: false,
                    isApplicationEncrypted: false,
                    isReplayGuarded: false,
                    zeroCloudEnforced: true,
                    lastAuditedDate: nil
                )
                : SecurityStatus(
                    trustLevel: .paired,
                    isHardwareBacked: identity.isHardwareBacked,
                    isTransportEncrypted: true,
                    isApplicationEncrypted: true,
                    isReplayGuarded: true,
                    zeroCloudEnforced: true,
                    lastAuditedDate: Date()
                )

            recentAuditEvents.insert(
                "Cryptographic identity initialized (\(identity.identity.publicKeyHex.prefix(12))...)",
                at: 0
            )

            // Verify availability of every active peer PSK.
            for record in records where record.isActive {

                let psk = await trustStore.retrievePreSharedKey(
                    forPeerId: record.id
                )

                let available = psk != nil

                print(
                    "[SecureDiag][MacDashboard] Active peer '\(record.peer.displayName)' " +
                    "recordId=\(record.id.uuidString.prefix(8)) " +
                    "hasMasterPSK=\(available)"
                )

                if !available {

                    recentAuditEvents.insert(
                        "WARNING: Pairing key unavailable in Keychain for '\(record.peer.displayName)'. Allow Keychain access or investigate pairing.",
                        at: 0
                    )
                }
            }

            if isAvailableForControl {
                startServer()
            }

        } catch {

            recentAuditEvents.insert(
                "Identity initialization failed: \(error.localizedDescription)",
                at: 0
            )
        }
    }

    // MARK: - Server Lifecycle

    public func startServer() {

        guard
            isAvailableForControl,
            server == nil,
            let identity = hostIdentity
        else {
            return
        }

        let injector = self.trackpadInjector
        let newServer = HandshakeServer(
            port: 5894,
            serviceType: "_handshake._tcp",
            hostIdentity: identity,
            trustStore: trustStore,
            commandLogRepository: commandLogRepository,
            pairingEventRepository: pairingEventRepository,
            deviceSessionRepository: deviceSessionRepository,
            executionHandler: { [weak self] message, peer in

                guard let self = self else {
                    return .rejected("Mac host unavailable")
                }

                if message.command.isUnacknowledgedFastPath {
                    guard let payload = TrackpadPayload.from(parameters: message.parameters) else {
                        return .rejected("Malformed trackpad payload")
                    }
                    let injectRes = await injector.inject(payload: payload)
                    switch injectRes {
                    case .executed, .duplicateIgnored:
                        return .executed
                    case .permissionDenied(let reason):
                        Task { @MainActor in
                            self.refreshAccessibilityStatus()
                        }
                        return .failed(reason)
                    case .failed(let reason):
                        return .failed(reason)
                    }
                }

                let status = await self.handleIncomingCommand(
                    message,
                    from: peer
                )

                Task { @MainActor in
                    self.refreshCommandLogs(throttled: message.command == .keyboardInput)
                }

                return status
            }
        )

        self.server = newServer

        let newBleHost = BLEPeripheralHost(
            hostIdentity: identity,
            trustStore: trustStore,
            sleepEngine: sleepEngine,
            commandLogRepository: commandLogRepository,
            pairingEventRepository: pairingEventRepository,
            deviceSessionRepository: deviceSessionRepository,
            executionHandler: { [weak self] message, peer in

                guard let self = self else {
                    return .rejected("Mac host unavailable")
                }

                if message.command.isUnacknowledgedFastPath {
                    guard let payload = TrackpadPayload.from(parameters: message.parameters) else {
                        return .rejected("Malformed trackpad payload")
                    }
                    let injectRes = await injector.inject(payload: payload)
                    let count = await injector.currentInjectedCount()
                    if count > 0 && count % 60 == 0 {
                        let summary = await injector.metrics.summary()
                        print(String(format: "[TrackpadPerf][MacBLE] injected=%d inject(p50=%.2f p95=%.2f p99=%.2f)ms", count, summary.p50Ms, summary.p95Ms, summary.p99Ms))
                    }
                    switch injectRes {
                    case .executed, .duplicateIgnored:
                        return .executed
                    case .permissionDenied(let reason):
                        Task { @MainActor in
                            self.refreshAccessibilityStatus()
                        }
                        return .failed(reason)
                    case .failed(let reason):
                        return .failed(reason)
                    }
                }

                let status = await self.handleIncomingCommand(
                    message,
                    from: peer
                )

                if !message.command.isUnacknowledgedFastPath {
                    Task { @MainActor in
                        self.refreshCommandLogs(throttled: message.command == .keyboardInput || message.command == .trackpadEvent)
                    }
                }

                return status
            },
            onDisconnect: { [weak self] in
                Task {
                    await self?.keyboardInjector.releaseAllKeys()
                    await self?.trackpadInjector.releaseAllButtons()
                }
            }
        )

        self.bleHost = newBleHost

        Task {

            newBleHost.start()

            do {

                try await newServer.start()

                self.connectionState = .discovering

                self.recentAuditEvents.insert(
                    "Dual transport active: Bonjour TCP 5894 & CoreBluetooth Peripheral (\(identity.identity.displayName))",
                    at: 0
                )

            } catch {

                self.connectionState = .failed(
                    reason: error.localizedDescription
                )

                self.recentAuditEvents.insert(
                    "TCP listener failed: \(error.localizedDescription) (Bluetooth LE active)",
                    at: 0
                )
            }
        }
    }

    public func stopServer() {

        Task {
            await keyboardInjector.releaseAllKeys()
            await trackpadInjector.releaseAllButtons()
        }

        if let activeServer = server {

            Task {
                await activeServer.stop()
            }

            server = nil
        }

        if let activeBle = bleHost {

            activeBle.stop()
            bleHost = nil
        }

        connectionState = .disconnected

        recentAuditEvents.insert(
            "Local listener and Bluetooth peripheral stopped",
            at: 0
        )
    }

    // Explicit availability setter.
    public func setAvailability(_ enabled: Bool) {

        guard isAvailableForControl != enabled else {
            return
        }

        isAvailableForControl = enabled

        if enabled {
            startServer()
        } else {
            stopServer()
        }
    }

    // Retained for compatibility with existing callers.
    public func toggleAvailability() {
        setAvailability(!isAvailableForControl)
    }

    // MARK: - Command Processing

    private func handleIncomingCommand(
        _ message: CommandMessage,
        from peer: DeviceIdentity
    ) async -> CommandAcknowledgment.ExecutionStatus {

        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"

        let timeStr = formatter.string(from: message.timestamp)
        let shortId = String(message.id.uuidString.prefix(8))

        switch message.command {

        case .lockScreen:

            recentAuditEvents.insert(
                "[\(timeStr)] Rejected unsupported Lock command from '\(peer.displayName)' (#\(shortId))",
                at: 0
            )

            return .rejected("Lock Screen command is unsupported in V1")

        case .sleep:

            recentAuditEvents.insert(
                "[\(timeStr)] Authenticated Sleep received from '\(peer.displayName)' (#\(shortId))",
                at: 0
            )

            if !sleepEngine.isSleepSupported() {

                recentAuditEvents.insert(
                    "[\(timeStr)] Sleep rejected: hardware power management does not support sleep",
                    at: 0
                )

                return .failed("System sleep not supported on this Mac")
            }

            recentAuditEvents.insert(
                "[\(timeStr)] Sleep prepared: signing acknowledgment and flushing transport",
                at: 0
            )

            return .accepted

        case .keyboardInput:

            guard let payload = KeyboardPayload.from(
                parameters: message.parameters
            ) else {

                print(
                    "[KeyboardDiag][MacDashboard] Stage 8 malformed payload keys=\(message.parameters.keys.sorted())"
                )

                recentAuditEvents.insert(
                    "[\(timeStr)] Malformed keyboard payload from '\(peer.displayName)' (#\(shortId))",
                    at: 0
                )

                return .rejected("Malformed keyboard input payload")
            }

            print(
                "[KeyboardDiag][MacDashboard] Stage 8 handling " +
                "action=\(payload.action.rawValue) " +
                "seq=\(payload.sequenceNumber) " +
                "session=\(payload.sessionId?.prefix(8) ?? "-")"
            )

            let result = await keyboardInjector.inject(payload: payload)

            switch result {

            case .executed:

                let summary: String

                switch payload.action {

                case .insert:

                    let modPrefix = payload.modifiers.isEmpty
                        ? ""
                        : "\(payload.modifiers.map(\.symbol).joined())+"

                    summary = "\(modPrefix)Text insert (\(payload.text?.count ?? 0) chars)"

                case .delete:

                    summary = "Delete (\(payload.deleteCount))"

                case .specialKey:

                    let modPrefix = payload.modifiers.isEmpty
                        ? ""
                        : "\(payload.modifiers.map(\.symbol).joined())+"

                    summary = "\(modPrefix)\(payload.specialKey?.rawValue ?? "key")"

                case .keyDown:

                    summary = "Key down (\(payload.specialKey?.rawValue ?? "key"))"

                case .keyUp:

                    summary = "Key up (\(payload.specialKey?.rawValue ?? "key"))"

                case .releaseAllKeys:

                    summary = "Release all keys"
                }

                recentAuditEvents.insert(
                    "[\(timeStr)] Injected keyboard \(summary) from '\(peer.displayName)' (#\(shortId))",
                    at: 0
                )

                return .executed

            case .duplicateIgnored(let seq):

                recentAuditEvents.insert(
                    "[\(timeStr)] Ignored duplicate keyboard sequence #\(seq) from '\(peer.displayName)'",
                    at: 0
                )

                return .executed

            case .permissionDenied(let reason):

                Task { @MainActor in
                    self.refreshAccessibilityStatus()
                }

                recentAuditEvents.insert(
                    "[\(timeStr)] Keyboard injection blocked: permission required",
                    at: 0
                )

                return .failed(reason)

            case .failed(let reason):

                recentAuditEvents.insert(
                    "[\(timeStr)] Keyboard injection failed: \(reason)",
                    at: 0
                )

                return .failed(reason)
            }

        case .ping:

            recentAuditEvents.insert(
                "[\(timeStr)] Authenticated diagnostics ping from '\(peer.displayName)' (#\(shortId))",
                at: 0
            )

            return .executed

        case .queryStatus:

            recentAuditEvents.insert(
                "[\(timeStr)] Status query from '\(peer.displayName)' (#\(shortId))",
                at: 0
            )

            return .executed

        case .volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown:

            let controlResult = await systemControlEngine.execute(message.command)
            switch controlResult {
            case .executed:
                recentAuditEvents.insert(
                    "[\(timeStr)] \(message.command.displayName) executed from '\(peer.displayName)' (#\(shortId))",
                    at: 0
                )
                return .executed
            case .permissionDenied(let reason):
                Task { @MainActor in
                    self.refreshAccessibilityStatus()
                }
                recentAuditEvents.insert(
                    "[\(timeStr)] \(message.command.displayName) blocked: permission required",
                    at: 0
                )
                return .failed(reason)
            case .unsupportedCommand(let reason), .failed(let reason):
                recentAuditEvents.insert(
                    "[\(timeStr)] \(message.command.displayName) failed: \(reason)",
                    at: 0
                )
                return .failed(reason)
            }

        case .trackpadMove, .trackpadScroll, .trackpadEvent:

            guard let payload = TrackpadPayload.from(parameters: message.parameters) else {
                print("[TrackpadDiag][MacVM] decode_failed cmd=\(message.command.rawValue) keys=\(message.parameters.keys.sorted())")
                return .rejected("Malformed trackpad payload")
            }

            let trackpadResult = await trackpadInjector.inject(payload: payload)
            print("[TrackpadDiag][MacVM] cmd=\(message.command.rawValue) action=\(payload.action.rawValue) seq=\(payload.sequenceNumber) result=\(trackpadResult)")
            switch trackpadResult {
            case .executed, .duplicateIgnored:
                if !message.command.isUnacknowledgedFastPath {
                    recentAuditEvents.insert(
                        "[\(timeStr)] Trackpad \(payload.action.rawValue) from '\(peer.displayName)' (#\(shortId))",
                        at: 0
                    )
                }
                return .executed
            case .permissionDenied(let reason):
                Task { @MainActor in
                    self.refreshAccessibilityStatus()
                }
                recentAuditEvents.insert(
                    "[\(timeStr)] Trackpad blocked: permission required",
                    at: 0
                )
                return .failed(reason)
            case .failed(let reason):
                return .failed(reason)
            }
        }
    }

    // MARK: - Accessibility Permissions

    public func promptAccessibilityPermissions() {

        MacKeyboardInjector.promptForAccessibilityPermissions()

        refreshAccessibilityStatus()
    }

    public func refreshAccessibilityStatus() {

        let axTrusted = MacKeyboardInjector.isAccessibilityTrusted()
        let postEventAccess = CGPreflightPostEventAccess()

        isAccessibilityTrusted = axTrusted
        isEventPostingAllowed = postEventAccess

        print(
            "[KeyboardDiag][MacDashboard] Accessibility check: " +
            "AXIsProcessTrusted=\(axTrusted) " +
            "CGPreflightPostEventAccess=\(postEventAccess)"
        )

        if axTrusted && postEventAccess {

            recentAuditEvents.insert(
                "Keyboard permissions verified by macOS",
                at: 0
            )

        } else if !axTrusted {

            print("[KeyboardDiag] Accessibility authorization is not trusted.")

        } else {

            print("[KeyboardDiag] Event posting authorization is unavailable.")
        }
    }

    // MARK: - Pairing & Trust

    public func startPairingFlow() {

        guard let host = hostIdentity else {
            return
        }

        let preferredHost = NetworkHelper.getPreferredHostAddress()

        let hostSession = HostPairingSession(
            hostIdentity: host,
            lifetimeSeconds: 120,
            localPort: 5894,
            serviceName: "Handshake-Host",
            hostAddress: preferredHost
        )

        activeHostPairingSession = hostSession
        activeInvitation = hostSession.invitation

        pairingState = .advertising(
            invitation: hostSession.invitation
        )

        isPairingSheetPresented = true

        _ = try? pairingEventRepository?.insert(
            PairingEventRecord(
                peerDeviceId: host.identity.id.uuidString,
                peerDeviceName: host.identity.displayName,
                eventType: "pairing_initiated",
                result: "advertising"
            )
        )

        let approvalHandler: HandshakeServer.PairingApprovalHandler = {
            [weak self] client, sasCode in

            guard let self = self else {
                return false
            }

            return await withCheckedContinuation { continuation in

                Task { @MainActor in

                    self.pairingDecisionContinuation = continuation

                    self.pairingState = .awaitingApproval(
                        client: client,
                        sasCode: sasCode
                    )

                    self.recentAuditEvents.insert(
                        "Bilateral pairing requested by '\(client.displayName)'. Awaiting verification.",
                        at: 0
                    )
                }
            }
        }

        Task {
            await self.server?.setActivePairingSession(
                hostSession,
                approvalHandler: approvalHandler
            )
        }

        bleHost?.setActivePairingSession(
            hostSession,
            approvalHandler: approvalHandler
        )

        recentAuditEvents.insert(
            "Single-use pairing invitation generated (expires in 120s) with host \(preferredHost)",
            at: 0
        )

        recentAuditEvents.insert(
            "Bluetooth LE advertising ready as a QR-initiated pairing fallback: '\(host.identity.displayName)'",
            at: 0
        )
    }

    public func approvePairing() {

        pairingDecisionContinuation?.resume(returning: true)
        pairingDecisionContinuation = nil

        if case .awaitingApproval(let client, _) = pairingState {

            pairingState = .completed(client: client)

            _ = try? pairingEventRepository?.insert(
                PairingEventRecord(
                    peerDeviceId: client.id.uuidString,
                    peerDeviceName: client.displayName,
                    eventType: "pairing_approved",
                    result: "success"
                )
            )

            recentAuditEvents.insert(
                "Bilateral pairing approved for '\(client.displayName)'. Established in TrustStore.",
                at: 0
            )

            Task {

                let updated = await trustStore.allRecords()

                self.trustedDevices = updated

                self.refreshCommandLogs()
            }
        }
    }

    public func rejectPairing() {

        if case .awaitingApproval(let client, _) = pairingState {

            _ = try? pairingEventRepository?.insert(
                PairingEventRecord(
                    peerDeviceId: client.id.uuidString,
                    peerDeviceName: client.displayName,
                    eventType: "pairing_rejected",
                    result: "rejected"
                )
            )
        }

        pairingDecisionContinuation?.resume(returning: false)
        pairingDecisionContinuation = nil

        pairingState = .failed(
            reason: "Pairing was rejected on this Mac."
        )

        recentAuditEvents.insert(
            "Pairing rejected by host user.",
            at: 0
        )

        refreshCommandLogs()
    }

    public func refreshCommandLogs(throttled: Bool = false) {
        if throttled {
            let now = Date()
            if now.timeIntervalSince(lastCommandLogRefreshTime) < 0.5 {
                return
            }
            lastCommandLogRefreshTime = now
        } else {
            lastCommandLogRefreshTime = Date()
        }
        if recentAuditEvents.count > 100 {
            recentAuditEvents = Array(recentAuditEvents.prefix(100))
        }

        guard let repo = commandLogRepository else {
            return
        }

        do {

            let logs = try repo.fetchRecent(limit: 100)

            commandLogs = logs

        } catch {

            print("Failed to fetch command logs: \(error)")
        }
    }

    public func dismissPairingFlow() {

        if let continuation = pairingDecisionContinuation {

            continuation.resume(returning: false)
            pairingDecisionContinuation = nil
        }

        Task {
            await self.server?.setActivePairingSession(nil)
        }

        bleHost?.setActivePairingSession(nil)

        activeHostPairingSession = nil
        activeInvitation = nil
        pairingState = .idle
        isPairingSheetPresented = false
    }

    public func revokeDevice(at index: Int) {
    guard trustedDevices.indices.contains(index) else {
        return
    }

    let record = trustedDevices[index]

    Task {
        try? await trustStore.revoke(id: record.id)

        let updated = await trustStore.allRecords()
        self.trustedDevices = updated

        self.recentAuditEvents.insert(
            "A trusted device was permanently revoked",
            at: 0
        )
    }
}
}
