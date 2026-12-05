import Foundation
import Network
import CryptoKit
@preconcurrency import CoreBluetooth

/// User/session transport selection policy.
public enum TransportPreference: String, Sendable, Equatable {
    /// Automatic priority: Primary Wi-Fi, Secondary Bluetooth LE.
    case automatic
    /// Manual override: use local Wi-Fi only (no silent BLE fallback).
    case localWiFi
    /// Manual override: use Bluetooth LE only (no silent Wi-Fi fallback).
    case bluetoothLE
}

/// Local peer-to-peer TCP client for the iPhone application.
/// Connects to a paired Mac companion on demand, issues signed command envelopes,
/// awaits verified cryptographic acknowledgments, and terminates immediately.
public final class HandshakeClient: Sendable {

    public enum ClientError: Error, LocalizedError, Equatable {
        case macNotFound
        case connectionFailed(String)
        case timeout
        case invalidAcknowledgment
        case commandRejected(String)
        case executionFailed(String)

        public var errorDescription: String? {
            switch self {
            case .macNotFound:
                return "Mac companion was not discovered on local network. Ensure Handshake is open on the Mac."
            case .connectionFailed(let msg):
                return "Connection failed: \(msg)"
            case .timeout:
                return "Command execution timed out."
            case .invalidAcknowledgment:
                return "Mac response failed signature verification."
            case .commandRejected(let reason):
                return "Mac rejected command: \(reason)"
            case .executionFailed(let reason):
                return "Mac failed to execute command: \(reason)"
            }
        }
    }

    private let clientIdentity: CryptoIdentity
    private let sequenceCounter: SequenceCounter
    private let persistentBLEClient: BLECentralClient
    private let persistentTrackpadCoordinator: PersistentTrackpadSessionCoordinator
    private let transportPreferenceLock = NSLock()
    private var _transportPreference: TransportPreference = .automatic

    public func setTransportPreference(_ preference: TransportPreference) {
        transportPreferenceLock.lock()
        _transportPreference = preference
        transportPreferenceLock.unlock()
    }

    public func currentTransportPreference() -> TransportPreference {
        transportPreferenceLock.lock()
        defer { transportPreferenceLock.unlock() }
        return _transportPreference
    }

    public init(
        clientIdentity: CryptoIdentity,
        sequenceCounter: SequenceCounter = SequenceCounter()
    ) {
        self.clientIdentity = clientIdentity
        self.sequenceCounter = sequenceCounter
        self.persistentBLEClient = BLECentralClient(
            clientIdentity: clientIdentity,
            sequenceCounter: sequenceCounter
        )
        self.persistentTrackpadCoordinator = PersistentTrackpadSessionCoordinator()
    }

    /// Cleanly disconnects any persistent BLE session/peripheral held for fallback commands.
    public func disconnectBLE() {
        persistentBLEClient.disconnect()
    }

    /// Cleanly disconnects any persistent Wi-Fi TCP trackpad session.
    public func disconnectPersistentWiFiSession() async {
        await persistentTrackpadCoordinator.disconnectWiFi()
    }

    // MARK: - Discovery

    /// Scans the local network for an active Handshake Mac companion advertising via Bonjour.
    /// Filters results to identify the target paired Mac by UUID, public key fingerprint, or localized name.
    public func discoverMac(
        serviceType: String = "_handshake._tcp",
        targetPeer: DeviceIdentity? = nil,
        timeoutSeconds: TimeInterval = 8.0,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> (endpoint: NWEndpoint, discoveredName: String) {
        onStateChange?(.discovering)

        let browserParams = NWParameters()
        browserParams.includePeerToPeer = true
        browserParams.prohibitedInterfaceTypes = [.cellular]
        let browser = NWBrowser(for: .bonjour(type: serviceType, domain: nil), using: browserParams)

        return try await withCheckedThrowingContinuation { continuation in
            let resumeState = ResumeLock()
            let queue = DispatchQueue(label: "com.handshake.client.discovery", qos: .userInitiated)

            // Setup bounded timeout timer
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if resumeState.takeResume() {
                    browser.cancel()
                    onStateChange?(.macUnavailable(reason: "Mac companion not found on local network. Ensure Handshake is open on the Mac."))
                    continuation.resume(throwing: ClientError.macNotFound)
                }
            }

            browser.browseResultsChangedHandler = { results, _ in
                guard !results.isEmpty else { return }

                for result in results {
                    var isMatch = false
                    var matchedName = "MacBook"

                    if case .service(let name, _, _, _) = result.endpoint {
                        matchedName = name
                    }

                    if let target = targetPeer {
                        // Check TXT metadata first
                        if case .bonjour(let txt) = result.metadata {
                            if let id = txt["id"], id == target.id.uuidString {
                                isMatch = true
                            } else if let fp = txt["pk"], fp == target.shortFingerprint {
                                isMatch = true
                            }
                        }

                        // Robust normalized name matching
                        if !isMatch {
                            let cleanMatched = NetworkHelper.normalizeServiceName(matchedName)
                            let cleanTarget = NetworkHelper.normalizeServiceName(target.displayName)

                            if cleanMatched.caseInsensitiveCompare(cleanTarget) == .orderedSame ||
                               cleanMatched.localizedCaseInsensitiveContains(cleanTarget) ||
                               cleanTarget.localizedCaseInsensitiveContains(cleanMatched) {
                                isMatch = true
                            }
                        }

                        // Single active Handshake service fallback
                        if !isMatch && results.count == 1 {
                            isMatch = true
                        }
                    } else {
                        // No specific target peer requested; accept first available Handshake service
                        isMatch = true
                    }

                    if isMatch {
                        if resumeState.takeResume() {
                            browser.cancel()
                            onStateChange?(.macFound(peerName: matchedName))
                            continuation.resume(returning: (result.endpoint, matchedName))
                            return
                        }
                    }
                }
            }

            browser.stateUpdateHandler = { state in
                if case .failed(let error) = state {
                    if resumeState.takeResume() {
                        browser.cancel()
                        onStateChange?(.macUnavailable(reason: error.localizedDescription))
                        continuation.resume(throwing: ClientError.connectionFailed(error.localizedDescription))
                    }
                }
            }

            browser.start(queue: queue)
        }
    }

    /// Backward-compatible discoverMac overload returning NWEndpoint directly.
    public func discoverMac(
        serviceType: String = "_handshake._tcp",
        timeoutSeconds: TimeInterval = 3.5
    ) async throws -> NWEndpoint {
        let (endpoint, _) = try await discoverMac(
            serviceType: serviceType,
            targetPeer: nil,
            timeoutSeconds: timeoutSeconds,
            onStateChange: nil
        )
        return endpoint
    }

    // MARK: - Mutual Pairing Protocol

    /// Executes bilateral pairing protocol with a host Mac following a scanned QR invitation.
    /// Connects over local network, exchanges ephemeral keys, derives SAS, awaits approval,
    /// and establishes a pinned TrustRecord in the provided TrustStore.
    public func pair(
        with invitation: PairingInvitation,
        trustStore: TrustStore,
        onStageChange: (@Sendable (PairingStage) -> Void)? = nil,
        onSASDerived: @escaping @Sendable (String) async -> Bool
    ) async throws -> TrustRecord {
        onStageChange?(.invitationValidating)
        guard !invitation.isExpired(skewTolerance: 60.0) else {
            let msg = "Pairing invitation has expired. Please display a fresh pairing QR code on your Mac."
            onStageChange?(.pairingFailed(reason: msg))
            throw PairingError.invitationExpired
        }

        onStageChange?(.resolvingHost(hostName: invitation.hostIdentity.displayName))

        // Candidate 1: Direct endpoint from QR code
        if let host = invitation.hostAddress, !host.isEmpty,
           let nwPort = NWEndpoint.Port(rawValue: invitation.localPort) {
            let directEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
            do {
                print("[HandshakeClient] Attempting direct TCP pairing connection to \(host):\(invitation.localPort)...")
                return try await connectAndPair(
                    to: directEndpoint,
                    invitation: invitation,
                    trustStore: trustStore,
                    timeoutSeconds: 6.0,
                    onStageChange: onStageChange,
                    onSASDerived: onSASDerived
                )
            } catch {
                print("[HandshakeClient] Direct TCP connection to \(host):\(invitation.localPort) failed: \(error.localizedDescription). Trying Bonjour discovery...")
            }
        }

        // Candidate 2: Bonjour discovery fallback
        guard !invitation.isExpired(skewTolerance: 30.0) else {
            let msg = "Pairing invitation has expired. Please display a fresh pairing QR code on your Mac."
            onStageChange?(.pairingFailed(reason: msg))
            throw PairingError.invitationExpired
        }

        let (bonjourEndpoint, _) = try await discoverMac(
            serviceType: "_handshake._tcp",
            targetPeer: invitation.hostIdentity,
            timeoutSeconds: 6.0
        )

        return try await connectAndPair(
            to: bonjourEndpoint,
            invitation: invitation,
            trustStore: trustStore,
            timeoutSeconds: 10.0,
            onStageChange: onStageChange,
            onSASDerived: onSASDerived
        )
    }

    // MARK: - Bluetooth LE pairing transport

    /// Scans for nearby Macs advertising the Handshake GATT service over Bluetooth LE.
    public func scanForNearbyBLEHosts(
        timeoutSeconds: TimeInterval = 6.0,
        onDiscovered: @escaping @Sendable (DiscoveredBLEHost) -> Void
    ) async throws {
        let bleClient = BLECentralClient(clientIdentity: clientIdentity, sequenceCounter: sequenceCounter)
        try await bleClient.scanForNearbyHosts(timeoutSeconds: timeoutSeconds, onDiscovered: onDiscovered)
    }

    /// Carries a QR-validated invitation over Bluetooth LE when TCP is unavailable.
    /// The invitation is mandatory: BLE proximity and advertisements are never credentials.
    public func pairOverBLE(
        peripheral: CBPeripheral,
        invitation: PairingInvitation,
        trustStore: TrustStore,
        timeoutSeconds: TimeInterval = 10.0,
        onStageChange: (@Sendable (PairingStage) -> Void)? = nil,
        onSASDerived: @escaping @Sendable (String) async -> Bool
    ) async throws -> TrustRecord {
        let bleClient = BLECentralClient(clientIdentity: clientIdentity, sequenceCounter: sequenceCounter)
        defer {
            bleClient.disconnect()
        }
        return try await bleClient.pairOverBLE(
            peripheral: peripheral,
            invitation: invitation,
            trustStore: trustStore,
            timeoutSeconds: timeoutSeconds,
            onStageChange: onStageChange,
            onSASDerived: onSASDerived
        )
    }

    /// Connects to a resolved endpoint and executes the bilateral cryptographic pairing protocol.
    private func connectAndPair(
        to endpoint: NWEndpoint,
        invitation: PairingInvitation,
        trustStore: TrustStore,
        timeoutSeconds: TimeInterval,
        onStageChange: (@Sendable (PairingStage) -> Void)?,
        onSASDerived: @escaping @Sendable (String) async -> Bool
    ) async throws -> TrustRecord {
        let endpointDescription: String
        switch endpoint {
        case .hostPort(let host, let port):
            endpointDescription = "\(host):\(port)"
        case .service(let name, _, _, _):
            endpointDescription = name
        default:
            endpointDescription = "Mac"
        }
        onStageChange?(.connectingSocket(endpoint: endpointDescription))

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.enableKeepalive = false
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        params.includePeerToPeer = true
        params.prohibitedInterfaceTypes = [.cellular]
        let connection = NWConnection(to: endpoint, using: params)

        return try await withCheckedThrowingContinuation { continuation in
            let queue = DispatchQueue(label: "com.handshake.client.pairing", qos: .userInitiated)
            let resumeState = ResumeLock()

            // Bounded connection timer
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if resumeState.takeResume() {
                    connection.cancel()
                    let msg = "Connection timed out connecting to \(endpointDescription)."
                    print("[HandshakeClient] \(msg)")
                    onStageChange?(.pairingFailed(reason: msg))
                    continuation.resume(throwing: ClientError.timeout)
                }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .setup:
                    print("[HandshakeClient] Socket state: .setup for \(endpointDescription)")

                case .preparing:
                    print("[HandshakeClient] Socket state: .preparing for \(endpointDescription)")

                case .waiting(let error):
                    let pathDesc = connection.currentPath.map { "\($0.status), interfaces: \($0.availableInterfaces.map(\.name))" } ?? "no path"
                    print("[HandshakeClient] Socket state: .waiting (\(error.localizedDescription)), path: [\(pathDesc)]")

                case .ready:
                    print("[HandshakeClient] Socket state: .ready for \(endpointDescription). Beginning pairing handshake.")
                    Task {
                        do {
                            // 3. Initialize ClientPairingSession
                            onStageChange?(.exchangingEphemeralKeys)
                            let clientSession = try ClientPairingSession(
                                invitation: invitation,
                                clientIdentity: self.clientIdentity
                            )

                            // 4. Send PairingRequest
                            let request = await clientSession.createRequest()
                            let reqData = try JSONEncoder().encode(request)
                            try await NetworkFraming.send(data: reqData, over: connection)

                            onStageChange?(.waitingForMacResponse)

                            // 5. Receive PairingResponse with bounded 15s timeout
                            let respBytes = try await NetworkFraming.receive(from: connection, timeoutSeconds: 15.0)

                            // Check if host sent a rejection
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

                            // 6. Process response & derive SAS code independently
                            onStageChange?(.derivingVerificationCode)
                            let sasCode = try await clientSession.processResponse(response)

                            // 7. Request user approval over derived SAS code
                            onStageChange?(.waitingForMutualConfirmation(sasCode: sasCode))
                            let approved = await onSASDerived(sasCode)
                            guard approved else {
                                let rejectConfirm = try await clientSession.createConfirmation(isApproved: false)
                                let rejectData = try JSONEncoder().encode(rejectConfirm)
                                try? await NetworkFraming.send(data: rejectData, over: connection)
                                connection.cancel()
                                if resumeState.takeResume() {
                                    onStageChange?(.pairingFailed(reason: "Pairing was rejected on this device."))
                                    continuation.resume(throwing: PairingError.unapproved)
                                }
                                return
                            }

                            // 8. Send approved PairingConfirmation
                            onStageChange?(.sendingConfirmation)
                            let confirmation = try await clientSession.createConfirmation(isApproved: true)
                            let confirmData = try JSONEncoder().encode(confirmation)
                            try await NetworkFraming.send(data: confirmData, over: connection)

                            // 9. Receive PairingCompletion with bounded 30s timeout
                            let compBytes = try await NetworkFraming.receive(from: connection, timeoutSeconds: 30.0)
                            let completion = try JSONDecoder().decode(PairingCompletion.self, from: compBytes)

                            guard completion.isSuccessful else {
                                throw PairingError.handshakeFailed("Pairing was rejected on the Mac screen.")
                            }

                            // 10. Complete pairing and pin host in TrustStore
                            let establishedRecord = try await clientSession.completePairing(completion, trustStore: trustStore)
                            onStageChange?(.pairingCompleted(peer: invitation.hostIdentity))

                            connection.cancel()
                            if resumeState.takeResume() {
                                continuation.resume(returning: establishedRecord)
                            }
                        } catch {
                            connection.cancel()
                            if resumeState.takeResume() {
                                onStageChange?(.pairingFailed(reason: error.localizedDescription))
                                continuation.resume(throwing: error)
                            }
                        }
                    }

                case .failed(let error):
                    print("[HandshakeClient] Socket state: .failed (\(error.localizedDescription)) for \(endpointDescription)")
                    connection.cancel()
                    if resumeState.takeResume() {
                        let msg = "Network connection failed: \(error.localizedDescription)"
                        onStageChange?(.pairingFailed(reason: msg))
                        continuation.resume(throwing: ClientError.connectionFailed(error.localizedDescription))
                    }

                case .cancelled:
                    print("[HandshakeClient] Socket state: .cancelled for \(endpointDescription)")

                @unknown default:
                    break
                }
            }

            connection.start(queue: queue)
        }
    }

    // MARK: - Command Dispatch

    /// Performs mutual ephemeral P-256 ECDH session handshake over an active NWConnection.
    public func performSessionHandshake(
        connection: NWConnection,
        trustedHostPublicKeyHex: String,
        masterPSK: SymmetricKey?
    ) async throws -> EstablishedSession {
        let clientEphemeral = EphemeralKeyExchange()
        let sessionId = UUID()
        let initPlaceholder = SessionInitiation(
            id: sessionId,
            clientIdentity: clientIdentity.identity,
            clientEphemeralPublicKeyHex: clientEphemeral.publicKeyHex
        )
        let sig = try clientIdentity.sign(data: initPlaceholder.signablePayload)
        let sessionInit = SessionInitiation(
            id: sessionId,
            timestampMilliseconds: initPlaceholder.timestampMilliseconds,
            clientIdentity: clientIdentity.identity,
            clientEphemeralPublicKeyHex: clientEphemeral.publicKeyHex,
            signatureHex: sig.hexString
        )

        // Send framed SessionInitiation
        let initData = try JSONEncoder().encode(sessionInit)
        try await NetworkFraming.send(data: initData, over: connection)

        // Receive framed SessionResponse (bounded timeout)
        let respBytes = try await NetworkFraming.receive(from: connection, timeoutSeconds: 15.0)

        // Check if server rejected handshake (must be authenticated by the expected trusted host)
        if let ack = try? JSONDecoder().decode(CommandAcknowledgment.self, from: respBytes) {
            guard Self.verifyAcknowledgment(
                ack,
                expectedCommandId: sessionId,
                expectedHostPublicKeyHex: trustedHostPublicKeyHex
            ) else {
                throw ClientError.connectionFailed("Unverified session rejection from untrusted peer")
            }
            if case .rejected(let reason) = ack.status {
                throw ClientError.commandRejected(reason)
            }
            throw ClientError.invalidAcknowledgment
        }

        let sessionResponse = try JSONDecoder().decode(SessionResponse.self, from: respBytes)

        // Verify session ID match
        guard sessionResponse.id == sessionId else {
            throw ClientError.connectionFailed("Session handshake ID mismatch")
        }

        // Verify clock skew
        guard HandshakeTime.isTimestampValid(sessionResponse.timestampMilliseconds) else {
            throw ClientError.connectionFailed("Session response clock skew exceeded")
        }

        // Verify host identity matches trusted host public key
        guard sessionResponse.hostIdentity.publicKeyHex.lowercased() == trustedHostPublicKeyHex.lowercased() else {
            throw ClientError.connectionFailed("Session host public key does not match trusted peer")
        }

        // Verify host ECDSA signature
        guard let hostSigData = Data(hexString: sessionResponse.signatureHex),
              CryptoIdentity.verify(
                signatureRaw: hostSigData,
                for: sessionResponse.signablePayload,
                publicKeyHex: sessionResponse.hostIdentity.publicKeyHex
              ) else {
            throw ClientError.invalidAcknowledgment
        }

        // Derive fresh session keys & deterministic nonce salts bound to master PSK
        let sharedSecret = try clientEphemeral.computeSharedSecret(peerEphemeralPublicKeyHex: sessionResponse.hostEphemeralPublicKeyHex)
        let transcript = sessionInit.signablePayload + sessionResponse.signablePayload
        print("[SecureDiag][Client] sessionId=\(sessionId.uuidString.prefix(8)) hasMasterPSK=\(masterPSK != nil) transport=local_wifi")
        let keys = SessionKeyDerivation.deriveKeys(
            sharedSecret: sharedSecret,
            sessionId: sessionId,
            transcript: transcript,
            masterPSK: masterPSK
        )

        return EstablishedSession(
            sessionId: sessionId,
            peer: sessionResponse.hostIdentity,
            clientToHostKey: keys.clientToHostKey,
            hostToClientKey: keys.hostToClientKey,
            clientToHostNonceSalt: keys.clientNonceSalt,
            hostToClientNonceSalt: keys.hostNonceSalt
        )
    }

    static func verifyAcknowledgment(
        _ ack: CommandAcknowledgment,
        expectedCommandId: UUID,
        expectedHostPublicKeyHex: String
    ) -> Bool {
        let expectedKey = expectedHostPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let ackKey = ack.hostIdentity.publicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ack.commandId == expectedCommandId,
              HandshakeTime.isTimestampValid(ack.timestampMilliseconds),
              !expectedKey.isEmpty,
              ackKey == expectedKey,
              let sigData = Data(hexString: ack.signatureHex) else {
            return false
        }
        return CryptoIdentity.verify(
            signatureRaw: sigData,
            for: ack.signablePayload,
            publicKeyHex: expectedHostPublicKeyHex
        )
    }

    /// Returns true if the persistent BLE client already holds an authenticated session for `targetMac`.
    public func hasActivePersistentBLESession(for targetMac: DeviceIdentity) -> Bool {
        persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex)
    }

    /// Explicitly establishes and authenticates a persistent BLE session once for `targetMac`.
    /// Reuses any already-active authenticated BLE session without reconnecting.
    @discardableResult
    public func ensurePersistentBLESession(
        for targetMac: DeviceIdentity,
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String? = nil,
        timeoutSeconds: TimeInterval = 4.0
    ) async -> Bool {
        if persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex) {
            print("[TrackpadDiag][Client] ensurePersistentBLE stage=reused target=\(targetMac.publicKeyHex.prefix(8))")
            return true
        }

        return await persistentTrackpadCoordinator.withSerializedBLEEstablish {
            if self.persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex) {
                print("[TrackpadDiag][Client] ensurePersistentBLE stage=reused_after_wait")
                return true
            }
            do {
                print("[TrackpadDiag][Client] ble_establish_started target=\(targetMac.publicKeyHex.prefix(8))")
                let peripheral = try await self.persistentBLEClient.discoverAndConnect(
                    targetPeerPublicKeyHex: targetMac.publicKeyHex,
                    timeoutSeconds: timeoutSeconds
                )
                print("[TrackpadDiag][Client] ble_discovery_completed")
                let probePayload = TrackpadPayload(
                    action: .releaseAllButtons,
                    sequenceNumber: 0,
                    sessionId: "ble-auth-\(UUID().uuidString.prefix(8))"
                )
                let ack = try await self.persistentBLEClient.sendCommand(
                    .trackpadEvent,
                    to: peripheral,
                    trustedHost: targetMac,
                    parameters: probePayload.toParameters(),
                    preSharedKeyHex: preSharedKeyHex,
                    masterPSK: masterPSK,
                    useFreshSession: true
                )
                let ok = (ack.status == .executed || ack.status == .accepted)
                print("[TrackpadDiag][Client] ble_auth_result ok=\(ok) status=\(ack.status)")
                return ok
            } catch {
                print("[TrackpadDiag][Client] ble_establish_failed reason=\(error.localizedDescription)")
                self.persistentBLEClient.disconnect()
                return false
            }
        }
    }

    public enum TrackpadMotionSendResult: Sendable, Equatable {
        case sent
        case backpressure
        case unavailable
    }

    public func isBLEFastPathWritable(for targetMac: DeviceIdentity) -> Bool {
        persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex)
            && persistentBLEClient.isReadyForUnacknowledgedWrite
    }

    public func setBLEWriteReadyHandler(_ handler: (@Sendable () -> Void)?) {
        persistentBLEClient.setWriteWithoutResponseReadyHandler(handler)
    }

    public func bleTrackpadMetricsSummary() -> (seal: TrackpadPerfMetrics.PercentileSummary, bleWrite: TrackpadPerfMetrics.PercentileSummary) {
        (persistentBLEClient.trackpadSealMetrics.summary(), persistentBLEClient.trackpadBLEWriteMetrics.summary())
    }

    public func bleTransportMetricsSnapshot() -> BLETransportMetricsSnapshot {
        persistentBLEClient.metricsSnapshot()
    }

    /// Zero-dictionary fast path for high-frequency trackpad motion/scroll updates over
    /// the active authenticated BLE session.
    public func sendUnacknowledgedTrackpadBinary(
        _ frameType: TrackpadBinaryFrame.FrameType,
        dx: Double,
        dy: Double,
        trackpadSequence: UInt32,
        to targetMac: DeviceIdentity
    ) async -> TrackpadMotionSendResult {
        guard persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex) else {
            return .unavailable
        }
        do {
            try await persistentBLEClient.sendUnacknowledgedTrackpadBinary(
                frameType: frameType,
                dx: dx,
                dy: dy,
                trackpadSequence: trackpadSequence,
                trustedHost: targetMac
            )
            return .sent
        } catch let bleErr as BLETransportError where bleErr == .backpressure {
            return .backpressure
        } catch {
            print("[TrackpadDiag][Client] ble_fast_path_send_failed cmd=\(frameType.commandType.rawValue) error=\(error.localizedDescription)")
            return .unavailable
        }
    }

    /// Sends an unacknowledged trackpad motion/scroll update over the active authenticated
    /// BLE session without Wi-Fi fallback or blocking ACK wait, distinguishing backpressure from disconnect.
    public func sendUnacknowledgedTrackpadMotionWithResult(
        _ commandType: CommandType,
        to targetMac: DeviceIdentity,
        parameters: [String: String]
    ) async -> TrackpadMotionSendResult {
        guard commandType.isUnacknowledgedFastPath,
              persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex) else {
            return .unavailable
        }
        do {
            try await persistentBLEClient.sendUnacknowledgedTrackpadCommand(
                commandType,
                trustedHost: targetMac,
                parameters: parameters
            )
            return .sent
        } catch let bleErr as BLETransportError where bleErr == .backpressure {
            return .backpressure
        } catch {
            print("[TrackpadDiag][Client] ble_fast_path_send_failed cmd=\(commandType.rawValue) error=\(error.localizedDescription)")
            return .unavailable
        }
    }

    /// Sends an unacknowledged trackpad motion/scroll update over the active authenticated
    /// BLE session without Wi-Fi fallback or blocking ACK wait. Returns `false` if no active
    /// BLE session is ready or if backpressure timed out.
    public func sendUnacknowledgedTrackpadMotion(
        _ commandType: CommandType,
        to targetMac: DeviceIdentity,
        parameters: [String: String]
    ) async -> Bool {
        await sendUnacknowledgedTrackpadMotionWithResult(commandType, to: targetMac, parameters: parameters) == .sent
    }

    // MARK: - Persistent Wi-Fi Trackpad Session

    public func hasActivePersistentWiFiSession(for targetMac: DeviceIdentity) async -> Bool {
        await persistentTrackpadCoordinator.hasActiveWiFiSession(forHostPublicKeyHex: targetMac.publicKeyHex)
    }

    public func ensurePersistentWiFiSession(
        for targetMac: DeviceIdentity,
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String? = nil,
        timeoutSeconds: TimeInterval = 2.0
    ) async throws {
        try Task.checkCancellation()
        try await persistentTrackpadCoordinator.withSerializedWiFiEstablish(
            forHostPublicKeyHex: targetMac.publicKeyHex
        ) {
            try Task.checkCancellation()
            print("[TrackpadDiag][Client] wifi_discovery_started")
            let (endpoint, _) = try await self.discoverMac(
                serviceType: "_handshake._tcp",
                targetPeer: targetMac,
                timeoutSeconds: timeoutSeconds
            )
            try Task.checkCancellation()
            print("[TrackpadDiag][Client] wifi_discovery_completed")
            try await self.establishWiFiSessionDirect(
                toEndpoint: endpoint,
                trustedHost: targetMac,
                masterPSK: masterPSK,
                preSharedKeyHex: preSharedKeyHex,
                timeoutSeconds: timeoutSeconds
            )
        }
    }

    func ensurePersistentWiFiSession(
        toEndpoint endpoint: NWEndpoint,
        trustedHost: DeviceIdentity,
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String? = nil,
        timeoutSeconds: TimeInterval = 2.0
    ) async throws {
        try Task.checkCancellation()
        try await persistentTrackpadCoordinator.withSerializedWiFiEstablish(
            forHostPublicKeyHex: trustedHost.publicKeyHex
        ) {
            try Task.checkCancellation()
            try await self.establishWiFiSessionDirect(
                toEndpoint: endpoint,
                trustedHost: trustedHost,
                masterPSK: masterPSK,
                preSharedKeyHex: preSharedKeyHex,
                timeoutSeconds: timeoutSeconds
            )
        }
    }

    private func establishWiFiSessionDirect(
        toEndpoint endpoint: NWEndpoint,
        trustedHost: DeviceIdentity,
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String?,
        timeoutSeconds: TimeInterval
    ) async throws {
        let resolvedPSK = Self.resolveMasterPSK(masterPSK: masterPSK, preSharedKeyHex: preSharedKeyHex)
        try await persistentTrackpadCoordinator.ensureWiFiSession(
            endpoint: endpoint,
            trustedHostPublicKeyHex: trustedHost.publicKeyHex,
            timeoutSeconds: timeoutSeconds,
            connector: { conn, queue, timeout in
                try await self.connect(connection: conn, queue: queue, timeoutSeconds: timeout)
            },
            handshaker: { conn, hostKeyHex in
                try await self.performSessionHandshake(
                    connection: conn,
                    trustedHostPublicKeyHex: hostKeyHex,
                    masterPSK: resolvedPSK
                )
            }
        )
    }

    public func sendTrackpadOverPersistentWiFi(
        _ commandType: CommandType,
        to targetMac: DeviceIdentity,
        parameters: [String: String],
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String? = nil
    ) async throws -> CommandAcknowledgment {
        if !(await persistentTrackpadCoordinator.hasActiveWiFiSession(forHostPublicKeyHex: targetMac.publicKeyHex)) {
            try await ensurePersistentWiFiSession(
                for: targetMac,
                masterPSK: masterPSK,
                preSharedKeyHex: preSharedKeyHex
            )
        }
        return try await sendTrackpadOverActiveWiFiSession(
            commandType,
            trustedHostPublicKeyHex: targetMac.publicKeyHex,
            parameters: parameters
        )
    }

    func sendTrackpadOverPersistentWiFi(
        _ commandType: CommandType,
        toEndpoint endpoint: NWEndpoint,
        trustedHost: DeviceIdentity,
        parameters: [String: String],
        masterPSK: SymmetricKey?,
        preSharedKeyHex: String? = nil
    ) async throws -> CommandAcknowledgment {
        if !(await persistentTrackpadCoordinator.hasActiveWiFiSession(forHostPublicKeyHex: trustedHost.publicKeyHex)) {
            try await ensurePersistentWiFiSession(
                toEndpoint: endpoint,
                trustedHost: trustedHost,
                masterPSK: masterPSK,
                preSharedKeyHex: preSharedKeyHex
            )
        }
        return try await sendTrackpadOverActiveWiFiSession(
            commandType,
            trustedHostPublicKeyHex: trustedHost.publicKeyHex,
            parameters: parameters
        )
    }

    private func sendTrackpadOverActiveWiFiSession(
        _ commandType: CommandType,
        trustedHostPublicKeyHex: String,
        parameters: [String: String]
    ) async throws -> CommandAcknowledgment {
        let clientIdentity = self.clientIdentity
        return try await persistentTrackpadCoordinator.sendOnWiFiSession(
            trustedHostPublicKeyHex: trustedHostPublicKeyHex
        ) { state in
            let commandMessage = CommandMessage(
                command: commandType,
                timestamp: Date(),
                validityWindowSeconds: commandType.isUnacknowledgedFastPath ? 5.0 : 30.0,
                parameters: parameters
            )
            let seq = await state.sequenceCounter.nextOutgoing()
            let envelope = try SecureChannel.seal(
                message: commandMessage,
                sequenceNumber: seq,
                senderIdentity: clientIdentity,
                recipientPublicKeyHex: trustedHostPublicKeyHex,
                sessionKey: state.session.clientToHostKey,
                nonceSalt: state.session.clientToHostNonceSalt
            )
            let envelopeData = try JSONEncoder().encode(envelope)
            try await NetworkFraming.send(data: envelopeData, over: state.connection)

            let responseData = try await NetworkFraming.receive(from: state.connection, timeoutSeconds: 5.0)
            let ack = try JSONDecoder().decode(CommandAcknowledgment.self, from: responseData)
            guard Self.verifyAcknowledgment(
                ack,
                expectedCommandId: commandMessage.id,
                expectedHostPublicKeyHex: trustedHostPublicKeyHex
            ) else {
                throw ClientError.invalidAcknowledgment
            }
            switch ack.status {
            case .received, .authenticated, .authorized, .accepted, .sleepRequestIssued, .physicalSleepObserved, .executed:
                return ack
            case .rejected(let reason):
                throw ClientError.commandRejected(reason)
            case .failed(let reason):
                throw ClientError.executionFailed(reason)
            }
        }
    }

    private static func resolveMasterPSK(masterPSK: SymmetricKey?, preSharedKeyHex: String?) -> SymmetricKey? {
        if let masterPSK {
            return masterPSK
        }
        if let hex = preSharedKeyHex, let data = Data(hexString: hex), data.count == 32 {
            return SymmetricKey(data: data)
        }
        return nil
    }

    // MARK: - Dual-Transport Automatic Fallback

    typealias BLECommandExecutor = @Sendable (
        CommandType,
        DeviceIdentity,
        String?,
        SymmetricKey?,
        Bool,
        TimeInterval,
        (@Sendable (ConnectionState) -> Void)?
    ) async throws -> CommandAcknowledgment

    /// Executes an authenticated command using local Wi-Fi first, falling back automatically
    /// to Bluetooth Low Energy when the devices are on different Wi-Fi networks or local discovery times out.
    public func executeCommandWithFallback(
        _ commandType: CommandType,
        to targetMac: DeviceIdentity,
        parameters: [String: String] = [:],
        preSharedKeyHex: String? = nil,
        masterPSK: SymmetricKey? = nil,
        useFreshSession: Bool = true,
        wiFiTimeoutSeconds: TimeInterval = 2.5,
        bleTimeoutSeconds: TimeInterval = 5.0,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> (acknowledgment: CommandAcknowledgment, transport: TransportType) {
        try await executeCommandWithFallback(
            commandType,
            to: targetMac,
            parameters: parameters,
            preSharedKeyHex: preSharedKeyHex,
            masterPSK: masterPSK,
            useFreshSession: useFreshSession,
            wiFiTimeoutSeconds: wiFiTimeoutSeconds,
            bleTimeoutSeconds: bleTimeoutSeconds,
            onStateChange: onStateChange,
            bleCommandExecutor: nil
        )
    }

    func executeCommandWithFallback(
        _ commandType: CommandType,
        to targetMac: DeviceIdentity,
        parameters: [String: String] = [:],
        preSharedKeyHex: String? = nil,
        masterPSK: SymmetricKey? = nil,
        useFreshSession: Bool = true,
        wiFiTimeoutSeconds: TimeInterval = 2.5,
        bleTimeoutSeconds: TimeInterval = 5.0,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil,
        bleCommandExecutor: BLECommandExecutor?
    ) async throws -> (acknowledgment: CommandAcknowledgment, transport: TransportType) {
        let preference = currentTransportPreference()

        // Fast-path: reuse an already-connected, authenticated BLE session for sustained
        // keyboard, system control, and trackpad input when automatic or manual BLE is active.
        if preference != .localWiFi,
           (commandType == .keyboardInput || commandType.isSystemMediaControl || commandType.isTrackpadControl),
           bleCommandExecutor == nil,
           persistentBLEClient.hasActiveAuthenticatedSession(forHostPublicKeyHex: targetMac.publicKeyHex) {
            do {
                let peripheral = try await persistentBLEClient.discoverAndConnect(
                    targetPeerPublicKeyHex: targetMac.publicKeyHex,
                    timeoutSeconds: bleTimeoutSeconds
                )
                let ack = try await persistentBLEClient.sendCommand(
                    commandType,
                    to: peripheral,
                    trustedHost: targetMac,
                    parameters: parameters,
                    preSharedKeyHex: preSharedKeyHex,
                    masterPSK: masterPSK,
                    useFreshSession: useFreshSession,
                    onStateChange: onStateChange
                )
                return (ack, .bluetoothLE)
            } catch let error as ClientError {
                persistentBLEClient.disconnect()
                switch error {
                case .invalidAcknowledgment, .commandRejected, .executionFailed:
                    throw error
                case .macNotFound, .timeout, .connectionFailed:
                    break
                }
            } catch {
                // Transient BLE link blip: attempt one immediate BLE reconnect before
                // falling back to a 2s Wi-Fi Bonjour discovery probe.
                persistentBLEClient.disconnect()
                do {
                    let peripheral = try await persistentBLEClient.discoverAndConnect(
                        targetPeerPublicKeyHex: targetMac.publicKeyHex,
                        timeoutSeconds: min(bleTimeoutSeconds, 3.0)
                    )
                    let ack = try await persistentBLEClient.sendCommand(
                        commandType,
                        to: peripheral,
                        trustedHost: targetMac,
                        parameters: parameters,
                        preSharedKeyHex: preSharedKeyHex,
                        masterPSK: masterPSK,
                        useFreshSession: useFreshSession,
                        onStateChange: onStateChange
                    )
                    return (ack, .bluetoothLE)
                } catch let retryErr as ClientError {
                    persistentBLEClient.disconnect()
                    switch retryErr {
                    case .invalidAcknowledgment, .commandRejected, .executionFailed:
                        throw retryErr
                    case .macNotFound, .timeout, .connectionFailed:
                        break
                    }
                } catch {
                    persistentBLEClient.disconnect()
                }
            }
        }

        // 1. Preferred local TCP transport (skipped when user manually locked Bluetooth LE)
        if preference != .bluetoothLE {
            onStateChange?(.connecting(transport: .localWiFi))
            do {
                let (endpoint, _) = try await discoverMac(
                    serviceType: "_handshake._tcp",
                    targetPeer: targetMac,
                    timeoutSeconds: wiFiTimeoutSeconds,
                    onStateChange: onStateChange
                )
                let ack = try await sendCommand(
                    commandType,
                    to: endpoint,
                    trustedHostPublicKeyHex: targetMac.publicKeyHex,
                    parameters: parameters,
                    preSharedKeyHex: preSharedKeyHex,
                    masterPSK: masterPSK,
                    useFreshSession: useFreshSession,
                    onStateChange: onStateChange
                )
                return (ack, .localWiFi)
            } catch let error as ClientError {
                if preference == .localWiFi {
                    throw error
                }
                // Only an unreachable TCP transport may fall back to BLE in automatic mode.
                switch error {
                case .macNotFound, .timeout, .connectionFailed:
                    break
                case .invalidAcknowledgment, .commandRejected, .executionFailed:
                    throw error
                }
            } catch {
                throw error
            }
        }

        if preference == .localWiFi {
            throw ClientError.macNotFound
        }

        // 2. Bluetooth LE (automatic fallback or explicit manual selection)
        onStateChange?(.connecting(transport: .bluetoothLE))
        if let bleCommandExecutor {
            do {
                let ack = try await bleCommandExecutor(
                    commandType,
                    targetMac,
                    preSharedKeyHex,
                    masterPSK,
                    useFreshSession,
                    bleTimeoutSeconds,
                    onStateChange
                )
                return (ack, .bluetoothLE)
            } catch let error as ClientError {
                throw error
            } catch {
                let reason = "Wi-Fi was unavailable and BLE connection failed: \(error.localizedDescription)"
                onStateChange?(.connectionFailed(reason: reason))
                throw ClientError.connectionFailed(reason)
            }
        }

        do {
            let peripheral = try await persistentBLEClient.discoverAndConnect(
                targetPeerPublicKeyHex: targetMac.publicKeyHex,
                timeoutSeconds: bleTimeoutSeconds
            )
            let ack = try await persistentBLEClient.sendCommand(
                commandType,
                to: peripheral,
                trustedHost: targetMac,
                parameters: parameters,
                preSharedKeyHex: preSharedKeyHex,
                masterPSK: masterPSK,
                useFreshSession: useFreshSession,
                onStateChange: onStateChange
            )
            return (ack, .bluetoothLE)
        } catch let error as ClientError {
            persistentBLEClient.disconnect()
            throw error
        } catch {
            persistentBLEClient.disconnect()
            let reason = "Wi-Fi was unavailable and BLE connection failed: \(error.localizedDescription)"
            onStateChange?(.connectionFailed(reason: reason))
            throw ClientError.connectionFailed(reason)
        }
    }

    /// Transmits an authenticated command to the specified Mac endpoint.
    /// Encrypts, signs, transmits, awaits verified acknowledgment, and releases the connection.
    public func sendCommand(
        _ commandType: CommandType,
        to endpoint: NWEndpoint,
        trustedHostPublicKeyHex: String,
        parameters: [String: String] = [:],
        preSharedKeyHex: String? = nil,
        masterPSK: SymmetricKey? = nil,
        useFreshSession: Bool = true,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> CommandAcknowledgment {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.enableKeepalive = false
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        params.prohibitedInterfaceTypes = [.cellular]
        let connection = NWConnection(to: endpoint, using: params)
        let queue = DispatchQueue(label: "com.handshake.client.dispatch", qos: .userInitiated)

        // Ensure connection is canceled and released upon exit
        defer {
            connection.cancel()
        }

        // 1. Establish connection with timeout
        onStateChange?(.connectingSecurely)
        try await connect(connection: connection, queue: queue, timeoutSeconds: 5.0)

        // 2. Resolve session keys: fresh ephemeral ECDH handshake or fallback
        onStateChange?(.verifyingDevice)
        let sessionKey: SymmetricKey
        let nonceSalt: Data?

        if useFreshSession {
            let resolvedMasterPSK: SymmetricKey?
            if let masterPSK {
                resolvedMasterPSK = masterPSK
            } else if let hex = preSharedKeyHex, let data = Data(hexString: hex), data.count == 32 {
                resolvedMasterPSK = SymmetricKey(data: data)
            } else {
                resolvedMasterPSK = nil
            }
            let session = try await performSessionHandshake(
                connection: connection,
                trustedHostPublicKeyHex: trustedHostPublicKeyHex,
                masterPSK: resolvedMasterPSK
            )
            sessionKey = session.clientToHostKey
            nonceSalt = session.clientToHostNonceSalt
            onStateChange?(.secureConnectionEstablished(peer: session.peer))
        } else {
            do {
                sessionKey = try SecureChannel.resolveSessionKey(
                    preSharedKeyHex: preSharedKeyHex,
                    role: .clientToHost
                )
            } catch {
                onStateChange?(.commandFailed(reason: "Pre-shared key missing or invalid"))
                throw HandshakeClient.ClientError.connectionFailed("Missing or invalid pre-shared key")
            }
            nonceSalt = nil
        }

        // 3. Prepare CommandMessage
        let commandMessage = CommandMessage(
            command: commandType,
            timestamp: Date(),
            validityWindowSeconds: 30.0,
            parameters: parameters
        )

        // 4. Seal envelope
        let seq = await sequenceCounter.nextOutgoing()
        let envelope = try SecureChannel.seal(
            message: commandMessage,
            sequenceNumber: seq,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: trustedHostPublicKeyHex,
            sessionKey: sessionKey,
            nonceSalt: nonceSalt
        )

        // 5. Send framed envelope
        onStateChange?(.sendingCommand(commandType))
        let envelopeData = try JSONEncoder().encode(envelope)
        try await NetworkFraming.send(data: envelopeData, over: connection)

        // Envelope delivered to network socket; host Mac is executing
        onStateChange?(.executingCommand(commandType))

        // 6. Receive framed acknowledgment (bounded timeout)
        let responseData = try await NetworkFraming.receive(from: connection, timeoutSeconds: 15.0)
        let ack = try JSONDecoder().decode(CommandAcknowledgment.self, from: responseData)

        // 7. Verify commandId, timestamp freshness, pinned host identity, and Mac ECDSA signature
        guard Self.verifyAcknowledgment(
            ack,
            expectedCommandId: commandMessage.id,
            expectedHostPublicKeyHex: trustedHostPublicKeyHex
        ) else {
            onStateChange?(.commandFailed(reason: "Invalid Mac cryptographic signature"))
            throw ClientError.invalidAcknowledgment
        }

        // 8. Two-Stage Sleep Handshake:
        if commandType == .sleep && ack.status == .accepted {
            let receiptPlaceholder = CommandReceipt(
                commandId: commandMessage.id,
                clientIdentity: clientIdentity.identity
            )
            let sig = try clientIdentity.sign(data: receiptPlaceholder.signablePayload)
            let signedReceipt = CommandReceipt(
                commandId: commandMessage.id,
                timestampMilliseconds: receiptPlaceholder.timestampMilliseconds,
                clientIdentity: clientIdentity.identity,
                signatureHex: sig.hexString
            )
            let receiptData = try JSONEncoder().encode(signedReceipt)
            try await NetworkFraming.send(data: receiptData, over: connection)
        }

        // 9. Check execution status
        switch ack.status {
        case .received, .authenticated, .authorized, .accepted, .sleepRequestIssued, .physicalSleepObserved, .executed:
            onStateChange?(.commandCompleted(commandType))
            onStateChange?(.commandAccepted(commandType))
            return ack
        case .rejected(let reason):
            onStateChange?(.commandFailed(reason: reason))
            throw ClientError.commandRejected(reason)
        case .failed(let reason):
            onStateChange?(.commandFailed(reason: reason))
            throw ClientError.executionFailed(reason)
        }
    }

    /// Establishes an interactive command session capable of sending multiple commands
    /// sequentially over a single authenticated connection.
    public func openSession(
        to endpoint: NWEndpoint,
        trustedHost: DeviceIdentity,
        preSharedKeyHex: String? = nil,
        useFreshSession: Bool = true,
        timeoutSeconds: TimeInterval = 5.0,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) async throws -> CommandSession {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.enableKeepalive = false
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        params.prohibitedInterfaceTypes = [.cellular]
        let connection = NWConnection(to: endpoint, using: params)
        let queue = DispatchQueue(label: "com.handshake.client.session.\(UUID().uuidString)", qos: .userInitiated)

        onStateChange?(.connectingSecurely)
        try await connect(connection: connection, queue: queue, timeoutSeconds: timeoutSeconds)

        let establishedSession: EstablishedSession?
        if useFreshSession {
            let masterPSK: SymmetricKey?
            if let hex = preSharedKeyHex, let data = Data(hexString: hex), data.count == 32 {
                masterPSK = SymmetricKey(data: data)
            } else {
                masterPSK = nil
            }
            let session = try await performSessionHandshake(
                connection: connection,
                trustedHostPublicKeyHex: trustedHost.publicKeyHex,
                masterPSK: masterPSK
            )
            establishedSession = session
            onStateChange?(.secureConnectionEstablished(peer: session.peer))
        } else {
            establishedSession = nil
            onStateChange?(.secureConnectionEstablished(peer: trustedHost))
        }

        return CommandSession(
            connection: connection,
            clientIdentity: clientIdentity,
            trustedHost: trustedHost,
            preSharedKeyHex: preSharedKeyHex,
            establishedSession: establishedSession,
            sequenceCounter: sequenceCounter,
            onStateChange: onStateChange
        )
    }

    private func connect(
        connection: NWConnection,
        queue: DispatchQueue,
        timeoutSeconds: TimeInterval
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumeState = ResumeLock()

            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if resumeState.takeResume() {
                    connection.cancel()
                    continuation.resume(throwing: ClientError.timeout)
                }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if resumeState.takeResume() {
                        continuation.resume()
                    }
                case .failed(let error):
                    if resumeState.takeResume() {
                        connection.cancel()
                        continuation.resume(throwing: ClientError.connectionFailed(error.localizedDescription))
                    }
                default:
                    break
                }
            }

            connection.start(queue: queue)
        }
    }
}

// MARK: - Interactive Command Session

/// Multi-message command session maintaining an open, authenticated connection for sequential commands.
public final class CommandSession: Sendable {
    private let connection: NWConnection
    private let clientIdentity: CryptoIdentity
    private let trustedHost: DeviceIdentity
    private let preSharedKeyHex: String?
    private let establishedSession: EstablishedSession?
    private let sequenceCounter: SequenceCounter
    private let onStateChange: (@Sendable (ConnectionState) -> Void)?

    public init(
        connection: NWConnection,
        clientIdentity: CryptoIdentity,
        trustedHost: DeviceIdentity,
        preSharedKeyHex: String?,
        establishedSession: EstablishedSession? = nil,
        sequenceCounter: SequenceCounter,
        onStateChange: (@Sendable (ConnectionState) -> Void)? = nil
    ) {
        self.connection = connection
        self.clientIdentity = clientIdentity
        self.trustedHost = trustedHost
        self.preSharedKeyHex = preSharedKeyHex
        self.establishedSession = establishedSession
        self.sequenceCounter = sequenceCounter
        self.onStateChange = onStateChange
    }

    public func sendCommand(_ commandType: CommandType) async throws -> CommandAcknowledgment {
        if let session = establishedSession {
            guard !session.isExpired() else {
                onStateChange?(.commandFailed(reason: "Cryptographic session expired"))
                throw HandshakeClient.ClientError.connectionFailed("Session expired")
            }
        }

        let commandMessage = CommandMessage(
            command: commandType,
            timestamp: Date(),
            validityWindowSeconds: 30.0
        )

        let seq = await sequenceCounter.nextOutgoing()
        let sessionKey: SymmetricKey
        let nonceSalt: Data?
        if let session = establishedSession {
            sessionKey = session.clientToHostKey
            nonceSalt = session.clientToHostNonceSalt
        } else {
            do {
                sessionKey = try SecureChannel.resolveSessionKey(
                    preSharedKeyHex: preSharedKeyHex,
                    role: .clientToHost
                )
            } catch {
                onStateChange?(.commandFailed(reason: "Pre-shared key missing or invalid"))
                throw HandshakeClient.ClientError.connectionFailed("Missing or invalid pre-shared key")
            }
            nonceSalt = nil
        }

        let envelope = try SecureChannel.seal(
            message: commandMessage,
            sequenceNumber: seq,
            senderIdentity: clientIdentity,
            recipientPublicKeyHex: trustedHost.publicKeyHex,
            sessionKey: sessionKey,
            nonceSalt: nonceSalt
        )

        onStateChange?(.sendingCommand(commandType))
        let envelopeData = try JSONEncoder().encode(envelope)
        try await NetworkFraming.send(data: envelopeData, over: connection)

        onStateChange?(.executingCommand(commandType))

        let responseData = try await NetworkFraming.receive(from: connection, timeoutSeconds: 15.0)
        let ack = try JSONDecoder().decode(CommandAcknowledgment.self, from: responseData)

        guard HandshakeClient.verifyAcknowledgment(
            ack,
            expectedCommandId: commandMessage.id,
            expectedHostPublicKeyHex: trustedHost.publicKeyHex
        ) else {
            onStateChange?(.commandFailed(reason: "Invalid Mac cryptographic signature"))
            throw HandshakeClient.ClientError.invalidAcknowledgment
        }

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
            try await NetworkFraming.send(data: receiptData, over: connection)
        }

        switch ack.status {
        case .received, .authenticated, .authorized, .accepted, .sleepRequestIssued, .physicalSleepObserved, .executed:
            onStateChange?(.commandCompleted(commandType))
            onStateChange?(.commandAccepted(commandType))
            return ack
        case .rejected(let reason):
            onStateChange?(.commandFailed(reason: reason))
            throw HandshakeClient.ClientError.commandRejected(reason)
        case .failed(let reason):
            onStateChange?(.commandFailed(reason: reason))
            throw HandshakeClient.ClientError.executionFailed(reason)
        }
    }

    public func close() {
        connection.cancel()
    }

    deinit {
        connection.cancel()
    }
}

// MARK: - Thread-safe Atomic Continuation Helper

private final class ResumeLock: @unchecked Sendable {
    private let lock = NSLock()
    private var isResumed = false

    func takeResume() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if !isResumed {
            isResumed = true
            return true
        }
        return false
    }
}

// MARK: - Persistent Trackpad Session Coordinator

private actor PersistentTrackpadSessionCoordinator {
    struct WiFiSessionState {
        let epoch: UInt64
        let connection: NWConnection
        let endpoint: NWEndpoint
        let hostPublicKeyHex: String
        let session: EstablishedSession
        let sequenceCounter: SequenceCounter
    }

    private var wifiState: WiFiSessionState?
    private var wifiEpoch: UInt64 = 0
    private var inFlightBLETask: Task<Bool, Never>?
    private var inFlightWiFiTask: Task<Void, Error>?
    private var inFlightWiFiHostKeyHex: String?
    private var inFlightWiFiWaiters: Int = 0

    func withSerializedBLEEstablish(_ operation: @escaping @Sendable () async -> Bool) async -> Bool {
        if let existing = inFlightBLETask {
            return await existing.value
        }
        let task = Task {
            await operation()
        }
        inFlightBLETask = task
        let result = await task.value
        inFlightBLETask = nil
        return result
    }

    func withSerializedWiFiEstablish(
        forHostPublicKeyHex hostKeyHex: String,
        operation: @escaping @Sendable () async throws -> Void
    ) async throws {
        try Task.checkCancellation()
        let normalized = hostKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if hasActiveWiFiSession(forHostPublicKeyHex: normalized) {
            print("[TrackpadDiag][Client] ensurePersistentWiFi stage=reused")
            return
        }
        let task: Task<Void, Error>
        if let existing = inFlightWiFiTask, inFlightWiFiHostKeyHex == normalized {
            task = existing
        } else {
            inFlightWiFiTask?.cancel()
            let created = Task {
                try await operation()
            }
            inFlightWiFiTask = created
            inFlightWiFiHostKeyHex = normalized
            inFlightWiFiWaiters = 0
            task = created
        }

        inFlightWiFiWaiters += 1
        defer {
            inFlightWiFiWaiters = max(0, inFlightWiFiWaiters - 1)
            if inFlightWiFiWaiters == 0, inFlightWiFiHostKeyHex == normalized {
                inFlightWiFiTask = nil
                inFlightWiFiHostKeyHex = nil
            }
        }

        try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            Task {
                await self.handleWiFiWaiterCancelled(forHostPublicKeyHex: normalized)
            }
        }
    }

    private func handleWiFiWaiterCancelled(forHostPublicKeyHex normalized: String) {
        guard inFlightWiFiHostKeyHex == normalized else { return }
        if inFlightWiFiWaiters <= 1 {
            inFlightWiFiTask?.cancel()
        }
    }

    func hasActiveWiFiSession(forHostPublicKeyHex hostKeyHex: String) -> Bool {
        let normalized = hostKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let state = wifiState,
              state.hostPublicKeyHex == normalized,
              !state.session.isExpired(),
              state.connection.state == .ready else {
            return false
        }
        return true
    }

    func ensureWiFiSession(
        endpoint: NWEndpoint,
        trustedHostPublicKeyHex: String,
        timeoutSeconds: TimeInterval,
        connector: @Sendable (NWConnection, DispatchQueue, TimeInterval) async throws -> Void,
        handshaker: @Sendable (NWConnection, String) async throws -> EstablishedSession
    ) async throws {
        try Task.checkCancellation()
        let normalized = trustedHostPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let state = wifiState,
           state.hostPublicKeyHex == normalized,
           !state.session.isExpired(),
           state.connection.state == .ready {
            print("[TrackpadDiag][Client] persistent_wifi stage=reused")
            return
        }

        disconnectWiFiStateOnly()
        wifiEpoch &+= 1
        let myEpoch = wifiEpoch

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.enableKeepalive = true
        tcpOptions.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        params.prohibitedInterfaceTypes = [.cellular]
        let connection = NWConnection(to: endpoint, using: params)
        let queue = DispatchQueue(label: "com.handshake.client.trackpad.wifi", qos: .userInteractive)

        do {
            try await connector(connection, queue, timeoutSeconds)
            try Task.checkCancellation()
            guard myEpoch == wifiEpoch else {
                connection.cancel()
                throw CancellationError()
            }
            print("[TrackpadDiag][Client] wifi_tcp_ready")

            let session = try await handshaker(connection, trustedHostPublicKeyHex)
            try Task.checkCancellation()
            guard myEpoch == wifiEpoch else {
                connection.cancel()
                throw CancellationError()
            }

            wifiState = WiFiSessionState(
                epoch: myEpoch,
                connection: connection,
                endpoint: endpoint,
                hostPublicKeyHex: normalized,
                session: session,
                sequenceCounter: SequenceCounter()
            )
            print("[TrackpadDiag][Client] wifi_session_stored")
        } catch {
            connection.cancel()
            if wifiState?.epoch == myEpoch {
                wifiState = nil
            }
            print("[TrackpadDiag][Client] wifi_session_failed reason=\(error.localizedDescription)")
            throw error
        }
    }

    func sendOnWiFiSession(
        trustedHostPublicKeyHex: String,
        operation: (WiFiSessionState) async throws -> CommandAcknowledgment
    ) async throws -> CommandAcknowledgment {
        let normalized = trustedHostPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let state = wifiState,
              state.hostPublicKeyHex == normalized,
              !state.session.isExpired() else {
            disconnectWiFiStateOnly()
            throw HandshakeClient.ClientError.connectionFailed("Persistent Wi-Fi session unavailable")
        }
        let capturedEpoch = state.epoch
        do {
            return try await operation(state)
        } catch let clientErr as HandshakeClient.ClientError {
            switch clientErr {
            case .commandRejected, .executionFailed:
                throw clientErr
            case .invalidAcknowledgment, .macNotFound, .timeout, .connectionFailed:
                disconnectWiFiIfEpoch(capturedEpoch)
                throw clientErr
            }
        } catch {
            disconnectWiFiIfEpoch(capturedEpoch)
            throw error
        }
    }

    func disconnectWiFi() {
        inFlightWiFiTask?.cancel()
        inFlightWiFiTask = nil
        inFlightWiFiHostKeyHex = nil
        disconnectWiFiStateOnly()
    }

    private func disconnectWiFiStateOnly() {
        wifiEpoch &+= 1
        if let state = wifiState {
            state.connection.cancel()
            wifiState = nil
            print("[TrackpadDiag][Client] persistent_wifi stage=disconnected")
        }
    }

    private func disconnectWiFiIfEpoch(_ epoch: UInt64) {
        if let state = wifiState, state.epoch == epoch {
            wifiEpoch &+= 1
            state.connection.cancel()
            wifiState = nil
            print("[TrackpadDiag][Client] persistent_wifi stage=disconnected")
        }
    }
}
