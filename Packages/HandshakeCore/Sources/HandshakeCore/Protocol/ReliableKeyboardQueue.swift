import Foundation

/// Explicit keyboard transport state exposed to the iOS Remote Keyboard UI.
public enum KeyboardTransportState: Equatable, Sendable {
    case connected(TransportType)
    case temporarilyCongested
    case reconnecting
    case authenticated(TransportType)
    case resumingQueuedInput(pendingCount: Int)
    case unavailable(String)

    public var isHealthy: Bool {
        switch self {
        case .connected, .authenticated, .resumingQueuedInput:
            return true
        case .temporarilyCongested, .reconnecting, .unavailable:
            return false
        }
    }
}

/// Ordered, lossless keyboard command queue with single-in-flight tracking,
/// bounded coalescing, and explicit reconnection/recovery state.
public struct ReliableKeyboardQueue: Sendable {
    public static let defaultMaxQueueDepth: Int = 512
    public static let defaultMaxBatchLength: Int = 12
    public static let defaultMaxConfirmedTextLength: Int = 100_000

    public let maxQueueDepth: Int
    public let maxBatchLength: Int
    public let maxConfirmedTextLength: Int

    public private(set) var pendingQueue: [KeyboardPayload] = []
    public private(set) var inFlightPayload: KeyboardPayload?
    public private(set) var confirmedText: String = ""
    public private(set) var transportState: KeyboardTransportState = .unavailable("Not connected")
    public private(set) var consecutiveTransientFailures: Int = 0
    public private(set) var didOverflow: Bool = false

    public init(
        maxQueueDepth: Int = ReliableKeyboardQueue.defaultMaxQueueDepth,
        maxBatchLength: Int = ReliableKeyboardQueue.defaultMaxBatchLength,
        maxConfirmedTextLength: Int = ReliableKeyboardQueue.defaultMaxConfirmedTextLength
    ) {
        self.maxQueueDepth = max(1, maxQueueDepth)
        self.maxBatchLength = max(1, maxBatchLength)
        self.maxConfirmedTextLength = max(256, maxConfirmedTextLength)
    }

    public var pendingEventCount: Int {
        pendingQueue.count + (inFlightPayload != nil ? 1 : 0)
    }

    public var hasPendingWork: Bool {
        inFlightPayload != nil || !pendingQueue.isEmpty
    }

    public var pendingCharacterCount: Int {
        let inFlightChars = (inFlightPayload?.action == .insert && inFlightPayload?.modifiers.isEmpty == true)
            ? (inFlightPayload?.text?.count ?? 0)
            : 0
        let queuedChars = pendingQueue.reduce(0) { partial, item in
            guard item.action == .insert, item.modifiers.isEmpty else { return partial }
            return partial + (item.text?.count ?? 0)
        }
        return inFlightChars + queuedChars
    }

    /// Enqueues a new keyboard payload. If the queue reaches `maxQueueDepth`,
    /// adjacent modifier-free `.insert` events in `pendingQueue` are compacted
    /// up to `maxBatchLength` characters. Never mutates `inFlightPayload`.
    @discardableResult
    public mutating func enqueue(_ payload: KeyboardPayload) -> Bool {
        if pendingQueue.count >= maxQueueDepth {
            coalescePendingInserts()
        }
        guard pendingQueue.count < maxQueueDepth else {
            didOverflow = true
            transportState = .temporarilyCongested
            return false
        }
        didOverflow = false
        pendingQueue.append(payload)
        return true
    }

    /// Returns the next payload to transmit.
    /// If `inFlightPayload` is still awaiting confirmation after a transient failure
    /// or uncertain ACK, returns that exact payload verbatim so Mac-side sequence
    /// deduplication prevents duplicate execution and preserves exact ordering.
    public mutating func nextPayloadToSend() -> KeyboardPayload? {
        if let existing = inFlightPayload {
            return existing
        }
        guard !pendingQueue.isEmpty else { return nil }

        var nextEvent = pendingQueue.removeFirst()
        if nextEvent.action == .insert, nextEvent.modifiers.isEmpty {
            var combinedText = nextEvent.text ?? ""
            while combinedText.count < maxBatchLength,
                  !pendingQueue.isEmpty,
                  let head = pendingQueue.first,
                  head.action == .insert,
                  head.modifiers.isEmpty,
                  combinedText.count + (head.text?.count ?? 0) <= maxBatchLength {
                let candidate = pendingQueue.removeFirst()
                if let addText = candidate.text {
                    combinedText.append(addText)
                }
                nextEvent = KeyboardPayload(
                    action: .insert,
                    text: combinedText,
                    sequenceNumber: candidate.sequenceNumber,
                    sessionId: candidate.sessionId
                )
            }
        }
        inFlightPayload = nextEvent
        return nextEvent
    }

    /// Marks the current `inFlightPayload` as acknowledged by the Mac.
    /// Appends/deletes `confirmedText` only upon confirmed execution/acceptance.
    public mutating func markInFlightAcknowledged(
        status: CommandAcknowledgment.ExecutionStatus,
        transport: TransportType
    ) {
        guard let completed = inFlightPayload else { return }
        inFlightPayload = nil
        consecutiveTransientFailures = 0

        switch status {
        case .executed, .accepted:
            applyConfirmedText(for: completed)
            if pendingQueue.isEmpty {
                transportState = .connected(transport)
            } else {
                transportState = .resumingQueuedInput(pendingCount: pendingQueue.count)
            }
        case .rejected(let reason), .failed(let reason):
            transportState = .unavailable(reason)
        default:
            transportState = .connected(transport)
        }
    }

    /// Records a transient link/timeout failure for `inFlightPayload`.
    /// Preserves `inFlightPayload` and `pendingQueue` intact for ordered retry.
    public mutating func markInFlightTransientFailure() {
        consecutiveTransientFailures += 1
        transportState = consecutiveTransientFailures <= 1 ? .temporarilyCongested : .reconnecting
    }

    /// Records a terminal authentication/protocol rejection, clearing queued state.
    public mutating func markTerminalRejection(_ reason: String) {
        inFlightPayload = nil
        pendingQueue.removeAll()
        consecutiveTransientFailures = 0
        transportState = .unavailable(reason)
    }

    /// Updates transport state when an authenticated channel is established before resuming.
    public mutating func markAuthenticated(transport: TransportType) {
        if hasPendingWork {
            transportState = .resumingQueuedInput(pendingCount: pendingEventCount)
        } else {
            transportState = .authenticated(transport)
        }
    }

    public mutating func clearConfirmedText() {
        confirmedText = ""
    }

    public mutating func resetAll() {
        pendingQueue.removeAll()
        inFlightPayload = nil
        consecutiveTransientFailures = 0
        didOverflow = false
        transportState = .unavailable("Disconnected")
    }

    /// Read-only presentation snapshot for the Focused Input Stream UI.
    /// Logically combines `deliveredText + inFlightText + queuedText` without
    /// mutating the queue or duplicating in-flight content.
    public struct PresentationSnapshot: Equatable, Sendable {
        public let deliveredText: String
        public let inFlightText: String
        public let queuedText: String
        public let pendingCharacterCount: Int
        public let transportState: KeyboardTransportState

        public var combinedText: String {
            deliveredText + inFlightText + queuedText
        }

        public var isEmpty: Bool {
            deliveredText.isEmpty && inFlightText.isEmpty && queuedText.isEmpty
        }

        public init(
            deliveredText: String = "",
            inFlightText: String = "",
            queuedText: String = "",
            pendingCharacterCount: Int = 0,
            transportState: KeyboardTransportState = .unavailable("Not connected")
        ) {
            self.deliveredText = deliveredText
            self.inFlightText = inFlightText
            self.queuedText = queuedText
            self.pendingCharacterCount = pendingCharacterCount
            self.transportState = transportState
        }
    }

    /// Produces a read-only snapshot of delivered, in-flight, and pending queued text.
    /// Does not mutate `pendingQueue`, `inFlightPayload`, or `confirmedText`.
    public func presentationSnapshot() -> PresentationSnapshot {
        let inFlightText: String
        if let inFlight = inFlightPayload, inFlight.action == .insert, inFlight.modifiers.isEmpty {
            inFlightText = inFlight.text ?? ""
        } else {
            inFlightText = ""
        }

        var queuedText = ""
        for item in pendingQueue {
            guard item.modifiers.isEmpty else { continue }
            switch item.action {
            case .insert:
                if let text = item.text, !text.isEmpty {
                    queuedText.append(text)
                }
            case .delete:
                let count = min(item.deleteCount, queuedText.count)
                if count > 0 {
                    queuedText.removeLast(count)
                }
            default:
                break
            }
        }

        return PresentationSnapshot(
            deliveredText: confirmedText,
            inFlightText: inFlightText,
            queuedText: queuedText,
            pendingCharacterCount: pendingCharacterCount,
            transportState: transportState
        )
    }

    /// Recommended retry backoff in nanoseconds for transient failures.
    public func retryDelayNanoseconds() -> UInt64 {
        switch consecutiveTransientFailures {
        case 0:
            return 0
        case 1:
            return 250_000_000 // 250ms
        case 2:
            return 500_000_000 // 500ms
        default:
            return 1_000_000_000 // 1s cap
        }
    }

    private mutating func coalescePendingInserts() {
        var compacted: [KeyboardPayload] = []
        compacted.reserveCapacity(pendingQueue.count)
        for item in pendingQueue {
            if item.action == .insert, item.modifiers.isEmpty,
               let prev = compacted.last, prev.action == .insert, prev.modifiers.isEmpty,
               let prevText = prev.text, let itemText = item.text,
               prevText.count + itemText.count <= maxBatchLength {
                compacted[compacted.count - 1] = KeyboardPayload(
                    action: .insert,
                    text: prevText + itemText,
                    sequenceNumber: item.sequenceNumber,
                    sessionId: item.sessionId
                )
            } else {
                compacted.append(item)
            }
        }
        pendingQueue = compacted
    }

    private mutating func applyConfirmedText(for payload: KeyboardPayload) {
        guard payload.modifiers.isEmpty else { return }
        switch payload.action {
        case .insert:
            if let text = payload.text, !text.isEmpty {
                confirmedText.append(text)
                if confirmedText.count > maxConfirmedTextLength {
                    let overflow = confirmedText.count - maxConfirmedTextLength
                    confirmedText.removeFirst(overflow)
                }
            }
        case .delete:
            let count = min(payload.deleteCount, confirmedText.count)
            if count > 0 {
                confirmedText.removeLast(count)
            }
        default:
            break
        }
    }
}

/// Pure scroll-follow state helper for the Focused Input Stream UI.
public struct InputStreamScrollState: Equatable, Sendable {
    public private(set) var isAutoFollowEnabled: Bool = true

    public init(isAutoFollowEnabled: Bool = true) {
        self.isAutoFollowEnabled = isAutoFollowEnabled
    }

    /// Updates auto-follow mode based on whether the bottom anchor is within
    /// `tolerance` points of the visible viewport bottom.
    public mutating func updateViewportMetrics(
        bottomMaxY: CGFloat,
        viewportHeight: CGFloat,
        tolerance: CGFloat = 20
    ) {
        guard viewportHeight > 0 else { return }
        isAutoFollowEnabled = bottomMaxY <= (viewportHeight + tolerance)
    }

    public mutating func pauseAutoFollow() {
        isAutoFollowEnabled = false
    }

    public mutating func resumeAutoFollow() {
        isAutoFollowEnabled = true
    }
}
