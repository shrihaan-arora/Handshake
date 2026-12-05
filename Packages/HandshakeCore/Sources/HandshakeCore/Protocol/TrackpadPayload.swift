import Foundation

/// High-frequency and reliable trackpad interaction payload.
/// Uses compact parameter keys to minimize BLE ATT fragmentation.
public struct TrackpadPayload: Codable, Sendable, Equatable {
    public static let maxMoveDelta: Double = 500.0
    public static let maxScrollDelta: Double = 200.0

    public enum Action: String, Codable, Sendable, CaseIterable {
        case moveRelative = "m"
        case scroll = "s"
        case buttonDown = "bd"
        case buttonUp = "bu"
        case click = "c"
        case releaseAllButtons = "ra"
        case missionControl = "mc"
        case spaceLeft = "sl"
        case spaceRight = "sr"

        public var isSystemGesture: Bool {
            switch self {
            case .missionControl, .spaceLeft, .spaceRight:
                return true
            case .moveRelative, .scroll, .buttonDown, .buttonUp, .click, .releaseAllButtons:
                return false
            }
        }
    }

    public enum MouseButton: String, Codable, Sendable, CaseIterable, Hashable {
        case left = "l"
        case right = "r"
    }

    public let action: Action
    public let dx: Double
    public let dy: Double
    public let scrollX: Double
    public let scrollY: Double
    public let button: MouseButton?
    public let sequenceNumber: UInt64
    public let sessionId: String
    public let captureTimestampNs: UInt64

    public init(
        action: Action,
        dx: Double = 0,
        dy: Double = 0,
        scrollX: Double = 0,
        scrollY: Double = 0,
        button: MouseButton? = nil,
        sequenceNumber: UInt64 = 0,
        sessionId: String = "",
        captureTimestampNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    ) {
        self.action = action
        self.dx = Self.clamp(dx, limit: Self.maxMoveDelta)
        self.dy = Self.clamp(dy, limit: Self.maxMoveDelta)
        self.scrollX = Self.clamp(scrollX, limit: Self.maxScrollDelta)
        self.scrollY = Self.clamp(scrollY, limit: Self.maxScrollDelta)
        self.button = button
        self.sequenceNumber = sequenceNumber
        self.sessionId = sessionId
        self.captureTimestampNs = captureTimestampNs
    }

    public static func clamp(_ value: Double, limit: Double) -> Double {
        guard value.isFinite else { return 0 }
        return min(max(value, -limit), limit)
    }

    /// Encodes into compact parameter dictionary for CommandMessage.parameters.
    public func toParameters() -> [String: String] {
        var params: [String: String] = [
            "tp_a": action.rawValue,
            "tp_seq": String(sequenceNumber),
            "tp_sid": sessionId
        ]
        if captureTimestampNs > 0 {
            params["tp_ts"] = String(captureTimestampNs)
        }
        switch action {
        case .moveRelative:
            params["tp_x"] = String(format: "%.2f", dx)
            params["tp_y"] = String(format: "%.2f", dy)
        case .scroll:
            params["tp_sx"] = String(format: "%.2f", scrollX)
            params["tp_sy"] = String(format: "%.2f", scrollY)
        case .buttonDown, .buttonUp, .click:
            if let button {
                params["tp_b"] = button.rawValue
            }
        case .releaseAllButtons, .missionControl, .spaceLeft, .spaceRight:
            break
        }
        return params
    }

    /// Validates and decodes a TrackpadPayload from CommandMessage.parameters.
    /// Rejects missing actions, non-finite numbers, missing required buttons, and out-of-range values.
    public static func from(parameters: [String: String]) -> TrackpadPayload? {
        guard let actionRaw = parameters["tp_a"],
              let action = Action(rawValue: actionRaw),
              let seqStr = parameters["tp_seq"],
              let seq = UInt64(seqStr),
              let sessionId = parameters["tp_sid"],
              !sessionId.isEmpty else {
            return nil
        }

        let captureTs = parameters["tp_ts"].flatMap(UInt64.init) ?? 0

        var dx = 0.0
        var dy = 0.0
        var sx = 0.0
        var sy = 0.0
        var button: MouseButton? = nil

        switch action {
        case .moveRelative:
            guard let xStr = parameters["tp_x"], let yStr = parameters["tp_y"],
                  let parsedX = Double(xStr), let parsedY = Double(yStr),
                  parsedX.isFinite, parsedY.isFinite else {
                return nil
            }
            dx = clamp(parsedX, limit: maxMoveDelta)
            dy = clamp(parsedY, limit: maxMoveDelta)
        case .scroll:
            guard let sxStr = parameters["tp_sx"], let syStr = parameters["tp_sy"],
                  let parsedSX = Double(sxStr), let parsedSY = Double(syStr),
                  parsedSX.isFinite, parsedSY.isFinite else {
                return nil
            }
            sx = clamp(parsedSX, limit: maxScrollDelta)
            sy = clamp(parsedSY, limit: maxScrollDelta)
        case .buttonDown, .buttonUp, .click:
            guard let bStr = parameters["tp_b"], let parsedB = MouseButton(rawValue: bStr) else {
                return nil
            }
            button = parsedB
        case .releaseAllButtons, .missionControl, .spaceLeft, .spaceRight:
            break
        }

        return TrackpadPayload(
            action: action,
            dx: dx,
            dy: dy,
            scrollX: sx,
            scrollY: sy,
            button: button,
            sequenceNumber: seq,
            sessionId: sessionId,
            captureTimestampNs: captureTs
        )
    }
}

/// Latest-state accumulator for relative cursor movement and scroll deltas.
/// Prevents stale movement queues from building up over BLE.
public struct TrackpadMotionCoalescer: Sendable {
    public private(set) var pendingDX: Double = 0
    public private(set) var pendingDY: Double = 0
    public private(set) var pendingScrollX: Double = 0
    public private(set) var pendingScrollY: Double = 0
    public private(set) var lastTouchCaptureNs: UInt64 = 0
    public private(set) var coalescedSampleCount: Int = 0

    public init() {}

    public var hasPendingMove: Bool {
        abs(pendingDX) >= 0.05 || abs(pendingDY) >= 0.05
    }

    public var hasPendingScroll: Bool {
        abs(pendingScrollX) >= 0.05 || abs(pendingScrollY) >= 0.05
    }

    public mutating func accumulateMove(dx: Double, dy: Double, captureNs: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        guard dx.isFinite, dy.isFinite else { return }
        if hasPendingMove {
            coalescedSampleCount &+= 1
        }
        pendingDX = TrackpadPayload.clamp(pendingDX + dx, limit: TrackpadPayload.maxMoveDelta)
        pendingDY = TrackpadPayload.clamp(pendingDY + dy, limit: TrackpadPayload.maxMoveDelta)
        lastTouchCaptureNs = captureNs
    }

    public mutating func accumulateScroll(sx: Double, sy: Double, captureNs: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        guard sx.isFinite, sy.isFinite else { return }
        if hasPendingScroll {
            coalescedSampleCount &+= 1
        }
        pendingScrollX = TrackpadPayload.clamp(pendingScrollX + sx, limit: TrackpadPayload.maxScrollDelta)
        pendingScrollY = TrackpadPayload.clamp(pendingScrollY + sy, limit: TrackpadPayload.maxScrollDelta)
        lastTouchCaptureNs = captureNs
    }

    public mutating func drainMove() -> (dx: Double, dy: Double, captureNs: UInt64)? {
        guard hasPendingMove else { return nil }
        let result = (pendingDX, pendingDY, lastTouchCaptureNs)
        pendingDX = 0
        pendingDY = 0
        return result
    }

    public mutating func drainScroll() -> (sx: Double, sy: Double, captureNs: UInt64)? {
        guard hasPendingScroll else { return nil }
        let result = (pendingScrollX, pendingScrollY, lastTouchCaptureNs)
        pendingScrollX = 0
        pendingScrollY = 0
        return result
    }

    public mutating func reset() {
        pendingDX = 0
        pendingDY = 0
        pendingScrollX = 0
        pendingScrollY = 0
        lastTouchCaptureNs = 0
        coalescedSampleCount = 0
    }
}

/// Velocity-adaptive pointer acceleration curve for iPhone-to-Mac trackpad motion.
/// Keeps slow movements precise while accelerating normal and fast swipes smoothly,
/// scaling both axes identically to preserve diagonal trajectory.
public struct TrackpadPointerAccelerator: Sendable {
    private var lastSampleTimestampNs: UInt64 = 0

    public init() {}

    public mutating func reset() {
        lastSampleTimestampNs = 0
    }

    public static func gain(forSpeedPtPerSec speed: Double, sensitivity: Double) -> Double {
        let clampedSensitivity = min(max(sensitivity, 0.25), 5.0)
        guard speed.isFinite, speed > 0 else {
            return 0.70 * clampedSensitivity
        }

        func smoothstep(_ edge0: Double, _ edge1: Double, _ x: Double) -> Double {
            let t = min(max((x - edge0) / (edge1 - edge0), 0.0), 1.0)
            return t * t * (3.0 - 2.0 * t)
        }

        let curveMultiplier: Double
        if speed <= 60.0 {
            curveMultiplier = 0.70
        } else if speed <= 400.0 {
            let u = smoothstep(60.0, 400.0, speed)
            curveMultiplier = 0.70 + (2.05 - 0.70) * u
        } else if speed <= 1400.0 {
            let u = smoothstep(400.0, 1400.0, speed)
            curveMultiplier = 2.05 + (3.60 - 2.05) * u
        } else {
            curveMultiplier = 3.60
        }

        return curveMultiplier * clampedSensitivity
    }

    public mutating func accelerate(
        dx: Double,
        dy: Double,
        sensitivity: Double,
        timestampNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    ) -> (dx: Double, dy: Double) {
        guard dx.isFinite, dy.isFinite else { return (0, 0) }
        let dtSeconds: Double
        if lastSampleTimestampNs == 0 || timestampNs <= lastSampleTimestampNs {
            dtSeconds = 1.0 / 60.0
        } else {
            let rawDt = Double(timestampNs &- lastSampleTimestampNs) / 1_000_000_000.0
            dtSeconds = min(max(rawDt, 0.002), 0.05)
        }
        lastSampleTimestampNs = timestampNs

        let distance = hypot(dx, dy)
        let speed = distance / dtSeconds
        let g = Self.gain(forSpeedPtPerSec: speed, sensitivity: sensitivity)
        return (dx * g, dy * g)
    }
}

/// Privacy-safe monotonic latency collector for trackpad stages (p50, p95, p99 in ms).
public final class TrackpadPerfMetrics: @unchecked Sendable {
    public struct PercentileSummary: Equatable, Sendable {
        public let count: Int
        public let p50Ms: Double
        public let p95Ms: Double
        public let p99Ms: Double
    }

    private let lock = NSLock()
    private var samplesMs: [Double] = []
    private let maxSamples: Int

    public init(maxSamples: Int = 512) {
        self.maxSamples = max(16, maxSamples)
    }

    public func record(durationNs: UInt64) {
        let ms = Double(durationNs) / 1_000_000.0
        guard ms.isFinite, ms >= 0 else { return }
        lock.lock()
        samplesMs.append(ms)
        if samplesMs.count > maxSamples {
            samplesMs.removeFirst(samplesMs.count - maxSamples)
        }
        lock.unlock()
    }

    public func summary() -> PercentileSummary {
        lock.lock()
        let sorted = samplesMs.sorted()
        lock.unlock()
        guard !sorted.isEmpty else {
            return PercentileSummary(count: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0)
        }
        func percentile(_ p: Double) -> Double {
            let idx = min(sorted.count - 1, Int(Double(sorted.count - 1) * p))
            return sorted[idx]
        }
        return PercentileSummary(
            count: sorted.count,
            p50Ms: percentile(0.50),
            p95Ms: percentile(0.95),
            p99Ms: percentile(0.99)
        )
    }

    public func reset() {
        lock.lock()
        samplesMs.removeAll()
        lock.unlock()
    }
}

/// Pure, single-fire multi-touch system gesture recognizer for 3-finger and 4-finger swipes.
/// Keeps 1-finger movement and 2-finger scrolling untouched while requiring deliberate distance,
/// axis dominance, and velocity thresholds to trigger Mission Control or Space switching once per gesture.
public struct TrackpadMultiTouchGestureDetector: Sendable {
    public static let missionControlMinUpwardTravelPt: Double = 55.0
    public static let spaceSwitchMinHorizontalTravelPt: Double = 60.0
    public static let axisDominanceRatio: Double = 1.6
    public static let minVelocityPtPerSec: Double = 180.0

    private var trackedFingerCount: Int = 0
    private var anchorX: Double = 0
    private var anchorY: Double = 0
    private var anchorTimestampNs: UInt64 = 0
    private var hasFiredInCurrentTouchSession: Bool = false

    public init() {}

    public mutating func reset() {
        trackedFingerCount = 0
        anchorX = 0
        anchorY = 0
        anchorTimestampNs = 0
        hasFiredInCurrentTouchSession = false
    }

    public mutating func update(
        fingerCount: Int,
        centroidX: Double,
        centroidY: Double,
        timestampNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    ) -> TrackpadPayload.Action? {
        guard fingerCount >= 3, centroidX.isFinite, centroidY.isFinite else {
            if fingerCount == 0 {
                reset()
            }
            return nil
        }

        if hasFiredInCurrentTouchSession {
            return nil
        }

        // Re-anchor whenever the active multi-finger count changes (e.g. 3rd or 4th finger lands).
        if trackedFingerCount != fingerCount || anchorTimestampNs == 0 {
            trackedFingerCount = fingerCount
            anchorX = centroidX
            anchorY = centroidY
            anchorTimestampNs = timestampNs
            return nil
        }

        let dx = centroidX - anchorX
        let dy = centroidY - anchorY
        let dtSeconds = max(Double(timestampNs &- anchorTimestampNs) / 1_000_000_000.0, 0.008)

        if fingerCount == 3 {
            // In UIKit coordinates, upward swipe produces negative dy.
            let upwardDistance = -dy
            let upwardVelocity = upwardDistance / dtSeconds
            if upwardDistance >= Self.missionControlMinUpwardTravelPt,
               upwardDistance >= abs(dx) * Self.axisDominanceRatio,
               upwardVelocity >= Self.minVelocityPtPerSec {
                hasFiredInCurrentTouchSession = true
                return .missionControl
            }
        } else if fingerCount >= 4 {
            let absDX = abs(dx)
            let horizontalVelocity = absDX / dtSeconds
            if absDX >= Self.spaceSwitchMinHorizontalTravelPt,
               absDX >= abs(dy) * Self.axisDominanceRatio,
               horizontalVelocity >= Self.minVelocityPtPerSec {
                hasFiredInCurrentTouchSession = true
                return dx < 0 ? .spaceLeft : .spaceRight
            }
        }

        return nil
    }
}
