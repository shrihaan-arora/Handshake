#if os(macOS)
import Foundation
import AppKit
import CoreGraphics
import ApplicationServices

/// Dedicated macOS trackpad event injector using native CoreGraphics mouse and scroll events.
/// Strictly enforces `AXIsProcessTrusted()`, maintains held button state for dragging,
/// deduplicates reliable button events by (sessionId, sequenceNumber), and supports
/// fail-safe `releaseAllButtons()` on disconnect or cancellation.
public actor MacTrackpadInjector {
    public enum InjectionResult: Sendable, Equatable {
        case executed
        case duplicateIgnored(UInt64)
        case permissionDenied(String)
        case failed(String)

        public var isSuccess: Bool {
            switch self {
            case .executed, .duplicateIgnored:
                return true
            case .permissionDenied, .failed:
                return false
            }
        }
    }

    public typealias CustomTrackpadHandler = @Sendable (TrackpadPayload) -> Bool
    public typealias AccessibilityChecker = @Sendable () -> Bool

    private let customHandler: CustomTrackpadHandler?
    private let accessibilityChecker: AccessibilityChecker
    private var lastSessionId: String?
    private var lastReliableSequence: UInt64 = 0
    private var lastMotionSequence: UInt64 = 0
    private var heldButtons: Set<TrackpadPayload.MouseButton> = []
    private var cachedDesktopBounds: CGRect = .null
    private var cachedDesktopBoundsTimestampNs: UInt64 = 0
    private let cachedEventSource: CGEventSource?
    private var cachedAXTrusted: Bool = false
    private var cachedAXTrustedTimestampNs: UInt64 = 0
    private var pendingDeltaX: Double = 0
    private var pendingDeltaY: Double = 0
    public let metrics = TrackpadPerfMetrics()
    private var injectedCount: Int = 0

    public init(
        customHandler: CustomTrackpadHandler? = nil,
        accessibilityChecker: @escaping AccessibilityChecker = { AXIsProcessTrusted() }
    ) {
        self.customHandler = customHandler
        self.accessibilityChecker = accessibilityChecker
        self.cachedEventSource = (customHandler == nil) ? CGEventSource(stateID: .combinedSessionState) : nil
    }

    public func currentHeldButtons() -> Set<TrackpadPayload.MouseButton> {
        heldButtons
    }

    public func currentLastReliableSequence() -> UInt64 {
        lastReliableSequence
    }

    public func currentInjectedCount() -> Int {
        injectedCount
    }

    private func isAccessibilityAuthorized() -> Bool {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        if cachedAXTrusted && (nowNs &- cachedAXTrustedTimestampNs) < 1_000_000_000 {
            return true
        }
        let trusted = accessibilityChecker()
        cachedAXTrusted = trusted
        cachedAXTrustedTimestampNs = nowNs
        return trusted
    }

    public func inject(payload: TrackpadPayload) -> InjectionResult {
        let injectStartNs = DispatchTime.now().uptimeNanoseconds

        if customHandler == nil, !isAccessibilityAuthorized() {
            heldButtons.removeAll()
            print("[TrackpadDiag][Injector] permission_denied axTrusted=false action=\(payload.action.rawValue) seq=\(payload.sequenceNumber)")
            return .permissionDenied("Mac requires Accessibility permission to control the cursor. Grant permission in System Settings > Privacy & Security > Accessibility.")
        }

        if payload.sessionId != lastSessionId {
            lastSessionId = payload.sessionId
            lastReliableSequence = 0
            lastMotionSequence = 0
            pendingDeltaX = 0
            pendingDeltaY = 0
        }

        let isReliableEvent: Bool
        switch payload.action {
        case .buttonDown, .buttonUp, .click, .releaseAllButtons, .missionControl, .spaceLeft, .spaceRight:
            isReliableEvent = true
        case .moveRelative, .scroll:
            isReliableEvent = false
        }

        if payload.sequenceNumber > 0 {
            if isReliableEvent {
                if payload.sequenceNumber <= lastReliableSequence {
                    return .duplicateIgnored(payload.sequenceNumber)
                }
                lastReliableSequence = payload.sequenceNumber
            } else {
                if payload.sequenceNumber <= lastMotionSequence {
                    return .duplicateIgnored(payload.sequenceNumber)
                }
                lastMotionSequence = payload.sequenceNumber
            }
        }

        updateTrackedButtons(for: payload)

        if let customHandler {
            let ok = customHandler(payload)
            metrics.record(durationNs: DispatchTime.now().uptimeNanoseconds - injectStartNs)
            return ok ? .executed : .failed("Custom trackpad handler rejected payload")
        }

        let source = cachedEventSource ?? CGEventSource(stateID: .combinedSessionState)
        let result: InjectionResult

        switch payload.action {
        case .moveRelative:
            result = postRelativeMove(dx: payload.dx, dy: payload.dy, source: source)
        case .scroll:
            result = postScroll(sx: payload.scrollX, sy: payload.scrollY, source: source)
        case .buttonDown:
            guard let button = payload.button else {
                return .failed("Missing mouse button")
            }
            result = postButtonEvent(button, isDown: true, source: source)
        case .buttonUp:
            guard let button = payload.button else {
                return .failed("Missing mouse button")
            }
            result = postButtonEvent(button, isDown: false, source: source)
        case .click:
            guard let button = payload.button else {
                return .failed("Missing mouse button")
            }
            let downRes = postButtonEvent(button, isDown: true, source: source)
            let upRes = postButtonEvent(button, isDown: false, source: source)
            result = (downRes.isSuccess && upRes.isSuccess) ? .executed : .failed("Click injection failed")
        case .releaseAllButtons:
            result = performReleaseAllButtons(source: source)
        case .missionControl:
            result = performMissionControl()
        case .spaceLeft:
            result = postSpaceSwitch(virtualKey: 0x7B, source: source)
        case .spaceRight:
            result = postSpaceSwitch(virtualKey: 0x7C, source: source)
        }

        metrics.record(durationNs: DispatchTime.now().uptimeNanoseconds - injectStartNs)
        if result.isSuccess {
            injectedCount += 1
        }
        return result
    }

    @discardableResult
    public func releaseAllButtons() -> InjectionResult {
        if customHandler == nil, !accessibilityChecker() {
            heldButtons.removeAll()
            return .permissionDenied("Accessibility permission required")
        }
        let payload = TrackpadPayload(action: .releaseAllButtons, sessionId: lastSessionId ?? "")
        if let customHandler {
            heldButtons.removeAll()
            return customHandler(payload) ? .executed : .failed("Custom handler rejected releaseAllButtons")
        }
        return performReleaseAllButtons(source: CGEventSource(stateID: .combinedSessionState))
    }

    private func updateTrackedButtons(for payload: TrackpadPayload) {
        switch payload.action {
        case .buttonDown:
            if let button = payload.button {
                heldButtons.insert(button)
            }
        case .buttonUp, .click:
            if let button = payload.button {
                heldButtons.remove(button)
            }
        case .releaseAllButtons:
            heldButtons.removeAll()
        case .moveRelative, .scroll, .missionControl, .spaceLeft, .spaceRight:
            break
        }
    }

    private func currentCursorLocation() -> CGPoint {
        CGEvent(source: nil)?.location ?? .zero
    }

    private func clampToDesktop(_ point: CGPoint) -> CGPoint {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        if cachedDesktopBounds.isNull || (nowNs &- cachedDesktopBoundsTimestampNs) > 2_000_000_000 {
            var displayCount: UInt32 = 0
            CGGetActiveDisplayList(0, nil, &displayCount)
            if displayCount > 0 {
                var displays = [CGDirectDisplayID](repeating: 0, count: Int(displayCount))
                CGGetActiveDisplayList(displayCount, &displays, &displayCount)
                var unionRect = CGRect.null
                for i in 0..<Int(displayCount) {
                    unionRect = unionRect.union(CGDisplayBounds(displays[i]))
                }
                if !unionRect.isNull {
                    cachedDesktopBounds = unionRect
                    cachedDesktopBoundsTimestampNs = nowNs
                }
            }
        }
        guard !cachedDesktopBounds.isNull else { return point }
        let clampedX = min(max(point.x, cachedDesktopBounds.minX), cachedDesktopBounds.maxX - 1)
        let clampedY = min(max(point.y, cachedDesktopBounds.minY), cachedDesktopBounds.maxY - 1)
        return CGPoint(x: clampedX, y: clampedY)
    }

    private func postRelativeMove(dx: Double, dy: Double, source: CGEventSource?) -> InjectionResult {
        let current = currentCursorLocation()
        let next = clampToDesktop(CGPoint(x: current.x + dx, y: current.y + dy))

        let eventType: CGEventType
        let mouseButton: CGMouseButton
        if heldButtons.contains(.left) {
            eventType = .leftMouseDragged
            mouseButton = .left
        } else if heldButtons.contains(.right) {
            eventType = .rightMouseDragged
            mouseButton = .right
        } else {
            eventType = .mouseMoved
            mouseButton = .left
        }

        guard let event = CGEvent(
            mouseEventSource: source,
            mouseType: eventType,
            mouseCursorPosition: next,
            mouseButton: mouseButton
        ) else {
            return .failed("Failed to create CGEvent mouse move")
        }
        pendingDeltaX += dx
        pendingDeltaY += dy
        let intDeltaX = Int64(pendingDeltaX.rounded(.towardZero))
        let intDeltaY = Int64(pendingDeltaY.rounded(.towardZero))
        pendingDeltaX -= Double(intDeltaX)
        pendingDeltaY -= Double(intDeltaY)

        event.setIntegerValueField(.mouseEventDeltaX, value: intDeltaX)
        event.setIntegerValueField(.mouseEventDeltaY, value: intDeltaY)
        event.post(tap: .cghidEventTap)
        return .executed
    }

    private func postButtonEvent(_ button: TrackpadPayload.MouseButton, isDown: Bool, source: CGEventSource?) -> InjectionResult {
        let location = currentCursorLocation()
        let cgButton: CGMouseButton = (button == .left) ? .left : .right
        let eventType: CGEventType
        switch (button, isDown) {
        case (.left, true): eventType = .leftMouseDown
        case (.left, false): eventType = .leftMouseUp
        case (.right, true): eventType = .rightMouseDown
        case (.right, false): eventType = .rightMouseUp
        }

        guard let event = CGEvent(
            mouseEventSource: source,
            mouseType: eventType,
            mouseCursorPosition: location,
            mouseButton: cgButton
        ) else {
            return .failed("Failed to create CGEvent button")
        }
        event.post(tap: .cghidEventTap)
        return .executed
    }

    private func postScroll(sx: Double, sy: Double, source: CGEventSource?) -> InjectionResult {
        guard let event = CGEvent(
            scrollWheelEvent2Source: source,
            units: .pixel,
            wheelCount: 2,
            wheel1: Int32(sy.rounded()),
            wheel2: Int32(sx.rounded()),
            wheel3: 0
        ) else {
            return .failed("Failed to create CGEvent scroll")
        }
        event.post(tap: .cghidEventTap)
        return .executed
    }

    private func performMissionControl() -> InjectionResult {
        let missionControlURL = URL(fileURLWithPath: "/System/Applications/Mission Control.app")
        guard FileManager.default.fileExists(atPath: missionControlURL.path) else {
            return .failed("Mission Control.app not found")
        }
        let opened = NSWorkspace.shared.open(missionControlURL)
        return opened ? .executed : .failed("Failed to launch Mission Control")
    }

    private func postSpaceSwitch(virtualKey: CGKeyCode, source: CGEventSource?) -> InjectionResult {
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: virtualKey, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: virtualKey, keyDown: false) else {
            return .failed("Failed to create CGEvent for Space switch")
        }
        keyDown.flags = .maskControl
        keyUp.flags = .maskControl
        keyDown.post(tap: .cghidEventTap)
        keyUp.post(tap: .cghidEventTap)
        return .executed
    }

    private func performReleaseAllButtons(source: CGEventSource?) -> InjectionResult {
        let toRelease = Array(heldButtons)
        heldButtons.removeAll()
        for button in toRelease {
            _ = postButtonEvent(button, isDown: false, source: source)
        }
        return .executed
    }
}
#endif
