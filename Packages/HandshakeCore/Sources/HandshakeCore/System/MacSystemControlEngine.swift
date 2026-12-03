#if os(macOS)
import Foundation
import AppKit
import ApplicationServices

/// Executes native macOS system media control events (volume and display brightness)
/// via documented AppKit/CoreGraphics `NX_KEYTYPE_*` system-defined events.
public actor MacSystemControlEngine {

    public enum ControlResult: Sendable, Equatable {
        case executed
        case permissionDenied(String)
        case unsupportedCommand(String)
        case failed(String)

        public var isSuccess: Bool {
            if case .executed = self { return true }
            return false
        }
    }

    /// HID media key codes from `IOKit/hidsystem/ev_keymap.h`.
    public enum MediaKeyCode: Int32, Sendable {
        case soundUp = 0       // NX_KEYTYPE_SOUND_UP
        case soundDown = 1     // NX_KEYTYPE_SOUND_DOWN
        case brightnessUp = 2  // NX_KEYTYPE_BRIGHTNESS_UP
        case brightnessDown = 3 // NX_KEYTYPE_BRIGHTNESS_DOWN
        case mute = 7          // NX_KEYTYPE_MUTE
    }

    public typealias CustomMediaKeyHandler = @Sendable (CommandType) -> Bool
    public typealias AccessibilityChecker = @Sendable () -> Bool

    private let customHandler: CustomMediaKeyHandler?
    private let accessibilityChecker: AccessibilityChecker

    public init(
        customHandler: CustomMediaKeyHandler? = nil,
        accessibilityChecker: @escaping AccessibilityChecker = { AXIsProcessTrusted() }
    ) {
        self.customHandler = customHandler
        self.accessibilityChecker = accessibilityChecker
    }

    public static func mediaKeyCode(for command: CommandType) -> MediaKeyCode? {
        switch command {
        case .volumeUp: return .soundUp
        case .volumeDown: return .soundDown
        case .volumeMute: return .mute
        case .brightnessUp: return .brightnessUp
        case .brightnessDown: return .brightnessDown
        default: return nil
        }
    }

    /// Dispatches a single native system-defined media key press (keyDown + keyUp).
    public func execute(_ command: CommandType) -> ControlResult {
        guard let keyCode = Self.mediaKeyCode(for: command) else {
            return .unsupportedCommand("Unsupported system control command: \(command.rawValue)")
        }

        guard accessibilityChecker() else {
            return .permissionDenied("Mac requires Accessibility permission to dispatch system media controls.")
        }

        if let customHandler {
            return customHandler(command) ? .executed : .failed("Custom system control handler rejected command")
        }

        guard postMediaKeyPress(keyCode) else {
            return .failed("Failed to create system-defined media key event for \(command.displayName)")
        }
        return .executed
    }

    private func postMediaKeyPress(_ keyCode: MediaKeyCode) -> Bool {
        let downPosted = postMediaKeyEvent(keyCode: keyCode.rawValue, isDown: true)
        let upPosted = postMediaKeyEvent(keyCode: keyCode.rawValue, isDown: false)
        return downPosted && upPosted
    }

    private func postMediaKeyEvent(keyCode: Int32, isDown: Bool) -> Bool {
        let flagsRaw = isDown ? 0x0A00 : 0x0B00
        let data1 = (Int(keyCode) << 16) | ((isDown ? 0x0A : 0x0B) << 8)
        guard let event = NSEvent.otherEvent(
            with: .systemDefined,
            location: .zero,
            modifierFlags: NSEvent.ModifierFlags(rawValue: UInt(flagsRaw)),
            timestamp: 0,
            windowNumber: 0,
            context: nil,
            subtype: 8,
            data1: data1,
            data2: -1
        ),
        let cgEvent = event.cgEvent else {
            return false
        }
        cgEvent.post(tap: .cghidEventTap)
        return true
    }
}
#endif
