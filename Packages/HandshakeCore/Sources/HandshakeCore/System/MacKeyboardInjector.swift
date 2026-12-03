#if os(macOS)
import Foundation
import CoreGraphics
import ApplicationServices

/// Coordinates keyboard event injection into the currently focused macOS application.
/// Strictly enforces Accessibility permissions (AXIsProcessTrusted) and rejects duplicates.
public actor MacKeyboardInjector {
    /// Virtual key codes verified against macOS Carbon.HIToolbox (Events.h).
    public enum VirtualKeyCode: CGKeyCode, Sendable {
        case returnKey = 0x24      // 36 (kVK_Return)
        case tabKey = 0x30         // 48 (kVK_Tab)
        case spaceKey = 0x31       // 49 (kVK_Space)
        case deleteKey = 0x33      // 51 (kVK_Delete / Backspace)
        case escapeKey = 0x35      // 53 (kVK_Escape)
        case commandKey = 0x37     // 55 (kVK_Command)
        case shiftKey = 0x38       // 56 (kVK_Shift)
        case optionKey = 0x3A      // 58 (kVK_Option)
        case controlKey = 0x3B     // 59 (kVK_Control)
        case functionKey = 0x3F    // 63 (kVK_Function)
        case forwardDelete = 0x75  // 117 (kVK_ForwardDelete)
        case leftArrow = 0x7B      // 123 (kVK_LeftArrow)
        case rightArrow = 0x7C     // 124 (kVK_RightArrow)
        case downArrow = 0x7D      // 125 (kVK_DownArrow)
        case upArrow = 0x7E        // 126 (kVK_UpArrow)
    }

    /// Result of attempting to inject a keyboard payload.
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

    public typealias CustomKeystrokeHandler = @Sendable (KeyboardPayload) -> Bool
    public typealias AccessibilityChecker = @Sendable () -> Bool

    private let customHandler: CustomKeystrokeHandler?
    private let accessibilityChecker: AccessibilityChecker
    private var lastSessionId: String?
    private var lastProcessedSequence: UInt64 = 0
    private var heldModifiers: Set<KeyboardPayload.Modifier> = []
    private var heldKeys: Set<CGKeyCode> = []

    public init(
        customHandler: CustomKeystrokeHandler? = nil,
        accessibilityChecker: @escaping AccessibilityChecker = { AXIsProcessTrusted() }
    ) {
        self.customHandler = customHandler
        self.accessibilityChecker = accessibilityChecker
    }

    // MARK: - Key Code & Flag Mapping

    public static func virtualKeyCode(for specialKey: KeyboardPayload.SpecialKey) -> CGKeyCode {
        switch specialKey {
        case .escape: return VirtualKeyCode.escapeKey.rawValue
        case .tab: return VirtualKeyCode.tabKey.rawValue
        case .returnKey: return VirtualKeyCode.returnKey.rawValue
        case .delete: return VirtualKeyCode.deleteKey.rawValue
        case .forwardDelete: return VirtualKeyCode.forwardDelete.rawValue
        case .space: return VirtualKeyCode.spaceKey.rawValue
        case .upArrow: return VirtualKeyCode.upArrow.rawValue
        case .downArrow: return VirtualKeyCode.downArrow.rawValue
        case .leftArrow: return VirtualKeyCode.leftArrow.rawValue
        case .rightArrow: return VirtualKeyCode.rightArrow.rawValue
        case .command: return VirtualKeyCode.commandKey.rawValue
        case .control: return VirtualKeyCode.controlKey.rawValue
        case .option: return VirtualKeyCode.optionKey.rawValue
        case .shift: return VirtualKeyCode.shiftKey.rawValue
        case .fn: return VirtualKeyCode.functionKey.rawValue
        }
    }

    public static func virtualKeyCode(for modifier: KeyboardPayload.Modifier) -> CGKeyCode {
        switch modifier {
        case .command: return VirtualKeyCode.commandKey.rawValue
        case .control: return VirtualKeyCode.controlKey.rawValue
        case .option: return VirtualKeyCode.optionKey.rawValue
        case .shift: return VirtualKeyCode.shiftKey.rawValue
        case .fn: return VirtualKeyCode.functionKey.rawValue
        }
    }

    public static func eventFlag(for modifier: KeyboardPayload.Modifier) -> CGEventFlags {
        switch modifier {
        case .command: return .maskCommand
        case .control: return .maskControl
        case .option: return .maskAlternate
        case .shift: return .maskShift
        case .fn: return .maskSecondaryFn
        }
    }

    public static func modifier(for specialKey: KeyboardPayload.SpecialKey) -> KeyboardPayload.Modifier? {
        switch specialKey {
        case .command: return .command
        case .control: return .control
        case .option: return .option
        case .shift: return .shift
        case .fn: return .fn
        default: return nil
        }
    }

    /// Maps US-ANSI ASCII characters to macOS virtual key codes for shortcut combinations (e.g. Cmd+C).
    public static func virtualKeyCode(for character: Character) -> CGKeyCode? {
        let lower = Character(String(character).lowercased())
        return ansiCharacterKeyCodes[lower]
    }

    private static let ansiCharacterKeyCodes: [Character: CGKeyCode] = [
        "a": 0x00, "b": 0x0B, "c": 0x08, "d": 0x02, "e": 0x0E, "f": 0x03,
        "g": 0x05, "h": 0x04, "i": 0x22, "j": 0x26, "k": 0x28, "l": 0x25,
        "m": 0x2E, "n": 0x2D, "o": 0x1F, "p": 0x23, "q": 0x0C, "r": 0x0F,
        "s": 0x01, "t": 0x11, "u": 0x20, "v": 0x09, "w": 0x0D, "x": 0x07,
        "y": 0x10, "z": 0x06,
        "0": 0x1D, "1": 0x12, "2": 0x13, "3": 0x14, "4": 0x15, "5": 0x17,
        "6": 0x16, "7": 0x1A, "8": 0x1C, "9": 0x19,
        "-": 0x1B, "=": 0x18, "[": 0x21, "]": 0x1E, "\\": 0x2A, ";": 0x29,
        "'": 0x27, ",": 0x2B, ".": 0x2F, "/": 0x2C, "`": 0x32,
        " ": 0x31, "\n": 0x24, "\r": 0x24, "\t": 0x30
    ]

    // MARK: - Permission Inspection

    /// Checks whether the host application has been granted macOS Accessibility permissions.
    public static func isAccessibilityTrusted() -> Bool {
        return AXIsProcessTrusted()
    }

    /// Triggers the macOS system prompt directing the user to System Settings > Privacy & Security > Accessibility.
    public static func promptForAccessibilityPermissions() {
        let options = ["AXTrustedCheckOptionPrompt" as CFString: true as CFBoolean] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
    }

    // MARK: - State Inspection

    public func currentHeldModifiers() -> Set<KeyboardPayload.Modifier> {
        return heldModifiers
    }

    public func currentHeldKeys() -> Set<CGKeyCode> {
        return heldKeys
    }

    public func currentLastProcessedSequence() -> UInt64 {
        return lastProcessedSequence
    }

    // MARK: - Keystroke Injection

    /// Injects a validated KeyboardPayload into the currently focused macOS application.
    public func inject(payload: KeyboardPayload) -> InjectionResult {
        // 1. Verify Accessibility permission before advancing sequence or held-key state
        // so commands blocked by missing permission can be safely retried once granted.
        if customHandler == nil, !accessibilityChecker() {
            print("[KeyboardDiag][MacInjector] Stage 10 BLOCKED: AXIsProcessTrusted() == false")
            heldModifiers.removeAll()
            heldKeys.removeAll()
            return .permissionDenied("Mac requires Accessibility permission to inject keystrokes. Open System Settings > Privacy & Security > Accessibility and grant permission to Handshake.")
        }

        // 2. Session-scoped monotonic sequence check for duplicate rejection
        if let incomingSession = payload.sessionId, incomingSession != lastSessionId {
            print("[KeyboardDiag][MacInjector] New keyboard session detected (\(incomingSession.prefix(8))); resetting sequence tracker from \(lastProcessedSequence) -> 0")
            lastSessionId = incomingSession
            lastProcessedSequence = 0
        }

        if payload.sequenceNumber > 0 {
            if payload.sequenceNumber <= lastProcessedSequence {
                print("[KeyboardDiag][MacInjector] Duplicate sequence ignored: seq=\(payload.sequenceNumber) last=\(lastProcessedSequence)")
                return .duplicateIgnored(payload.sequenceNumber)
            }
            lastProcessedSequence = payload.sequenceNumber
        }

        print("[KeyboardDiag][MacInjector] Stage 9 inject action=\(payload.action.rawValue) key=\(payload.specialKey?.rawValue ?? "-") mods=\(payload.modifiers.map(\.rawValue)) seq=\(payload.sequenceNumber)")

        // 3. Track held modifiers/keys consistently even under custom test handlers
        updateTrackedState(for: payload)

        // 4. Custom mock injection handler (for automated tests without GUI session)
        if let customHandler = self.customHandler {
            let handled = customHandler(payload)
            return handled ? .executed : .failed("Custom keystroke handler rejected payload")
        }

        // 5. Live injection via CoreGraphics
        let source = CGEventSource(stateID: .combinedSessionState)
        if source == nil {
            print("[KeyboardDiag][MacInjector] Warning: CGEventSource(.combinedSessionState) returned nil")
        }

        let result: InjectionResult
        switch payload.action {
        case .insert:
            guard let text = payload.text, !text.isEmpty else {
                result = .executed
                break
            }
            result = injectText(text, modifiers: payload.modifiers, source: source)

        case .delete:
            result = injectDelete(count: payload.deleteCount, modifiers: payload.modifiers, source: source)

        case .specialKey:
            guard let specialKey = payload.specialKey else {
                result = .failed("Missing specialKey identifier")
                break
            }
            result = injectSpecialKey(specialKey, modifiers: payload.modifiers, source: source)

        case .keyDown:
            guard let specialKey = payload.specialKey else {
                result = .failed("Missing specialKey identifier for keyDown")
                break
            }
            result = injectKeyState(specialKey, isDown: true, extraModifiers: payload.modifiers, source: source)

        case .keyUp:
            guard let specialKey = payload.specialKey else {
                result = .failed("Missing specialKey identifier for keyUp")
                break
            }
            result = injectKeyState(specialKey, isDown: false, extraModifiers: payload.modifiers, source: source)

        case .releaseAllKeys:
            result = performReleaseAllKeys(source: source)
        }
        print("[KeyboardDiag][MacInjector] Stage 10 CGEvent result=\(result)")
        return result
    }

    /// Releases all currently held modifiers and keys to prevent stuck modifier states.
    @discardableResult
    public func releaseAllKeys() -> InjectionResult {
        if let customHandler = self.customHandler {
            heldModifiers.removeAll()
            heldKeys.removeAll()
            let handled = customHandler(KeyboardPayload(action: .releaseAllKeys))
            return handled ? .executed : .failed("Custom keystroke handler rejected releaseAllKeys")
        }

        guard accessibilityChecker() else {
            heldModifiers.removeAll()
            heldKeys.removeAll()
            return .permissionDenied("Accessibility permission required")
        }

        let source = CGEventSource(stateID: .combinedSessionState)
        return performReleaseAllKeys(source: source)
    }

    /// Resets the sequence counter and clears tracked key states.
    public func resetSequence() {
        lastSessionId = nil
        lastProcessedSequence = 0
        heldModifiers.removeAll()
        heldKeys.removeAll()
    }

    // MARK: - Private State & CoreGraphics Helpers

    private func updateTrackedState(for payload: KeyboardPayload) {
        switch payload.action {
        case .keyDown:
            if let key = payload.specialKey {
                if let mod = Self.modifier(for: key) {
                    heldModifiers.insert(mod)
                } else {
                    heldKeys.insert(Self.virtualKeyCode(for: key))
                }
            }
        case .keyUp:
            if let key = payload.specialKey {
                if let mod = Self.modifier(for: key) {
                    heldModifiers.remove(mod)
                } else {
                    heldKeys.remove(Self.virtualKeyCode(for: key))
                }
            }
        case .releaseAllKeys:
            heldModifiers.removeAll()
            heldKeys.removeAll()
        case .insert, .delete, .specialKey:
            break
        }
    }

    private func flags(for modifiers: Set<KeyboardPayload.Modifier>) -> CGEventFlags {
        var result: CGEventFlags = []
        for mod in modifiers {
            result.insert(Self.eventFlag(for: mod))
        }
        return result
    }

    private func injectText(_ text: String, modifiers: [KeyboardPayload.Modifier], source: CGEventSource?) -> InjectionResult {
        let effectiveModifiers = heldModifiers.union(modifiers)
        let temporaryModifiers = modifiers.filter { !heldModifiers.contains($0) }
        let combinedFlags = flags(for: effectiveModifiers)

        if !effectiveModifiers.isEmpty {
            // Modifier combination (e.g. Cmd+C, Cmd+V, Shift+A):
            // Use ANSI virtual key codes so macOS shortcuts dispatch accurately.
            pressTemporaryModifiers(temporaryModifiers, source: source)
            defer {
                releaseTemporaryModifiers(temporaryModifiers, source: source)
            }

            for char in text {
                if let keyCode = Self.virtualKeyCode(for: char) {
                    guard postVirtualKey(keyCode, flags: combinedFlags, source: source) else {
                        return .failed("Failed to create CoreGraphics key event for combination")
                    }
                } else {
                    guard postUnicodeCharacter(char, flags: combinedFlags, source: source) else {
                        return .failed("Failed to create CoreGraphics unicode event")
                    }
                }
            }
            return .executed
        }

        // Standard text insertion without modifiers
        for char in text {
            if char == "\n" || char == "\r" {
                guard postVirtualKey(VirtualKeyCode.returnKey.rawValue, flags: [], source: source) else {
                    return .failed("Failed to post Return key event")
                }
            } else if char == "\t" {
                guard postVirtualKey(VirtualKeyCode.tabKey.rawValue, flags: [], source: source) else {
                    return .failed("Failed to post Tab key event")
                }
            } else {
                guard postUnicodeCharacter(char, flags: [], source: source) else {
                    return .failed("Failed to create CoreGraphics unicode event")
                }
            }
        }
        return .executed
    }

    private func injectDelete(count: Int, modifiers: [KeyboardPayload.Modifier], source: CGEventSource?) -> InjectionResult {
        let safeCount = min(max(1, count), 100)
        let effectiveModifiers = heldModifiers.union(modifiers)
        let temporaryModifiers = modifiers.filter { !heldModifiers.contains($0) }
        let combinedFlags = flags(for: effectiveModifiers)

        pressTemporaryModifiers(temporaryModifiers, source: source)
        defer {
            releaseTemporaryModifiers(temporaryModifiers, source: source)
        }

        for _ in 0..<safeCount {
            guard postVirtualKey(VirtualKeyCode.deleteKey.rawValue, flags: combinedFlags, source: source) else {
                return .failed("Failed to post Delete key event")
            }
        }
        return .executed
    }

    private func injectSpecialKey(_ specialKey: KeyboardPayload.SpecialKey, modifiers: [KeyboardPayload.Modifier], source: CGEventSource?) -> InjectionResult {
        let effectiveModifiers = heldModifiers.union(modifiers)
        let temporaryModifiers = modifiers.filter { !heldModifiers.contains($0) }
        var combinedFlags = flags(for: effectiveModifiers)

        if let selfMod = Self.modifier(for: specialKey) {
            combinedFlags.insert(Self.eventFlag(for: selfMod))
        }

        pressTemporaryModifiers(temporaryModifiers, source: source)
        defer {
            releaseTemporaryModifiers(temporaryModifiers, source: source)
        }

        let keyCode = Self.virtualKeyCode(for: specialKey)
        guard postVirtualKey(keyCode, flags: combinedFlags, source: source) else {
            return .failed("Failed to post special key event: \(specialKey.rawValue)")
        }
        return .executed
    }

    private func injectKeyState(_ specialKey: KeyboardPayload.SpecialKey, isDown: Bool, extraModifiers: [KeyboardPayload.Modifier], source: CGEventSource?) -> InjectionResult {
        let keyCode = Self.virtualKeyCode(for: specialKey)
        let combinedFlags = flags(for: heldModifiers.union(extraModifiers))
        guard let event = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: isDown) else {
            return .failed("Failed to create CoreGraphics key state event")
        }
        event.flags = combinedFlags
        event.post(tap: .cghidEventTap)
        return .executed
    }

    private func performReleaseAllKeys(source: CGEventSource?) -> InjectionResult {
        for keyCode in heldKeys {
            if let keyUp = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) {
                keyUp.flags = []
                keyUp.post(tap: .cghidEventTap)
            }
        }
        heldKeys.removeAll()

        for mod in heldModifiers {
            let keyCode = Self.virtualKeyCode(for: mod)
            if let keyUp = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) {
                keyUp.flags = []
                keyUp.post(tap: .cghidEventTap)
            }
        }
        heldModifiers.removeAll()
        return .executed
    }

    private func pressTemporaryModifiers(_ modifiers: [KeyboardPayload.Modifier], source: CGEventSource?) {
        var progressive = heldModifiers
        for mod in modifiers {
            progressive.insert(mod)
            let keyCode = Self.virtualKeyCode(for: mod)
            if let event = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: true) {
                event.flags = flags(for: progressive)
                event.post(tap: .cghidEventTap)
            }
        }
    }

    private func releaseTemporaryModifiers(_ modifiers: [KeyboardPayload.Modifier], source: CGEventSource?) {
        var progressive = heldModifiers.union(modifiers)
        for mod in modifiers.reversed() {
            progressive.remove(mod)
            let keyCode = Self.virtualKeyCode(for: mod)
            if let event = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) {
                event.flags = flags(for: progressive)
                event.post(tap: .cghidEventTap)
            }
        }
    }

    private func postVirtualKey(_ keyCode: CGKeyCode, flags: CGEventFlags, source: CGEventSource?) -> Bool {
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) else {
            return false
        }
        keyDown.flags = flags
        keyUp.flags = flags
        keyDown.post(tap: .cghidEventTap)
        keyUp.post(tap: .cghidEventTap)
        return true
    }

    private func postUnicodeCharacter(_ char: Character, flags: CGEventFlags, source: CGEventSource?) -> Bool {
        var utf16 = Array(String(char).utf16)
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) else {
            return false
        }
        keyDown.flags = flags
        keyUp.flags = flags
        keyDown.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
        keyUp.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
        keyDown.post(tap: .cghidEventTap)
        keyUp.post(tap: .cghidEventTap)
        return true
    }
}
#endif
