import Foundation

/// High-level typed payload representing a remote keyboard interaction.
public struct KeyboardPayload: Codable, Sendable, Equatable {
    /// Maximum allowable characters in a single insert payload to prevent memory/DoS abuse.
    public static let maxInsertLength: Int = 4096

    /// Keyboard action type.
    public enum Action: String, Codable, Sendable, CaseIterable {
        /// Text or character insertion (supports arbitrary Unicode strings, emojis, symbols, newlines, tabs).
        /// When paired with `modifiers` (e.g. Command+C), dispatches via virtual key code + modifier flags.
        case insert = "insert"
        /// Backspace / backward character deletion.
        case delete = "delete"
        /// Complete press-and-release of a special key (optionally with modifiers).
        case specialKey = "special_key"
        /// Key-down event for a special key or modifier.
        case keyDown = "key_down"
        /// Key-up event for a special key or modifier.
        case keyUp = "key_up"
        /// Releases all currently held modifiers and keys on the host Mac.
        case releaseAllKeys = "release_all"
    }

    /// Supported special keys and modifier keys.
    public enum SpecialKey: String, Codable, Sendable, CaseIterable {
        case escape = "escape"
        case tab = "tab"
        case returnKey = "return"
        case delete = "delete"
        case forwardDelete = "forward_delete"
        case space = "space"
        case upArrow = "up_arrow"
        case downArrow = "down_arrow"
        case leftArrow = "left_arrow"
        case rightArrow = "right_arrow"
        case command = "command"
        case control = "control"
        case option = "option"
        case shift = "shift"
        case fn = "fn"
    }

    /// Supported modifier keys that can be combined with characters or special keys.
    public enum Modifier: String, Codable, Sendable, CaseIterable, Hashable {
        case command = "command"
        case control = "control"
        case option = "option"
        case shift = "shift"
        case fn = "fn"

        public var symbol: String {
            switch self {
            case .command: return "⌘"
            case .control: return "⌃"
            case .option: return "⌥"
            case .shift: return "⇧"
            case .fn: return "fn"
            }
        }

        public var displayName: String {
            switch self {
            case .command: return "Command"
            case .control: return "Control"
            case .option: return "Option"
            case .shift: return "Shift"
            case .fn: return "Fn"
            }
        }
    }

    /// The action to perform.
    public let action: Action

    /// The text to insert (for .insert action).
    public let text: String?

    /// The special key identifier (for .specialKey, .keyDown, .keyUp).
    public let specialKey: SpecialKey?

    /// Active modifiers to apply during this event.
    public let modifiers: [Modifier]

    /// Number of backward deletions to perform (for .delete action, defaults to 1).
    public let deleteCount: Int

    /// Monotonically increasing sequence number for this keyboard session.
    /// Used by the receiver to guarantee in-order delivery and reject duplicates.
    public let sequenceNumber: UInt64

    /// Optional keyboard session identifier used to reset monotonic sequence tracking across app restarts.
    public let sessionId: String?

    /// Client timestamp when the keystroke was captured.
    public let timestamp: Date

    public init(
        action: Action,
        text: String? = nil,
        specialKey: SpecialKey? = nil,
        modifiers: [Modifier] = [],
        deleteCount: Int = 1,
        sequenceNumber: UInt64 = 0,
        sessionId: String? = nil,
        timestamp: Date = Date()
    ) {
        self.action = action
        if let text = text {
            self.text = text.count > Self.maxInsertLength ? String(text.prefix(Self.maxInsertLength)) : text
        } else {
            self.text = nil
        }
        self.specialKey = specialKey
        self.modifiers = modifiers
        self.deleteCount = min(max(1, deleteCount), 100)
        self.sequenceNumber = sequenceNumber
        self.sessionId = sessionId
        self.timestamp = timestamp
    }

    // MARK: - Parameter Dictionary Conversion

    /// Converts this payload to a string parameter dictionary for embedding into CommandMessage.parameters.
    public func toParameters() -> [String: String] {
        var params: [String: String] = [
            "kb_action": action.rawValue,
            "kb_seq": String(sequenceNumber),
            "kb_time": String(timestamp.timeIntervalSince1970)
        ]
        if let sessionId = sessionId, !sessionId.isEmpty {
            params["kb_session"] = sessionId
        }
        if let text = text {
            params["kb_text"] = text
        }
        if let specialKey = specialKey {
            params["kb_key"] = specialKey.rawValue
        }
        if !modifiers.isEmpty {
            params["kb_modifiers"] = modifiers.map(\.rawValue).joined(separator: ",")
        }
        if action == .delete {
            params["kb_delete_count"] = String(deleteCount)
        }
        return params
    }

    /// Extracts and validates a KeyboardPayload from a CommandMessage's parameter dictionary.
    public static func from(parameters: [String: String]) -> KeyboardPayload? {
        guard let actionRaw = parameters["kb_action"],
              let action = Action(rawValue: actionRaw) else {
            return nil
        }

        let seq = parameters["kb_seq"].flatMap(UInt64.init) ?? 0
        let sessionId = parameters["kb_session"]
        let timeInterval = parameters["kb_time"].flatMap(Double.init)
        let date = timeInterval != nil ? Date(timeIntervalSince1970: timeInterval!) : Date()
        let count = parameters["kb_delete_count"].flatMap(Int.init) ?? 1
        let text = parameters["kb_text"]

        let specialKey: SpecialKey?
        if let keyRaw = parameters["kb_key"] {
            guard let parsed = SpecialKey(rawValue: keyRaw) else {
                return nil
            }
            specialKey = parsed
        } else {
            specialKey = nil
        }

        var parsedModifiers: [Modifier] = []
        if let modRaw = parameters["kb_modifiers"], !modRaw.isEmpty {
            for part in modRaw.split(separator: ",") {
                guard let mod = Modifier(rawValue: String(part)) else {
                    return nil
                }
                if !parsedModifiers.contains(mod) {
                    parsedModifiers.append(mod)
                }
            }
        }

        // Validate required fields per action
        switch action {
        case .insert:
            if text == nil { return nil }
        case .specialKey, .keyDown, .keyUp:
            if specialKey == nil { return nil }
        case .delete, .releaseAllKeys:
            break
        }

        return KeyboardPayload(
            action: action,
            text: text,
            specialKey: specialKey,
            modifiers: parsedModifiers,
            deleteCount: count,
            sequenceNumber: seq,
            sessionId: sessionId,
            timestamp: date
        )
    }
}
