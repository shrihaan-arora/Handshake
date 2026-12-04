import Foundation

/// Defines all allowable control actions executable over the Handshake peer protocol.
public enum CommandType: String, Codable, Sendable, CaseIterable, Identifiable {
    /// Locks the macOS display immediately.
    case lockScreen = "lock_screen"
    /// Places the host Mac into low-power system sleep.
    case sleep = "sleep"
    /// Injects keyboard text or keystrokes into the focused application on Mac.
    case keyboardInput = "keyboard_input"
    /// Heartbeat diagnostic ping without system side effects.
    case ping = "ping"
    /// Query current Mac power, battery, and lock status.
    case queryStatus = "query_status"
    /// Increases macOS system output volume.
    case volumeUp = "volume_up"
    /// Decreases macOS system output volume.
    case volumeDown = "volume_down"
    /// Toggles macOS system audio mute.
    case volumeMute = "volume_mute"
    /// Increases macOS built-in/Apple display brightness.
    case brightnessUp = "brightness_up"
    /// Decreases macOS built-in/Apple display brightness.
    case brightnessDown = "brightness_down"
    /// High-frequency relative cursor movement (coalesced, unacknowledged BLE fast path).
    case trackpadMove = "trackpad_move"
    /// High-frequency two-finger scroll delta (coalesced, unacknowledged BLE fast path).
    case trackpadScroll = "trackpad_scroll"
    /// Reliable ordered trackpad button/click/drag/release event (authenticated ACK path).
    case trackpadEvent = "trackpad_event"

    public var id: String { rawValue }

    public var isSystemMediaControl: Bool {
        switch self {
        case .volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown:
            return true
        case .lockScreen, .sleep, .keyboardInput, .ping, .queryStatus,
             .trackpadMove, .trackpadScroll, .trackpadEvent:
            return false
        }
    }

    public var isTrackpadControl: Bool {
        switch self {
        case .trackpadMove, .trackpadScroll, .trackpadEvent:
            return true
        default:
            return false
        }
    }

    /// True only for high-frequency relative motion/scroll deltas that bypass
    /// blocking ACK round-trips over BLE. Reliable clicks/buttons return `false`.
    public var isUnacknowledgedFastPath: Bool {
        switch self {
        case .trackpadMove, .trackpadScroll:
            return true
        default:
            return false
        }
    }

    public var displayName: String {
        switch self {
        case .lockScreen: return "Lock Screen"
        case .sleep: return "Put Mac to Sleep"
        case .keyboardInput: return "Remote Keyboard"
        case .ping: return "Diagnostics Ping"
        case .queryStatus: return "Query Status"
        case .volumeUp: return "Volume Up"
        case .volumeDown: return "Volume Down"
        case .volumeMute: return "Mute / Unmute"
        case .brightnessUp: return "Brightness Up"
        case .brightnessDown: return "Brightness Down"
        case .trackpadMove: return "Trackpad Move"
        case .trackpadScroll: return "Trackpad Scroll"
        case .trackpadEvent: return "Trackpad Click"
        }
    }

    public var description: String {
        switch self {
        case .lockScreen: return "Locks the Mac display immediately"
        case .sleep: return "Puts the Mac into low-power sleep"
        case .keyboardInput: return "Types text or sends keystrokes into the focused application"
        case .ping: return "Tests peer-to-peer transport latency"
        case .queryStatus: return "Retrieves lock and battery state"
        case .volumeUp: return "Increases Mac system audio volume"
        case .volumeDown: return "Decreases Mac system audio volume"
        case .volumeMute: return "Toggles Mac system audio mute"
        case .brightnessUp: return "Increases Mac display brightness"
        case .brightnessDown: return "Decreases Mac display brightness"
        case .trackpadMove: return "Moves the Mac cursor relatively"
        case .trackpadScroll: return "Scrolls the Mac content under the cursor"
        case .trackpadEvent: return "Performs mouse clicks and drag transitions on Mac"
        }
    }

    public var sfSymbolName: String {
        switch self {
        case .lockScreen: return "lock.fill"
        case .sleep: return "moon.fill"
        case .keyboardInput: return "keyboard"
        case .ping: return "waveform.path"
        case .queryStatus: return "info.circle"
        case .volumeUp: return "speaker.wave.3.fill"
        case .volumeDown: return "speaker.wave.1.fill"
        case .volumeMute: return "speaker.slash.fill"
        case .brightnessUp: return "sun.max.fill"
        case .brightnessDown: return "sun.min.fill"
        case .trackpadMove, .trackpadScroll, .trackpadEvent: return "rectangle.and.hand.point.up.left.filled"
        }
    }

    /// Indicates whether executing this command interrupts user workflow or locks the screen.
    public var isImpactful: Bool {
        switch self {
        case .lockScreen, .sleep:
            return true
        case .keyboardInput, .ping, .queryStatus,
             .volumeUp, .volumeDown, .volumeMute, .brightnessUp, .brightnessDown,
             .trackpadMove, .trackpadScroll, .trackpadEvent:
            return false
        }
    }
}

