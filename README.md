<div align="center">

<img src="Documentation/Images/handshake-icon.png" alt="Handshake App Icon" width="120" />

# Handshake

**Your iPhone. Your Mac. One secure local connection.**

Native, zero-cloud local control for MacBook from iPhone over authenticated Wi-Fi and Bluetooth Low Energy.

[![Swift](https://img.shields.io/badge/Swift-5.9-F05138?logo=swift&logoColor=white)](https://swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-iOS%2017%2B%20%7C%20macOS%2014%2B-007AFF?logo=apple&logoColor=white)](https://developer.apple.com)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20Third--Party-34C759)](#privacy-and-local-first-design)
[![Tests](https://img.shields.io/badge/HandshakeCore%20Tests-295%20Passing-34C759)](#running-tests)

<br />

<img src="Documentation/Images/iphone-dashboard.png" alt="Handshake iPhone Local Control Dashboard" width="300" />

</div>

---

## Table of Contents

1. [Overview](#overview)
2. [Product Showcase](#product-showcase)
3. [Key Features](#key-features)
4. [How Handshake Works](#how-handshake-works)
5. [Transport Architecture](#transport-architecture)
6. [Security Architecture](#security-architecture)
7. [Privacy and Local-First Design](#privacy-and-local-first-design)
8. [Project Architecture & Repository Structure](#project-architecture--repository-structure)
9. [Requirements](#requirements)
10. [Installation and Setup](#installation-and-setup)
11. [Building the iOS and macOS Applications](#building-the-ios-and-macos-applications)
12. [Running Tests](#running-tests)
13. [Current V2 Status](#current-v2-status)
14. [Known Limitations](#known-limitations)
15. [Future Development](#future-development)
16. [Contributing](#contributing)
17. [License](#license)

---

## Overview

**Handshake** lets an iPhone securely control a paired MacBook over direct peer-to-peer local transports—**Local Wi-Fi (TCP via Bonjour)** and **Bluetooth Low Energy (GATT)**—without cloud servers, accounts, or third-party dependencies.

Built natively in Swift and SwiftUI using Apple platform frameworks (`CryptoKit`, `Security`, `Network`, `CoreBluetooth`, and `SQLite3`), Handshake enforces mutual cryptographic authentication, per-session ephemeral keys, replay protection, and explicit user trust before executing system actions on your Mac.

---

## Product Showcase

### iPhone Local Control Dashboard

The primary iPhone interface (`iPhoneDashboardView`) provides one-tap access to Bluetooth and QR pairing, Remote Keyboard, Sleep Mac, and top-right **Activity & Diagnostics** (ECG) and **Security Audit** (Shield) sheets.

<div align="center">

| iPhone Local Control Dashboard |
| :---: |
| <img src="Documentation/Images/iphone-dashboard.png" alt="Handshake iPhone Dashboard showing Local Control, Activity and Security Audit buttons, Bluetooth and QR pairing options, Remote Keyboard, and Sleep Mac actions" width="320" /> |

</div>

### macOS Companion Dashboard

`Handshake-macOS` (`MacDashboardView`) runs locally on your MacBook to advertise over Bonjour (`_handshake._tcp`) and CoreBluetooth GATT, display live connection status, generate pairing QR codes / SAS codes, manage trusted devices in `TrustStore`, and show Accessibility permission state.

### Remote Keyboard

`KeyboardModeView` turns your iPhone into a reliable, ordered macOS keyboard powered by `ReliableKeyboardQueue`, supporting modifier keys (`Cmd`, `Ctrl`, `Opt`, `Shift`, `fn`), navigation keys (`Esc`, `Tab`, `Return`, arrows), and a live Focused Input Stream (`Delivered` / `Sending` / `Queued`).

### Remote Trackpad

`KeyboardModeView` includes a full-surface Remote Trackpad powered by a 39-byte authenticated binary BLE fast path (`TrackpadBinaryFrame`), velocity-adaptive pointer acceleration (`TrackpadPointerAccelerator`), two-finger scrolling, tap-to-click, two-finger right-click, hold-to-drag, and native macOS multi-touch system gestures (**3-finger swipe up** for Mission Control, **4-finger horizontal swipe** for Desktop Space switching), with interactive sheet dismissal disabled while Trackpad mode is active.

### Secure Device Pairing

Supports both **Pair via Bluetooth** (zero-camera nearby Mac discovery) and **Pair via Camera** (time-bounded QR invitation scanning), protected by ephemeral ECDH key exchange, 6-digit Short Authentication String (SAS) confirmation, and Keychain-pinned P-256 identities.

### Wi-Fi and Bluetooth Transport Selection

In a paired session, the main dashboard exposes an explicit **Wi-Fi / Bluetooth** transport selector alongside **Automatic** mode. Switching authenticates the target transport *before* activating it, keeping the existing session alive if switching fails, without silent fallback when a transport is manually locked.

### Activity & Diagnostics

Tapping the top-right ECG button opens `ConnectionDiagnosticsView` for local-only, privacy-safe inspection of active transport, session uptime, command delivery counts, CoreBluetooth metrics, and recent session timeline events.

> *Note: Only the iPhone Local Control dashboard (`iphone-dashboard.png`) is embedded above because `Handshake-macOS` window capture and paired-session / Simulator UI automation require Screen Recording permission and physical pairing hardware not available in the headless build environment.*

---

## Key Features

- **QR & Bluetooth Pairing:** Out-of-band QR invitation scanning and zero-camera BLE discovery with 6-digit SAS verification and mutual confirmation.
- **Dual Local Transport (Wi-Fi Primary, BLE Secondary):** Automatically prefers Local Wi-Fi (`_handshake._tcp`) when available and falls back to Bluetooth LE when Wi-Fi is unreachable.
- **Manual Transport Selector:** Switch explicitly between **Wi-Fi** and **Bluetooth** from the main iPhone dashboard; target transport is authenticated before activation, preserving the working connection if switching fails.
- **Remote Keyboard:** Reliable, ordered typing (`ReliableKeyboardQueue`) with modifier keys (`Cmd`, `Ctrl`, `Opt`, `Shift`, `fn`), arrows, Escape, Tab, Return, and a live Focused Input Stream (`Delivered` / `Sending` / `Queued`).
- **System Controls:** Authenticated **Sleep Mac** (two-stage signed acknowledgment & receipt handshake) plus **Volume** (`Down`, `Mute`, `Up`) and **Brightness** (`Down`, `Up`) controls.
- **Activity & Diagnostics Screen:** Local-only inspection of active transport, connection uptime, command delivery counts, last successful communication, CoreBluetooth metrics, and session timeline.
- **Security Audit & Trust Management:** Inspect device identity fingerprints, revoke paired devices (`TrustStore`), and disconnect/reconnect sessions without unpairing.

---

## How Handshake Works

1. **Pair:** The macOS companion (`Handshake-macOS`) generates a time-bounded pairing invitation (QR code or BLE advertisement). Both devices derive a shared secret via ephemeral ECDH and verify a 6-digit Short Authentication String (SAS).
2. **Pin Trust:** Each device stores its peer's P-256 public identity and 256-bit Pre-Shared Key (PSK) in Keychain-backed `TrustStore` storage.
3. **Establish Session:** On command dispatch or manual transport selection, `HandshakeClient` establishes a fresh ECDH + PSK session (`AES-256-GCM` directional keys + `4-byte` deterministic nonce salt) over Wi-Fi TCP or BLE GATT.
4. **Execute & Audit:** `HandshakeServer` / `BLEPeripheralHost` validates sequence numbers, timestamps, AEAD tags, ECDSA P-256 signatures, and `TrustStore` authorization before invoking macOS system engines (`MacSleepEngine`, `MacKeyboardInjector`, `MacSystemControlEngine`) and logging metadata to local SQLite.

---

## Transport Architecture

| Mode | Behaviour |
| :--- | :--- |
| **Automatic (Default)** | **Wi-Fi (`_handshake._tcp`, port `5894`)** is primary. If Wi-Fi discovery or connection fails, `HandshakeClient` automatically falls back to **Bluetooth LE** (GATT). When Wi-Fi returns, Automatic mode prefers Wi-Fi again. |
| **Manual Wi-Fi** | Locks commands for the active session to Local Wi-Fi. No silent fallback to BLE occurs if Wi-Fi drops. |
| **Manual Bluetooth** | Locks commands for the active session to Bluetooth LE, even if Wi-Fi is available or returns, until the user switches back to Wi-Fi/Auto or disconnects. |

- **Non-Disruptive Switching:** Selecting a new transport authenticates the target transport *before* switching `activeTransport`. If authentication fails, the existing working session is retained and an inline error is displayed.

---

## Security Architecture

- **P-256 Identity & Mutual Authentication:** Long-term ECDSA P-256 device identities stored in Apple Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) sign session handshakes, commands, and acknowledgments.
- **AES-256-GCM Session Encryption:** Per-session ephemeral ECDH key exchange mixed with the pairwise 256-bit PSK derives directional `clientToHostKey` and `hostToClientKey` with deterministic 12-byte nonces (`[4B salt][8B sequenceNumber]`).
- **Replay & Skew Protection:** Monotonic `SequenceCounter` checks (pre-flight check before decryption, committed only after authentication succeeds), request UUID deduplication, and bounded timestamp validity windows.
- **TrustStore & Revocation:** Every command checks `TrustStore` for active, non-revoked peer status and capability authorization. Revoking a peer on macOS rejects subsequent commands even on cached sessions.
- **Audit Persistence:** Command receipts and pairing events are persisted locally in SQLite (`CommandLogRepository`, `PairingEventRepository`, `DeviceSessionRepository`).

> Handshake is engineered defensively using native Apple cryptography, but no software should be described as "unhackable" or "100% secure." See the [Security Architecture](Documentation/SECURITY.md), [Threat Model](THREAT_MODEL.md), and [Final Security Review](SECURITY_FINAL_REVIEW.md) for detailed assessments and residual risks.

---

## Privacy and Local-First Design

- **Zero Cloud Relay:** All discovery, key exchange, and command execution occur strictly on your local network (Bonjour TCP) or over 2.4 GHz Bluetooth LE.
- **Zero Third-Party Dependencies:** Built exclusively on Apple SDKs (`SwiftUI`, `CryptoKit`, `Security`, `Network`, `CoreBluetooth`, `ApplicationServices`, `SQLite3`, `OSLog`). See [Dependencies Inventory](Documentation/DEPENDENCIES.md).
- **Privacy-Safe Diagnostics:** Activity timelines and transport metrics never record typed text, private keys, PSKs, or session secrets.

---

## Project Architecture & Repository Structure

```mermaid
flowchart LR
    subgraph iPhone["Handshake-iOS (SwiftUI)"]
        UI["iPhoneDashboardView\nKeyboardModeView\nConnectionDiagnosticsView"]
        VM["DashboardViewModel\nReliableKeyboardQueue"]
    end

    subgraph Core["HandshakeCore (Shared Swift Package)"]
        Client["HandshakeClient\nTransportPreference"]
        Crypto["CryptoIdentity • SecureChannel\nTrustStore • SequenceCounter"]
        Server["HandshakeServer (TCP 5894)\nBLEPeripheralHost (GATT)"]
        Models["CommandEnvelope • TrackpadPayload\nKeyboardPayload"]
    end

    subgraph Mac["Handshake-macOS (SwiftUI + AppKit)"]
        MacVM["MacDashboardViewModel"]
        Engines["MacSleepEngine\nMacKeyboardInjector\nMacSystemControlEngine"]
        DB["SQLite Audit Repositories"]
    end

    UI --> VM --> Client
    Client <-->|"Local Wi-Fi (_handshake._tcp)\nAES-256-GCM + ECDSA P-256"| Server
    Client <-->|"Bluetooth LE (Custom GATT)\nAES-256-GCM + ECDSA P-256"| Server
    Client -.-> Crypto
    Server -.-> Crypto
    Server --> MacVM --> Engines
    Server --> DB
```

```text
Handshake/
├── Handshake.xcodeproj/                 # Unified Xcode project (iOS & macOS targets)
├── Applications/
│   ├── Handshake-iOS/                   # Native iPhone client app
│   │   ├── App/                         # Entry point & lifecycle
│   │   ├── Features/                    # Dashboard, Keyboard, Pairing, Security & Diagnostics
│   │   ├── DesignSystem/                # Native Apple materials, cards, theme tokens
│   │   └── Resources/                   # Info.plist & entitlements
│   └── Handshake-macOS/                 # Native macOS host & menu bar companion
│       ├── App/                         # Entry point & MenuBarExtra
│       ├── Features/                    # Dashboard, Pairing, Trust Management, Audit History
│       ├── DesignSystem/                # macOS design tokens & cards
│       └── Resources/                   # Info.plist & entitlements
├── Packages/
│   └── HandshakeCore/                   # Shared Swift 5.9 package (zero external deps)
│       ├── Sources/HandshakeCore/       # Crypto, Network, Protocol, Database, System
│       └── Tests/HandshakeCoreTests/    # Unit, integration & adversarial security tests
├── Documentation/                       # Architecture, security, threat model & images
└── README.md
```

---

## Requirements

- **macOS Host:** macOS 14.0+ (Sonoma or later), Xcode 15+, Accessibility permission enabled for `Handshake-macOS` (for keyboard/system controls)
- **iOS Client:** iOS 17.0+, Bluetooth & Local Network permissions enabled
- **Swift Toolchain:** Swift 5.9+

---

## Installation and Setup

```bash
git clone https://github.com/shrihaan-arora/Handshake.git
cd Handshake
git checkout integration/v1-plus-phase1
open Handshake.xcodeproj
```

1. Select your Apple Development team in Xcode Signing & Capabilities for `Handshake-macOS` and `Handshake-iOS` if deploying to physical hardware.
2. Launch `Handshake-macOS` on your MacBook and grant **Accessibility** permission in **System Settings → Privacy & Security → Accessibility** when prompted.
3. Launch `Handshake-iOS` on your iPhone and pair via **Pair via Bluetooth** or **Pair via Camera** (QR).

---

## Building the iOS and macOS Applications

**Build macOS Host Companion:**
```bash
xcodebuild -project Handshake.xcodeproj -scheme Handshake-macOS -destination 'platform=macOS' build
```

**Build iOS Client Application (Simulator):**
```bash
xcodebuild -project Handshake.xcodeproj -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' build
```

---

## Running Tests

Run the full `HandshakeCore` unit, integration, and adversarial security test suite:

```bash
swift test --package-path Packages/HandshakeCore
```

- **Latest verified result on `integration/v1-plus-phase1`:** **295 tests passing, 0 failures** (covering `AdversarialNetworkTests`, `BLETransportTests`, `CommandPipelineTests`, `KeyboardFeatureTests`, `SecureChannelTests`, `SessionAssuranceTests`, `TrackpadFeatureTests`, `TransportSelectionTests`, `SecurityRemediationPhase1Tests`–`Phase3Tests`, `V1Phase1IntegrationTests`, and core crypto/storage suites).
- *Note:* Automated tests and simulator builds use loopback TCP and mock BLE channels and **do not replace physical-device validation** on real iPhone and MacBook hardware.

---

## Current V2 Status

- **Handshake V2 (Frozen Baseline):** All V2 features are implemented and verified by automated tests (`295/295` passing) and macOS/iOS builds: QR and BLE pairing, Wi-Fi and BLE transport selection, Remote Keyboard, Remote Trackpad with velocity-adaptive pointer acceleration and zero-dictionary binary BLE fast path, clicking/dragging/two-finger scrolling, 3-finger Mission Control and 4-finger Space switching gestures, Volume/Brightness controls, Sleep Mac, Activity & Diagnostics, Disconnect/Reconnect, and Keychain/TrustStore security.
- Security hardening Phases 1–3.2 are documented in [SECURITY_FINAL_REVIEW.md](SECURITY_FINAL_REVIEW.md) and [RELEASE_CANDIDATE_V1_REPORT.md](RELEASE_CANDIDATE_V1_REPORT.md).

---

## Known Limitations

- **macOS Space Switching Shortcut Dependency:** Apple provides no public API to switch Desktop Spaces directly without private SPIs, so 4-finger Space switching posts authenticated `Control + Left/Right Arrow` `CGEvent`s. This requires macOS Accessibility permission and default **Move left/right a space** shortcuts enabled in **System Settings → Keyboard → Keyboard Shortcuts → Mission Control**.
- **macOS Accessibility Dependency:** Remote keyboard, trackpad pointer/click/scroll injection, and media/brightness key injection require explicit macOS Accessibility approval.
- **Physical Device Re-Validation After Latest V2 Polish:** Ensure only one `Handshake-macOS` instance runs when testing locally (avoid leaving a suspended Xcode debug instance holding port `5894` alongside `/Applications/Handshake-macOS.app`).

---

## Future Development

- Physical-device profiling and tuning of BLE connection-interval throughput for low-latency trackpad input.
- Additional paired-device management and per-capability authorization granularity.

---

## Contributing

Contributions, bug reports, and security disclosures are welcome via GitHub issues and pull requests on `https://github.com/shrihaan-arora/Handshake`. Please run `swift test --package-path Packages/HandshakeCore` and both `xcodebuild` targets before opening a PR, and never commit credentials, provisioning profiles, or personal device identifiers.

---

## License

No `LICENSE` file is currently included in this repository. All rights remain reserved by the repository author unless a license file is added.
