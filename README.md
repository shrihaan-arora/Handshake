# Handshake

**Handshake** is a security-focused native Apple ecosystem application allowing an iPhone to control its paired MacBook over direct local transport (Wi-Fi and Bluetooth Low Energy) with zero cloud servers.

Designed to feel like a first-party Apple application: minimalist, subtle, clean, and polished.

---

## Capabilities (V1 Roadmap)

- **Put Mac to Sleep:** Places the host Mac into low-power system sleep via an authenticated, signed, two-stage handshake.
- **Session Controls (Disconnect & Reconnect):** Cleanly release and re-establish ephemeral session keys without destructive unpairing.
- **Paired Device Status:** Real-time visibility into connection, Bonjour service, and device trust state.
- **Secure QR Pairing:** Out-of-band ephemeral key agreement with 6-digit SAS verification.
- **Zero Cloud Footprint:** Direct local peer-to-peer transport only. No telemetry or command-routing servers.
- **Comprehensive Audit Trail:** SQLite persistence of authenticated events and cryptographic receipts.

---

## Project Structure

```
Handshake/
├── Handshake.xcodeproj/          # Unified Xcode project (iOS & macOS targets)
├── Applications/
│   ├── Handshake-iOS/            # Native iPhone Application
│   │   ├── App/                  # SwiftUI App entry point
│   │   ├── Features/             # Dashboard, Pairing, Security Audit
│   │   ├── DesignSystem/         # Native Apple materials, pills, cards, theme
│   │   └── Resources/            # Info.plist
│   └── Handshake-macOS/          # Native macOS Host & Menu Bar Companion
│       ├── App/                  # SwiftUI App entry point & MenuBarExtra
│       ├── Features/             # Dashboard, MenuBar, QR Pairing, Trust Management
│       ├── DesignSystem/         # macOS design tokens & cards
│       └── Resources/            # Info.plist & Entitlements
├── Packages/
│   └── HandshakeCore/            # Local Swift Package (Shared Models & Protocol)
│       ├── Sources/HandshakeCore/
│       └── Tests/HandshakeCoreTests/
└── Documentation/
    ├── ARCHITECTURE.md           # System design & component boundaries
    ├── THREAT_MODEL.md           # STRIDE analysis & attacker models
    ├── SECURITY.md               # Cryptographic primitives & pairing protocol
    └── DEPENDENCIES.md           # Zero third-party dependency inventory
```

---

## Security Constitution

1. **Native Apple Cryptography:** Apple `CryptoKit` and `Security.framework` exclusively.
2. **Zero Third-Party Dependencies:** 100% native Apple SDKs (`CryptoKit`, `Network`, `CoreBluetooth`, `OSLog`).
3. **Replay Protection:** Monotonic sequence counters and strict 30-second timestamp validity windows.
4. **Hardware-Pinned Trust:** Device identity keys generated and preserved in Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
5. **Fail-Closed Architecture:** Unauthenticated or out-of-order packets are dropped instantly.

---

## Building & Testing

### Clone Repository
```bash
git clone https://github.com/shrihaan-arora/Handshake.git
cd Handshake
```

### Test HandshakeCore (Shared Package)
```bash
swift test --package-path Packages/HandshakeCore
```

### Build macOS Host Companion
```bash
xcodebuild -project Handshake.xcodeproj -scheme Handshake-macOS -destination 'platform=macOS' build
```

### Build iOS Client Application
```bash
xcodebuild -project Handshake.xcodeproj -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' build
```

---

## Status

- **Phase 1: Foundation, Design System & Native Applications** — Completed
- **Phase 2: Cryptographic Engine & Mutual P-256 Pairing** — Completed
- **Phase 3: Secure Local Network & Authenticated System Action (Sleep Mac)** — Completed
- **Phase 4: SQLite Audit Database, Command History & Multi-Stage Pairing Diagnostics** — Completed
- **Phase 5: Visual Identity (AppIcon Assets), Root-Layer Camera Preview & Reliability Telemetry** — Completed
- **Phase 6: V1 Simplification & macOS App Icon Integration** — Completed (Sleep Mac streamlined as sole primary action; Lock Screen isolated; native 1024px AppIcon.icns in Dock & Finder).
- **Phase 7: Phase 1 Security Remediation & BLE Hardening** — Completed (PSK exclusion from `TrustRecord` JSON, Keychain update atomicity, persistent PSK deletion journal & rollback quarantine, and BLE recipient/ack pinning; see `SECURITY-REMEDIATION-PHASE-1.md`).
- **Automated Verification:** 222 unit, integration, and adversarial tests passing across `HandshakeCoreTests` with 0 failures.
