# Handshake — V1 Release Candidate Report

**Repository:** `/Users/SHREEHANARORA/dev/programs/hello-v1-stable`
**Branch:** `security/phase-2-hardening`
**Base Commit (`HEAD`):** `0fd5a31ad179b751423a45f30618b6527923f907`
**Target Release:** `v1.0.0` (Build `1`)

---

## 1. Current Branch & HEAD

- **Branch:** `security/phase-2-hardening` (branched from `integration/v1-plus-phase1` @ `0fd5a31ad179b751423a45f30618b6527923f907`)
- **Working Tree:** Contains uncommitted Phase 2, Phase 3, and Phase 3.2 security remediation changes + verification reports, all preserved intact (`git diff --check` clean).

---

## 2. Complete List of Modified and New Files (Since `0fd5a31`)

### Modified Files (`HandshakeCore`)
- `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/KeychainManager.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/PairingEngine.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Database/DatabaseManager.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Models/PairingInvitation.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Network/BLETransport.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeServer.swift`
- `Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift`

### New Files
- `Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase2Tests.swift`
- `Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase3Tests.swift`
- `SECURITY_PHASE_2_REPORT.md`
- `SECURITY_PHASE_3_REPORT.md`
- `SECURITY_PHASE_3_1_AUDIT.md`
- `SECURITY_PHASE_3_2_REPORT.md`
- `SECURITY_FINAL_REVIEW.md`
- `RELEASE_CANDIDATE_V1_REPORT.md`

*(All Phase 1 remediation changes from PR #1 and keyboard/BLE/system-control features are already committed in `0fd5a31`.)*

---

## 3. Security Review Status & Known Limitations

- **Final Security Review Verdict (`SECURITY_FINAL_REVIEW.md`):** **READY FOR PHYSICAL VALIDATION** (completed and passed).
- **Phase 1–3.2 Coverage:** All 14 original `run-1` audit findings and all Phase 3.1 approved fixes are implemented and verified.
- **Known Limitations:**
  - `KeychainManager` preserves `useDataProtectionKeychain: false` default on macOS to remain compatible with existing login-Keychain pairings and avoid `errSecMissingEntitlement` (`-34018`) without `keychain-access-groups`.
  - `DatabaseManager` enforces `0o700` on the parent directory and `0o600` on `.sqlite`, `-wal`, and `-shm` at `openDatabase()` and `close()`; transient `-wal`/`-shm` files recreated mid-session after a checkpoint rely on the `0o700` parent directory until `close()`.
  - `CGEvent.post(tap: .cghidEventTap)` requires `com.apple.security.app-sandbox = false` and user-granted macOS **Accessibility** permission; external HDMI/DisplayPort/USB-C monitor brightness is not controlled by macOS `NX_KEYTYPE_BRIGHTNESS_*` events (built-in and Apple displays are supported).

---

## 4. Physical-Device Testing Status

- **Hardware:** Physical **MacBook Air M4** + **iPhone 16e**
- **Result:** **16 / 16 acceptance checks passed**, covering:
  - QR pairing and 6-digit SAS trust confirmation
  - Disconnect, reconnect, and trust revocation
  - Sleep Mac, Volume, and Brightness controls
  - Remote Keyboard, modifier combinations, and key release
  - Wi-Fi transport and BLE fallback
  - Network interruption recovery
  - Force-quit and relaunch recovery

---

## 5. Build & Test Verification

- **`HandshakeCoreTests` (`swift test --package-path Packages/HandshakeCore`):** **272 / 272 passed**, **0 failures** (`BLETransportTests` 15/15, `SecurityRemediationPhase1Tests` 33/33, `SecurityRemediationPhase2Tests` 5/5, `SecurityRemediationPhase3Tests` 9/9, `V1Phase1IntegrationTests` 7/7).
- **`Handshake-macOS` (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' build`):** **BUILD SUCCEEDED**
- **`Handshake-iOS` (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' build`):** **BUILD SUCCEEDED**

---

## 6. Version & Build Numbers

Verified consistent across `Handshake.xcodeproj/project.pbxproj` (Debug & Release):
- **`Handshake-macOS`:** `MARKETING_VERSION = 1.0`, `CURRENT_PROJECT_VERSION = 1`, `PRODUCT_BUNDLE_IDENTIFIER = com.shrihaan.handshake.mac`
- **`Handshake-iOS`:** `MARKETING_VERSION = 1.0`, `CURRENT_PROJECT_VERSION = 1`, `PRODUCT_BUNDLE_IDENTIFIER = com.shrihaan.handshake.ios`
- **Signing Config:** `CODE_SIGN_STYLE = Automatic`, `CODE_SIGN_IDENTITY = "Apple Development"`, `DEVELOPMENT_TEAM = DW8DPY9ALB`

---

## 7. Private Distribution Instructions

### macOS (`Handshake-macOS`)
1. Archive in Xcode (`Product > Archive` for `Handshake-macOS`) or build Release with `Apple Development` / `Developer ID Application`.
2. Copy `Handshake-macOS.app` to `/Applications` (avoid launching from `DerivedData` for TCC stability).
3. On first launch, grant **Accessibility** permission in **System Settings → Privacy & Security → Accessibility** and allow **Local Network** / **Bluetooth** prompts.

### iOS (`Handshake-iOS`)
1. Register target iPhone UDIDs under team `DW8DPY9ALB` (or distribute via TestFlight / Ad Hoc).
2. Install via Xcode (`Product > Run` / `Archive`) and allow **Camera** (QR pairing), **Local Network**, and **Bluetooth** permissions.
3. Pair by scanning the Mac's QR code and confirming the matching 6-digit SAS code on both devices.

---

## 8. Remaining Release Blockers (For Private Distribution)

1. **Uncommitted Local Changes:** Phase 2–3.2 changes and reports are uncommitted on `security/phase-2-hardening` and awaiting commit + merge into `integration/v1-plus-phase1` / `main`.
2. **macOS Gatekeeper / Notarization:** `Apple Development` signing is suitable for your own Mac; distributing privately to *other* Macs without Gatekeeper warnings requires **Developer ID Application** signing and Apple notarization.
3. **iOS Provisioning:** Installing on *other* iPhones outside Xcode requires **Ad Hoc** UDID registration or **TestFlight**.
4. **README Documentation Drift:** `README.md` still references `222` tests and omits Remote Keyboard, Volume/Brightness, and TCC Accessibility setup notes (non-blocking for binary release, recommended to update with the release commit).

---

## 9. Recommended Release Tag

- **Recommended Tag:** `v1.0.0` (annotated tag on the final merged release commit after committing `security/phase-2-hardening`).
