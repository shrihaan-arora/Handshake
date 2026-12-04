# Handshake — Phase 3.1 Independent Adversarial Security Audit

**Repository:** `/Users/SHREEHANARORA/dev/programs/hello-v1-stable`
**Branch:** `security/phase-2-hardening` (uncommitted Phase 2 + Phase 3 changes on `0fd5a31`)
**Mode:** Read-only independent audit (no production code modified).

---

## 1. Executive Summary

An independent adversarial review of all Phase 2 and Phase 3 modifications confirmed that the primary TCP acknowledgment pinning, pre-authentication audit DB isolation, pairing session teardown/overwrite protections, post-authentication replay-cache ordering, `NetworkFraming` timeout/cancellation handling, Keychain migration helper, and SQLite WAL/SHM permission hardening are sound. However, the audit identified **one Medium-severity unverified-rejection DoS/queue-wipe path** in `HandshakeClient.establishSession`, **two Low-severity edge cases** in `DatabaseManager` and `NetworkFraming`, and **five automated test coverage gaps**.

---

## 2. Findings

### Finding 1 — `HandshakeClient.establishSession` Accepts Unverified Rejection `CommandAcknowledgment` (Medium — OPEN)
- **Affected File & Function:** `Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift` — `establishSession` (`lines 457-461`), `executeCommandWithFallback` (`lines 670-675`), and `Applications/Handshake-iOS/Features/Dashboard/DashboardViewModel.swift` (`lines 684-690`).
- **Exact Evidence:** `HandshakeClient.establishSession` decodes `CommandAcknowledgment` from `respBytes` and immediately throws `ClientError.commandRejected(reason)` if `ack.status` is `.rejected(reason)`, **without** calling `Self.verifyAcknowledgment(ack, expectedCommandId: sessionId, expectedHostPublicKeyHex: trustedHostPublicKeyHex)`. (By contrast, `HandshakeServer` signs all rejection acks via `makeAcknowledgment` at `HandshakeServer.swift:953`.)
- **Exploitability:** Any active LAN attacker intercepting unencrypted TCP (`5894`) during `SessionInitiation` can inject an unsigned `CommandAcknowledgment(status: .rejected("..."))`. `executeCommandWithFallback` treats `ClientError.commandRejected` as authoritative and aborts BLE fallback, and `DashboardViewModel` clears `cachedMasterPSK` and wipes the pending `ReliableKeyboardQueue`.
- **Reproduction Method:** Connect `HandshakeClient` to a rogue TCP `NWListener` that replies to `SessionInitiation` with an unsigned `CommandAcknowledgment(commandId: UUID(), status: .rejected("spoofed"), hostIdentity: anyIdentity)`.
- **Existing Mitigation:** `sendCommand` (`line 825`) and `CommandSession.sendCommand` (`line 1034`) verify acks via `verifyAcknowledgment`; BLE fallback is unaffected if Wi-Fi is disabled.
- **Recommended Remediation:** Verify `Self.verifyAcknowledgment(ack, expectedCommandId: sessionId, expectedHostPublicKeyHex: trustedHostPublicKeyHex)` before throwing `ClientError.commandRejected(reason)` in `establishSession`; if unverified, throw `ClientError.invalidAcknowledgment` (or `.connectionFailed`) without wiping `ReliableKeyboardQueue`.
- **Physical Hardware Needed:** No (reproducible in SwiftPM loopback).

### Finding 2 — `DatabaseManager` Mid-Session WAL/SHM Sidecar Creation After Checkpoint/Truncate (Low — PARTIALLY FIXED)
- **Affected File & Function:** `Packages/HandshakeCore/Sources/HandshakeCore/Database/DatabaseManager.swift` — `openDatabase()`, `enforceRestrictivePermissions()`, `close()`.
- **Exact Evidence:** `enforceRestrictivePermissions()` sets `0o700` on the parent directory and `0o600` on `.sqlite`, `-wal`, and `-shm` at `openDatabase()` and `close()`. If `-wal`/`-shm` are removed by a checkpoint/truncate and recreated mid-session by a repository write, they inherit the process `umask` (`0o644`) until `close()` or `enforceRestrictivePermissions()` runs again.
- **Exploitability:** Low — the `0o700` parent directory (`Handshake/`) already prevents non-owner local users from traversing or opening files inside it.
- **Reproduction Method:** Open `DatabaseManager`, execute `PRAGMA wal_checkpoint(TRUNCATE);`, insert a row, and inspect POSIX permissions on `-wal` before `close()`.
- **Existing Mitigation:** Parent directory `0o700` blocks non-owner access; `openDatabase()` and `close()` enforce `0o600`.
- **Recommended Remediation:** Optionally call `enforceRestrictivePermissions()` after `inTransaction` or periodic writes if strict `0o600` on transient `-wal`/`-shm` files is desired mid-session.
- **Physical Hardware Needed:** No.

### Finding 3 — `NetworkFraming.receive(from:timeoutSeconds: nil)` Does Not Propagate Swift `Task` Cancellation (Low — OPEN)
- **Affected File & Function:** `Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift` — `receive(from:timeoutSeconds:)` (`lines 72-74`).
- **Exact Evidence:** When `timeoutSeconds` is `nil` (used by `HandshakeServer` after `activeSession != nil`), `receive` calls `receiveInternal(from: connection)` directly without `withTaskCancellationHandler`.
- **Exploitability:** Low — `HandshakeServer.stop()` cancels all `NWConnection`s in `activeConnections`, which unblocks `receiveInternal`. Only affects callers that cancel a `Task` without cancelling the `NWConnection`.
- **Recommended Remediation:** Wrap the `timeoutSeconds == nil` path in `withTaskCancellationHandler` calling `connection.cancel()` on cancel.
- **Physical Hardware Needed:** No.

### Finding 4 — `KeychainManager` Data Protection Keychain Migration Deferred to Signed Entitlement Validation (Informational / NEEDS VALIDATION)
- **Affected File & Function:** `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/KeychainManager.swift` — `KeychainManager`, `KeychainMigration`.
- **Exact Evidence:** `KeychainManager.shared` defaults to `useDataProtectionKeychain: false` to preserve existing macOS login-Keychain pairings (`38ACF26A`) and avoid `errSecMissingEntitlement` (`-34018`) when `keychain-access-groups` is not present. `KeychainMigration.migrateAccount` is verified idempotent, verifies destination byte-for-byte before optional source deletion, and never logs secrets.
- **Physical Hardware Needed:** Yes — activating `useDataProtectionKeychain: true` on macOS requires signed entitlements and physical Mac + iPhone validation.

---

## 3. Audit Area Summaries

- **Audit 1 (Cryptographic Correctness):** `HandshakeClient.sendCommand` and `CommandSession.sendCommand` both enforce `verifyAcknowledgment` (pinned key, `commandId`, freshness, ECDSA). `HandshakeClient.establishSession` (`line 457`) is the one unverified `CommandAcknowledgment` rejection path (Finding 1).
- **Audit 2 (Network Concurrency):** `TimeoutGate` in `NetworkFraming.swift` uses `NSLock` + `takeContinuationIfNotCompleted()` guaranteeing single-resume across timeout, data arrival, error, and `Task` cancellation.
- **Audit 3 (Keychain):** `KeychainMigration.migrateAccount` is idempotent (`.alreadyMigrated` if destination exists), verifies `verifiedData == sourceData` before optional deletion, preserves source on any failure, and logs no secrets.
- **Audit 4 (SQLite):** `rejectSymlink(atPath:)` uses `attributesOfItem(atPath:)` (`lstat` semantics) on parent dir, `.sqlite`, `-wal`, and `-shm`; `0o700` parent directory + `0o600` files preserve SQLite locking.
- **Audit 5 (Pairing & BLE):** `HostPairingSession.hasActiveRequest`, `HandshakeServer` `requestValidated`, post-auth `validateAndRecordSessionId`, and `BLEPeripheralHost` per-command `TrustStore` + capability checks are all intact.

---

## 4. Test Coverage Gaps (Audit 6)

1. `CommandSession.sendCommand` (legacy TCP path) is not directly tested against forged/wrong-`commandId`/stale acks.
2. `HandshakeClient.establishSession` unsigned rejection ack handling is untested.
3. `HandshakeServer` `maxConcurrentConnections = 32` cap and `stop()` active-connection cancellation have no dedicated unit test.
4. `HandshakeServer` TCP `SessionInitiation` flood (analogous to the `BLEPeripheralHost` flood test) is not explicitly tested over TCP.
5. `KeychainMigration` is tested against `MockKeychainStore`; live macOS `SecItem*` with `kSecUseDataProtectionKeychain: true` cannot run in SwiftPM without signed entitlements.
