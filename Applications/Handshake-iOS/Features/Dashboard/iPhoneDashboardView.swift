import SwiftUI
import HandshakeCore

public struct iPhoneDashboardView: View {
    @ObservedObject public var viewModel: DashboardViewModel

    public init(viewModel: DashboardViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: HandshakeTheme.Spacing.lg) {
                    // MARK: - Header & Connection Pill
                    VStack(spacing: HandshakeTheme.Spacing.xs) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("HANDSHAKE")
                                    .font(.caption)
                                    .fontWeight(.bold)
                                    .tracking(2.0)
                                    .foregroundStyle(.secondary)

                                Text("Local Control")
                                    .font(.largeTitle)
                                    .fontWeight(.bold)
                            }

                            Spacer()

                            HStack(spacing: HandshakeTheme.Spacing.xs) {
                                Button {
                                    viewModel.handleConnectionDiagnosticsTapped()
                                } label: {
                                    Image(systemName: "waveform.path.ecg")
                                        .font(.system(size: 16, weight: .semibold))
                                        .foregroundStyle(.primary)
                                        .frame(width: 36, height: 36)
                                        .background(.ultraThinMaterial, in: Circle())
                                        .overlay(
                                            Circle()
                                                .stroke(HandshakeTheme.Colors.hairline, lineWidth: 1)
                                        )
                                }
                                .accessibilityLabel("Activity and Diagnostics")
                                .accessibilityHint("Opens real-time transport, activity timeline, and latency diagnostics")

                                Button {
                                    viewModel.handleSecurityAuditTapped()
                                } label: {
                                    Image(systemName: "shield.lefthalf.filled")
                                        .font(.system(size: 17, weight: .semibold))
                                        .foregroundStyle(.primary)
                                        .frame(width: 36, height: 36)
                                        .background(.ultraThinMaterial, in: Circle())
                                        .overlay(
                                            Circle()
                                                .stroke(HandshakeTheme.Colors.hairline, lineWidth: 1)
                                        )
                                }
                                .accessibilityLabel("Security Posture Audit")
                                .accessibilityHint("Opens detailed cryptographic and transport security assessment")
                            }
                        }

                        // Connection Pill
                        HStack {
                            StatusPillView(state: viewModel.connectionState)
                            Spacer()
                            SecurityShieldBadge(status: viewModel.securityStatus)
                        }
                        .padding(.top, HandshakeTheme.Spacing.xs)
                    }
                    .padding(.horizontal, HandshakeTheme.Spacing.md)

                    // MARK: - Paired MacBook Identity Card
                    if let mac = viewModel.pairedMac {
                        HandshakeCard {
                            HStack(spacing: HandshakeTheme.Spacing.md) {
                                Image(systemName: mac.deviceType.sfSymbolName)
                                    .font(.system(size: 32, weight: .light))
                                    .foregroundStyle(.primary)
                                    .frame(width: 44, height: 44)
                                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm, style: .continuous))

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(mac.displayName)
                                        .font(.headline)
                                        .foregroundStyle(.primary)

                                    Text("\(mac.modelIdentifier) • \(mac.shortFingerprint)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }

                                Spacer()

                                Circle()
                                    .fill(viewModel.activeTransport != nil ? HandshakeTheme.Colors.connected : Color.secondary.opacity(0.4))
                                    .frame(width: 10, height: 10)
                            }
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("Paired device: \(mac.displayName), \(mac.modelIdentifier), fingerprint \(mac.shortFingerprint)")
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        // MARK: - Transport Selector (Wi-Fi / Bluetooth)
                        transportSelectorSection
                            .padding(.horizontal, HandshakeTheme.Spacing.md)
                    } else {
                        VStack(spacing: HandshakeTheme.Spacing.sm) {
                            // Option 1: Direct Bluetooth LE Pairing (Primary & Zero-Camera)
                            Button {
                                viewModel.handlePairViaBluetoothTapped()
                            } label: {
                                HandshakeCard {
                                    HStack(spacing: HandshakeTheme.Spacing.md) {
                                        Image(systemName: "dot.radiowaves.left.and.right")
                                            .font(.system(size: 26, weight: .semibold))
                                            .foregroundStyle(Color.accentColor)
                                            .frame(width: 44, height: 44)
                                            .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm, style: .continuous))

                                        VStack(alignment: .leading, spacing: 2) {
                                            HStack(spacing: 6) {
                                                Text("Pair via Bluetooth")
                                                    .font(.headline)
                                                    .foregroundStyle(.primary)

                                                Text("RECOMMENDED")
                                                    .font(.system(size: 9, weight: .bold))
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.blue.opacity(0.15), in: Capsule())
                                                    .foregroundStyle(.blue)
                                            }

                                            Text("Direct zero-camera setup with nearby Mac")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }

                                        Spacer()

                                        Image(systemName: "chevron.right")
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityElement(children: .combine)
                            .accessibilityLabel("Pair via Bluetooth. Direct zero-camera setup with nearby Mac.")

                            // Option 2: Camera QR Scan Pairing (Fallback)
                            Button {
                                viewModel.handlePairNewDeviceTapped()
                            } label: {
                                HandshakeCard {
                                    HStack(spacing: HandshakeTheme.Spacing.md) {
                                        Image(systemName: "qrcode.viewfinder")
                                            .font(.system(size: 26, weight: .medium))
                                            .foregroundStyle(.secondary)
                                            .frame(width: 44, height: 44)
                                            .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm, style: .continuous))

                                        VStack(alignment: .leading, spacing: 2) {
                                            Text("Pair via Camera")
                                                .font(.headline)
                                                .foregroundStyle(.primary)

                                            Text("Scan pairing QR code displayed on Mac")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }

                                        Spacer()

                                        Image(systemName: "chevron.right")
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityElement(children: .combine)
                            .accessibilityLabel("Pair via Camera. Scan pairing QR code displayed on Mac.")
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)
                    }

                    // MARK: - Command Execution Progress HUD
                    if viewModel.commandStage != .idle {
                        commandStageHUD
                            .transition(.opacity.combined(with: .scale(scale: 0.95)))
                            .padding(.horizontal, HandshakeTheme.Spacing.md)
                    }

                    // MARK: - Primary Control Actions (Large Buttons)
                    VStack(alignment: .leading, spacing: HandshakeTheme.Spacing.sm) {
                        Text("ACTIONS")
                            .font(.caption)
                            .fontWeight(.semibold)
                            .tracking(1.0)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, HandshakeTheme.Spacing.md)

                        HandshakeActionButton(
                            title: "Remote Keyboard",
                            subtitle: "Type into the focused application on \(viewModel.pairedMac?.displayName ?? "Mac")",
                            systemImage: "keyboard",
                            style: .primary,
                            isEnabled: viewModel.pairedMac != nil && !viewModel.isExecutingCommand,
                            isLoading: false,
                            statusBadge: nil
                        ) {
                            viewModel.handleOpenKeyboardTapped()
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        HandshakeActionButton(
                            title: "Sleep Mac",
                            subtitle: "Puts system into low-power sleep mode",
                            systemImage: "moon.zzz.fill",
                            style: .secondary,
                            isEnabled: viewModel.pairedMac != nil && !viewModel.isExecutingCommand,
                            isLoading: viewModel.isExecutingCommand && viewModel.commandStage.command == .sleep,
                            statusBadge: viewModel.commandStage.command == .sleep ? viewModel.commandStage.stageLabel : nil
                        ) {
                            viewModel.handleSleepMacTapped()
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        if viewModel.pairedMac != nil {
                            HandshakeActionButton(
                                title: viewModel.connectionState == .disconnected ? "Reconnect Session" : "Disconnect",
                                subtitle: viewModel.connectionState == .disconnected ? "Re-establish local connection to \(viewModel.pairedMac?.displayName ?? "Mac")" : "Releases active session keys without unpairing",
                                systemImage: viewModel.connectionState == .disconnected ? "arrow.clockwise" : "wifi.slash",
                                style: .secondary,
                                isEnabled: !viewModel.isExecutingCommand && viewModel.connectionState != .disconnecting,
                                isLoading: viewModel.connectionState == .disconnecting || viewModel.connectionState == .reconnecting,
                                statusBadge: viewModel.connectionState == .disconnecting ? "Disconnecting" : (viewModel.connectionState == .reconnecting ? "Reconnecting" : nil)
                            ) {
                                if viewModel.connectionState == .disconnected {
                                    viewModel.handleReconnectTapped()
                                } else {
                                    viewModel.handleDisconnectTapped()
                                }
                            }
                            .padding(.horizontal, HandshakeTheme.Spacing.md)
                        }
                    }

                    // MARK: - Secondary Actions
                    VStack(alignment: .leading, spacing: HandshakeTheme.Spacing.sm) {
                        Text("DEVICES")
                            .font(.caption)
                            .fontWeight(.semibold)
                            .tracking(1.0)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, HandshakeTheme.Spacing.md)

                        HandshakeActionButton(
                            title: "Pair New Device",
                            subtitle: "Scan a QR code from another Mac or iPad",
                            systemImage: "qrcode.viewfinder",
                            style: .secondary
                        ) {
                            viewModel.handlePairNewDeviceTapped()
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        if let mac = viewModel.pairedMac {
                            HandshakeActionButton(
                                title: "Forget \(mac.displayName)",
                                subtitle: "Revokes device trust and deletes Keychain records",
                                systemImage: "trash",
                                style: .destructive
                            ) {
                                viewModel.handleForgetDeviceTapped()
                            }
                            .padding(.horizontal, HandshakeTheme.Spacing.md)
                        }
                    }

                    // MARK: - Security Architecture Footnote
                    HStack(spacing: HandshakeTheme.Spacing.xs) {
                        Image(systemName: "checkmark.seal")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("Zero Cloud • Direct Local Wi-Fi & BLE Transport")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, HandshakeTheme.Spacing.md)
                    .padding(.bottom, HandshakeTheme.Spacing.lg)
                }
                .padding(.top, HandshakeTheme.Spacing.sm)
            }
            .sheet(isPresented: $viewModel.isPairingSheetPresented) {
                PairingScannerView(viewModel: viewModel)
            }
            .sheet(isPresented: $viewModel.isKeyboardModePresented) {
                KeyboardModeView(viewModel: viewModel)
            }
            .sheet(isPresented: $viewModel.isConnectionDiagnosticsPresented) {
                ConnectionDiagnosticsView(viewModel: viewModel)
            }
            .sheet(isPresented: $viewModel.isSecurityAuditPresented) {
                SecurityAuditView(status: viewModel.securityStatus)
            }
            .animation(.easeInOut(duration: 0.2), value: viewModel.activeTransport)
            .animation(.easeInOut(duration: 0.2), value: viewModel.connectionState)
            .alert(viewModel.alertTitle, isPresented: Binding(
                get: { viewModel.alertMessage != nil },
                set: { if !$0 { viewModel.dismissNotice() } }
            )) {
                Button("OK", role: .cancel) {
                    viewModel.dismissNotice()
                }
            } message: {
                if let message = viewModel.alertMessage {
                    Text(message)
                }
            }
            .alert("Forget \(viewModel.pairedMac?.displayName ?? "Mac")?", isPresented: $viewModel.isForgetConfirmationPresented) {
                Button("Forget Device", role: .destructive) {
                    viewModel.confirmForgetDevice()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This will permanently remove this device from your trusted peers. You will need to scan a new pairing QR code to reconnect.")
            }
        }
    }

    // MARK: - Command Execution Stage HUD Banner

    private var commandStageHUD: some View {
        HandshakeCard {
            HStack(spacing: HandshakeTheme.Spacing.md) {
                switch viewModel.commandStage {
                case .sending(let cmd):
                    ProgressView()
                        .progressViewStyle(.circular)
                        .scaleEffect(1.1)
                        .tint(.blue)
                        .frame(width: 36, height: 36)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Sending")
                                .font(.headline)
                                .fontWeight(.bold)
                                .foregroundStyle(.blue)

                            Text("• \(cmd.displayName)")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Text("Transmitting authenticated wire envelope...")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                case .executing(let cmd):
                    Image(systemName: "gearshape.2.fill")
                        .font(.system(size: 24))
                        .foregroundStyle(.orange)
                        .frame(width: 36, height: 36)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Executing")
                                .font(.headline)
                                .fontWeight(.bold)
                                .foregroundStyle(.orange)

                            Text("• \(cmd.displayName)")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Text("Invoking verified system action on Mac...")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                case .completed(let cmd, let details):
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 28))
                        .foregroundStyle(.green)
                        .frame(width: 36, height: 36)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Completed")
                                .font(.headline)
                                .fontWeight(.bold)
                                .foregroundStyle(.green)

                            Text("• \(cmd.displayName)")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Text(details)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                case .failed(let cmd, let reason):
                    Image(systemName: "xmark.octagon.fill")
                        .font(.system(size: 28))
                        .foregroundStyle(.red)
                        .frame(width: 36, height: 36)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Failed")
                                .font(.headline)
                                .fontWeight(.bold)
                                .foregroundStyle(.red)

                            Text("• \(cmd.displayName)")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Text(reason)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }

                case .idle:
                    EmptyView()
                }

                Spacer()
            }
            .padding(.vertical, HandshakeTheme.Spacing.xs)
        }
    }

    // MARK: - Transport Selector Section

    @ViewBuilder
    private var transportSelectorSection: some View {
        HandshakeCard {
            VStack(alignment: .leading, spacing: HandshakeTheme.Spacing.sm) {
                HStack(spacing: HandshakeTheme.Spacing.xs) {
                    Text("TRANSPORT")
                        .font(.caption)
                        .fontWeight(.bold)
                        .tracking(1.0)
                        .foregroundStyle(.secondary)

                    if let active = viewModel.activeTransport {
                        Text(active == .localWiFi ? "Wi-Fi" : (active == .bluetoothLE ? "Bluetooth" : "Hybrid"))
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(HandshakeTheme.Colors.connected.opacity(0.16), in: Capsule())
                            .foregroundStyle(HandshakeTheme.Colors.connected)
                    } else {
                        Text("Disconnected")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if viewModel.transportPreference != .automatic {
                        Button("Auto") {
                            viewModel.resetTransportPreferenceToAutomatic()
                        }
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Color.accentColor)
                        .disabled(viewModel.isSwitchingTransport)
                    }

                    Button {
                        viewModel.refreshTransportAvailability()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isSwitchingTransport)
                    .accessibilityLabel("Refresh Transport Availability")
                }

                HStack(spacing: HandshakeTheme.Spacing.sm) {
                    transportOptionButton(
                        title: "Wi-Fi",
                        subtitle: "Primary",
                        systemImage: "wifi",
                        state: viewModel.wifiTransportOptionState,
                        transport: .localWiFi
                    )

                    transportOptionButton(
                        title: "Bluetooth",
                        subtitle: "Secondary",
                        systemImage: "dot.radiowaves.left.and.right",
                        state: viewModel.bleTransportOptionState,
                        transport: .bluetoothLE
                    )
                }

                if let error = viewModel.transportSwitchError {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        Text(error)
                            .font(.caption2)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.top, 2)
                } else if viewModel.transportPreference != .automatic {
                    Text("Manual selection active for this session (\(viewModel.transportPreference == .bluetoothLE ? "Bluetooth" : "Wi-Fi")).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Wi-Fi preferred by default; automatically falls back to Bluetooth when unavailable.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func transportOptionButton(
        title: String,
        subtitle: String,
        systemImage: String,
        state: DashboardViewModel.TransportOptionState,
        transport: TransportType
    ) -> some View {
        let isActive = state == .active
        let isAvailable = state == .available
        let isSwitching = state == .switching

        let statusText: String = {
            switch state {
            case .active: return "Active"
            case .available: return "Available"
            case .unavailable: return "Unavailable"
            case .switching: return "Connecting…"
            }
        }()

        let statusColor: Color = {
            switch state {
            case .active: return HandshakeTheme.Colors.connected
            case .available: return Color.accentColor
            case .unavailable: return .secondary
            case .switching: return .orange
            }
        }()

        Button {
            viewModel.selectTransport(transport)
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Image(systemName: systemImage)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(isActive ? HandshakeTheme.Colors.connected : (isAvailable ? Color.accentColor : .secondary))

                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)

                    Spacer()

                    if isSwitching {
                        ProgressView()
                            .scaleEffect(0.7)
                    } else if isActive {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.caption)
                            .foregroundStyle(HandshakeTheme.Colors.connected)
                    }
                }

                HStack(spacing: 4) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 6, height: 6)
                    Text("\(statusText) • \(subtitle)")
                        .font(.caption2)
                        .foregroundStyle(isActive ? HandshakeTheme.Colors.connected : .secondary)
                        .lineLimit(1)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                isActive ? HandshakeTheme.Colors.connected.opacity(0.10) : Color.primary.opacity(0.05),
                in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm, style: .continuous)
                    .stroke(
                        isActive ? HandshakeTheme.Colors.connected : (isAvailable ? Color.accentColor.opacity(0.35) : HandshakeTheme.Colors.hairline),
                        lineWidth: isActive ? 1.5 : 1
                    )
            )
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isSwitchingTransport || viewModel.isExecutingCommand)
        .accessibilityLabel("\(title) transport, \(statusText)")
    }
}
