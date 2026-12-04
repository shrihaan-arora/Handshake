import SwiftUI
import HandshakeCore

public struct ConnectionDiagnosticsView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject public var viewModel: DashboardViewModel

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    public init(viewModel: DashboardViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                // MARK: - 1. Connection Health Summary
                Section("Connection Health Summary") {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(activeTransportTitle)
                                .font(.headline)
                            Text(activeTransportDescription)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        StatusPillView(state: viewModel.connectionState)
                    }
                    .padding(.vertical, 4)

                    DiagnosticRow(
                        title: "Transport Preference",
                        value: preferenceLabel,
                        icon: "arrow.triangle.branch"
                    )
                    DiagnosticRow(
                        title: "Connection Uptime",
                        value: uptimeDescription,
                        icon: "clock"
                    )
                    DiagnosticRow(
                        title: "Last Successful Communication",
                        value: lastCommunicationDescription,
                        icon: "checkmark.circle"
                    )
                }

                // MARK: - 2. Paired Mac & Security Binding
                Section("Connected MacBook") {
                    if let mac = viewModel.pairedMac {
                        DiagnosticRow(
                            title: "Device Name",
                            value: "\(mac.displayName) (\(mac.modelIdentifier))",
                            icon: mac.deviceType.sfSymbolName
                        )
                        DiagnosticRow(
                            title: "Identity Fingerprint",
                            value: mac.shortFingerprint,
                            icon: "key.fill"
                        )
                        DiagnosticRow(
                            title: "Encryption",
                            value: "AES-256-GCM + ECDSA P-256",
                            icon: "lock.shield.fill"
                        )
                    } else {
                        Text("No paired Mac configured.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                // MARK: - 3. Command Delivery & Errors
                Section("Command Delivery") {
                    DiagnosticRow(
                        title: "Delivered Commands",
                        value: "\(viewModel.commandSuccessCount)",
                        icon: "checkmark.seal"
                    )
                    DiagnosticRow(
                        title: "Failed Commands",
                        value: "\(viewModel.commandFailureCount)",
                        icon: "xmark.octagon"
                    )
                    if let lastError = viewModel.lastDiagnosticError {
                        DiagnosticRow(
                            title: "Most Recent Error",
                            value: lastError,
                            icon: "exclamationmark.triangle.fill",
                            tint: .orange
                        )
                    } else {
                        DiagnosticRow(
                            title: "Most Recent Error",
                            value: "None recorded in this session",
                            icon: "checkmark.shield"
                        )
                    }
                }

                // MARK: - 4. Measured Latency Metrics (Source-Labelled)
                Section("Measured Latency (Local Sources)") {
                    if let bleStats = viewModel.bleTransportMetricsSnapshot(), bleStats.totalCommands > 0 {
                        DiagnosticRow(
                            title: "CoreBluetooth Last Write",
                            value: String(format: "%.1f ms (BLE GATT)", bleStats.lastWriteMs),
                            icon: "dot.radiowaves.left.and.right"
                        )
                        DiagnosticRow(
                            title: "CoreBluetooth Last End-to-End",
                            value: String(format: "%.1f ms (%d sessions reused, %d established)",
                                          bleStats.lastEndToEndMs,
                                          bleStats.sessionReuseCount,
                                          bleStats.sessionEstablishCount),
                            icon: "speedometer"
                        )
                        if bleStats.writeFailures > 0 || bleStats.timeouts > 0 {
                            DiagnosticRow(
                                title: "BLE Write Failures / Timeouts",
                                value: "\(bleStats.writeFailures) write failures, \(bleStats.timeouts) timeouts",
                                icon: "exclamationmark.circle",
                                tint: .orange
                            )
                        }
                    } else {
                        DiagnosticRow(
                            title: "CoreBluetooth BLE Latency",
                            value: "Unavailable — no BLE commands sent in this session",
                            icon: "dot.radiowaves.left.and.right"
                        )
                    }

                    let tpSummary = viewModel.trackpadLatencyMetrics.summary()
                    if tpSummary.count > 0 {
                        DiagnosticRow(
                            title: "Trackpad iOS Pipeline (\(tpSummary.count) samples)",
                            value: String(format: "p50 %.1f ms • p95 %.1f ms • p99 %.1f ms",
                                          tpSummary.p50Ms, tpSummary.p95Ms, tpSummary.p99Ms),
                            icon: "hand.draw"
                        )
                    } else {
                        DiagnosticRow(
                            title: "Trackpad iOS Pipeline",
                            value: "Unavailable — no trackpad motion measured yet",
                            icon: "hand.draw"
                        )
                    }
                }

                // MARK: - 5. Activity Timeline
                Section("Activity Timeline") {
                    if viewModel.diagnosticTimeline.isEmpty {
                        Text("No connection or command activity recorded yet.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.diagnosticTimeline) { event in
                            HStack(alignment: .top, spacing: HandshakeTheme.Spacing.sm) {
                                Image(systemName: icon(for: event.category))
                                    .font(.caption)
                                    .foregroundStyle(color(for: event.category))
                                    .frame(width: 18, alignment: .center)
                                    .padding(.top, 2)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(event.summary)
                                        .font(.caption)
                                        .foregroundStyle(.primary)
                                    Text("\(event.category.rawValue) • \(Self.timeFormatter.string(from: event.timestamp))")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            }
            .navigationTitle("Activity & Diagnostics")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        viewModel.refreshTransportAvailability()
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .disabled(viewModel.isSwitchingTransport)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }

    private var activeTransportTitle: String {
        switch viewModel.activeTransport {
        case .localWiFi: return "Wi-Fi (Local TCP)"
        case .bluetoothLE: return "Bluetooth Low Energy"
        case .hybrid: return "Dual Transport"
        case nil: return "No Active Transport"
        }
    }

    private var activeTransportDescription: String {
        if let mac = viewModel.pairedMac, let active = viewModel.activeTransport {
            return "Active path to \(mac.displayName) over \(active == .localWiFi ? "Wi-Fi" : "Bluetooth LE")"
        }
        return "Status: \(viewModel.connectionState.statusTitle)"
    }

    private var preferenceLabel: String {
        switch viewModel.transportPreference {
        case .automatic: return "Automatic (Wi-Fi Primary, Bluetooth Secondary)"
        case .localWiFi: return "Manual (Wi-Fi Only)"
        case .bluetoothLE: return "Manual (Bluetooth Only)"
        }
    }

    private var uptimeDescription: String {
        guard let connectedAt = viewModel.sessionConnectedAt else {
            return "Unavailable (not connected)"
        }
        let elapsed = max(0, Int(Date().timeIntervalSince(connectedAt)))
        let mins = elapsed / 60
        let secs = elapsed % 60
        return mins > 0 ? "\(mins)m \(secs)s" : "\(secs)s"
    }

    private var lastCommunicationDescription: String {
        guard let last = viewModel.lastSuccessfulCommunicationAt else {
            return "Unavailable (no commands delivered yet)"
        }
        return Self.timeFormatter.string(from: last)
    }

    private func icon(for category: DashboardViewModel.DiagnosticActivityEvent.Category) -> String {
        switch category {
        case .connection: return "network"
        case .transportSwitch: return "arrow.left.arrow.right"
        case .command: return "paperplane.fill"
        case .error: return "exclamationmark.triangle.fill"
        }
    }

    private func color(for category: DashboardViewModel.DiagnosticActivityEvent.Category) -> Color {
        switch category {
        case .connection: return .blue
        case .transportSwitch: return .indigo
        case .command: return HandshakeTheme.Colors.connected
        case .error: return .orange
        }
    }
}

private struct DiagnosticRow: View {
    let title: String
    let value: String
    let icon: String
    var tint: Color = .accentColor

    var body: some View {
        HStack(spacing: HandshakeTheme.Spacing.sm) {
            Image(systemName: icon)
                .font(.body)
                .foregroundStyle(tint)
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(.primary)

                Text(value)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }
        }
        .padding(.vertical, 2)
    }
}
