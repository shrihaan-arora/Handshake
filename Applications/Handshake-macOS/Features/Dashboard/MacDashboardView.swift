import SwiftUI
import HandshakeCore

public struct MacDashboardView: View {

    @ObservedObject public var viewModel: MacDashboardViewModel

    public init(viewModel: MacDashboardViewModel) {
        self.viewModel = viewModel
    }

    // MARK: - Computed Permission State

    private var keyboardPermissionsGranted: Bool {
        viewModel.isAccessibilityTrusted &&
        viewModel.isEventPostingAllowed
    }

    private var permissionStatusMessage: String {

        if !viewModel.isAccessibilityTrusted {
            return "Accessibility permission has not been detected. Enable Handshake in System Settings → Privacy & Security → Accessibility."
        }

        if !viewModel.isEventPostingAllowed {
            return "macOS has not granted event-posting access. Check the permission status and refresh."
        }

        return "Both required macOS permission checks have passed."
    }

    // MARK: - Body

    public var body: some View {

        ScrollView {

            VStack(
                alignment: .leading,
                spacing: MacTheme.Spacing.lg
            ) {

                // MARK: Header

                headerSection

                // MARK: Transport Status

                transportSection

                // MARK: Keyboard Permissions

                keyboardPermissionSection

                // MARK: Trusted Devices

                TrustManagementView(viewModel: viewModel)

                // MARK: Security Audit Log

                auditLogSection

                // MARK: Footer

                footerSection
            }
            .padding(MacTheme.Spacing.xl)
        }
        .frame(minWidth: 640, minHeight: 500)
        .onAppear {

            viewModel.refreshAccessibilityStatus()
            viewModel.startServer()
        }
        .sheet(isPresented: $viewModel.isPairingSheetPresented) {
            MacPairingView(viewModel: viewModel)
        }
        .sheet(isPresented: $viewModel.isAuditHistorySheetPresented) {
            CommandHistoryView(viewModel: viewModel)
        }
    }

    // MARK: - Header

    private var headerSection: some View {

        HStack(alignment: .center) {

            VStack(alignment: .leading, spacing: 2) {

                Text("HANDSHAKE")
                    .font(.caption)
                    .fontWeight(.bold)
                    .tracking(2.0)
                    .foregroundStyle(.secondary)

                Text("Host Companion")
                    .font(.title)
                    .fontWeight(.bold)
            }

            Spacer()

            HStack(spacing: MacTheme.Spacing.sm) {

                Circle()
                    .fill(
                        viewModel.isAvailableForControl
                        ? MacTheme.Colors.connected
                        : MacTheme.Colors.idle
                    )
                    .frame(width: 10, height: 10)

                VStack(alignment: .trailing, spacing: 2) {

                    Text(
                        viewModel.isAvailableForControl
                        ? "Available"
                        : "Inactive"
                    )
                    .font(.headline)

                    Text(
                        viewModel.isAvailableForControl
                        ? "Ready for iPhone commands"
                        : "Remote listeners paused"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }

                Toggle(
                    "Mac Availability",
                    isOn: Binding(
                        get: {
                            viewModel.isAvailableForControl
                        },
                        set: {
                            viewModel.setAvailability($0)
                        }
                    )
                )
                .toggleStyle(.switch)
                .labelsHidden()
                .accessibilityLabel(
                    "Mac Availability for Local Control"
                )
                .accessibilityValue(
                    viewModel.isAvailableForControl
                    ? "Available"
                    : "Inactive"
                )
                .accessibilityHint(
                    "Toggles whether this Mac listens for commands from paired devices"
                )
            }
            .padding(.horizontal, MacTheme.Spacing.md)
            .padding(.vertical, MacTheme.Spacing.xs)
            .background(
                .ultraThinMaterial,
                in: RoundedRectangle(
                    cornerRadius: MacTheme.Radius.md
                )
            )
            .overlay(
                RoundedRectangle(
                    cornerRadius: MacTheme.Radius.md
                )
                .stroke(
                    MacTheme.Colors.hairline,
                    lineWidth: 1
                )
            )
        }
    }

    // MARK: - Transport

    private var transportSection: some View {

        MacCard {

            HStack(spacing: MacTheme.Spacing.lg) {

                VStack(alignment: .leading, spacing: 4) {

                    Label(
                        "Local Network Transport",
                        systemImage: "wifi"
                    )
                    .font(.headline)

                    Text(
                        "Application-Level AEAD (AES-256-GCM + P-256 ECDSA) on TCP 5894 (_handshake._tcp)"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel(
                    "Local Network Transport: Application-Level AEAD, AES-256-GCM and P-256 ECDSA, on TCP port 5894, Bonjour service handshake"
                )

                Spacer()

                VStack(alignment: .trailing, spacing: 4) {

                    Label(
                        "Bluetooth Low Energy",
                        systemImage: "dot.radiowaves.left.and.right"
                    )
                    .font(.headline)

                    Text("Peripheral advertisement ready")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel(
                    "Bluetooth Low Energy: Peripheral advertisement ready"
                )
            }
        }
    }

    // MARK: - Keyboard Permission Section

    private var keyboardPermissionSection: some View {

        MacCard {

            VStack(alignment: .leading, spacing: MacTheme.Spacing.md) {

                HStack(spacing: MacTheme.Spacing.sm) {

                    Image(
                        systemName: keyboardPermissionsGranted
                        ? "keyboard.badge.ellipsis"
                        : "exclamationmark.triangle.fill"
                    )
                    .font(.system(size: 22))
                    .foregroundStyle(
                        keyboardPermissionsGranted
                        ? MacTheme.Colors.connected
                        : .yellow
                    )

                    VStack(alignment: .leading, spacing: 3) {

                        Text(
                            keyboardPermissionsGranted
                            ? "Keyboard Permissions Available"
                            : "Remote Keyboard Permission Required"
                        )
                        .font(.headline)

                        Text(permissionStatusMessage)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(
                                horizontal: false,
                                vertical: true
                            )
                    }

                    Spacer()

                    Circle()
                        .fill(
                            keyboardPermissionsGranted
                            ? MacTheme.Colors.connected
                            : .yellow
                        )
                        .frame(width: 9, height: 9)
                }

                Divider()

                // Accessibility status

                permissionRow(
                    title: "Accessibility Authorization",
                    isGranted: viewModel.isAccessibilityTrusted
                )

                // Event posting status

                permissionRow(
                    title: "Event Posting Authorization",
                    isGranted: viewModel.isEventPostingAllowed
                )

                Divider()

                HStack {

                    Button("Grant Permission") {

                        viewModel.promptAccessibilityPermissions()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .accessibilityLabel(
                        "Grant Accessibility Permission"
                    )

                    Button("Refresh Status") {

                        viewModel.refreshAccessibilityStatus()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .accessibilityLabel(
                        "Refresh Keyboard Permission Status"
                    )

                    Spacer()
                }

                if keyboardPermissionsGranted {

                    Text(
                        "macOS permission checks passed. Actual keyboard injection still depends on successful event delivery."
                    )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: - Permission Row

    private func permissionRow(
        title: String,
        isGranted: Bool
    ) -> some View {

        HStack {

            Text(title)
                .font(.subheadline)

            Spacer()

            Label(
                isGranted ? "Granted" : "Not Granted",
                systemImage: isGranted
                ? "checkmark.circle.fill"
                : "xmark.circle.fill"
            )
            .font(.caption)
            .foregroundStyle(
                isGranted
                ? MacTheme.Colors.connected
                : .red
            )
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: - Audit Log

    private var auditLogSection: some View {

        VStack(
            alignment: .leading,
            spacing: MacTheme.Spacing.xs
        ) {

            HStack {

                Text("SECURITY AUDIT LOG")
                    .font(.caption)
                    .fontWeight(.semibold)
                    .tracking(1.0)
                    .foregroundStyle(.secondary)

                Spacer()

                Button {

                    viewModel.refreshCommandLogs()
                    viewModel.isAuditHistorySheetPresented = true

                } label: {

                    Label(
                        "Command History (\(viewModel.commandLogs.count))",
                        systemImage: "cylinder.split.1x2.fill"
                    )
                    .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .accessibilityLabel(
                    "Open SQLite Command Audit History"
                )
            }

            MacCard {

                VStack(
                    alignment: .leading,
                    spacing: 6
                ) {

                    if viewModel.recentAuditEvents.isEmpty {

                        Text("No recent security events.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                    } else {

                        ForEach(
                            viewModel.recentAuditEvents,
                            id: \.self
                        ) { event in

                            HStack(
                                alignment: .top,
                                spacing: MacTheme.Spacing.xs
                            ) {

                                Image(systemName: "shield.fill")
                                    .font(.caption2)
                                    .foregroundStyle(.green)
                                    .padding(.top, 2)

                                Text(event)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Footer

    private var footerSection: some View {

        HStack {

            Spacer()

            Text(
                "Handshake v1.0 • Phase 1 Native Foundation • Zero Cloud Infrastructure"
            )
            .font(.caption2)
            .foregroundStyle(.tertiary)

            Spacer()
        }
    }
}
