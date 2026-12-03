import SwiftUI
import HandshakeCore

public struct KeyboardModeView: View {
    @ObservedObject public var viewModel: DashboardViewModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var focusTrigger: Int = 0

    public init(viewModel: DashboardViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            VStack(spacing: HandshakeTheme.Spacing.sm) {
                // MARK: - Header Status & Device Card
                HStack(spacing: HandshakeTheme.Spacing.sm) {
                    Image(systemName: "keyboard.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(Color.accentColor)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.pairedMac?.displayName ?? "Connected Mac")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)

                        Text(viewModel.keyboardTransmissionStatus)
                            .font(.caption2)
                            .foregroundStyle(
                                viewModel.keyboardTransmissionHasError
                                    ? Color.red
                                    : (viewModel.keyboardIsTransmitting ? Color.accentColor : Color.secondary)
                            )
                            .lineLimit(3)
                    }

                    Spacer()

                    if viewModel.keyboardIsTransmitting {
                        ProgressView()
                            .scaleEffect(0.75)
                    } else {
                        Circle()
                            .fill(transportDotColor)
                            .frame(width: 8, height: 8)
                    }
                }
                .padding(.horizontal, HandshakeTheme.Spacing.md)
                .padding(.vertical, HandshakeTheme.Spacing.xs)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md))
                .padding(.horizontal, HandshakeTheme.Spacing.md)
                .padding(.top, HandshakeTheme.Spacing.xs)

                // MARK: - Active Typing Canvas Card
                FocusedInputStreamView(
                    snapshot: viewModel.keyboardStreamSnapshot,
                    hasActiveModifiers: !viewModel.activeKeyboardModifiers.isEmpty,
                    activeModifiersLabel: activeModifiersLabel,
                    onClear: {
                        viewModel.clearKeyboardPreview()
                    },
                    onTapFocus: {
                        focusTrigger &+= 1
                    }
                )
                .padding(.horizontal, HandshakeTheme.Spacing.md)

                // MARK: - System Controls (Volume & Brightness)
                HStack(spacing: 8) {
                    // Volume Cluster
                    HStack(spacing: 6) {
                        repeatableSystemControlButton(.volumeDown, systemImage: "speaker.wave.1.fill", a11y: "Volume Down")
                        Button {
                            viewModel.handleSystemControlTapped(.volumeMute)
                        } label: {
                            Image(systemName: "speaker.slash.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Color.primary)
                                .frame(width: 34, height: 30)
                                .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Mute or Unmute")
                        repeatableSystemControlButton(.volumeUp, systemImage: "speaker.wave.3.fill", a11y: "Volume Up")
                    }

                    Spacer(minLength: 4)

                    // Brightness Cluster
                    HStack(spacing: 6) {
                        repeatableSystemControlButton(.brightnessDown, systemImage: "sun.min.fill", a11y: "Brightness Down")
                        repeatableSystemControlButton(.brightnessUp, systemImage: "sun.max.fill", a11y: "Brightness Up")
                    }
                }
                .padding(.horizontal, HandshakeTheme.Spacing.md)
                .padding(.vertical, 6)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md))
                .padding(.horizontal, HandshakeTheme.Spacing.md)

                // MARK: - Modifier Row (Cmd, Ctrl, Opt, Shift, Fn)
                HStack(spacing: 6) {
                    modifierButton(.command, label: "⌘ Cmd")
                    modifierButton(.control, label: "⌃ Ctrl")
                    modifierButton(.option, label: "⌥ Opt")
                    modifierButton(.shift, label: "⇧ Shift")
                    modifierButton(.fn, label: "fn")
                }
                .padding(.horizontal, HandshakeTheme.Spacing.md)

                // MARK: - Special Keys & Arrow Navigation Row
                HStack(spacing: 6) {
                    specialKeyButton(.escape, label: "esc")
                    specialKeyButton(.tab, label: "tab ⇥")

                    Spacer(minLength: 4)

                    // Arrow Navigation Cluster
                    HStack(spacing: 4) {
                        arrowButton(.leftArrow, systemImage: "chevron.left", a11y: "Left Arrow")
                        arrowButton(.upArrow, systemImage: "chevron.up", a11y: "Up Arrow")
                        arrowButton(.downArrow, systemImage: "chevron.down", a11y: "Down Arrow")
                        arrowButton(.rightArrow, systemImage: "chevron.right", a11y: "Right Arrow")
                    }

                    Spacer(minLength: 4)

                    specialKeyButton(.returnKey, label: "↵", isAccent: true)
                }
                .padding(.horizontal, HandshakeTheme.Spacing.md)

                // Invisible UIKeyInput responder keeping the native keyboard active
                NativeKeyboardInputView(
                    focusTrigger: focusTrigger,
                    onInsert: { text in
                        viewModel.handleKeyboardInsert(text: text)
                    },
                    onDelete: {
                        viewModel.handleKeyboardDelete()
                    }
                )
                .frame(height: 1)
                .opacity(0.01)

                Spacer()
            }
            .navigationTitle("Remote Keyboard")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if !viewModel.activeKeyboardModifiers.isEmpty {
                        Button("Release Keys") {
                            viewModel.handleReleaseAllKeysTapped()
                        }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") {
                        viewModel.handleKeyboardDismissTapped()
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    viewModel.stopRepeatingSystemControl()
                    viewModel.handleReleaseAllKeysTapped()
                }
            }
            .onDisappear {
                viewModel.stopRepeatingSystemControl()
            }
        }
    }

    private var transportDotColor: Color {
        switch viewModel.keyboardTransportState {
        case .connected, .authenticated, .resumingQueuedInput:
            return HandshakeTheme.Colors.connected
        case .temporarilyCongested, .reconnecting:
            return Color.orange
        case .unavailable:
            return HandshakeTheme.Colors.disconnected
        }
    }

    private var activeModifiersLabel: String {
        KeyboardPayload.Modifier.allCases
            .filter { viewModel.activeKeyboardModifiers.contains($0) }
            .map(\.symbol)
            .joined(separator: " + ")
    }

    @ViewBuilder
    private func modifierButton(_ modifier: KeyboardPayload.Modifier, label: String) -> some View {
        let isActive = viewModel.activeKeyboardModifiers.contains(modifier)
        Button {
            viewModel.toggleKeyboardModifier(modifier)
        } label: {
            Text(label)
                .font(.caption.weight(isActive ? .bold : .medium))
                .foregroundStyle(isActive ? Color.white : Color.primary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(
                    isActive ? Color.accentColor : Color.primary.opacity(0.08),
                    in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm)
                        .stroke(isActive ? Color.accentColor : HandshakeTheme.Colors.hairline, lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(modifier.displayName) modifier")
        .accessibilityValue(isActive ? "Active" : "Inactive")
    }

    @ViewBuilder
    private func specialKeyButton(_ key: KeyboardPayload.SpecialKey, label: String, isAccent: Bool = false) -> some View {
        Button {
            viewModel.handleSpecialKeyTapped(key)
        } label: {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isAccent ? Color.accentColor : Color.primary)
                .padding(.horizontal, 10)
                .padding(.vertical, 9)
                .background(
                    isAccent ? Color.accentColor.opacity(0.15) : Color.primary.opacity(0.08),
                    in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm)
                )
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func arrowButton(_ key: KeyboardPayload.SpecialKey, systemImage: String, a11y: String) -> some View {
        Button {
            viewModel.handleSpecialKeyTapped(key)
        } label: {
            Image(systemName: systemImage)
                .font(.caption.weight(.bold))
                .foregroundStyle(Color.primary)
                .frame(width: 32, height: 32)
                .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(a11y)
    }

    @ViewBuilder
    private func repeatableSystemControlButton(_ command: CommandType, systemImage: String, a11y: String) -> some View {
        Image(systemName: systemImage)
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color.primary)
            .frame(width: 36, height: 30)
            .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm))
            .contentShape(RoundedRectangle(cornerRadius: HandshakeTheme.Radius.sm))
            .onLongPressGesture(minimumDuration: 0.25, maximumDistance: 24, pressing: { isPressing in
                if isPressing {
                    viewModel.startRepeatingSystemControl(command)
                } else {
                    viewModel.stopRepeatingSystemControl()
                }
            }, perform: {})
            .accessibilityLabel(a11y)
            .accessibilityAddTraits(.isButton)
    }
}

private struct InputStreamBottomMaxYKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = nextValue()
    }
}

private struct FocusedInputStreamView: View {
    let snapshot: ReliableKeyboardQueue.PresentationSnapshot
    let hasActiveModifiers: Bool
    let activeModifiersLabel: String
    let onClear: () -> Void
    let onTapFocus: () -> Void

    @State private var scrollState = InputStreamScrollState()
    @State private var viewportHeight: CGFloat = 0

    private var combinedText: String {
        snapshot.combinedText
    }

    private var styledStreamText: Text {
        Text(snapshot.deliveredText)
            .foregroundColor(.primary)
        + Text(snapshot.inFlightText)
            .foregroundColor(Color.blue.opacity(0.95))
        + Text(snapshot.queuedText)
            .foregroundColor(Color.orange)
    }

    var body: some View {
        HandshakeCard {
            VStack(alignment: .leading, spacing: HandshakeTheme.Spacing.xs) {
                HStack(spacing: 6) {
                    Label("FOCUSED INPUT STREAM", systemImage: "macbook")
                        .font(.caption2)
                        .fontWeight(.bold)
                        .tracking(1.0)
                        .foregroundStyle(.secondary)

                    if !snapshot.inFlightText.isEmpty {
                        Text("Sending")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.blue.opacity(0.18), in: Capsule())
                            .foregroundStyle(Color.blue)
                    }

                    if !snapshot.queuedText.isEmpty {
                        Text("Queued \(snapshot.queuedText.count)")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.18), in: Capsule())
                            .foregroundStyle(Color.orange)
                    } else if !snapshot.deliveredText.isEmpty && snapshot.inFlightText.isEmpty {
                        Text("Delivered")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if hasActiveModifiers {
                        Text(activeModifiersLabel)
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.2), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                    }

                    if !snapshot.deliveredText.isEmpty {
                        Button("Clear") {
                            scrollState.resumeAutoFollow()
                            onClear()
                        }
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    }
                }

                ScrollViewReader { proxy in
                    ScrollView(.vertical, showsIndicators: true) {
                        ZStack(alignment: .topLeading) {
                            if snapshot.isEmpty {
                                Text("Type on the iOS keyboard below or tap a modifier (⌘ ⌃ ⌥ ⇧ fn) then press a key or arrow.")
                                    .font(.subheadline)
                                    .foregroundStyle(.tertiary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(.vertical, 4)
                            } else {
                                VStack(alignment: .leading, spacing: 0) {
                                    styledStreamText
                                        .font(.system(.subheadline, design: .monospaced))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.vertical, 4)

                                    Color.clear
                                        .frame(height: 1)
                                        .id("input-stream-bottom")
                                        .background(
                                            GeometryReader { geo in
                                                Color.clear.preference(
                                                    key: InputStreamBottomMaxYKey.self,
                                                    value: geo.frame(in: .named("inputStreamScroll")).maxY
                                                )
                                            }
                                        )
                                }
                            }
                        }
                    }
                    .coordinateSpace(name: "inputStreamScroll")
                    .frame(minHeight: 72, maxHeight: 120)
                    .background(
                        GeometryReader { geo in
                            Color.clear
                                .onAppear {
                                    viewportHeight = geo.size.height
                                }
                                .onChange(of: geo.size.height) { _, newHeight in
                                    viewportHeight = newHeight
                                }
                        }
                    )
                    .onPreferenceChange(InputStreamBottomMaxYKey.self) { bottomMaxY in
                        scrollState.updateViewportMetrics(
                            bottomMaxY: bottomMaxY,
                            viewportHeight: viewportHeight
                        )
                    }
                    .onChange(of: combinedText) { _, newValue in
                        guard !newValue.isEmpty, scrollState.isAutoFollowEnabled else { return }
                        withAnimation(.easeOut(duration: 0.12)) {
                            proxy.scrollTo("input-stream-bottom", anchor: .bottom)
                        }
                    }
                    .overlay(alignment: .bottomTrailing) {
                        if !scrollState.isAutoFollowEnabled && !snapshot.isEmpty {
                            Button {
                                scrollState.resumeAutoFollow()
                                withAnimation(.easeOut(duration: 0.15)) {
                                    proxy.scrollTo("input-stream-bottom", anchor: .bottom)
                                }
                            } label: {
                                Label("Latest", systemImage: "arrow.down")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(.ultraThinMaterial, in: Capsule())
                            }
                            .buttonStyle(.plain)
                            .padding(4)
                        }
                    }
                }
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            onTapFocus()
        }
    }
}
