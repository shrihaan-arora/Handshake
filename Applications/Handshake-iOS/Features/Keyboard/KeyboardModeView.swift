import SwiftUI
import UIKit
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
                    Image(systemName: viewModel.activeRemoteInputMode == .keyboard ? "keyboard.fill" : "hand.draw.fill")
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

                // MARK: - Keyboard / Trackpad Mode Switch
                Picker(
                    "Input Mode",
                    selection: Binding(
                        get: { viewModel.activeRemoteInputMode },
                        set: { viewModel.setRemoteInputMode($0) }
                    )
                ) {
                    ForEach(DashboardViewModel.RemoteInputMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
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

                if viewModel.activeRemoteInputMode == .keyboard {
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
                } else {
                    // MARK: - Trackpad Mode
                    VStack(spacing: HandshakeTheme.Spacing.sm) {
                        HStack(spacing: 8) {
                            Image(systemName: "tortoise.fill")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Slider(value: $viewModel.trackpadSensitivity, in: 0.5...3.0, step: 0.1)
                                .accessibilityLabel("Trackpad Sensitivity")
                            Image(systemName: "hare.fill")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text(String(format: "%.1fx", viewModel.trackpadSensitivity))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 34, alignment: .trailing)
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        ZStack(alignment: .topTrailing) {
                            TrackpadSurfaceView(
                                onMove: { dx, dy in
                                    viewModel.handleTrackpadMove(dx: dx, dy: dy)
                                },
                                onScroll: { sx, sy in
                                    viewModel.handleTrackpadScroll(sx: sx, sy: sy)
                                },
                                onTap: { button in
                                    viewModel.handleTrackpadTap(button: button)
                                },
                                onButtonDown: { button in
                                    viewModel.handleTrackpadButtonDown(button)
                                },
                                onButtonUp: { button in
                                    viewModel.handleTrackpadButtonUp(button)
                                },
                                onSystemGesture: { action in
                                    viewModel.handleTrackpadSystemGesture(action)
                                },
                                onCancelled: {
                                    viewModel.handleTrackpadCancelled()
                                }
                            )
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .background(
                                RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md)
                                    .fill(Color.primary.opacity(0.05))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md)
                                    .stroke(
                                        viewModel.isTrackpadDragging ? Color.accentColor : HandshakeTheme.Colors.hairline,
                                        lineWidth: viewModel.isTrackpadDragging ? 1.5 : 1
                                    )
                                    .allowsHitTesting(false)
                            )
                            .overlay(alignment: .center) {
                                VStack(spacing: 6) {
                                    Image(systemName: "hand.draw")
                                        .font(.title2)
                                        .foregroundStyle(.tertiary)
                                    Text("1-finger move • 2-finger scroll • 3-finger up: Mission Control • 4-finger swipe: Spaces")
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)
                                        .multilineTextAlignment(.center)
                                        .padding(.horizontal, 24)
                                }
                                .allowsHitTesting(false)
                            }

                            if viewModel.isTrackpadDragging {
                                Label("Dragging", systemImage: "hand.pinch.fill")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.accentColor.opacity(0.18), in: Capsule())
                                    .foregroundStyle(Color.accentColor)
                                    .padding(10)
                                    .allowsHitTesting(false)
                            }
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)

                        HStack(spacing: HandshakeTheme.Spacing.sm) {
                            trackpadMouseButton(title: "Left Click", button: .left)
                            trackpadMouseButton(title: "Right Click", button: .right)
                        }
                        .padding(.horizontal, HandshakeTheme.Spacing.md)
                        .padding(.bottom, HandshakeTheme.Spacing.sm)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .navigationTitle(viewModel.activeRemoteInputMode == .keyboard ? "Remote Keyboard" : "Remote Trackpad")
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
                        viewModel.handleTrackpadCancelled()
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
                    viewModel.handleTrackpadCancelled()
                }
            }
            .onDisappear {
                viewModel.stopRepeatingSystemControl()
                viewModel.handleTrackpadCancelled()
            }
        }
        .interactiveDismissDisabled(viewModel.activeRemoteInputMode == .trackpad)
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

    @ViewBuilder
    private func trackpadMouseButton(title: String, button: TrackpadPayload.MouseButton) -> some View {
        TrackpadPressButton(
            title: title,
            onDown: {
                viewModel.handleTrackpadButtonDown(button)
            },
            onUp: {
                viewModel.handleTrackpadButtonUp(button)
            }
        )
    }
}

private struct TrackpadPressButton: View {
    let title: String
    let onDown: () -> Void
    let onUp: () -> Void

    @State private var isPressed = false

    var body: some View {
        Text(title)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(isPressed ? Color.white : Color.primary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(
                isPressed ? Color.accentColor : Color.primary.opacity(0.08),
                in: RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md)
            )
            .overlay(
                RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md)
                    .stroke(isPressed ? Color.accentColor : HandshakeTheme.Colors.hairline, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: HandshakeTheme.Radius.md))
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in
                        if !isPressed {
                            isPressed = true
                            onDown()
                        }
                    }
                    .onEnded { _ in
                        if isPressed {
                            isPressed = false
                            onUp()
                        }
                    }
            )
            .accessibilityAddTraits(.isButton)
    }
}

private struct TrackpadSurfaceView: UIViewRepresentable {
    let onMove: (Double, Double) -> Void
    let onScroll: (Double, Double) -> Void
    let onTap: (TrackpadPayload.MouseButton) -> Void
    let onButtonDown: (TrackpadPayload.MouseButton) -> Void
    let onButtonUp: (TrackpadPayload.MouseButton) -> Void
    let onSystemGesture: (TrackpadPayload.Action) -> Void
    let onCancelled: () -> Void

    func makeUIView(context: Context) -> TrackpadTouchUIView {
        let view = TrackpadTouchUIView()
        view.onMove = onMove
        view.onScroll = onScroll
        view.onTap = onTap
        view.onButtonDown = onButtonDown
        view.onButtonUp = onButtonUp
        view.onSystemGesture = onSystemGesture
        view.onCancelled = onCancelled
        return view
    }

    func updateUIView(_ uiView: TrackpadTouchUIView, context: Context) {
        uiView.onMove = onMove
        uiView.onScroll = onScroll
        uiView.onTap = onTap
        uiView.onButtonDown = onButtonDown
        uiView.onButtonUp = onButtonUp
        uiView.onSystemGesture = onSystemGesture
        uiView.onCancelled = onCancelled
    }
}

private final class TrackpadTouchUIView: UIView {
    var onMove: ((Double, Double) -> Void)?
    var onScroll: ((Double, Double) -> Void)?
    var onTap: ((TrackpadPayload.MouseButton) -> Void)?
    var onButtonDown: ((TrackpadPayload.MouseButton) -> Void)?
    var onButtonUp: ((TrackpadPayload.MouseButton) -> Void)?
    var onSystemGesture: ((TrackpadPayload.Action) -> Void)?
    var onCancelled: (() -> Void)?

    private var activeTouches: Set<UITouch> = []
    private var maxTouchCount: Int = 0
    private var gestureStartTime: TimeInterval = 0
    private var totalDistance: CGFloat = 0
    private var isDraggingLeft: Bool = false
    private var dragTimer: Timer?
    private var multiTouchDetector = TrackpadMultiTouchGestureDetector()

    private let lightFeedback = UIImpactFeedbackGenerator(style: .light)
    private let mediumFeedback = UIImpactFeedbackGenerator(style: .medium)

    override init(frame: CGRect) {
        super.init(frame: frame)
        isMultipleTouchEnabled = true
        backgroundColor = .clear
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        // Prevent parent sheet/scroll gesture recognizers from hijacking trackpad touches.
        false
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        let wasEmpty = activeTouches.isEmpty
        for touch in touches {
            activeTouches.insert(touch)
        }
        maxTouchCount = max(maxTouchCount, activeTouches.count)

        if wasEmpty {
            gestureStartTime = ProcessInfo.processInfo.systemUptime
            totalDistance = 0
            lightFeedback.prepare()
            mediumFeedback.prepare()
        }
        print("[TrackpadDiag][Touch] touchesBegan active=\(activeTouches.count) max=\(maxTouchCount)")

        if activeTouches.count == 1 && !isDraggingLeft {
            scheduleDragTimer()
        } else {
            cancelDragTimer()
            if activeTouches.count >= 3 {
                let centroid = activeTouchCentroid()
                _ = multiTouchDetector.update(
                    fingerCount: activeTouches.count,
                    centroidX: Double(centroid.x),
                    centroidY: Double(centroid.y)
                )
            }
        }
    }

    private func activeTouchCentroid() -> CGPoint {
        guard !activeTouches.isEmpty else { return .zero }
        var sumX: CGFloat = 0
        var sumY: CGFloat = 0
        for touch in activeTouches {
            let loc = touch.location(in: self)
            sumX += loc.x
            sumY += loc.y
        }
        let count = CGFloat(activeTouches.count)
        return CGPoint(x: sumX / count, y: sumY / count)
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !activeTouches.isEmpty else { return }

        if activeTouches.count == 1, let touch = touches.first {
            let current = touch.location(in: self)
            let previous = touch.previousLocation(in: self)
            let dx = Double(current.x - previous.x)
            let dy = Double(current.y - previous.y)
            let stepDistance = hypot(current.x - previous.x, current.y - previous.y)
            totalDistance += stepDistance

            if totalDistance > 10 && !isDraggingLeft {
                cancelDragTimer()
            }

            if dx != 0 || dy != 0 {
                onMove?(dx, dy)
            }
        } else if activeTouches.count == 2 {
            cancelDragTimer()
            var sumDX: CGFloat = 0
            var sumDY: CGFloat = 0
            var count: CGFloat = 0
            for touch in activeTouches {
                let current = touch.location(in: self)
                let previous = touch.previousLocation(in: self)
                sumDX += current.x - previous.x
                sumDY += current.y - previous.y
                count += 1
            }
            if count > 0 {
                let avgDX = sumDX / count
                let avgDY = sumDY / count
                totalDistance += hypot(avgDX, avgDY)
                if avgDX != 0 || avgDY != 0 {
                    onScroll?(Double(avgDX), Double(avgDY))
                }
            }
        } else if activeTouches.count >= 3 {
            cancelDragTimer()
            let centroid = activeTouchCentroid()
            if let gesture = multiTouchDetector.update(
                fingerCount: activeTouches.count,
                centroidX: Double(centroid.x),
                centroidY: Double(centroid.y)
            ) {
                mediumFeedback.impactOccurred()
                onSystemGesture?(gesture)
            }
        }
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        for touch in touches {
            activeTouches.remove(touch)
        }

        if activeTouches.isEmpty {
            cancelDragTimer()
            if isDraggingLeft {
                isDraggingLeft = false
                onButtonUp?(.left)
            } else {
                let elapsed = ProcessInfo.processInfo.systemUptime - gestureStartTime
                if elapsed < 0.25 {
                    if maxTouchCount == 1 && totalDistance < 10 {
                        lightFeedback.impactOccurred()
                        onTap?(.left)
                    } else if maxTouchCount == 2 && totalDistance < 14 {
                        mediumFeedback.impactOccurred()
                        onTap?(.right)
                    }
                }
            }
            maxTouchCount = 0
            totalDistance = 0
            multiTouchDetector.reset()
        }
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        cancelDragTimer()
        activeTouches.removeAll()
        maxTouchCount = 0
        totalDistance = 0
        multiTouchDetector.reset()
        if isDraggingLeft {
            isDraggingLeft = false
        }
        onCancelled?()
    }

    private func scheduleDragTimer() {
        cancelDragTimer()
        dragTimer = Timer.scheduledTimer(withTimeInterval: 0.35, repeats: false) { [weak self] _ in
            guard let self else { return }
            guard self.activeTouches.count == 1,
                  self.maxTouchCount == 1,
                  self.totalDistance <= 10,
                  !self.isDraggingLeft else { return }
            self.isDraggingLeft = true
            self.mediumFeedback.impactOccurred()
            self.onButtonDown?(.left)
        }
    }

    private func cancelDragTimer() {
        dragTimer?.invalidate()
        dragTimer = nil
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
