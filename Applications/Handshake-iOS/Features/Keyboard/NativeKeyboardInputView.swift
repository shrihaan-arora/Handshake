import SwiftUI
import UIKit

/// Custom UIKit responder adopting UIKeyInput for zero-buffer incremental text capture.
public final class KeyInputResponderView: UIView, UIKeyInput {
    public var onInsertText: ((String) -> Void)?
    public var onDeleteBackward: (() -> Void)?

    override public var canBecomeFirstResponder: Bool { true }

    /// Always true so iOS soft-keyboard keeps the Backspace / Delete key enabled.
    public var hasText: Bool { true }

    override public func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil && !isFirstResponder {
            DispatchQueue.main.async { [weak self] in
                guard let self, self.window != nil, !self.isFirstResponder else { return }
                let became = self.becomeFirstResponder()
                print("[KeyboardDiag][iPhone] Stage 1 didMoveToWindow becomeFirstResponder=\(became)")
            }
        }
    }

    public func insertText(_ text: String) {
        print("[KeyboardDiag][iPhone] Stage 1 insertText len=\(text.count) isNewline=\(text == "\n")")
        onInsertText?(text)
    }

    public func deleteBackward() {
        print("[KeyboardDiag][iPhone] Stage 1 deleteBackward")
        onDeleteBackward?()
    }

    // Standard Keyboard Configuration
    public var keyboardType: UIKeyboardType = .default
    public var autocorrectionType: UITextAutocorrectionType = .no
    public var autocapitalizationType: UITextAutocapitalizationType = .none
    public var smartQuotesType: UITextSmartQuotesType = .no
    public var smartDashesType: UITextSmartDashesType = .no
    public var spellCheckingType: UITextSpellCheckingType = .no
    public var returnKeyType: UIReturnKeyType = .default
    public var enablesReturnKeyAutomatically: Bool = false
}

/// SwiftUI wrapper for KeyInputResponderView to seamlessly bridge native iOS keyboard events.
public struct NativeKeyboardInputView: UIViewRepresentable {
    public let focusTrigger: Int
    public let onInsert: (String) -> Void
    public let onDelete: () -> Void

    public init(
        focusTrigger: Int = 0,
        onInsert: @escaping (String) -> Void,
        onDelete: @escaping () -> Void
    ) {
        self.focusTrigger = focusTrigger
        self.onInsert = onInsert
        self.onDelete = onDelete
    }

    public final class Coordinator {
        var lastFocusTrigger: Int = 0
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    public func makeUIView(context: Context) -> KeyInputResponderView {
        let view = KeyInputResponderView()
        view.backgroundColor = .clear
        view.onInsertText = onInsert
        view.onDeleteBackward = onDelete
        context.coordinator.lastFocusTrigger = focusTrigger

        // Request keyboard once attached on next runloop tick; didMoveToWindow also ensures presentation
        DispatchQueue.main.async {
            if view.window != nil && !view.isFirstResponder {
                let became = view.becomeFirstResponder()
                print("[KeyboardDiag][iPhone] Stage 1 makeUIView becomeFirstResponder=\(became)")
            }
        }
        return view
    }

    public func updateUIView(_ uiView: KeyInputResponderView, context: Context) {
        uiView.onInsertText = onInsert
        uiView.onDeleteBackward = onDelete
        if context.coordinator.lastFocusTrigger != focusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            DispatchQueue.main.async {
                if uiView.window != nil && !uiView.isFirstResponder {
                    let became = uiView.becomeFirstResponder()
                    print("[KeyboardDiag][iPhone] Stage 1 tap-refocus becomeFirstResponder=\(became)")
                }
            }
        } else if uiView.window != nil && !uiView.isFirstResponder {
            DispatchQueue.main.async {
                if uiView.window != nil && !uiView.isFirstResponder {
                    _ = uiView.becomeFirstResponder()
                }
            }
        }
    }
}
