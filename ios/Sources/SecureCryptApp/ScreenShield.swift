import SwiftUI
import UIKit

/// Keeps the app out of screenshots and screen recordings.
/// iOS has no public API for this: the window's layer is moved inside the protected layer of a secure
/// text field, which the system omits from captures. It relies on UIKit internals, so verify it on the
/// device after every iOS update.
struct ScreenShield: UIViewRepresentable {
    let enabled: Bool
    func makeUIView(context: Context) -> ShieldView { ShieldView() }
    func updateUIView(_ v: ShieldView, context: Context) { v.enabled = enabled }
}

final class ShieldView: UIView {
    var enabled = true { didSet { Self.fields.objectEnumerator()?.forEach { ($0 as? UITextField)?.isSecureTextEntry = enabled } } }
    /// One field per window (weak keys), so the layers are re-parented only once.
    private static let fields = NSMapTable<UIWindow, UITextField>.weakToStrongObjects()

    override func didMoveToWindow() {
        super.didMoveToWindow()
        DispatchQueue.main.async { [weak self] in self?.install() }
    }
    private func install() {
        guard let w = window, Self.fields.object(forKey: w) == nil, let parent = w.layer.superlayer else { return }
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        w.addSubview(field)
        field.layoutIfNeeded()
        parent.addSublayer(field.layer)
        let container: CALayer?
        if #available(iOS 17.0, *) { container = field.layer.sublayers?.last } else { container = field.layer.sublayers?.first }
        guard let c = container else { field.removeFromSuperview(); return }
        c.addSublayer(w.layer)
        field.isSecureTextEntry = enabled
        Self.fields.setObject(field, forKey: w)
    }
}
