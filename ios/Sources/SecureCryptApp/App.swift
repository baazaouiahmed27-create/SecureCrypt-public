import SwiftUI
import SecureCryptCore

@main
struct SecureCryptMain: App {
    var body: some Scene { WindowGroup { Gate() } }
}

/// App lock (relock after 30 s in background) and app-switcher cover.
struct Gate: View {
    @Environment(\.scenePhase) var phase
    @AppStorage("app_lock") var appLock = false
    @AppStorage("block_shots") var blockShots = true
    @AppStorage("app_language") var language = ""
    @ViewState var locked = UserDefaults.standard.bool(forKey: "app_lock")
    @ViewState var leftAt: Date?

    init() { Work.wipe() }

    var body: some View {
        ZStack {
            // While locked Root is not mounted, so typed texts and passwords are dropped.
            if locked && Auth.available { LockView { locked = false } } else { Root() }
            if blockShots && phase != .active {
                Color(.systemBackground).ignoresSafeArea()
                Image(systemName: "lock.fill").font(.largeTitle)
            }
        }
        .id(language)
        .background(ScreenShield(enabled: blockShots))
        .environment(\.layoutDirection, L10n.lang == "ar" ? .rightToLeft : .leftToRight)
        .onChange(of: phase) { p in
            if p == .background { leftAt = Date() }
            if p == .active, appLock, let l = leftAt, Date().timeIntervalSince(l) > 30 { Work.wipe(); locked = true }
            if p == .active { leftAt = nil }
        }
    }
}

struct LockView: View {
    let onUnlock: () -> Void
    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.fill").font(.system(size: 56)).foregroundColor(.accentColor)
            Text(t("applock_locked_label")).font(.title2)
            BigButton(title: t("applock_unlock_button"), icon: "faceid") { ask() }
        }
        .padding(32)
        .onAppear { ask() }
    }
    private func ask() { Auth.ask(t("applock_unlock_subtitle")) { if $0 { onUnlock() } } }
}

struct Root: View {
    @StateObject var ring = KeyRing()
    @ViewState var tab = 0
    @ViewState var cover: PixelImage?
    var body: some View {
        TabView(selection: $tab) {
            CryptoView(ring: ring).tabItem { Label(t("tab_crypto"), systemImage: "lock.fill") }.tag(0)
            HideView(ring: ring, cover: $cover).tabItem { Label(t("tab_hide"), systemImage: "eye.slash") }.tag(1)
            KeysView(ring: ring).tabItem { Label(t("tab_keys"), systemImage: "key.fill") }.tag(2)
            ImageEditView { cover = $0; tab = 1 }.tabItem { Label(t("tab_images"), systemImage: "photo") }.tag(3)
            ToolsView().tabItem { Label(t("tab_tools"), systemImage: "wrench.and.screwdriver") }.tag(4)
        }
    }
}
