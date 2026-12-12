import SwiftUI

/// Monochrome palette aligned with the app icon: near-black (#09090B) canvas
/// and near-white (#FAFAFA) ink. Status colors (green/orange/red) stay semantic.
enum ZeroTheme {
    static let background = Color(red: 0.035, green: 0.035, blue: 0.043)
    static let accent = Color(red: 0.98, green: 0.98, blue: 0.98)
    static let onAccent = Color(red: 0.035, green: 0.035, blue: 0.043)
    static let surface = Color.white.opacity(0.06)
    static let surfaceRaised = Color.white.opacity(0.10)
    static let stroke = Color.white.opacity(0.12)
    static let muted = Color.white.opacity(0.62)
    static let accentSoft = Color.white.opacity(0.16)
}

/// Primary action button: #FAFAFA fill with #09090B ink — .borderedProminent
/// keeps the system white label on a near-white tint, which is unreadable.
struct PrimaryMonoButtonStyle: ButtonStyle {
    var compact = false

    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(compact ? .subheadline.weight(.bold) : .headline)
            .foregroundStyle(ZeroTheme.onAccent)
            .lineLimit(1)
            .minimumScaleFactor(0.8)
            .frame(maxWidth: .infinity)
            .padding(.vertical, compact ? 8 : 12)
            .padding(.horizontal, compact ? 14 : 16)
            .background(
                ZeroTheme.accent.opacity(
                    isEnabled ? (configuration.isPressed ? 0.72 : 1.0) : 0.45
                ),
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
    }
}
