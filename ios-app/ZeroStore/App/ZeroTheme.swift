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
