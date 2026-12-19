// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import UIKit

// Unified Open Secret Manager design system across Desktop, Browser Extension,
// Android, and iOS: Porcelain (#EEEDE9 / #FFFFFF) in light appearance and Pure
// Neutral Graphite (#0E0E10 / #19191C) in dark appearance, with Terracotta
// (#B44B2C / #A34224 / #ED9676) accents tuned for WCAG 2.1 AA (>= 4.5:1)
// contrast and curated mineral pigment item avatars. System fonts only.

enum AppThemeMode: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }
}

/// Shared reactive theme preference persisted in the app group so both the main
/// app (including PrivacyCover) and the AutoFill extension follow the same choice.
final class ThemeSettings: ObservableObject {
    static let shared = ThemeSettings()
    private static let key = "app-theme"

    @Published var preference: AppThemeMode {
        didSet {
            let defaults = UserDefaults(suiteName: DeviceFolder.appGroup)
            if preference == .system {
                defaults?.removeObject(forKey: Self.key)
            } else {
                defaults?.set(preference.rawValue, forKey: Self.key)
            }
        }
    }

    var colorScheme: ColorScheme? {
        switch preference {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    private init() {
        let raw = UserDefaults(suiteName: DeviceFolder.appGroup)?.string(forKey: Self.key)
        self.preference = raw.flatMap(AppThemeMode.init(rawValue:)) ?? .system
    }

    func reload() {
        let raw = UserDefaults(suiteName: DeviceFolder.appGroup)?.string(forKey: Self.key)
        let stored = raw.flatMap(AppThemeMode.init(rawValue:)) ?? .system
        if stored != preference {
            preference = stored
        }
    }
}

extension Color {
    /// A colour that is `light` in the light appearance and `dark` in the dark one.
    init(light: UInt32, dark: UInt32) {
        self.init(uiColor: UIColor { traits in
            UIColor(rgb: traits.userInterfaceStyle == .dark ? dark : light)
        })
    }
}

private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1
        )
    }
}

enum OSM {
    /// Brand Terracotta primary CTA fill (`#FFFFFF` ink = 4.94:1 WCAG AA).
    static let primary = Color(light: 0xB44B2C, dark: 0xB44B2C)
    static let onPrimary = Color.white
    /// High-contrast interactive accent for text links, tint, and quiet controls.
    static let accent = Color(light: 0xA34224, dark: 0xED9676)
    /// Recessed Porcelain / Obsidian outer canvas behind grouped ceramic cards.
    static let background = Color(light: 0xEEEDE9, dark: 0x0E0E10)
    /// Crisp elevated card surface sitting on `background`.
    static let card = Color(light: 0xFFFFFF, dark: 0x19191C)
    static let subtle = Color(light: 0xF3F2EF, dark: 0x222226)
    static let hairline = Color(light: 0xE5E4E0, dark: 0x2A2A2E)
    static let avatarRing = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor.white.withAlphaComponent(0.08)
            : UIColor.black.withAlphaComponent(0.06)
    })

    // Semantic tokens cleanly separated from Brand Terracotta.
    static let favorite = Color(light: 0x946200, dark: 0xE8B84B)
    static let attentionBadge = Color(light: 0xA36200, dark: 0xE0A43B)
    static let onAttentionBadge = Color(light: 0xFFFFFF, dark: 0x141414)
    static let good = Color(light: 0x20884E, dark: 0x51C878)
    static let warnBackground = Color(light: 0xFEF4DE, dark: 0x251E13)
    static let warnForeground = Color(light: 0x754406, dark: 0xF4CA7C)
    static let warnBorder = Color(light: 0xE4C17A, dark: 0x5A4421)
    static let dangerBackground = Color(light: 0xFBE9E5, dark: 0x2B1917)
    static let dangerForeground = Color(light: 0x8F2214, dark: 0xFF8E84)
    static let dangerBorder = Color(light: 0xE4ACA1, dark: 0x8F423B)

    /// Curated architectural mineral pigments (zero neon), matching Desktop & Android.
    private static let mineralPigments: [(tint: Color, ink: Color)] = [
        (Color(light: 0xEFEAF8, dark: 0x2A223D), Color(light: 0x523B8C, dark: 0xC7B8F0)), // violet
        (Color(light: 0xF7EAE4, dark: 0x33221C), Color(light: 0x94391C, dark: 0xF0A486)), // clay
        (Color(light: 0xE7EFF9, dark: 0x1D293B), Color(light: 0x1D4D82, dark: 0x9EC5EF)), // cobalt
        (Color(light: 0xE6F2EB, dark: 0x1C2C24), Color(light: 0x1B5C3B, dark: 0x96D4B3)), // forest
        (Color(light: 0xEBEDF2, dark: 0x232732), Color(light: 0x2F3B52, dark: 0xB8C7E0)), // slate
        (Color(light: 0xE5F2F1, dark: 0x1A2C2C), Color(light: 0x175C58, dark: 0x8AD3CF)), // teal
    ]

    /// The tint behind an item's mark, and the colour of the mark, by kind.
    static func kind(_ kind: ItemKind) -> (tint: Color, ink: Color) {
        switch kind {
        case .login: mineralPigments[1]
        case .secureNote: mineralPigments[3]
        case .card: mineralPigments[2]
        case .identity: mineralPigments[0]
        }
    }

    /// Deterministic curated mineral pigment matching Desktop & Android.
    static func avatar(title: String, kind: ItemKind) -> (tint: Color, ink: Color) {
        switch kind {
        case .secureNote: return mineralPigments[3]
        case .card: return mineralPigments[2]
        case .identity: return mineralPigments[0]
        case .login:
            let key = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            var hash: Int32 = 5381
            for scalar in key.utf16 {
                hash = hash &* 31 &+ Int32(scalar)
            }
            let index = Int(UInt32(bitPattern: hash) % UInt32(mineralPigments.count))
            return mineralPigments[index]
        }
    }

    /// Semantic vault badge color allowlist matching `osm_vault_core::VAULT_BADGE_COLORS`.
    static let vaultBadgeColorKeys: [String] = [
        "cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate",
    ]

    /// Adaptive color for a semantic vault badge key across light and dark appearances.
    static func vaultDotColor(_ key: String) -> Color {
        switch key {
        case "amber": Color(light: 0x9C5E14, dark: 0xE6B46E)
        case "emerald": Color(light: 0x1F7A4D, dark: 0x68C995)
        case "rose": Color(light: 0xB52B57, dark: 0xF08CA8)
        case "violet": Color(light: 0x623EB8, dark: 0xB79CF2)
        case "teal": Color(light: 0x14767A, dark: 0x5DC4C2)
        case "coral": Color(light: 0xC24A24, dark: 0xF29674)
        case "slate": Color(light: 0x526072, dark: 0xA7B2C2)
        default: Color(light: 0x215DB8, dark: 0x7CB4F8) // cobalt
        }
    }
}

/// Small colored dot identifying a vault workspace.
struct VaultDot: View {
    let colorKey: String
    var size: CGFloat = 9

    var body: some View {
        Circle()
            .fill(OSM.vaultDotColor(colorKey))
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

/// Compact `[Vault name]` badge used in unified multi-vault autofill & remote prompts.
struct VaultBadge: View {
    let name: String
    let colorKey: String

    var body: some View {
        let dot = OSM.vaultDotColor(colorKey)
        HStack(spacing: 5) {
            VaultDot(colorKey: colorKey, size: 7)
            Text(name)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(dot)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(dot.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(dot.opacity(0.35), lineWidth: 1))
    }
}

/// Quiet hint shown when one or more configured vaults are locked during unified autofill.
struct LockedVaultHint: View {
    let lockedCount: Int

    var body: some View {
        if lockedCount > 0 {
            Text(
                lockedCount == 1
                    ? L("1 locked vault not searched")
                    : L("%d locked vaults not searched", lockedCount)
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .accessibilityIdentifier("locked-vault-hint")
        }
    }
}

/// Sculpted terracotta tray and diagonal ceramic key (Icon D), matching
/// Desktop, Browser Extension, and Android.
struct BrandMark: View {
    var size: CGFloat = 44
    var monochrome: Bool = false

    var body: some View {
        Canvas { context, canvas in
            let s = min(canvas.width, canvas.height)
            let u = s / 2048

            if monochrome {
                let trayRect = CGRect(x: u * 80, y: u * 80, width: s - u * 160, height: s - u * 160)
                let trayPath = Path(roundedRect: trayRect, cornerRadius: u * 400, style: .continuous)
                context.stroke(trayPath, with: .color(.secondary.opacity(0.28)), lineWidth: max(1.4, u * 90))

                context.drawLayer { layer in
                    layer.translateBy(x: s * 0.514, y: s * 0.496)
                    layer.rotate(by: .degrees(-45))
                    layer.scaleBy(x: 1.16, y: 1.16)
                    layer.translateBy(x: -u * 1034, y: -u * 1052)
                    drawKey(in: &layer, unit: u, shading: .color(.secondary))
                }
                return
            }

            // Outer terracotta rim
            let outerRect = CGRect(x: 0, y: 0, width: s, height: s)
            let outerPath = Path(roundedRect: outerRect, cornerRadius: u * 460, style: .continuous)
            context.fill(
                outerPath,
                with: .linearGradient(
                    Gradient(colors: [Color(light: 0xD57D5E, dark: 0xD57D5E), Color(light: 0xC36849, dark: 0xC36849), Color(light: 0xA54E32, dark: 0xA54E32)]),
                    startPoint: CGPoint(x: s * 0.12, y: s * 0.06),
                    endPoint: CGPoint(x: s * 0.88, y: s * 0.94)
                )
            )

            // Recessed inner terracotta dish
            let inset = u * 112
            let dishRect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
            let dishPath = Path(roundedRect: dishRect, cornerRadius: u * 356, style: .continuous)
            context.fill(
                dishPath,
                with: .linearGradient(
                    Gradient(colors: [Color(light: 0xAF573A, dark: 0xAF573A), Color(light: 0xC36849, dark: 0xC36849), Color(light: 0xD17758, dark: 0xD17758)]),
                    startPoint: CGPoint(x: s * 0.16, y: s * 0.12),
                    endPoint: CGPoint(x: s * 0.86, y: s * 0.90)
                )
            )
            context.stroke(
                dishPath,
                with: .linearGradient(
                    Gradient(colors: [
                        Color(light: 0xF2AC92, dark: 0xF2AC92).opacity(0.62),
                        Color.clear,
                        Color(light: 0x7C331C, dark: 0x7C331C).opacity(0.52),
                    ]),
                    startPoint: CGPoint(x: s * 0.10, y: s * 0.08),
                    endPoint: CGPoint(x: s * 0.90, y: s * 0.92)
                ),
                lineWidth: max(1, u * 28)
            )

            // Diagonal porcelain key with warm grounded cast shadow
            context.drawLayer { layer in
                layer.translateBy(x: s * 0.514, y: s * 0.496)
                layer.rotate(by: .degrees(-45))
                layer.scaleBy(x: 1.22, y: 1.22)
                layer.translateBy(x: -u * 1034, y: -u * 1052)

                layer.drawLayer { shadow in
                    shadow.translateBy(x: u * 18, y: u * 36)
                    drawKey(in: &shadow, unit: u, shading: .color(Color(light: 0x5B1F0D, dark: 0x5B1F0D).opacity(0.30)))
                }
                let porcelain = GraphicsContext.Shading.linearGradient(
                    Gradient(colors: [Color.white, Color(light: 0xF7F5F0, dark: 0xF7F5F0), Color(light: 0xE5E0D7, dark: 0xE5E0D7)]),
                    startPoint: CGPoint(x: u * 560, y: u * 820),
                    endPoint: CGPoint(x: u * 1480, y: u * 1280)
                )
                drawKey(in: &layer, unit: u, shading: porcelain)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private func drawKey(in context: inout GraphicsContext, unit u: CGFloat, shading: GraphicsContext.Shading) {
        var bow = Path()
        bow.addEllipse(in: CGRect(x: u * 444, y: u * 778, width: u * 492, height: u * 492))
        bow.addEllipse(in: CGRect(x: u * 572, y: u * 906, width: u * 236, height: u * 236))
        context.fill(bow, with: shading, style: FillStyle(eoFill: true))

        let stem = Path(roundedRect: CGRect(x: u * 854, y: u * 952, width: u * 698, height: u * 144), cornerRadius: u * 72, style: .continuous)
        let tooth1 = Path(roundedRect: CGRect(x: u * 1372, y: u * 1028, width: u * 128, height: u * 222), cornerRadius: u * 40, style: .continuous)
        let tooth2 = Path(roundedRect: CGRect(x: u * 1194, y: u * 1028, width: u * 118, height: u * 168), cornerRadius: u * 38, style: .continuous)
        context.fill(stem, with: shading)
        context.fill(tooth1, with: shading)
        context.fill(tooth2, with: shading)
    }
}

/// An item's mark in a list: curated mineral pigment with SF Symbol or monogram.
/// Hidden from VoiceOver because the row's text already describes the item.
struct ItemAvatar: View {
    let title: String
    let kind: ItemKind
    var size: CGFloat = 40

    var body: some View {
        let colours = OSM.avatar(title: title, kind: kind)
        let shape = RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
        Group {
            switch kind {
            case .card:
                Image(systemName: "creditcard.fill")
                    .font(.system(size: size * 0.40, weight: .semibold))
            case .secureNote:
                Image(systemName: "doc.text.fill")
                    .font(.system(size: size * 0.40, weight: .semibold))
            case .identity:
                Image(systemName: "person.text.rectangle.fill")
                    .font(.system(size: size * 0.38, weight: .semibold))
            case .login:
                Text(monogram)
                    .font(.system(size: size * 0.42, weight: .bold))
            }
        }
        .foregroundStyle(colours.ink)
        .frame(width: size, height: size)
        .background(colours.tint, in: shape)
        .overlay(shape.stroke(OSM.avatarRing, lineWidth: 1))
        .accessibilityHidden(true)
    }

    private var monogram: String {
        title.trimmingCharacters(in: .whitespaces).first.map { String($0).uppercased() } ?? "•"
    }
}

/// Circular semantic amber attention badge cleanly separated from Brand Terracotta.
/// Rendered as `Text` so XCUITest `staticTexts["attention:..."]` queries remain stable.
struct AttentionBadge: View {
    let title: String

    var body: some View {
        Text("!")
            .font(.caption.weight(.heavy))
            .foregroundStyle(OSM.onAttentionBadge)
            .frame(width: 20, height: 20)
            .background(OSM.attentionBadge, in: Circle())
            .accessibilityLabel("Needs attention")
            .accessibilityIdentifier("attention:\(title)")
    }
}

/// Small live sync status indicator dot.
struct StatusDot: View {
    let color: Color
    var size: CGFloat = 8

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

extension View {
    /// A list or form on the app's own ground, its rows on cards.
    func osmList() -> some View {
        scrollContentBackground(.hidden)
            .background(OSM.background)
            .listRowBackground(OSM.card)
    }

    /// A text field on a rounded card, for screens that are not a list.
    func osmField() -> some View {
        padding(14)
            .background(OSM.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
    }

    /// A screen of free-standing content on the app's ground.
    func osmScreen() -> some View {
        background(OSM.background)
    }
}

/// A full-width button for the main action of a screen.
struct WideButtonStyle: ButtonStyle {
    var prominent = true
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline)
            .frame(maxWidth: .infinity, minHeight: 48)
            .foregroundStyle(prominent ? OSM.onPrimary : OSM.accent)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(prominent ? OSM.primary : OSM.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(prominent ? Color.clear : OSM.hairline, lineWidth: 1)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.4)
            .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

extension ButtonStyle where Self == WideButtonStyle {
    static var wide: WideButtonStyle { WideButtonStyle() }
    static var wideQuiet: WideButtonStyle { WideButtonStyle(prominent: false) }
}
