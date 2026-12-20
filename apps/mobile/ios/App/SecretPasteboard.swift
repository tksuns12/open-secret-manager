// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import UIKit
import UniformTypeIdentifiers

/// Minimal abstraction over `UIPasteboard` so secret-copy tracking and
/// ownership-checked clearing can be unit-tested deterministically.
protocol PasteboardBackend: AnyObject {
    var changeCount: Int { get }
    func setItems(_ items: [[String: Any]], options: [UIPasteboard.OptionsKey: Any])
    func clearItems()
}

private final class SystemPasteboardBackend: PasteboardBackend {
    var changeCount: Int { UIPasteboard.general.changeCount }

    func setItems(_ items: [[String: Any]], options: [UIPasteboard.OptionsKey: Any]) {
        UIPasteboard.general.setItems(items, options: options)
    }

    func clearItems() {
        UIPasteboard.general.items = []
    }
}

/// Tracks OSM-owned secret writes to a pasteboard backend so explicit lock
/// (or device lock) can clear copied secrets immediately without clobbering
/// unrelated text copied elsewhere.
final class SecretPasteboardController {
    private let lock = NSLock()
    private let backend: PasteboardBackend
    private let secretLifetime: TimeInterval
    private var lastSecretChangeCount: Int?

    init(backend: PasteboardBackend, secretLifetime: TimeInterval = 30) {
        self.backend = backend
        self.secretLifetime = secretLifetime
    }

    func copy(_ value: String, secret: Bool, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if secret { options[.expirationDate] = now.addingTimeInterval(secretLifetime) }
        backend.setItems([[UTType.utf8PlainText.identifier: value]], options: options)
        lastSecretChangeCount = secret ? backend.changeCount : nil
    }

    /// Clears the pasteboard only if it still holds the secret most recently
    /// written by Open Secret Manager (matching `changeCount`).
    @discardableResult
    func clearIfOwned() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let expected = lastSecretChangeCount else { return false }
        lastSecretChangeCount = nil
        guard backend.changeCount == expected else { return false }
        backend.clearItems()
        return true
    }
}

/// The pasteboard, for what the owner copies: kept on this phone, not sent
/// to the owner's other Apple devices, and a secret removed after 30 seconds
/// or immediately when the vault locks.
enum SecretPasteboard {
    private static let shared = SecretPasteboardController(backend: SystemPasteboardBackend())

    static func copy(_ value: String, secret: Bool) {
        shared.copy(value, secret: secret)
    }

    static func clearIfOwned() {
        shared.clearIfOwned()
    }
}
