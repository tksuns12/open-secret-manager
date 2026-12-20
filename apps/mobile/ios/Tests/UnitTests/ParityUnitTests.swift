// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import UIKit
import UniformTypeIdentifiers
import XCTest
@testable import OpenSecretManager

final class BiometricUnlockTests: XCTestCase {
    func testEncodeAndDecodeWrappingKeyRoundTrip() {
        let key = Data((0..<32).map { UInt8($0 ^ 0xA5) })
        guard let encoded = BiometricUnlock.encodeWrappingKey(key) else {
            return XCTFail("expected 32-byte key to encode")
        }
        XCTAssertEqual(encoded.count, BiometricUnlock.wrappingKeyPrefix.count + 32)
        XCTAssertTrue(encoded.starts(with: BiometricUnlock.wrappingKeyPrefix))

        let decoded = BiometricUnlock.decodePayload(encoded)
        XCTAssertEqual(decoded, .wrappingKey(key))
    }

    func testEncodeWrappingKeyRejectsWrongLengths() {
        for length in [0, 1, 16, 31, 33, 48, 64] {
            let bytes = Data(repeating: 0x42, count: length)
            XCTAssertNil(BiometricUnlock.encodeWrappingKey(bytes), "length \(length) should be rejected")
        }
    }

    func testDecodePayloadFallsBackToLegacyPasswords() {
        let ascii = Data("my-legacy-vault-password".utf8)
        XCTAssertEqual(BiometricUnlock.decodePayload(ascii), .legacyPassword("my-legacy-vault-password"))

        let unicode = Data("비밀번호-🔑-ünïcödé".utf8)
        XCTAssertEqual(BiometricUnlock.decodePayload(unicode), .legacyPassword("비밀번호-🔑-ünïcödé"))

        // A legacy password that happens to begin with the prefix but is not 32 raw bytes after it.
        let prefixedLegacy = Data("wrapping-key-v1:short".utf8)
        XCTAssertEqual(BiometricUnlock.decodePayload(prefixedLegacy), .legacyPassword("wrapping-key-v1:short"))
    }

    func testDecodePayloadRejectsEmptyAndInvalidUtf8() {
        XCTAssertNil(BiometricUnlock.decodePayload(Data()))
        // Invalid UTF-8 bytes without the wrapping-key prefix.
        let garbage = Data([0xFF, 0xFE, 0x80, 0x81])
        XCTAssertNil(BiometricUnlock.decodePayload(garbage))
        // Prefix followed by 31 invalid UTF-8 bytes (wrong length, not valid UTF-8).
        var truncated = BiometricUnlock.wrappingKeyPrefix
        truncated.append(Data(repeating: 0xFF, count: 31))
        XCTAssertNil(BiometricUnlock.decodePayload(truncated))
    }

    func testZeroClearsMutableDataBuffer() {
        var buffer = Data((1...32).map { UInt8($0) })
        BiometricUnlock.zero(&buffer)
        XCTAssertEqual(buffer.count, 32)
        XCTAssertTrue(buffer.allSatisfy { $0 == 0 })
    }

    func testKeyBufferIsSingleUseAndWipeable() {
        let key = Data(repeating: 0x7A, count: 32)
        let buffer = BiometricKeyBuffer(key)
        XCTAssertEqual(buffer.take(), key)
        XCTAssertTrue(buffer.take().isEmpty)

        let wiped = BiometricKeyBuffer(key)
        wiped.wipe()
        XCTAssertTrue(wiped.take().isEmpty)
    }

    func testSlotScopedAccountNamePreservesDefaultLegacyAccount() {
        XCTAssertEqual(BiometricUnlock().accountName, "device")
        XCTAssertEqual(BiometricUnlock(slotId: "default").accountName, "device")
        XCTAssertEqual(BiometricUnlock(slotId: "work").accountName, "device-work")
        XCTAssertNotEqual(
            BiometricUnlock(slotId: "work").accountName,
            BiometricUnlock(slotId: "family").accountName
        )
    }
}

final class UpdateCheckerTests: XCTestCase {
    private var suiteName = ""
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suiteName = "org.opensecretmanager.tests.updates.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        defaults = nil
        super.tearDown()
    }

    func testPeriodicToggleDefaultsOffAndRespects24HourInterval() {
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        XCTAssertFalse(UpdateChecker.isPeriodicEnabled(defaults: defaults))
        XCTAssertFalse(UpdateChecker.shouldRunPeriodicCheck(defaults: defaults, now: t0))

        UpdateChecker.setPeriodicEnabled(true, defaults: defaults)
        XCTAssertTrue(UpdateChecker.isPeriodicEnabled(defaults: defaults))
        XCTAssertTrue(UpdateChecker.shouldRunPeriodicCheck(defaults: defaults, now: t0))

        UpdateChecker.markChecked(defaults: defaults, now: t0)
        XCTAssertFalse(UpdateChecker.shouldRunPeriodicCheck(defaults: defaults, now: t0))
        XCTAssertFalse(
            UpdateChecker.shouldRunPeriodicCheck(
                defaults: defaults,
                now: t0.addingTimeInterval(UpdateChecker.checkIntervalSeconds - 1)
            )
        )
        XCTAssertTrue(
            UpdateChecker.shouldRunPeriodicCheck(
                defaults: defaults,
                now: t0.addingTimeInterval(UpdateChecker.checkIntervalSeconds)
            )
        )

        UpdateChecker.setPeriodicEnabled(false, defaults: defaults)
        XCTAssertFalse(
            UpdateChecker.shouldRunPeriodicCheck(
                defaults: defaults,
                now: t0.addingTimeInterval(UpdateChecker.checkIntervalSeconds * 10)
            )
        )
    }

    func testUrlValidationEnforcesHttpsAndHostAllowlists() {
        XCTAssertNoThrow(
            try UpdateChecker.validateURL(UpdateChecker.releasesApiURL, allowAssetRedirects: false)
        )

        XCTAssertThrowsError(
            try UpdateChecker.validateURL(
                URL(string: "http://api.github.com/repos/tksuns12/open-secret-manager/releases")!,
                allowAssetRedirects: false
            )
        ) { error in
            XCTAssertEqual(error as? UpdateCheckError, .nonHttpsURL)
        }

        XCTAssertThrowsError(
            try UpdateChecker.validateURL(
                URL(string: "https://github.com/tksuns12/open-secret-manager/releases")!,
                allowAssetRedirects: false
            )
        ) { error in
            XCTAssertEqual(error as? UpdateCheckError, .disallowedHost("github.com"))
        }

        for allowed in [
            "https://github.com/tksuns12/open-secret-manager/releases/download/android-v0.5.1/release-manifest.json",
            "https://objects.githubusercontent.com/github-production-release-asset-123/manifest",
            "https://release-assets.githubusercontent.com/github-production-release-asset-123/manifest",
        ] {
            XCTAssertNoThrow(
                try UpdateChecker.validateURL(URL(string: allowed)!, allowAssetRedirects: true),
                "expected \(allowed) to be allowed"
            )
        }

        XCTAssertThrowsError(
            try UpdateChecker.validateURL(
                URL(string: "https://evil.example/release-manifest.json")!,
                allowAssetRedirects: true
            )
        ) { error in
            XCTAssertEqual(error as? UpdateCheckError, .disallowedHost("evil.example"))
        }

        XCTAssertThrowsError(
            try UpdateChecker.validateURL(
                URL(string: "http://objects.githubusercontent.com/release-manifest.json")!,
                allowAssetRedirects: true
            )
        ) { error in
            XCTAssertEqual(error as? UpdateCheckError, .nonHttpsURL)
        }
    }

    func testValidatedReleaseUrlAcceptsOnlyCanonicalGitHubReleases() {
        let valid = "https://github.com/tksuns12/open-secret-manager/releases/tag/android-v0.5.1"
        XCTAssertEqual(UpdateChecker.validatedReleaseURL(valid)?.absoluteString, valid)

        XCTAssertNil(UpdateChecker.validatedReleaseURL("http://github.com/tksuns12/open-secret-manager/releases/tag/android-v0.5.1"))
        XCTAssertNil(UpdateChecker.validatedReleaseURL("https://evil.example/tksuns12/open-secret-manager/releases/tag/android-v0.5.1"))
        XCTAssertNil(UpdateChecker.validatedReleaseURL("https://github.com/other/repo/releases/tag/android-v0.5.1"))
        XCTAssertNil(UpdateChecker.validatedReleaseURL("javascript:alert(1)"))
    }

    func testResponseSizeBoundsMatchPolicy() throws {
        XCTAssertEqual(UpdateChecker.maxSigBytes, 16 * 1024)
        XCTAssertEqual(UpdateChecker.maxManifestBytes, 64 * 1024)
        XCTAssertEqual(UpdateChecker.maxSigstoreBytes, 256 * 1024)
        XCTAssertEqual(UpdateChecker.maxApiBytes, 512 * 1024)
        XCTAssertEqual(UpdateChecker.maxRedirects, 2)

        var buffer = Data()
        try UpdateChecker.appendBounded(Data(repeating: 0x11, count: 10), to: &buffer, maxBytes: 16)
        try UpdateChecker.appendBounded(Data(repeating: 0x22, count: 6), to: &buffer, maxBytes: 16)
        XCTAssertEqual(buffer.count, 16)

        XCTAssertThrowsError(
            try UpdateChecker.appendBounded(Data([0x33]), to: &buffer, maxBytes: 16)
        ) { error in
            XCTAssertEqual(error as? UpdateCheckError, .responseTooLarge(16))
        }
    }

    func testUniFFIParseAndVerifyFailClosed() throws {
        let sampleJson = Data("""
        [
            {"tag_name": "desktop-v9.9.9", "draft": false, "prerelease": false, "published_at": "2026-12-13T00:00:00Z"},
            {"tag_name": "android-v0.6.0", "draft": true, "prerelease": false},
            {"tag_name": "android-v0.5.2", "draft": false, "prerelease": false, "published_at": "2026-12-14T00:00:00Z", "assets": [
                {"name": "release-manifest.json"},
                {"name": "release-manifest.json.sig"},
                {"name": "apk-contents.sha256.sigstore.json"}
            ]}
        ]
        """.utf8)

        let summary = try parseAndroidReleaseList(currentVersion: "0.5.1", githubReleasesJson: sampleJson)
        XCTAssertTrue(summary.available)
        XCTAssertEqual(summary.current, "0.5.1")
        XCTAssertEqual(summary.latest, "0.5.2")
        XCTAssertTrue(summary.has2of2Assets)
        XCTAssertEqual(
            summary.releaseUrl,
            "https://github.com/tksuns12/open-secret-manager/releases/tag/android-v0.5.2"
        )
        XCTAssertEqual(summary.publishedAt, "2026-12-14")

        XCTAssertThrowsError(
            try verifyAndroidReleaseUpdate(
                currentVersion: "0.5.1",
                manifestBytes: Data("{}".utf8),
                manifestSigBytes: Data("{}".utf8),
                sigstoreBundleBytes: Data("{}".utf8)
            )
        ) { error in
            guard case MobileError.UpdateVerificationFailed = error else {
                return XCTFail("expected MobileError.UpdateVerificationFailed, got \(error)")
            }
        }
    }
}

private final class FakePasteboardBackend: PasteboardBackend {
    private(set) var changeCount: Int = 10
    private(set) var items: [[String: Any]] = []
    private(set) var lastOptions: [UIPasteboard.OptionsKey: Any] = [:]
    private(set) var clearCalls: Int = 0

    func setItems(_ items: [[String: Any]], options: [UIPasteboard.OptionsKey: Any]) {
        self.items = items
        self.lastOptions = options
        changeCount += 1
    }

    func clearItems() {
        items = []
        lastOptions = [:]
        changeCount += 1
        clearCalls += 1
    }

    func simulateExternalCopy(_ value: String) {
        items = [[UTType.utf8PlainText.identifier: value]]
        lastOptions = [:]
        changeCount += 1
    }
}

final class SecretPasteboardTests: XCTestCase {
    func testSecretCopyTracksChangeCountAndClearIfOwnedClearsOnce() {
        let backend = FakePasteboardBackend()
        let controller = SecretPasteboardController(backend: backend, secretLifetime: 30)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        controller.copy("top-secret-password", secret: true, now: t0)
        XCTAssertEqual(backend.items.count, 1)
        XCTAssertEqual(
            backend.items.first?[UTType.utf8PlainText.identifier] as? String,
            "top-secret-password"
        )
        XCTAssertEqual(backend.lastOptions[.localOnly] as? Bool, true)
        XCTAssertEqual(backend.lastOptions[.expirationDate] as? Date, t0.addingTimeInterval(30))

        XCTAssertTrue(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 1)
        XCTAssertTrue(backend.items.isEmpty)

        // Second clear after ownership was reset must be a no-op.
        XCTAssertFalse(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 1)
    }

    func testClearIfOwnedDoesNotClobberExternalCopy() {
        let backend = FakePasteboardBackend()
        let controller = SecretPasteboardController(backend: backend)

        controller.copy("vault-secret", secret: true)
        backend.simulateExternalCopy("copied-from-notes")

        XCTAssertFalse(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 0)
        XCTAssertEqual(
            backend.items.first?[UTType.utf8PlainText.identifier] as? String,
            "copied-from-notes"
        )
        // Ownership tracking is cleared even after external overwrite.
        XCTAssertFalse(controller.clearIfOwned())
    }

    func testNonSecretCopyClearsTrackedSecretAndIsNotClearedOnLock() {
        let backend = FakePasteboardBackend()
        let controller = SecretPasteboardController(backend: backend)

        controller.copy("vault-secret", secret: true)
        controller.copy("alice@example.com", secret: false)
        XCTAssertEqual(backend.lastOptions[.localOnly] as? Bool, true)
        XCTAssertNil(backend.lastOptions[.expirationDate])

        XCTAssertFalse(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 0)
        XCTAssertEqual(
            backend.items.first?[UTType.utf8PlainText.identifier] as? String,
            "alice@example.com"
        )
    }

    func testConsecutiveSecretCopiesTrackLatestChangeCount() {
        let backend = FakePasteboardBackend()
        let controller = SecretPasteboardController(backend: backend)

        controller.copy("first-secret", secret: true)
        controller.copy("second-secret", secret: true)

        XCTAssertTrue(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 1)
        XCTAssertTrue(backend.items.isEmpty)
    }

    func testClearIfOwnedWithNoPriorSecretIsNoOp() {
        let backend = FakePasteboardBackend()
        backend.simulateExternalCopy("unrelated-text")
        let controller = SecretPasteboardController(backend: backend)

        XCTAssertFalse(controller.clearIfOwned())
        XCTAssertEqual(backend.clearCalls, 0)
        XCTAssertEqual(
            backend.items.first?[UTType.utf8PlainText.identifier] as? String,
            "unrelated-text"
        )
    }
}
