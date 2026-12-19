cask "open-secret-manager" do
  arch arm: "arm64"

  version "0.7.0"
  sha256 "cca18113daae2d94580cb047a559439b8e23953c0b8503db9e49c633a79b9f9b"

  url "https://github.com/tksuns12/open-secret-manager/releases/download/desktop-v#{version}/Open-Secret-Manager-#{version}-macos-#{arch}.dmg"
  name "Open Secret Manager"
  desc "Owner-controlled, peer-to-peer password manager with no account or server"
  homepage "https://github.com/tksuns12/open-secret-manager"

  livecheck do
    url :url
    regex(/^desktop-v(\d+(?:\.\d+)+)$/i)
    strategy :github_releases
  end

  depends_on arch: :arm64
  depends_on macos: :sonoma

  # `auto_updates` is intentionally omitted: per ADR-0003 the app never
  # self-updates silently, and Homebrew-installed copies direct owners to
  # `brew upgrade --cask open-secret-manager` so Caskroom stays in sync.
  app "Open Secret Manager.app"

  caveats <<~EOS
    Open Secret Manager is signed ad hoc and not notarized.
    On first launch macOS may refuse to open it; choose "Open Anyway" in
    System Settings -> Privacy & Security.
  EOS

  # `~/Library/Application Support/OpenSecretManager` stores the local encrypted
  # vault, settings, and staged updates (preserved across normal `brew uninstall`
  # and `brew upgrade`; deleted only when explicitly running `--zap`).
  zap trash: [
    "~/Library/Application Support/OpenSecretManager",
    "~/Library/Application Support/org.opensecretmanager.desktop",
    "~/Library/Caches/org.opensecretmanager.desktop",
    "~/Library/WebKit/org.opensecretmanager.desktop",
  ]
end
