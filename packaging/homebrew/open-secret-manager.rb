cask "open-secret-manager" do
  arch arm: "arm64"

  version "0.2.1"
  sha256 "155f3aab0f64b5feb2ca94f41b83878893b3ed7f3f0ca9a867d60d112fc3e7b8"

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

  app "Open Secret Manager.app"

  caveats <<~EOS
    Open Secret Manager is signed ad hoc and not notarized.
    On first launch macOS may refuse to open it; choose "Open Anyway" in
    System Settings -> Privacy & Security.
  EOS

  zap trash: [
    "~/Library/Application Support/org.opensecretmanager.desktop",
    "~/Library/Caches/org.opensecretmanager.desktop",
  ]
end
