cask "open-secret-manager" do
  arch arm: "arm64"

  version "0.3.0"
  sha256 "3138b61faae85c970ecc43bcb2cc2e4fdf762b90107ec23dea81feef24c2e0e4"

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
