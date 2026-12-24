# Homebrew Formula for `osm-cli` (synced to `tksuns12/homebrew-tap` at
# `Formula/osm-cli.rb`). Every SHA-256 below matches the 2-of-2 signed
# `release-manifest.json` and `SHA256SUMS` of `cli-v0.1.0`.
class OsmCli < Formula
  desc "Read-only CLI and secret-env runner for Open Secret Manager vaults"
  homepage "https://github.com/tksuns12/open-secret-manager"
  version "0.1.0"
  license "GPL-3.0-only"

  livecheck do
    url :stable
    regex(/^cli-v(\d+(?:\.\d+)+)$/i)
    strategy :github_releases
  end

  on_macos do
    on_arm do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-macos-arm64.tar.gz"
      sha256 "8a79ecd158659f61795d06e04b7c09076bb5cd0fca6d1f11cd0eaa17bacac789"
    end

    on_intel do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-macos-x64.tar.gz"
      sha256 "1677c4bceb54d86fd62afd807d3ac8783105e625d7c733fec78fb862341f0c9a"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-linux-arm64.tar.gz"
      sha256 "9863cd293e708d8b1d920570aaa67ddc855d9605907b95de04771d7ad1061a46"
    end

    on_intel do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-linux-x64.tar.gz"
      sha256 "f10f24a4c8e14d2f195b3f952b749538200c16ceae034979c42c403be0643800"
    end
  end

  def install
    bin.install "osm-cli"
    generate_completions_from_executable(bin/"osm-cli", "completions")
  end

  test do
    assert_match "osm-cli #{version}", shell_output("#{bin}/osm-cli --version")
    assert_match "verify-backup", shell_output("#{bin}/osm-cli completions bash")
    assert_match "#compdef osm-cli", shell_output("#{bin}/osm-cli completions zsh")
    assert_match "complete -c osm-cli", shell_output("#{bin}/osm-cli completions fish")
  end
end
