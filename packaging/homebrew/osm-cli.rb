# Homebrew Formula template for `osm-cli`.
#
# When cutting a `cli-v<version>` release, fill in `version` and each platform's
# verified `sha256` from the 2-of-2 signed `release-manifest.json` / `SHA256SUMS`
# before syncing to `tksuns12/homebrew-tap` (`Formula/osm-cli.rb`).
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
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256_FROM_SIGNED_CLI_RELEASE"
    end

    on_intel do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-macos-x64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_X64_SHA256_FROM_SIGNED_CLI_RELEASE"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256_FROM_SIGNED_CLI_RELEASE"
    end

    on_intel do
      url "https://github.com/tksuns12/open-secret-manager/releases/download/cli-v#{version}/osm-cli-#{version}-linux-x64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X64_SHA256_FROM_SIGNED_CLI_RELEASE"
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
