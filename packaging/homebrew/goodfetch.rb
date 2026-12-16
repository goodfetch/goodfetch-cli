class Goodfetch < Formula
  desc "Standalone open-source CLI for Goodfetch"
  homepage "https://goodfetch.dev"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-macos-arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-macos-x64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-linux-arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-linux-x64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "goodfetch"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/goodfetch --version")
  end
end
