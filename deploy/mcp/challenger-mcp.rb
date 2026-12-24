class ChallengerMcp < Formula
  desc "AI-native Model Context Protocol (MCP) server and Mainnet-fork sandbox for Challenger XRPL"
  homepage "https://challenger.lukejudges.com"
  url "https://github.com/LJ-XRPL/challenger/archive/refs/tags/v0.1.8.tar.gz"
  version "0.1.8"
  sha256 "4b3a9cff535678776dc84e3b40fa4280a318e4d55bb581fa1a8c54018aaaed18"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/xrpl-mcp")
  end

  test do
    assert_match "challenger-mcp", shell_output("#{bin}/challenger-mcp --version")
  end
end
