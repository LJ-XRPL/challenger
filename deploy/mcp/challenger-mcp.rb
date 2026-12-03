class ChallengerMcp < Formula
  desc "AI-native Model Context Protocol (MCP) server and Mainnet-fork sandbox for Challenger XRPL"
  homepage "https://challenger.lukejudges.com"
  url "https://github.com/LJ-XRPL/challenger/archive/refs/heads/main.tar.gz"
  version "0.1.0"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/xrpl-mcp")
  end

  test do
    assert_match "challenger-mcp", shell_output("#{bin}/challenger-mcp --version")
  end
end
