# Homebrew formula (Linux only: the sandbox is bubblewrap). For a tap:
#   brew tap rashchedrin/sigcurl && brew install sigcurl
# url and sha256 come from the GitHub release (tools/release notes).
class Sigcurl < Formula
  desc "Verified and witnessed replacements for curl | sh"
  homepage "https://github.com/rashchedrin/sigcurl_witcurl"
  url "https://github.com/rashchedrin/sigcurl_witcurl/releases/download/v0.1.0/sigcurl-0.1.0.tar.gz"
  sha256 "FILL_FROM_RELEASE_SHA256SUMS"
  license :cannot_represent # until a license is chosen

  depends_on :linux
  depends_on "bubblewrap"
  depends_on "node"
  depends_on "shellcheck" => :recommended

  def install
    system "make", "install", "PREFIX=#{prefix}"
  end

  test do
    assert_match "sigcurl", shell_output("#{bin}/sigcurl help")
  end
end
