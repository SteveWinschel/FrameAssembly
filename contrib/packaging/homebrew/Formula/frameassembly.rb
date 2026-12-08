class Frameassembly < Formula
  desc "Compile .frasm network traffic code to .pcap/.pcapng and reverse captures"
  homepage "https://github.com/SteveWinschel/FrameAssembly"
  version "3.4.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.4.1/frameassembly-macos-arm64.tar.gz"
      sha256 "5e73196089e45a40e16a09bc03e796e29633820bfad92129aae5137a6dc9e57d"
    else
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.4.1/frameassembly-macos-x64.tar.gz"
      sha256 "767c835bd93643f5504234197b586c6d3b7270f88b203854112612501b74660f"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.4.1/frameassembly-linux-arm64.tar.gz"
      sha256 "599d1d11ee24654cdca764a035b077d3b374224de0bfda1ae139f345ab8c39cd"
    else
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.4.1/frameassembly-linux-x64.tar.gz"
      sha256 "15681ce192061a92964c987fc848c35866b8c921bbc1f4b43787146e7c3cce4e"
    end
  end

  def install
    bin.install "frameassembly"
    doc.install "README.md" if File.exist?("README.md")
    pkgshare.install "quickstart.frasm" if File.exist?("quickstart.frasm")
    if Dir.exist?("completions")
      bash_completion.install "completions/frameassembly.bash" => "frameassembly" if File.exist?("completions/frameassembly.bash")
      zsh_completion.install "completions/_frameassembly" => "_frameassembly" if File.exist?("completions/_frameassembly")
      fish_completion.install "completions/frameassembly.fish" if File.exist?("completions/frameassembly.fish")
    end
  end

  test do
    assert_match "frameassembly 3.4.1", shell_output("#{bin}/frameassembly version")
  end
end
