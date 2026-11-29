class Frameassembly < Formula
  desc "Compile .frasm network traffic code to .pcap/.pcapng and reverse captures"
  homepage "https://github.com/SteveWinschel/FrameAssembly"
  version "3.3.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.3.2/frameassembly-macos-arm64.tar.gz"
      sha256 "3a44935a5838ff6658a92b92c1304e5ef66c89a10554115c70872e62f1028727"
    else
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.3.2/frameassembly-macos-x64.tar.gz"
      sha256 "d2914c6631d4245ec6efa7664c9086daed94efb8c8565e82a2c7e31e09a9361c"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.3.2/frameassembly-linux-arm64.tar.gz"
      sha256 "5eb0a3fa708512028255a8f49724e3f28221da824f0e8a494420a4d5ce31b856"
    else
      url "https://github.com/SteveWinschel/FrameAssembly/releases/download/v3.3.2/frameassembly-linux-x64.tar.gz"
      sha256 "95484163457feb580362cafcadb486941318c295a755e3d4d30ae144d4d96d1a"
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
    assert_match "frameassembly 3.3.2", shell_output("#{bin}/frameassembly version")
  end
end
