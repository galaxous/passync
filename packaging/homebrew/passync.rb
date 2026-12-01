cask "passync" do
  arch arm: "arm64", intel: "x86_64"

  version "1.8.2"
  sha256 :no_check

  url "https://github.com/galaxous/passync/releases/download/v#{version}/passync_#{version}_#{arch}.dmg"
  name "passync"
  desc "Zero-Disk-Plaintext 3-Way Password Manager Synchronizer for macOS (iCloud Passwords <-> Chromium)"
  homepage "https://github.com/galaxous/passync"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :ventura"

  app "passync.app"
  binary "#{appdir}/passync.app/Contents/MacOS/passync"

  zap trash: [
    "~/Library/Application Support/com.galaxous.passync",
    "~/Library/Preferences/com.galaxous.passync.plist",
    "~/Library/LaunchAgents/com.galaxous.passync.plist",
  ]
end
