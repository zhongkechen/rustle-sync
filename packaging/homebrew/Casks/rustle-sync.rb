cask "rustle-sync" do
  version "0.5.0-alpha.3"
  sha256 :no_check # Replace with the release .dmg.sha256 digest when publishing to a tap.

  url "https://github.com/zhongkechen/rustle-sync/releases/download/v#{version}/rustle-sync-#{version}-macos-arm64.dmg"
  name "Rustle Sync"
  desc "Open-source peer-to-peer file synchronization daemon and menu bar app"
  homepage "https://github.com/zhongkechen/rustle-sync"

  depends_on arch: :arm64
  depends_on macos: ">= :big_sur"

  app "Rustle Sync.app"
  binary "#{appdir}/Rustle Sync.app/Contents/MacOS/rustle-sync"

  caveats <<~EOS
    This DMG is currently ad-hoc signed rather than Developer ID notarized.
    If Gatekeeper blocks first launch, remove the quarantine attribute with:
      xattr -dr com.apple.quarantine "#{appdir}/Rustle Sync.app"
  EOS

  zap trash: [
    "~/Library/Application Support/Rustle Sync",
    "~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist",
    "~/Library/Logs/Rustle Sync",
  ]
end
