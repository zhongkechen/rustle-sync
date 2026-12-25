class RustleSync < Formula
  desc "Open-source peer-to-peer file synchronization daemon"
  homepage "https://github.com/zhongkechen/rustle-sync"
  url "https://github.com/zhongkechen/rustle-sync/archive/refs/tags/v0.5.0-alpha.3.tar.gz"
  sha256 "REPLACE_WITH_SOURCE_TARBALL_SHA256"
  license "MPL-2.0"
  head "https://github.com/zhongkechen/rustle-sync.git", branch: "master"

  depends_on "rust" => :build
  depends_on "openssl@3"

  def install
    ENV["OPENSSL_DIR"] = Formula["openssl@3"].opt_prefix
    ENV["OPENSSL_STATIC"] = "1"
    system "cargo", "install", *std_cargo_args(path: "rust")
  end

  service do
    run [opt_bin/"rustle-sync", "serve", "--storage", var/"rustle-sync"]
    keep_alive true
    working_dir var/"rustle-sync"
    log_path var/"log/rustle-sync.log"
    error_log_path var/"log/rustle-sync.log"
  end

  def post_install
    (var/"rustle-sync").mkpath
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/rustle-sync --version")
  end
end
