class Monitorbot < Formula
  desc "Self-hosted cState monitors, heartbeats and on-call"
  homepage "https://github.com/cstate/monitorbot"
  head "https://github.com/cstate/monitorbot.git", branch: "v7"
  license "ISC"
  depends_on "node@22"

  def install
    system "npm", "ci", "--omit=dev", "--ignore-scripts"
    libexec.install Dir["*"].reject { |name| name == "Formula" }
    (bin/"monitorbot").write <<~SH
      #!/bin/sh
      exec "#{Formula["node@22"].opt_bin}/node" "#{libexec}/bin/monitorbot.mjs" "$@"
    SH
  end

  service do
    run [opt_bin/"monitorbot", "start", "--directory", var/"monitorbot"]
    keep_alive true
    log_path var/"log/monitorbot.log"
    error_log_path var/"log/monitorbot-error.log"
  end

  def caveats
    <<~EOS
      Initialize before starting the service:
        monitorbot init #{var}/monitorbot
        brew services start monitorbot
      Open http://localhost:8081/dashboard. New configurations use dry-run mode.
      This HEAD formula requires the v7 source containing the setup commands.
    EOS
  end

  test do
    system bin/"monitorbot", "init", testpath/"status"
    assert_path_exists testpath/"status/monitorbot.json"
  end
end
