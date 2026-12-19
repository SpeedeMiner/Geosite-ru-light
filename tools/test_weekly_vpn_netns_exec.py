#!/usr/bin/env python3
"""Root-only fault tests for the disposable VPN network-namespace wrapper."""
from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

WRAPPER = Path(__file__).resolve().parent / "weekly_vpn_netns_exec.sh"


class NamespaceWrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="geosite-vpn-netns-test-")
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "commands.log"
        self.config_root = self.root / "netns-config"
        self._write_stub("id", "#!/usr/bin/env bash\nprintf '0\n'\n")
        self._write_stub("ip", r'''#!/usr/bin/env bash
set -u
printf 'ip %s\n' "$*" >> "$LOG_FILE"
case "$1:$2" in
  "-4:route") printf '1.1.1.1 dev eth0 src 192.0.2.10\n' ;;
  "route:show") : ;;
  "netns:pids") if [[ -f "$NETNS_PID_FILE" ]]; then pid="$(cat "$NETNS_PID_FILE")"; kill -0 "$pid" 2>/dev/null && printf '%s\n' "$pid"; fi; exit 0 ;;
  "netns:exec") shift 3; printf '%s\n' "$$" > "$NETNS_PID_FILE"; exec "$@" ;;
  "link:add") [[ "$FAKE_IP_LINK_ADD_FAIL" != 1 ]] ;;
  "netns:del") [[ "$FAKE_IP_NETNS_DEL_FAIL" != 1 ]] ;;
  *) : ;;
esac
''')
        self._write_stub("iptables", r'''#!/usr/bin/env bash
set -u
printf 'iptables %s\n' "$*" >> "$LOG_FILE"
if [[ "$1" == "-D" || "$2" == "-D" ]]; then
  [[ "$FAKE_IPTABLES_FAIL_DELETE" != 1 ]] || exit 1
fi
''')
        self._write_stub("iptables-save", "#!/usr/bin/env bash\nexit 0\n")
        self._write_stub("iptables-restore", "#!/usr/bin/env bash\nexit 0\n")
        self._write_stub("sysctl", r'''#!/usr/bin/env bash
set -u
printf 'sysctl %s\n' "$*" >> "$LOG_FILE"
if [[ "$1" == "-n" ]]; then printf '0\n'; fi
''')
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
            "LOG_FILE": str(self.log),
            "NETNS_PID_FILE": str(self.root / "namespace.pid"),
            "GEOIP_VPN_NETNS_CONFIG_ROOT": str(self.config_root),
            "GITHUB_RUN_ID": "123456",
            "GITHUB_RUN_ATTEMPT": "2",
        })
        self.env.update({
            "FAKE_IP_LINK_ADD_FAIL": "0",
            "FAKE_IP_NETNS_DEL_FAIL": "0",
            "FAKE_IPTABLES_FAIL_DELETE": "0",
        })

    def tearDown(self):
        self.temp.cleanup()

    def _write_stub(self, name: str, content: str):
        path = self.bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _run(self, *command: str, extra_env=None):
        env = self.env.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(WRAPPER), "--", *command],
            env=env, capture_output=True, text=True, timeout=10,
        )

    def _assert_cleanup(self, result: subprocess.CompletedProcess, expected="cleanup_failed=0",
                        namespace="geoip-vpn-123456-2"):
        self.assertIn(f"cleanup_started namespace={namespace}", result.stdout)
        self.assertIn(expected, result.stdout)
        self.assertFalse((self.config_root / namespace).exists())
        logged = self.log.read_text(encoding="utf-8")
        self.assertIn(f"ip netns del {namespace}", logged)
        self.assertLess(logged.index("ip link del "), logged.index(f"ip netns del {namespace}"))
        self.assertIn("sysctl -w net.ipv4.ip_forward=0", logged)
        self.assertIn("iptables -D FORWARD", logged)
        self.assertIn("iptables -t nat -D POSTROUTING", logged)

    def test_success_restores_only_created_resources(self):
        result = self._run("bash", "-c", "exit 0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_cleanup(result)
        self.assertIn("host_output_policy_untouched=true", result.stdout)

    def test_large_run_id_completes_and_cleans_up(self):
        result = self._run("true", extra_env={"GITHUB_RUN_ID": "50496854863"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("setup_completed namespace=geoip-vpn-50496854863-2", result.stdout)
        self._assert_cleanup(result, namespace="geoip-vpn-50496854863-2")

    def test_child_failure_is_preserved_after_cleanup(self):
        result = self._run("bash", "-c", "exit 7")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self._assert_cleanup(result)

    def test_cleanup_failure_turns_success_into_failure(self):
        result = self._run("bash", "-c", "exit 0",
                           extra_env={"FAKE_IPTABLES_FAIL_DELETE": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self._assert_cleanup(result, expected="cleanup_failed=1")

    def test_setup_failure_removes_namespace_and_config(self):
        result = self._run("bash", "-c", "exit 0",
                           extra_env={"FAKE_IP_LINK_ADD_FAIL": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cleanup_failed=0", result.stdout)
        self.assertFalse((self.config_root / "geoip-vpn-123456-2").exists())
        logged = self.log.read_text(encoding="utf-8")
        self.assertIn("ip netns del geoip-vpn-123456-2", logged)
        self.assertNotIn("iptables -D FORWARD", logged)
        self.assertNotIn("sysctl -w net.ipv4.ip_forward=0", logged)

    def test_invalid_run_identity_fails_before_any_mutation(self):
        for run_id in ("../bad", "0", "0123", "", "9999999999999999999"):
            with self.subTest(run_id=run_id):
                result = self._run("true", extra_env={"GITHUB_RUN_ID": run_id})
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("[vpn-netns] invalid_run_identity", result.stderr)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.config_root.exists())

    def test_term_escalates_to_kill_when_child_ignores_term(self):
        process = subprocess.Popen(
            ["bash", str(WRAPPER), "--", "bash", "-c", "trap '' TERM; exec sleep 30"],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        try:
            lines = []
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                line = process.stdout.readline()
                if line:
                    lines.append(line)
                    if "setup_completed" in line:
                        break
                elif process.poll() is not None:
                    break
            self.assertTrue(any("setup_completed" in line for line in lines),
                            "wrapper never completed setup: " + "".join(lines))
            pid_file = self.root / "namespace.pid"
            deadline = time.monotonic() + 3
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(pid_file.exists(), "namespace worker did not start")
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=6)
            all_stdout = "".join(lines) + stdout
            self.assertEqual(process.returncode, 143, all_stdout + stderr)
            self.assertIn("cleanup_failed=0", all_stdout)
            self.assertFalse((self.config_root / "geoip-vpn-123456-2").exists())
            self.assertIn("ip netns del geoip-vpn-123456-2",
                          self.log.read_text(encoding="utf-8"))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)

    def test_term_forwards_to_child_and_finishes_cleanup(self):
        process = subprocess.Popen(
            ["bash", str(WRAPPER), "--", "sleep", "30"],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        try:
            deadline = time.monotonic() + 5
            lines = []
            while time.monotonic() < deadline:
                line = process.stdout.readline()
                if line:
                    lines.append(line)
                    if "setup_completed" in line:
                        break
                elif process.poll() is not None:
                    break
            self.assertTrue(any("setup_completed" in line for line in lines),
                            "wrapper never completed setup: " + "".join(lines))
            pid_file = self.root / "namespace.pid"
            deadline = time.monotonic() + 3
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(pid_file.exists(), "namespace worker did not start")
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=8)
            all_stdout = "".join(lines) + stdout
            self.assertEqual(process.returncode, 143, all_stdout + stderr)
            self.assertIn("child_signal_forwarded signal=TERM", all_stdout)
            self.assertIn("cleanup_failed=0", all_stdout)
            self.assertFalse((self.config_root / "geoip-vpn-123456-2").exists())
            self.assertIn("ip netns del geoip-vpn-123456-2",
                          self.log.read_text(encoding="utf-8"))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
