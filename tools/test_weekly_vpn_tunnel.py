import subprocess
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import weekly_vpn_tunnel as tunnel


class TunnelTests(unittest.TestCase):
    def test_native_firewall_failure_reports_diagnostic(self):
        failure = subprocess.CalledProcessError(1, ["native"], stderr=b"ERROR: cannot snapshot\n")
        output = StringIO()
        with patch.object(tunnel, "locked_cli", return_value=(None, Path("native"))), \
             patch.object(tunnel.subprocess, "run", side_effect=failure), redirect_stderr(output):
            with self.assertRaises(subprocess.CalledProcessError):
                tunnel.command("firewall-enter", "snapshot")
        self.assertIn("firewall-enter failed: ERROR: cannot snapshot", output.getvalue())

    def test_process_hook_requires_exact_pinned_shape(self):
        source = ('subprocess.Popen(\n ["openvpn", "--config", str(config_path), "--verb", "3"],'
                  '\n stdout=log_stream, stderr=subprocess.STDOUT,\n)')
        self.assertIn("_geosite_start_tunnel(config_path, log_path", tunnel.inject_start(source))
        for changed in (source + source, source.replace('"openvpn"', '"other"')):
            with self.assertRaises(ValueError):
                tunnel.inject_start(changed)

    def test_firewall_restored_on_exception(self):
        with patch.object(tunnel, "command") as command:
            with self.assertRaisesRegex(ValueError, "body"):
                with tunnel.FirewallGuard("8.8.8.8", "udp", 1194):
                    raise ValueError("body")
            self.assertEqual([c.args[0] for c in command.call_args_list],
                             ["firewall-enter", "firewall-restore"])
            self.assertFalse(Path(command.call_args.args[1]).exists())

    def test_interrupted_setup_restores_available_snapshots(self):
        def command(operation, path, *args):
            if operation == "firewall-enter":
                for name in ("iptables", "ip6tables"):
                    (Path(path) / name).write_text("snapshot")
                (Path(path) / "snapshots-ready").touch()
                raise OSError("interrupted")
        with patch.object(tunnel, "command", side_effect=command) as native:
            with self.assertRaisesRegex(OSError, "interrupted"):
                with tunnel.FirewallGuard("8.8.8.8", "udp", 1194):
                    self.fail("entered")
            self.assertEqual([c.args[0] for c in native.call_args_list],
                             ["firewall-enter", "firewall-restore"])

    def test_readiness_requires_live_supervisor(self):
        process = Mock()
        process.poll.return_value = 1
        with self.assertRaisesRegex(OSError, "before tunnel readiness"):
            tunnel.wait(process, 1, Path("openvpn.log"))

    def test_readiness_rechecks_route_and_supervisor(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "openvpn.log"
            log.with_suffix(".ready").touch()
            process = Mock()
            process.poll.return_value = None
            route = Mock(returncode=0, stdout="tun7")
            with patch.object(tunnel, "locked_cli", return_value=(None, Path("/trusted"))), \
                 patch.object(tunnel.subprocess, "run", return_value=route) as run:
                self.assertEqual(tunnel.wait(process, 1, log), "tun7")
            self.assertEqual(run.call_args.args[0][1:], ["vpn-tunnel", "route"])

    def test_start_uses_trusted_native_binary(self):
        with patch.object(tunnel, "locked_cli", return_value=(None, Path("/trusted"))), \
             patch.object(tunnel.subprocess, "Popen") as start:
            tunnel.start(Path("/tmp/client.ovpn"), Path("/tmp/openvpn.log"), 16, None)
            self.assertEqual(start.call_args.args[0][1:],
                             ["vpn-tunnel", "supervise", str(Path("/tmp/client.ovpn")),
                              str(Path("/tmp/openvpn.log")), str(Path("/tmp/openvpn.ready")), "16"])


if __name__ == "__main__":
    unittest.main()
