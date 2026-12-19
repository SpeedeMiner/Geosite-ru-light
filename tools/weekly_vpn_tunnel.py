"""Bridge the pinned VPN runner to the native tunnel supervisor."""
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from locked_geosite_inputs import locked_cli


def command(*args):
    try:
        return subprocess.run([locked_cli()[1], "vpn-tunnel", *map(str, args)],
                              capture_output=True, check=True)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or b"").decode("utf-8", errors="replace")
        detail = " ".join("".join(c for c in detail if c.isprintable() or c.isspace()).split())[:400]
        print(f"[vpn-tunnel] {args[0]} failed: {detail or 'no diagnostic'}", file=sys.stderr, flush=True)
        raise


class FirewallGuard:
    """Keep native firewall snapshots scoped to one isolated tunnel attempt."""
    def __init__(self, ip, proto, port):
        self.endpoint = ip, proto, port
        self.directory = None

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="geosite-firewall-")
        path = Path(self.directory.name)
        try:
            command("firewall-enter", path, *self.endpoint)
        except BaseException:
            try:
                # Also recover if the supervisor was interrupted during setup.
                if (path / "snapshots-ready").is_file():
                    command("firewall-restore", path)
            finally:
                self.directory.cleanup()
            raise
        return self

    def __exit__(self, *_):
        try:
            command("firewall-restore", self.directory.name)
        finally:
            self.directory.cleanup()
        return False


def config(server, auth_path):
    request = dict(profile=server["profile"], ip=server["server_ip"], auth=str(auth_path))
    result = subprocess.run([locked_cli()[1], "vpn-tunnel", "config"],
                            input=json.dumps(request), encoding="utf-8", capture_output=True, check=True)
    return result.stdout


def parse_native(mode, source):
    result = subprocess.run([locked_cli()[1], "vpn-tunnel", mode], input=source,
                            encoding="utf-8", capture_output=True)
    if result.returncode:
        raise ValueError("invalid VPN " + mode)
    return json.loads(result.stdout)


def inspect_profile(source):
    return parse_native("inspect", source)


def parse_catalog(source):
    return parse_native("catalog", source)


def start(config_path, log_path, timeout, log_stream):
    ready = log_path.with_suffix(".ready")
    return subprocess.Popen([locked_cli()[1], "vpn-tunnel", "supervise", str(config_path),
                             str(log_path), str(ready), str(timeout)],
                            stdout=log_stream, stderr=subprocess.STDOUT)


def wait(process, timeout, log_path):
    ready = log_path.with_suffix(".ready")
    deadline = time.monotonic() + timeout + 3
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise OSError("OpenVPN supervisor exited before tunnel readiness")
        if ready.is_file():
            # The route was checked by the supervisor before it created this file.
            # Interface identity is obtained from the actual route, as in the
            # pinned runner, and never from untrusted OpenVPN log text.
            route = subprocess.run([locked_cli()[1], "vpn-tunnel", "route"],
                                   capture_output=True, text=True, timeout=3, check=False)
            if route.returncode == 0 and route.stdout and process.poll() is None:
                return route.stdout
        time.sleep(0.1)
    raise TimeoutError("OpenVPN tunnel readiness deadline exceeded")


def inject_start(source):
    pattern = (r'subprocess\.Popen\(\s*\["openvpn", "--config", str\(config_path\), "--verb", "3"\],'
               r'\s*stdout=log_stream, stderr=subprocess\.STDOUT,\s*\)')
    source, count = re.subn(pattern, "_geosite_start_tunnel(config_path, log_path, args.connect_timeout, log_stream)", source)
    if count != 1:
        raise ValueError("pinned VPN process lifecycle layout changed")
    return source


def install(transport):
    namespace = transport.run.__globals__
    if "_geosite_start_tunnel" in namespace:
        raise ValueError("duplicate native VPN tunnel installation")
    namespace["_geosite_start_tunnel"] = start
    namespace["build_safe_openvpn_config"] = config
    namespace["inspect_openvpn_profile"] = inspect_profile
    namespace["parse_vpngate_csv"] = parse_catalog
    namespace["FirewallGuard"] = FirewallGuard
    transport.wait_for_tunnel = wait
