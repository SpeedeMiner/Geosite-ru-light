"""Conservative runner DNS screening. Inconclusive checks retain targets."""
import json
import subprocess

REASONS = {"dns_nxdomain_confirmed", "dns_bogon_ip"}


def screen_targets(targets, binary):
    if not targets:
        return targets, {}
    names = [row["host"] for row in targets]
    if len(names) != len(set(names)) or len(names) > 160:
        raise ValueError("invalid DNS prefilter targets")
    try:
        result = subprocess.run(
            [str(binary), "--dns-prefilter", "--dns-profile", "global"],
            input=json.dumps(names), capture_output=True, text=True, timeout=90, check=True)
        rows = json.loads(result.stdout)
        if (not isinstance(rows, list) or len(rows) != len(names)
                or any(not isinstance(row, dict) or row.get("host") != host
                       or row.get("dns_reason", "") not in REASONS | {""}
                       for host, row in zip(names, rows))):
            raise ValueError("invalid DNS prefilter response")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("VPN_DNS_PREFILTER", json.dumps({"status": "unavailable", "error": str(exc)}), flush=True)
        return targets, {}
    skipped = {row["host"]: row["dns_reason"] for row in rows if row.get("dns_reason")}
    print("VPN_DNS_PREFILTER", json.dumps({"status": "complete", "skipped": skipped}, sort_keys=True), flush=True)
    return [row for row in targets if row["host"] not in skipped], skipped
