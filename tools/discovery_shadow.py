"""Report-only Russian trusted CA evidence; never a DIRECT reason_set input."""
from domain_verification_state import verified_cycle
from weekly_vpn_plan import compacted, valid_host
from research_exclusions import excluded_target

REASON = "russian_trusted_ca_verified"
SUCCESS = {"ALIVE_RU", "INFRA_EXPECTED"}

def shadow_candidates(state, cycle_key, promotions=()):
    selected = {operation["host"] for operation in promotions}
    candidates = []
    for host, row in sorted(state.get("domains", {}).items()):
        if not valid_host(host) or compacted(host) or excluded_target(host):
            continue
        receipts = row.get("success_receipts") or []
        if not receipts:
            continue
        cycle = receipts[-1]
        if (cycle.get("cycle_key") != cycle_key or row.get("cycle_key") != cycle_key
                or str(row.get("last_run_id")) != str(cycle.get("run_id"))
                or not verified_cycle(cycle, SUCCESS, True)
                or set(map(str, row.get("last_asns", []))) != set(cycle["asns"])):
            continue
        if not all(proof.get("first_tls_trust_store") == "russian_trusted_ca"
                   for proof in cycle["asns"].values()):
            continue
        candidates.append({"host": host, "reason": REASON,
                           "cycle_key": cycle_key, "verdict": cycle["verdict"],
                           "run_id": str(cycle["run_id"]),
                           "source_sha": cycle["source_sha"],
                           "asns": sorted(cycle["asns"]),
                           "production_selected": host in selected,
                           "production_authorization": False})
    return candidates
