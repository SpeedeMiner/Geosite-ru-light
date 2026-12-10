#!/usr/bin/env python3
"""Read-only same-attempt cycle audit. No state or routing changes."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from audit_pipeline_metrics import evaluate, markdown
from domain_verification_codec import read_state


def checked_inputs(root, identity):
    paths = {
        "discovery": "discovery/geosite_RU_discovery_status.json",
        "plan": "plan/manifest.json",
        "vpn": "vpn/weekly-vpn-report.json",
        "quarantine": "quarantine/weekly-quarantine-report.json",
        "promotion": "promotion/auto-promotion.json",
    }
    inputs, hashes = {}, {}
    for key, path in paths.items():
        raw = (root / path).read_bytes()
        data = json.loads(raw)
        if key == "promotion" and data.get("base_main") != identity["source_sha"]:
            raise ValueError("promotion source mismatch")
        if any(str(data.get(k)) != v for k, v in identity.items()):
            raise ValueError(f"{key}: run/commit/attempt mismatch")
        inputs[key] = data
        hashes[key] = sha256(raw).hexdigest()
    return inputs, hashes


def jobs_export(pages):
    if not isinstance(pages, list) or not pages:
        raise ValueError("empty jobs pagination")
    jobs = [job for page in pages for job in page["jobs"]]
    if any(page["total_count"] != len(jobs) for page in pages):
        raise ValueError("incomplete jobs pagination")
    if len({job["id"] for job in jobs}) != len(jobs):
        raise ValueError("duplicate job")
    return dict(total_count=len(jobs), jobs=jobs)


def report(root, output, identity, as_of):
    inputs, hashes = checked_inputs(root, identity)
    state_raw = (root / "state.json").read_bytes()
    state_tip = (root / "state-tip.txt").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", state_tip):
        raise ValueError("invalid state tip")
    state = read_state(state_raw)
    promotion = inputs["promotion"]
    if promotion.get("publication") == "verified":
        if promotion.get("applied_state_commit") != state_tip:
            raise ValueError("applied State does not match committed State")
    else:
        # No-op preparation can select another encoding; compare logical data.
        if promotion.get("applied_commit") or promotion.get("publication") == "pending":
            raise ValueError("unverified promotion transaction")
        prepared = read_state((root / "quarantine/state.json").read_bytes())
        if prepared != state:
            raise ValueError("committed State differs from quarantine snapshot")
    jobs_raw = (root / "jobs-pages.json").read_bytes()
    actions = jobs_export(json.loads(jobs_raw))
    hashes["actions"] = sha256(jobs_raw).hexdigest()
    calibration_path = Path(__file__).resolve().parents[1] / "tests/fixtures/parking-calibration-set.json"
    result = evaluate(state, **inputs, actions=actions,
                      calibration=json.loads(calibration_path.read_text()),
                      as_of=as_of)
    result["provenance"] = dict(identity, state_tip=state_tip,
                                state_raw_sha256=sha256(state_raw).hexdigest(),
                                artifact_sha256=hashes, cohort_scope="single cycle only")
    with (output / "metrics.json").open("x") as f:
        json.dump(result, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    with (output / "metrics.md").open("x") as f:
        f.write(markdown(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = dict(source_run=os.environ["GITHUB_RUN_ID"],
                    source_sha=os.environ["GITHUB_SHA"],
                    source_attempt=os.environ["GITHUB_RUN_ATTEMPT"])
    report(args.input, args.output, identity, datetime.now(timezone.utc))


if __name__ == "__main__":
    main()
