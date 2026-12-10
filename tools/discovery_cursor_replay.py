"""Isolated two-cycle replay using real artifact transport and synthetic CT."""
import argparse
import json
from pathlib import Path
from discovery_graph import atomic_json
from discovery_cursor_artifact import decode
from discover_corporate_domains import discover

SEED = "seed.ru"
HOSTS = ["ct1.example.net", "ct2.example.net", "ct3.example.net"]
INVENTORY = ["i1.example.net", "i2.example.net", "i3.example.net"]

def cycle(state):
    def ct(host):
        return [{"id":11, "not_before":"2026-12-02T00:00:00",
                 "name_value":"\n".join([host]+HOSTS)}]
    rows, errors, *_ = discover([("fixture", SEED)], [], {}, 1, 3, 1,
        probe=lambda host, timeout: ([host], {}, b""),
        resolver=lambda _: ["8.8.8.8"], inventory=INVENTORY, max_inventory_dns=1,
        ct_query=ct, max_ct=1, discovery_state=state)
    if errors:
        raise ValueError("unexpected replay errors")
    return {r["domain"] for r in rows if "CT_SAN" in r["signals"]}, {
        r["domain"] for r in rows if "EXTERNAL_INVENTORY" in r["signals"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["first", "second"])
    parser.add_argument("state", type=Path)
    args = parser.parse_args()
    if args.phase == "first":
        state = {"schema_version":1}
        ct, inventory = cycle(state)
        assert ct == set(HOSTS[:2]) and inventory == {INVENTORY[0]}
        assert state["ct_cursors"][SEED]["pending_id"] == 11
        assert state["ct_cursors"][SEED].get("entry_id", 0) == 0
        atomic_json(args.state, state)
    else:
        state = decode(args.state.read_bytes())
        assert state["inventory_cursor"] == INVENTORY[0]
        assert state["ct_cursors"][SEED]["pending_id"] == 11
        ct, inventory = cycle(state)
        assert ct == {HOSTS[2]} and inventory == {INVENTORY[1]}
        assert state["ct_cursors"][SEED]["entry_id"] == 11
        assert "pending_id" not in state["ct_cursors"][SEED]
        ct, inventory = cycle(state)
        assert not ct and inventory == {INVENTORY[2]}
        assert state["inventory_cursor"] == INVENTORY[2]
    print("DISCOVERY_CURSOR_REPLAY "+json.dumps({"phase":args.phase,
          "inventory_cursor":state["inventory_cursor"],"ct_cursor":state["ct_cursors"][SEED],
          "synthetic_ct":True,"authorization":False},sort_keys=True))

if __name__ == "__main__":
    main()
