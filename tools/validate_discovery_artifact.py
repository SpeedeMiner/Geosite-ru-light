"""Compatibility entrypoint for the native read-only discovery artifact checker."""
import json
from discovery_cursor_artifact import native


def validate(graph, rows, seeds, denylist, state):
    return json.loads(native("discovery-artifact", raw=json.dumps(dict(
        graph=graph, rows=rows, seeds=sorted(seeds), denylist=sorted(denylist), state=state)).encode()))


def main():
    print(native("discovery-artifact", "geosite_RU_discovery_graph.json",
        "geosite_RU_discovery_raw.tsv", "data/corporate_discovery_seeds.tsv",
        "data/shared-infra-denylist.txt", "geosite_RU_discovery_state.json").decode(), end="")


if __name__ == "__main__":
    main()
