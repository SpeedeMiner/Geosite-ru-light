from pathlib import Path
import os
import json
import subprocess
from locked_geosite_inputs import locked_cli

DATA = Path("domain-list-community/data")
output = Path(os.environ["CATEGORY_FILE"])

# Keep Python normalization of dynamic filenames and suffixes until IDNA and
# Unicode case mapping are proven equivalent. Go owns the category inventory.
roots = [path.name.strip().lower() for path in sorted(DATA.iterdir())
         if path.is_file() and not path.name.startswith(".") and path.name.lower().endswith("-ru")]

# Reuse the caller's built delta when available; the standalone CLI uses the
# existing local compatibility compiler. Keep Python's IDNA 2003 normalization
# until a byte-equivalent replacement is proven.
binary = os.environ.get("GEOSITE_CATEGORY_DELTA") or locked_cli()[1]
result = subprocess.run([binary, "category-graph", "manifest", DATA], input=json.dumps(roots),
                        text=True, capture_output=True)
if result.returncode:
    raise SystemExit(result.stderr.strip())
graph = json.loads(result.stdout)
# Preserve Python IDNA 2003 and Unicode lower semantics, not policy or output.
normalized = []
if not graph["missing"]:
    for token in graph["suffixes"]:
        try:
            normalized.append(token.strip(".").lower().encode("idna").decode("ascii"))
        except UnicodeError:
            continue
graph["suffixes"] = normalized
result = subprocess.run([binary, "category-graph", "write", str(output),
                         str(Path(os.environ["HYDRA_APPEND_FILE"]))],
                        input=json.dumps(graph), text=True, capture_output=True)
print(result.stdout, end="")
if result.returncode:
    error = result.stderr.strip()
    if error == "ERROR: missing required v2fly include categories":
        raise SystemExit(1)
    if error == "ERROR: empty direct v2fly corporate domain extraction":
        raise SystemExit(error.removeprefix("ERROR: "))
    raise SystemExit(error)
