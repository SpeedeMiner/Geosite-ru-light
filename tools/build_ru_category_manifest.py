from pathlib import Path
import os
import re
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
selected = graph["manifest"]
optional_missing = graph["optional_missing"]
missing_v2fly = graph["missing"]

if missing_v2fly:
    print()
    print("ERROR: required v2fly include categories are missing:")
    for name in sorted(missing_v2fly):
        print(f"  - {name}")
    raise SystemExit(1)

print()
print(f"Optional standalone categories present: {graph['optional_total'] - len(optional_missing)}/{graph['optional_total']}")
if optional_missing:
    print("Optional standalone categories absent in current v2fly data (not fatal):")
    for name in optional_missing:
        print(f"  - {name}")

# Import positive RU-tree suffix rules directly: a v2fly category may
# be absent as a top-level category in runetfreedom's compiled DAT.
# No global DNS/TLD, generic cloud provider or negative category promotion.
corporate_domains = set()
for token in graph["suffixes"]:
    try:
        token = token.strip(".").lower().encode("idna").decode("ascii")
    except UnicodeError:
        continue
    if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", token):
        corporate_domains.add(token)
if not corporate_domains:
    raise SystemExit("empty direct v2fly corporate domain extraction")
direct_output = Path("v2fly-corporate-extra-domains.txt")
direct_output.write_text(
    "# Generated positive v2fly suffix rules\n"
    + "".join(f"domain:{value}\n" for value in sorted(corporate_domains)),
    encoding="utf-8",
)
print(f"Direct v2fly positive RU-tree suffix rules: {len(corporate_domains)}")

for item in graph["excluded_external"]:
    print(f"Excluded negative external category: {item}")

with output.open("w", encoding="utf-8") as f:
    for item in selected:
        f.write(item + "\n")

append_output = Path(os.environ["HYDRA_APPEND_FILE"])
append_output.write_text(
    "\n".join(graph["hydra_append"]) + "\n",
    encoding="utf-8",
)

print()
print("========================================")
print("RU CATEGORY MANIFEST")
print("========================================")
print(f"Manifest entries: {len(selected)}")
print(f"Manifest written to: {output}")
print("Excluded v2fly categories: 3 fixed names + negative-name patterns")
print(f"Excluded negative external categories: {len(graph['excluded_external'])}")
