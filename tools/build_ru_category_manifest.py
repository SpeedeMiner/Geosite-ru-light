from pathlib import Path
import os
import subprocess
import sys
from locked_geosite_inputs import locked_cli

DATA = Path("domain-list-community/data")
output = Path(os.environ["CATEGORY_FILE"])

# Go owns the manifest flow. The existing interpreter is used only for
# non-ASCII IDNA 2003 normalization, not for graph traversal or output.
binary = os.environ.get("GEOSITE_CATEGORY_DELTA") or locked_cli()[1]
result = subprocess.run([binary, "category-graph", "generate", DATA, output,
                         Path(os.environ["HYDRA_APPEND_FILE"]), sys.executable],
                        text=True, capture_output=True)
print(result.stdout, end="")
if result.returncode:
    error = result.stderr.strip()
    if error == "ERROR: missing required v2fly include categories":
        raise SystemExit(1)
    if error == "ERROR: empty direct v2fly corporate domain extraction":
        raise SystemExit(error.removeprefix("ERROR: "))
    raise SystemExit(error)
