"""Compatibility CLI for the Go read-only typed ARPA inventory."""
import subprocess
import sys

from locked_geosite_inputs import locked_cli


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("usage: audit_arpa_inventory.py ROLLING FLOOR HYDRA YULARZHI OUTPUT")
    _, binary = locked_cli()
    raise SystemExit(subprocess.run([binary, "attribution", "arpa", *sys.argv[1:]]).returncode)
