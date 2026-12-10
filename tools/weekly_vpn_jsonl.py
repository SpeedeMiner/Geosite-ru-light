"""JSON Lines framing is LF, not Python's Unicode splitlines semantics.

Remote HTTP evidence can contain Unicode NEL/LS/PS characters inside JSON
strings. The pinned legacy VPN adapter uses str.splitlines(), so new
observation records must also escape all non-ASCII characters.
"""
import json


def lines(text):
    # Remove only the final delimiter. Interior blank lines remain invalid
    # JSON; no repair, no ignored errors, no fabricated missing records.
    if not text:
        return []
    records=text.split("\n")
    if records[-1]=="":
        records.pop()
    return records


def encode(record):
    return json.dumps(record,ensure_ascii=True,allow_nan=False)+"\n"
