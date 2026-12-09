"""Read each v2fly category once per manifest generation.

Selection and direct extraction intentionally retain distinct include grammars.
The shared snapshot contains only comment-stripped, nonempty lines.
"""
from pathlib import Path
import re

TARGET=re.compile(r"[A-Za-z0-9_.!+-]+")


class CategoryGraph:
    def __init__(self, data):
        self.data=Path(data)
        self._entries={}

    def entries(self,name):
        if name not in self._entries:
            path=self.data/name
            if not path.is_file():
                self._entries[name]=None
            else:
                try:
                    raw=path.read_text(encoding="utf-8")
                except (OSError,UnicodeError) as exc:
                    raise RuntimeError(f"failed to read v2fly category {name}: {exc}") from exc
                self._entries[name]=tuple(line for raw_line in raw.splitlines()
                    if (line:=raw_line.split("#",1)[0].strip()))
        return self._entries[name]

    @staticmethod
    def selection_child(line):
        if line.lower().startswith("include:"):
            parts=line.split(":",1)[1].strip().split()
            if len(parts)==1 and TARGET.fullmatch(parts[0]):
                return parts[0]
        return None

    @staticmethod
    def direct_child(parts):
        if len(parts)==1 and parts[0].lower().startswith("include:"):
            child=parts[0].split(":",1)[1]
            if TARGET.fullmatch(child):
                return child
        return None
