"""Bounded format exports with independent per-category staging."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import time

MAX_WORKERS=4
COMPILER_TIMEOUT=60


def compile_categories(categories,compiler,work,compile_one,name_for,*,workers=2):
    if type(workers) is not int or not 1<=workers<=MAX_WORKERS:
        raise ValueError("format workers must be in 1..4")
    items=sorted(categories.items())
    if not items or any(not re.fullmatch(r"[A-Z0-9]+(?:-[A-Z0-9]+)*",name) for name,_ in items):
        raise ValueError("invalid format category")
    start=time.perf_counter()
    def task(item):
        category,rules=item
        directory=work/category
        directory.mkdir()
        compile_one(compiler,directory,category,rules)
        path=directory/name_for(category)
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError("invalid staged format binary: "+path.name)
        return path
    if workers==1:
        paths=[task(item) for item in items]
    else:
        # Wait for running tasks before deleting staging on any failure.
        with ThreadPoolExecutor(max_workers=workers) as pool:
            paths=list(pool.map(task,items))
    # No final output changes before every independent roundtrip succeeded.
    for path in paths:
        path.replace(work/path.name)
    print(f"FORMAT_TIMING workers={workers} categories={len(items)} seconds={time.perf_counter()-start:.3f}",flush=True)
