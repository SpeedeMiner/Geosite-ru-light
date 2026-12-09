"""Bounded format exports with independent per-category staging."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import time

MAX_WORKERS=4
COMPILER_TIMEOUT=60


def compile_categories(categories,compiler,work,compile_one,name_for,*,workers=2,compare_sequential=False):
    if type(workers) is not int or not 1<=workers<=MAX_WORKERS:
        raise ValueError("format workers must be in 1..4")
    items=sorted(categories.items())
    if not items or any(not re.fullmatch(r"[A-Z0-9]+(?:-[A-Z0-9]+)*",name) for name,_ in items):
        raise ValueError("invalid format category")
    def task(item,base):
        category,rules=item
        directory=base/category
        directory.mkdir()
        compile_one(compiler,directory,category,rules)
        path=directory/name_for(category)
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError("invalid staged format binary: "+path.name)
        return path
    def batch(base,count,label):
        base.mkdir()
        start=time.perf_counter()
        if count==1:
            paths=[task(item,base) for item in items]
        else:
            # Join running tasks before removing staging on failure.
            with ThreadPoolExecutor(max_workers=count) as pool:
                paths=list(pool.map(lambda item:task(item,base),items))
        elapsed=time.perf_counter()-start
        print(f"FORMAT_TIMING {label} workers={count} categories={len(items)} seconds={elapsed:.3f}",flush=True)
        return paths,elapsed
    paths,elapsed=batch(work/"primary",workers,"primary")
    if compare_sequential:
        reference,serial=batch(work/"reference",1,"reference")
        for path,prior in zip(paths,reference):
            if path.name!=prior.name or path.read_bytes()!=prior.read_bytes():
                raise ValueError("parallel format bytes differ from reference: "+path.name)
        print(f"FORMAT_EQUIVALENT {len(paths)}/{len(items)} binaries; speedup={serial/max(elapsed,1e-9):.3f}",flush=True)
    # No final output changes before every independent roundtrip succeeded.
    for path in paths:
        path.replace(work/path.name)
