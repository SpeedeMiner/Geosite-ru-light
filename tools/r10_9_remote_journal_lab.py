#!/usr/bin/env python3
"""Remote Git journal lifecycle using isolated refs and simulated delivery only."""
import os
from pathlib import Path
import re
import shutil
import subprocess
from unittest.mock import patch

import promotion_transaction_journal as journal
from test_promotion_transaction_journal import JournalTest

REPO = "SpeedeMiner/Geosite-ru-light"
URL = "https://github.com/" + REPO + ".git"
assert os.environ["GITHUB_REPOSITORY"] == REPO
assert os.environ["GITHUB_REF"] == "refs/heads/r10-9-lab/journal-replay"
assert os.environ["GITHUB_EVENT_NAME"] == "push"
run = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
assert re.fullmatch(r"[0-9]+-[0-9]+", run)
prefix = "refs/heads/r10-9-journal-" + run + "/"

def git(*args, **kwargs):
    return journal.git(*args, **kwargs)

def refs():
    lines = git("ls-remote", "--refs", "origin", prefix + "*", remote=True).splitlines()
    return {line.split("\t")[1]:line.split("\t")[0] for line in lines}

def main():
    fixture = JournalTest()
    try:
        fixture.setUp()
        candidate, metadata, old_tag, old_raw = fixture.recovery_fixture()
        record = fixture.record
        tx = journal.identity(record)
        mapping = dict(MAIN=prefix+"main", REF=prefix+"state", ACTIVE=prefix+"active",
                       PREFIX=prefix+"prepared/", COMPLETED=prefix+"completed/",
                       RELEASE=prefix+"raw", ROLLING_TAG=prefix+"tag")
        known = {mapping[k] for k in ("MAIN","REF","ACTIVE","RELEASE","ROLLING_TAG")}
        known |= {mapping["PREFIX"]+tx, mapping["COMPLETED"]+tx}
        # The fixture above used only its own local bare repository. Enforce
        # an independent pre-push allowlist before changing its remote URL.
        hook = fixture.work / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\nset -eu\n[ \"$2\" = '" + URL + "' ] || exit 1\n"
                        "while read -r local oid remote old; do\ncase \"$remote\" in\n"
                        + "|".join("'" + x + "'" for x in sorted(known))
                        + ") ;;\n*) echo 'Ref outside isolated allowlist' >&2; exit 1;;\nesac\ndone\n")
        hook.chmod(0o700)
        git("remote", "set-url", "origin", URL)
        assert not refs(), "scratch namespace already exists"
        fixture.env["GITHUB_REF"] = mapping["MAIN"]
        fixture.env["GITHUB_REPOSITORY"] = REPO
        with patch.multiple(journal, **mapping):
            try:
                seeds = {journal.MAIN:record["base_main"], journal.REF:record["base_state"],
                         journal.RELEASE:old_raw, journal.ROLLING_TAG:old_tag}
                git("push", "--atomic", *["--force-with-lease="+n+":" for n in seeds],
                    "origin", *[h+":"+n for n,h in seeds.items()], remote=True)
                assert refs() == seeds
                with patch.object(journal, "release_metadata", return_value=metadata):
                    actual_tx, commit = fixture.activate()
                assert actual_tx == tx
                assert journal.read_active() == (tx,commit,record)
                print("PASS: real remote immutable journal and ACTIVE created atomically", flush=True)

                reader = fixture.work.parent / "remote-reader"
                reader.mkdir()
                cwd = Path.cwd()
                try:
                    os.chdir(reader)
                    git("init")
                    git("remote", "add", "origin", URL)
                    assert journal.fetch_record(tx) == (commit,record)
                    restored = reader / "restored"
                    assert journal.restore_bundle(commit,tx,restored) == record
                    for path in fixture.bundle.iterdir():
                        assert (restored/path.name).read_bytes() == path.read_bytes()
                    print("PASS: clean Git repository restored all 43 sealed assets and manifest from remote journal", flush=True)
                finally:
                    os.chdir(cwd)

                assert fixture.apply_active(tx) == (record["target_main"],record["target_state"])
                assert journal.observe(record) == "BOTH_COMMITTED_UNVERIFIED"
                assert journal.remote_sha(journal.ACTIVE) == commit
                print("PASS: actual journal code atomically applied both remote refs", flush=True)

                # Model an exact origin using real candidate bytes on scratch
                # raw/tag refs. The external delivery response is explicitly mocked.
                git("switch", "--detach", old_raw)
                for name in candidate:
                    if journal.CDN.fullmatch(name):
                        shutil.copyfile(fixture.bundle/name, Path(name))
                git("add", ".")
                git("commit", "-m", "synthetic candidate runtime")
                new_raw = git("rev-parse", "HEAD")
                git("switch", "main")
                git("push", "--atomic", "--force-with-lease="+journal.RELEASE+":"+old_raw,
                    "--force-with-lease="+journal.ROLLING_TAG+":"+old_tag, "origin",
                    new_raw+":"+journal.RELEASE, record["target_main"]+":"+journal.ROLLING_TAG, remote=True)
                journal.raw_tree_matches(new_raw,candidate)
                snapshot = dict(release_id=metadata["id"],release_commit=new_raw,tag_commit=record["target_main"])
                env = fixture.recovery_env(tx)
                with patch.dict(os.environ, env), patch.object(journal,"delivery_snapshot",return_value=snapshot):
                    with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}):
                        try:
                            journal.complete_active(tx,fixture.bundle)
                        except ValueError as exc:
                            assert "incomplete delivery" in str(exc)
                        else:
                            raise AssertionError("partial delivery accepted")
                    assert journal.remote_sha(journal.ACTIVE) == commit
                    assert journal.remote_sha(journal.COMPLETED+tx) is None
                    print("PASS: simulated CDN mismatch retained real remote ACTIVE",flush=True)
                    with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":38}):
                        done = journal.complete_active(tx,fixture.bundle)
                        assert journal.completed_record(tx)[0] == done
                        assert journal.remote_sha(journal.ACTIVE) is None
                        assert journal.confirm_completed(tx) == done
                    print("PASS: simulated full delivery produced real atomic completion receipt and idempotent acknowledgement",flush=True)
            finally:
                actual = refs()
                assert set(actual) <= known, "unexpected scratch namespace content"
                if actual:
                    git("push","--atomic",*["--force-with-lease="+n+":"+h for n,h in actual.items()],
                        "origin",*[":"+n for n in actual],remote=True)
                assert not refs()
                print("PASS: scratch journal namespace removed",flush=True)
    finally:
        fixture.doCleanups()

if __name__ == "__main__":
    main()
