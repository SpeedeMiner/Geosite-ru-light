import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from persist_domain_verification import prepare,push,REF,STATE
from test_domain_verification_state import report
from datetime import date

class PersistenceTest(unittest.TestCase):
    def test_real_git_branch_write_idempotence_and_scope(self):
        self.exercise_bootstrap(True)

    def test_bootstrap_without_seed_file_or_remote_branch(self):
        self.exercise_bootstrap(False)

    def exercise_bootstrap(self, seeded):
        old=os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            top=Path(tmp)
            remote=top/"remote.git"
            def run(*a):
                return subprocess.check_output(["git",*a],text=True,stderr=subprocess.STDOUT).strip()
            run("init","--bare",str(remote))
            work=top/"work";work.mkdir()
            try:
                os.chdir(work)
                run("init","-b","main")
                run("config","user.email","fixture@example.com")
                run("config","user.name","fixture")
                path=Path(STATE);path.parent.mkdir()
                if seeded:
                    path.write_text('{"schema_version":1,"domains":{}}\n')
                Path("protected.txt").write_text("unchanged\n")
                run("add",".");run("commit","-m","base")
                base=run("rev-parse","HEAD")
                run("remote","add","origin",str(remote));run("push","origin","main")
                self.assertEqual(run("ls-remote","origin",REF),"")
                raw=report(date(2026,12,7),1,{"1":"ALIVE_RU","2":"ALIVE_RU"},"weekly_delta")
                raw.update(source_sha=base,source_attempt="1")
                rp=top/"report.json";rp.write_text(json.dumps(raw))
                out=top/"state.json";receipt=top/"receipt.json";summary=top/"report.md"
                env=dict(GITHUB_EVENT_NAME="schedule",GITHUB_REF="refs/heads/main",GITHUB_SHA=base,
                         GITHUB_RUN_ID="1",GITHUB_RUN_ATTEMPT="1")
                with patch.dict(os.environ,env):
                    prepare(rp,out,summary,receipt);push(rp,out,receipt)
                    tip=run("ls-remote","origin",REF).split()[0]
                    self.assertEqual(run("diff","--name-only",base,tip),STATE)
                    self.assertEqual(run("ls-remote","origin","refs/heads/main").split()[0],base)
                    self.assertEqual(json.loads(run("show",tip+":"+STATE))["domains"]["example.com"]["consecutive_success_cycles"],1)
                    prepare(rp,out,summary,receipt);push(rp,out,receipt)
                    self.assertEqual(run("ls-remote","origin",REF).split()[0],tip)
                    self.assertEqual(json.loads(receipt.read_text())["changed"],0)
                    self.assertEqual(json.loads(run("show",tip+":"+STATE))["domains"]["example.com"]["consecutive_success_cycles"],1)
                with patch.dict(os.environ,dict(env,GITHUB_EVENT_NAME="pull_request")):
                    with self.assertRaises(ValueError):prepare(rp,out,summary,receipt)
            finally:
                os.chdir(old)
