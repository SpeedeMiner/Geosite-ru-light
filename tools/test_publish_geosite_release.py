"""Verify the privilege boundary without writing to GitHub."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_build_geosite_mrs import NAMES as MRS_NAMES
from test_build_geosite_srs import FIXTURE, NAMES


SCRIPT = Path(__file__).with_name("publish_geosite_release.sh").resolve()
CORE_FILES = (
    "geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
    "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
)
FILES = (*CORE_FILES, *NAMES, "geosite_srs.sha256sum", *MRS_NAMES, "geosite_mrs.sha256sum")


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PublishBoundaryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.bundle = self.path / "dist"
        self.bundle.mkdir()
        for name in FILES:
            (self.bundle / name).write_text(f"fixture for {name}\n")
        (self.bundle / FILES[0]).write_bytes(FIXTURE)
        (self.bundle / "geosite_srs.sha256sum").write_text(
            "".join(f"{checksum(self.bundle / name)}  {name}\n" for name in NAMES))
        (self.bundle / "geosite_mrs.sha256sum").write_text(
            "".join(f"{checksum(self.bundle / name)}  {name}\n" for name in MRS_NAMES))
        self.candidate_sha = checksum(self.bundle / FILES[0])
        (self.bundle / FILES[1]).write_text(f"{self.candidate_sha}  {FILES[0]}\n")
        manifest = self.bundle / "release-bundle.sha256sum"
        manifest.write_text("".join(f"{checksum(self.bundle / name)}  {name}\n" for name in FILES))
        self.env = dict(os.environ, CANDIDATE_SHA=self.candidate_sha, BUNDLE_SHA=checksum(manifest),
                        ROLLING_SHA=self.candidate_sha, GITHUB_REF="refs/heads/main",
                        GITHUB_EVENT_NAME="push", GITHUB_SHA="a" * 40,
                        GITHUB_REPOSITORY="Owner/Repo", GITHUB_STEP_SUMMARY=str(self.path / "summary"))
        for key in ("NUMBERED_RELEASE", "NUMBERED_DAT_SHA", "NUMBERED_RECOVERY_BASELINE", "RECOVERY_SHA", "GEOSITE_ROLLING_ONLY", "GEOSITE_PROMOTION_TRANSACTION", "GEOSITE_RECOVERY_MODE"):
            self.env.pop(key, None)
        # The first network/remote-side command is gh. Make it observable and
        # prevent every test from using the real binary.
        self.called = self.path / "called"
        fake = self.path / "gh"
        fake.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{self.called}'\nprintf '%040d\\n' 0\n")
        fake.chmod(0o700)
        # The publisher checks the active promotion ref after the main pin.
        # Never allow these fixtures to use the checkout's actual remote.
        fake_git = self.path / "git"
        fake_git.write_text("#!/bin/sh\ncase \"$*\" in\n"
                            "  *ls-remote*automation/promotion-active*) exit 2 ;;\n"
                            "  *) exit 99 ;;\nesac\n")
        fake_git.chmod(0o700)
        self.env["PATH"] = f"{self.path}:{self.env['PATH']}"

    def run_publisher(self):
        return subprocess.run(["bash", "tools/" + SCRIPT.name, str(self.bundle)],
                              cwd=SCRIPT.parent.parent, env=self.env,
                              capture_output=True, text=True, check=False)

    def test_origin_publisher_does_not_purge_or_poll_cdn(self):
        source = SCRIPT.read_text()
        self.assertNotIn("purge.jsdelivr.net", source)
        self.assertNotIn("cdn.jsdelivr.net", source)
        self.assertIn("raw.githubusercontent.com", source)
        self.assertIn('gh release upload "$rolling" "${changed[@]}"', source)
        self.assertIn("CDN delivery: pending independent sealed verification", source)

    def test_compiler_failure_stops_before_any_remote_call(self):
        fake = self.path / "go"
        fake.write_text("#!/bin/sh\nexit 42\n")
        fake.chmod(0o700)
        run = self.run_publisher()
        self.assertEqual(run.returncode, 42, run.stderr)
        self.assertFalse(self.called.exists())

    def test_verified_bundle_reaches_main_revision_check(self):
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("main changed", run.stderr)
        self.assertEqual(self.called.read_text().splitlines(),
                         ["api repos/Owner/Repo/git/ref/heads/main --jq .object.sha"])

    def test_missing_numbered_recovery_receipt_blocks_before_any_remote_call(self):
        self.env.update(NUMBERED_RELEASE="v11.6", NUMBERED_DAT_SHA=self.candidate_sha,
                        NUMBERED_RECOVERY_BASELINE="v11.5")
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("numbered recovery receipt", run.stderr)
        self.assertFalse(self.called.exists())

    def test_schedule_keeps_numbered_release_out_of_rolling_publication(self):
        self.env.update(GITHUB_EVENT_NAME="schedule", NUMBERED_RELEASE="v11.21",
                        NUMBERED_DAT_SHA=self.candidate_sha, NUMBERED_RECOVERY_BASELINE="v11.20")
        fake = self.path / "gh"
        fake.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{self.called}'\n"
            + f"case \"$1 $2\" in\n"
            + f"  'api repos/Owner/Repo/git/ref/heads/main') echo '{self.env['GITHUB_SHA']}' ;;\n"
            + "  'api repos/Owner/Repo/releases/tags/latest-optimized') echo "
            + f"'{{\"assets\":[{{\"name\":\"geosite_RU.dat\",\"digest\":\"sha256:{self.candidate_sha}\"}}]}}' ;;\n"
            + "  *) exit 42 ;;\n"
            + "esac\n"
        )
        run = self.run_publisher()
        self.assertEqual(run.returncode, 42, run.stderr)
        self.assertEqual(self.called.read_text().splitlines(),
                         ["api repos/Owner/Repo/git/ref/heads/main --jq .object.sha",
                          "api repos/Owner/Repo/releases/tags/latest-optimized",
                          "auth setup-git --hostname github.com"])

    def test_manual_rolling_only_skips_numbered_recovery(self):
        self.env.update(GITHUB_EVENT_NAME="workflow_dispatch", GEOSITE_ROLLING_ONLY="true",
                        NUMBERED_RELEASE="v11.6", NUMBERED_DAT_SHA=self.candidate_sha,
                        NUMBERED_RECOVERY_BASELINE="v11.5")
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("main changed", run.stderr)
        self.assertEqual(self.called.read_text().splitlines(),
                         ["api repos/Owner/Repo/git/ref/heads/main --jq .object.sha"])

    def test_missing_dat_ordinary_denied_recovery_reaches_raw_clone_boundary(self):
        # Exercise the real shell's missing-DAT branch. The Python journal
        # authorization is independently covered with real Git fixtures;
        # stub it here to avoid remote network access.
        import sys
        fake_python = self.path / "python3"
        fake_python.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  *promotion_transaction_journal.py)\n"
            "    case \"$2\" in\n"
            "      authorize-publication) exit 0 ;;\n"
            "      recovery-check) printf '%040d\\n' 1; exit 0 ;;\n"
            "    esac ;;\n"
            "esac\n"
            f'exec "{sys.executable}" "$@"\n')
        fake_python.chmod(0o700)
        fake = self.path / "gh"
        fake.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{self.called}'\n"
            + f"case \"$1 $2\" in\n"
            + f"  'api repos/Owner/Repo/git/ref/heads/main') echo '{self.env['GITHUB_SHA']}' ;;\n"
            + "  'api repos/Owner/Repo/releases/tags/latest-optimized') echo '{\"assets\":[]}' ;;\n"
            + "  *) exit 42 ;;\n"
            + "esac\n"
        )
        ordinary = self.run_publisher()
        self.assertNotEqual(ordinary.returncode, 0)
        self.assertNotIn("auth setup-git", self.called.read_text())
        self.called.unlink()
        self.env.update(GEOSITE_RECOVERY_MODE="true", GEOSITE_ROLLING_ONLY="true")
        recovered = self.run_publisher()
        self.assertEqual(recovered.returncode, 42, recovered.stderr)
        self.assertIn("auth setup-git", self.called.read_text())

    def test_tampered_asset_stops_before_any_remote_call(self):
        (self.bundle / FILES[2]).write_text("changed\n")
        self.assertNotEqual(self.run_publisher().returncode, 0)
        self.assertFalse(self.called.exists())

    def test_tampered_srs_stops_before_any_remote_call(self):
        (self.bundle / NAMES[0]).write_bytes(b"tampered")
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("SRS checksum manifest", run.stderr)
        self.assertFalse(self.called.exists())

    def test_missing_mrs_stops_before_any_remote_call(self):
        (self.bundle / MRS_NAMES[0]).unlink()
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("MRS files do not match", run.stderr)
        self.assertFalse(self.called.exists())

    def test_even_resealed_mrs_is_bound_to_approved_bundle(self):
        (self.bundle / MRS_NAMES[0]).write_bytes(b"tampered")
        (self.bundle / "geosite_mrs.sha256sum").write_text(
            "".join(f"{checksum(self.bundle / name)}  {name}\n" for name in MRS_NAMES))
        (self.bundle / "release-bundle.sha256sum").write_text(
            "".join(f"{checksum(self.bundle / name)}  {name}\n" for name in FILES))
        run = self.run_publisher()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("release-bundle.sha256sum: FAILED", run.stdout)
        self.assertFalse(self.called.exists())

    def test_tampered_manifest_and_pull_request_stop_locally(self):
        manifest = self.bundle / "release-bundle.sha256sum"
        original = manifest.read_text()
        manifest.write_text(original + "junk\n")
        self.assertNotEqual(self.run_publisher().returncode, 0)
        manifest.write_text(original)
        self.env["GITHUB_EVENT_NAME"] = "pull_request"
        self.assertNotEqual(self.run_publisher().returncode, 0)
        self.assertFalse(self.called.exists())


if __name__ == "__main__":
    unittest.main()
