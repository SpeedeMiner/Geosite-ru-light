"""Smoke test confirming typed parking journal fault coverage lives in Go.

The full end-to-end retire/restore atomic failure and delivery-retry test now
runs natively in tools/geosite-delta/parking_journal_faults_test.go.
"""
from pathlib import Path
import unittest


GO_TEST = Path(__file__).with_name("geosite-delta") / "parking_journal_faults_test.go"


class ParkingJournalFaultSmokeTest(unittest.TestCase):
    def test_go_fault_test_present(self):
        source = GO_TEST.read_text(encoding="utf-8")
        self.assertIn("TestParkingJournalFaultRetireAndRestoreWithAtomicFailureAndDeliveryRetry", source)


if __name__ == "__main__":
    unittest.main()
