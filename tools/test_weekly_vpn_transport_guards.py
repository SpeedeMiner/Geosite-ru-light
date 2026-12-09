"""Offline regression tests; real SIGALRM, no network."""
import signal
import time
import unittest
from weekly_vpn_transport_guards import NestedDeadline, inject_consensus


class GuardTests(unittest.TestCase):
    def test_outer_deadline_cannot_be_extended(self):
        guard=NestedDeadline()
        old=signal.getsignal(signal.SIGALRM)
        start=time.monotonic()
        with self.assertRaises(TimeoutError):
            guard(lambda:guard(lambda:time.sleep(1.5),2),0.05)
        self.assertLess(time.monotonic()-start,1.0)
        self.assertEqual(guard.deadlines,[])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.0,0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM),old)

    def test_inner_shorter_deadline_preserves_parent(self):
        guard=NestedDeadline()
        def callback():
            with self.assertRaises(TimeoutError):
                guard(lambda:time.sleep(1),0.02)
            return guard(lambda:42,0.5)
        self.assertEqual(guard(callback,2),42)

    def test_caught_inner_timeout_cannot_return_success_after_parent(self):
        guard=NestedDeadline()
        def callback():
            try:
                guard(lambda:time.sleep(1),2)
            except TimeoutError:
                return "incorrect success"
        with self.assertRaises(TimeoutError):
            guard(callback,0.02)
        self.assertEqual(guard.deadlines,[])

    def test_unknown_layout_rejected(self):
        with self.assertRaisesRegex(ValueError,"layout changed"):
            inject_consensus("def ip_metadata(): pass")


def pinned_smoke(upstream):
    """Run against the actual pinned transport using mocked metadata only."""
    import importlib
    import sys
    from unittest.mock import patch
    from weekly_vpn_transport_guards import install
    sys.path.insert(0,upstream)
    module=importlib.import_module("vpn_gate")
    install(module)
    def row(asn,source):
        return dict(ip="8.8.8.8",country="RU",asn=asn,source=source,org="fixture")
    with patch.object(module,"_parse_ip_metadata",side_effect=[row(12389,"one"),row(12714,"two")]):
        try:
            module.ip_metadata()
        except module.ProbeError as exc:
            if "disagree on exit ASN" not in str(exc):
                raise
        else:
            raise AssertionError("conflicting ASN accepted")
    with patch.object(module,"_parse_ip_metadata",side_effect=[row(12389,"one"),row(12389,"two")]):
        result=module.ip_metadata()
        assert result["asn"]==12389 and result["verified_by_sources"]==2
    with patch.object(module,"_parse_ip_metadata",side_effect=[row(0,"one"),row(12389,"two")]):
        assert module.ip_metadata()["asn"]==12389
    with patch.object(module,"_parse_ip_metadata",return_value=row(12389,"one")):
        assert module.ip_metadata("https://fixture.invalid/")["asn"]==12389
    try:
        module.call_with_wall_clock_timeout(
            lambda:module.call_with_wall_clock_timeout(lambda:time.sleep(1),2),0.03)
    except TimeoutError:
        pass
    else:
        raise AssertionError("nested deadline extended")
    print("Pinned transport regression: conflicting ASN rejected; nested deadline enforced")


if __name__=="__main__":
    import sys
    if len(sys.argv)==2:
        pinned_smoke(sys.argv[1])
    else:
        unittest.main()
