import unittest
from weekly_vpn_admission import ANCHOR,QUOTA,inject_gate,validate_batch,ExitAdmission
from weekly_vpn_utls import finish_evidence_code

class AdmissionTest(unittest.TestCase):
    def test_hook_precedes_quota_and_fails_closed(self):
        source='exit_info["asn_conflict"] = exit_asn_conflict\n'+ANCHOR+'\n'+QUOTA
        patched=inject_gate(source)
        self.assertLess(patched.index('_geosite_admission_gate(exit_info)'),patched.index(QUOTA))
        self.assertIn('attempt_deadline - 4.0',patched)
        for broken in (source.replace(QUOTA,"other"),source+ANCHOR,source.replace('exit_info["asn_conflict"] = exit_asn_conflict','')):
            with self.assertRaises(ValueError):
                inject_gate(broken)

    def test_post_canary_failure_replaced_without_consuming_quota(self):
        accepted=[]
        observations=[]
        attempted=[]
        def check(probe,asn,phase):
            return {"status":"VPN_EXIT_DEGRADED" if asn==28812 and phase=="post" else "HEALTHY"}
        for asn in (12389,28812,12714):
            if len(accepted)==2:
                break
            attempted.append(asn)
            try:
                batch,pre,post=validate_batch(asn,None,lambda:[{"host":"example.com","verdict":"HTTPS_INVALID","asn":asn}],check)
            except ValueError:
                continue
            accepted.append(asn)
            observations.extend(batch)
        self.assertEqual(attempted,[12389,28812,12714])
        self.assertEqual(accepted,[12389,12714])
        self.assertEqual([r["asn"] for r in observations],accepted)
        summary={"upstream_state":"COMPLETE","measurements":2,"attempted_urls":1,"verified_exits":[
            {"asn":12389,"ip":"89.204.90.74","urls":1,"http_responses":0},
            {"asn":12714,"ip":"178.163.116.157","urls":1,"http_responses":0}]}
        self.assertEqual(finish_evidence_code(0,summary,2,1),0)

    def test_real_admission_quarantines_degraded_asn(self):
        admission=ExitAdmission(excluded=(64500,))
        def info(asn,ip):
            return {"asn":asn,"ip":ip,"country":"RU","asn_conflict":False,"verified_by_sources":2}
        seen=[]
        def check(probe,asn,phase):
            seen.append((asn,phase))
            return {"status":"VPN_EXIT_DEGRADED" if asn==28812 and phase=="post" else "HEALTHY"}
        def scan():
            return [{"verdict":"HTTPS_INVALID"}]*3
        first=info(12389,"89.204.90.74")
        bad=info(28812,"178.163.116.157")
        third=info(12714,"95.110.48.207")
        accepted=[]
        for candidate in (first,bad,first,third):
            if len(accepted)==2:
                break
            try:
                accepted.append(admission.measure(candidate,None,scan,check))
            except ValueError:
                pass
        self.assertEqual([r[0] for r in accepted],[12389,12714])
        self.assertEqual(sum(len(r[2]) for r in accepted),6)
        self.assertEqual(admission.asns,{12389,12714})
        self.assertNotIn(bad["ip"],admission.ips)
        self.assertEqual(seen,[(12389,"pre"),(12389,"post"),(28812,"pre"),(28812,"post"),(12714,"pre"),(12714,"post")])
        self.assertEqual(admission.skipped[12389],1)

        retry=ExitAdmission()
        def pre_bad(probe,asn,phase):
            return {"status":"VPN_EXIT_DEGRADED"}
        with self.assertRaisesRegex(ValueError,"DEGRADED pre"):
            retry.measure(bad,None,scan,pre_bad)
        with self.assertRaisesRegex(ValueError,"degraded in this batch"):
            retry.measure(bad,None,scan,check)
        self.assertFalse(retry.asns)
        self.assertFalse(retry.ips)
        self.assertEqual(retry.degraded,{28812})
        with self.assertRaisesRegex(ValueError,"degraded in this batch"):
            retry.measure(bad,None,scan,lambda *args:{"status":"HEALTHY"})
        retry.measure(first,None,scan,check)
        with self.assertRaisesRegex(ValueError,"already accepted"):
            retry.measure(first,None,scan,check)
        with self.assertRaisesRegex(ValueError,"verification failed"):
            retry.measure(dict(third,asn_conflict=True),None,scan,check)
        with self.assertRaisesRegex(ValueError,"verification failed"):
            retry.measure(dict(third,verified_by_sources=1),None,scan,check)
        with self.assertRaisesRegex(ValueError,"excluded"):
            admission.measure(info(64500,"8.8.8.8"),None,scan,check)

    def test_injected_run_does_not_count_failed_post_canary(self):
        # Execute the actual inserted hook inside a minimal upstream-shaped
        # loop, not just a manual simulation of the desired counter.
        import textwrap
        source = (
            "def run(candidates, quota):\n"
            "    connection_counts={'connected_ru_exit':0}\n"
            "    providers=[]\n"
            "    for exit_info in candidates:\n"
            "        if connection_counts['connected_ru_exit']>=quota: break\n"
            "        try:\n"
            "            exit_asn_conflict=False\n"
            '            exit_info["asn_conflict"] = exit_asn_conflict\n'
            "            attempt_deadline=100\n"
            "            provider={}\n"
            "            provider.update({\n"
            '                "EXIT_IP": exit_info["ip"],\n'
            "            })\n"
            '            connection_counts["connected_ru_exit"] += 1\n'
            "            providers.append(provider)\n"
            "        except ValueError: continue\n"
            "    return connection_counts,providers\n"
        )
        # Match the exact pinned indentation for the injection, preserving
        # a syntactically valid fixture by nesting the inner statements.
        lines=source.splitlines()
        begin=lines.index("        try:")
        end=lines.index("        except ValueError: continue")
        inner=lines[begin+1:end]
        lines[begin+1:end]=["            "+" "*i+"if True:" for i in range(0,28,4)]+[" "*28+l for l in inner]
        source="\n".join(lines)+"\n"
        admission=ExitAdmission()
        def gate(info):
            admission.measure(info,None,lambda:[{"verdict":"HTTPS_INVALID"}],
                lambda probe,asn,phase:{"status":"VPN_EXIT_DEGRADED" if asn==28812 and phase=="post" else "HEALTHY"})
        ns={"_geosite_admission_gate":gate,"call_with_wall_clock_timeout":lambda callback,timeout:callback(),
            "_bounded_remaining_seconds":lambda *args,**kw:30}
        exec(compile(inject_gate(source),"<fixture>","exec"),ns)
        rows=[{"asn":asn,"ip":ip,"country":"RU","verified_by_sources":2} for asn,ip in
            [(12389,"89.204.90.74"),(28812,"178.163.116.157"),(12714,"95.110.48.207")]]
        counts,providers=ns["run"](rows,2)
        self.assertEqual(counts["connected_ru_exit"],2)
        self.assertEqual([p["EXIT_IP"] for p in providers],[rows[0]["ip"],rows[2]["ip"]])
