"""Offline release-boundary regression; no repository Git commands or network."""
import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

import promotion_transaction_journal as journal


def fixture():
    a,b,c='a'*64,'b'*64,'c'*64
    base,target,raw='1'*40,'2'*40,'3'*40
    old={n:a for n in ('geosite_RU.dat','geosite_RU.dat.sha256sum',
        'geosite_RU_categories.txt','geosite_RU_hydra_appended_categories.txt',
        'geosite_RU_new_sources.txt','geosite_OLD.srs')}
    candidate={n:h for n,h in old.items() if n!='geosite_OLD.srs'}
    candidate.update({'geosite_RU.dat':b,'geosite_NEW.mrs':c})
    record=dict(schema_version=2,phase='PREPARED',base_main=base,base_state=base,
        target_main=target,target_state=target,bundle_sha256=b,dat_sha256=b,
        rolling_sha256=a,floor_sha256=a,receipt_sha256=c,cycle='2026-12-17',
        run_id='42',run_attempt='1',event='schedule',release_baseline=dict(
            release_id=42,tag_commit=base,release_commit=raw,assets=old))
    metadata=dict(id=42,tag_name='latest-optimized',draft=False,prerelease=False,
        body=f'- Source commit: [`{target}`]\n- DAT SHA-256: `{b}`',assets=rows(old))
    return record,candidate,metadata


def rows(assets):
    return [dict(name=n,digest='sha256:'+h) for n,h in assets.items()]


class JournalReleaseTests(unittest.TestCase):
    def test_descriptor_still_requires_authoritative_target_validation(self):
        record,_,_=fixture()
        with patch.object(journal,'validate_targets',side_effect=ValueError('target mismatch')) as validate:
            with self.assertRaisesRegex(ValueError,'target mismatch'):
                journal.validate_descriptor(record)
            validate.assert_called_once_with(record)
        with patch.object(journal,'validate_targets') as validate:
            with self.assertRaises(ValueError):
                journal.validate_descriptor(dict(record,run_attempt='0'))
            validate.assert_not_called()

    def test_classification_still_requires_exact_raw_tree_and_parent(self):
        r,c,m=fixture();baseline=r['release_baseline'];raw=baseline['release_commit'];tag=baseline['tag_commit']
        with patch.object(journal,'parent_is') as parent,patch.object(journal,'raw_tree_matches') as tree:
            result=journal.classify_release(r,c,m,tag,raw)
            self.assertEqual(result['missing'],['geosite_NEW.mrs'])
            self.assertEqual(result['replace'],['geosite_RU.dat'])
            self.assertEqual(result['obsolete'],['geosite_OLD.srs'])
            parent.assert_not_called();tree.assert_called_once_with(raw,baseline['assets'])
        new='4'*40
        with patch.object(journal,'parent_is') as parent,patch.object(journal,'raw_tree_matches',side_effect=ValueError('tree mismatch')) as tree:
            with self.assertRaisesRegex(ValueError,'tree mismatch'):
                journal.classify_release(r,c,m,tag,new)
            parent.assert_called_once_with(new,raw);tree.assert_called_once_with(new,c)
        bad=copy.deepcopy(m);bad['assets'][0]['digest']=None
        with patch.object(journal,'raw_tree_matches') as tree:
            with self.assertRaises(ValueError):
                journal.classify_release(r,c,bad,tag,raw)
            tree.assert_not_called()

    def test_origin_is_not_delivery(self):
        r,c,m=fixture();m['assets']=rows(c)
        snapshot=dict(missing=[],replace=[],obsolete=[],tag_commit=r['target_main'],release_commit='4'*40)
        self.assertTrue(journal.origin_ready(r,c,m,snapshot))
        self.assertFalse(journal.origin_ready(r,c,m,dict(snapshot,release_commit=r['release_baseline']['release_commit'])))
        self.assertFalse(journal.origin_ready(r,c,dict(m,body='old'),snapshot))

    def test_native_restore_requires_independent_target_authority(self):
        record,_,_=fixture()
        raw=journal.canonical(record)
        commit='e'*40
        tx=journal.identity(record)
        with patch.object(journal,'blob',return_value=raw), \
                patch.object(journal,'validate_descriptor',side_effect=ValueError('target mismatch')), \
                patch.object(journal,'journal_release') as native:
            with self.assertRaisesRegex(ValueError,'target mismatch'):
                journal.restore_bundle(commit,tx,Path('unused'))
            native.assert_not_called()
        with patch.object(journal,'blob',return_value=raw), \
                patch.object(journal,'validate_descriptor') as validate, \
                patch.object(journal,'journal_release') as native:
            self.assertEqual(journal.restore_bundle(commit,tx,Path('unused')),record)
            validate.assert_called_once_with(record)
            native.assert_called_once_with('object-read',timeout=300,record=record,
                                           commit=commit,tx=tx,destination='unused')


    def test_receipt_history_reuses_registry_authority(self):
        from apply_auto_promotion import reconcile_receipts, mark_applied, RETIREMENT_PATH
        from geosite_test_support import w4_test as _w4_fn; _w4_m = _w4_fn('test_parking_transaction'); ParkingTransactionTest = _w4_m.ParkingTransactionTest
        from geosite_test_support import w4_test as _w4_fn; _w4_m = _w4_fn('test_parking_recovery_transaction'); RecoveryTransactionTest = _w4_m.RecoveryTransactionTest
        state, host, receipt = ParkingTransactionTest().fixture()
        tip, main, next_tip, recovered_main = '1'*40, '2'*40, '3'*40, '4'*40
        def bind(r, tip):
            return dict(r, schema_version=1, state_tip=tip, dry_run=False,
                        validation='full_build_and_semantic_gate_passed', validated_dat_sha256='a'*64)
        receipt = bind(receipt, tip)
        target = mark_applied(state, receipt, main)
        registry = dict(schema_version=1, domains={host:copy.deepcopy(receipt['exclusions'][0]['registry_entry'])})
        op = RecoveryTransactionTest().ready(target, registry, host)
        recovery = bind(dict(cycle_key='2027-01-03', base_main='c'*40, promotions=[op], exclusions=[]), next_tip)
        recovered = mark_applied(target, recovery, recovered_main)
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); restored = _w4_m.restored
        registry = restored(registry, host, op['recovery_event'])
        # The history reader must be insensitive to path order, and must still
        # compare the independently reconstructed registry before returning usage.
        records = {journal.RECEIPT_DIR+'/'+tip+'.json': (main, receipt),
                   journal.RECEIPT_DIR+'/'+next_tip+'.json': (recovered_main, recovery)}
        rows=[dict(path=path,commit=commit,content=journal.canonical(record).decode())
              for path,(commit,record) in reversed(list(records.items()))]
        def git(*args):
            if args[0]=='ls-tree' and args[-1]==str(RETIREMENT_PATH):
                return 'present'
            raise AssertionError(args)
        with patch('apply_auto_promotion.receipt_inventory', return_value=rows), \
                patch('apply_auto_promotion.git', side_effect=git), \
                patch.object(journal, 'regular_blob', return_value=journal.canonical(registry)):
            self.assertEqual(reconcile_receipts(recovered_main, recovered), {
                receipt['cycle_key']:dict(promotions=0, exclusions=1),
                recovery['cycle_key']:dict(promotions=1, exclusions=0)})
            bad=copy.deepcopy(recovered);bad['recovery_applied'].clear()
            with self.assertRaisesRegex(ValueError, 'incomplete or duplicate'):
                reconcile_receipts(recovered_main, bad)
        with patch('apply_auto_promotion.receipt_inventory', return_value=rows), \
                patch('apply_auto_promotion.git', side_effect=git), \
                patch.object(journal, 'regular_blob', return_value=journal.canonical(dict(schema_version=1,domains={}))):
            with self.assertRaisesRegex(ValueError, 'registry diverges'):
                reconcile_receipts(recovered_main, recovered)

    def test_receipt_target_keeps_exact_transition_and_hash_checks(self):
        record,_,_=fixture()
        host='fixture.example'
        receipt=dict(schema_version=1,base_main=record['base_main'],state_tip=record['base_state'],
            dry_run=False,validation='full_build_and_semantic_gate_passed',
            validated_bundle_sha256=record['bundle_sha256'],validated_dat_sha256=record['dat_sha256'],
            rolling_sha256=record['rolling_sha256'],cycle_key=record['cycle'],
            promotions=[dict(host=host)],exclusions=[])
        target=dict(domains={host:dict(quarantine_status='promoted',applied_commit=record['target_main'])})
        raw=journal.canonical(receipt);record['receipt_sha256']=journal.digest(raw)
        path=journal.RECEIPT_DIR+'/'+record['base_state']+'.json'
        with patch.object(journal,'parent_is'),patch.object(journal,'git',side_effect=[journal.STATE,path]*3), \
                patch.object(journal,'blob',return_value=raw), \
                patch('domain_verification_codec.read_state',return_value=target), \
                patch.object(journal,'validate_exact_transition') as exact:
            journal.validate_targets(record)
            exact.assert_called_once_with(record,receipt,path)
            exact.reset_mock()
            target['domains'][host]['applied_commit']='f'*40
            with self.assertRaisesRegex(ValueError,'exact applied main'):
                journal.validate_targets(record)
            exact.assert_not_called()
            with self.assertRaisesRegex(ValueError,'receipt hash mismatch'):
                journal.validate_targets(dict(record,receipt_sha256='f'*64))
            exact.assert_not_called()


    def test_exact_transition_replays_real_retirement_and_recovery(self):
        from apply_auto_promotion import apply_files, mark_applied, mutation_paths, digest
        from geosite_test_support import w4_test as _w4_fn; _w4_m = _w4_fn('test_parking_transaction'); ParkingTransactionTest = _w4_m.ParkingTransactionTest
        from geosite_test_support import w4_test as _w4_fn; _w4_m = _w4_fn('test_parking_recovery_transaction'); RecoveryTransactionTest = _w4_m.RecoveryTransactionTest
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); read = _w4_m.read; PATH = _w4_m.PATH
        f=ParkingTransactionTest();state,host,retire=f.fixture()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);f.files(root,host)
            for recovery in (False,True):
                if recovery:
                    op=RecoveryTransactionTest().ready(state,read(root/PATH),host)
                    receipt=dict(cycle_key='2027-01-03',base_main='c'*40,
                                 blocked_by_cap=False,promotions=[op],exclusions=[])
                else:
                    receipt=copy.deepcopy(retire)
                receipt.update(state_sha256=digest(state),previous_cycle_usage={'promotions':0,'exclusions':0})
                record=dict(base_main=receipt['base_main'],target_main=('d' if recovery else 'b')*40,
                            base_state='1'*40,target_state='2'*40,cycle=receipt['cycle_key'],event='schedule')
                path=journal.RECEIPT_DIR+'/'+record['base_state']+'.json'
                paths=mutation_paths(receipt)
                files={(record['base_main'],name):(root/name).read_bytes() for name in paths}
                files[record['base_main'],'data/auto-direct-traffic-candidates.tsv']=(host+'\tdocumented current DIRECT\n').encode()
                files[record['base_state'],journal.STATE]=journal.canonical(state)
                target=mark_applied(state,receipt,record['target_main'])
                files[record['target_state'],journal.STATE]=journal.canonical(target)
                apply_files(root,receipt)
                files.update({(record['target_main'],name):(root/name).read_bytes() for name in paths})
                files[record['target_main'],path]=journal.canonical(receipt)
                def git(*args):
                    if args[0]=='ls-tree':return ''
                    if args[0]=='diff':return '\n'.join(sorted(paths|{path}))
                    raise AssertionError(args)
                with self.subTest(recovery=recovery),patch.object(journal,'git',side_effect=git), \
                        patch.object(journal,'regular_blob',side_effect=lambda sha,name:files[sha,name]), \
                        patch('apply_auto_promotion.reconcile_receipts',return_value={}):
                    journal.validate_exact_transition(record,receipt,path)
                    bad=copy.deepcopy(target);bad['unreceipted_field']=True
                    files[record['target_state'],journal.STATE]=journal.canonical(bad)
                    with self.assertRaisesRegex(ValueError,'unreceipted changes'):
                        journal.validate_exact_transition(record,receipt,path)
                    files[record['target_state'],journal.STATE]=journal.canonical(target)
                    with self.assertRaisesRegex(ValueError,'previous cycle usage mismatch'):
                        journal.validate_exact_transition(record,dict(receipt,previous_cycle_usage={'promotions':1,'exclusions':0}),path)
                    if recovery:
                        files[record['base_main'],'data/auto-direct-traffic-candidates.tsv']=b'# removed policy\n'
                        with self.assertRaisesRegex(ValueError,'recovery relevance changed'):
                            journal.validate_exact_transition(record,receipt,path)
                        files[record['base_main'],'data/auto-direct-traffic-candidates.tsv']=(host+'\tdocumented current DIRECT\n').encode()
                    name='local/ru.txt';old=files[record['target_main'],name]
                    files[record['target_main'],name]=old+b'full:unauthorized.example\n'
                    with self.assertRaisesRegex(ValueError,'target main differs from receipted edits'):
                        journal.validate_exact_transition(record,receipt,path)
                    files[record['target_main'],name]=old
                state=target

    def test_transition_native_result_does_not_replace_evidence_authority(self):
        from geosite_test_support import w4_test as _w4_fn; _w4_m = _w4_fn('test_parking_transaction'); ParkingTransactionTest = _w4_m.ParkingTransactionTest
        from apply_auto_promotion import mark_applied
        state,host,receipt=ParkingTransactionTest().fixture()
        original=copy.deepcopy(state)
        bad=copy.deepcopy(receipt)
        bad['exclusions'][0]['registry_entry']['evidence_sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'registry entry mismatch'):
            mark_applied(state,bad,'b'*40)
        self.assertEqual(state,original)
        with patch.object(journal,'journal_release',return_value=state), \
                patch.object(journal,'validate_transition_evidence',side_effect=ValueError('independent proof failed')):
            with self.assertRaisesRegex(ValueError,'independent proof failed'):
                mark_applied(state,receipt,'b'*40)


class JournalRemoteTests(unittest.TestCase):
    def test_guard_keeps_lightweight_independent_check(self):
        with patch.object(journal, 'journal_release') as native:
            journal.require_idle(lambda _: None)
            with self.assertRaisesRegex(ValueError, 'unfinished promotion'):
                journal.require_idle(lambda _: 'bad-pointer')
            native.assert_not_called()

    def test_native_apply_retains_independent_pre_and_post_observations(self):
        r, _, _ = fixture()
        commit = 'e'*40
        tx = journal.identity(r)
        for phases, refs, message, pushes in (
                (['REF_CONFLICT'], [], 'no longer match', 0),
                (['PREPARED'], ['f'*40], 'active journal changed', 0),
                (['PREPARED','REF_CONFLICT'], [commit], 'not confirmed', 1),
                (['PREPARED','BOTH_COMMITTED_UNVERIFIED'], [commit,'f'*40], 'not confirmed', 1),
                (['PREPARED','BOTH_COMMITTED_UNVERIFIED'], [commit,commit], None, 1)):
            with self.subTest(phases=phases, refs=refs), \
                    patch.object(journal, 'observe', side_effect=phases), \
                    patch.object(journal, 'remote_sha', side_effect=refs), \
                    patch.object(journal, 'journal_remote') as native:
                if message:
                    with self.assertRaisesRegex(ValueError, message):
                        journal.commit_prepared(commit, r)
                else:
                    self.assertEqual(journal.commit_prepared(commit, r), (r['target_main'],r['target_state']))
                self.assertEqual(native.call_args_list, [call('remote-apply',record=r,tx=tx,commit=commit)]*pushes)

    def test_journal_fetch_requires_stable_ref_and_local_readback(self):
        r, _, _ = fixture()
        tx, commit = journal.identity(r), 'e'*40
        ref = journal.PREFIX+tx
        for refs, message, fetches in (([None], 'journal missing', 0),
                                        ([commit,'f'*40], 'ref moved', 1),
                                        ([commit,commit], None, 1)):
            with self.subTest(refs=refs), patch.object(journal,'remote_sha',side_effect=refs), \
                    patch.object(journal,'journal_remote') as native, \
                    patch.object(journal,'read_record',return_value=r) as read:
                if message:
                    with self.assertRaisesRegex(ValueError,message):
                        journal.fetch_record(tx)
                    read.assert_not_called()
                else:
                    self.assertEqual(journal.fetch_record(tx),(commit,r))
                    read.assert_called_once_with(commit,tx)
                self.assertEqual(native.call_args_list,[call('remote-fetch',ref=ref)]*fetches)

    def test_transport_failure_does_not_retry_or_change_exception_contract(self):
        for message, cls in (('ERROR: git push failed (1)',RuntimeError),
                             ('ERROR: git fetch failed',RuntimeError),
                             ('ERROR: invalid remote ref',ValueError)):
            with patch.object(journal,'journal_release',side_effect=ValueError(message)) as native:
                with self.assertRaises(cls):
                    journal.journal_remote('remote-fetch',ref=journal.RELEASE)
                native.assert_called_once_with('remote-fetch',timeout=90,ref=journal.RELEASE)

    def test_real_native_cli_with_fake_git_and_error_codes(self):
        # A fake executable, never a local repository or network connection.
        with tempfile.TemporaryDirectory() as d:
            script = Path(d)/'git'
            with patch.dict(os.environ,{'PATH':d+os.pathsep+os.environ['PATH']}):
                for code in (0,2,128):
                    script.write_text('#!/bin/sh\nexit '+str(code)+'\n')
                    script.chmod(0o700)
                    if code==2:
                        self.assertIsNone(journal.remote_sha(journal.ACTIVE))
                    else:
                        with self.assertRaises(ValueError if code==0 else RuntimeError):
                            journal.remote_sha(journal.ACTIVE)
