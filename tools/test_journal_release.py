"""Offline release-boundary regression; no repository Git commands or network."""
import copy
import unittest
from pathlib import Path
from unittest.mock import patch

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
