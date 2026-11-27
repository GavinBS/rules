#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Mutation checks for the independent local-supplement verifier."""
from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location('independent_stash_verifier', Path(__file__).with_name('test_stash_rules.py'))
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class LocalSupplementValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='local-supplement-validation-')
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / 'local-supplement.json'
        self.entries = [{
            'name': 'Example service', 'group': 'proxy',
            'rules': ['DOMAIN-SUFFIX,one.example', 'DOMAIN,api.two.example'],
            'reason': 'Explicit local routing decision.',
            'references': ['https://one.example/about'], 'reviewed_on': '2026-11-27',
        }]
        self.fixture()

    def tearDown(self):
        self.temp.cleanup()

    def fixture(self):
        self.path.write_text(json.dumps({'schema_version': 1, 'entries': self.entries}, indent=2) + '\n')
        checksum = hashlib.sha256(self.path.read_bytes()).hexdigest()
        groups = {group: sum(len(entry['rules']) for entry in self.entries if entry['group'] == group)
                  for group in VERIFY.LOCAL_GROUPS}
        self.report = {'local_supplement': {
            'file': self.path.name, 'sha256': checksum, 'entry_count': len(self.entries),
            'rule_count': sum(groups.values()), 'by_group': groups,
        }, 'annotation_sections': {'proxy-domain': [{
            'sources': ['Local supplement / Example service'], 'merged': False, 'entries': 2,
        }]}}
        self.audit = [dict(entry, rules=sorted(entry['rules']), repository='local-supplement',
                           source=self.path.name, annotation_name='Local supplement / ' + entry['name'],
                           sha256=checksum, input_rule_count=len(entry['rules']),
                           source_comment=entry.get('source_comment', True)) for entry in self.entries]
        self.payloads = {'proxy-domain': ['+.one.example', 'api.two.example']}

    def validate(self, report=None, audit=None, payloads=None):
        report = self.report if report is None else report
        audit = self.audit if audit is None else audit
        raw = {group: set() for group in VERIFY.GROUPS}
        with redirect_stdout(io.StringIO()):
            entries = VERIFY.verify_local_supplement(self.path, report, audit, raw)
        VERIFY.verify_local_supplement_output(entries, self.payloads if payloads is None else payloads, report)
        return raw

    def test_valid_manifest_rebuilds_rules_and_distinguishes_entry_and_rule_counts(self):
        raw = self.validate()
        self.assertEqual(raw['proxy'], set(self.entries[0]['rules']))
        self.assertTrue(all(not rules for group, rules in raw.items() if group != 'proxy'))
        self.assertEqual(self.report['local_supplement']['entry_count'], 1)
        self.assertEqual(self.report['local_supplement']['rule_count'], 2)

    def test_missing_suffix_and_exact_only_substitution_fail(self):
        for values in (['api.two.example'], ['one.example', 'api.two.example']):
            with self.subTest(values=values), self.assertRaisesRegex(AssertionError, 'rule missing'):
                self.validate(payloads={'proxy-domain': values})

    def test_local_rules_without_external_references_are_verified(self):
        self.entries[0]['references'] = []
        self.fixture()
        self.assertEqual(self.validate()['proxy'], set(self.entries[0]['rules']))
        mutated = deepcopy(self.audit)
        mutated[0]['references'] = ['https://one.example/about']
        with self.assertRaisesRegex(AssertionError, 'audit differs'):
            self.validate(audit=mutated)

    def test_report_hash_count_and_group_mutations_fail(self):
        for field, value in (('sha256', '0' * 64), ('rule_count', 1),
                             ('by_group', dict(self.report['local_supplement']['by_group'], proxy=0))):
            mutated = deepcopy(self.report)
            mutated['local_supplement'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, 'report differs'):
                self.validate(report=mutated)

    def test_source_attribution_mutations_fail_without_changing_raw(self):
        for field, value in (('source', 'different.json'), ('sha256', '0' * 64),
                             ('rules', ['DOMAIN-SUFFIX,other.example']),
                             ('reason', 'Altered provenance.'), ('annotation_name', 'Other source')):
            mutated = deepcopy(self.audit)
            mutated[0][field] = value
            raw = {group: set() for group in VERIFY.GROUPS}
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, 'audit differs'):
                VERIFY.verify_local_supplement(self.path, self.report, mutated, raw)
            self.assertTrue(all(not rules for rules in raw.values()))

    def test_annotation_source_and_count_mutations_fail(self):
        for section in ({'sources': ['Unrelated source'], 'merged': False, 'entries': 2},
                        {'sources': ['Local supplement / Example service'], 'merged': False, 'entries': 1}):
            mutated = deepcopy(self.report)
            mutated['annotation_sections']['proxy-domain'] = [section]
            with self.subTest(section=section), self.assertRaisesRegex(AssertionError, 'annotation|Annotation'):
                self.validate(report=mutated)

    def test_parent_compaction_can_remove_local_source_heading(self):
        self.entries[0]['rules'] = ['DOMAIN-SUFFIX,child.one.example']
        self.fixture()
        self.payloads = {'proxy-domain': ['+.one.example']}
        self.report['annotation_sections']['proxy-domain'] = [
            {'sources': ['Existing upstream parent'], 'merged': False, 'entries': 1}]
        self.validate()

    def test_empty_custom_manifest_does_not_require_default_domains(self):
        self.entries = []
        self.fixture()
        self.payloads = {'proxy-domain': ['+.existing.example']}
        self.report['annotation_sections']['proxy-domain'] = [
            {'sources': ['Existing upstream'], 'merged': False, 'entries': 1}]
        raw = self.validate()
        self.assertTrue(all(not rules for rules in raw.values()))

    def test_cross_group_domain_overlap_is_rejected(self):
        self.entries.append(dict(self.entries[0], name='Other service', group='direct',
                                 rules=['DOMAIN,api.one.example']))
        self.fixture()
        with self.assertRaisesRegex(AssertionError, 'Conflicting local supplement groups'):
            self.validate()

    def test_personal_proxy_group_and_hidden_source_comment_keep_audit(self):
        self.entries[0].update(group='proxy-priority', source_comment=False)
        self.fixture()
        self.payloads = {'proxy-priority-domain': ['+.one.example', 'api.two.example']}
        self.report['annotation_sections']['proxy-priority-domain'] = self.report['annotation_sections'].pop('proxy-domain')
        raw = self.validate()
        self.assertEqual(raw['proxy-priority'], set(self.entries[0]['rules']))
        self.assertEqual(raw['proxy'], set())
        self.assertIs(self.audit[0]['source_comment'], False)
        mutated = deepcopy(self.audit)
        mutated[0]['source_comment'] = True
        with self.assertRaisesRegex(AssertionError, 'audit differs'):
            self.validate(audit=mutated)

    def test_source_comment_accepts_only_boolean_values(self):
        for value in ('false', 0, None):
            self.entries[0]['source_comment'] = value
            self.fixture()
            with self.subTest(value=value), self.assertRaisesRegex(AssertionError, 'source_comment'):
                self.validate()

    def test_non_domain_uppercase_and_invalid_reference_are_rejected(self):
        for rule in ('IP-CIDR,192.0.2.0/24,no-resolve', 'DOMAIN-SUFFIX,One.example',
                     'DOMAIN-SUFFIX,192.0.2.1', 'DOMAIN-SUFFIX,*.one.example'):
            self.entries[0]['rules'] = [rule]
            self.fixture()
            with self.subTest(rule=rule), self.assertRaisesRegex(AssertionError, 'domain rule'):
                self.validate()
        self.entries[0]['rules'] = ['DOMAIN-SUFFIX,one.example']
        self.entries[0]['references'] = ['https://user:password@one.example/']
        self.fixture()
        with self.assertRaisesRegex(AssertionError, 'reference URL'):
            self.validate()

    def test_duplicate_json_keys_and_final_symlink_rejected_parent_alias_allowed(self):
        original = self.path.read_bytes()
        self.path.write_text('{"schema_version":1,"entries":[],"entries":[]}')
        with self.assertRaisesRegex(AssertionError, 'Duplicate local supplement JSON key'):
            VERIFY.read_local_supplement(self.path)
        self.path.write_bytes(original)
        alias = self.root / 'alias.json'
        alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            VERIFY.read_local_supplement(alias)
        directory_alias = self.root / 'linked-directory'
        directory_alias.symlink_to(self.root, target_is_directory=True)
        entries, checksum = VERIFY.read_local_supplement(directory_alias / self.path.name)
        self.assertEqual(entries, self.entries)
        self.assertEqual(checksum, hashlib.sha256(original).hexdigest())


if __name__ == '__main__':
    unittest.main(verbosity=2)
