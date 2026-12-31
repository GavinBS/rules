#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Check local supplement routing decisions, metadata and file boundaries."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from local_supplement import GROUPS, load_local_supplement


class LocalSupplementTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='local-supplement-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / 'local.json'
        self.entry = {'name': 'Example AI', 'group': 'proxy',
                      'rules': ['DOMAIN-SUFFIX,example.ai', 'DOMAIN,api.example.net'],
                      'reason': 'Reviewed dedicated service domains.',
                      'references': ['https://example.ai/docs?lang=en#api'],
                      'reviewed_on': '2026-11-27'}

    def load(self, entries=None):
        data = {'schema_version': 1, 'entries': [self.entry] if entries is None else entries}
        self.path.write_text(json.dumps(data))
        return load_local_supplement(self.path)

    def test_valid_rules_annotations_and_audit(self):
        result = self.load()
        self.assertEqual(result['raw']['proxy'], set(self.entry['rules']))
        self.assertEqual(result['sources']['proxy'], {'Local supplement / Example AI': sorted(self.entry['rules'])})
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertEqual(result['summary'], {
            'file': 'local.json', 'sha256': digest, 'entry_count': 1, 'rule_count': 2,
            'by_group': {group: 2 if group == 'proxy' else 0 for group in GROUPS}})
        record = result['audit'][0]
        self.assertEqual(record['repository'], 'local-supplement')
        self.assertEqual(record['source'], 'local.json')
        self.assertEqual(record['input_rule_count'], 2)
        self.assertIs(record['source_comment'], True)
        self.assertEqual(record['sha256'], digest)
        self.assertNotIn(str(self.root), json.dumps(record))

    def test_empty_supplement_is_valid(self):
        result = self.load([])
        self.assertEqual(result['audit'], [])
        self.assertEqual(result['summary']['rule_count'], 0)
        self.assertTrue(all(not rules for rules in result['raw'].values()))

    def test_locally_maintained_rules_need_no_external_references(self):
        self.entry['references'] = []
        result = self.load()
        self.assertEqual(result['raw']['proxy'], set(self.entry['rules']))
        self.assertEqual(result['audit'][0]['references'], [])

    def test_priority_entries_keep_labels_and_validate_source_comment_type(self):
        self.assertEqual(GROUPS[:3], ('priority-ai', 'priority-proxy', 'priority-china'))
        self.entry.update(name='Primary', group='priority-proxy', source_comment=False)
        result = self.load()
        self.assertEqual(result['raw']['priority-proxy'], set(self.entry['rules']))
        self.assertEqual(result['sources']['priority-proxy'],
                         {'Local supplement / Primary': sorted(self.entry['rules'])})
        self.assertIs(result['audit'][0]['source_comment'], False)
        self.entry['source_comment'] = True
        self.assertIs(self.load()['audit'][0]['source_comment'], True)
        for value in (None, 0, 1, 'false', [], {}):
            with self.subTest(value=value):
                self.entry['source_comment'] = value
                with self.assertRaisesRegex(ValueError, 'source_comment must be a boolean'):
                    self.load()

    def test_domain_rules_reject_other_types_options_and_invalid_hosts(self):
        invalid = ['DOMAIN,Example.com', 'DOMAIN-SUFFIX,*.example.com', 'DOMAIN,localhost',
                   'DOMAIN,192.0.2.1', 'DOMAIN-SUFFIX,example.com.', 'DOMAIN,-bad.example',
                   'DOMAIN,bad_.example', 'DOMAIN,\u4e2d\u6587.example', 'DOMAIN,a..example',
                   'DOMAIN,' + 'a' * 64 + '.example', 'DOMAIN,example.com,no-resolve',
                   'IP-CIDR,192.0.2.0/24,no-resolve', 'DOMAIN-KEYWORD,example']
        for rule in invalid:
            with self.subTest(rule=rule):
                self.entry['rules'] = [rule]
                with self.assertRaisesRegex(ValueError, 'invalid domain rule'):
                    self.load()

    def test_incomplete_or_invalid_metadata_is_rejected(self):
        original = deepcopy(self.entry)
        changes = [('name', ''), ('name', ' bad '), ('reason', 'line\nbreak'),
                   ('group', 'auto'), ('references', None), ('references', {}),
                   ('references', 'https://example.ai'),
                   ('reviewed_on', '2026-02-30'), ('reviewed_on', '20261127'), ('rules', [])]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.entry = deepcopy(original)
                self.entry[key] = value
                with self.assertRaises(ValueError):
                    self.load()
        for key in original:
            with self.subTest(missing=key):
                self.entry = deepcopy(original)
                del self.entry[key]
                with self.assertRaisesRegex(ValueError, 'invalid entry fields'):
                    self.load()

    def test_references_require_https_no_credentials_or_ambiguous_urls(self):
        for url in ['http://example.ai', 'https://user:password@example.ai/docs',
                    'https://example.ai:70000', 'https://example.ai:0', 'https://example.ai:',
                    'https://localhost', 'https://127.0.0.1', 'https://example.ai/a b',
                    'https://example.ai\\@other.example']:
            with self.subTest(url=url):
                self.entry['references'] = [url]
                with self.assertRaises(ValueError):
                    self.load()
        self.entry['references'] = ['https://example.ai', 'https://example.ai']
        with self.assertRaisesRegex(ValueError, 'duplicate reference'):
            self.load()

    def test_duplicate_entries_and_rules_are_rejected(self):
        other = deepcopy(self.entry)
        other['name'] = self.entry['name'].lower()
        with self.assertRaisesRegex(ValueError, 'duplicate entry name'):
            self.load([self.entry, other])
        other['name'] = 'Other AI'
        with self.assertRaisesRegex(ValueError, 'duplicate rule'):
            self.load([self.entry, other])
        self.entry['rules'].append(self.entry['rules'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate rule'):
            self.load()

    def test_cross_group_domain_overlap_is_rejected_in_either_order(self):
        other = deepcopy(self.entry)
        other.update(name='Other AI', group='china')
        for rule in ['DOMAIN,example.ai', 'DOMAIN,child.example.ai', 'DOMAIN-SUFFIX,child.example.ai']:
            other['rules'] = [rule]
            for entries in ([self.entry, other], [other, self.entry]):
                with self.subTest(rule=rule, first=entries[0]['group']):
                    with self.assertRaisesRegex(ValueError, 'cross-group conflict'):
                        self.load(entries)
        other['rules'] = ['DOMAIN,unrelated-example.ai']
        self.assertEqual(self.load([self.entry, other])['summary']['rule_count'], 3)

    def test_all_groups_and_same_group_nonidentical_overlap_are_supported(self):
        entries = []
        for group in GROUPS:
            entry = deepcopy(self.entry)
            entry.update(name=group, group=group, rules=[f'DOMAIN-SUFFIX,{group}.example'])
            entries.append(entry)
        entries[0]['rules'].append(f'DOMAIN,child.{GROUPS[0]}.example')
        self.assertEqual(self.load(entries)['summary']['rule_count'], len(GROUPS) + 1)

    def test_duplicate_json_keys_and_unknown_schema_fields_fail(self):
        for text in ['{"schema_version":1,"schema_version":1,"entries":[]}',
                     '{"schema_version":true,"entries":[]}',
                     '{"schema_version":1,"entries":[],"extra":true}']:
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                load_local_supplement(self.path)

    def test_final_symlinks_are_rejected_but_caller_selected_parent_aliases_work(self):
        self.load()
        link = self.root / 'linked.json'
        link.symlink_to(self.path)
        with self.assertRaisesRegex(ValueError, 'cannot safely read'):
            load_local_supplement(link)
        nested = self.root / 'actual' / 'nested'
        nested.mkdir(parents=True)
        nested_file = nested / 'local.json'
        nested_file.write_bytes(self.path.read_bytes())
        directory_link = self.root / 'alias'
        directory_link.symlink_to(nested.parent, target_is_directory=True)
        result = load_local_supplement(directory_link / 'nested/local.json')
        self.assertEqual(result['raw']['proxy'], set(self.entry['rules']))
        self.assertEqual(load_local_supplement(nested / '../nested/local.json')['raw'], result['raw'])
        with self.assertRaisesRegex(ValueError, 'regular file'):
            load_local_supplement(nested)
        fifo = self.root / 'pipe.json'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, 'regular file'):
            load_local_supplement(fifo)

    def test_checked_in_entries_preserve_manual_services_and_domain_only_priorities(self):
        path = Path(__file__).resolve().parents[1] / 'config/local-supplement.json'
        entries = json.loads(path.read_text())['entries']
        result = load_local_supplement(path)
        self.assertTrue({'DOMAIN-SUFFIX,artificialanalysis.ai', 'DOMAIN-SUFFIX,context7.com'}
                        <= result['raw']['ai'])
        priority = result['raw']['priority-proxy']
        self.assertTrue({'DOMAIN-SUFFIX,cloudflare.com', 'DOMAIN-SUFFIX,teampowered.com'} <= priority)
        self.assertIn('DOMAIN-SUFFIX,anthropic.com', result['raw']['priority-ai'])
        self.assertNotIn('DOMAIN,storage.googleapis.com', result['raw']['priority-ai'])
        self.assertIn('DOMAIN-SUFFIX,anthropic.com.cn', result['raw']['foreign-cn'])
        self.assertIn('DOMAIN-SUFFIX,google.com.cn', result['raw']['google-cn'])
        self.assertTrue(all(rule.split(',')[0] in ('DOMAIN', 'DOMAIN-SUFFIX') for rule in priority))
        self.assertEqual(result['summary']['entry_count'], len(entries))
        self.assertEqual(result['summary']['rule_count'], sum(len(entry['rules']) for entry in entries))
        self.assertEqual(result['summary']['by_group']['priority-proxy'], len(priority))
        audits = {record['name']: record for record in result['audit']}
        self.assertIs(audits['Anthropic']['source_comment'], True)
        self.assertIs(audits['Primary']['source_comment'], False)
        self.assertEqual(audits['Anthropic']['references'], [])
        self.assertEqual(audits['Primary']['references'], [])


if __name__ == '__main__':
    unittest.main()
