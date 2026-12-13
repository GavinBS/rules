#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Check rule-count domain publication and preserved source annotations."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from domain_shards import DEFAULT_MAX_RULES, shard_capacity_warnings, split_annotation_sections, split_domain_file


def generated(sections, name='direct-domain'):
    lines = [f'# {name} | {sum(len(values) for _, values in sections)} rules',
             '# Policy: DIRECT.', 'payload:']
    for index, (comments, values) in enumerate(sections):
        if index:
            lines.append('')
        lines.extend('  # ' + comment for comment in comments)
        lines.append(f'  # {len(values)} rules')
        lines.extend('  - ' + json.dumps(value, ensure_ascii=False) for value in values)
    return ('\n'.join(lines) + '\n').encode('utf-8')


def yaml_payloads(parts):
    reader = "require 'yaml'; require 'json'; puts JSON.generate(JSON.parse(STDIN.read).map { |v| YAML.safe_load(v).fetch('payload') })"
    result = subprocess.run(['ruby', '-e', reader],
                            input=json.dumps([content.decode('utf-8') for _, content in parts]),
                            text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


class DomainShardTests(unittest.TestCase):
    def test_capacity_warning_covers_unsplit_domains_from_eighty_five_percent(self):
        providers = {'allow-domain': 29_749, 'apple-domain': 29_750, 'proxy-domain': 30_562,
                     'direct-classical': 35_000, 'proxy-ipcidr': 50_000}
        warnings = shard_capacity_warnings(providers, {})
        self.assertEqual(len(warnings), 2)
        self.assertIn('apple-domain has 29750/35000 rules (5250 remaining)', warnings[0])
        self.assertIn('proxy-domain has 30562/35000 rules (4438 remaining)', warnings[1])
        self.assertIn('1 over limit', shard_capacity_warnings({'proxy-domain': 35_001}, {})[0])

    def test_capacity_warning_only_checks_final_shard_in_publication_order(self):
        shards = {'direct-domain': ['direct-domain-001', 'direct-domain-002'],
                  'reject-domain': ['reject-domain-999', 'reject-domain-1000']}
        providers = {'direct-domain-001': 20, 'direct-domain-002': 16,
                     'reject-domain-999': 20, 'reject-domain-1000': 17}
        warnings = shard_capacity_warnings(providers, shards, max_rules=20)
        self.assertEqual(len(warnings), 1)
        self.assertIn('reject-domain-1000 has 17/20 rules (3 remaining)', warnings[0])
        providers['reject-domain-1000'] = 20
        self.assertIn('0 remaining', shard_capacity_warnings(providers, shards, max_rules=20)[0])
        providers['reject-domain-1000'] = 1
        self.assertEqual(shard_capacity_warnings(providers, shards, max_rules=20), [])

    def test_small_files_remain_byte_identical_including_comments(self):
        content = generated([(['Example'], ['+.example.com'])])
        self.assertEqual(DEFAULT_MAX_RULES, 35_000)
        self.assertEqual(split_domain_file('direct-domain', content, 1), [('direct-domain', content)])
        self.assertEqual(split_domain_file('direct-domain', content), [('direct-domain', content)])

    def test_split_preserves_order_coverage_and_source_comments(self):
        sections = [(['First'], [f'+.first-{i}.example' for i in range(41)]),
                    (['Second / Third (shared sources)', 'Present in each listed source.'],
                     [f'exact-{i}.example' for i in range(23)]),
                    (['Last'], ['+.last.example'])]
        content = generated(sections)
        parts = split_domain_file('direct-domain', content, 17)
        self.assertEqual(len(parts), 4)
        self.assertEqual([name for name, _ in parts], [f'direct-domain-{i:03d}' for i in range(1, len(parts) + 1)])
        payloads = yaml_payloads(parts)
        self.assertEqual(list(map(len, payloads)), [17, 17, 17, 14])
        self.assertEqual([value for payload in payloads for value in payload],
                         [value for _, values in sections for value in values])
        for (name, rendered), payload in zip(parts, payloads):
            self.assertLessEqual(len(payload), 17)
            self.assertEqual(rendered.splitlines()[0].decode(), f'# {name} | {len(payload)} rules')
            text = rendered.decode()
            if any('first-' in value for value in payload):
                self.assertIn('  # First\n', text)
            if any('exact-' in value for value in payload):
                self.assertIn('  # Second / Third (shared sources)\n  # Present in each listed source.\n', text)
            if '+.last.example' in payload:
                self.assertIn('  # Last\n', text)
            declared = list(map(int, re.findall(r'^  # (\d+) rules$', text, re.M)))
            self.assertEqual(sum(declared), len(payload))
        self.assertEqual(parts, split_domain_file('direct-domain', content, 17))

    def test_unicode_comments_preserved_and_exact_multiples_have_no_empty_part(self):
        content = generated([(['Caf\u00e9 source'], [f'+.service-{i}.example' for i in range(90)])])
        parts = split_domain_file('direct-domain', content, 30)
        self.assertEqual(len(parts), 3)
        self.assertTrue(all(b'Caf\xc3\xa9 source' in data for _, data in parts))
        self.assertEqual(list(map(len, yaml_payloads(parts))), [30, 30, 30])

    def test_default_limit_splits_at_thirty_five_thousand_rules(self):
        values = [f'+.service-{i}.example' for i in range(35_001)]
        content = generated([(['Source'], values)])
        parts = split_domain_file('direct-domain', content)
        payloads = yaml_payloads(parts)
        self.assertEqual(list(map(len, payloads)), [35_000, 1])
        self.assertEqual(payloads[0] + payloads[1], values)

    def test_part_numbers_can_grow_beyond_three_digits(self):
        values = [f'+.n{i:04d}.example' for i in range(1002)]
        content = generated([(['Source'], values)])
        parts = split_domain_file('direct-domain', content, 1)
        self.assertEqual(len(parts), 1002)
        self.assertEqual(parts[999][0], 'direct-domain-1000')
        self.assertEqual([payload[0] for payload in yaml_payloads(parts)], values)

    def test_invalid_arguments_fail(self):
        content = generated([(['Source'], ['+.example.com'])])
        for limit in (0, -1, True, 1.5, None):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, 'positive integer'):
                split_domain_file('direct-domain', content, limit)
        for name in ('../direct-domain', 'direct-ipcidr', 'direct-domain-001', '', None):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'provider name'):
                split_domain_file(name, content)
        with self.assertRaisesRegex(ValueError, 'content must be bytes'):
            split_domain_file('direct-domain', content.decode())

    def test_malformed_generated_input_fails_even_below_rule_limit(self):
        content = generated([(['Source'], ['+.example.com'])])
        mutations = [content.replace(b'# direct-domain', b'# reject-domain', 1),
                     content.replace(b'payload:\n', b'other:\n'),
                     content.replace(b'  # 1 rules\n', b'  # 2 rules\n'),
                     content.replace(b'| 1 rules', b'| 2 rules', 1),
                     content.replace(b'  - "+.example.com"', b'  - 42'),
                     content.replace(b'  - "+.example.com"', b'  - ""'),
                     content.replace(b'  - "+.example.com"', b'  - not-quoted'),
                     content.replace(b'  # Source\n', b''),
                     content + b'bad: structure\n', content[:-1], content + b'\xff\n',
                     content.replace(b'\n', b'\r\n'), content + b'\0\n']
        for index, changed in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                split_domain_file('direct-domain', changed, 100)

    def test_annotation_partition_preserves_metadata_and_does_not_mutate(self):
        sections = [{'sources': ['First'], 'merged': False, 'entries': 5},
                    {'sources': ['Second', 'Third'], 'merged': False, 'entries': 4},
                    {'sources': ['Last'], 'merged': True, 'entries': 2}]
        original = deepcopy(sections)
        parts = split_annotation_sections(sections, [3, 4, 4])
        self.assertEqual([[entry['entries'] for entry in part] for part in parts], [[3], [2, 2], [2, 2]])
        self.assertEqual([[entry['sources'] for entry in part] for part in parts],
                         [[['First']], [['First'], ['Second', 'Third']], [['Second', 'Third'], ['Last']]])
        self.assertEqual(sections, original)
        parts[0][0]['sources'].append('Changed')
        self.assertEqual(sections, original)
        self.assertEqual(split_annotation_sections([], []), [])

    def test_annotation_partition_rejects_inconsistent_counts_or_metadata(self):
        section = {'sources': ['Source'], 'merged': False, 'entries': 4}
        for counts in ([3], [5], [0, 4], [-1, 5], [True, 3], [1.0, 3], '4'):
            with self.subTest(counts=counts), self.assertRaises(ValueError):
                split_annotation_sections([section], counts)
        for key, value in [('entries', 0), ('entries', True), ('sources', []),
                           ('sources', 'Source'), ('sources', [None]), ('merged', 1)]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                split_annotation_sections([dict(section, **{key: value})], [4])


if __name__ == '__main__':
    unittest.main(verbosity=2)
