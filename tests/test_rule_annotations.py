#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Source attribution must preserve compacted coverage and classical order."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from build_stash_rules import split_rules
from rule_annotations import annotate_bucket, render_sections


def flatten(sections):
    return [value for section in sections for value in section['values']]


class AnnotationTests(unittest.TestCase):
    def annotate(self, sources):
        buckets, _ = split_rules(rule for rules in sources.values() for rule in rules)
        original = deepcopy((buckets, sources))
        sections = annotate_bucket(buckets, sources)
        self.assertEqual((buckets, sources), original, 'Annotation must not modify its inputs')
        self.assertEqual(set(sections), set(buckets))
        for behavior, values in buckets.items():
            self.assertEqual(Counter(flatten(sections[behavior])), Counter(values), behavior)
        self.assertEqual(flatten(sections['classical']), buckets['classical'])
        return buckets, sections

    def owner(self, sections, behavior, value):
        owners = [section for section in sections[behavior] if value in section['values']]
        self.assertEqual(len(owners), 1, value)
        return owners[0]['sources'], owners[0]['merged']

    def test_specific_sources_precede_aggregates_and_duplicates_remain_single(self):
        sources = {
            'Global': ['DOMAIN-SUFFIX,youtube.com', 'DOMAIN-SUFFIX,aggregate.example',
                       'DOMAIN-KEYWORD,youtube'],
            'YouTube': ['DOMAIN-SUFFIX,youtube.com', 'DOMAIN-SUFFIX,youtube.com',
                        'DOMAIN,yt.example', 'DOMAIN-KEYWORD,youtube'],
            'Google': ['DOMAIN-SUFFIX,youtube.com'],
        }
        buckets, sections = self.annotate(sources)
        self.assertEqual(self.owner(sections, 'domain', '+.youtube.com'),
                         (['Google', 'YouTube'], False))
        self.assertEqual(self.owner(sections, 'domain', '+.aggregate.example'),
                         (['Global'], False))
        self.assertEqual(self.owner(sections, 'classical', 'DOMAIN-KEYWORD,youtube'),
                         (['YouTube'], False))
        self.assertEqual(buckets['domain'].count('+.youtube.com'), 1)

    def test_parent_domain_keeps_exact_origin_after_cross_source_compaction(self):
        buckets, sections = self.annotate({
            'Global': ['DOMAIN-SUFFIX,parent.example'],
            'SmallService': ['DOMAIN-SUFFIX,child.parent.example',
                             'DOMAIN,exact.parent.example'],
            'ParentService': ['DOMAIN-SUFFIX,service.example'],
            'OtherLeaf': ['DOMAIN-SUFFIX,child.service.example'],
        })
        self.assertEqual(buckets['domain'], ['+.parent.example', '+.service.example'])
        self.assertEqual(self.owner(sections, 'domain', '+.parent.example'),
                         (['Global'], False))
        self.assertEqual(self.owner(sections, 'domain', '+.service.example'),
                         (['ParentService'], False))

    def test_adjacent_ipv4_and_ipv6_across_sources_stay_merged(self):
        buckets, sections = self.annotate({
            'AlphaService': ['IP-CIDR,192.0.2.0/25,no-resolve',
                             'IP-CIDR6,2001:db8::/65,no-resolve'],
            'BetaService': ['IP-CIDR,192.0.2.128/25,no-resolve',
                            'IP-CIDR6,2001:db8:0:0:8000::/65,no-resolve'],
        })
        self.assertEqual(buckets['ipcidr'], ['192.0.2.0/24', '2001:db8::/64'])
        for network in buckets['ipcidr']:
            self.assertEqual(self.owner(sections, 'ipcidr', network),
                             (['AlphaService', 'BetaService'], True))

    def test_ip_owner_requires_full_coverage_including_its_own_collapsed_ranges(self):
        _, sections = self.annotate({
            'Global': ['IP-CIDR,198.51.100.0/24,no-resolve'],
            'SmallService': ['IP-CIDR,198.51.100.0/25,no-resolve'],
            'Proxy': ['IP-CIDR,203.0.113.0/24,no-resolve'],
            'WholeService': ['IP-CIDR,203.0.113.0/24,no-resolve'],
            'SplitService': ['IP-CIDR,203.0.113.0/25,no-resolve',
                             'IP-CIDR,203.0.113.128/25,no-resolve'],
        })
        self.assertEqual(self.owner(sections, 'ipcidr', '198.51.100.0/24'),
                         (['Global'], False))
        self.assertEqual(self.owner(sections, 'ipcidr', '203.0.113.0/24'),
                         (['SplitService', 'WholeService'], False))

    def test_classical_uses_consecutive_source_runs_without_reordering(self):
        rules = ['DOMAIN-KEYWORD,alpha', 'DOMAIN-KEYWORD,alpine',
                 'DOMAIN-KEYWORD,beta', 'DOMAIN-KEYWORD,gamma']
        buckets, sections = self.annotate({
            'Global': rules,
            'AlphaService': [rules[0], rules[1], rules[3]],
            'BetaService': [rules[2]],
        })
        self.assertEqual(buckets['classical'], rules)
        self.assertEqual([section['sources'] for section in sections['classical']],
                         [['AlphaService'], ['BetaService'], ['AlphaService']])
        self.assertEqual([section['values'] for section in sections['classical']],
                         [rules[:2], rules[2:3], rules[3:]])

    def test_stable_sections_render_as_yaml_with_unchanged_string_payloads(self):
        sources = {
            '\u4e2d\u6587\u670d\u52a1': ['DOMAIN,true', 'DOMAIN,123', 'PROCESS-NAME,Example: App #1'],
            "Bob's Service": ['DOMAIN-SUFFIX,example.test',
                               'IP-CIDR,192.0.2.0/24,no-resolve',
                               'IP-CIDR6,2001:db8::/64,no-resolve'],
            'Global': ['DOMAIN,true', 'DOMAIN-SUFFIX,example.test'],
        }
        buckets, sections = self.annotate(sources)
        reversed_sources = {name: list(reversed(rules))
                            for name, rules in reversed(list(sources.items()))}
        _, reversed_sections = self.annotate(reversed_sources)
        self.assertEqual(sections, reversed_sections)
        for behavior, grouped in sections.items():
            with self.subTest(behavior=behavior):
                rendered = render_sections(grouped)
                self.assertEqual(rendered, render_sections(reversed_sections[behavior]))
                self.assertTrue(any(line.startswith('  # ') for line in rendered.splitlines()))
                self.assertTrue(all(not line or line.startswith(('  # ', '  - '))
                                    for line in rendered.splitlines()))
                result = subprocess.run(
                    ['ruby', '-ryaml', '-rjson', '-e',
                     'puts JSON.generate(YAML.safe_load(STDIN.read))'],
                    input='payload:\n' + rendered, text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(result.stdout)['payload']
                self.assertTrue(all(isinstance(value, str) for value in payload))
                self.assertEqual(Counter(payload), Counter(buckets[behavior]))
                if behavior == 'classical':
                    self.assertEqual(payload, buckets[behavior])


if __name__ == '__main__':
    unittest.main()
