#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Check service extraction, shared infrastructure and coverage boundaries."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from service_routing import apply_apple_routing, apply_google_routing, apply_microsoft_routing


def union(sources):
    return {rule for rules in sources.values() for rule in rules}


class ServiceRoutingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='apple-routing-test-')
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'apple-routing.json'

    def policy(self, rules):
        self.path.write_text(json.dumps({'schema_version': 1, 'shared_rules': [
            {'rule': rule, 'reason': 'Shared infrastructure; retain the normal route.'}
            for rule in rules]}))
        return self.path

    def apply(self, sources, policy=None):
        raw = {group: union(values) for group, values in sources.items()}
        report = apply_apple_routing(raw, sources, policy)
        for group in raw:
            self.assertEqual(raw[group], union(sources[group]))
        return raw, report

    def test_shared_rules_return_to_each_source_in_proxy_and_counts_are_unique(self):
        sources = {
            'apple': {'Apple': ['DOMAIN-SUFFIX,apple.example', 'DOMAIN-SUFFIX,public.example'],
                      'AppleDev': ['DOMAIN,dev.apple.example', 'DOMAIN-SUFFIX,public.example']},
            'proxy': {'Global': ['DOMAIN-SUFFIX,apple.example', 'DOMAIN,api.apple.example',
                                 'DOMAIN-SUFFIX,public.example'],
                      'Duplicate': ['DOMAIN-SUFFIX,apple.example'],
                      'Apple': ['DOMAIN,unrelated.example']},
            'china': {},
        }
        raw, report = self.apply(sources, self.policy(['DOMAIN-SUFFIX,public.example']))
        self.assertNotIn('DOMAIN-SUFFIX,public.example', raw['apple'])
        self.assertEqual(sources['proxy']['Apple'],
                         ['DOMAIN,unrelated.example', 'DOMAIN-SUFFIX,public.example'])
        self.assertEqual(sources['proxy']['AppleDev'], ['DOMAIN-SUFFIX,public.example'])
        self.assertNotIn('Duplicate', sources['proxy'])
        self.assertEqual(report['removed_from_normal'], {'proxy': 2, 'china': 0})
        self.assertEqual(report['shared_rules'], ['DOMAIN-SUFFIX,public.example'])
        self.assertEqual(report['policy_file'], self.path.name)
        self.assertEqual(report['policy_sha256'], hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_domain_exact_suffix_and_label_boundaries(self):
        sources = {
            'apple': {'Apple': ['DOMAIN-SUFFIX,apple.example', 'DOMAIN,exact.service.example']},
            'proxy': {'Other': ['DOMAIN,apple.example', 'DOMAIN,child.apple.example',
                                'DOMAIN-SUFFIX,child.apple.example', 'DOMAIN-SUFFIX,example',
                                'DOMAIN,notapple.example', 'DOMAIN-SUFFIX,exact.service.example',
                                'DOMAIN,child.exact.service.example']},
            'china': {'Other': ['DOMAIN,exact.service.example', 'DOMAIN-SUFFIX,service.example']},
        }
        raw, report = self.apply(sources)
        self.assertEqual(raw['proxy'], {'DOMAIN-SUFFIX,example', 'DOMAIN,notapple.example',
                                       'DOMAIN-SUFFIX,exact.service.example',
                                       'DOMAIN,child.exact.service.example'})
        self.assertEqual(raw['china'], {'DOMAIN-SUFFIX,service.example'})
        self.assertEqual(report['removed_from_normal'], {'proxy': 3, 'china': 1})

    def test_cidr_union_full_containment_and_no_resolve_are_preserved(self):
        sources = {
            'apple': {'Apple': ['IP-CIDR,192.0.2.0/25,no-resolve',
                               'IP-CIDR,192.0.2.128/25,no-resolve',
                               'IP-CIDR6,2001:db8::/48,no-resolve']},
            'proxy': {'Other': ['IP-CIDR,192.0.2.0/24,no-resolve',
                                'IP-CIDR,192.0.2.0/26,no-resolve',
                                'IP-CIDR,192.0.2.0/23,no-resolve',
                                'IP-CIDR,192.0.2.0/24',
                                'IP-CIDR6,2001:db8:0:8000::/49,no-resolve',
                                'IP-CIDR6,2001:db8::/47,no-resolve']},
            'china': {},
        }
        raw, report = self.apply(sources)
        self.assertEqual(raw['proxy'], {'IP-CIDR,192.0.2.0/23,no-resolve',
                                       'IP-CIDR,192.0.2.0/24',
                                       'IP-CIDR6,2001:db8::/47,no-resolve'})
        self.assertEqual(report['removed_from_normal']['proxy'], 3)

    def test_classical_requires_identical_rule_and_priority_buckets_are_untouched(self):
        apple = ['DOMAIN-SUFFIX,apple.example', 'DOMAIN-KEYWORD,apple-cdn', 'PROCESS-NAME,TV']
        sources = {'apple': {'Apple': apple},
                   'proxy': {'Other': ['PROCESS-NAME,TV', 'PROCESS-NAME,tv',
                                       'DOMAIN-KEYWORD,apple', 'DOMAIN,apple-cdn.example']},
                   'china': {'Other': ['DOMAIN-KEYWORD,apple-cdn']}}
        protected = ('priority-proxy', 'allow', 'reject', 'china-priority')
        for group in protected:
            sources[group] = {'Protected': list(apple)}
        original = {group: deepcopy(sources[group]) for group in protected}
        raw, report = self.apply(sources)
        self.assertEqual(raw['proxy'], {'PROCESS-NAME,tv', 'DOMAIN-KEYWORD,apple',
                                       'DOMAIN,apple-cdn.example'})
        self.assertEqual(raw['china'], set())
        self.assertEqual(report['removed_from_normal'], {'proxy': 1, 'china': 1})
        for group in protected:
            self.assertEqual(sources[group], original[group])

    def test_stale_or_still_covered_shared_rules_fail_without_mutation(self):
        cases = [(['DOMAIN-SUFFIX,apple.example'], 'DOMAIN-SUFFIX,missing.example'),
                 ([], 'DOMAIN-SUFFIX,missing.example'),
                 (['DOMAIN-SUFFIX,apple.example', 'DOMAIN,api.apple.example'],
                  'DOMAIN,api.apple.example')]
        for apple, shared in cases:
            with self.subTest(shared=shared, apple=apple):
                sources = {'apple': {'Apple': apple}, 'proxy': {}, 'china': {}}
                raw = {group: union(values) for group, values in sources.items()}
                before = deepcopy((raw, sources))
                with self.assertRaises(ValueError):
                    apply_apple_routing(raw, sources, self.policy([shared]))
                self.assertEqual((raw, sources), before)

    def test_empty_inputs_and_no_policy_are_valid(self):
        raw, report = self.apply({})
        self.assertTrue(all(not values for values in raw.values()))
        self.assertEqual(report, {'shared_rules': [], 'removed_from_normal': {'proxy': 0, 'china': 0},
                                  'policy_file': None, 'policy_sha256': None})

    def test_policy_metadata_and_duplicate_keys_are_checked(self):
        invalid = [
            {'schema_version': True, 'shared_rules': []},
            {'schema_version': 1, 'shared_rules': [{'rule': 'DOMAIN,shared.example', 'reason': ''}]},
            {'schema_version': 1, 'shared_rules': [
                {'rule': 'DOMAIN,shared.example', 'reason': 'Shared.'},
                {'rule': 'DOMAIN,shared.example', 'reason': 'Duplicate.'}]},
        ]
        for value in invalid:
            with self.subTest(value=value):
                self.path.write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    self.apply({}, self.path)
        self.path.write_text('{"schema_version":1,"schema_version":1,"shared_rules":[]}')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            self.apply({}, self.path)

    def test_shared_policy_accepts_only_normalized_domain_rules(self):
        for rule in ('IP-CIDR,192.0.2.0/24,no-resolve', 'DOMAIN-KEYWORD,shared',
                     'DOMAIN,Shared.example', 'DOMAIN,shared',
                     'DOMAIN,*.shared.example', 'DOMAIN,shared.example,no-resolve',
                     'DOMAIN,shared .example', 'DOMAIN,shared.example '):
            with self.subTest(rule=rule):
                sources = {'apple': {'Apple': [rule]}, 'proxy': {}, 'china': {}}
                with self.assertRaisesRegex(ValueError, 'invalid'):
                    self.apply(sources, self.policy([rule]))

    def test_shared_policy_rejects_embedded_control_characters(self):
        rule = 'DOMAIN,shared.example'
        sources = {'apple': {'Apple': [rule]}, 'proxy': {}, 'china': {}}
        for char in ('\x1f', '\x7f', '\x80', '\x9f'):
            for field in ('reason', 'rule'):
                with self.subTest(char=repr(char), field=field):
                    entry = {'rule': rule, 'reason': 'Shared infrastructure.'}
                    entry[field] = entry[field][:8] + char + entry[field][8:]
                    self.path.write_text(json.dumps({'schema_version': 1, 'shared_rules': [entry]}))
                    with self.assertRaisesRegex(ValueError, f'invalid {field}$'):
                        self.apply(sources, self.path)

    def test_checked_in_classification_uses_apple_category_not_name_prefix(self):
        root = Path(__file__).resolve().parents[1]
        classification = json.loads((root / 'config/source-classification.json').read_text())
        entries = classification['entries']
        apple_names = {name for name, entry in entries.items() if entry['group'] == 'apple'}
        self.assertEqual(apple_names, {name for name, entry in entries.items()
                                      if '🍎Apple' in entry.get('categories', [])})
        self.assertTrue({'Apple', 'Beats', 'FindMy', 'SystemOTA', 'iCloud'} <= apple_names)
        self.assertNotIn('AppleDaily', apple_names)

    def test_microsoft_shared_external_rules_keep_apple_and_options_unchanged(self):
        shared = ['DOMAIN-SUFFIX,external.example', 'DOMAIN-KEYWORD,external-api',
                  'IP-CIDR,198.51.100.2/32,no-resolve', 'IP-ASN,64500,no-resolve']
        sources = {
            'apple': {'Apple': ['DOMAIN-SUFFIX,apple.example']},
            'microsoft': {'Microsoft': ['DOMAIN-SUFFIX,microsoft.example', *shared]},
            'proxy': {'Global': ['DOMAIN,api.microsoft.example', 'DOMAIN-SUFFIX,external.example']},
            'china': {'Local': ['DOMAIN,download.microsoft.example']},
            'reject': {'Ads': ['DOMAIN,ads.microsoft.example']},
        }
        raw = {group: union(values) for group, values in sources.items()}
        protected = {group: deepcopy(sources[group]) for group in ('apple', 'reject')}
        report = apply_microsoft_routing(raw, sources, self.policy(shared))
        self.assertEqual(raw['microsoft'], {'DOMAIN-SUFFIX,microsoft.example'})
        self.assertTrue(set(shared) <= raw['proxy'])
        self.assertEqual(report['removed_from_normal'], {'proxy': 1, 'china': 1})
        for group, original in protected.items():
            self.assertEqual(sources[group], original)
        self.assertEqual(raw['china'], set())

    def test_microsoft_shared_network_format_and_stale_policy_fail_without_changes(self):
        invalid = ['IP-CIDR,198.51.100.2/32', 'IP-CIDR6,198.51.100.2/32,no-resolve',
                   'IP-CIDR,198.51.100.2/24,no-resolve', 'IP-ASN,0,no-resolve',
                   'IP-ASN,4294967296,no-resolve', 'PROCESS-NAME,Unrelated',
                   'DOMAIN-KEYWORD,bad keyword']
        for rule in invalid:
            sources = {'microsoft': {'Microsoft': [rule]}, 'proxy': {}, 'china': {}}
            raw = {group: union(values) for group, values in sources.items()}
            before = deepcopy((raw, sources))
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                apply_microsoft_routing(raw, sources, self.policy([rule]))
            self.assertEqual((raw, sources), before)
        with self.assertRaisesRegex(ValueError, 'stale'):
            apply_microsoft_routing({}, {}, self.policy(['DOMAIN,missing.example']))

    def test_google_service_keeps_shared_hosts_and_removes_covered_normal_rules(self):
        shared = ['DOMAIN-SUFFIX,web.app', 'DOMAIN-KEYWORD,blogspot']
        dedicated = ['DOMAIN-SUFFIX,googleapis.com', 'PROCESS-NAME,GoogleDriveFS.exe',
                     'IP-CIDR,192.0.2.0/28,no-resolve']
        sources = {
            'google': {'Google': shared + dedicated},
            'proxy': {'Global': ['DOMAIN,storage.googleapis.com', 'DOMAIN,tenant.web.app',
                                 'IP-CIDR,192.0.2.4/32,no-resolve']},
            'china': {'Mainland': ['DOMAIN,drive.googleapis.com', 'DOMAIN,unrelated.example']},
            'ai': {'Google AI': ['DOMAIN-SUFFIX,generativelanguage.googleapis.com']},
        }
        raw = {group: union(values) for group, values in sources.items()}
        report = apply_google_routing(raw, sources, self.policy(shared))
        self.assertEqual(report['removed_from_normal'], {'proxy': 2, 'china': 1})
        self.assertEqual(raw['google'], set(dedicated))
        self.assertEqual(raw['proxy'], set(shared) | {'DOMAIN,tenant.web.app'})
        self.assertEqual(raw['china'], {'DOMAIN,unrelated.example'})
        self.assertEqual(raw['ai'], {'DOMAIN-SUFFIX,generativelanguage.googleapis.com'})

    def test_checked_in_microsoft_category_does_not_reclassify_apple_or_linkedin(self):
        root = Path(__file__).resolve().parents[1]
        classification = json.loads((root / 'config/source-classification.json').read_text())
        entries = classification['entries']
        names = {name for name, entry in entries.items() if entry['group'] == 'microsoft'}
        self.assertEqual(names - {'Xbox'}, {name for name, entry in entries.items()
                                if '🗄️Microsoft' in entry.get('categories', [])})
        self.assertEqual(names, {'Bing', 'GitHub', 'Microsoft', 'OneDrive', 'Copilot', 'MicrosoftEdge', 'Teams', 'Xbox'})
        self.assertEqual(entries['Apple']['group'], 'apple')
        self.assertEqual(entries['LinkedIn']['group'], 'proxy')
        self.assertEqual(entries['AppleDaily']['group'], 'proxy')
        self.assertEqual(Counter(entry['group'] for entry in entries.values()), classification['counts'])

    def test_invalid_covered_rules_cannot_disappear_during_extraction(self):
        service_rules = ['DOMAIN-SUFFIX,microsoft.example', 'IP-CIDR,198.51.100.0/24,no-resolve',
                         'IP-CIDR6,2001:db8::/32,no-resolve']
        for bad in ('DOMAIN,*.microsoft.example', 'DOMAIN-SUFFIX,*.microsoft.example',
                    'IP-CIDR6,198.51.100.0/24,no-resolve', 'IP-CIDR,2001:db8::/32,no-resolve'):
            for location in ('microsoft', 'proxy'):
                sources = {'microsoft': {'Microsoft': list(service_rules)}, 'proxy': {'Other': []}, 'china': {}}
                name = 'Microsoft' if location == 'microsoft' else 'Other'
                sources[location][name].append(bad)
                raw = {group: union(values) for group, values in sources.items()}
                before = deepcopy((raw, sources))
                with self.subTest(bad=bad, location=location), self.assertRaises(ValueError):
                    apply_microsoft_routing(raw, sources)
                self.assertEqual((raw, sources), before)


if __name__ == '__main__':
    unittest.main()
