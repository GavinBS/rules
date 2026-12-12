#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Exercise the independent Apple and Microsoft coverage checks."""
from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import test_stash_rules as verifier
else:
    import test_stash_rules as verifier


class ServiceRoutingValidationTests(unittest.TestCase):
    def test_independent_scope_removes_only_complete_coverage_and_preserves_options(self):
        raw = {group: set() for group in verifier.GROUPS}
        raw['apple'] = {
            'DOMAIN-SUFFIX,apple.example', 'DOMAIN,exact-apple.example',
            'IP-CIDR,192.0.2.0/25,no-resolve', 'IP-CIDR,192.0.2.128/25,no-resolve',
            'IP-CIDR6,2001:db8::/33,no-resolve', 'IP-CIDR6,2001:db8:8000::/33,no-resolve',
            'DOMAIN-KEYWORD,apple-keyword', 'PROCESS-NAME,AppleFixture',
        }
        removed = {
            'proxy': {'DOMAIN,api.apple.example', 'DOMAIN-SUFFIX,apple.example', 'DOMAIN,exact-apple.example',
                      'IP-CIDR,192.0.2.0/24,no-resolve', 'IP-CIDR6,2001:db8::/32,no-resolve',
                      'DOMAIN-KEYWORD,apple-keyword', 'PROCESS-NAME,AppleFixture'},
            'direct': {'DOMAIN,sub.apple.example', 'IP-CIDR,192.0.2.64/26,no-resolve'},
        }
        survivors = {
            'proxy': {'DOMAIN-SUFFIX,example', 'DOMAIN-SUFFIX,exact-apple.example',
                      'IP-CIDR,192.0.2.0/23,no-resolve', 'IP-CIDR,192.0.2.0/24',
                      'IP-ASN,714', 'IP-ASN,714,no-resolve', 'DOMAIN-KEYWORD,apple'},
            'direct': {'DOMAIN,unrelated.example'},
        }
        for group in removed:
            raw[group] = removed[group] | survivors[group]
        for group in ('proxy-priority', 'allow', 'reject', 'direct-priority'):
            raw[group] = {'DOMAIN,api.apple.example'}
        original = deepcopy(raw)
        report = {'apple_routing': {
            'shared_rules': [], 'removed_from_normal': {group: len(values) for group, values in removed.items()},
            'policy_file': None, 'policy_sha256': None,
        }}
        with redirect_stdout(io.StringIO()):
            self.assertEqual(verifier.verify_apple_routing(None, report, raw), removed)
        for group, values in survivors.items():
            self.assertEqual(raw[group], values)
        for group in ('apple', 'proxy-priority', 'allow', 'reject', 'direct-priority'):
            self.assertEqual(raw[group], original[group])
        # Misreporting a removal must fail before any caller-owned bucket changes.
        report['apple_routing']['removed_from_normal']['proxy'] += 1
        raw = deepcopy(original)
        with self.assertRaisesRegex(AssertionError, 'scope/removal report differs'):
            verifier.verify_apple_routing(None, report, raw)
        self.assertEqual(raw, original)

    def test_independent_validator_rejects_apple_network_rules_in_early_classical(self):
        for rule in ('IP-ASN,714', 'IP-ASN,714,no-resolve',
                     'IP-CIDR,192.0.2.0/24', 'IP-CIDR6,2001:db8::/32', 'GEOIP,US'):
            raw = {group: set() for group in verifier.GROUPS}
            raw['apple'].add(rule)
            original = deepcopy(raw)
            with self.subTest(rule=rule), self.assertRaisesRegex(AssertionError, 'Apple classical rules must contain only'):
                verifier.verify_apple_routing(None, {}, raw)
            self.assertEqual(raw, original)

    def test_two_service_scopes_preserve_apple_and_return_shared_networks_to_proxy(self):
        shared = {
            'DOMAIN-SUFFIX,shared.example', 'DOMAIN,api.public.example', 'DOMAIN-KEYWORD,openaicom-api',
            'IP-CIDR,198.51.100.7/32,no-resolve', 'IP-CIDR6,2001:db8:ffff::/48,no-resolve',
            'IP-ASN,64512,no-resolve',
        }
        dedicated = {'DOMAIN-SUFFIX,microsoft.example', 'DOMAIN-KEYWORD,microsoft', 'PROCESS-NAME,MicrosoftFixture'}
        raw = {group: {'DOMAIN,protected.microsoft.example'} for group in verifier.LOCAL_GROUPS[:4]}
        raw.update(apple={'DOMAIN-SUFFIX,apple.example'}, microsoft=shared | dedicated,
                   proxy={'DOMAIN,api.apple.example', 'DOMAIN,api.microsoft.example',
                          'DOMAIN-SUFFIX,shared.example', 'DOMAIN,other.example', 'DOMAIN-KEYWORD,microsoft'},
                   direct={'DOMAIN-SUFFIX,apple.example', 'DOMAIN-SUFFIX,microsoft.example', 'DOMAIN,other-direct.example'})
        report = {'apple_routing': {'shared_rules': [], 'removed_from_normal': {'proxy': 1, 'direct': 1},
                                   'policy_file': None, 'policy_sha256': None}}
        with redirect_stdout(io.StringIO()):
            verifier.verify_apple_routing(None, report, raw)
        before_microsoft = deepcopy(raw)
        with tempfile.TemporaryDirectory(prefix='microsoft-scope-validation-') as temporary:
            path = Path(temporary) / 'microsoft.json'
            path.write_text(json.dumps({'schema_version': 1, 'shared_rules': [
                {'rule': rule, 'reason': 'Reviewed shared dependency.'} for rule in sorted(shared)]}))
            report['microsoft_routing'] = {
                'shared_rules': sorted(shared), 'removed_from_normal': {'proxy': 2, 'direct': 1},
                'policy_file': path.name, 'policy_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            }
            with redirect_stdout(io.StringIO()):
                removed = verifier.verify_service_routing(path, report, raw, 'microsoft')
            self.assertEqual(removed, {'proxy': {'DOMAIN,api.microsoft.example', 'DOMAIN-KEYWORD,microsoft'},
                                       'direct': {'DOMAIN-SUFFIX,microsoft.example'}})
            self.assertEqual(raw['microsoft'], dedicated)
            self.assertEqual(raw['proxy'], shared | {'DOMAIN,other.example'})
            self.assertEqual(raw['direct'], {'DOMAIN,other-direct.example'})
            for group in ('apple', *verifier.LOCAL_GROUPS[:4]):
                self.assertEqual(raw[group], before_microsoft[group])
            report['microsoft_routing']['policy_sha256'] = '0' * 64
            raw = deepcopy(before_microsoft)
            with self.assertRaisesRegex(AssertionError, 'scope/removal report differs'):
                verifier.verify_service_routing(path, report, raw, 'microsoft')
            self.assertEqual(raw, before_microsoft)

    def test_microsoft_policy_rejects_unsafe_shared_types_and_unreviewed_early_networks(self):
        with tempfile.TemporaryDirectory(prefix='microsoft-scope-invalid-') as temporary:
            path = Path(temporary) / 'microsoft.json'
            for rule in ('IP-CIDR,192.0.2.0/24', 'IP-CIDR6,192.0.2.0/24,no-resolve',
                         'IP-ASN,64512', 'IP-ASN,0,no-resolve', 'IP-ASN,4294967296,no-resolve',
                         'DOMAIN-KEYWORD,has space', 'PROCESS-NAME,SharedProcess'):
                path.write_text(json.dumps({'schema_version': 1, 'shared_rules': [{'rule': rule, 'reason': 'Fixture.'}]}))
                raw = {group: set() for group in verifier.GROUPS}
                raw['microsoft'].add(rule)
                original = deepcopy(raw)
                with self.subTest(rule=rule), self.assertRaises((AssertionError, ValueError)):
                    verifier.verify_service_routing(path, {}, raw, 'microsoft')
                self.assertEqual(raw, original)
        for rule in ('IP-ASN,64512,no-resolve', 'IP-CIDR,192.0.2.0/24'):
            raw = {group: set() for group in verifier.GROUPS}
            raw['microsoft'].add(rule)
            with self.subTest(unreviewed_rule=rule), self.assertRaisesRegex(AssertionError, 'Microsoft classical rules must contain only'):
                verifier.verify_service_routing(None, {}, raw, 'microsoft')

    def test_service_coverage_cannot_hide_invalid_normal_domains_or_ip_families(self):
        rules = {'DOMAIN-SUFFIX,microsoft.example', 'IP-CIDR,192.0.2.0/24,no-resolve',
                 'IP-CIDR6,2001:db8::/32,no-resolve'}
        for group in ('proxy', 'direct'):
            for rule, reason in (
                ('DOMAIN-SUFFIX,*.microsoft.example', 'Invalid candidate domain syntax'),
                ('DOMAIN,*.microsoft.example', 'Invalid candidate domain syntax'),
                ('DOMAIN-SUFFIX,Upper.microsoft.example', 'Invalid candidate domain syntax'),
                ('IP-CIDR6,192.0.2.0/24,no-resolve', 'Wrong candidate IP family'),
                ('IP-CIDR,2001:db8::/32,no-resolve', 'Wrong candidate IP family'),
            ):
                raw = {name: set() for name in verifier.GROUPS}
                raw['microsoft'] = set(rules)
                raw[group].add(rule)
                before = deepcopy(raw)
                with self.subTest(group=group, rule=rule), self.assertRaisesRegex(AssertionError, reason):
                    verifier.verify_service_routing(None, {}, raw, 'microsoft')
                self.assertEqual(raw, before)
        # Preserve valid legacy DOMAIN forms accepted by the builder, including
        # single labels and strings that resemble IP addresses.
        raw = {group: set() for group in verifier.GROUPS}
        raw['microsoft'] = {'DOMAIN-SUFFIX,local', 'DOMAIN,192.0.2.1'}
        raw['proxy'] = {'DOMAIN,router.local', 'DOMAIN,192.0.2.1', 'DOMAIN-SUFFIX,192.0.2.1'}
        report = {'microsoft_routing': {'shared_rules': [], 'removed_from_normal': {'proxy': 2, 'direct': 0},
                                      'policy_file': None, 'policy_sha256': None}}
        with redirect_stdout(io.StringIO()):
            verifier.verify_service_routing(None, report, raw, 'microsoft')
        self.assertEqual(raw['proxy'], {'DOMAIN-SUFFIX,192.0.2.1'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
