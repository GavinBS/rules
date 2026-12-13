#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Exercise reviewed AI supplements and fail-closed source drift with fixtures."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from ai_supplement import load_ai_supplement

if __package__:
    from .test_stash_rules import verify_ai_domain_conflicts
else:
    from test_stash_rules import verify_ai_domain_conflicts


REPOSITORY = 'VPSDance/ai-proxy-rules'
WORKSPACE = Path(__file__).resolve().parents[1]


class AISupplementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ai-supplement-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.policy_path = self.root / 'policy.json'
        (self.source / 'data/providers').mkdir(parents=True)
        (self.source / 'rules/clash').mkdir(parents=True)
        self.providers = {
            'overseas': {'provider': 'overseas', 'name': 'Overseas AI',
                         'description': 'Fixture AI service.', 'categories': ['model'],
                         'aliases': ['fixture'], 'allowDangerousDomainSuffix': [],
                         'groups': [
                             {'name': 'Core', 'rules': {'domainSuffix': ['overseas.example'],
                                                       'domain': ['api.hosting.example']}},
                             {'name': 'Network', 'rules': {'ipCidr': ['192.0.2.0/24']}},
                             {'name': 'Third-Party', 'rules': {'domainSuffix': ['shared.example']}}]},
            'domestic': {'provider': 'domestic', 'name': 'Domestic AI', 'scope': 'cn',
                         'groups': [{'name': 'Core', 'rules': {'domain': ['ai.domestic.example']}}]},
        }
        self.payloads = {
            'overseas': ['DOMAIN-SUFFIX,overseas.example', 'DOMAIN,api.hosting.example',
                         'IP-CIDR,192.0.2.0/24,no-resolve', 'DOMAIN-SUFFIX,shared.example'],
            'domestic': ['DOMAIN,ai.domestic.example'],
        }
        self.policy = {
            'schema_version': 1, 'repository': REPOSITORY, 'reviewed_commit': 'a' * 40,
            'providers': {
                'overseas': {'name': 'Overseas AI', 'description': 'Fixture AI service.',
                             'scope': 'global', 'categories': ['model'], 'aliases': ['fixture'],
                             'allowDangerousDomainSuffix': [], 'groups': {
                                 'Core': ['DOMAIN,api.hosting.example', 'DOMAIN-SUFFIX,overseas.example'],
                                 'Network': ['IP-CIDR,192.0.2.0/24,no-resolve'],
                                 'Third-Party': ['DOMAIN-SUFFIX,shared.example']}},
                'domestic': {'name': 'Domestic AI', 'description': '', 'scope': 'cn',
                             'categories': [], 'aliases': [], 'allowDangerousDomainSuffix': [],
                             'groups': {'Core': ['DOMAIN,ai.domestic.example']}},
            },
            'rules': [
                {'rule': rule, 'providers': [provider], 'decision': decision,
                 'reason': 'Explicit test review.'}
                for provider, rule, decision in [
                    ('overseas', 'DOMAIN-SUFFIX,overseas.example', 'proxy'),
                    ('overseas', 'DOMAIN,api.hosting.example', 'proxy'),
                    ('overseas', 'IP-CIDR,192.0.2.0/24,no-resolve', 'exclude'),
                    ('overseas', 'DOMAIN-SUFFIX,shared.example', 'exclude'),
                    ('domestic', 'DOMAIN,ai.domestic.example', 'direct-priority')]],
        }
        self.write_sources()
        self.write_policy()

    def write_sources(self):
        # JSON documents are YAML; fixtures avoid depending on a second writer.
        for provider, data in self.providers.items():
            (self.source / f'data/providers/{provider}.yaml').write_text(json.dumps(data))
        for provider, payload in self.payloads.items():
            (self.source / f'rules/clash/{provider}.yaml').write_text(json.dumps({'payload': payload}))

    def write_policy(self):
        self.policy_path.write_text(json.dumps(self.policy))

    def load(self):
        return load_ai_supplement(self.source, self.policy_path)

    def set_domestic_rule(self, rule):
        kind, host = rule.split(',')
        field = 'domainSuffix' if kind == 'DOMAIN-SUFFIX' else 'domain'
        self.providers['domestic']['groups'][0]['rules'] = {field: [host]}
        self.payloads['domestic'] = [rule]
        self.policy['providers']['domestic']['groups']['Core'] = [rule]
        self.policy['rules'][-1]['rule'] = rule
        self.write_sources()
        self.write_policy()

    def test_loads_only_reviewed_domains_with_exact_source_audit(self):
        result = self.load()
        self.assertEqual(result['raw'], {
            'proxy': {'DOMAIN-SUFFIX,overseas.example', 'DOMAIN,api.hosting.example'},
            'direct-priority': {'DOMAIN,ai.domestic.example'}})
        self.assertEqual(result['sources']['proxy'], {
            'AI / Overseas AI': ['DOMAIN,api.hosting.example', 'DOMAIN-SUFFIX,overseas.example']})
        summary = result['summary']
        self.assertEqual(summary['decision_counts'], {'proxy': 2, 'direct-priority': 1, 'exclude': 2})
        self.assertEqual(summary['unique_rule_count'], 5)
        self.assertEqual(summary['adopted_unique_count'], 3)
        self.assertIsNone(summary['source_commit'])
        self.assertEqual(summary['policy_sha256'], hashlib.sha256(self.policy_path.read_bytes()).hexdigest())
        json.dumps(summary)
        overseas = next(entry for entry in result['audit'] if entry['provider'] == 'overseas')
        self.assertEqual((overseas['repository'], overseas['adopted_count'], overseas['skipped_count']),
                         (REPOSITORY, 2, 2))
        for key, digest in [('source', 'sha256'), ('metadata_source', 'metadata_sha256')]:
            self.assertEqual(overseas[digest], hashlib.sha256((self.source / overseas[key]).read_bytes()).hexdigest())

    def test_comments_and_rule_order_do_not_require_new_review(self):
        before = self.load()
        self.payloads['overseas'].reverse()
        self.write_sources()
        path = self.source / 'rules/clash/overseas.yaml'
        path.write_text('# Updated build timestamp only\n' + path.read_text())
        after = self.load()
        self.assertEqual(before['raw'], after['raw'])
        self.assertNotEqual(before['audit'][-1]['sha256'], after['audit'][-1]['sha256'])

    def test_domestic_explicit_exclusion_is_permitted_but_proxy_is_rejected(self):
        self.policy['rules'][-1]['decision'] = 'exclude'
        self.write_policy()
        self.assertEqual(self.load()['raw']['direct-priority'], set())
        self.policy['rules'][-1]['decision'] = 'proxy'
        self.write_policy()
        with self.assertRaisesRegex(ValueError, 'domestic domain'):
            self.load()

    def test_priority_direct_suffix_cannot_cover_proxy_subtree(self):
        rule = 'DOMAIN-SUFFIX,trae-api-sg.mchost.guru'
        self.providers['overseas']['groups'][0]['rules']['domainSuffix'].append('trae-api-sg.mchost.guru')
        self.payloads['overseas'].append(rule)
        self.policy['providers']['overseas']['groups']['Core'].append(rule)
        self.policy['rules'].insert(0, {'rule': rule, 'providers': ['overseas'],
                                        'decision': 'proxy', 'reason': 'Singapore API.'})
        self.set_domestic_rule('DOMAIN-SUFFIX,mchost.guru')
        with self.assertRaisesRegex(ValueError, 'direct-priority/DOMAIN-SUFFIX,mchost.guru covers proxy/' + rule):
            self.load()
        self.policy['rules'][-1]['decision'] = 'exclude'
        self.write_policy()
        self.assertIn(rule, self.load()['raw']['proxy'])

    def test_cross_policy_conflicts_include_exact_hosts_and_both_directions(self):
        for rule in ('DOMAIN-SUFFIX,hosting.example', 'DOMAIN-SUFFIX,api.hosting.example',
                     'DOMAIN,overseas.example', 'DOMAIN,api.overseas.example',
                     'DOMAIN-SUFFIX,api.cn.overseas.example'):
            with self.subTest(rule=rule):
                self.set_domestic_rule(rule)
                with self.assertRaisesRegex(ValueError, 'cross-policy conflict'):
                    self.load()

    def test_exact_parent_and_partial_labels_do_not_overlap(self):
        for rule in ('DOMAIN,hosting.example', 'DOMAIN-SUFFIX,notoverseas.example'):
            with self.subTest(rule=rule):
                self.set_domestic_rule(rule)
                self.assertIn(rule, self.load()['raw']['direct-priority'])

    def test_independent_checker_rejects_cross_policy_coverage_in_both_directions(self):
        for parent, child in (('proxy', 'direct-priority'), ('direct-priority', 'proxy')):
            for rule in ('DOMAIN,shared.example', 'DOMAIN,api.shared.example',
                         'DOMAIN-SUFFIX,api.shared.example'):
                with self.subTest(parent=parent, rule=rule), self.assertRaisesRegex(AssertionError, 'suffix covers'):
                    verify_ai_domain_conflicts({parent: {'DOMAIN-SUFFIX,shared.example'}, child: {rule}})
            verify_ai_domain_conflicts({parent: {'DOMAIN,shared.example', 'DOMAIN-SUFFIX,unrelated.example'},
                                        child: {'DOMAIN-SUFFIX,api.shared.example', 'DOMAIN,notunrelated.example'}})

    def test_new_rule_fails_with_provider_and_added_rule_detail(self):
        self.providers['overseas']['groups'][0]['rules']['domainSuffix'].append('new.example')
        self.payloads['overseas'].append('DOMAIN-SUFFIX,new.example')
        self.write_sources()
        with self.assertRaisesRegex(ValueError, 'metadata/rule-group drift: overseas.*DOMAIN-SUFFIX,new.example'):
            self.load()

    def test_removed_rule_fails(self):
        self.providers['overseas']['groups'][0]['rules']['domainSuffix'] = []
        self.payloads['overseas'].remove('DOMAIN-SUFFIX,overseas.example')
        self.write_sources()
        with self.assertRaisesRegex(ValueError, 'removed=.*DOMAIN-SUFFIX,overseas.example'):
            self.load()

    def test_clash_and_metadata_must_agree(self):
        self.payloads['overseas'].append('DOMAIN-SUFFIX,undeclared.example')
        self.write_sources()
        with self.assertRaisesRegex(ValueError, 'Clash/metadata rule drift: overseas'):
            self.load()

    def test_rule_moved_between_providers_requires_review(self):
        self.providers['domestic']['groups'][0]['rules']['domainSuffix'] = ['shared.example']
        self.payloads['domestic'].append('DOMAIN-SUFFIX,shared.example')
        self.policy['providers']['domestic']['groups']['Core'].append('DOMAIN-SUFFIX,shared.example')
        self.policy['providers']['domestic']['groups']['Core'].sort()
        self.write_sources()
        self.write_policy()
        with self.assertRaisesRegex(ValueError, 'rule ownership drift: DOMAIN-SUFFIX,shared.example'):
            self.load()

    def test_mixed_scope_rule_requires_exclusion(self):
        self.providers['domestic']['groups'][0]['rules']['domainSuffix'] = ['shared.example']
        self.payloads['domestic'].append('DOMAIN-SUFFIX,shared.example')
        self.policy['providers']['domestic']['groups']['Core'].append('DOMAIN-SUFFIX,shared.example')
        self.policy['providers']['domestic']['groups']['Core'].sort()
        entry = next(row for row in self.policy['rules'] if row['rule'] == 'DOMAIN-SUFFIX,shared.example')
        entry['providers'] = ['domestic', 'overseas']
        self.write_sources()
        self.write_policy()
        self.assertEqual(self.load()['summary']['decision_counts']['exclude'], 2)
        for decision in ('proxy', 'direct-priority'):
            with self.subTest(decision=decision):
                entry['decision'] = decision
                self.write_policy()
                with self.assertRaisesRegex(ValueError, 'requires exclusively'):
                    self.load()

    def test_group_ownership_change_requires_review(self):
        self.providers['overseas']['groups'][2]['name'] = 'Core Dependencies'
        self.write_sources()
        with self.assertRaisesRegex(ValueError, 'metadata/rule-group drift: overseas'):
            self.load()

    def test_provider_added_or_removed_requires_review(self):
        for operation in ('add', 'remove'):
            with self.subTest(operation=operation):
                if operation == 'add':
                    self.providers['extra'] = deepcopy(self.providers['domestic'])
                    self.providers['extra'].update(provider='extra', name='Extra AI')
                    self.payloads['extra'] = self.payloads['domestic'][:]
                    self.write_sources()
                else:
                    for directory in ('data/providers', 'rules/clash'):
                        (self.source / directory / 'extra.yaml').unlink()
                        (self.source / directory / 'domestic.yaml').unlink()
                with self.assertRaisesRegex(ValueError, 'provider inventory drift'):
                    self.load()

    def test_provider_name_scope_and_unknown_metadata_changes_fail(self):
        original = deepcopy(self.providers['overseas'])
        for key, value in [('name', 'Renamed'), ('scope', 'cn'), ('newField', 'unexpected')]:
            with self.subTest(key=key):
                self.providers['overseas'] = deepcopy(original)
                self.providers['overseas'][key] = value
                self.write_sources()
                with self.assertRaises(ValueError):
                    self.load()

    def test_unknown_rule_type_and_unsupported_options_fail(self):
        for rule in ('IP-SUFFIX,192.0.2', 'IP-CIDR,192.0.2.0/24', 'DOMAIN,api.example,no-resolve'):
            with self.subTest(rule=rule):
                self.payloads['overseas'][-1] = rule
                self.write_sources()
                with self.assertRaises(ValueError):
                    self.load()

    def test_non_domain_rules_cannot_be_adopted_by_policy(self):
        self.policy['rules'][2]['decision'] = 'proxy'
        self.write_policy()
        with self.assertRaisesRegex(ValueError, 'only domain supplements'):
            self.load()

    def test_missing_duplicate_or_unknown_policy_decisions_fail(self):
        original = deepcopy(self.policy['rules'])
        for operation in ('missing', 'duplicate', 'unknown'):
            with self.subTest(operation=operation):
                self.policy['rules'] = deepcopy(original)
                if operation == 'missing':
                    self.policy['rules'].pop()
                elif operation == 'duplicate':
                    self.policy['rules'].append(deepcopy(original[0]))
                else:
                    self.policy['rules'][0]['decision'] = 'default'
                self.write_policy()
                with self.assertRaises(ValueError):
                    self.load()

    def test_duplicate_yaml_and_json_keys_fail(self):
        path = self.source / 'rules/clash/overseas.yaml'
        path.write_text('payload: []\npayload: []\n')
        with self.assertRaisesRegex(ValueError, 'Duplicate YAML key'):
            self.load()
        self.write_sources()
        self.policy_path.write_text('{"schema_version": 1, "schema_version": 1}')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            self.load()

    def test_symlink_file_and_directory_sources_are_not_followed(self):
        outside = self.root / 'outside.yaml'
        outside.write_text('sensitive: not a source')
        path = self.source / 'rules/clash/overseas.yaml'
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaises(OSError):
            self.load()
        path.unlink()
        self.write_sources()
        directory = self.source / 'data/providers'
        directory.rename(self.root / 'outside-providers')
        directory.symlink_to(self.root / 'outside-providers', target_is_directory=True)
        with self.assertRaises(OSError):
            self.load()
        self.assertEqual(outside.read_text(), 'sensitive: not a source')

    def test_source_filename_and_provider_identity_cannot_escape_root(self):
        (self.source / 'data/providers/Unexpected.yaml').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'unexpected source file'):
            self.load()
        (self.source / 'data/providers/Unexpected.yaml').unlink()
        self.providers['overseas']['provider'] = '../../outside'
        self.write_sources()
        with self.assertRaisesRegex(ValueError, 'provider identity drift'):
            self.load()

    def test_checked_in_review_preserves_domestic_priority_and_shared_exclusions(self):
        policy = json.loads((WORKSPACE / 'config/ai-supplement.json').read_text())
        decisions = {entry['rule']: entry['decision'] for entry in policy['rules']}
        for rule in ('DOMAIN-SUFFIX,llamameta.net', 'DOMAIN-SUFFIX,metaaiusercontent.com',
                     'DOMAIN-SUFFIX,qoder.com', 'DOMAIN-SUFFIX,claude.ai',
                     'DOMAIN-SUFFIX,trae-api-sg.mchost.guru'):
            self.assertEqual(decisions[rule], 'proxy')
        for rule in ('DOMAIN,dashscope.aliyuncs.com', 'DOMAIN-SUFFIX,deepseek.com',
                     'DOMAIN-SUFFIX,coze.cn', 'DOMAIN-SUFFIX,trae.cn'):
            self.assertEqual(decisions[rule], 'direct-priority')
        for rule in ('DOMAIN-SUFFIX,auth0.com', 'DOMAIN,storage.googleapis.com',
                     'DOMAIN,api.cloudflare.com', 'DOMAIN-SUFFIX,awsapps.com',
                     'DOMAIN-SUFFIX,byteoversea.com', 'DOMAIN-KEYWORD,sentry',
                     'DOMAIN-SUFFIX,mchost.guru'):
            self.assertEqual(decisions[rule], 'exclude')
        for rule, decision in decisions.items():
            if rule.split(',', 1)[0] not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                self.assertEqual(decision, 'exclude', rule)


if __name__ == '__main__':
    unittest.main()
