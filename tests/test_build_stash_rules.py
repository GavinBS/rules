#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Exercise repeated local builds without touching published project outputs."""
from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_stash_rules as builder

if __package__:
    from . import test_stash_rules as verifier
    from .test_stash_rules import (Domains, RoutingChecks, _read_yaml_tree, read_yaml_files,
                                   reviewed_primary_rules, verify, verify_primary_rule)
else:
    import test_stash_rules as verifier
    from test_stash_rules import (Domains, RoutingChecks, _read_yaml_tree, read_yaml_files,
                                  reviewed_primary_rules, verify, verify_primary_rule)


class RepeatedBuildTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='test-stash-build-')
        self.root = Path(self.temporary.name)
        self.source = self.root / 'upstream/rule/Clash'
        self.source_file = self.source / 'Service/Service_No_Resolve.yaml'
        self.source_file.parent.mkdir(parents=True)
        self.classification = self.root / 'classification.json'
        self.classification.write_text(json.dumps({
            'entries': {'Service': {
                'source': 'Service/Service_No_Resolve.yaml',
                'group': 'proxy', 'reason': 'Test service',
            }},
        }))
        self.output = self.root / 'build'
        self.set_rules('DOMAIN,first.example')

    def tearDown(self):
        self.temporary.cleanup()

    def set_rules(self, *rules):
        self.source_file.write_text('payload:\n' + ''.join(
            '  - ' + json.dumps(rule) + '\n' for rule in rules))

    def build(self, base_url=None, local_supplement=None, proxy_group='PROXY',
              apple_group='Apple', apple_policy=None,
              microsoft_group='Microsoft', microsoft_policy=None, **extra):
        args = argparse.Namespace(source=self.source, classification=self.classification,
                                  output=self.output, proxy_group=proxy_group, base_url=base_url,
                                  local_supplement=local_supplement,
                                  apple_group=apple_group, apple_policy=apple_policy,
                                  microsoft_group=microsoft_group, microsoft_policy=microsoft_policy, **extra)
        with contextlib.redirect_stdout(io.StringIO()):
            return builder.build(args)

    def snapshot(self):
        return {
            p.relative_to(self.output).as_posix():
                ('symlink', os.readlink(p)) if p.is_symlink() else ('file', p.read_bytes())
            for p in self.output.rglob('*') if p.is_file() or p.is_symlink()
        }

    def test_usage_distinguishes_generation_stops_from_pr_review(self):
        self.build()
        usage = (self.output / 'USAGE.txt').read_text(encoding='utf-8')
        self.assertIn('Unclassified primary source directories and unreviewed AI supplement, '
                      'service-routing, or allow-keyword changes stop generation.', usage)
        self.assertIn('Content updates inside already-classified primary sources require PR diff review.', usage)
        self.assertNotIn('Unreviewed source changes stop generation.', usage)

    def test_plain_snapshot_does_not_inherit_enclosing_checkout_revision(self):
        with patch.object(builder.subprocess, 'check_output', return_value='a' * 40 + '\n') as git:
            self.assertEqual(builder.source_commit(self.source), 'unknown')
            (self.root / '.git').mkdir()
            self.assertEqual(builder.source_commit(self.root / 'upstream' / 'snapshot'), 'unknown')
            git.assert_not_called()
            # A linked worktree uses a .git file in place of a directory.
            (self.source.parent.parent / '.git').write_text('gitdir: fixture\n')
            self.assertEqual(builder.source_commit(self.source), 'a' * 40)

    def test_primary_file_and_parent_symlinks_are_rejected(self):
        self.build()
        before = self.snapshot()
        for path in (self.source_file, self.source_file.parent):
            with self.subTest(path=path):
                outside = path.rename(self.root / path.name)
                path.symlink_to(outside)
                with self.assertRaises(OSError) as error:
                    self.build()
                self.assertEqual(error.exception.errno, errno.ELOOP)
                for read in (builder._read_regular_under, lambda root, rel: _read_yaml_tree(root, [rel])):
                    with self.assertRaises(OSError) as error:
                        read(self.source, self.source_file.relative_to(self.source))
                    self.assertIn(error.exception.errno, (errno.ELOOP, errno.ENOTDIR))
                with self.assertRaises(OSError):
                    read_yaml_files([self.source_file])
                self.assertEqual(self.snapshot(), before)
                path.unlink()
                outside.rename(path)

    def test_symlinked_classification_and_licenses_are_rejected(self):
        self.build()
        before = self.snapshot()
        ai = self.root / 'ai'
        ai.mkdir()
        primary_license = self.source.parents[1] / 'LICENSE'
        primary_license.write_text('license\n')
        (ai / 'LICENSE').write_text('AI license\n')
        supplement = {'sources': {}, 'summary': {'source_commit': 'unknown'}, 'raw': {}, 'audit': []}
        for path in (self.classification, primary_license, ai / 'LICENSE'):
            with self.subTest(path=path):
                outside = path.rename(self.root / 'target')
                path.symlink_to(outside)
                with patch.object(builder, 'load_ai_supplement', return_value=supplement):
                    with self.assertRaises(OSError) as error:
                        self.build(ai_source=ai if path.parent == ai else None, ai_policy=self.root / 'ai-policy.json')
                self.assertEqual(error.exception.errno, errno.ELOOP)
                self.assertEqual(self.snapshot(), before)
                path.unlink()
                outside.rename(path)

    def test_directory_rejection_closes_the_opened_descriptor(self):
        for reader, expected in ((builder, ValueError), (verifier, AssertionError)):
            with self.subTest(reader=reader.__name__):
                with patch.object(os, 'fstat', wraps=os.fstat) as inspected:
                    with self.assertRaisesRegex(expected, 'regular file'):
                        reader._read_regular_under(self.source, 'Service')
                inspected.assert_called_once()
                with self.assertRaises(OSError) as error:
                    os.fstat(inspected.call_args.args[0])
                self.assertEqual(error.exception.errno, errno.EBADF)

    def test_failed_fdopen_closes_the_opened_descriptor(self):
        for reader in (builder, verifier):
            with self.subTest(reader=reader.__name__):
                with patch.object(os, 'fdopen', side_effect=OSError('fdopen failed')) as fdopen:
                    with self.assertRaisesRegex(OSError, 'fdopen failed'):
                        reader._read_regular_under(self.source, self.source_file.relative_to(self.source))
                with self.assertRaises(OSError) as error:
                    os.fstat(fdopen.call_args.args[0])
                self.assertEqual(error.exception.errno, errno.EBADF)

    def test_nonregular_inputs_and_unsafe_relatives_are_rejected(self):
        fifo = self.root / 'pipe'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, 'regular file'):
            builder._read_regular_file(fifo)
        with self.assertRaisesRegex(AssertionError, 'regular file'):
            read_yaml_files([fifo])
        for path in (self.source_file, '../classification.json', 'Service/../Service/Service_No_Resolve.yaml'):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    builder._read_regular_under(self.source, path)
                with self.assertRaises(AssertionError):
                    _read_yaml_tree(self.source, [path])

    def test_parsing_and_hashing_use_one_snapshot_even_if_input_changes(self):
        original = self.source_file.read_bytes().replace(b'\n', b'\r\n')
        relative = self.source_file.relative_to(self.source).as_posix()
        run = subprocess.run

        def replace_before_parse(*args, **kwargs):
            self.set_rules('DOMAIN,changed.example')
            return run(*args, **kwargs)

        with patch.object(subprocess, 'run', side_effect=replace_before_parse):
            self.source_file.write_bytes(original)
            self.build()
            audit = json.loads((self.output / 'source-audit.json').read_bytes())
            self.assertEqual(audit[0]['sha256'], hashlib.sha256(original).hexdigest())
            self.assertIn('first.example', (self.output / 'rules/proxy-domain.yaml').read_text())
            self.source_file.write_bytes(original)
            documents, bodies = _read_yaml_tree(self.source, [relative])
            self.assertEqual(bodies[relative], original)
            self.assertEqual(documents[relative]['payload'], ['DOMAIN,first.example'])

    def assert_invalid_rule(self, rule):
        with self.subTest(rule=rule):
            with self.assertRaises(ValueError):
                builder.split_rules([rule])
            with self.assertRaises(AssertionError):
                verify_primary_rule(rule)

    def test_keyword_and_process_syntax_in_both_parsers(self):
        for rule in ('DOMAIN-KEYWORD,wb_ad', 'DOMAIN-KEYWORD,Host-1.example',
                     'PROCESS-NAME,qbittorrent*', 'PROCESS-NAME,小米云服务.exe', 'PROCESS-NAME,My App'):
            verify_primary_rule(rule)
            self.assertEqual(builder.split_rules([rule])[0]['classical'], [rule])
        for kind in ('DOMAIN-KEYWORD', 'PROCESS-NAME'):
            for value in ('', ' ', ' leading', 'trailing ', 'a,b', 'a,no-resolve', 'a\tb', 'a\nb',
                          'a\x00b', 'a\x1fb', 'a\x7fb', 'a\x85b', 'a\x9fb', 'a/b', 'a\\b'):
                self.assert_invalid_rule(f'{kind},{value}')
        for keyword in ('two words', '"quoted"', "a'b", 'a*', '测试'):
            self.assert_invalid_rule('DOMAIN-KEYWORD,' + keyword)

    def test_cidr_syntax_and_dns_options_in_both_parsers(self):
        for option in ('', ',no-resolve'):
            for rule in ('IP-CIDR,192.0.2.1', 'IP-CIDR6,2001:db8::1',
                         'IP-CIDR,192.0.2.0/255.255.255.0', 'IP-CIDR,192.0.2.0/024',
                         'IP-CIDR,192.0.2.1/24', 'IP-CIDR6,fe80::1%eth0/128',
                         'IP-CIDR6,2001:db8::/032', 'IP-CIDR6,2001:DB8::/32',
                         'IP-CIDR6,2001:0db8::/32', 'IP-CIDR,192.0.2.0/+24',
                         'IP-CIDR,192.0.2.0/24 ', 'IP-CIDR,192.0.2.0/\t24', 'IP-CIDR,192.0.2.0/',
                         'IP-CIDR,2001:db8::/32', 'IP-CIDR6,192.0.2.0/24'):
                self.assert_invalid_rule(rule + option)
            for rule in ('IP-CIDR,0.0.0.0/0', 'IP-CIDR,192.0.2.1/32', 'IP-CIDR6,2001:db8::/32',
                         'IP-CIDR6,::ffff:192.0.2.0/120', 'IP-CIDR6,::ffff:c000:200/120'):
                with self.subTest(rule=rule, option=option):
                    verify_primary_rule(rule + option)
                    result = builder.split_rules([rule + option])[0]
                    self.assertEqual(result['classical'], [] if option else [rule])
                    expected = rule.split(',')[1].replace('::ffff:c000:200', '::ffff:192.0.2.0')
                    self.assertEqual(result['ipcidr'], [expected] if option else [])

    def test_verifier_rejects_malformed_cidrs_even_with_matching_audit_hashes(self):
        classification = json.loads(self.classification.read_text())
        classification['counts'] = {'proxy': 1}
        self.classification.write_text(json.dumps(classification))
        self.build()
        ai = self.root / 'ai'
        (ai / 'data/providers').mkdir(parents=True)
        (ai / 'rules/clash').mkdir(parents=True)
        args = argparse.Namespace(source=self.source, output=self.output, ai_source=ai,
                                  classification=self.classification)
        audit_path = self.output / 'source-audit.json'
        audit = json.loads(audit_path.read_bytes())
        for network in ('IP-CIDR,192.0.2.1', 'IP-CIDR6,fe80::1%eth0/128'):
            for option in ('', ',no-resolve'):
                with self.subTest(network=network, option=option):
                    self.set_rules(network + option)
                    audit[0]['sha256'] = hashlib.sha256(self.source_file.read_bytes()).hexdigest()
                    audit_path.write_text(json.dumps(audit))
                    with self.assertRaisesRegex(AssertionError, 'Invalid CIDR syntax'):
                        verify(args)

    def test_domain_and_asn_boundaries_in_both_parsers(self):
        domains = ('a', '192.0.2.1', 'a-b.example', 'a' * 63 + '.example')
        for kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
            for host in domains:
                rule = kind + ',' + host
                with self.subTest(rule=rule):
                    verify_primary_rule(rule)
                    rendered = ('+.' if kind == 'DOMAIN-SUFFIX' else '') + host
                    self.assertEqual(builder.split_rules([rule])[0]['domain'], [rendered])
                    self.assertTrue(Domains.from_payload('fixture', [rendered]).matches(host))
            for host in ('-bad.example', 'bad-.example', 'a.-b.c', 'a.b-.c', 'a..b', 'a' * 64 + '.example'):
                rule = kind + ',' + host
                with self.subTest(rule=rule):
                    with self.assertRaises(ValueError):
                        builder.split_rules([rule])
                    with self.assertRaises(AssertionError):
                        verify_primary_rule(rule)
                    with self.assertRaises(AssertionError):
                        Domains.from_payload('fixture', [('+.' if kind == 'DOMAIN-SUFFIX' else '') + host])
        for option in ('', ',no-resolve'):
            for value in ('1', '4294967295'):
                rule = 'IP-ASN,' + value + option
                verify_primary_rule(rule)
                self.assertEqual(builder.split_rules([rule])[0]['classical'], [rule])
            for value in ('0', '-1', '+1', '01', '1.5', 'AS123', '１２', '4294967296', '9' * 100):
                rule = 'IP-ASN,' + value + option
                with self.subTest(rule=rule):
                    with self.assertRaisesRegex(ValueError, 'IP-ASN'):
                        builder.split_rules([rule])
                    with self.assertRaisesRegex(AssertionError, 'IP-ASN'):
                        verify_primary_rule(rule)

    def test_second_build_removes_a_bucket_that_became_empty(self):
        self.build()
        self.assertTrue((self.output / 'rules/proxy-domain.yaml').is_file())
        self.set_rules('DOMAIN-KEYWORD,second')
        report = self.build()
        self.assertEqual(report['providers'], {'proxy-classical': 1, 'china-domain': 3, 'infra-direct-domain': 2})
        self.assertEqual({p.name for p in (self.output / 'rules').glob('*.yaml')},
                         {'proxy-classical.yaml', 'china-domain.yaml', 'infra-direct-domain.yaml'})
        config = (self.output / 'stash-routing.yaml').read_text()
        self.assertNotIn('RULE-SET,proxy-domain,', config)
        self.assertIn('RULE-SET,proxy-classical,PROXY', config)

    def test_ipv4_mapped_ipv6_has_stable_output_across_python_versions(self):
        cases = [
            (['::ffff:0:0/96'], ['::ffff:0.0.0.0/96']),
            (['::ffff:c000:200/121', '::ffff:c000:280/121',
              '2001:db8::/32', '198.51.100.0/24'],
             ['198.51.100.0/24', '::ffff:192.0.2.0/120', '2001:db8::/32']),
        ]
        for values, expected in cases:
            with self.subTest(values=values):
                networks = [ipaddress.ip_network(value) for value in values]
                self.assertEqual(builder.compact_networks(networks), expected)

    def local_policy(self, rules):
        path = self.root / 'local-supplement.json'
        path.write_text(json.dumps({'schema_version': 1, 'entries': [{
            'name': 'Local Service', 'group': 'proxy', 'rules': rules,
            'reason': 'Explicit routing for the service and its subdomains.',
            'references': ['https://service.example/docs'], 'reviewed_on': '2026-11-27',
        }]}))
        return path

    def test_local_domains_join_existing_bucket_with_compaction_and_attribution(self):
        self.set_rules('DOMAIN,api.service.example', 'DOMAIN-SUFFIX,service.example')
        policy = self.local_policy(['DOMAIN-SUFFIX,service.example', 'DOMAIN-SUFFIX,extra.example'])
        report = self.build(local_supplement=policy)
        self.assertEqual(report['providers']['proxy-domain'], 2)
        self.assertEqual(report['local_supplement']['rule_count'], 2)
        self.assertEqual(report['policy_bucket_rules_before_compaction']['proxy'], 3)
        content = (self.output / 'rules/proxy-domain.yaml').read_text()
        self.assertEqual(content.count('  - "+.service.example"'), 1)
        self.assertIn('  - "+.extra.example"', content)
        self.assertNotIn('  - "api.service.example"', content)
        self.assertIn('Local supplement / Local Service', content)
        audit = json.loads((self.output / 'source-audit.json').read_text())
        local = [entry for entry in audit if entry['repository'] == 'local-supplement']
        self.assertEqual(len(local), 1)
        self.assertEqual(local[0]['source'], policy.name)
        self.assertEqual(set(local[0]['rules']), {'DOMAIN-SUFFIX,extra.example', 'DOMAIN-SUFFIX,service.example'})

    def test_removing_local_additions_does_not_leave_stale_rules(self):
        policy = self.local_policy(['DOMAIN-SUFFIX,extra.example'])
        self.build(local_supplement=policy)
        policy.write_text(json.dumps({'schema_version': 1, 'entries': []}))
        report = self.build(local_supplement=policy)
        self.assertEqual(report['providers']['proxy-domain'], 1)
        self.assertEqual(report['local_supplement']['rule_count'], 0)
        self.assertNotIn('extra.example', (self.output / 'rules/proxy-domain.yaml').read_text())
        audit = json.loads((self.output / 'source-audit.json').read_text())
        self.assertFalse(any(entry['repository'] == 'local-supplement' for entry in audit))

    def test_invalid_local_additions_preserve_previous_build(self):
        policy = self.local_policy(['DOMAIN-SUFFIX,extra.example'])
        self.build(local_supplement=policy)
        before = self.snapshot()
        self.local_policy(['DOMAIN-KEYWORD,extra'])
        with self.assertRaises(ValueError):
            self.build(local_supplement=policy)
        self.assertEqual(self.snapshot(), before)

    def test_priority_domains_precede_allow_reject_and_keep_original_buckets(self):
        self.set_rules('DOMAIN-SUFFIX,priority.example')
        classification = json.loads(self.classification.read_text())
        for name, group in (('Allow', 'allow'), ('Reject', 'reject')):
            relative = f'{name}/{name}_No_Resolve.yaml'
            path = self.source / relative
            path.parent.mkdir()
            path.write_text('payload:\n  - "DOMAIN-SUFFIX,priority.example"\n')
            classification['entries'][name] = {'source': relative, 'group': group, 'reason': 'Conflict fixture'}
        self.classification.write_text(json.dumps(classification))
        self.build()
        original = {p.name: p.read_bytes() for p in (self.output / 'rules').glob('*.yaml')}
        policy = self.local_policy(['DOMAIN-SUFFIX,priority.example'])
        manifest = json.loads(policy.read_text())
        manifest['entries'][0].update(name='Anthropic', group='priority-proxy',
                                      references=['https://anthropic.example/source'])
        manifest['entries'].append(dict(manifest['entries'][0], name='Primary',
                                        rules=['DOMAIN,exact.example'], source_comment=False,
                                        references=['https://primary.example/source']))
        policy.write_text(json.dumps(manifest))
        report = self.build('https://example.test/rules', policy, 'Custom Proxy')
        self.assertEqual(report['providers']['priority-proxy-domain'], 2)
        self.assertEqual(report['rule_order'][:3], ['priority-proxy-domain', 'allow-domain', 'reject-domain'])
        for name, content in original.items():
            # The proxy-group label intentionally changes only the ordinary
            # proxy file's explanatory purpose line in this fixture.
            current = (self.output / 'rules' / name).read_bytes()
            self.assertEqual(current.replace(b'Custom Proxy', b'PROXY'), content)
        configs = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
        for document in read_yaml_files(configs).values():
            self.assertEqual(document['rules'][0], 'RULE-SET,priority-proxy-domain,Custom Proxy')
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        self.assertEqual(list(routing.matches('sub.priority.example')), [
            ('Custom Proxy', 'priority-proxy-domain'), ('DIRECT', 'allow-domain'),
            ('REJECT', 'reject-domain'), ('Custom Proxy', 'proxy-domain'),
        ])
        self.assertEqual(routing.route('sub.priority.example', personal=False), ('DIRECT', 'allow-domain'))
        self.assertEqual(routing.route('sub.exact.example'), (None, None))
        for boundary in ('notpriority.example', 'priority.example.invalid'):
            self.assertEqual(routing.route(boundary), (None, None))
        priority = (self.output / 'rules/priority-proxy-domain.yaml').read_text()
        self.assertIn('  # Anthropic\n', priority)
        self.assertIn('  # Primary\n', priority)
        self.assertIn('# Source: https://anthropic.example/source', priority)
        self.assertNotIn('https://primary.example/source', priority)
        self.assertNotIn('blackmatrix7/ios_rule_script', priority)
        self.assertIn('  - "exact.example"', priority)
        self.assertNotIn('  - "+.exact.example"', priority)

        # Removing the priority entries restores the previous routing buckets
        # and cleans up only the managed priority file.
        policy.write_text(json.dumps({'schema_version': 1, 'entries': []}))
        report = self.build(local_supplement=policy)
        self.assertFalse((self.output / 'rules/priority-proxy-domain.yaml').exists())
        self.assertEqual(report['rule_order'][0], 'allow-domain')
        for name, content in original.items():
            self.assertEqual((self.output / 'rules' / name).read_bytes(), content)

    def test_all_personal_layers_use_custom_policies_before_fixed_control(self):
        self.add_source('Allow', 'allow', ['DOMAIN-SUFFIX,priority.example'])
        path = self.local_policy(['DOMAIN,ai.priority.example'])
        manifest = json.loads(path.read_text())
        template = manifest['entries'][0]
        manifest['entries'] = [
            dict(template, name=group, group=group, rules=[f'DOMAIN,{host}.priority.example'])
            for group, host in (('priority-ai', 'ai'), ('priority-proxy', 'proxy'), ('priority-china', 'china'))
        ]
        path.write_text(json.dumps(manifest))
        report = self.build(local_supplement=path, ai_group='Research', proxy_group='Overseas',
                            china_group='Mainland')
        self.assertEqual(report['rule_order'][:4], [
            'priority-ai-domain', 'priority-proxy-domain', 'priority-china-domain', 'allow-domain',
        ])
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        for host, policy in (('ai', 'Research'), ('proxy', 'Overseas'), ('china', 'Mainland')):
            with self.subTest(host=host):
                domain = f'{host}.priority.example'
                self.assertEqual(routing.route(domain), (policy, f'priority-{host}-domain'))
                self.assertEqual(routing.route(domain, personal=False), ('DIRECT', 'allow-domain'))
        self.assertEqual(routing.route('time.apple.com'), ('DIRECT', 'infra-direct-domain'))
        self.assertEqual(routing.config['rules'][-2:], ['GEOIP,CN,Mainland', 'MATCH,Overseas'])
        guide = (self.output / 'docs/policy-groups.md').read_text().splitlines()
        for policy in ('Research', 'Overseas', 'Mainland', 'DIRECT', 'REJECT'):
            with self.subTest(policy=policy):
                self.assertTrue(any(line.startswith(f'| {policy} |') for line in guide))
                self.assertIn(f'### {policy}', guide)

    def test_custom_priority_file_is_not_deleted_as_generated_output(self):
        self.build()
        custom = self.output / 'rules/priority-proxy-domain.yaml'
        content = b'# My personal unmanaged rules\npayload:\n  - "+.custom.example"\n'
        custom.write_bytes(content)
        self.build()
        self.assertEqual(custom.read_bytes(), content)

    def add_source(self, name, group, rules):
        relative = f'{name}/{name}_No_Resolve.yaml'
        path = self.source / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text('payload:\n' + ''.join('  - ' + json.dumps(rule) + '\n' for rule in rules))
        classification = json.loads(self.classification.read_text())
        classification['entries'][name] = {'source': relative, 'group': group, 'reason': 'Routing fixture'}
        self.classification.write_text(json.dumps(classification))

    def test_reviewed_allow_keyword_becomes_an_audited_suffix_only_in_its_source(self):
        keyword = 'DOMAIN-KEYWORD,service.example'
        self.add_source('Allow', 'allow', [keyword, 'DOMAIN-KEYWORD,unrelated'])
        self.add_source('Reject', 'reject', ['DOMAIN-SUFFIX,notservice.example'])
        self.set_rules(keyword, 'DOMAIN,other-service.example')
        classification = json.loads(self.classification.read_text())
        entry = classification['entries']['Allow']
        entry['keywords_as_suffixes'] = ['service.example']
        self.classification.write_text(json.dumps(classification))
        self.build()
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        self.assertEqual(routing.payloads['allow-classical'], ['DOMAIN-KEYWORD,unrelated'])
        self.assertEqual(routing.payloads['proxy-classical'], [keyword])
        self.assertEqual(routing.payloads['allow-domain'], ['+.service.example'])
        self.assertEqual(routing.route('api.service.example'), ('DIRECT', 'allow-domain'))
        self.assertEqual(routing.route('notservice.example'), ('REJECT', 'reject-domain'))
        self.assertEqual(routing.route('other-service.example'), ('PROXY', 'proxy-domain'))
        self.assertEqual(routing.route('service.example.invalid'), ('PROXY', 'proxy-classical'))
        audit = json.loads((self.output / 'source-audit.json').read_text())
        record = next(row for row in audit if row['directory'] == 'Allow')
        self.assertEqual(record['keywords_as_suffixes'], ['service.example'])
        self.assertEqual(record['sha256'], hashlib.sha256((self.source / entry['source']).read_bytes()).hexdigest())
        self.assertEqual(record['input_rule_count'], 2)

    def test_keyword_replacements_expand_in_order_and_preserve_source_audit(self):
        payload = ['DOMAIN-KEYWORD,service.example', 'DOMAIN-KEYWORD,brand',
                   'DOMAIN-KEYWORD,keep_me', 'DOMAIN,exact.example']
        self.add_source('Allow', 'allow', payload)
        self.add_source('Reject', 'reject', ['DOMAIN,ads-brand.example'])
        self.set_rules('DOMAIN-KEYWORD,brand')
        classification = json.loads(self.classification.read_text())
        entry = classification['entries']['Allow']
        entry.update(keywords_as_suffixes=['service.example'],
                     keyword_replacements={'brand': ['brand.example', 'assets.example']},
                     reviewed_keywords=['keep_me'])
        self.classification.write_text(json.dumps(classification))
        expected = ['DOMAIN-SUFFIX,service.example', 'DOMAIN-SUFFIX,brand.example',
                    'DOMAIN-SUFFIX,assets.example', 'DOMAIN-KEYWORD,keep_me', 'DOMAIN,exact.example']
        self.assertEqual(builder.narrow_allow_keywords('Allow', entry, payload), expected)
        self.assertEqual(reviewed_primary_rules(entry, payload), set(expected))
        report = self.build()
        self.assertEqual(report['by_group_input_count']['allow'], len(expected))
        audit = json.loads((self.output / 'source-audit.json').read_text())
        record = next(row for row in audit if row['directory'] == 'Allow')
        self.assertEqual(record['input_rule_count'], len(payload))
        for field in ('keywords_as_suffixes', 'keyword_replacements', 'reviewed_keywords'):
            self.assertEqual(record[field], entry[field])
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        for host in ('brand.example', 'api.brand.example', 'assets.example', 'api.assets.example'):
            self.assertEqual(routing.route(host), ('DIRECT', 'allow-domain'))
        self.assertEqual(routing.route('x-keep_me.example'), ('DIRECT', 'allow-classical'))
        self.assertEqual(routing.route('ads-brand.example'), ('REJECT', 'reject-domain'))
        self.assertEqual(routing.route('brand.example.invalid'), ('PROXY', 'proxy-classical'))
        self.assertEqual(routing.route('near-assets.example'), (None, None))

    def assert_invalid_review(self, entry, payload, message=None):
        with self.subTest(entry=entry):
            with self.assertRaisesRegex(ValueError, message or '.*'):
                builder.narrow_allow_keywords('Fixture', entry, payload)
            with self.assertRaisesRegex(AssertionError, message or '.*'):
                reviewed_primary_rules(entry, payload)

    def test_keyword_review_rejects_stale_or_malformed_conversions(self):
        payload = ['DOMAIN-KEYWORD,service.example']
        for group, domains in (('proxy', ['service.example']), ('allow', ['missing.example']),
                               ('allow', ['service.example'] * 2), ('allow', 'service.example'),
                               ('allow', ['example']), ('allow', ['-bad.example']), ('allow', [])):
            entry = {'group': group, 'keywords_as_suffixes': domains}
            self.assert_invalid_review(entry, payload)

    def test_keyword_replacements_reject_invalid_targets_and_stale_keys(self):
        payload = ['DOMAIN-KEYWORD,brand']
        for targets in (None, [], 'brand.example', [None], [[]], ['brand.example'] * 2,
                        ['brand'], ['-bad.example'], ['brand.example', 'bad..example']):
            self.assert_invalid_review({'group': 'allow', 'keyword_replacements': {'brand': targets}}, payload)
        for replacements in (None, {}, [], ['brand'], {'missing': ['brand.example']}):
            self.assert_invalid_review({'group': 'allow', 'keyword_replacements': replacements}, payload)

    def test_keyword_reviews_reject_invalid_keys_and_non_allow_sources(self):
        for key in ('', ' brand', 'brand ', 'bad,key', 'two words', 'a/b', 'a*', '测试', None, 42):
            payload = ['DOMAIN-KEYWORD,' + str(key)]
            self.assert_invalid_review({'group': 'allow', 'keyword_replacements': {key: ['a.test']}}, payload)
            self.assert_invalid_review({'group': 'allow', 'reviewed_keywords': [key]}, payload)
        payload = ['DOMAIN-KEYWORD,brand']
        for reviewed in (None, [], 'brand', [[]], ['brand', 'brand'], ['missing']):
            self.assert_invalid_review({'group': 'allow', 'reviewed_keywords': reviewed}, payload)
        self.assert_invalid_review({'group': 'proxy', 'keyword_replacements': {'brand': ['a.test']}}, payload)
        self.assert_invalid_review({'group': 'china', 'reviewed_keywords': ['brand']}, payload)

    def test_keyword_review_categories_are_disjoint(self):
        payload = ['DOMAIN-KEYWORD,service.example']
        suffix = {'keywords_as_suffixes': ['service.example']}
        replacement = {'keyword_replacements': {'service.example': ['a.test']}}
        retained = {'reviewed_keywords': ['service.example']}
        routed = {'keyword_routes': {'service.example': {'group': 'apple', 'suffixes': ['service.example']}}}
        for overlap in (suffix | replacement, suffix | retained, replacement | retained,
                        routed | suffix, routed | replacement, routed | retained):
            self.assert_invalid_review({'group': 'allow', **overlap}, payload)

    def test_reviewed_keywords_require_full_source_coverage(self):
        payload = ['DOMAIN-KEYWORD,brand', 'DOMAIN-KEYWORD,keep', 'DOMAIN-KEYWORD,new',
                   'DOMAIN-KEYWORD,unknown']
        entry = {'group': 'allow', 'keyword_replacements': {'brand': ['brand.example']}}
        expected = ['DOMAIN-SUFFIX,brand.example', *payload[1:]]
        self.assertEqual(builder.narrow_allow_keywords('Allow', entry, payload), expected)
        self.assertEqual(reviewed_primary_rules(entry, payload), set(expected))
        entry['reviewed_keywords'] = ['keep']
        self.assert_invalid_review(entry, payload, 'Unreviewed.*new.*unknown')

    def test_apple_policy_references_preserve_exceptions_and_domain_before_ip_order(self):
        apple = ['DOMAIN-SUFFIX,apple.example', 'DOMAIN-SUFFIX,apple.com', 'DOMAIN-KEYWORD,apple-edge',
                 'IP-CIDR,192.0.2.0/24,no-resolve', 'PROCESS-NAME,AppleAgent']
        self.set_rules(*apple, 'DOMAIN,api.apple.example', 'DOMAIN-SUFFIX,other.example',
                       'DOMAIN-SUFFIX,cdn.example', 'IP-CIDR,198.51.100.0/24,no-resolve')
        self.add_source('AppleService', 'apple', apple)
        self.add_source('Direct', 'china', ['DOMAIN,api.apple.example', 'DOMAIN-SUFFIX,domestic.example'])
        self.add_source('Allow', 'allow', ['DOMAIN,safe.apple.example'])
        self.add_source('Reject', 'reject', ['DOMAIN,ads.apple.example', 'DOMAIN,blocked.time.apple.com'])
        self.add_source('Priority', 'china-priority', ['DOMAIN,download.apple.example'])
        policy = self.local_policy(['DOMAIN,chosen.apple.example', 'DOMAIN,chosen.time.apple.com'])
        manifest = json.loads(policy.read_text())
        manifest['entries'][0]['group'] = 'priority-proxy'
        policy.write_text(json.dumps(manifest))
        report = self.build('https://example.test/rules', policy, 'Custom Proxy', 'Fruit Choice')
        time_rules = ['DOMAIN-SUFFIX,time.apple.com,DIRECT', 'DOMAIN-SUFFIX,time.asia.apple.com,DIRECT']
        self.assertEqual(report['apple_time_direct_rules'], time_rules)
        configs = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
        for document in read_yaml_files(configs).values():
            self.assertNotIn('proxy-groups', document)
            self.assertIn('RULE-SET,apple-domain,Fruit Choice', document['rules'])
            rules = document['rules']
            position = rules.index('RULE-SET,apple-domain,Fruit Choice')
            self.assertEqual(rules[position - 2:position],
                             ['RULE-SET,infra-direct-domain,DIRECT', 'RULE-SET,china-priority-domain,China'])
            self.assertTrue(all(rule not in rules for rule in time_rules))
        self.assertEqual(report['apple_group'], 'Fruit Choice')
        self.assertEqual({name for name in report['providers'] if name.startswith('apple-')},
                         {'apple-domain', 'apple-ipcidr', 'apple-classical'})
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        self.assertEqual(set(routing.payloads['proxy-domain']), {'+.other.example', '+.cdn.example'})
        self.assertFalse((self.output / 'rules/proxy-classical.yaml').exists())
        self.assertFalse((self.output / 'rules/china-ipcidr.yaml').exists())
        for host, address, expected in (
            ('apple.example', None, 'Fruit Choice'),
            ('api.apple.example', None, 'Fruit Choice'),
            ('safe.apple.example', None, 'DIRECT'),
            ('ads.apple.example', None, 'REJECT'),
            ('download.apple.example', None, 'China'),
            ('chosen.apple.example', None, 'Custom Proxy'),
            ('chosen.time.apple.com', None, 'Custom Proxy'),
            ('blocked.time.apple.com', None, 'REJECT'),
            ('other.example', '192.0.2.1', 'Custom Proxy'),
            ('domestic.example', '192.0.2.1', 'China'),
            ('unlisted.example', '192.0.2.1', 'Fruit Choice'),
            ('unlisted.example', '198.51.100.1', 'Custom Proxy'),
            ('apple-edge.example', None, 'Fruit Choice'),
            ('apple-edge.cdn.example', None, 'Fruit Choice'),
            ('unrelated.cdn.example', None, 'Custom Proxy'),
            ('time.apple.com', None, 'DIRECT'),
            ('probe.time.apple.com', None, 'DIRECT'),
            ('time.asia.apple.com', None, 'DIRECT'),
            ('probe.time.asia.apple.com', None, 'DIRECT'),
            ('nottime.apple.com', None, 'Fruit Choice'),
            ('nottime.asia.apple.com', None, 'Fruit Choice'),
        ):
            with self.subTest(host=host, address=address):
                self.assertEqual(routing.route(host, address)[0], expected)
        for host in ('notapple.example', 'apple.example.invalid'):
            self.assertFalse(any(name and name.startswith('apple-') for _, name in routing.matches(host)))
        for host in ('time.apple.com.invalid', 'time.asia.apple.com.invalid'):
            self.assertEqual(routing.route(host), (None, None))

    def test_removing_apple_classification_removes_references_and_managed_files(self):
        rules = ['DOMAIN-SUFFIX,apple.example', 'IP-CIDR,192.0.2.0/24,no-resolve',
                 'DOMAIN-KEYWORD,apple-edge']
        self.add_source('AppleService', 'apple', rules)
        self.build('https://example.test/rules')
        self.add_source('AppleService', 'proxy', rules)
        report = self.build('https://example.test/rules')
        self.assertEqual(report['providers']['infra-direct-domain'], 2)
        self.assertEqual(len(report['apple_time_direct_rules']), 2)
        self.assertFalse(any(name.startswith('apple-') for name in report['providers']))
        self.assertEqual(list((self.output / 'rules').glob('apple-*.yaml')), [])
        configs = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
        for document in read_yaml_files(configs).values():
            self.assertNotIn('proxy-groups', document)
            self.assertFalse(any(rule.startswith('RULE-SET,apple-') for rule in document['rules']))
            for rule in ('DOMAIN-SUFFIX,time.apple.com,DIRECT', 'DOMAIN-SUFFIX,time.asia.apple.com,DIRECT'):
                self.assertNotIn(rule, document['rules'])
        self.assertIn('+.apple.example', (self.output / 'rules/proxy-domain.yaml').read_text())

    def test_apple_time_exceptions_precede_normal_domains_when_apple_only_has_ip_rules(self):
        self.add_source('AppleService', 'apple', ['IP-CIDR,192.0.2.0/24,no-resolve'])
        self.add_source('MicrosoftService', 'microsoft', ['DOMAIN-SUFFIX,microsoft.example'])
        self.add_source('Priority', 'china-priority', ['DOMAIN,download.example'])
        report = self.build('https://example.test/rules')
        time_rules = ['DOMAIN-SUFFIX,time.apple.com,DIRECT', 'DOMAIN-SUFFIX,time.asia.apple.com,DIRECT']
        self.assertEqual(report['apple_time_direct_rules'], time_rules)
        self.assertEqual({name for name in report['providers'] if name.startswith('apple-')}, {'apple-ipcidr'})
        self.assertTrue(all(name in report['providers'] for name in report['rule_order']))
        paths = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
        for document in read_yaml_files(paths).values():
            self.assertEqual(document['rules'][:3],
                             ['RULE-SET,infra-direct-domain,DIRECT', 'RULE-SET,china-priority-domain,China',
                              'RULE-SET,microsoft-domain,Microsoft'])

    def test_invalid_apple_policy_name_preserves_previous_build(self):
        self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,apple.example'])
        self.build()
        before = self.snapshot()
        for apple_group in ('DIRECT', 'REJECT', 'REJECT-DROP', '', ' Apple', 'Apple\n', 'Apple,Other'):
            with self.subTest(apple_group=apple_group), self.assertRaises(ValueError):
                self.build(apple_group=apple_group)
            self.assertEqual(self.snapshot(), before)

    def test_new_apple_network_classical_requires_review_before_publication(self):
        self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,apple.example'])
        self.build()
        before = self.snapshot()
        for rule in ('IP-ASN,714,no-resolve', 'IP-CIDR,192.0.2.0/24'):
            with self.subTest(rule=rule):
                self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,apple.example', rule])
                with self.assertRaisesRegex(ValueError, 'Apple classical'):
                    self.build()
                self.assertEqual(self.snapshot(), before)

    def test_two_service_policy_references_preserve_domains_and_remove_only_normal_duplicates(self):
        apple = ['DOMAIN-SUFFIX,apple.example', 'DOMAIN-KEYWORD,testflight',
                 'IP-CIDR,192.0.2.0/24,no-resolve', 'IP-CIDR6,2001:db8:1::/48,no-resolve']
        microsoft = ['DOMAIN-SUFFIX,microsoft.example', 'DOMAIN-SUFFIX,github.example',
                     'DOMAIN-KEYWORD,microsoft', 'PROCESS-NAME,OneDrive']
        self.add_source('AppleService', 'apple', apple)
        self.add_source('MicrosoftService', 'microsoft', microsoft)
        self.add_source('Allow', 'allow', ['DOMAIN,safe.microsoft.example'])
        self.add_source('Reject', 'reject', ['DOMAIN,ads.microsoft.example'])
        self.add_source('Priority', 'china-priority', ['DOMAIN,download.microsoft.example'])
        self.set_rules(*microsoft, 'DOMAIN-SUFFIX,other.example', 'IP-CIDR,198.51.100.0/24,no-resolve',
                       'IP-CIDR6,2001:db8:2::/48,no-resolve')
        report = self.build('https://example.test/rules', proxy_group='Custom Proxy',
                            apple_group='Fruit', microsoft_group='Work')
        paths = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
        for item in read_yaml_files(paths).values():
            self.assertNotIn('proxy-groups', item)
            self.assertIn('RULE-SET,apple-domain,Fruit', item['rules'])
            self.assertIn('RULE-SET,microsoft-domain,Work', item['rules'])
        self.assertEqual(report['microsoft_group'], 'Work')
        self.assertFalse((self.output / 'rules/proxy-classical.yaml').exists())
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        cases = [('microsoft.example', None, 'Work'), ('testflight.github.example', None, 'Work'),
                 ('microsoft.apple.example', None, 'Fruit'), ('my-microsoft.otherhost.example', None, 'Work'),
                 ('safe.microsoft.example', None, 'DIRECT'), ('ads.microsoft.example', None, 'REJECT'),
                 ('download.microsoft.example', None, 'China'),
                 ('other.example', '198.51.100.1', 'Custom Proxy'),
                 ('unknown.example', '198.51.100.1', 'Custom Proxy'),
                 (None, '2001:db8:1::7', 'Fruit'), (None, '2001:db8:2::7', 'Custom Proxy'),
                 ('other.example', '2001:db8:2::7', 'Custom Proxy'),
                 ('apple.example', '198.51.100.1', 'Fruit')]
        for host, address, expected in cases:
            with self.subTest(host=host, address=address):
                self.assertEqual(routing.route(host, address)[0], expected)
        apple_files = {p.name: p.read_bytes() for p in (self.output / 'rules').glob('apple-*.yaml')}
        self.add_source('MicrosoftService', 'proxy', microsoft)
        self.build(proxy_group='Custom Proxy', apple_group='Fruit', microsoft_group='Work')
        self.assertEqual(list((self.output / 'rules').glob('microsoft-*.yaml')), [])
        for name, content in apple_files.items():
            self.assertEqual((self.output / 'rules' / name).read_bytes(), content)
        path = self.output / 'stash-routing.yaml'
        config = read_yaml_files([path])[path]
        self.assertNotIn('proxy-groups', config)
        self.assertIn('RULE-SET,apple-domain,Fruit', config['rules'])
        self.assertFalse(any(rule.startswith('RULE-SET,microsoft-') for rule in config['rules']))

    def test_services_can_reference_shared_existing_policy_groups(self):
        self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,apple.example'])
        self.add_source('MicrosoftService', 'microsoft', ['DOMAIN-SUFFIX,microsoft.example'])
        for policy in ('PROXY', 'Shared Work'):
            with self.subTest(policy=policy):
                report = self.build('https://example.test/rules', apple_group=policy, microsoft_group=policy)
                self.assertEqual((report['apple_group'], report['microsoft_group']), (policy, policy))
                paths = [self.output / ('stash-routing' + suffix + '.yaml') for suffix in ('', '.inline', '.remote')]
                for item in read_yaml_files(paths).values():
                    self.assertNotIn('proxy-groups', item)
                    self.assertIn(f'RULE-SET,apple-domain,{policy}', item['rules'])
                    self.assertIn(f'RULE-SET,microsoft-domain,{policy}', item['rules'])

    def test_invalid_microsoft_policy_name_and_unreviewed_network_leave_outputs_unchanged(self):
        self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,apple.example'])
        self.add_source('MicrosoftService', 'microsoft', ['DOMAIN-SUFFIX,microsoft.example'])
        self.build()
        before = self.snapshot()
        for name in ('DIRECT', 'REJECT', 'REJECT-DROP', '', ' Microsoft', 'Work,Group', 'Work\n'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.build(microsoft_group=name)
            self.assertEqual(self.snapshot(), before)
        for rule in ('IP-ASN,64500,no-resolve', 'IP-CIDR,198.51.100.0/24'):
            self.add_source('MicrosoftService', 'microsoft', ['DOMAIN-SUFFIX,microsoft.example', rule])
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, 'Microsoft classical'):
                self.build()
            self.assertEqual(self.snapshot(), before)

    def test_malformed_normal_rules_cannot_be_hidden_by_service_extraction(self):
        self.add_source('AppleService', 'apple', ['DOMAIN-SUFFIX,microsoft.example',
                                                'IP-CIDR,198.51.100.0/24,no-resolve'])
        self.build()
        before = self.snapshot()
        for rule in ('DOMAIN,*.microsoft.example', 'DOMAIN-SUFFIX,*.microsoft.example',
                     'DOMAIN,-bad.microsoft.example', 'DOMAIN-SUFFIX,bad-.microsoft.example',
                     'DOMAIN,' + 'x' * 64 + '.microsoft.example',
                     'IP-CIDR6,198.51.100.0/24,no-resolve', 'IP-CIDR,198.51.100.1,no-resolve'):
            self.set_rules(rule)
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.build()
            self.assertEqual(self.snapshot(), before)

    def test_cn_audit_is_exact_and_keeps_domestic_and_regional_targets_distinct(self):
        self.add_source('Google', 'google', ['DOMAIN-SUFFIX,google.example', 'DOMAIN-SUFFIX,google.cn'])
        self.set_rules('DOMAIN-SUFFIX,media.cn', 'DOMAIN,local.中国', 'DOMAIN,local.中國')
        policy = self.root / 'foreign-cn-routing.json'
        contents = {'schema_version': 1, 'regional_rules': [], 'mainland_domains': [
            {'group': 'google-cn', 'domains': ['google.cn'], 'reason': 'Regional Google site'},
            {'group': 'china', 'domains': ['media.cn', 'local.xn--fiqs8s', 'local.xn--fiqz9s'],
             'reason': 'Domestic services from a mixed source'},
        ]}
        policy.write_text(json.dumps(contents))
        report = self.build(foreign_cn_policy=policy, google_cn_group='Regional Google', china_group='Mainland')
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        self.assertEqual(routing.route('maps.google.cn'), ('Regional Google', 'google-cn-domain'))
        self.assertEqual(routing.route('www.google.example'), ('Google', 'google-domain'))
        for host in ('api.media.cn', 'local.xn--fiqs8s', 'local.xn--fiqz9s'):
            self.assertEqual(routing.route(host), ('Mainland', 'china-domain'))
        self.assertEqual(report['foreign_cn_routing']['mainland_domains']['media.cn'], 'china')
        before = self.snapshot()
        self.set_rules('DOMAIN-SUFFIX,media.cn', 'DOMAIN,local.中国', 'DOMAIN,local.中國',
                       'DOMAIN,new.google.cn')
        with self.assertRaisesRegex(ValueError, r'unreviewed mainland domains: new\.google\.cn \(Service\)'):
            self.build(foreign_cn_policy=policy)
        self.assertEqual(self.snapshot(), before)
        self.set_rules('DOMAIN-SUFFIX,media.cn')
        with self.assertRaisesRegex(ValueError, 'stale mainland reviews'):
            self.build(foreign_cn_policy=policy)
        self.assertEqual(self.snapshot(), before)

    def test_cn_policy_rejects_duplicate_keys_unreviewed_scopes_and_symlinks(self):
        self.build()
        before = self.snapshot()
        path = self.root / 'foreign-cn-routing.json'
        for payload, expected in (
            ('{"schema_version":1,"schema_version":1,"mainland_domains":[],"regional_rules":[]}',
             'duplicate JSON key'),
            ('{"schema_version":true,"mainland_domains":[],"regional_rules":[]}', 'unsupported foreign CN'),
            ('{"schema_version":1,"mainland_domains":[{"group":"proxy","reason":"x","domains":["a.cn"]}],'
             '"regional_rules":[]}', 'invalid mainland_domains group'),
            ('{"schema_version":1,"mainland_domains":[],"regional_rules":[{"group":"google-cn","reason":"x",'
             '"rules":["DOMAIN-SUFFIX,a.cn"]}]}', 'invalid regional_rules value'),
        ):
            with self.subTest(payload=payload):
                path.write_text(payload)
                with self.assertRaisesRegex(ValueError, expected):
                    self.build(foreign_cn_policy=path)
                self.assertEqual(self.snapshot(), before)
        link = self.root / 'policy-link'
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, 'Cannot safely read policy'):
            self.build(foreign_cn_policy=link)
        self.assertEqual(self.snapshot(), before)

    def test_mainland_ipv4_and_ipv6_slices_leave_all_overseas_buckets(self):
        self.add_source('ChinaIPs', 'china', [
            'IP-CIDR,192.0.2.16/28,no-resolve', 'IP-CIDR6,2001:db8:1::/49,no-resolve',
        ])
        self.add_source('Apple', 'apple', ['IP-CIDR,192.0.2.0/27,no-resolve'])
        self.add_source('Google', 'google', ['IP-CIDR6,2001:db8:1::/48,no-resolve'])
        self.set_rules('IP-CIDR,192.0.2.0/26,no-resolve', 'IP-CIDR6,2001:db8::/47,no-resolve')
        self.build(china_group='Mainland')
        routing = RoutingChecks.read(self.output / 'stash-routing.yaml')
        for address, policy in (
            ('192.0.2.15', 'Apple'), ('192.0.2.16', 'Mainland'), ('192.0.2.31', 'Mainland'),
            ('192.0.2.32', 'PROXY'), ('2001:db8:1:7fff::1', 'Mainland'),
            ('2001:db8:1:8000::1', 'Google'), ('2001:db8::1', 'PROXY'),
        ):
            with self.subTest(address=address):
                self.assertEqual(routing.route(address=address)[0], policy)

    def test_switching_from_remote_to_local_removes_old_remote_config(self):
        self.build('https://example.test/rules')
        remote = self.output / 'stash-routing.remote.yaml'
        self.assertIn('https://example.test/rules', remote.read_text())
        self.build()
        self.assertFalse(remote.exists())
        self.assertNotIn('url:', (self.output / 'stash-routing.yaml').read_text())

    def test_legacy_generated_outputs_are_removed_after_language_migration(self):
        self.build()
        stale = {
            'rules/reject-domain.yaml': '# reject-domain\uff1a old rules\n# \u6765\u6e90\uff1ablackmatrix7/ios_rule_script\uff1b\npayload: []\n',
            'rules/proxy-priority-domain.yaml': '# proxy-priority-domain\uff1a old rules\n' + builder.LEGACY_PRIORITY_ATTRIBUTION + '\npayload: []\n',
            'stash-routing.remote.yaml': builder.LEGACY_CONFIG_HEADER + '\n' + builder.LEGACY_REMOTE_MARKER + '\nmode: rule\n',
            builder.LEGACY_USAGE_NAME: builder.LEGACY_USAGE_HEADER + builder.LEGACY_USAGE_OWNER + '\n',
        }
        for relative, content in stale.items():
            (self.output / relative).write_text(content)
        self.build()
        self.assertTrue((self.output / 'USAGE.txt').is_file())
        for relative in stale:
            self.assertFalse((self.output / relative).exists(), relative)

    def test_custom_files_including_unused_reserved_names_are_preserved(self):
        self.build()
        custom = {
            'rules/custom.yaml': b'payload:\n  - "custom.example"\n',
            'rules/reject-domain.yaml': b'# reject-domain: my own list\npayload: []\n',
            'stash-routing.remote.yaml': b'# My custom remote configuration\nmode: direct\n',
            builder.LEGACY_USAGE_NAME: (builder.LEGACY_USAGE_HEADER + 'Personal notes; not generated.\n').encode(),
            'notes.txt': b'keep my notes\n',
        }
        for relative, content in custom.items():
            (self.output / relative).write_bytes(content)
        self.set_rules('DOMAIN-KEYWORD,second')
        self.build()
        self.assertFalse((self.output / 'rules/proxy-domain.yaml').exists())
        for relative, content in custom.items():
            self.assertEqual((self.output / relative).read_bytes(), content, relative)

    def test_invalid_source_does_not_delete_or_overwrite_previous_outputs(self):
        self.build('https://example.test/rules')
        before = self.snapshot()
        self.set_rules('UNSUPPORTED,example.test')
        with self.assertRaisesRegex(ValueError, 'Unsupported rule kind'):
            self.build()
        self.assertEqual(self.snapshot(), before)

    def test_late_preparation_failure_leaves_previous_outputs_unchanged(self):
        self.build('https://example.test/rules')
        before = self.snapshot()
        self.set_rules('DOMAIN-KEYWORD,second')
        with patch.object(builder, 'render_readme', side_effect=ValueError('preparation failed')):
            with self.assertRaisesRegex(ValueError, 'preparation failed'):
                self.build()
        self.assertEqual(self.snapshot(), before)

    def test_write_failure_does_not_start_stale_cleanup(self):
        self.build('https://example.test/rules')
        before = self.snapshot()
        self.set_rules('DOMAIN-KEYWORD,second')
        with patch.object(builder.os, 'replace', side_effect=OSError('write failed')):
            with self.assertRaisesRegex(OSError, 'write failed'):
                self.build()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(self.output.rglob('.build-*')), [])

    def test_stale_symlink_is_rejected_without_touching_its_target(self):
        self.build()
        stale = self.output / 'rules/proxy-domain.yaml'
        outside = self.root / 'keep-outside.yaml'
        outside.write_text('keep outside data\n')
        stale.unlink()
        stale.symlink_to(outside)
        before = self.snapshot()
        self.set_rules('DOMAIN-KEYWORD,second')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.build()
        self.assertEqual(outside.read_text(), 'keep outside data\n')
        self.assertEqual(self.snapshot(), before)

    def test_rules_directory_symlink_and_unknown_paths_are_rejected(self):
        self.output.mkdir()
        outside = self.root / 'outside-rules'
        outside.mkdir()
        marker = outside / 'marker.txt'
        marker.write_text('keep outside directory\n')
        (self.output / 'rules').symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.build()
        self.assertEqual(list(outside.iterdir()), [marker])
        self.assertFalse((self.output / 'report.json').exists())
        for relative in ('rules/../marker.txt', '../outside-rules/marker.txt', '/tmp/elsewhere'):
            with self.assertRaisesRegex(ValueError, 'Not a managed build output'):
                builder.managed_output_path(self.output, relative)


if __name__ == '__main__':
    unittest.main(verbosity=2)
