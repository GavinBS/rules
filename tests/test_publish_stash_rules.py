#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Tests for publication safety, stale-file handling, and stable rebuilds."""
from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/publish_stash_rules.py'
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location('publish_stash_rules', SCRIPT)
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)
VERIFY_SPEC = importlib.util.spec_from_file_location('independent_stash_verifier', Path(__file__).with_name('test_stash_rules.py'))
verifier = importlib.util.module_from_spec(VERIFY_SPEC)
VERIFY_SPEC.loader.exec_module(verifier)


class PublicationTests(unittest.TestCase):
    def publish(self, args):
        defaults = argparse.ArgumentParser()
        publisher.add_policy_arguments(defaults)
        for name, value in vars(defaults.parse_args([])).items():
            if not hasattr(args, name):
                setattr(args, name, value)
        return publisher.publish(args)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='test-stash-publication-')
        self.root = Path(self.temporary.name)
        self.stage = self.root / 'stage'
        self.output = self.root / 'repo'
        (self.stage / 'rules').mkdir(parents=True)
        self.report = {'rule_order': ['proxy-ipcidr'], 'generated_at': '2026-01-01T00:00:00+08:00', 'source_commit': 'a' * 40,
                       'provider_count': 1, 'providers': {'proxy-ipcidr': 1}}
        self.write_stage()

    def tearDown(self):
        self.temporary.cleanup()

    def write_stage(self):
        (self.stage / 'rules/proxy-ipcidr.yaml').write_text(
            '# ../source-audit.json\npayload:\n  - "192.0.2.0/24"\n')
        (self.stage / 'stash-routing.remote.yaml').write_text('mode: rule\n')
        self.report['rule_order'] = [name for name in verifier.ORDER if name in self.report['providers']]
        (self.stage / 'report.json').write_text(json.dumps(self.report))
        (self.stage / 'source-audit.json').write_text('[{"directory":"sample"}]')
        (self.stage / 'UPSTREAM-LICENSE.txt').write_text('upstream license\n')

    def collect(self, **options):
        with redirect_stderr(io.StringIO()) as self.publication_stderr:
            return publisher.assemble_publication(self.stage, self.output, 'GavinBS/rules', 'main', 'PASS\n', **options)

    def domain_stage(self, count=40):
        names = ('reject-domain', 'china-domain')
        self.report['providers'].update({name: count for name in names})
        self.report.update(provider_count=3, provider_entries_after_compaction=2 * count + 1,
                           rule_order=['reject-domain', 'proxy-ipcidr', 'china-domain'], notes=[],
                           annotation_sections={name: [{'sources': ['Service'], 'merged': False, 'entries': count}]
                                                for name in names})
        self.write_stage()
        self.report['rule_order'] = ['reject-domain', 'proxy-ipcidr', 'china-domain']
        (self.stage / 'report.json').write_text(json.dumps(self.report))
        for name in names:
            content = (f'# {name} | {count} rules\n# Source: sample; audit: ../source-audit.json\n'
                       f'payload:\n  # Service\n  # {count} rules\n')
            content += ''.join('  - ' + json.dumps(f'+.host-{index:04}.{name}.example') + '\n'
                               for index in range(count))
            (self.stage / f'rules/{name}.yaml').write_text(content)
        base_url = publisher.raw_base_url('GavinBS/rules', 'main')
        lines = ['# Configuration.', 'mode: rule', '', 'rule-providers:']
        for name in self.report['providers']:
            lines += [f'  {name}:', f'    behavior: {name.rsplit("-", 1)[-1]}', '    format: yaml',
                      f'    url: "{base_url}/{name}.yaml"', '    interval: 86400', '']
        lines += ['rules:', '  - "DOMAIN,time.example,DIRECT" # Keep this exception.']
        for name in self.report['rule_order']:
            policy = 'REJECT' if name.startswith('reject-') else 'China' if name.startswith('china-') else 'Custom Proxy'
            option = ',no-resolve' if name.endswith('-ipcidr') else ''
            lines.append('  - ' + json.dumps(f'RULE-SET,{name},{policy}{option}') + ' # Keep comments inline.')
        lines.append('  - "MATCH,Custom Proxy" # Default policy.')
        (self.stage / 'stash-routing.remote.yaml').write_text('\n'.join(lines) + '\n')
        return base_url

    def test_domain_shards_preserve_payload_order_annotations_and_routing(self):
        self.domain_stage()
        files, report = self.collect(domain_max_rules=7)
        self.assertEqual(set(report['provider_shards']), {'china-domain', 'reject-domain'})
        self.assertEqual(sum(report['providers'].values()), self.report['provider_entries_after_compaction'])
        self.assertEqual(report['provider_count'], len(report['providers']))
        for logical, parts in report['provider_shards'].items():
            self.assertGreater(len(parts), 1)
            self.assertNotIn(f'rules/{logical}.yaml', files)
            for part in parts:
                self.assertLessEqual(report['providers'][part], 7)
                self.assertEqual(sum(s['entries'] for s in report['annotation_sections'][part]), report['providers'][part])
                self.assertIn(b'  # Service\n', files[f'rules/{part}.yaml'])
                self.assertIn(f'RULE-SET,{part},'.encode(), files['stash.yaml'])
        self.assertIn(b'RULE-SET,proxy-ipcidr,Custom Proxy,no-resolve', files['stash.yaml'])
        self.assertIn(b'DOMAIN,time.example,DIRECT', files['stash.yaml'])
        self.assertIn(b'# Keep comments inline.', files['stash.yaml'])
        self.assertIn(b'MATCH,Custom Proxy', files['stash.yaml'])
        readme = files['README.md'].decode()
        body = 'rule-providers:' + files['stash.yaml'].decode().split('rule-providers:', 1)[1]
        self.assertEqual(readme, '```yaml\n' + body.rstrip() + '\n```\n')
        self.assertIn(b'PASS publication shards:', files['reports/validation.txt'])
        publisher.apply_publication(self.output, files)
        self.report['generated_at'] = '2026-02-02T02:02:02+08:00'
        (self.stage / 'report.json').write_text(json.dumps(self.report))
        self.assertEqual(self.collect(domain_max_rules=7)[0], files)

    def test_unsharded_domain_capacity_warning_reaches_console_and_validation_report(self):
        self.report['providers']['proxy-domain'] = 9
        self.report['provider_count'] = 2
        self.write_stage()
        (self.stage / 'rules/proxy-domain.yaml').write_text(
            'payload:\n' + ''.join(f'  - "+.proxy-{i}.example"\n' for i in range(9)))
        files, report = self.collect(domain_max_rules=10)
        self.assertEqual(report['provider_shards'], {})
        warning = self.publication_stderr.getvalue()
        self.assertIn('WARNING domain shard capacity: proxy-domain has 9/10 rules', warning)
        self.assertEqual(files['reports/validation.txt'], b'PASS\n' + warning.encode())

    def test_independent_shard_verifier_rejects_payload_and_config_mutations(self):
        base_url = self.domain_stage()
        files, report = self.collect(domain_max_rules=7)
        shards = report['provider_shards']
        originals = {name: (self.stage / f'rules/{name}.yaml').read_bytes() for name in shards}
        before = (self.stage / 'stash-routing.remote.yaml').read_bytes()
        part = shards['china-domain'][0]
        for mutation in ('lost-rule', 'changed-rule', 'wrong-policy', 'wrong-url', 'reordered-parts', 'rule-limit'):
            changed = dict(files)
            path = f'rules/{part}.yaml'
            if mutation == 'lost-rule':
                lines = changed[path].splitlines(keepends=True)
                index = next(i for i, line in enumerate(lines) if line.startswith(b'  - '))
                del lines[index]
                changed[path] = b''.join(lines)
            elif mutation == 'changed-rule':
                changed[path] = changed[path].replace(b'host-0000', b'host-9999', 1)
            elif mutation == 'wrong-policy':
                changed['stash.yaml'] = changed['stash.yaml'].replace(f'RULE-SET,{part},China'.encode(), f'RULE-SET,{part},REJECT'.encode())
            elif mutation == 'wrong-url':
                changed['stash.yaml'] = changed['stash.yaml'].replace(f'/{part}.yaml'.encode(), b'/wrong.yaml')
            elif mutation == 'reordered-parts':
                second = shards['china-domain'][1]
                text = changed['stash.yaml'].decode()
                first_rule, second_rule = f'RULE-SET,{part},China', f'RULE-SET,{second},China'
                text = text.replace(first_rule, '__SWAP__').replace(second_rule, first_rule).replace('__SWAP__', second_rule)
                changed['stash.yaml'] = text.encode()
            with self.subTest(mutation=mutation), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                publisher.verify_domain_shards(before, changed, shards, originals, base_url, 6 if mutation == 'rule-limit' else 7)

    def test_shards_keep_overlapping_routes_in_order_and_exact_hosts_narrow(self):
        self.domain_stage(count=4)
        for name, values in (
            ('reject-domain', ['+.blocked.example', 'other.example', '+.shared.example', 'exact.example']),
            ('china-domain', ['+.shared.example', 'first.example', '+.late.example', 'last.example']),
        ):
            path = self.stage / f'rules/{name}.yaml'
            header = path.read_text().split('  - ', 1)[0]
            path.write_text(header + ''.join('  - ' + json.dumps(value) + '\n' for value in values))
        files, _ = self.collect(domain_max_rules=2)
        self.assertIn('china-domain-002 has 2/2 rules', self.publication_stderr.getvalue())
        self.assertNotIn('china-domain-001', self.publication_stderr.getvalue())
        publisher.apply_publication(self.output, files)
        (self.output / 'rules/unmanaged.yaml').write_text('unrelated: true\n')
        routing = verifier.RoutingChecks.read(self.output / 'stash.yaml')
        self.assertEqual(list(routing.matches('time.example', '192.0.2.1')), [
            ('DIRECT', None), ('Custom Proxy', 'proxy-ipcidr'),
        ])
        for host in ('child.time.example', 'nottime.example', 'time.example.invalid'):
            self.assertEqual(routing.route(host), (None, None))
        self.assertEqual(list(routing.matches('api.shared.example', '192.0.2.1')), [
            ('REJECT', 'reject-domain-002'), ('Custom Proxy', 'proxy-ipcidr'), ('China', 'china-domain-001'),
        ])
        self.assertEqual(routing.route('api.blocked.example'), ('REJECT', 'reject-domain-001'))
        self.assertEqual(routing.route('exact.example'), ('REJECT', 'reject-domain-002'))
        self.assertEqual(routing.route('sub.exact.example'), (None, None))
        self.assertEqual(routing.route('api.late.example'), ('China', 'china-domain-002'))
        self.assertEqual(routing.config['rules'][-1], 'MATCH,Custom Proxy')

    def test_shard_migration_and_shrink_cleanup_leave_unowned_files_alone(self):
        self.domain_stage()
        original, _ = self.collect(domain_max_rules=100000)
        publisher.apply_publication(self.output, original)
        sentinel = self.output / 'rules/china-domain-999.yaml'
        sentinel.write_text('user-owned file\n')
        split, report = self.collect(domain_max_rules=7)
        check = publisher.apply_publication(self.output, split, check=True)
        self.assertEqual(check['removed'], ['rules/china-domain.yaml', 'rules/reject-domain.yaml'])
        self.assertTrue((self.output / 'rules/china-domain.yaml').exists())
        publisher.apply_publication(self.output, split)
        self.assertFalse((self.output / 'rules/china-domain.yaml').exists())
        smaller, _ = self.collect(domain_max_rules=14)
        expected = sorted(set(split) - set(smaller))
        self.assertEqual(publisher.apply_publication(self.output, smaller, check=True)['removed'], expected)
        publisher.apply_publication(self.output, smaller)
        self.assertEqual(sentinel.read_text(), 'user-owned file\n')

    def test_edited_stale_shard_blocks_all_changes_before_publication(self):
        self.domain_stage(count=4)
        split, _ = self.collect(domain_max_rules=2)
        publisher.apply_publication(self.output, split)
        smaller, _ = self.collect(domain_max_rules=4)
        stale = self.output / 'rules/reject-domain-002.yaml'
        stale.write_bytes(b'local edits\n')

        def snapshot():
            return {path: path.read_bytes() for path in self.output.rglob('*') if path.is_file()}

        before = snapshot()
        for check in (True, False):
            with self.subTest(check=check):
                with self.assertRaisesRegex(ValueError, 'reject-domain-002.yaml.*SHA-256'):
                    publisher.apply_publication(self.output, smaller, check=check)
                self.assertEqual(snapshot(), before)

    def test_shard_growth_refuses_unowned_files_before_any_write(self):
        self.domain_stage(count=4)
        original, _ = self.collect(domain_max_rules=2)
        publisher.apply_publication(self.output, original)
        self.domain_stage(count=5)
        expanded, _ = self.collect(domain_max_rules=2)
        def snapshot():
            return {p: p.read_bytes() for p in self.output.rglob('*') if p.is_file()}

        for provider in ('china', 'reject'):
            relative = f'rules/{provider}-domain-003.yaml'
            self.assertNotIn(relative, original)
            for content in (b'private rules\n', expanded[relative]):
                (self.output / relative).write_bytes(content)
                before = snapshot()
                for check in (True, False):
                    with self.subTest(provider=provider, check=check, identical=content == expanded[relative]):
                        with patch.object(publisher, 'atomic_write') as write:
                            with self.assertRaisesRegex(ValueError, f'unowned file {relative}: not tracked'):
                                publisher.apply_publication(self.output, expanded, check=check)
                            write.assert_not_called()
                        self.assertEqual(snapshot(), before)
            (self.output / relative).unlink()

    def test_new_path_is_rechecked_immediately_before_writing(self):
        files, _ = self.collect()
        publisher.apply_publication(self.output, files)
        new = self.output / 'rules/reject-domain-011.yaml'
        files['rules/reject-domain-011.yaml'] = b'new shard\n'
        files['rules/proxy-ipcidr.yaml'] = b'updated existing provider\n'
        with patch.object(publisher, 'atomic_write', side_effect=lambda path, data: new.write_bytes(b'mine\n')) as write:
            with self.assertRaisesRegex(ValueError, 'unowned file rules/reject-domain-011.yaml'):
                publisher.apply_publication(self.output, files)
            write.assert_called_once_with(self.output / 'rules/proxy-ipcidr.yaml', b'updated existing provider\n')
        self.assertEqual(new.read_bytes(), b'mine\n')

    def test_stale_file_hash_is_rechecked_after_writes(self):
        files, _ = self.collect()
        publisher.apply_publication(self.output, files)
        stale = self.output / 'rules/proxy-ipcidr.yaml'
        smaller = dict(files)
        del smaller['rules/proxy-ipcidr.yaml']
        smaller['stash.yaml'] = b'new config\n'
        with patch.object(publisher, 'atomic_write', side_effect=lambda *_: stale.write_bytes(b'edited\n')):
            with self.assertRaisesRegex(ValueError, 'proxy-ipcidr.yaml.*SHA-256'):
                publisher.apply_publication(self.output, smaller)
        self.assertEqual(stale.read_bytes(), b'edited\n')

    def test_numbered_publication_paths_are_limited_to_two_domain_buckets(self):
        for name in ('china-domain-001', 'reject-domain-099', 'china-domain-1000'):
            self.assertEqual(publisher.managed_path(self.output, f'rules/{name}.yaml'), self.output / f'rules/{name}.yaml')
        for name in ('china-domain-000', 'china-domain-1', 'china-domain-0001', 'apple-domain-001', 'proxy-domain-001', 'direct-ipcidr-001'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                publisher.managed_path(self.output, f'rules/{name}.yaml')

    def write_config_pair(self):
        base_url = 'https://raw.githubusercontent.com/GavinBS/rules/main/rules'
        rules = ['RULE-SET,proxy-domain,PROXY',
                 'RULE-SET,direct-ipcidr,DIRECT,no-resolve', 'MATCH,PROXY']
        local = {
            'mode': 'rule',
            'rules': rules,
            'rule-providers': {
                'proxy-domain': {'behavior': 'domain', 'format': 'yaml',
                                 'path': './rules/stash-optimized/proxy-domain.yaml'},
                'direct-ipcidr': {'behavior': 'ipcidr', 'format': 'yaml',
                                  'path': './rules/stash-optimized/direct-ipcidr.yaml'},
            },
        }
        remote = {
            'mode': 'rule',
            'rules': rules,
            'rule-providers': {
                'proxy-domain': {'behavior': 'domain', 'format': 'yaml',
                                 'url': base_url + '/proxy-domain.yaml', 'interval': 86400},
                'direct-ipcidr': {'behavior': 'ipcidr', 'format': 'yaml',
                                  'url': base_url + '/direct-ipcidr.yaml', 'interval': 86400},
            },
        }
        # JSON is valid YAML; these fixtures exercise the actual Ruby reader.
        (self.stage / 'stash-routing.yaml').write_text(json.dumps(local))
        (self.stage / 'stash-routing.remote.yaml').write_text(json.dumps(remote))
        return base_url, remote

    def test_github_urls_are_directory_scoped(self):
        self.assertEqual(publisher.raw_base_url('GavinBS/rules', 'main'),
                         'https://raw.githubusercontent.com/GavinBS/rules/main/rules')
        for repo, branch in [('owner/repo/extra', 'main'), ('owner/repo', '../private'),
                             ('owner/repo', 'main?query=x'), ('https://github.com/a/b', 'main')]:
            with self.assertRaises(ValueError):
                publisher.raw_base_url(repo, branch)

    def test_remote_config_accepts_url_only_providers_with_local_paths(self):
        base_url, _ = self.write_config_pair()
        paths = [self.stage / 'stash-routing.yaml', self.stage / 'stash-routing.remote.yaml']
        before = [path.read_bytes() for path in paths]
        publisher.verify_remote_config(self.stage, base_url)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_remote_config_rejects_wrong_order_url_and_unexpected_path(self):
        base_url, original = self.write_config_pair()
        for mutation in ('rule-order', 'url', 'path'):
            with self.subTest(mutation=mutation):
                remote = deepcopy(original)
                if mutation == 'rule-order':
                    remote['rules'][0], remote['rules'][1] = remote['rules'][1], remote['rules'][0]
                elif mutation == 'url':
                    remote['rule-providers']['proxy-domain']['url'] = base_url + '/direct-ipcidr.yaml'
                else:
                    remote['rule-providers']['proxy-domain']['path'] = './rules/stash-optimized/proxy-domain.yaml'
                (self.stage / 'stash-routing.remote.yaml').write_text(json.dumps(remote))
                with self.assertRaises(ValueError):
                    publisher.verify_remote_config(self.stage, base_url)

    def test_remote_config_preserves_both_service_selectors_and_all_other_options(self):
        base_url, original = self.write_config_pair()
        selector = [{'name': name, 'type': 'select', 'proxies': ['Custom Proxy', 'DIRECT']}
                    for name in ('Apple', 'Microsoft')]
        local_path = self.stage / 'stash-routing.yaml'
        remote_path = self.stage / 'stash-routing.remote.yaml'
        local = json.loads(local_path.read_text())
        local['proxy-groups'] = selector
        original['proxy-groups'] = deepcopy(selector)
        local_path.write_text(json.dumps(local))
        remote_path.write_text(json.dumps(original))
        publisher.verify_remote_config(self.stage, base_url)

        for index, service in enumerate(('Apple', 'Microsoft')):
            for mutation in ('name', 'type', 'choices', 'missing-group', 'missing', 'extra-option'):
                with self.subTest(service=service, mutation=mutation):
                    remote = deepcopy(original)
                    if mutation == 'name':
                        remote['proxy-groups'][index]['name'] = 'Different ' + service
                    elif mutation == 'type':
                        remote['proxy-groups'][index]['type'] = 'fallback'
                    elif mutation == 'choices':
                        remote['proxy-groups'][index]['proxies'].reverse()
                    elif mutation == 'missing-group':
                        del remote['proxy-groups'][index]
                    elif mutation == 'missing':
                        del remote['proxy-groups']
                    else:
                        remote['dns'] = {'enable': True}
                    remote_path.write_text(json.dumps(remote))
                    with self.assertRaisesRegex(ValueError, 'routing behavior'):
                        publisher.verify_remote_config(self.stage, base_url)

    def test_only_split_files_are_published_and_manifest_hashes_match(self):
        (self.stage / 'stash-routing.inline.yaml').write_text('do not publish\n')
        (self.stage / 'private-note.txt').write_text('do not publish\n')
        files, report = self.collect()
        self.assertEqual(set(files), {'rules/proxy-ipcidr.yaml', 'stash.yaml', 'README.md',
                         'reports/source-audit.json', 'reports/report.json', 'reports/validation.txt',
                         'reports/publish-manifest.json', 'UPSTREAM-LICENSE.txt', 'docs/policy-groups.md'})
        self.assertIn(b'../reports/source-audit.json', files['rules/proxy-ipcidr.yaml'])
        result = publisher.apply_publication(self.output, files)
        self.assertEqual(len(result['changed']), len(files))
        manifest = json.loads((self.output / publisher.MANIFEST).read_text())
        for relative, checksum in manifest['files'].items():
            self.assertEqual(checksum, publisher.hashlib.sha256((self.output / relative).read_bytes()).hexdigest())

    def test_no_change_retains_timestamp_and_file_mtimes(self):
        initial, report = self.collect()
        publisher.apply_publication(self.output, initial)
        before = {p.relative_to(self.output): p.stat().st_mtime_ns for p in self.output.rglob('*') if p.is_file()}
        self.report['generated_at'] = '2026-02-02T02:02:02+08:00'
        self.write_stage()
        rebuilt, report = self.collect()
        self.assertEqual(report['generated_at'], '2026-01-01T00:00:00+08:00')
        self.assertEqual(rebuilt, initial)
        result = publisher.apply_publication(self.output, rebuilt)
        self.assertEqual(result['changed'], [])
        self.assertEqual(result['removed'], [])
        after = {p.relative_to(self.output): p.stat().st_mtime_ns for p in self.output.rglob('*') if p.is_file()}
        self.assertEqual(before, after)

    def test_priority_domain_file_can_be_published_and_safely_removed(self):
        relative = 'rules/priority-proxy-domain.yaml'
        self.report['provider_count'] = 2
        self.report['providers']['priority-proxy-domain'] = 1
        self.write_stage()
        (self.stage / relative).write_text('payload:\n  - "+.priority.example"\n')
        first, _ = self.collect()
        self.assertIn(relative, first)
        publisher.apply_publication(self.output, first)
        manifest = json.loads((self.output / publisher.MANIFEST).read_text())
        self.assertEqual(manifest['files'][relative], publisher.hashlib.sha256(first[relative]).hexdigest())
        ordinary_before = (self.output / 'rules/proxy-ipcidr.yaml').read_bytes()

        del self.report['providers']['priority-proxy-domain']
        self.report['provider_count'] = 1
        (self.stage / relative).unlink()
        self.write_stage()
        smaller, _ = self.collect()
        checked = publisher.apply_publication(self.output, smaller, check=True)
        self.assertEqual(checked['removed'], [relative])
        self.assertTrue((self.output / relative).is_file())
        result = publisher.apply_publication(self.output, smaller)
        self.assertEqual(result['removed'], [relative])
        self.assertFalse((self.output / relative).exists())
        self.assertEqual((self.output / 'rules/proxy-ipcidr.yaml').read_bytes(), ordinary_before)

    def test_priority_file_management_does_not_accept_non_domain_buckets(self):
        self.assertEqual(publisher.managed_path(self.output, 'rules/priority-proxy-domain.yaml'),
                         self.output / 'rules/priority-proxy-domain.yaml')
        for relative in ('rules/priority-proxy-ipcidr.yaml', 'rules/priority-proxy-classical.yaml'):
            with self.subTest(relative=relative), self.assertRaisesRegex(ValueError, 'Not a managed publication path'):
                publisher.managed_path(self.output, relative)
        self.assertFalse(self.output.exists())

    def test_apple_files_publish_repeat_without_changes_and_are_safely_removed(self):
        self.assert_service_file_lifecycle('apple')

    def test_microsoft_file_lifecycle_preserves_apple_publication(self):
        self.assert_service_file_lifecycle('microsoft', sibling='apple')

    def assert_service_file_lifecycle(self, service, sibling=None):
        payloads = {
            f'{service}-domain': f'+.{service}.example',
            f'{service}-classical': f'DOMAIN-KEYWORD,{service}',
        }
        if service in ('apple', 'google'):
            payloads[f'{service}-ipcidr'] = '192.0.2.0/24'
        if sibling is not None:
            self.report['providers'][f'{sibling}-domain'] = 1
            (self.stage / f'rules/{sibling}-domain.yaml').write_text(f'payload:\n  - "+.{sibling}.example"\n')
        self.report['providers'].update({name: 1 for name in payloads})
        self.report['provider_count'] = len(self.report['providers'])
        self.write_stage()
        for name, rule in payloads.items():
            (self.stage / f'rules/{name}.yaml').write_text('payload:\n  - ' + json.dumps(rule) + '\n')
        first, _ = self.collect()
        publisher.apply_publication(self.output, first)
        manifest = json.loads(first[publisher.MANIFEST])
        for name in payloads:
            relative = f'rules/{name}.yaml'
            self.assertEqual(manifest['files'][relative], publisher.hashlib.sha256(first[relative]).hexdigest())
        before = {path.relative_to(self.output): path.stat().st_mtime_ns
                  for path in self.output.rglob('*') if path.is_file()}

        self.report['generated_at'] = '2026-02-02T02:02:02+08:00'
        self.write_stage()
        rebuilt, _ = self.collect()
        self.assertEqual(rebuilt, first)
        result = publisher.apply_publication(self.output, rebuilt)
        self.assertEqual(result['changed'], [])
        self.assertEqual(result['removed'], [])
        self.assertEqual({path.relative_to(self.output): path.stat().st_mtime_ns
                          for path in self.output.rglob('*') if path.is_file()}, before)

        for name in payloads:
            del self.report['providers'][name]
            (self.stage / f'rules/{name}.yaml').unlink()
        self.report['provider_count'] = len(self.report['providers'])
        self.write_stage()
        smaller, _ = self.collect()
        expected_removed = sorted(f'rules/{name}.yaml' for name in payloads)
        checked = publisher.apply_publication(self.output, smaller, check=True)
        self.assertEqual(checked['removed'], expected_removed)
        self.assertTrue(all((self.output / path).is_file() for path in expected_removed))
        result = publisher.apply_publication(self.output, smaller)
        self.assertEqual(result['removed'], expected_removed)
        self.assertFalse(any((self.output / path).exists() for path in expected_removed))
        self.assertEqual((self.output / 'rules/proxy-ipcidr.yaml').read_bytes(), first['rules/proxy-ipcidr.yaml'])
        if sibling is not None:
            relative = f'rules/{sibling}-domain.yaml'
            self.assertEqual((self.output / relative).read_bytes(), first[relative])

    def test_source_commit_or_rule_change_refreshes_timestamp(self):
        first, _ = self.collect()
        publisher.apply_publication(self.output, first)
        self.report.update(generated_at='2026-02-02T02:02:02+08:00', source_commit='b' * 40)
        self.write_stage()
        _, report = self.collect()
        self.assertEqual(report['generated_at'], '2026-02-02T02:02:02+08:00')
        self.report['source_commit'] = 'a' * 40
        self.write_stage()
        (self.stage / 'rules/proxy-ipcidr.yaml').write_text('payload:\n  - "198.51.100.0/24"\n')
        _, report = self.collect()
        self.assertEqual(report['generated_at'], '2026-02-02T02:02:02+08:00')

    def test_ai_revision_and_license_are_included_in_publication(self):
        self.report['ai_supplement'] = {'source_commit': 'b' * 40}
        self.report['source_commits'] = {'blackmatrix7/ios_rule_script': 'a' * 40,
                                         'VPSDance/ai-proxy-rules': 'b' * 40}
        self.write_stage()
        # A dual-source publication must not silently omit its second license.
        with self.assertRaises(FileNotFoundError):
            self.collect()
        self.assertFalse(self.output.exists())
        (self.stage / 'LICENSES').mkdir()
        (self.stage / 'LICENSES/ai-proxy-rules-MIT.txt').write_text('AI upstream license\n')
        first, _ = self.collect()
        self.assertEqual(first['LICENSES/ai-proxy-rules-MIT.txt'], b'AI upstream license\n')
        manifest = json.loads(first[publisher.MANIFEST])
        self.assertEqual(manifest['source_commits'], self.report['source_commits'])
        self.assertIn('LICENSES/ai-proxy-rules-MIT.txt', manifest['files'])
        publisher.apply_publication(self.output, first)
        self.report['generated_at'] = '2026-02-02T02:02:02+08:00'
        self.write_stage()
        rebuilt, _ = self.collect()
        self.assertEqual(rebuilt, first)
        self.report['ai_supplement']['source_commit'] = 'c' * 40
        self.report['source_commits']['VPSDance/ai-proxy-rules'] = 'c' * 40
        self.write_stage()
        _, changed = self.collect()
        self.assertEqual(changed['generated_at'], '2026-02-02T02:02:02+08:00')

    def test_local_supplement_metadata_changes_are_visible_in_check(self):
        self.report['local_supplement'] = {
            'file': 'local-supplement.json', 'sha256': 'd' * 64,
            'entry_count': 2, 'rule_count': 2, 'by_group': {'proxy': 2},
        }
        self.write_stage()
        first, _ = self.collect()
        publisher.apply_publication(self.output, first)
        before = {path.relative_to(self.output): path.read_bytes()
                  for path in self.output.rglob('*') if path.is_file()}

        self.report['generated_at'] = '2026-02-02T02:02:02+08:00'
        self.write_stage()
        rebuilt, _ = self.collect()
        self.assertEqual(rebuilt, first)

        # A reason/reference change alters the input hash even if rules do not.
        self.report['local_supplement']['sha256'] = 'e' * 64
        self.write_stage()
        changed, report = self.collect()
        self.assertEqual(report['generated_at'], '2026-02-02T02:02:02+08:00')
        result = publisher.apply_publication(self.output, changed, check=True)
        self.assertEqual(result['changed'], ['reports/publish-manifest.json', 'reports/report.json'])
        self.assertEqual(result['removed'], [])
        self.assertEqual({path.relative_to(self.output): path.read_bytes()
                          for path in self.output.rglob('*') if path.is_file()}, before)

    def test_check_reports_differences_without_mutation(self):
        first, _ = self.collect()
        result = publisher.apply_publication(self.output, first, check=True)
        self.assertTrue(result['changed'])
        self.assertFalse(self.output.exists())
        publisher.apply_publication(self.output, first)
        changed = dict(first, **{'stash.yaml': b'new config\n'})
        result = publisher.apply_publication(self.output, changed, check=True)
        self.assertEqual(result['changed'], ['stash.yaml'])
        self.assertEqual((self.output / 'stash.yaml').read_bytes(), first['stash.yaml'])

    def test_only_manifest_owned_stale_files_are_removed(self):
        first, _ = self.collect()
        publisher.apply_publication(self.output, first)
        custom = self.output / 'rules/custom.yaml'
        custom.write_text('custom content\n')
        smaller = {k: v for k, v in first.items() if k != 'rules/proxy-ipcidr.yaml'}
        manifest = json.loads(smaller[publisher.MANIFEST])
        del manifest['files']['rules/proxy-ipcidr.yaml']
        smaller[publisher.MANIFEST] = publisher.canonical_json(manifest)
        checked = publisher.apply_publication(self.output, smaller, check=True)
        self.assertEqual(checked['removed'], ['rules/proxy-ipcidr.yaml'])
        self.assertTrue((self.output / 'rules/proxy-ipcidr.yaml').exists())
        published = publisher.apply_publication(self.output, smaller)
        self.assertEqual(published['removed'], ['rules/proxy-ipcidr.yaml'])
        self.assertFalse((self.output / 'rules/proxy-ipcidr.yaml').exists())
        self.assertEqual(custom.read_text(), 'custom content\n')

    def test_unsafe_previous_manifest_and_symlink_are_rejected(self):
        files, _ = self.collect()
        (self.output / 'reports').mkdir(parents=True)
        (self.output / publisher.MANIFEST).write_text(json.dumps(
            {'schema_version': 1, 'files': {'../outside.txt': 'not-a-hash'}}))
        with self.assertRaises(ValueError):
            publisher.apply_publication(self.output, files)
        self.assertFalse((self.output / 'stash.yaml').exists())
        (self.output / publisher.MANIFEST).unlink()
        outside = self.root / 'outside'
        outside.mkdir()
        (self.output / 'rules').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            publisher.apply_publication(self.output, files)
        self.assertEqual(list(outside.iterdir()), [])

    def test_symlink_output_root_is_rejected_before_build_or_resolution(self):
        target = self.root / 'destination'
        self.output.symlink_to(target, target_is_directory=True)
        for exists in (False, True):
            if exists:
                target.mkdir()
            for supplied in (self.output, Path(os.path.relpath(self.output, Path.cwd()))):
                with self.subTest(exists=exists, supplied=supplied):
                    with patch.object(sys, 'argv', [str(SCRIPT), '--output', str(supplied)]), \
                            patch.object(publisher.subprocess, 'run') as run, redirect_stderr(io.StringIO()) as stderr:
                        with self.assertRaises(SystemExit) as failure:
                            publisher.main()
                    self.assertEqual(failure.exception.code, 1)
                    self.assertIn('symlink as publication output root', stderr.getvalue())
                    run.assert_not_called()
                    with self.assertRaisesRegex(ValueError, 'symlink as publication output root'):
                        publisher.apply_publication(supplied, {'stash.yaml': b'new config\n'})
                    self.assertEqual(target.exists(), exists)
                    self.assertFalse((target / 'stash.yaml').exists())

    def test_failed_validation_does_not_publish(self):
        self.output.mkdir()
        marker = self.output / 'stash.yaml'
        marker.write_text('keep old publication\n')
        args = argparse.Namespace(repository='GavinBS/rules', branch='main',
                                  source=self.root / 'source', output=self.output,
                                  ai_source=self.root / 'ai', ai_policy=self.root / 'ai-policy.json',
                                  local_supplement=self.root / 'local-supplement.json',
                                  apple_policy=self.root / 'apple-routing.json', apple_group='Apple',
                                  microsoft_policy=self.root / 'microsoft-routing.json', microsoft_group='Microsoft',
                                  classification=self.root / 'classification.json',
                                  proxy_group='PROXY', check=False)
        built = subprocess.CompletedProcess(['build'], 0, stdout='', stderr='')
        failure = subprocess.CalledProcessError(1, ['validate'], output='', stderr='invalid rules')
        with patch.object(publisher.subprocess, 'run', side_effect=[built, failure]):
            with self.assertRaises(subprocess.CalledProcessError):
                self.publish(args)
        self.assertEqual(marker.read_text(), 'keep old publication\n')
        self.assertFalse((self.output / 'reports').exists())

    def test_local_supplement_path_reaches_both_readers_without_resolving_symlinks(self):
        target = self.root / 'reviewed-local.json'
        target.write_text('{"schema_version": 1, "entries": []}\n')
        link = self.root / 'local-supplement.json'
        link.symlink_to(target)
        for supplied in (link, Path(os.path.relpath(link, Path.cwd()))):
            with self.subTest(supplied=supplied):
                args = argparse.Namespace(
                    repository='GavinBS/rules', branch='main',
                    source=self.root / 'source', output=self.output,
                    ai_source=self.root / 'ai', ai_policy=self.root / 'ai-policy.json',
                    local_supplement=supplied, classification=self.root / 'classification.json',
                    apple_policy=self.root / 'apple-routing.json', apple_group='Apple',
                    microsoft_policy=self.root / 'microsoft-routing.json', microsoft_group='Microsoft',
                    proxy_group='PROXY', check=True,
                )
                built = subprocess.CompletedProcess(['build'], 0, stdout='', stderr='')
                failure = subprocess.CalledProcessError(1, ['validate'], stderr='fixture stops before publication')
                with patch.object(publisher.subprocess, 'run', side_effect=[built, failure]) as run:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.publish(args)
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    command = call.args[0]
                    self.assertEqual(command.count('--local-supplement'), 1)
                    forwarded = Path(command[command.index('--local-supplement') + 1])
                    self.assertEqual(forwarded, supplied.absolute())
                    self.assertTrue(forwarded.is_absolute())
                    self.assertTrue(forwarded.is_symlink())
                    self.assertNotEqual(forwarded, target.resolve())
        self.assertFalse(self.output.exists())

    def test_apple_policy_and_group_reach_both_readers_without_resolving_symlinks(self):
        self.assert_service_policy_forwarding('apple')

    def test_microsoft_policy_and_group_reach_both_readers_without_resolving_symlinks(self):
        self.assert_service_policy_forwarding('microsoft')

    def test_google_and_foreign_cn_policies_reach_both_readers(self):
        for service in ('google', 'foreign-cn'):
            with self.subTest(service=service):
                self.assert_service_policy_forwarding(service)

    def test_all_business_policy_flags_are_forwarded(self):
        args = self.ai_policy_link_fixture()
        for name in verifier.POLICIES:
            setattr(args, name.replace('-', '_') + '_group', f'Custom {name}')
        built = subprocess.CompletedProcess(['build'], 0, stdout='', stderr='')
        failure = subprocess.CalledProcessError(1, ['validate'], stderr='fixture')
        with patch.object(publisher.subprocess, 'run', side_effect=[built, failure]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                self.publish(args)
        for call in run.call_args_list:
            command = call.args[0]
            for name in verifier.POLICIES:
                flag = f'--{name}-group'
                self.assertEqual(command.count(flag), 1)
                self.assertEqual(command[command.index(flag) + 1], f'Custom {name}')

    def test_legacy_files_are_only_eligible_for_manifest_cleanup(self):
        initial, _ = self.collect()
        publisher.apply_publication(self.output, initial)
        manifest = json.loads(initial[publisher.MANIFEST])
        legacy = ('rules/direct-domain-001.yaml', 'rules/direct-priority-ipcidr.yaml',
                  'rules/proxy-priority-domain.yaml')
        for relative in legacy:
            (self.output / relative).write_bytes(b'old managed output')
            manifest['files'][relative] = publisher.hashlib.sha256(b'old managed output').hexdigest()
            with self.assertRaisesRegex(ValueError, 'Not a current publication path'):
                publisher.apply_publication(self.output, dict(initial, **{relative: b'new output'}))
        (self.output / publisher.MANIFEST).write_text(json.dumps(manifest))
        self.assertEqual(publisher.apply_publication(self.output, initial, check=True)['removed'], sorted(legacy))
        publisher.apply_publication(self.output, initial)
        for relative in legacy:
            self.assertFalse((self.output / relative).exists())

    def test_policy_guide_drift_is_detected_and_repaired(self):
        files, _ = self.collect()
        publisher.apply_publication(self.output, files)
        relative = 'docs/policy-groups.md'
        guide = self.output / relative
        guide.write_bytes(b'outdated guide')
        self.assertIn(relative, publisher.apply_publication(self.output, files, check=True)['changed'])
        self.assertEqual(guide.read_bytes(), b'outdated guide')
        publisher.apply_publication(self.output, files)
        self.assertEqual(guide.read_bytes(), files[relative])

    def assert_service_policy_forwarding(self, service):
        target = self.root / f'reviewed-{service}.json'
        target.write_text('{"schema_version": 1, "shared_rules": []}\n')
        link = self.root / f'{service}-routing.json'
        link.symlink_to(target)
        policy_flag, group_flag = f'--{service}-policy', f'--{service}-group'
        group_name = service.title() + ' Services'
        for supplied in (link, Path(os.path.relpath(link, Path.cwd()))):
            with self.subTest(supplied=supplied):
                args = argparse.Namespace(
                    repository='GavinBS/rules', branch='main',
                    source=self.root / 'source', output=self.output,
                    ai_source=self.root / 'ai', ai_policy=self.root / 'ai-policy.json',
                    local_supplement=self.root / 'local-supplement.json',
                    apple_policy=self.root / 'apple-routing.json', apple_group='Apple',
                    microsoft_policy=self.root / 'microsoft-routing.json', microsoft_group='Microsoft',
                    classification=self.root / 'classification.json', proxy_group='Custom Proxy', check=True,
                )
                setattr(args, service.replace('-', '_') + '_policy', supplied)
                setattr(args, service.replace('-', '_') + '_group', group_name)
                built = subprocess.CompletedProcess(['build'], 0, stdout='', stderr='')
                failure = subprocess.CalledProcessError(1, ['validate'], stderr='fixture stops before publication')
                with patch.object(publisher.subprocess, 'run', side_effect=[built, failure]) as run:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.publish(args)
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    command = call.args[0]
                    self.assertEqual(command.count(policy_flag), 1)
                    forwarded = Path(command[command.index(policy_flag) + 1])
                    self.assertEqual(forwarded, supplied.absolute())
                    self.assertTrue(forwarded.is_symlink())
                    self.assertNotEqual(forwarded, target.resolve())
                    self.assertEqual(command.count(group_flag), 1)
                    self.assertEqual(command[command.index(group_flag) + 1], group_name)
        self.assertFalse(self.output.exists())

    def ai_policy_link_fixture(self):
        source = self.root / 'upstream/rule/Clash'
        rule = source / 'Service/Service_No_Resolve.yaml'
        rule.parent.mkdir(parents=True)
        rule.write_text('payload:\n  - "DOMAIN,service.example"\n')
        classification = self.root / 'classification.json'
        classification.write_text(json.dumps({
            'entries': {'Service': {'source': 'Service/Service_No_Resolve.yaml', 'group': 'proxy'}},
            'counts': {'proxy': 1},
        }))
        ai_source = self.root / 'ai'
        (ai_source / 'data/providers').mkdir(parents=True)
        (ai_source / 'rules/clash').mkdir(parents=True)
        target = self.root / 'ai-policy-target.json'
        target.write_text('not JSON: this content must not be followed through the link\n')
        policy = self.root / 'ai-policy.json'
        policy.symlink_to(target)
        local = self.root / 'local.json'
        local.write_text('{"schema_version": 1, "entries": []}\n')
        self.report.update({
            'source_commit': 'unknown',
            'classified_sources': 1, 'all_sources_rule_count': 1, 'included_sources': 1,
            'proxy_group': 'PROXY', 'ai_supplement': {'provider_count': 1},
            'local_supplement': {
                'file': local.name, 'sha256': publisher.hashlib.sha256(local.read_bytes()).hexdigest(),
                'entry_count': 0, 'rule_count': 0, 'by_group': {group: 0 for group in verifier.LOCAL_GROUPS},
            },
        })
        (self.stage / 'report.json').write_text(json.dumps(self.report))
        (self.stage / 'source-audit.json').write_text(json.dumps([
            {'repository': 'blackmatrix7/ios_rule_script', 'directory': 'Service',
             'group': 'proxy', 'effective_group': 'proxy', 'source': rule.relative_to(source).as_posix(),
             'input_rule_count': 1, 'sha256': publisher.hashlib.sha256(rule.read_bytes()).hexdigest()},
            {'repository': 'VPSDance/ai-proxy-rules'},
        ]))
        return argparse.Namespace(repository='Example/rules', branch='main', source=source,
                                  output=self.output, classification=classification,
                                  ai_source=ai_source, ai_policy=policy, local_supplement=local,
                                  apple_policy=self.root / 'apple-routing.json', apple_group='Apple',
                                  microsoft_policy=self.root / 'microsoft-routing.json', microsoft_group='Microsoft',
                                  proxy_group='PROXY', check=False)

    def test_classification_symlink_is_rejected_before_publication(self):
        args = self.ai_policy_link_fixture()
        args.ai_policy = args.ai_policy.resolve()
        link = self.root / 'linked-classification.json'
        link.symlink_to(args.classification)
        self.output.mkdir()
        marker = self.output / 'stash.yaml'
        marker.write_bytes(b'keep old publication\n')
        for supplied in (link, Path(os.path.relpath(link))):
            with self.subTest(supplied=supplied):
                args.classification = supplied
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    self.publish(args)
                self.assertIn(os.strerror(errno.ELOOP), failure.exception.stderr)
                self.assertIn(link.name, failure.exception.stderr)
                self.assertEqual(marker.read_bytes(), b'keep old publication\n')
                self.assertEqual(list(self.output.iterdir()), [marker])
                with self.assertRaises(OSError) as error:
                    verifier.verify(argparse.Namespace(**(vars(args) | {'output': self.stage})))
                self.assertEqual(error.exception.errno, errno.ELOOP)

    def test_verifier_rejects_symlinks_in_each_yaml_tree_including_aggregates(self):
        args = self.ai_policy_link_fixture()
        args.output = self.stage
        args.ai_policy = args.ai_policy.resolve()
        target = self.root / 'outside.yaml'
        target.write_text('payload: []\n')
        for path in (args.source / 'Service/Service_No_Resolve.yaml',
                     self.stage / 'rules/proxy-ipcidr.yaml', args.ai_source / 'data/providers/example.yaml',
                     args.ai_source / 'rules/clash/example.yaml', args.ai_source / 'rules/clash/all.yaml'):
            with self.subTest(path=path):
                previous = path.read_bytes() if path.exists() else None
                path.unlink(missing_ok=True)
                path.symlink_to(target)
                with self.assertRaises(OSError) as error:
                    verifier.verify(args)
                self.assertEqual(error.exception.errno, errno.ELOOP)
                path.unlink()
                if previous is not None:
                    path.write_bytes(previous)

    def test_ai_policy_symlink_is_rejected_by_real_builder_before_publication(self):
        args = self.ai_policy_link_fixture()
        self.output.mkdir()
        marker = self.output / 'stash.yaml'
        marker.write_text('keep existing publication\n')
        for supplied in (args.ai_policy, Path(os.path.relpath(args.ai_policy, Path.cwd()))):
            with self.subTest(supplied=supplied):
                args.ai_policy = supplied
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    self.publish(args)
                self.assertIn(os.strerror(errno.ELOOP), failure.exception.stderr)
                self.assertEqual(marker.read_text(), 'keep existing publication\n')
                self.assertEqual(list(self.output.iterdir()), [marker])

    def test_independent_validator_rejects_ai_policy_symlink_before_parsing(self):
        args = self.ai_policy_link_fixture()
        args.output = self.stage
        target = args.ai_policy.resolve()
        for supplied in (args.ai_policy, Path(os.path.relpath(args.ai_policy, Path.cwd()))):
            with self.subTest(supplied=supplied), redirect_stdout(io.StringIO()):
                args.ai_policy = supplied
                with self.assertRaises(OSError) as failure:
                    verifier.verify(args)
                self.assertEqual(failure.exception.errno, errno.ELOOP)
        # The same ordinary file reaches JSON parsing, proving the failures above
        # came from the final file boundary rather than an unrelated fixture error.
        args.ai_policy = target
        with redirect_stdout(io.StringIO()), self.assertRaises(json.JSONDecodeError):
            verifier.verify(args)


if __name__ == '__main__':
    unittest.main(verbosity=2)
