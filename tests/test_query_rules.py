#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Black-box tests for URL membership queries and incomplete routing context."""
from __future__ import annotations

import json
from contextlib import redirect_stdout
from copy import deepcopy
import importlib.util
import io
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WORKSPACE = Path(__file__).resolve().parents[1]
SCRIPT = WORKSPACE / 'scripts/query_rules.py'
SPEC = importlib.util.spec_from_file_location('query_rules_presentation_tests', SCRIPT)
QUERY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUERY)
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stash-query-test-')
        self.root = Path(self.temp.name)
        (self.root / 'rules').mkdir()
        self.providers = {
            'allow-domain': ['safe.doubleclick.net'],
            'allow-classical': ['PROCESS-NAME,SpecialApp'],
            'reject-domain': ['+.doubleclick.net', 'ads.exact.test'],
            'proxy-domain': ['+.youtube.com', 'exact.test', '\u4f8b\u5b50.\u6d4b\u8bd5'.encode('idna').decode()],
            'direct-domain': ['+.cn'],
            'proxy-classical': ['DOMAIN-KEYWORD,youtube', 'IP-CIDR,203.0.113.0/24', 'IP-ASN,64500,no-resolve'],
            'proxy-ipcidr': ['198.51.100.0/24', '2001:db8::/32'],
        }
        config = ['mode: rule', 'rule-providers:']
        rules = []
        for name, payload in self.providers.items():
            behavior = name.rsplit('-', 1)[1]
            config.extend([f'  {name}:', f'    behavior: {behavior}', '    format: yaml',
                           f'    path: ./rules/stash-optimized/{name}.yaml'])
            text = '# Query fixture\npayload:\n' + ''.join('  - ' + json.dumps(x) + '\n' for x in payload)
            (self.root / 'rules' / (name + '.yaml')).write_text(text)
            policy = 'REJECT' if name.startswith('reject-') else 'DIRECT' if name.startswith(('direct-', 'allow-')) else 'PROXY'
            rules.append(f'RULE-SET,{name},{policy}' + (',no-resolve' if behavior == 'ipcidr' else ''))
        rules.extend(['GEOIP,CN,DIRECT', 'MATCH,PROXY'])
        config.append('rules:')
        config.extend('  - ' + json.dumps(x) for x in rules)
        (self.root / 'stash.yaml').write_text('\n'.join(config) + '\n')

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, value, *options, root=None, success=True):
        command = [sys.executable, '-B', str(SCRIPT), value, '--root', str(root or self.root), '--json', *options]
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if not success:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            return result
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_normalized_url_keeps_all_matches_in_config_order(self):
        data = self.run_cli('https://WWW.YouTube.COM.:443/watch?v=abc#part')
        self.assertEqual(data['host'], 'www.youtube.com')
        self.assertIsNone(data['ip'])
        self.assertEqual([m['provider'] for m in data['matches']], ['proxy-domain', 'proxy-classical'])
        self.assertEqual([m['order'] for m in data['matches']], [4, 6])
        self.assertEqual(data['first_match'], data['matches'][0])
        self.assertEqual(data['first_match']['rule'], '+.youtube.com')
        self.assertEqual(data['first_match']['policy'], 'PROXY')
        for match in data['matches']:
            line = (self.root / match['file']).read_text().splitlines()[match['line'] - 1]
            self.assertEqual(json.loads(line.strip()[2:]), match['rule'])

    def test_domain_suffix_apex_descendants_and_label_boundary(self):
        for host in ('youtube.com', 'a.b.youtube.com'):
            self.assertEqual(self.run_cli(host)['first_match']['provider'], 'proxy-domain')
        for host in ('notyoutube.com', 'youtube.com.evil'):
            providers = [m['provider'] for m in self.run_cli(host)['matches']]
            self.assertNotIn('proxy-domain', providers)
            self.assertIn('proxy-classical', providers)  # Keyword is intentionally broader.

    def test_exact_domain_does_not_match_subdomain(self):
        self.assertEqual(self.run_cli('exact.test')['first_match']['provider'], 'proxy-domain')
        self.assertIsNone(self.run_cli('sub.exact.test')['first_match'])

    def test_path_query_fragment_and_userinfo_are_not_domain_matches(self):
        values = ('https://unlisted.invalid/youtube.com?q=youtube#youtube',
                  'https://www.youtube.com@unlisted.invalid/')
        for value in values:
            data = self.run_cli(value)
            self.assertEqual(data['host'], 'unlisted.invalid')
            self.assertEqual(data['matches'], [])

    def test_unicode_idna(self):
        data = self.run_cli('https://\u4f8b\u5b50.\u6d4b\u8bd5/a')
        self.assertEqual(data['host'], '\u4f8b\u5b50.\u6d4b\u8bd5'.encode('idna').decode())
        self.assertEqual(data['first_match']['provider'], 'proxy-domain')

    def test_whitelist_precedes_ad_overlap(self):
        data = self.run_cli('safe.doubleclick.net')
        self.assertEqual([m['provider'] for m in data['matches']], ['allow-domain', 'reject-domain'])
        self.assertEqual(data['first_match']['policy'], 'DIRECT')

    def test_numbered_domain_shards_preserve_order_paths_and_fallback(self):
        payloads = {
            'allow-domain': ['safe.shared.example'],
            'reject-domain-001': ['+.blocked.example'],
            'reject-domain-002': ['+.shared.example', 'exact-reject.example'],
            'proxy-domain': ['+.overlap.example'],
            'direct-domain-001': ['+.shared.example', '+.overlap.example', '+.first.example'],
            'direct-domain-002': ['+.late.example'],
        }
        config = {'mode': 'rule', 'rule-providers': {}, 'rules': []}
        for name, values in payloads.items():
            config['rule-providers'][name] = {
                'behavior': 'domain', 'format': 'yaml',
                'url': f'https://example.test/rules/{name}.yaml',
            }
            contents = ('# Shard fixture\npayload:\n  # Example source\n'
                        f'  # {len(values)} rules\n'
                        + ''.join('  - ' + json.dumps(value) + '\n' for value in values))
            (self.root / 'rules' / (name + '.yaml')).write_text(contents)
            policy = ('REJECT' if name.startswith('reject-') else
                      'Custom Proxy' if name == 'proxy-domain' else 'DIRECT')
            config['rules'].append(f'RULE-SET,{name},{policy}')
        config['rules'].append('MATCH,Custom Proxy')
        (self.root / 'stash.yaml').write_text(json.dumps(config))

        cases = {
            'safe.shared.example': ('DIRECT', ['allow-domain', 'reject-domain-002', 'direct-domain-001']),
            'api.shared.example': ('REJECT', ['reject-domain-002', 'direct-domain-001']),
            'api.blocked.example': ('REJECT', ['reject-domain-001']),
            'exact-reject.example': ('REJECT', ['reject-domain-002']),
            'api.overlap.example': ('Custom Proxy', ['proxy-domain', 'direct-domain-001']),
            'api.first.example': ('DIRECT', ['direct-domain-001']),
            'api.late.example': ('DIRECT', ['direct-domain-002']),
        }
        for host, (policy, expected_providers) in cases.items():
            with self.subTest(host=host):
                result = self.run_cli(host)
                self.assertEqual(result['first_match']['policy'], policy)
                self.assertEqual([item['provider'] for item in result['matches']], expected_providers)
                for match in result['matches']:
                    name = match['provider']
                    self.assertEqual(match['file'], f'rules/{name}.yaml')
                    self.assertEqual(match['line'], 5 + payloads[name].index(match['rule']))
                    self.assertEqual(match['order'], list(payloads).index(name) + 1)
                    line = (self.root / match['file']).read_text().splitlines()[match['line'] - 1]
                    self.assertEqual(json.loads(line.strip()[2:]), match['rule'])
        for host in ('unknown.example', 'sub.exact-reject.example'):
            with self.subTest(unmatched=host):
                result = self.run_cli(host)
                self.assertIsNone(result['first_match'])
                self.assertEqual(result['matches'], [])
                self.assertEqual(result['fallback']['policy'], 'Custom Proxy')
                self.assertTrue(result['fallback']['conditional'])

    def test_personal_proxy_priority_overrides_allow_and_reject_with_custom_policy(self):
        path = self.root / 'stash.yaml'
        config = path.read_text().replace('rule-providers:\n',
            'rule-providers:\n  proxy-priority-domain:\n    behavior: domain\n    format: yaml\n', 1)
        config = config.replace('rules:\n', 'rules:\n  - "RULE-SET,proxy-priority-domain,Custom Proxy"\n', 1)
        path.write_text(config)
        (self.root / 'rules/proxy-priority-domain.yaml').write_text('payload:\n  - "+.doubleclick.net"\n')
        for host in ('safe.doubleclick.net', 'unlisted.doubleclick.net'):
            with self.subTest(host=host):
                result = self.run_cli(host)
                self.assertEqual(result['first_match']['provider'], 'proxy-priority-domain')
                self.assertEqual(result['first_match']['policy'], 'Custom Proxy')
                self.assertEqual(result['first_match']['order'], 1)
                self.assertIn('reject-domain', [item['provider'] for item in result['matches']])
        self.assertEqual(self.run_cli('ads.exact.test')['first_match']['policy'], 'REJECT')

    def test_ipv4_and_ipv6_literals_match_cidrs(self):
        for value in ('198.51.100.42', '2001:db8::7', 'https://[2001:db8::7]:443/a'):
            data = self.run_cli(value)
            self.assertIsNotNone(data['ip'])
            self.assertEqual(data['first_match']['provider'], 'proxy-ipcidr')
        self.assertIsNone(self.run_cli('198.51.101.1')['first_match'])

    def test_apple_selector_preserves_front_exceptions_and_domain_before_ip(self):
        payloads = {
            'proxy-priority-domain': ['personal.apple.test', 'personal.apple-special.example', 'personal.microsoft.test'],
            'allow-domain': ['safe.apple.test', 'safe.apple-special.example', 'safe.microsoft.test'],
            'allow-classical': ['DOMAIN-KEYWORD,icloud.test'],
            'reject-domain': ['blocked.apple.test', 'blocked.apple-special.example', 'blocked.microsoft.test'],
            'direct-priority-domain': ['regional.apple.test', 'regional.apple-special.example', 'regional.microsoft.test'],
            'apple-domain': ['+.apple.test', 'exact-apple.test', '+.icloud.test'],
            'microsoft-domain': ['+.microsoft.test', '+.github.test'],
            'apple-classical': ['DOMAIN-KEYWORD,apple-special', 'DOMAIN-KEYWORD,apple-support.akadns.net',
                                'DOMAIN-KEYWORD,apple.com.edgekey.net', 'DOMAIN-KEYWORD,testflight', 'PROCESS-NAME,AppleFixture'],
            'microsoft-classical': ['DOMAIN-KEYWORD,microsoft-keyword', 'DOMAIN-KEYWORD,onedrive', 'PROCESS-NAME,MicrosoftFixture'],
            'proxy-domain': ['+.normal.example', '+.akadns.net', '+.edgekey.net'],
            'direct-domain': ['+.cn'],
            'apple-ipcidr': ['192.0.2.0/24', '2001:db8:1::/48'],
            'microsoft-ipcidr': ['192.0.3.0/24', '2001:db8:2::/48'],
        }
        config = {'mode': 'rule', 'proxy-groups': [
            {'name': 'Apple Choice', 'type': 'select', 'proxies': ['Custom Proxy', 'DIRECT']},
            {'name': 'Microsoft Choice', 'type': 'select', 'proxies': ['Custom Proxy', 'DIRECT']}],
            'rule-providers': {}, 'rules': []}
        for name, values in payloads.items():
            behavior = name.rsplit('-', 1)[1]
            config['rule-providers'][name] = {'behavior': behavior, 'format': 'yaml',
                'url': f'https://example.test/rules/{name}.yaml'}
            (self.root / 'rules' / (name + '.yaml')).write_text(json.dumps({'payload': values}))
            policy = ('Apple Choice' if name.startswith('apple-') else 'Microsoft Choice' if name.startswith('microsoft-')
                      else 'REJECT' if name.startswith('reject-')
                      else 'DIRECT' if name.startswith(('allow-', 'direct-')) else 'Custom Proxy')
            config['rules'].append(f'RULE-SET,{name},{policy}' + (',no-resolve' if behavior == 'ipcidr' else ''))
        config['rules'].extend(['GEOIP,CN,DIRECT', 'MATCH,Custom Proxy'])
        config_path = self.root / 'stash.yaml'
        config_path.write_text(json.dumps(config))
        paths = [config_path] + [self.root / 'rules' / (name + '.yaml') for name in payloads]
        # query() normalizes its root; load the same keys when macOS aliases /var.
        documents = QUERY._read_yaml([path.resolve() for path in paths])
        cases = {
            'personal.apple.test': ('Custom Proxy', 'proxy-priority-domain'),
            'safe.apple.test': ('DIRECT', 'allow-domain'),
            'blocked.apple.test': ('REJECT', 'reject-domain'),
            'regional.apple.test': ('DIRECT', 'direct-priority-domain'),
            'personal.microsoft.test': ('Custom Proxy', 'proxy-priority-domain'),
            'safe.microsoft.test': ('DIRECT', 'allow-domain'),
            'blocked.microsoft.test': ('REJECT', 'reject-domain'),
            'regional.microsoft.test': ('DIRECT', 'direct-priority-domain'),
            'personal.apple-special.example': ('Custom Proxy', 'proxy-priority-domain'),
            'safe.apple-special.example': ('DIRECT', 'allow-domain'),
            'blocked.apple-special.example': ('REJECT', 'reject-domain'),
            'regional.apple-special.example': ('DIRECT', 'direct-priority-domain'),
            'icloud.test': ('DIRECT', 'allow-classical'),
            'api.icloud.test': ('DIRECT', 'allow-classical'),
            'apple.test': ('Apple Choice', 'apple-domain'),
            'api.apple.test': ('Apple Choice', 'apple-domain'),
            'exact-apple.test': ('Apple Choice', 'apple-domain'),
            'microsoft.test': ('Microsoft Choice', 'microsoft-domain'),
            'api.microsoft.test': ('Microsoft Choice', 'microsoft-domain'),
            'testflight.github.test': ('Microsoft Choice', 'microsoft-domain'),
            'onedrive.apple.test': ('Apple Choice', 'apple-domain'),
            'microsoft-keyword.cn': ('Microsoft Choice', 'microsoft-classical'),
            'normal.example': ('Custom Proxy', 'proxy-domain'),
            'site.cn': ('DIRECT', 'direct-domain'),
            'apple-special.example': ('Apple Choice', 'apple-classical'),
            'apple-special.cn': ('Apple Choice', 'apple-classical'),
            'apple-support.akadns.net': ('Apple Choice', 'apple-classical'),
            'random.apple.com.edgekey.net': ('Apple Choice', 'apple-classical'),
            'foo.akadns.net': ('Custom Proxy', 'proxy-domain'),
            '192.0.2.1': ('Apple Choice', 'apple-ipcidr'),
            '2001:db8:1::7': ('Apple Choice', 'apple-ipcidr'),
            '192.0.3.1': ('Microsoft Choice', 'microsoft-ipcidr'),
            '2001:db8:2::7': ('Microsoft Choice', 'microsoft-ipcidr'),
        }
        with patch.object(QUERY, '_read_yaml', side_effect=lambda paths: {p: documents[p] for p in paths}):
            for host, expected in cases.items():
                with self.subTest(host=host):
                    ip = None if ':' in host or host in ('192.0.2.1', '192.0.3.1') else '192.0.2.1'
                    result = QUERY.query(self.root, host, ip)
                    first = result['first_match']
                    self.assertEqual((first['policy'], first['provider']), expected)
            for host in ('notapple.test', 'apple.test.invalid', 'sub.exact-apple.test', 'notmicrosoft.test', 'microsoft.test.invalid'):
                self.assertIsNone(QUERY.query(self.root, host)['first_match'])
            self.assertEqual(QUERY.query(self.root, 'site.cn', '192.0.3.1')['first_match']['policy'], 'DIRECT')
            # A select group's candidate order does not reveal its live Stash choice.
            documents[config_path.resolve()]['data']['proxy-groups'][0]['proxies'].reverse()
            documents[config_path.resolve()]['data']['proxy-groups'][1]['proxies'].reverse()
            self.assertEqual(QUERY.query(self.root, 'microsoft.test')['first_match']['policy'], 'Microsoft Choice')
            result = QUERY.query(self.root, 'apple.test')
            self.assertEqual(result['first_match']['policy'], 'Apple Choice')
            rendered = io.StringIO()
            with redirect_stdout(rendered):
                QUERY.print_text(result)
            judgement = next(line for line in rendered.getvalue().splitlines() if line.startswith('Static match:'))
            self.assertIn('Policy: Apple Choice', judgement)
            self.assertNotIn('Selected policy (PROXY)', judgement)
            self.assertNotIn('Direct (DIRECT)', judgement)

    def test_supplied_ip_adds_ip_match_without_replacing_hostname(self):
        data = self.run_cli('www.youtube.com', '--ip', '198.51.100.4')
        self.assertEqual(data['host'], 'www.youtube.com')
        self.assertEqual(data['ip'], '198.51.100.4')
        self.assertEqual(data['first_match']['provider'], 'proxy-domain')
        self.assertIn('proxy-ipcidr', [m['provider'] for m in data['matches']])

    def test_resolving_classical_ip_needs_an_address(self):
        no_address = self.run_cli('unlisted.invalid')
        self.assertEqual(no_address['matches'], [])
        self.assertTrue(no_address['unevaluated'])
        with_address = self.run_cli('unlisted.invalid', '--ip', '203.0.113.8')
        self.assertEqual(with_address['first_match']['provider'], 'proxy-classical')
        self.assertEqual(with_address['first_match']['rule'], 'IP-CIDR,203.0.113.0/24')

    def test_unmatched_is_not_a_false_definitive_proxy_result(self):
        data = self.run_cli('unlisted.invalid')
        self.assertIsNone(data['first_match'])
        self.assertEqual(data['fallback']['policy'], 'PROXY')
        self.assertTrue(data['fallback']['conditional'])
        self.assertTrue(data['unevaluated'])
        self.assertTrue(data['limitations'])

    def test_rules_after_match_do_not_become_first_match(self):
        path = self.root / 'stash.yaml'
        text = path.read_text().replace('rules:\n', 'rules:\n  - "MATCH,DIRECT"\n', 1)
        path.write_text(text)
        data = self.run_cli('www.youtube.com')
        self.assertIsNone(data['first_match'])
        self.assertEqual(data['matches'], [])
        self.assertEqual(data['fallback']['policy'], 'DIRECT')

    def test_bare_host_port_and_explicit_ip_conflict(self):
        self.assertEqual(self.run_cli('www.youtube.com:443/watch')['host'], 'www.youtube.com')
        self.run_cli('198.51.100.1', '--ip', '203.0.113.1', success=False)
        self.run_cli('mailto:user@example.com', success=False)

    def test_host_port_query_and_fragment_with_and_without_http_scheme(self):
        for value in ('www.youtube.com:443?x=1', 'www.youtube.com:443#fragment',
                      'www.youtube.com:443?x=1#fragment',
                      'http://www.youtube.com:80?x=1',
                      'https://www.youtube.com:443#fragment',
                      'https://www.youtube.com:443?x=1#fragment'):
            with self.subTest(value=value):
                data = self.run_cli(value)
                self.assertEqual(data['host'], 'www.youtube.com')
                self.assertIsNone(data['ip'])
                self.assertEqual(data['first_match']['provider'], 'proxy-domain')
                self.assertEqual(data['first_match']['rule'], '+.youtube.com')

    def test_invalid_inputs_and_missing_provider_fail_clearly(self):
        for value in ('https://', 'https://www.youtube.com:abc', 'http://example.com:70000',
                      'file:///etc/passwd', 'a b.com', 'https://a..b/'):
            self.run_cli(value, success=False)
        self.run_cli('www.youtube.com', '--ip', 'not-an-ip', success=False)
        (self.root / 'rules/proxy-domain.yaml').unlink()
        self.run_cli('www.youtube.com', success=False)

    def test_real_published_youtube_snapshot(self):
        data = self.run_cli('www.youtube.com', root=WORKSPACE)
        self.assertEqual([m['provider'] for m in data['matches']], ['proxy-domain', 'proxy-classical'])
        self.assertEqual(data['first_match']['policy'], 'PROXY')
        self.assertEqual(data['first_match']['file'], 'rules/proxy-domain.yaml')
        self.assertEqual(data['first_match']['rule'], '+.youtube.com')
        line = (WORKSPACE / data['first_match']['file']).read_text().splitlines()[data['first_match']['line'] - 1]
        self.assertEqual(json.loads(line.strip()[2:]), '+.youtube.com')

    def test_text_cli_color_modes_and_details(self):
        command = [sys.executable, '-B', str(SCRIPT), 'www.youtube.com', '--root', str(self.root)]
        env = dict(os.environ, TERM='xterm-256color', NO_COLOR='1')
        for mode, expected_color in (('auto', False), ('always', True), ('never', False)):
            with self.subTest(mode=mode):
                result = subprocess.run(command + ['--color', mode], text=True,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(bool(ANSI.search(result.stdout)), expected_color)
                visible = ANSI.sub('', result.stdout)
                self.assertIn('Target:', visible)
                self.assertIn('Static match:', visible)
                self.assertIn('Selected policy (PROXY)', visible)
                self.assertIn('rules/proxy-domain.yaml', visible)
                self.assertIn('rules/proxy-classical.yaml', visible)
        detailed = subprocess.run(command + ['--details', '--color', 'never'], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.assertEqual(detailed.returncode, 0, detailed.stderr)
        self.assertIn('DOMAIN-KEYWORD,youtube', detailed.stdout)
        self.assertIn('MATCH,PROXY', detailed.stdout)
        self.assertIsNone(ANSI.search(detailed.stdout))

    def test_json_is_unchanged_and_plain_even_with_forced_color(self):
        result = subprocess.run(
            [sys.executable, '-B', str(SCRIPT), 'www.youtube.com', '--root', str(self.root),
             '--json', '--details', '--color', 'always'],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('\x1b', result.stdout)
        self.assertEqual(json.loads(result.stdout), self.run_cli('www.youtube.com'))


class PublishedAIQueryTests(unittest.TestCase):
    def test_ai_domain_supplement_preserves_routing_exceptions(self):
        # Parse the real published snapshot once for all hosts; matching still
        # uses query() itself and includes every provider in its original order.
        read_yaml = QUERY._read_yaml
        documents = {}

        def cached_reader(paths):
            missing = [path for path in paths if path not in documents]
            if missing:
                documents.update(read_yaml(missing))
            return {path: documents[path] for path in paths}

        cases = {
            'metaaiusercontent.com': ('PROXY', 'proxy-domain'),
            'cdn.metaaiusercontent.com': ('PROXY', 'proxy-domain'),
            'llamameta.net': ('PROXY', 'proxy-domain'),
            'qoder.com': ('PROXY', 'proxy-domain'),
            'api.qoder.com': ('PROXY', 'proxy-domain'),
            'dashscope.aliyuncs.com': ('DIRECT', 'direct-priority-domain'),
            'qodercn-jb.oss-cn-hangzhou.aliyuncs.com': ('DIRECT', 'direct-priority-domain'),
            'api.statsig.com': ('REJECT', 'reject-domain'),
            'sentry.io': ('REJECT', 'reject-domain'),
            'sift.com': ('REJECT', 'reject-domain'),
            'api.antspace.dev': ('PROXY', 'proxy-domain'),
        }
        report = json.loads((WORKSPACE / 'reports/report.json').read_text())
        logical_provider = {part: name for name, parts in report.get('provider_shards', {}).items()
                            for part in parts}
        if 'apple-domain' in report['providers']:
            apple = report['apple_group']
            cases.update({
                'apple.com': (apple, 'apple-domain'),
                'www.apple.com': (apple, 'apple-domain'),
                'icloud.com': ('DIRECT', 'allow-classical'),
                'api.icloud.com': ('DIRECT', 'allow-classical'),
                'metrics.apple.com': ('REJECT', 'reject-domain'),
                'itunes.apple.com': ('DIRECT', 'allow-domain'),
                'apple-support.akadns.net': (apple, 'apple-classical'),
                'random.apple.com.edgekey.net': (apple, 'apple-classical'),
                'foo.akadns.net': ('PROXY', 'proxy-domain'),
            })
        if 'microsoft-domain' in report['providers']:
            microsoft = report['microsoft_group']
            cases.update({
                'microsoft.com': (microsoft, 'microsoft-domain'),
                'www.microsoft.com': (microsoft, 'microsoft-domain'),
                'bing.com': (microsoft, 'microsoft-domain'),
                'onedrive.live.com': (microsoft, 'microsoft-domain'),
                'github.com': (microsoft, 'microsoft-domain'),
                'testflight.github.com': (microsoft, 'microsoft-domain'),
                'c.office.com': ('DIRECT', 'allow-domain'),
                'dl.delivery.mp.microsoft.com': ('DIRECT', 'direct-priority-domain'),
                'telemetry.microsoft.com': ('REJECT', 'reject-domain'),
                'vortex.data.microsoft.com': ('REJECT', 'reject-domain'),
                'api.openai.com': ('PROXY', 'proxy-domain'),
            })
        # The selected manifest can be empty; only assert the two default local
        # services when they are recorded as adopted by this published build.
        audit = json.loads((WORKSPACE / 'reports/source-audit.json').read_text())
        personal_rules = [rule.split(',') for entry in audit if entry.get('repository') == 'local-supplement'
                          and entry['group'] == 'proxy-priority' for rule in entry['rules']]

        def personal_match(host):
            return any(host == value or (kind == 'DOMAIN-SUFFIX' and host.endswith('.' + value))
                       for kind, value in personal_rules)

        for host in list(cases) + ['jstor.org', 'statsigapi.net', 'anthropic.com.cn', 'ctexcel.com',
                                   'workbuddy.ai', 'csp-reporting.cloudflare.com', 'api-iam.intercom.io']:
            if personal_match(host):
                cases[host] = ('PROXY', 'proxy-priority-domain')
        local_proxy = {rule for entry in audit if entry.get('repository') == 'local-supplement'
                       and entry['group'] == 'proxy' for rule in entry['rules']}
        for domain in ('artificialanalysis.ai', 'context7.com'):
            if 'DOMAIN-SUFFIX,' + domain in local_proxy:
                cases[domain] = ('PROXY', 'proxy-domain')
                cases['api.' + domain] = ('PROXY', 'proxy-domain')
                for boundary in ('not' + domain, domain + '.invalid'):
                    self.assertEqual(QUERY._evaluate('DOMAIN-SUFFIX', domain, boundary, None), (False, None))
        with patch.object(QUERY, '_read_yaml', side_effect=cached_reader):
            for host, expected in cases.items():
                with self.subTest(host=host):
                    result = QUERY.query(WORKSPACE, host)
                    self.assertIsNotNone(result['first_match'])
                    first = result['first_match']
                    self.assertEqual((first['policy'], logical_provider.get(first['provider'], first['provider'])), expected)
                    self.assertEqual(first['file'], f"rules/{first['provider']}.yaml")
                    line = (WORKSPACE / first['file']).read_text().splitlines()[first['line'] - 1]
                    self.assertEqual(json.loads(line.strip()[2:]), first['rule'])
                    self.assertIsNone(result['ip'])


class AppleCoverageOracleTests(unittest.TestCase):
    def test_independent_scope_removes_only_complete_coverage_and_preserves_options(self):
        spec = importlib.util.spec_from_file_location('apple_scope_verifier', WORKSPACE / 'tests/test_stash_rules.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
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
        spec = importlib.util.spec_from_file_location('apple_scope_verifier', WORKSPACE / 'tests/test_stash_rules.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        for rule in ('IP-ASN,714', 'IP-ASN,714,no-resolve',
                     'IP-CIDR,192.0.2.0/24', 'IP-CIDR6,2001:db8::/32', 'GEOIP,US'):
            raw = {group: set() for group in verifier.GROUPS}
            raw['apple'].add(rule)
            original = deepcopy(raw)
            with self.subTest(rule=rule), self.assertRaisesRegex(AssertionError, 'Apple classical rules must contain only'):
                verifier.verify_apple_routing(None, {}, raw)
            self.assertEqual(raw, original)

    def test_two_service_scopes_preserve_apple_and_return_shared_networks_to_proxy(self):
        spec = importlib.util.spec_from_file_location('service_scope_verifier', WORKSPACE / 'tests/test_stash_rules.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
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
        spec = importlib.util.spec_from_file_location('service_scope_verifier', WORKSPACE / 'tests/test_stash_rules.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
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
        spec = importlib.util.spec_from_file_location('service_scope_verifier', WORKSPACE / 'tests/test_stash_rules.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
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


class PresentationTests(unittest.TestCase):
    @staticmethod
    def result(policy='PROXY', matched=True):
        matches = [
            {'provider': 'proxy-domain', 'file': 'rules/proxy-domain.yaml', 'line': 12,
             'rule': '+.youtube.com', 'policy': policy, 'order': 9},
            {'provider': 'proxy-classical', 'file': 'rules/proxy-classical.yaml', 'line': 34,
             'rule': 'DOMAIN-KEYWORD,youtube', 'policy': policy, 'order': 11},
        ] if matched else []
        return {
            'input': 'https://www.youtube.com/watch', 'host': 'www.youtube.com', 'ip': None,
            'first_match': matches[0] if matches else None, 'matches': matches,
            'fallback': {'rule': 'MATCH,PROXY', 'policy': 'PROXY', 'order': 16,
                         'conditional': True, 'reason': 'Applies only if no earlier condition matches'},
            'unevaluated': [
                {'provider': 'allow-classical', 'file': 'rules/allow-classical.yaml', 'line': 6,
                 'rule': 'PROCESS-NAME,ExampleApp', 'policy': 'DIRECT', 'order': 2,
                 'reason': 'Missing Stash runtime process context'},
            ],
            'limitations': ['This is a static rule lookup, not a live connection result.'],
        }

    @staticmethod
    def render(result, **options):
        stream = io.StringIO()
        with redirect_stdout(stream):
            QUERY.print_text(result, **options)
        return stream.getvalue()

    def test_default_labels_multiple_files_and_policy_wording(self):
        for policy, label in (('DIRECT', 'Direct (DIRECT)'), ('PROXY', 'Selected policy (PROXY)'),
                              ('REJECT', 'Blocked (REJECT)'),
                              ('\u65e5\u672c\u7ebf\u8def', '\u65e5\u672c\u7ebf\u8def')):
            with self.subTest(policy=policy):
                text = self.render(self.result(policy), color=False)
                for heading in ('Target:', 'Static match:', 'Matched file:', 'Reason:'):
                    self.assertIn(heading, text)
                judgement = next(line for line in text.splitlines() if line.startswith('Static match:'))
                self.assertIn(label, judgement)
                if policy == '\u65e5\u672c\u7ebf\u8def':
                    self.assertIn('Policy:', judgement)
                    self.assertNotIn('Selected policy (PROXY)', judgement)
                self.assertIn('rules/proxy-domain.yaml', text)
                self.assertIn('rules/proxy-classical.yaml', text)
                self.assertNotIn('PROCESS-NAME,ExampleApp', text)
                self.assertNotIn('MATCH,PROXY', text)
                self.assertNotRegex(text, r'\d+\s+entries')  # Diagnostic counts belong to --details.
                self.assertNotIn('\x1b', text)

    def test_unmatched_does_not_present_fallback_as_a_decision(self):
        text = self.render(self.result(matched=False), color=False)
        judgement = next(line for line in text.splitlines() if line.startswith('Static match:'))
        self.assertIn('Undetermined', judgement)
        self.assertNotIn('Selected policy', judgement)
        self.assertNotIn('PROXY', judgement)

    def test_details_show_diagnostics_and_color_only_decorates_text(self):
        result = self.result()
        plain = self.render(result, details=True, color=False)
        colored = self.render(result, details=True, color=True)
        self.assertIn('Rule order:', plain)
        for value in ('proxy-domain', '+.youtube.com', 'DOMAIN-KEYWORD,youtube',
                      'Process name: the application making the connection is unknown', 'MATCH,PROXY'):
            self.assertIn(value, plain)
        self.assertIsNotNone(ANSI.search(colored))
        self.assertEqual(ANSI.sub('', colored), plain)

    def test_evaluation_reasons_have_readable_details(self):
        cases = (
            ('PROCESS-NAME', 'ExampleApp', 'Process name: the application making the connection is unknown'),
            ('IP-CIDR', '192.0.2.0/24', 'IP ranges: no target IP supplied; the tool will not look it up'),
            ('IP-ASN', '64500', 'Network owner (ASN): no ASN database loaded'),
            ('GEOIP', 'US', 'Country or region: no GeoIP database loaded'),
        )
        for kind, value, expected in cases:
            with self.subTest(kind=kind):
                matched, reason = QUERY._evaluate(kind, value, 'example.com', None)
                self.assertFalse(matched)
                self.assertEqual(QUERY._pending_reason(reason), expected)

    def test_color_auto_respects_terminal_and_environment_with_explicit_overrides(self):
        class Stream(io.StringIO):
            def __init__(self, terminal):
                super().__init__()
                self.terminal = terminal

            def isatty(self):
                return self.terminal

        tty, pipe = Stream(True), Stream(False)
        with patch.dict(os.environ, {'TERM': 'xterm-256color'}, clear=True):
            self.assertTrue(QUERY.use_color('auto', tty))
            self.assertFalse(QUERY.use_color('auto', pipe))
            with patch.object(sys, 'stdout', tty):
                self.assertTrue(QUERY.use_color('auto'))
            os.environ['NO_COLOR'] = ''
            self.assertTrue(QUERY.use_color('auto', tty))
            os.environ['NO_COLOR'] = '1'
            self.assertFalse(QUERY.use_color('auto', tty))
            os.environ['TERM'] = 'dumb'
            self.assertTrue(QUERY.use_color('always', pipe))
            self.assertFalse(QUERY.use_color('never', tty))
            os.environ.pop('NO_COLOR')
            self.assertFalse(QUERY.use_color('auto', tty))


if __name__ == '__main__':
    unittest.main(verbosity=2)
