#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Check final provider files and policy precedence after publication splits."""
from __future__ import annotations

import json
import unittest

if __package__:
    from .test_stash_rules import RoutingChecks, WORKSPACE
else:
    from test_stash_rules import RoutingChecks, WORKSPACE


class PublishedRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routing = RoutingChecks.read(WORKSPACE / 'stash.yaml')

    def test_each_payload_entry_has_one_source_line(self):
        # Check the physical source of every entry against Psych's parsed sequence.
        for name, values in self.routing.payloads.items():
            path = WORKSPACE / 'rules' / (name + '.yaml')
            with self.subTest(provider=name), path.open() as stream:
                index = 0
                for line_number, line in enumerate(stream, 1):
                    if not line.startswith('  - '):
                        continue
                    if index >= len(values) or json.loads(line[4:]) != values[index]:
                        self.fail(f'Unexpected entry at {path}:{line_number}')
                    index += 1
                self.assertEqual(index, len(values))

    def test_published_youtube_order(self):
        self.assertEqual(list(self.routing.matches('www.youtube.com')), [
            ('PROXY', 'proxy-domain'), ('PROXY', 'proxy-classical'),
        ])
        self.assertIn('+.youtube.com', self.routing.payloads['proxy-domain'])

    def test_ai_domain_supplement_preserves_routing_exceptions(self):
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
        for host, expected in cases.items():
            with self.subTest(host=host):
                policy, provider = self.routing.route(host)
                self.assertEqual((policy, logical_provider.get(provider, provider)), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
