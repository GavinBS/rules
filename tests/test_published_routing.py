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
        cls.report = json.loads((WORKSPACE / 'reports/report.json').read_text())
        cls.proxy = cls.report['proxy_group']
        cls.shards = cls.report.get('provider_shards', {})
        cls.logical_provider = {part: name for name, parts in cls.shards.items() for part in parts}
        audit = json.loads((WORKSPACE / 'reports/source-audit.json').read_text())
        local = [entry for entry in audit if entry.get('repository') == 'local-supplement']
        cls.personal_rules = [rule.split(',') for entry in local if entry['group'] == 'proxy-priority'
                              for rule in entry['rules']]
        cls.local_proxy = {rule for entry in local if entry['group'] == 'proxy' for rule in entry['rules']}

    def logical_match(self, match):
        policy, provider = match
        return policy, self.logical_provider.get(provider, provider)

    def assert_host_routes(self, cases):
        # Check both the underlying route and the first match with personal rules enabled.
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(self.logical_match(self.routing.route(host, personal=False)), expected)
                if any(host == value or (kind == 'DOMAIN-SUFFIX' and host.endswith('.' + value))
                       for kind, value in self.personal_rules):
                    expected = self.proxy, 'proxy-priority-domain'
                self.assertEqual(self.logical_match(self.routing.route(host)), expected)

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
        host = 'www.youtube.com'
        self.assert_host_routes({host: (self.proxy, 'proxy-domain')})
        matches = list(self.routing.matches(host, personal=False))
        self.assertIn((self.proxy, 'proxy-classical'), matches[1:])
        self.assertIn('+.youtube.com', self.routing.payloads[matches[0][1]])

    def test_published_direct_domain_shards(self):
        self.assert_host_routes({host: ('DIRECT', 'direct-domain') for host in (
            'www.baidu.com', 'kanxue.com', 'workbuddy.ai', 'www.yuque.com',
        )})
        # Probe both boundaries of every physical part. Earlier policies can also match.
        for part in self.shards.get('direct-domain', ['direct-domain']):
            values = self.routing.payloads[part]
            for value in (values[0], values[-1]):
                with self.subTest(provider=part, value=value):
                    self.assertIn(('DIRECT', part), self.routing.matches(value.removeprefix('+.')))

    def test_published_ipv4_and_ipv6_routes(self):
        cases = {
            '192.168.1.1': ('DIRECT', 'allow-ipcidr'),
            'fd00::1': ('DIRECT', 'allow-ipcidr'),
            '1.12.12.12': ('DIRECT', 'direct-priority-ipcidr'),
            '223.5.5.5': ('DIRECT', 'direct-ipcidr'),
            '2400:3200::1': ('DIRECT', 'direct-ipcidr'),
            '149.154.167.51': (self.proxy, 'proxy-ipcidr'),
            '2606:4700:4700::1111': (self.proxy, 'proxy-ipcidr'),
            '5.61.55.143': ('REJECT', 'reject-ipcidr'),
            '2402:db40:5100:1011::5': ('REJECT', 'reject-ipcidr'),
        }
        if 'apple-ipcidr' in self.report['providers']:
            cases['17.1.2.3'] = cases['2620:149::1'] = (self.report['apple_group'], 'apple-ipcidr')
        for address, expected in cases.items():
            with self.subTest(address=address):
                self.assertEqual(self.routing.route(address=address), expected)

    def test_ntp_precedes_proxy_and_service_domains(self):
        cases = {host: ('DIRECT', 'direct-priority-domain') for host in (
            'pool.ntp.org', '0.pool.ntp.org', 'time.nist.gov', 'probe.time.nist.gov',
            'time1.google.com', 'time2.google.com', 'time3.google.com', 'time4.google.com',
            'probe.time1.google.com', 'time.windows.com',
        )}
        cases['www.google.com'] = cases['www.nist.gov'] = (self.proxy, 'proxy-domain')
        self.assert_host_routes(cases)

    def test_allow_domain_boundaries(self):
        self.assert_host_routes({
            'icloud.com': ('DIRECT', 'allow-domain'),
            'api.icloud.com': ('DIRECT', 'allow-domain'),
            'trip.com': ('DIRECT', 'allow-domain'),
            'www.trip.com': ('DIRECT', 'allow-domain'),
            'cnki.net': ('DIRECT', 'allow-domain'),
            'www.cnki.net': ('DIRECT', 'allow-domain'),
            'x.cnki.net.doubleclick.net': ('REJECT', 'reject-domain'),
            'elsevier.com': ('DIRECT', 'allow-domain'),
            'www.elsevier.com': ('DIRECT', 'allow-domain'),
            'elsevier.io': ('DIRECT', 'allow-domain'),
            'elsevier-ae.com': ('DIRECT', 'allow-domain'),
            'sciencedirect.com': ('DIRECT', 'allow-domain'),
            'sciencedirectassets.com': ('DIRECT', 'allow-domain'),
            'ads-elsevier.net': ('REJECT', 'reject-domain'),
            'statistics.elsevier.nl': ('REJECT', 'reject-domain'),
            'o.lencr.org': ('DIRECT', 'allow-domain'),
            'ls.apple.com': ('DIRECT', 'allow-domain'),
            'login-icloud.com': ('REJECT', 'reject-domain'),
            'httpdns.huaweicloud.com': ('REJECT', 'reject-domain'),
            'admatcher.videostrip.com': ('REJECT', 'reject-domain'),
            'eu-west-101.myhuaweicloud.com': (self.proxy, 'proxy-domain'),
            'disneychannelroadtrip.com': (self.proxy, 'proxy-domain'),
        })
        for host in ('near-o.lencr.org', 'o.lencr.org.invalid', 'near-sciencedirect.com',
                     'elsevier.com.invalid'):
            with self.subTest(host=host):
                providers = {self.logical_match(match)[1] for match in self.routing.matches(host, personal=False)}
                self.assertTrue(providers.isdisjoint({'allow-domain', 'allow-classical'}), providers)

    def test_ai_domain_supplement_preserves_routing_exceptions(self):
        cases = {
            'metaaiusercontent.com': (self.proxy, 'proxy-domain'),
            'cdn.metaaiusercontent.com': (self.proxy, 'proxy-domain'),
            'llamameta.net': (self.proxy, 'proxy-domain'),
            'qoder.com': (self.proxy, 'proxy-domain'),
            'api.qoder.com': (self.proxy, 'proxy-domain'),
            'dashscope.aliyuncs.com': ('DIRECT', 'direct-priority-domain'),
            'qodercn-jb.oss-cn-hangzhou.aliyuncs.com': ('DIRECT', 'direct-priority-domain'),
            'trae-api-sg.mchost.guru': (self.proxy, 'proxy-domain'),
            'api.trae-api-sg.mchost.guru': (self.proxy, 'proxy-domain'),
            'mchost.guru': ('DIRECT', 'direct-domain'),
            'cn.mchost.guru': ('DIRECT', 'direct-domain'),
            'trae.cn': ('DIRECT', 'direct-priority-domain'),
            'api.statsig.com': ('REJECT', 'reject-domain'),
            'sentry.io': ('REJECT', 'reject-domain'),
            'sift.com': ('REJECT', 'reject-domain'),
            'api.antspace.dev': (self.proxy, 'proxy-domain'),
            'jstor.org': ('DIRECT', 'allow-domain'),
            'statsigapi.net': ('REJECT', 'reject-domain'),
            'anthropic.com.cn': ('DIRECT', 'direct-domain'),
            'ctexcel.com': ('DIRECT', 'direct-domain'),
            'csp-reporting.cloudflare.com': ('REJECT', 'reject-domain'),
            'api-iam.intercom.io': ('REJECT', 'reject-domain'),
        }
        for domain in ('artificialanalysis.ai', 'context7.com'):
            if 'DOMAIN-SUFFIX,' + domain in self.local_proxy:
                cases[domain] = cases['api.' + domain] = (self.proxy, 'proxy-domain')
        self.assert_host_routes(cases)

    def test_apple_routing(self):
        if 'apple-domain' not in self.report['providers'] and 'apple-domain' not in self.shards:
            self.skipTest('Apple routing is disabled')
        apple = self.report['apple_group']
        self.assert_host_routes({
            'apple.com': (apple, 'apple-domain'),
            'www.apple.com': (apple, 'apple-domain'),
            'metrics.apple.com': ('REJECT', 'reject-domain'),
            'itunes.apple.com': ('DIRECT', 'allow-domain'),
            'gsp4-cn.ls.apple.com.edgekey.net': (apple, 'apple-domain'),
            'ls.apple.com.edgesuite.net': (apple, 'apple-domain'),
            'apple-support.akadns.net': (apple, 'apple-classical'),
            'random.apple.com.edgekey.net': (apple, 'apple-classical'),
            'foo.akadns.net': (self.proxy, 'proxy-domain'),
        })

    def test_microsoft_routing(self):
        if 'microsoft-domain' not in self.report['providers'] and 'microsoft-domain' not in self.shards:
            self.skipTest('Microsoft routing is disabled')
        microsoft = self.report['microsoft_group']
        self.assert_host_routes({
            'microsoft.com': (microsoft, 'microsoft-domain'),
            'www.microsoft.com': (microsoft, 'microsoft-domain'),
            'bing.com': (microsoft, 'microsoft-domain'),
            '1drv.ms': (microsoft, 'microsoft-domain'),
            '1drv.com': (microsoft, 'microsoft-domain'),
            'onedrive.live.com': (microsoft, 'microsoft-domain'),
            'github.com': (microsoft, 'microsoft-domain'),
            'testflight.github.com': (microsoft, 'microsoft-domain'),
            '51drv.com': ('DIRECT', 'direct-domain'),
            'hellogithub.com': ('DIRECT', 'direct-domain'),
            'firestonedrivestore.com': (self.proxy, 'proxy-domain'),
            'c.office.com': ('DIRECT', 'allow-domain'),
            'dl.delivery.mp.microsoft.com': ('DIRECT', 'direct-priority-domain'),
            'telemetry.microsoft.com': ('REJECT', 'reject-domain'),
            'vortex.data.microsoft.com': ('REJECT', 'reject-domain'),
            'api.openai.com': (self.proxy, 'proxy-domain'),
        })
        for keyword in ('1drv', 'github', 'onedrive'):
            rule = 'DOMAIN-KEYWORD,' + keyword
            self.assertIn(rule, self.routing.payloads['proxy-classical'])
            self.assertNotIn(rule, self.routing.payloads['microsoft-classical'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
