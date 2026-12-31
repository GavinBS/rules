#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Exercise first-match routing in the shipped configuration and provider files."""
from __future__ import annotations

import hashlib
import json
import unittest

if __package__:
    from .test_stash_rules import MAINLAND, ORDER, OVERSEAS, POLICIES, RoutingChecks, WORKSPACE
else:
    from test_stash_rules import MAINLAND, ORDER, OVERSEAS, POLICIES, RoutingChecks, WORKSPACE


class PublishedRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routing = RoutingChecks.read(WORKSPACE / 'stash.yaml')
        cls.report = json.loads((WORKSPACE / 'reports/report.json').read_text())
        cls.shards = cls.report['provider_shards']
        cls.logical = {part: name for name, parts in cls.shards.items() for part in parts}

    def assert_policy(self, policy, hosts, provider=None, personal=True):
        for host in hosts.split():
            with self.subTest(host=host):
                actual, source = self.routing.route(host, personal=personal)
                self.assertEqual(actual, policy, source)
                if provider:
                    self.assertEqual(self.logical.get(source, source), provider)

    def test_ntp_precedes_proxy_and_service_domains(self):
        cases = {host: ('DIRECT', 'infra-direct-domain') for host in (
            'pool.ntp.org', '0.pool.ntp.org', 'cn.pool.ntp.org', 'time.nist.gov', 'probe.time.nist.gov',
            'time1.google.com', 'time2.google.com', 'time3.google.com', 'time4.google.com',
            'probe.time1.google.com', 'time.windows.com', 'time.apple.com',
            'time.asia.apple.com', 'ntp.aliyun.com', 'ntp.sjtu.edu.cn', 'cn.ntp.org.cn',
        )}
        cases.update({
            'www.google.com': ('Google', 'google-domain'),
            'www.nist.gov': ('Proxy', 'proxy-domain'),
            'www.apple.com': ('Apple', 'apple-domain'),
        })
        for host, (policy, provider) in cases.items():
            self.assert_policy(policy, host, provider)

    def test_allow_domain_boundaries(self):
        cases = {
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
            'ls.apple.com': ('Apple', 'apple-domain'),
            'api.smoot.apple.cn': ('AppleCN', 'apple-cn-domain'),
            'wanfangdata.com': ('China', 'china-priority-domain'),
            'wanfangdata.com.cn': ('China', 'china-priority-domain'),
            'login-icloud.com': ('REJECT', 'reject-domain'),
            'httpdns.huaweicloud.com': ('REJECT', 'reject-domain'),
            'admatcher.videostrip.com': ('REJECT', 'reject-domain'),
            'eu-west-101.myhuaweicloud.com': ('Proxy', 'proxy-domain'),
            'disneychannelroadtrip.com': ('Proxy', 'proxy-domain'),
            'gsp4-cn.ls.apple.com.edgekey.net': ('AppleCN', 'apple-cn-domain'),
            'ls.apple.com.edgesuite.net': ('Apple', 'apple-domain'),
        }
        for host, (policy, provider) in cases.items():
            self.assert_policy(policy, host, provider)
        for host in ('near-o.lencr.org', 'o.lencr.org.invalid', 'near-sciencedirect.com',
                     'elsevier.com.invalid', 'near-wanfangdata.example'):
            with self.subTest(host=host):
                providers = {name for _, name in self.routing.matches(host, personal=False)}
                self.assertTrue(providers.isdisjoint({'allow-domain', 'allow-classical'}), providers)

    def test_all_default_business_policies(self):
        groups = {
            'AI': 'gemini.google.com aistudio.google.com generativelanguage.googleapis.com api.openai.com '
                  'claude.ai copilot.microsoft.com ai.meta.com ai.facebook.com grok.x.com grok.com x.ai cursor.com',
            'Video': 'youtubei.googleapis.com www.youtube.com www.netflix.com',
            'Google': 'www.google.com mail.google.com gmail.com drive.google.com play.google.com storage.googleapis.com',
            'Apple': 'www.apple.com api.apple.com iosapps.itunes.apple.com',
            'Microsoft': 'github.com onedrive.live.com www.bing.com',
            'Meta': 'www.facebook.com www.instagram.com web.whatsapp.com www.threads.com',
            'X': 'x.com twitter.com t.co pbs.twimg.com',
            'Proxy': 'nytchina.com chinadigitaltimes.net www.reddit.com',
            'AppleCN': 'apple.com.cn icloud.com.cn gsp4-cn.ls.apple.com mesu-china.apple.com.akadns.net',
            'MicrosoftCN': 'azure.cn chinacloudapi.cn bing.com.cn dl.delivery.mp.microsoft.com',
            'GoogleCN': 'google.com.cn gstatic.cn',
            'GameCN': 'steamcontent.com steamchina.com battlenet.com.cn wowchina.com',
            'ForeignCN': 'amazon.cn cloudflare-cn.com ikea.cn tesla.com.cn paypal.com.cn anthropic.com.cn',
            'China': 'deepseek.com qwen.ai doubao.com www.bilibili.com www.gov.cn wanfangdata.com.cn www.baidu.com',
        }
        self.assertEqual(set(groups), set(POLICIES.values()))
        self.assertEqual(self.report['policy_groups'], POLICIES)
        for policy, hosts in groups.items():
            self.assert_policy(policy, hosts)

    def test_nested_domains_and_exact_hosts_use_first_match(self):
        for provider, policy, hosts in (
            ('video-domain', 'Video', 'youtubei.googleapis.com nested.youtubei.googleapis.com '
                                      'youtubeembeddedplayer.googleapis.com'),
            ('ai-domain', 'AI', 'probe.gemini.google.com colab.research.google.com colab.google '
                                'probe.generativelanguage.googleapis.com antigravity.googleapis.com '
                                'notebooklm.google sydney.bing.com ai.facebook.com grok.x.com ai.meta.com'),
            ('google-domain', 'Google', 'unknown.googleapis.com maps.googleapis.com accounts.google.com '
                                        'www.google.co.jp googleusercontent.com'),
            ('apple-cn-domain', 'AppleCN', 'api-cn.apple-mapkit.com gsp4-cn.ls.apple.com.edgekey.net '
                                            'cdn-cn4.apple-mapkit.com support-china.apple-support.akadns.net'),
            ('apple-classical', 'Apple', 'apple-support.akadns.net random.apple.com.edgekey.net'),
            ('microsoft-cn-domain', 'MicrosoftCN', 'tlu.dl.delivery.mp.microsoft.com tenant.chinacloudsites.cn '
                                                    'site.chinacloudapp.cn route.trafficmanager.cn www.biying.com'),
            ('game-cn-domain', 'GameCN', 'xboxlive.cn leagueoflegends.cn sony.com.cn '
                                        'epicgames-download1-1251447533.file.myqcloud.com '
                                        'uplaypc-s-ubisoft.cdn.ubionline.com.cn'),
        ):
            self.assert_policy(policy, hosts, provider, personal=False)
        self.assertFalse(self.routing.provider_matches('apple-cn-domain', 'child.api-cn.apple-mapkit.com'))
        self.assertFalse(self.routing.provider_matches('microsoft-cn-domain', 'child.dl.delivery.mp.microsoft.com'))
        self.assertFalse(self.routing.provider_matches('ai-domain', 'child.ai.facebook.com'))
        self.assert_policy('Proxy', 'foo.akadns.net foo.web.app sample.blob.core.windows.net gvt1.com', 'proxy-domain')

    def test_other_streaming_and_classical_policies(self):
        self.assert_policy('Video', 'video.nflxvideo.net www.disneyplus.com playback.edge.bamgrid.com '
                                    'www.primevideo.com atv-ps.amazon.com www.hulu.com www.max.com '
                                    'www.paramountplus.com www.peacocktv.com www.twitch.tv player.vimeo.com '
                                    'www.dailymotion.com', 'video-domain')
        self.assert_policy('Video', 'netflixdnstest.example video-ttvnw.example', 'video-classical')
        self.assert_policy('AI', 'edge-openai.example files-claude.example colab.example', 'ai-classical')
        self.assert_policy('Google', 'test-gmail.example dev-recaptcha.example', 'google-classical')
        self.assert_policy('Meta', 'widget-facebook.example', 'meta-classical')
        self.assert_policy('X', 'bridge-twitter.example assets-twimg.example', 'x-classical')
        for rule in ('PROCESS-NAME,BackupandSync', 'PROCESS-NAME,GoogleDriveFS.exe',
                     'PROCESS-NAME,com.android.vending', 'PROCESS-NAME,com.google.android.gms',
                     'PROCESS-NAME,com.google.android.gsf', 'PROCESS-NAME,com.google.android.play.games'):
            self.assertIn(rule, self.routing.payloads['google-classical'])
            self.assertNotIn(rule, self.routing.payloads['ai-classical'])
        for host in ('www.amazon.com', 'shop.disney.com', 'd-other.cloudfront.net', 'www.hulu.jp', 'sora.com'):
            self.assertFalse(self.routing.provider_matches('video-domain', host))

    def test_copilot_keyword_has_one_provider_and_keeps_source_attribution(self):
        keyword = 'DOMAIN-KEYWORD,openaicom-api'
        ai = self.routing.payloads['ai-classical']
        self.assertEqual(ai.count(keyword), 1)
        self.assertFalse(set(ai).intersection(self.routing.payloads['proxy-classical']))
        annotated = [section['sources'] for section in self.report['annotation_sections']['ai-classical']
                     for _ in range(section['entries'])]
        self.assertIn('Copilot', annotated[ai.index(keyword)])

    def test_mainland_dirty_data_and_tld_boundaries(self):
        self.assert_policy('China', 'blued.cn api.blued.cn dnsapi.cn tpddns.cn hls.nntv.cn '
                                    'unknown.cn unknown.xn--fiqs8s unknown.xn--fiqz9s demo-openai.cn',
                           'china-domain')
        self.assert_policy('China', 'wanfangdata.com.cn www.wanfangdata.com www.afdian.net workbuddy.ai',
                           'china-priority-domain')
        self.assert_policy('Proxy', 'backchina.com abpchina.org chinatimes.com chinaclothesstore.com', 'proxy-domain')
        self.assert_policy('AppleCN', 'www.apple.xn--fiqs8s', 'apple-cn-domain')
        self.assert_policy('ForeignCN', 'quickconnect.cn synology.cn cftest5.cn', 'foreign-cn-domain')
        self.assertIsNone(self.routing.route('unknown.cn.invalid')[0])
        self.assertIsNone(self.routing.route('unknown.xn--fiqs8s.invalid')[0])
        for group in OVERSEAS:
            name = group + '-domain'
            for value in self.routing.payloads.get(name, ()):
                self.assertNotIn(value.split('.')[-1], MAINLAND, (name, value))
        for name in ('china-priority-domain', 'priority-china-domain'):
            self.assertFalse({'+.' + suffix for suffix in MAINLAND} & set(self.routing.payloads.get(name, ())))

    def test_personal_overrides_and_filtering_are_distinct(self):
        self.assert_policy('AI', 'claude.ai api.claude.ai grok.com meta.ai cursor.com', 'priority-ai-domain')
        self.assert_policy('Proxy', 'brew.sh docker.com cloudflare.com jstor.org', 'priority-proxy-domain')
        self.assert_policy('DIRECT', 'jstor.org trip.com icloud.com c.office.com', 'allow-domain', personal=False)
        self.assert_policy('DIRECT', 'dns.alidns.com doh.pub time.apple.com time.asia.apple.com '
                                     'child.time.apple.com', 'infra-direct-domain')
        self.assert_policy('REJECT', 'api.statsig.com sentry.io metrics.apple.com vortex.data.microsoft.com '
                                     'ggpht.cn gvt1-cn.com doubleclick-cn.net unlisted.doubleclick.net '
                                     'admatcher.videostrip.com ads-api.x.com pixel.facebook.com '
                                     'cm.ad.bilibili.com data.bilibili.com', 'reject-domain')
        for name in ('priority-ai-domain', 'priority-proxy-domain', 'ai-domain'):
            self.assertFalse(self.routing.provider_matches(name, 'storage.googleapis.com'))

    def test_domestic_non_tld_overrides_preserve_international_routes(self):
        self.assert_policy('China', 'api.bilibili.com api.biliapi.com grpc.biliapi.net api.mgtv.com '
                                    'mobileso.bz.mgtv.com cache.video.iqiyi.com vv.video.qq.com '
                                    'bucket.oss-cn-hangzhou.aliyuncs.com alidns.aliyuncs.com',
                           'china-priority-domain')
        self.assert_policy('Proxy', 'bilibili.tv biliintl.com iq.com intl.iqiyi.com wetv.vip '
                                    'probe.api.mgtv.com probe.vv.video.qq.com '
                                    'oss-cn-hongkong.aliyuncs.com oss-us-west-1.aliyuncs.com',
                           'proxy-domain')

    def test_ip_routes_and_fixed_builtin_policies(self):
        cases = {
            '192.168.1.1': ('DIRECT', 'allow-ipcidr'), 'fd00::1': ('DIRECT', 'allow-ipcidr'),
            '1.12.12.12': ('DIRECT', 'infra-direct-ipcidr'),
            '223.5.5.5': ('China', 'china-ipcidr'), '2400:3200::1': ('China', 'china-ipcidr'),
            '52.80.0.1': ('China', 'china-ipcidr'),
            '149.154.167.51': ('Proxy', 'proxy-ipcidr'), '2606:4700:4700::1111': ('Proxy', 'proxy-ipcidr'),
            '5.61.55.143': ('REJECT', 'reject-ipcidr'), '2402:db40:5100:1011::5': ('REJECT', 'reject-ipcidr'),
            '17.1.2.3': ('Apple', 'apple-ipcidr'), '2620:149::1': ('Apple', 'apple-ipcidr'),
            '144.178.30.47': ('Apple', 'apple-ipcidr'), '2403:300:13bf::1': ('Apple', 'apple-ipcidr'),
            '144.178.30.48': ('China', 'china-ipcidr'), '2403:300:13c0::1': ('China', 'china-ipcidr'),
            '74.125.23.188': ('Google', 'google-ipcidr'),
        }
        for address, expected in cases.items():
            with self.subTest(address=address):
                self.assertEqual(self.routing.route(address=address), expected)

    def test_shards_preserve_layers_and_guide_counts(self):
        self.assertEqual(set(self.shards), {'china-domain', 'reject-domain'})
        rules = self.routing.config['rules']
        self.assertEqual(rules[-2:], ['GEOIP,CN,China', 'MATCH,Proxy'])
        expected = [part for name in ORDER for part in self.shards.get(name, [name])
                    if part in self.routing.payloads]
        self.assertEqual([rule.split(',')[1] for rule in rules[:-2]], expected)
        self.assertEqual(expected, self.report['rule_order'])
        for family, parts in self.shards.items():
            label = 'REJECT' if family == 'reject-domain' else 'China'
            for index, part in enumerate(parts, 1):
                self.assertEqual(part, f'{family}-{index:03d}')
                values = self.routing.payloads[part]
                self.assertLessEqual(len(values), 35_000)
                for value in (values[0], values[-1]):
                    self.assertIn((label, part), self.routing.matches(value.removeprefix('+.')))
        manifest = json.loads((WORKSPACE / 'reports/publish-manifest.json').read_text())['files']
        guide = (WORKSPACE / 'docs/policy-groups.md').read_bytes()
        self.assertEqual(manifest['docs/policy-groups.md'], hashlib.sha256(guide).hexdigest())
        for name, count in self.report['providers'].items():
            self.assertIn(f'[{name}.yaml](../rules/{name}.yaml) ({count:,} rules)', guide.decode())
        self.assertFalse(any(path.name.startswith(('direct-', 'proxy-priority-'))
                             for path in (WORKSPACE / 'rules').glob('*.yaml')))

    def test_each_payload_entry_has_one_source_line(self):
        for name, values in self.routing.payloads.items():
            path = WORKSPACE / 'rules' / (name + '.yaml')
            with self.subTest(provider=name), path.open() as stream:
                generated = [json.loads(line[4:]) for line in stream if line.startswith('  - ')]
                self.assertEqual(generated, values)


if __name__ == '__main__':
    unittest.main(verbosity=2)
