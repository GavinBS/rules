#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Build indexed Stash rule sets from the checked-in Clash source snapshot.

Uses Python's standard library and Ruby/Psych for actual YAML input parsing.
Classification is explicit and reviewable in config/source-classification.json.
Reviewed local domain additions are maintained in config/local-supplement.json.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
import errno
import hashlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from rule_annotations import annotate_bucket, render_sections
from rule_syntax import valid_asn, valid_cidr, valid_domain, valid_domain_keyword, valid_process_name
from ai_supplement import RETIRED_AI_PROVIDERS, load_ai_supplement
from local_supplement import load_local_supplement
from service_routing import (
    CN_GROUPS, MAINLAND_SUFFIXES, OVERSEAS_GROUPS, OVERSEAS_SERVICES, PRIORITY_GROUPS,
    apply_service_routing, domain_host, is_mainland_host, normalize_mainland_rule,
    partition_cn_domains, rule_coverage,
)

WORKSPACE = Path(__file__).resolve().parents[1]
POLICY_DEFAULTS = {
    'ai': 'AI', 'video': 'Video', 'google': 'Google', 'apple': 'Apple',
    'microsoft': 'Microsoft', 'meta': 'Meta', 'x': 'X', 'proxy': 'Proxy',
    'apple-cn': 'AppleCN', 'microsoft-cn': 'MicrosoftCN', 'google-cn': 'GoogleCN',
    'game-cn': 'GameCN', 'foreign-cn': 'ForeignCN', 'china': 'China',
}
BUCKET_POLICY = {group: group for group in POLICY_DEFAULTS}
BUCKET_POLICY.update({
    'priority-ai': 'ai', 'priority-proxy': 'proxy', 'priority-china': 'china',
    'china-priority': 'china', 'allow': 'DIRECT', 'infra-direct': 'DIRECT', 'reject': 'REJECT',
})
GROUPS = tuple(BUCKET_POLICY)
LEGACY_RULE_OUTPUTS = {
    f'rules/{group}-{behavior}.yaml'
    for group in (*RETIRED_AI_PROVIDERS, 'youtube', 'direct', 'direct-priority')
    for behavior in ('domain', 'classical', 'ipcidr')
} | {'rules/proxy-priority-domain.yaml', 'rules/microsoft-ipcidr.yaml'}
POLICY_GUIDE = 'docs/policy-groups.md'
META_PROVIDER_SOURCES = ('Facebook', 'Instagram', 'Threads', 'Whatsapp')
META_EXTRA_RULES = {'DOMAIN-SUFFIX,atmeta.com', 'DOMAIN-SUFFIX,threads.com'}
YOUTUBE_SUFFIXES = {
    'ggpht.com', 'googlevideo.com', 'wide-youtube.l.google.com', 'withyoutube.com',
    'youtu.be', 'youtube', 'youtube-nocookie.com', 'youtube-ui.l.google.com',
    'youtubeembeddedplayer.googleapis.com', 'youtubei.googleapis.com',
    'youtube.googleapis.com', 'youtubeeducation.com', 'youtubefanfest.com', 'youtubegaming.com',
    'youtubekids.com', 'youtubemobilesupport.com', 'yt.be', 'ytimg.com',
}
VIDEO_SOURCES = ('Netflix', 'Disney', 'AmazonPrimeVideo', 'Hulu', 'HBOUSA',
                 'ParamountPlus', 'Peacock', 'Twitch', 'Vimeo', 'Dailymotion')
VIDEO_SOURCE_DOMAINS = {
    'Disney': {'bamgrid.com', 'disney-plus.net', 'disneyplus.bn5x.net', 'disneyplus.com', 'dssott.com'},
    'Hulu': {'assetshuluimcom-a.akamaihd.net', 'hulu.com', 'hulu.playback.edge.bamgrid.com',
             'hulu.tv', 'hulu.us', 'huluim.com', 'huluplus.com', 'hulustream.com',
             'live-mediashield-ava-hulustream-com.akamaized.net'},
}
VIDEO_EXCLUDED_DOMAINS = {
    'cbsi.com', 'cookielaw.org', 'fls-na.amazon.com', 'h264.io', 'h-netflix.online-metrix.net',
    'link.theplatform.com', 'llnwd.net', 'media-amazon.com', 'netflixinvestor.com',
    'netflixstudios.com', 'netflixtechblog.com', 'onetrust.com', 'us-west-2.amazonaws.com',
}
VIDEO_CLASSICAL_RULES = {
    'DOMAIN-KEYWORD,avoddashs', 'DOMAIN-KEYWORD,netflixdnstest', 'DOMAIN-KEYWORD,ttvnw',
    'PROCESS-NAME,com.amazon.avod.thirdpartyclient', 'PROCESS-NAME,com.disney.disneyplus',
    'PROCESS-NAME,com.hbo.hbonow', 'PROCESS-NAME,com.hulu.plus',
    'PROCESS-NAME,com.netflix.mediaclient', 'PROCESS-NAME,tv.twitch.android.app',
}
AI_CLASSICAL_RULES = {
    'DOMAIN-KEYWORD,openai', 'DOMAIN-KEYWORD,openaicom-api',
    'DOMAIN-KEYWORD,claude', 'DOMAIN-KEYWORD,colab', 'DOMAIN-KEYWORD,generativelanguage',
}
BEHAVIORS = ('domain', 'ipcidr', 'classical')
APPLE_TIME_RULES = ('DOMAIN-SUFFIX,time.apple.com', 'DOMAIN-SUFFIX,time.asia.apple.com')
RULE_ORDER = (
    *((group, 'domain') for group in PRIORITY_GROUPS),
    *((group, behavior) for group in ('allow', 'reject') for behavior in ('domain', 'classical', 'ipcidr')),
    ('infra-direct', 'domain'), ('infra-direct', 'ipcidr'),
    ('china-priority', 'domain'), ('china-priority', 'ipcidr'),
    *((group, 'domain') for group in CN_GROUPS),
    *((group, 'domain') for group in OVERSEAS_SERVICES),
    ('apple', 'classical'), ('microsoft', 'classical'),
    ('proxy', 'domain'), ('china', 'domain'),
    *((group, 'classical') for group in ('video', 'ai', 'google', 'meta', 'x', 'proxy', 'china')),
    *((group, 'ipcidr') for group in ('apple', 'google', 'proxy', 'china')),
)
SKIPPED_LEGACY = {
    "Assassin'sCreed/Assassin'sCreed-Odyssey",
    "Assassin'sCreed/Assassin'sCreed-Origins",
}
RULE_OUTPUTS = {f'rules/{group}-{behavior}.yaml' for group, behavior in RULE_ORDER} | LEGACY_RULE_OUTPUTS
PRIORITY_ATTRIBUTION = '# Maintained in config/local-supplement.json.'
LOCAL_SOURCE_ATTRIBUTION = '# Source: config/local-supplement.json;'
CONFIG_HEADER = '# Stash routing fragment.'
REMOTE_MARKER = '# Remote rules: '
# Recognize earlier generated artifacts without deleting custom files.
LEGACY_USAGE_NAME = '\u4f7f\u7528\u8bf4\u660e.txt'
LEGACY_PRIORITY_ATTRIBUTION = '# \u7ef4\u62a4\uff1aconfig/local-supplement.json\uff1b\u4e2a\u4eba\u4f18\u5148\u4ee3\u7406\u6e05\u5355\u3002'
LEGACY_RULE_SOURCE = '# \u6765\u6e90\uff1ablackmatrix7/ios_rule_script\uff1b'
LEGACY_CONFIG_HEADER = '# Stash \u5408\u5e76\u5206\u6d41\u914d\u7f6e\u7247\u6bb5\uff1a'
LEGACY_REMOTE_MARKER = '# \u8fdc\u7a0b\u7248\uff1a\u9700\u5148\u5c06 rules/ \u4e2d\u6240\u6709\u6587\u4ef6\u4e0a\u4f20'
LEGACY_USAGE_HEADER = 'Stash \u5206\u7c7b\u5408\u5e76\u89c4\u5219\u5305\n'
LEGACY_USAGE_OWNER = '\u751f\u6210\u5668\u4f4d\u4e8e\u5de5\u4f5c\u533a scripts/build_stash_rules.py\uff1b\u5206\u7c7b\u8f93\u5165\u662f config/source-classification.json\u3002'
FIXED_OUTPUTS = {
    'stash-routing.yaml', 'stash-routing.inline.yaml', 'stash-routing.remote.yaml',
    'report.json', 'source-audit.json', 'USAGE.txt', LEGACY_USAGE_NAME, 'UPSTREAM-LICENSE.txt',
    'LICENSES/ai-proxy-rules-MIT.txt', POLICY_GUIDE,
}
RUBY_READER = r'''
require 'yaml'
require 'json'
JSON.parse(STDIN.read).each do |rel, text|
  data = YAML.safe_load(text)
  payload = data.fetch('payload')
  raise "Invalid payload: #{rel}" unless payload.is_a?(Array) && !payload.empty? && payload.all? { |r| r.is_a?(String) }
  STDOUT.puts(JSON.generate([rel, payload]))
end
'''


def q(value):
    return json.dumps(value, ensure_ascii=False)


def managed_output_path(output, relative):
    """Only access known build artifacts, without following nested symlinks."""
    if relative not in RULE_OUTPUTS | FIXED_OUTPUTS:
        raise ValueError(f'Not a managed build output: {relative!r}')
    current = output
    if current.is_symlink() or (current.exists() and not current.is_dir()):
        raise ValueError(f'Build output must be a real directory: {current}')
    parts = Path(relative).parts
    for index, part in enumerate(parts):
        current /= part
        if current.is_symlink():
            raise ValueError(f'Refusing a symlink in a build output path: {current}')
        if current.exists():
            expected_type = current.is_file() if index == len(parts) - 1 else current.is_dir()
            if not expected_type:
                raise ValueError(f'Unexpected file type in a build output path: {current}')
    return current


def stale_generated_outputs(output, current_outputs):
    """Recognize our historical artifacts; leave custom files untouched."""
    candidates = (RULE_OUTPUTS | {'stash-routing.remote.yaml', LEGACY_USAGE_NAME}) - set(current_outputs)
    stale = {}
    for relative in sorted(candidates):
        path = managed_output_path(output, relative)
        if not path.is_file():
            continue
        content = path.read_bytes()
        if relative in RULE_OUTPUTS:
            name = path.stem
            generated_header = content.startswith((f'# {name}\uff1a'.encode(), f'# {name} | '.encode()))
            attribution = (b'# Source: blackmatrix7/ios_rule_script;' in content[:4096]
                           or LOCAL_SOURCE_ATTRIBUTION.encode() in content[:4096]
                           or b'# Source: VPSDance/ai-proxy-rules; reviewed in config/ai-supplement.json.' in content[:4096]
                           or LEGACY_RULE_SOURCE.encode() in content[:4096])
            group = name.removesuffix('-classical')
            if group in ('meta-ai', 'cue', 'muse'):
                marker = f'# Classical alternative to {group}-domain.yaml.\n'
                attribution = marker.encode() in content[:4096]
            if name.removesuffix('-domain') in (*PRIORITY_GROUPS, 'proxy-priority'):
                attribution = any(marker.encode() in content[:4096]
                                  for marker in (PRIORITY_ATTRIBUTION, LEGACY_PRIORITY_ATTRIBUTION))
            owned = generated_header and attribution
        elif relative == LEGACY_USAGE_NAME:
            owned = (content.startswith(LEGACY_USAGE_HEADER.encode())
                     and LEGACY_USAGE_OWNER.encode() in content)
        else:
            owned = ((content.startswith(CONFIG_HEADER.encode()) and REMOTE_MARKER.encode() in content[:4096])
                     or (content.startswith(LEGACY_CONFIG_HEADER.encode())
                         and LEGACY_REMOTE_MARKER.encode() in content[:4096]))
        if owned:
            stale[relative] = content
    return stale


def write_outputs(output, files):
    """Write prepared files first, then remove only recognized stale outputs."""
    # All preparation and path checks finish before modifying any old artifact.
    for relative in files:
        managed_output_path(output, relative)
    stale = stale_generated_outputs(output, files)
    for relative, content in files.items():
        path = managed_output_path(output, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix='.build-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o644)
                stream.write(content)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    for relative, previous_content in stale.items():
        path = managed_output_path(output, relative)
        # Preserve a custom edit made while this build was writing its outputs.
        if path.is_file() and path.read_bytes() == previous_content:
            path.unlink()


@contextmanager
def _directory_fd(root, relative=''):
    path = Path(relative)
    if path.is_absolute() or '..' in path.parts:
        raise ValueError(f'Unsafe source directory: {relative}')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in path.parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read_regular_under(root, relative):
    path = Path(relative)
    if not path.name or path.name == '..':
        raise ValueError(f'Unsafe source file: {relative}')
    with _directory_fd(root, path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f'Expected a regular file: {root / path}')
            stream = os.fdopen(fd, 'rb')
        except BaseException:
            os.close(fd)
            raise
        with stream:
            return stream.read()


def _read_regular_file(path):
    return _read_regular_under(path.parent, path.name)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate classification key: {key}')
        result[key] = value
    return result


def _source_inventory(root):
    """Discover variants without following links, even in unclassified directories."""
    files = set()
    pending = [Path()]
    while pending:
        directory = pending.pop()
        with _directory_fd(root, directory) as fd, os.scandir(fd) as entries:
            for entry in entries:
                path = directory / entry.name
                if entry.is_symlink():
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), root / path)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.name.endswith('.yaml'):
                    if not entry.is_file(follow_symlinks=False):
                        raise ValueError(f'Expected a regular file: {root / path}')
                    files.add(path)
    return files


def selected_source(directory, inventory):
    for suffix in ('_Classical_No_Resolve', '_No_Resolve', '_Classical', ''):
        candidate = directory / (directory.name + suffix + '.yaml')
        if candidate in inventory:
            return candidate
    raise ValueError(f'No full classical source for {directory}')


def load_payloads(root, sources):
    # Parsing and audit hashes must describe the same bytes, even if a path changes.
    bodies = {rel: _read_regular_under(root, rel) for rel in sources}
    result = subprocess.run(
        ['ruby', '-e', RUBY_READER],
        input=json.dumps({rel: body.decode('utf-8') for rel, body in bodies.items()}),
        encoding='utf-8', capture_output=True, check=True,
    )
    parsed = dict(json.loads(line) for line in result.stdout.split('\n') if line)
    return parsed, {rel: hashlib.sha256(body).hexdigest() for rel, body in bodies.items()}


def suffix_matches(host, suffixes):
    labels = host.split('.')
    return any('.'.join(labels[i:]) in suffixes for i in range(len(labels)))


def narrow_allow_keywords(directory, entry, payload):
    """Expand reviewed source keywords in place and validate retained substrings."""
    if not any(field in entry for field in ('keywords_as_suffixes', 'keyword_replacements', 'reviewed_keywords', 'keyword_routes')):
        return payload
    if entry['group'] != 'allow':
        raise ValueError(f'Keyword reviews require an allow source: {directory}')

    def valid_domains(values):
        return (isinstance(values, list) and values
                and all(isinstance(d, str) and '.' in d and valid_domain(d) for d in values)
                and len(set(values)) == len(values))

    domains = entry.get('keywords_as_suffixes', [])
    if 'keywords_as_suffixes' in entry and not valid_domains(domains):
        raise ValueError(f'Invalid keywords_as_suffixes in {directory}')
    replacements = entry.get('keyword_replacements', {})
    if 'keyword_replacements' in entry and (
            not isinstance(replacements, dict) or not replacements
            or not all(valid_domain_keyword(k) and valid_domains(v) for k, v in replacements.items())):
        raise ValueError(f'Invalid keyword_replacements in {directory}')
    retained = entry.get('reviewed_keywords', [])
    if 'reviewed_keywords' in entry and (
            not isinstance(retained, list) or not retained or not all(map(valid_domain_keyword, retained))
            or len(set(retained)) != len(retained)):
        raise ValueError(f'Invalid reviewed_keywords in {directory}')

    routes = entry.get('keyword_routes', {})
    if not isinstance(routes, dict) or not all(map(valid_domain_keyword, routes)):
        raise ValueError(f'Invalid keyword_routes in {directory}')
    reviewed = set(domains) | replacements.keys() | set(retained) | routes.keys()
    if len(reviewed) != len(domains) + len(replacements) + len(retained) + len(routes):
        raise ValueError(f'Overlapping allow keyword reviews in {directory}')
    keywords = {rule.removeprefix('DOMAIN-KEYWORD,') for rule in payload if rule.startswith('DOMAIN-KEYWORD,')}
    missing = reviewed - keywords
    if missing:
        raise ValueError(f'Stale allow keyword review in {directory}: {sorted(missing)}')
    if 'reviewed_keywords' in entry and keywords - reviewed:
        raise ValueError(f'Unreviewed allow keywords in {directory}: {sorted(keywords - reviewed)}')

    targets = {d: [d] for d in domains}
    targets.update(replacements)
    expansions = {'DOMAIN-KEYWORD,' + key: ['DOMAIN-SUFFIX,' + d for d in values]
                  for key, values in targets.items()}
    return [item for rule in payload for item in expansions.get(rule, (rule,))]


def reclassify_allow_keywords(directory, entry, payload, sources):
    """Replace reviewed substring matches with service-owned suffixes."""
    routes = entry.get('keyword_routes', {})
    if type(routes) is not dict or (routes and entry['group'] != 'allow'):
        raise ValueError(f'Invalid keyword_routes in {directory}')
    consumed = set()
    for keyword, review in routes.items():
        rule = 'DOMAIN-KEYWORD,' + keyword
        if (rule not in payload or type(review) is not dict or set(review) != {'group', 'suffixes'}
                or review['group'] not in ('apple', 'apple-cn', 'china-priority')
                or type(review['suffixes']) is not list or not review['suffixes']
                or any(type(host) is not str or '.' not in host or keyword not in host or not valid_domain(host)
                       for host in review['suffixes'])
                or len(review['suffixes']) != len(set(review['suffixes']))):
            raise ValueError(f'Invalid or stale keyword route in {directory}: {keyword}')
        consumed.add(rule)
        merge_source(sources[review['group']], directory, ('DOMAIN-SUFFIX,' + host for host in review['suffixes']))
    return [rule for rule in payload if rule not in consumed]


def compact_domains(exact, suffixes):
    """Remove only semantically redundant entries within this policy bucket."""
    minimal = set()
    for domain in sorted(suffixes, key=lambda d: (d.count('.'), d)):
        if not suffix_matches(domain, minimal):
            minimal.add(domain)
    remaining_exact = {d for d in exact if not suffix_matches(d, minimal)}
    return sorted(remaining_exact | {'+.' + d for d in minimal})


def partition_china_cidrs(sources, china_ip_rules):
    china_networks = [ipaddress.ip_network(rule.split(',')[1]) for rule in china_ip_rules
                      if rule.startswith(('IP-CIDR,', 'IP-CIDR6,'))]
    ranges = {family: [(int(net.network_address), int(net.broadcast_address))
                       for net in ipaddress.collapse_addresses(n for n in china_networks if n.version == family)]
              for family in (4, 6)}
    ends = {family: [end for _, end in intervals] for family, intervals in ranges.items()}

    def split_cidr(rule):
        kind, value, *options = rule.split(',')
        if kind not in ('IP-CIDR', 'IP-CIDR6'):
            return (), (rule,)
        network = ipaddress.ip_network(value)
        family = network.version
        if family != (4 if kind == 'IP-CIDR' else 6):
            raise ValueError(f'Wrong IP family: {rule}')
        start, end = int(network.network_address), int(network.broadcast_address)
        index = bisect_left(ends[family], start)
        if index == len(ranges[family]) or ranges[family][index][0] > end:
            return (), (rule,)
        address = type(network.network_address)

        def cidrs(first, last):
            return [','.join((kind, str(net), *options)) for net in
                    ipaddress.summarize_address_range(address(first), address(last))]

        mainland, remaining = [], []
        while index < len(ranges[family]) and ranges[family][index][0] <= end:
            left, right = ranges[family][index]
            if start < left:
                remaining.extend(cidrs(start, left - 1))
            mainland.extend(cidrs(max(start, left), min(end, right)))
            start = right + 1
            index += 1
        if start <= end:
            remaining.extend(cidrs(start, end))
        return mainland, remaining

    for group in ('apple', 'google', 'proxy'):
        for name, payload in list(sources[group].items()):
            mainland, overseas = [], []
            for rule in payload:
                cn, remaining = split_cidr(rule)
                mainland.extend(cn)
                overseas.extend(remaining)
            if mainland:
                merge_source(sources['china'], name, mainland)
            if overseas:
                sources[group][name] = overseas
            else:
                del sources[group][name]


def merge_source(group_sources, name, payload):
    previous = group_sources.get(name, ())
    group_sources[name] = list(dict.fromkeys(itertools.chain(previous, payload)))


def union_rules(group_sources):
    return {rule for payload in group_sources.values() for rule in payload}


def move_covered(sources, destination, candidates, rules):
    covered = rule_coverage(rules)
    for group in candidates:
        for name, payload in list(sources[group].items()):
            moved, kept = [], []
            for rule in payload:
                (moved if covered(rule) else kept).append(rule)
            if moved:
                merge_source(sources[destination], name, moved)
            if kept:
                sources[group][name] = kept
            else:
                del sources[group][name]


def split_proxy_services(sources, original_proxy_sources):
    video = set()
    for name in ('YouTube', 'YouTubeMusic'):
        for rule in original_proxy_sources.get(name, ()):
            host = domain_host(rule)
            if rule == 'DOMAIN-KEYWORD,youtube' or (host and (
                    host in YOUTUBE_SUFFIXES or host.startswith(('youtube.', 'youtubego.'))
                    or host == 'music.youtube.com')):
                video.add(rule)
    for name in VIDEO_SOURCES:
        allowed = VIDEO_SOURCE_DOMAINS.get(name)
        for rule in original_proxy_sources.get(name, ()):
            host = domain_host(rule)
            if rule in VIDEO_CLASSICAL_RULES or (host and host not in VIDEO_EXCLUDED_DOMAINS
                                                  and (allowed is None or host in allowed)):
                video.add(rule)
    meta = META_EXTRA_RULES | {rule for name in META_PROVIDER_SOURCES for rule in original_proxy_sources.get(name, ())
                             if rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,', 'DOMAIN-KEYWORD,'))
                             and rule != 'DOMAIN-SUFFIX,bintray.com'}
    x = {'DOMAIN-KEYWORD,twimg'} | {rule for rule in original_proxy_sources.get('Twitter', ())
                                 if rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,', 'DOMAIN-KEYWORD,'))
                                 and rule != 'DOMAIN-SUFFIX,grok.com'}
    airules = AI_CLASSICAL_RULES | {'DOMAIN-SUFFIX,deepmind.com', 'DOMAIN-SUFFIX,dialogflow.com',
                                  'DOMAIN-SUFFIX,api.ai'}
    original_proxy_rules = union_rules(original_proxy_sources)
    for group, rules, missing in (
        ('video', video, ()), ('ai', airules, ()),
        ('meta', meta, META_EXTRA_RULES if any(name in original_proxy_sources for name in META_PROVIDER_SOURCES) else ()),
        ('x', x, ('DOMAIN-KEYWORD,twimg',) if 'Twitter' in original_proxy_sources else ()),
    ):
        existing = union_rules(sources[group])
        # Keep narrow scopes found in the original modules and include shared
        # rules returned to Proxy by service extraction.
        available = original_proxy_rules | union_rules(sources['proxy'])
        available.update(union_rules(sources['google']), union_rules(sources['microsoft']))
        selected = rules & available
        selected.update(missing)
        new = selected - existing
        move_covered(sources, group, ('proxy', 'china', 'google', 'microsoft'), existing | selected)
        missing_sources = new - union_rules(sources[group])
        if missing_sources:
            merge_source(sources[group], 'Reviewed service endpoints', sorted(missing_sources))
    # Classical AI identifiers can be absent from the pinned source but remain
    # useful for hostnames outside the explicit service suffixes.
    if sources['ai']:
        merge_source(sources['ai'], 'Reviewed AI keywords', sorted(AI_CLASSICAL_RULES - union_rules(sources['ai'])))
    for group in ('meta', 'x'):
        move_covered(sources, 'ai', (group,), union_rules(sources['ai']))


def compact_networks(networks):
    result = []
    for version in (4, 6):
        result.extend(ipaddress.collapse_addresses(n for n in networks if n.version == version))
    rendered = []
    for network in result:
        address = network.network_address
        # Python versions differ in whether IPv4-mapped IPv6 uses hexadecimal
        # or dotted IPv4 notation. Keep publication bytes stable across both.
        if network.version == 6 and address.ipv4_mapped is not None:
            rendered.append(f'::ffff:{address.ipv4_mapped}/{network.prefixlen}')
        else:
            rendered.append(str(network))
    return rendered


def _require_cidr(kind, value):
    if not valid_cidr(value, 4 if kind == 'IP-CIDR' else 6):
        raise ValueError(f'Invalid CIDR or IP family: {kind},{value}')


def split_rules(rules):
    exact, suffixes, networks, classical = set(), set(), set(), set()
    for rule in rules:
        fields = rule.split(',')
        if len(fields) not in (2, 3) or not fields[1]:
            raise ValueError(f'Malformed rule: {rule}')
        kind, value = fields[:2]
        option = fields[2] if len(fields) == 3 else None
        if option not in (None, 'no-resolve'):
            raise ValueError(f'Unexpected option: {rule}')
        if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
            if option or not valid_domain(value):
                raise ValueError(f'Review new domain syntax before conversion: {rule}')
            # Single-label domains and strings resembling IPs remain DOMAIN rules.
            (exact if kind == 'DOMAIN' else suffixes).add(value)
        elif kind in ('IP-CIDR', 'IP-CIDR6'):
            _require_cidr(kind, value)
            if option == 'no-resolve':
                networks.add(ipaddress.ip_network(value, strict=True))
            else:
                # PotatoChat has resolving IP rules. Keep their DNS behavior.
                classical.add(rule)
        elif kind in ('DOMAIN-KEYWORD', 'PROCESS-NAME', 'IP-ASN'):
            if option and kind != 'IP-ASN':
                raise ValueError(f'Unexpected no-resolve: {rule}')
            if kind == 'DOMAIN-KEYWORD' and not valid_domain_keyword(value):
                raise ValueError(f'Invalid DOMAIN-KEYWORD: {rule}')
            if kind == 'PROCESS-NAME' and not valid_process_name(value):
                raise ValueError(f'Invalid PROCESS-NAME: {rule}')
            if kind == 'IP-ASN' and not valid_asn(value):
                raise ValueError(f'Invalid IP-ASN: {rule}')
            classical.add(rule)
        else:
            raise ValueError(f'Unsupported rule kind: {rule}')
    return {
        'domain': compact_domains(exact, suffixes),
        'ipcidr': compact_networks(networks),
        'classical': sorted(classical),
    }, {
        'domain': len(exact) + len(suffixes),
        'ipcidr': len(networks),
        'classical': len(classical),
    }


def ordered_buckets(buckets):
    return [(group, behavior) for group, behavior in RULE_ORDER if buckets[group][behavior]]


def target(group, policies):
    policy = BUCKET_POLICY[group]
    return policies.get(policy, policy)


def policy_names(args):
    names = {}
    for group, default in POLICY_DEFAULTS.items():
        name = getattr(args, group.replace('-', '_') + '_group', default)
        if (not isinstance(name, str) or not name or name.strip() != name
                or any(ord(c) < 32 or 127 <= ord(c) <= 159 or c == ',' for c in name)
                or name in ('DIRECT', 'REJECT', 'REJECT-DROP')):
            raise ValueError(f'{default} group must be a nonempty custom name without commas or control characters')
        names[group] = name
    return names


def add_policy_arguments(parser):
    for group, default in POLICY_DEFAULTS.items():
        parser.add_argument(f'--{group}-group', default=default)
    for name in ('apple', 'microsoft', 'google', 'foreign-cn'):
        parser.add_argument(f'--{name}-policy', type=Path, default=WORKSPACE / f'config/{name}-routing.json')


def render_priority_sections(sections, local):
    """Render personal group names; source links are an explicit per-entry choice."""
    entries = {entry['annotation_name']: entry for entry in local['audit']
               if entry['group'] in PRIORITY_GROUPS}
    lines = []
    for section in sections:
        owners = [entries[name] for name in section['sources']]
        if lines:
            lines.append('')
        lines.append('  # ' + ' / '.join(entry['name'] for entry in owners))
        for entry in owners:
            if entry['source_comment']:
                lines.extend('  # Source: ' + reference for reference in entry['references'])
        lines.append(f"  # {len(section['values'])} rules")
        lines.extend('  - ' + q(value) for value in section['values'])
    return '\n'.join(lines) + '\n'


def append_target(rule, policy):
    fields = rule.split(',')
    return ','.join(fields[:2] + [policy] + fields[2:])


def render_config(buckets, policies, base_url=None, inline=False):
    ordered = ordered_buckets(buckets)
    required = dict.fromkeys([target(group, policies) for group, _ in ordered
                              if target(group, policies) not in ('DIRECT', 'REJECT')]
                             + [policies['china'], policies['proxy']])
    header = [
        CONFIG_HEADER,
        '# Replace rule-providers and rules; retain the rest of your configuration.',
        '# Required existing policies: ' + ', '.join(required),
        '# This fragment does not define policy groups.',
    ]
    if inline:
        header += [
            '# Inline domain/IP sets; classical entries are expanded into rules.',
            '# Requires Stash iOS/tvOS 3.6+ or macOS 4.3+.',
        ]
    elif base_url:
        header += [REMOTE_MARKER + 'upload rules/ to the configured URL before use.']
    else:
        header += ['# Local rules: place files in the Stash resource directory rules/stash-optimized/.']
    lines = header + ['', 'mode: rule', '', 'rule-providers:']
    for group, behavior in ordered:
        if inline and behavior == 'classical':
            continue
        name = f'{group}-{behavior}'
        lines += [f'  {name}:', f'    behavior: {behavior}']
        if inline:
            lines += ['    type: inline', '    payload:']
            lines += ['      - ' + q(v) for v in buckets[group][behavior]]
        else:
            lines += ['    format: yaml']
            if base_url:
                lines += [f'    url: {q(base_url.rstrip("/") + "/" + name + ".yaml")}', '    interval: 86400']
            else:
                lines += [f'    path: ./rules/stash-optimized/{name}.yaml']
        lines.append('')
    lines += ['rules:']
    for group, behavior in ordered:
        policy = target(group, policies)
        comment = ' # ' + {'domain': 'Domain rules.', 'ipcidr': 'IP ranges.', 'classical': 'Other rules.'}[behavior]
        if inline and behavior == 'classical':
            lines += ['  - ' + q(append_target(rule, policy)) + comment for rule in buckets[group][behavior]]
        else:
            rule = f'RULE-SET,{group}-{behavior},{policy}'
            if behavior == 'ipcidr':
                rule += ',no-resolve'
            lines += ['  - ' + q(rule) + comment]
    lines += ['  - ' + q('GEOIP,CN,' + policies['china']) + ' # Regional fallback.',
              '  - ' + q('MATCH,' + policies['proxy']) + ' # Default policy.']
    return '\n'.join(lines) + '\n'


def source_commit(root):
    # A plain rule/Clash snapshot can live inside the publishing repository.
    # Do not let git walk up to the enclosing checkout and report its HEAD.
    checkout = root.parent.parent if root.parts[-2:] == ('rule', 'Clash') else root
    if not (checkout / '.git').exists():
        return 'unknown'
    try:
        return subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'


POLICY_SELECTIONS = {
    'ai': 'Use an overseas exit suited to the AI services you use.',
    'video': 'Use an exit in the region of your streaming subscriptions.',
    'google': 'Use your preferred overseas Google exit.',
    'apple': 'Use the exit you prefer for international Apple services.',
    'microsoft': 'Use the exit you prefer for international Microsoft services.',
    'meta': 'Use your preferred overseas Meta exit.',
    'x': 'Use your preferred overseas X exit.',
    'proxy': 'Use your general overseas exit. Handles the final MATCH.',
    'apple-cn': 'Select DIRECT or a mainland exit for Apple China.',
    'microsoft-cn': 'Select DIRECT or a mainland exit for Microsoft China.',
    'google-cn': 'Select DIRECT or a mainland exit for Google China endpoints.',
    'game-cn': 'Select DIRECT or a mainland exit for game downloads and regional services.',
    'foreign-cn': 'Select DIRECT or a mainland exit for other foreign companies’ China sites.',
    'china': 'Select DIRECT or a mainland exit. Handles domestic services and the China GEOIP fallback.',
    'DIRECT': 'Built in. Handles allow rules, ChinaDNS and NTP time synchronization.',
    'REJECT': 'Built in. Blocks matches from the filtering providers.',
}


def render_policy_guide(report):
    """Describe logical or sharded providers using the same validated report."""
    policies = report.get('policy_groups', POLICY_DEFAULTS)
    sections = report.get('annotation_sections', {})
    logical = {part: name for name, parts in report.get('provider_shards', {}).items() for part in parts}
    providers = {group: [] for group in POLICY_SELECTIONS}
    for name in report['rule_order']:
        bucket = logical.get(name, name).rsplit('-', 1)[0]
        providers[BUCKET_POLICY[bucket]].append(name)
    lines = [
        '# Stash policy groups', '',
        'Generated by the Stash rule builder. Copy both configuration sections from the same revision.',
        'Create or rename the 14 business groups in your main Stash configuration. DIRECT and REJECT are built in.',
        '',
        '| Policy | Rule count | Recommended Stash selection |',
        '| --- | ---: | --- |',
    ]
    for group, names in providers.items():
        policy = policies.get(group, group)
        label = policy.replace('|', '&#124;').replace('`', '&#96;')
        count = sum(report['providers'][name] for name in names)
        lines.append(f'| {label} | {count:,} | {POLICY_SELECTIONS[group]} |')
    lines += ['', '## Provider files and contributing sources', '',
              'Sources are ranked by the number of annotated entries. Shared sections can credit multiple sources.', '']
    for group, names in providers.items():
        lines += [f'### {policies.get(group, group)}', '']
        if not names:
            lines += ['No providers in this build.', '']
            continue
        ranked = Counter()
        for name in names:
            lines.append(f"- [{name}.yaml](../rules/{name}.yaml) ({report['providers'][name]:,} rules)")
            for section in sections.get(name, ()):
                for source in section['sources']:
                    ranked[source] += section['entries']
        if ranked:
            top = sorted(ranked, key=lambda source: (-ranked[source], source))[:5]
            lines += ['', 'Top contributing sources include ' + ', '.join(top) + '.']
        lines.append('')
    lines += [
        '## Precedence', '',
        '1. Personal priority domains',
        '2. Allow, then reject, then fixed direct infrastructure for DNS and NTP',
        '3. Domestic priority and the five China-site groups',
        '4. Overseas service domains in Video, AI, Google, Apple, Microsoft, Meta, X order',
        '5. Apple and Microsoft classical exceptions',
        '6. Broad Proxy and China domains, including the mainland TLD fallback',
        '7. Remaining classical rules',
        '8. IP ranges, China GEOIP, and the final Proxy match',
    ]
    return ('\n'.join(lines) + '\n').encode('utf-8')


def render_readme(report, classification):
    """Render the generated USAGE.txt guide."""
    counts = report['providers']
    totals = {b: sum(v for k, v in counts.items() if k.endswith('-' + b)) for b in BEHAVIORS}
    lines = [
        'Stash routing rules',
        '',
        f"Sources reviewed: {report['classified_sources']}; included: {report['included_sources']}.",
        f"Providers: {report['provider_count']}; entries after compaction: {report['provider_entries_after_compaction']}.",
        f"Types: domain={totals['domain']}, ipcidr={totals['ipcidr']}, classical={totals['classical']}.",
        'Counts include overlap between policies; they are not unique destination counts.',
        '',
        'Configuration',
        'Replace rule-providers and rules. Keep the nodes, subscriptions, DNS and policy groups in your main configuration.',
        'See docs/policy-groups.md for policy names, providers and recommended selections.',
        '',
        'Output formats',
        '- Local: stash-routing.yaml plus rules/*.yaml. Place files under rules/stash-optimized/ in the Stash resource directory.',
        '  Importing the fragment does not copy adjacent files. Resource paths are not host filesystem paths.',
        '- Inline: stash-routing.inline.yaml. Domain/IP sets are embedded; classical entries are expanded into rules.',
        '  Requires Stash iOS/tvOS 3.6+ or macOS 4.3+. Local and inline outputs do not refresh automatically.',
        '- Remote: pass --base-url with the hosted rules directory to create stash-routing.remote.yaml.',
        '  Stash checks remote files every 86400 seconds. Rebuilding and uploading are separate steps; the generator does not upload files.',
        '  Remote providers omit path; local providers retain resource paths.',
        '',
        'Rule order',
        'Personal priority > allow, reject, and fixed DNS/NTP (in that order) > mainland priority and China sites > overseas services > Apple/Microsoft classical > broad domains > other classical > IP ranges and fallbacks.',
        f"The regional fallback uses {report['policy_groups']['china']}; the final MATCH uses {report['policy_groups']['proxy']}.",
        '',
        'Coverage and annotations',
        'Each policy is compacted separately. Exact domains remain exact; +.name includes the domain and its subdomains.',
        'Domain and CIDR compaction preserves coverage. Cross-policy overlap is resolved by rule order.',
        'Source sections identify contributing lists, not exclusive service ownership; aggregate sections use a representative source.',
        'Each classical provider deduplicates and sorts rule strings lexicographically, retaining options.',
        'Each ipcidr reference uses no-resolve. Resolving PotatoChat IP entries remain classical.',
        'Service entries are separated from ordinary policy buckets; reviewed shared infrastructure remains in ordinary routing.',
        'Excluding one source does not remove entries supplied by other aggregate lists.',
        '',
        'Excluded sources',
    ]
    for directory in report['excluded_sources']:
        lines.append(f"- {directory}: {classification['entries'][directory]['reason']}")
    lines += [
        '', 'Audit and rebuild',
        'source-audit.json records decisions and source SHA-256 values; report.json records provider counts and overlaps.',
        f"Primary source commit: {report['source_commit']}",
        'Primary source: https://github.com/blackmatrix7/ios_rule_script/tree/master/rule/Clash',
        'Source files are unchanged; outputs are classified, compacted and annotated. See UPSTREAM-LICENSE.txt.',
        'Requirements: Python 3.9+, Ruby/Psych and Git; no pip dependencies.',
        '  python3 scripts/build_stash_rules.py --proxy-group "Existing Policy"',
        '  python3 -B tests/test_stash_rules.py',
        'Edit config/source-classification.json and supplement policies, then regenerate.',
        'Unclassified primary source directories and unreviewed AI supplement, service-routing, or allow-keyword changes stop generation.',
        'Content updates inside already-classified primary sources require PR diff review.',
        'Checks cover YAML, per-policy coverage, rule order and local/inline equivalence. Stash runtime and live traffic have not been measured.',
    ]
    if report.get('ai_supplement'):
        ai = report['ai_supplement']
        lines += [
            '', 'Reviewed AI supplement',
            'Source: https://github.com/VPSDance/ai-proxy-rules',
            f"Source commit: {ai['source_commit']}",
            'Decisions: config/ai-supplement.json. Source hashes: source-audit.json.',
            'Only reviewed service domains are adopted; shared infrastructure, telemetry and new network/process rules require review.',
            'License copy: LICENSES/ai-proxy-rules-MIT.txt. Local upstream checkouts are under upstream/.',
        ]
    if report.get('local_supplement'):
        local = report['local_supplement']
        lines += [
            '', 'Local supplement',
            f"Input: {local['file']}; entries: {local['entry_count']}; domain rules: {local['rule_count']}.",
            'Maintain config/local-supplement.json separately from AI review decisions. Personal priority entries precede allow, reject, and fixed DNS/NTP.',
            'References may be empty for locally maintained entries; rules are read from the local manifest.',
            'source_comment=false hides section source links; supplied references remain in the audit.',
            'Referenced websites are not accessed during generation.',
        ]
    return '\n'.join(lines) + '\n'


def build(args):
    root = args.source.absolute()
    if args.output.is_symlink():
        raise ValueError(f'Build output must not be a symlink: {args.output}')
    output = args.output.resolve()
    policies = policy_names(args)
    if args.base_url:
        uri = urlsplit(args.base_url)
        if uri.scheme not in ('http', 'https') or not uri.netloc or uri.query or uri.fragment or uri.username:
            raise ValueError('--base-url must be an HTTP(S) directory URL without query, fragment, or credentials')
    classification = json.loads(_read_regular_file(args.classification), object_pairs_hook=_unique_object)
    entries = classification['entries']
    if 'counts' in classification and Counter(entry['group'] for entry in entries.values()) != classification['counts']:
        raise ValueError('Source classification group counts differ from the inventory')
    inventory = _source_inventory(root)
    actual = {p.parent.as_posix() for p in inventory}
    expected = actual - SKIPPED_LEGACY
    if set(entries) != expected:
        raise ValueError(f'Classification drift: missing={sorted(expected-set(entries))}, stale={sorted(set(entries)-expected)}')
    paths = []
    for directory, meta in entries.items():
        chosen = selected_source(Path(directory), inventory).as_posix()
        if meta['source'] != chosen:
            raise ValueError(f'Source variant changed; review {directory}: {chosen}')
        paths.append(chosen)
    parsed, digests = load_payloads(root, paths)
    sources = {g: {} for g in GROUPS}
    audit = []
    types = Counter()
    all_rules = set()
    all_count = 0
    for directory, meta in entries.items():
        group = meta['group']
        if group not in (*GROUPS, 'exclude') or group in PRIORITY_GROUPS:
            raise ValueError(f'Unknown group: {group}')
        payload = parsed[meta['source']]
        all_count += len(payload)
        all_rules.update(payload)
        record = dict(directory=directory, **meta, effective_group=group, input_rule_count=len(payload),
                      repository='blackmatrix7/ios_rule_script')
        record['sha256'] = digests[meta['source']]
        audit.append(record)
        payload = narrow_allow_keywords(directory, meta, payload)
        if group == 'exclude':
            continue
        payload = reclassify_allow_keywords(directory, meta, payload, sources)
        merge_source(sources[group], directory, (normalize_mainland_rule(rule) for rule in payload))
    # Coverage and partitioning can discard or rewrite CIDRs before compaction.
    for annotated in sources.values():
        for rule in union_rules(annotated):
            if rule.startswith(('IP-CIDR,', 'IP-CIDR6,')):
                kind, value, *options = rule.split(',')
                if options not in ([], ['no-resolve']):
                    raise ValueError(f'Unexpected IP option: {rule}')
                _require_cidr(kind, value)
    base_audit = list(audit)
    ai = None
    ai_source = getattr(args, 'ai_source', None)
    if ai_source is not None:
        ai_source = ai_source.absolute()
        ai = load_ai_supplement(ai_source, args.ai_policy)
        ai_groups = {'proxy': 'ai', 'direct-priority': 'china-priority'}
        for decision, annotated in ai['sources'].items():
            group = ai_groups[decision]
            for name, payload in annotated.items():
                if name in sources[group]:
                    raise ValueError(f'Duplicate annotation source: {name}')
                sources[group][name] = payload
        audit.extend(dict(record, repository='VPSDance/ai-proxy-rules') for record in ai['audit'])
    local = None
    local_path = getattr(args, 'local_supplement', None)
    if local_path is not None:
        local = load_local_supplement(local_path)
        for group, annotated in local['sources'].items():
            for name, payload in annotated.items():
                if name in sources[group]:
                    raise ValueError(f'Duplicate annotation source: {name}')
                sources[group][name] = payload
        audit.extend(local['audit'])
    foreign_cn_routing = partition_cn_domains(sources, getattr(args, 'foreign_cn_policy', None))

    merge_source(sources['infra-direct'], 'Apple time services', APPLE_TIME_RULES)
    move_covered(sources, 'infra-direct', ('allow', 'china', *OVERSEAS_GROUPS[2:]),
                 union_rules(sources['infra-direct']))
    merge_source(sources['china'], 'Mainland TLD fallback',
                 sorted('DOMAIN-SUFFIX,' + suffix for suffix in MAINLAND_SUFFIXES))

    raw = {group: union_rules(annotated) for group, annotated in sources.items()}
    original_proxy_sources = sources['proxy']
    service_reports = {group: apply_service_routing(raw, sources, group, getattr(args, group + '_policy', None))
                       for group in ('google', 'apple', 'microsoft')}
    split_proxy_services(sources, original_proxy_sources)
    # Overseas services are selected before ordinary buckets. China-priority
    # and the regional groups already own the reviewed narrower exceptions.
    move_covered(sources, 'china-priority', ('proxy', 'china', *OVERSEAS_SERVICES),
                 {rule for rule in union_rules(sources['china-priority']) if domain_host(rule)})
    china_ips = parsed[entries['ChinaIPs']['source']] if 'ChinaIPs' in entries else ()
    partition_china_cidrs(sources, china_ips)
    raw = {group: union_rules(annotated) for group, annotated in sources.items()}
    group_raw_counts = {group: sum(len(values) for values in sources[group].values())
                        for group in GROUPS if sources[group]}
    for group in OVERSEAS_GROUPS:
        leaked = sorted(rule for rule in raw[group] if domain_host(rule) and is_mainland_host(domain_host(rule)))
        if leaked:
            raise ValueError(f'Mainland domain leakage in {group}: {leaked}')
    for group in ('china-priority', 'priority-china', *CN_GROUPS):
        if any(domain_host(rule) in MAINLAND_SUFFIXES for rule in raw[group]):
            raise ValueError(f'Mainland TLD fallback is reserved for china-domain: {group}')

    buckets, before, sections = {}, {}, {}
    for group in GROUPS:
        buckets[group], before[group] = split_rules(raw[group])
        if group in OVERSEAS_SERVICES and any(
                rule.split(',', 1)[0] not in ('DOMAIN-KEYWORD', 'PROCESS-NAME') for rule in buckets[group]['classical']):
            raise ValueError(f'{group.title()} classical rules must contain only keywords/processes; review new network rules before changing their priority')
        for behavior, values in buckets[group].items():
            if values and (group, behavior) not in RULE_ORDER:
                raise ValueError(f'No reviewed routing layer for {group}-{behavior}')
        sections[group] = annotate_bucket(buckets[group], sources[group])
        for behavior in BEHAVIORS:
            buckets[group][behavior] = [value for section in sections[group][behavior] for value in section['values']]
    included_unique = set.union(*raw.values())
    types.update(r.split(',', 1)[0] for r in included_unique)
    count_after = sum(len(v) for g in buckets.values() for v in g.values())
    cross_policy = []
    for left, right in itertools.combinations(GROUPS, 2):
        overlap = raw[left] & raw[right]
        if overlap:
            cross_policy.append(dict(groups=[left, right], exact_rule_overlap=len(overlap), examples=sorted(overlap)[:8]))
    files = {}
    file_counts = {}
    for group in GROUPS:
        for behavior in BEHAVIORS:
            values = buckets[group][behavior]
            if not values:
                continue
            name = f'{group}-{behavior}'
            policy = target(group, policies)
            text = f'# {name} | {len(values)} rules\n'
            text += f'# Policy: {policy}; earlier configuration rules take precedence.\n'
            if behavior == 'domain':
                text += '# +.name includes the domain and its subdomains; plain names match exactly.\n'
            elif behavior == 'ipcidr':
                text += '# IP ranges; keep no-resolve on the RULE-SET reference.\n'
            else:
                text += '# Classical rules are deduplicated and sorted lexicographically with options preserved.\n'
            text += '# Generated from reviewed inputs; source sections do not imply exclusive ownership.\n'
            if group in PRIORITY_GROUPS:
                text += PRIORITY_ATTRIBUTION + '\n'
            elif all(owner.startswith('Local supplement / ') for section in sections[group][behavior]
                     for owner in section['sources']):
                text += LOCAL_SOURCE_ATTRIBUTION + ' audit: ../source-audit.json\n'
            else:
                text += '# Source: blackmatrix7/ios_rule_script; audit: ../source-audit.json\n'
            if behavior == 'domain' and any(name.startswith('AI / ') for name in sources[group]):
                text += '# Additional source: VPSDance/ai-proxy-rules; review: config/ai-supplement.json.\n'
            if local is not None and behavior == 'domain' and any(
                    name.startswith('Local supplement / ') for name in sources[group]) and group not in PRIORITY_GROUPS:
                text += '# Local supplement: config/local-supplement.json; see audit for input hashes.\n'
            text += 'payload:\n' + (render_priority_sections(sections[group][behavior], local)
                                   if group in PRIORITY_GROUPS else render_sections(sections[group][behavior]))
            files['rules/' + name + '.yaml'] = text.encode('utf-8')
            file_counts[name] = len(values)
    files['stash-routing.yaml'] = render_config(buckets, policies).encode('utf-8')
    files['stash-routing.inline.yaml'] = render_config(buckets, policies, inline=True).encode('utf-8')
    if args.base_url:
        files['stash-routing.remote.yaml'] = render_config(buckets, policies, args.base_url).encode('utf-8')
    report = {
        'generated_at': datetime.now(ZoneInfo('Asia/Singapore')).isoformat(timespec='seconds'),
        'source_commit': source_commit(root),
        'classification_commit': classification.get('source_commit'),
        'policy_groups': policies,
        **{group.replace('-', '_') + '_group': name for group, name in policies.items()},
        **{group + '_routing': routing for group, routing in service_reports.items()},
        'foreign_cn_routing': foreign_cn_routing,
        'apple_time_direct_rules': [append_target(rule, 'DIRECT') for rule in APPLE_TIME_RULES],
        'scanned_rule_directories': len(actual),
        'legacy_duplicate_directories': sorted(SKIPPED_LEGACY),
        'classified_sources': len(entries),
        'included_sources': sum(r['effective_group'] != 'exclude' for r in base_audit),
        'excluded_sources': [r['directory'] for r in base_audit if r['effective_group'] == 'exclude'],
        'all_sources_rule_count': all_count,
        'all_sources_exact_unique_rules': len(all_rules),
        'included_rule_count_with_source_overlap': sum(group_raw_counts.values()),
        'included_exact_unique_rules_across_groups': len(included_unique),
        'policy_bucket_rules_before_compaction': {g: len(raw[g]) for g in GROUPS},
        'by_group_input_count': dict(group_raw_counts),
        'by_group_before_compaction': before,
        'provider_entries_after_compaction': count_after,
        'provider_count': len(file_counts),
        'providers': file_counts,
        'annotation_sections': {
            f'{group}-{behavior}': [
                dict(sources=section['sources'], merged=section['merged'], entries=len(section['values']))
                for section in sections[group][behavior]
            ]
            for group in GROUPS for behavior in BEHAVIORS if sections[group][behavior]
        },
        'included_unique_rule_types': dict(types),
        'exact_cross_group_overlaps': cross_policy,
        'rule_order': [f'{g}-{b}' for g, b in ordered_buckets(buckets)],
        'notes': [
            'Mainland TLD fallback is confined to China. Reviewed foreign China sites have their own policies.',
            'Apple, Google and Proxy CIDRs are partitioned against pinned ChinaIPs.',
            'Counts include cross-policy overlap. Earlier layers take precedence.',
            'Source sections describe contributing lists; exclusions omit modules as independent inputs.',
            'An IP section names sources covering its whole range or marks cross-source merging.',
            'All IP providers use no-resolve. Resolving IP entries remain classical.',
            'Reviewed allow keywords are scoped through keywords_as_suffixes, keyword_replacements, and keyword_routes. reviewed_keywords lists retained substrings.',
            'The configuration references existing Stash policies. Runtime import and memory were not measured.',
        ],
    }
    if ai is not None:
        report['ai_supplement'] = ai['summary']
        report['source_commits'] = {'blackmatrix7/ios_rule_script': report['source_commit'],
                                    'VPSDance/ai-proxy-rules': ai['summary']['source_commit']}
        report['notes'].append('classified_sources, included_sources and all_sources_* count the primary upstream; ai_supplement describes the reviewed AI source. Bucket counts include all enabled sources.')
        files['LICENSES/ai-proxy-rules-MIT.txt'] = _read_regular_under(ai_source, 'LICENSE')
    if local is not None:
        report['local_supplement'] = local['summary']
        report['notes'].append('local_supplement describes independently maintained domain additions. Personal priority domains precede allow, reject, and fixed DNS/NTP. Other additions join existing policy buckets. No upstream dependency is added.')
    files[POLICY_GUIDE] = render_policy_guide(report)
    files['report.json'] = (json.dumps(report, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    files['source-audit.json'] = (json.dumps(audit, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    files['USAGE.txt'] = render_readme(report, classification).encode('utf-8')
    try:
        files['UPSTREAM-LICENSE.txt'] = _read_regular_under(root.parents[1], 'LICENSE')
    except FileNotFoundError:
        pass  # A standalone primary snapshot may omit the upstream license.
    write_outputs(output, files)
    print(json.dumps({k: report[k] for k in ('included_sources', 'excluded_sources', 'provider_count', 'providers', 'provider_entries_after_compaction')}, ensure_ascii=False, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=WORKSPACE / 'upstream/ios_rule_script/rule/Clash')
    parser.add_argument('--ai-source', type=Path, default=WORKSPACE / 'upstream/ai-proxy-rules')
    parser.add_argument('--ai-policy', type=Path, default=WORKSPACE / 'config/ai-supplement.json')
    parser.add_argument('--local-supplement', type=Path, default=WORKSPACE / 'config/local-supplement.json')
    parser.add_argument('--classification', type=Path, default=WORKSPACE / 'config/source-classification.json')
    parser.add_argument('--output', type=Path, default=WORKSPACE / '.local/build')
    add_policy_arguments(parser)
    parser.add_argument('--base-url', help='Actual hosted rules directory; generates an additional remote config, but uploads nothing')
    build(parser.parse_args())


if __name__ == '__main__':
    main()
