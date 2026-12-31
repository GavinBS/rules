#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Independently verify generated Stash rule files against their source data.

Uses only Python's standard library and Ruby/Psych. It does not import the
generator or run Stash; checks cover YAML, coverage, DNS options, and routing
order, not measured runtime memory or client import compatibility.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from contextlib import contextmanager
from datetime import date
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import urlsplit


WORKSPACE = Path(__file__).resolve().parents[1]
POLICIES = {
    'ai': 'AI', 'video': 'Video', 'google': 'Google', 'apple': 'Apple', 'microsoft': 'Microsoft',
    'meta': 'Meta', 'x': 'X', 'proxy': 'Proxy', 'apple-cn': 'AppleCN', 'microsoft-cn': 'MicrosoftCN',
    'google-cn': 'GoogleCN', 'game-cn': 'GameCN', 'foreign-cn': 'ForeignCN', 'china': 'China',
}
REGIONAL = ('apple-cn', 'microsoft-cn', 'google-cn', 'game-cn', 'foreign-cn')
SERVICES = ('video', 'ai', 'google', 'apple', 'microsoft', 'meta', 'x')
PERSONAL = ('priority-ai', 'priority-proxy', 'priority-china')
OVERSEAS = ('priority-ai', 'priority-proxy', *SERVICES, 'proxy')
MAINLAND = {'cn', 'xn--fiqs8s', 'xn--fiqz9s'}
LOCAL_GROUPS = (*PERSONAL, 'allow', 'reject', 'china-priority', *REGIONAL, *SERVICES, 'proxy', 'china')
GROUPS = (*LOCAL_GROUPS, 'infra-direct')
ORDER = (
    'priority-ai-domain', 'priority-proxy-domain', 'priority-china-domain',
    'allow-domain', 'allow-classical', 'allow-ipcidr',
    'reject-domain', 'reject-classical', 'reject-ipcidr', 'infra-direct-domain', 'infra-direct-ipcidr',
    'china-priority-domain', 'china-priority-ipcidr',
    'apple-cn-domain', 'microsoft-cn-domain', 'google-cn-domain', 'game-cn-domain', 'foreign-cn-domain',
    'video-domain', 'ai-domain', 'google-domain', 'apple-domain', 'microsoft-domain', 'meta-domain', 'x-domain',
    'apple-classical', 'microsoft-classical', 'proxy-domain', 'china-domain',
    'video-classical', 'ai-classical', 'google-classical', 'meta-classical', 'x-classical',
    'proxy-classical', 'china-classical', 'apple-ipcidr', 'google-ipcidr', 'proxy-ipcidr', 'china-ipcidr',
)
APPLE_TIMES = {'DOMAIN-SUFFIX,time.apple.com', 'DOMAIN-SUFFIX,time.asia.apple.com'}
LEGACY = {
    "Assassin'sCreed/Assassin'sCreed-Odyssey",
    "Assassin'sCreed/Assassin'sCreed-Origins",
}
RUBY_READER = r'''
require 'yaml'
require 'json'
JSON.parse(STDIN.read).each do |path, text|
  tree = Psych.parse(text)
  stack = [tree]
  until stack.empty?
    node = stack.pop
    if node.is_a?(Psych::Nodes::Mapping)
      keys = node.children.each_slice(2).map { |key, value| key.value }
      raise "Duplicate YAML key in #{path}" unless keys.uniq.length == keys.length
    end
    stack.concat(node.children) if node.respond_to?(:children) && node.children
  end
  data = YAML.safe_load(text)
  STDOUT.puts(JSON.generate([path, data]))
end
'''


def require(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def _directory_fd(root, relative):
    path = Path(relative)
    require(not path.is_absolute() and '..' not in path.parts, f'Unsafe directory: {relative}')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for component in path.parts:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _yaml_inventory(root, directory='.', *, recursive=True):
    """Enumerate relative paths without dereferencing links during discovery."""
    pending = [Path(directory)]
    files = set()
    while pending:
        parent = pending.pop()
        with _directory_fd(root, parent) as fd:
            for name in os.listdir(fd):
                path = parent / name
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), root / path)
                if recursive and stat.S_ISDIR(mode):
                    pending.append(path)
                elif name.endswith('.yaml'):
                    require(stat.S_ISREG(mode), f'Expected regular YAML file: {path}')
                    files.add(path.as_posix())
    return files


def _read_regular_under(root, relative):
    path = Path(relative)
    require(path.name not in ('', '..'), f'Unsafe filename: {relative}')
    with _directory_fd(root, path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode), f'Expected regular file: {path}')
            stream = os.fdopen(fd, 'rb')
        except BaseException:
            os.close(fd)
            raise
        with stream:
            return stream.read()


def _parse_yaml(bodies):
    result = subprocess.run(
        ['ruby', '-e', RUBY_READER],
        input=json.dumps({key: body.decode('utf-8') for key, body in bodies.items()}),
        encoding='utf-8', capture_output=True, check=True,
    )
    return dict(json.loads(line) for line in result.stdout.split('\n') if line)


def read_yaml_files(paths):
    bodies = {str(p): _read_regular_under(p.parent, p.name) for p in map(Path, paths)}
    return {Path(key): doc for key, doc in _parse_yaml(bodies).items()}


def _read_yaml_tree(root, relatives):
    bodies = {str(rel): _read_regular_under(root, rel) for rel in relatives}
    return _parse_yaml(bodies), bodies


def string_list(value, context, allow_empty=False):
    require(isinstance(value, list) and (allow_empty or value), f'Empty or invalid list: {context}')
    require(all(type(item) is str and item for item in value), f'Non-string item: {context}')
    return value


def domain_syntax(value):
    """Allow single labels and IP-like names, checking each ASCII label."""
    return (len(value) <= 253 and re.fullmatch(r'[a-z0-9.-]+', value) is not None
            and all(1 <= len(label) <= 63 and label[0] != '-' and label[-1] != '-'
                    for label in value.split('.')))


def asn_syntax(value):
    return (value.isascii() and value.isdecimal() and not value.startswith('0')
            and len(value) <= 10 and 1 <= int(value) <= 4294967295)


def checked_cidr(value, version=None):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-f:.]+/(?:0|[1-9][0-9]*)', value),
            f'Invalid CIDR syntax: {value}')
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise AssertionError(f'Invalid CIDR: {value}') from error
    require(version is None or network.version == version, f'Wrong IP family: {value}')
    address = network.network_address
    if network.version == 6 and address.ipv4_mapped is not None:
        high, low = divmod(int(address.ipv4_mapped), 65536)
        forms = {f'::ffff:{high:x}:{low:x}', f'::ffff:{address.ipv4_mapped}'}
        require(value.split('/')[0] in forms, f'Noncanonical mapped address: {value}')
    else:
        require(str(network) == value, f'Noncanonical CIDR: {value}')
    return network


def keyword_syntax(value):
    return isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9._-]+', value) is not None


def process_syntax(value):
    return (isinstance(value, str) and bool(value) and value.strip() == value
            and re.search(r'[,/\\\x00-\x1f\x7f-\x9f]', value) is None)


def verify_primary_rule(rule):
    fields = rule.split(',')
    if fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
        require(len(fields) == 2 and domain_syntax(fields[1]), f'Invalid primary domain: {rule}')
    elif fields[0] == 'IP-ASN':
        require(len(fields) >= 2 and fields[2:] in ([], ['no-resolve']) and asn_syntax(fields[1]),
                f'Invalid primary IP-ASN: {rule}')
    elif fields[0] in ('IP-CIDR', 'IP-CIDR6'):
        require(len(fields) >= 2 and fields[2:] in ([], ['no-resolve']), f'Invalid IP options: {rule}')
        checked_cidr(fields[1], 4 if fields[0] == 'IP-CIDR' else 6)
    elif fields[0] == 'DOMAIN-KEYWORD':
        require(len(fields) == 2 and keyword_syntax(fields[1]), f'Invalid DOMAIN-KEYWORD: {rule}')
    elif fields[0] == 'PROCESS-NAME':
        require(len(fields) == 2 and process_syntax(fields[1]), f'Invalid PROCESS-NAME: {rule}')
    else:
        raise AssertionError(f'Unsupported primary rule: {rule}')


def verify_compact_domains(name, domains):
    for domain in domains.suffixes:
        parent = domain.partition('.')[2]
        require(not domains.covers_subtree(parent), f'Redundant child suffix: {name}: {domain}')
    require(not any(domains.covers_subtree(domain) for domain in domains.exact),
            f'Redundant exact domains: {name}')


def verify_domain_scope(name, output, rules):
    expected = Domains.from_payload(name, [
        ('+.' if kind == 'DOMAIN-SUFFIX' else '') + host
        for kind, host in (rule.split(',') for rule in rules)
    ])
    for left, right in ((output, expected), (expected, output)):
        require(all(right.matches(host) for host in left.exact)
                and all(right.covers_subtree(host) for host in left.suffixes), f'Unexpected domain coverage: {name}')


class Domains:
    """Independent reverse-label trie, with explicit exact and subtree matches."""

    def __init__(self, exact=(), suffixes=()):
        self.exact = set(exact)
        self.suffixes = set(suffixes)
        self.tree = {}
        for domain in self.suffixes:
            node = self.tree
            for label in reversed(domain.split('.')):
                node = node.setdefault(label, {})
            node[None] = True

    @classmethod
    def from_payload(cls, name, values):
        exact, suffixes = set(), set()
        for value in values:
            require('*' not in value and '?' not in value, f'Unexpected wildcard: {name}: {value}')
            require(domain_syntax(value.removeprefix('+.')), f'Invalid domain: {name}: {value}')
            if value.startswith('+.'):
                suffixes.add(value[2:])
            else:
                exact.add(value)
        return cls(exact, suffixes)

    def covers_subtree(self, host):
        node = self.tree
        for label in reversed(host.split('.')):
            node = node.get(label)
            if node is None:
                return False
            if None in node:
                return True
        return False

    def matches(self, host):
        return host in self.exact or self.covers_subtree(host)


def merged_intervals(networks, version):
    """Integer interval union, independent of ipaddress.collapse_addresses."""
    ranges = sorted((int(n.network_address), int(n.broadcast_address))
                    for n in networks if n.version == version)
    result = []
    for start, end in ranges:
        if result and start <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result


def address_in_ranges(address, ranges):
    point = int(address)
    position = bisect_right(ranges, (point, 1 << 129)) - 1
    return position >= 0 and ranges[position][0] <= point <= ranges[position][1]


class RoutingChecks:
    """Exercise generated provider order with known hosts and IPs, without resolving DNS."""

    def __init__(self, config, payloads, indexes):
        self.config = config
        self.payloads = payloads
        self.indexes = indexes

    @classmethod
    def read(cls, config_path):
        """Read a generated build or a published snapshot, including numbered providers."""
        config = read_yaml_files([config_path])[config_path]
        # Publication leaves unrelated, user-owned files in place.
        names = config['rule-providers']
        require(all(Path(name).name == name for name in names), 'Unsafe provider name')
        documents, _ = _read_yaml_tree(config_path.parent, (f'rules/{name}.yaml' for name in names))
        payloads = {name: string_list(documents[f'rules/{name}.yaml']['payload'], name) for name in names}
        indexes = {}
        for name, provider in config['rule-providers'].items():
            location = provider.get('url') or provider['path']
            require(urlsplit(location).path.endswith(f'/{name}.yaml'), f'Unexpected provider path: {name}')
            behavior = provider['behavior']
            if behavior == 'domain':
                indexes[name] = Domains.from_payload(name, payloads[name])
            elif behavior == 'ipcidr':
                networks = [checked_cidr(value) for value in payloads[name]]
                indexes[name] = {version: merged_intervals(networks, version) for version in (4, 6)}
            else:
                require(behavior == 'classical', f'Unexpected provider behavior: {name}: {behavior}')
                for rule in payloads[name]:
                    verify_primary_rule(rule)
        return cls(config, payloads, indexes)

    @staticmethod
    def classical_matches(rule, host, address):
        kind, value = rule.split(',')[:2]
        if kind == 'DOMAIN':
            return host == value
        if kind == 'DOMAIN-SUFFIX':
            return host is not None and (host == value or host.endswith('.' + value))
        if kind == 'DOMAIN-KEYWORD':
            return host is not None and value in host
        if kind in ('IP-CIDR', 'IP-CIDR6'):
            return address is not None and address in ipaddress.ip_network(value)
        # Fixtures never supply process or ASN information.
        require(kind in ('PROCESS-NAME', 'IP-ASN'), f'Unexpected classical rule: {rule}')
        return False

    def provider_matches(self, name, host=None, address=None):
        behavior = self.config['rule-providers'][name]['behavior']
        if behavior == 'domain':
            return host is not None and self.indexes[name].matches(host)
        if behavior == 'ipcidr':
            return address is not None and address_in_ranges(address, self.indexes[name][address.version])
        return any(self.classical_matches(rule, host, address) for rule in self.payloads[name])

    def matches(self, host=None, address=None, personal=True):
        address = ipaddress.ip_address(address) if address is not None else None
        for rule in self.config['rules']:
            parts = rule.split(',')
            if parts[0] == 'MATCH':
                break
            if not personal and parts[0] == 'RULE-SET' and parts[1].removesuffix('-domain') in PERSONAL:
                continue
            if parts[0] == 'RULE-SET' and self.provider_matches(parts[1], host, address):
                yield parts[2], parts[1]
            if parts[0] == 'DOMAIN' and host == parts[1]:
                yield parts[2], None
            if parts[0] == 'DOMAIN-SUFFIX' and host is not None:
                if host == parts[1] or host.endswith('.' + parts[1]):
                    yield parts[2], None

    def route(self, host=None, address=None, personal=True):
        return next(self.matches(host, address, personal), (None, None))


def normalize_domain(rule):
    parts = rule.split(',')
    if len(parts) == 2 and parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
        if parts[1].split('.')[-1] in ('中国', '中國'):
            return parts[0] + ',' + parts[1].encode('idna').decode('ascii')
    return rule


def reviewed_primary_rules(entry, payload):
    """Reconstruct the expected set before adding any other source's rules."""
    rules = {normalize_domain(rule) for rule in payload}

    def consume(keyword):
        require(entry['group'] == 'allow', 'Keyword reviews require an allow source')
        require(keyword_syntax(keyword), f'Invalid allow keyword: {keyword!r}')
        rule = 'DOMAIN-KEYWORD,' + keyword
        require(rule in rules, f'Missing or already reviewed keyword: {keyword}')
        rules.remove(rule)

    def suffixes(values, context):
        hosts = string_list(values, context)
        require(len(set(hosts)) == len(hosts), f'Duplicate domain in {context}')
        for host in hosts:
            require('.' in host and domain_syntax(host), f'Invalid reviewed suffix: {host}')
        return hosts

    if 'keywords_as_suffixes' in entry:
        for host in suffixes(entry['keywords_as_suffixes'], 'keywords_as_suffixes'):
            consume(host)
            rules.add('DOMAIN-SUFFIX,' + host)
    if 'keyword_replacements' in entry:
        replacements = entry['keyword_replacements']
        require(isinstance(replacements, dict) and replacements, 'Invalid keyword_replacements')
        for keyword, values in replacements.items():
            consume(keyword)
            rules.update('DOMAIN-SUFFIX,' + host for host in suffixes(values, keyword))
    routes = entry.get('keyword_routes', {})
    require(type(routes) is dict, 'Invalid keyword_routes')
    for keyword, decision in routes.items():
        consume(keyword)
        require(type(decision) is dict and set(decision) == {'group', 'suffixes'}
                and decision['group'] in ('apple', 'apple-cn', 'china-priority'),
                f'Invalid allow keyword reclassification: {keyword}')
        require(all(keyword in host for host in suffixes(decision['suffixes'], keyword)),
                f'Invalid routed suffix for {keyword}')
    if 'reviewed_keywords' in entry:
        retained = string_list(entry['reviewed_keywords'], 'reviewed_keywords')
        for keyword in retained:
            consume(keyword)
        remaining = sorted(r for r in rules if r.startswith('DOMAIN-KEYWORD,'))
        require(not remaining, f'Unreviewed allow keywords: {remaining}')
        rules.update('DOMAIN-KEYWORD,' + keyword for keyword in retained)
    return rules


def read_local_supplement(path):
    """Read and validate the local manifest without importing production code."""
    path = Path(path).absolute()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 'Local supplement must be a regular file')
        content = stream.read()

    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, f'Duplicate local supplement JSON key: {key}')
            value[key] = item
        return value

    def text(value, context):
        require(isinstance(value, str) and value and value.strip() == value
                and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value),
                f'Invalid local supplement {context}')

    def domain(value):
        return (isinstance(value, str) and value.isascii() and len(value) <= 253
                and '.' in value and not value.rsplit('.', 1)[-1].isdigit()
                and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                        for label in value.split('.')))

    manifest = json.loads(content, object_pairs_hook=unique_object)
    require(isinstance(manifest, dict) and set(manifest) == {'schema_version', 'entries'}
            and type(manifest['schema_version']) is int and manifest['schema_version'] == 1
            and isinstance(manifest['entries'], list), 'Invalid local supplement schema')
    names, seen_rules, parsed = set(), set(), []
    for entry in manifest['entries']:
        required_fields = {'name', 'group', 'rules', 'reason', 'references', 'reviewed_on'}
        require(isinstance(entry, dict) and required_fields <= set(entry)
                and set(entry) <= required_fields | {'source_comment'}, 'Invalid local supplement entry')
        require(type(entry.get('source_comment', True)) is bool, 'Invalid local supplement source_comment')
        for field in ('name', 'reason', 'reviewed_on'):
            text(entry[field], field)
        require(entry['name'].casefold() not in names, 'Duplicate local supplement name')
        names.add(entry['name'].casefold())
        require(entry['group'] in LOCAL_GROUPS, 'Invalid local supplement group')
        require(re.fullmatch(r'\d{4}-\d{2}-\d{2}', entry['reviewed_on']), 'Invalid local supplement review date')
        date.fromisoformat(entry['reviewed_on'])
        references = string_list(entry['references'], 'local supplement references', allow_empty=True)
        require(len(references) == len(set(references)), 'Duplicate local supplement reference')
        for reference in references:
            text(reference, 'reference')
            require('\\' not in reference and not any(char.isspace() for char in reference), 'Invalid local reference characters')
            url = urlsplit(reference)
            require(url.scheme == 'https' and url.username is None and url.password is None
                    and domain(url.hostname) and not url.netloc.endswith(':')
                    and (url.port is None or 1 <= url.port <= 65535), 'Invalid local reference URL')
        string_list(entry['rules'], 'local supplement rules')
        entry['rules'] = [normalize_domain(rule) for rule in entry['rules']]
        for rule in entry['rules']:
            fields = rule.split(',')
            require(len(fields) == 2 and fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX') and domain(fields[1]),
                    f'Invalid local supplement domain rule: {rule}')
            require(rule not in seen_rules, f'Duplicate local supplement rule: {rule}')
            seen_rules.add(rule)
            parsed.append((entry['group'], fields[0], fields[1]))
    for index, (group, kind, host) in enumerate(parsed):
        for other_group, other_kind, other_host in parsed[index + 1:]:
            if group == other_group:
                continue
            overlap = (host == other_host
                       or (kind == 'DOMAIN-SUFFIX' and other_host.endswith('.' + host))
                       or (other_kind == 'DOMAIN-SUFFIX' and host.endswith('.' + other_host)))
            require(not overlap, f'Conflicting local supplement groups: {host} / {other_host}')
    return manifest['entries'], hashlib.sha256(content).hexdigest()


def verify_local_supplement(path, report, audit, raw):
    entries, checksum = read_local_supplement(path)
    by_group = {group: sum(len(entry['rules']) for entry in entries if entry['group'] == group) for group in LOCAL_GROUPS}
    expected_summary = {'file': Path(path).name, 'sha256': checksum, 'entry_count': len(entries),
                        'rule_count': sum(by_group.values()), 'by_group': by_group}
    require(report['local_supplement'] == expected_summary, 'Local supplement report differs from manifest')
    rows = [entry for entry in audit if entry.get('repository') == 'local-supplement']
    require(len(rows) == len(entries) and len({row['name'] for row in rows}) == len(entries),
            'Local supplement audit entry count differs')
    indexed = {row['name']: row for row in rows}
    require(set(indexed) == {entry['name'] for entry in entries}, 'Local supplement audit names differ')
    for entry in entries:
        expected = dict(entry, rules=sorted(entry['rules']), repository='local-supplement', source=Path(path).name,
                        annotation_name='Local supplement / ' + entry['name'], sha256=checksum,
                        input_rule_count=len(entry['rules']), source_comment=entry.get('source_comment', True))
        require(indexed[entry['name']] == expected, f'Local supplement audit differs: {entry["name"]}')
    # Update only after all provenance checks succeed, so failed validation
    # cannot silently contribute a partial local policy to the coverage proof.
    for entry in entries:
        raw[entry['group']].update(entry['rules'])
    print(f'PASS independent local supplement: {len(entries)} entries, {sum(by_group.values())} domain rules', flush=True)
    return entries


def verify_local_supplement_output(entries, bucket_payloads, report, service_removed=None):
    """Check coverage and source annotations, allowing legitimate compaction."""
    for group in LOCAL_GROUPS:
        name = group + '-domain'
        names = (name,)
        values = [value for provider in names for value in bucket_payloads.get(provider, [])]
        domains = Domains({value for value in values if not value.startswith('+.')},
                          {value[2:] for value in values if value.startswith('+.')})
        expected_annotations = {}
        for entry in entries:
            if entry['group'] != group:
                continue
            annotation = 'Local supplement / ' + entry['name']
            expected_annotations[annotation] = set()
            for rule in entry['rules']:
                if rule in (service_removed or {}).get(group, set()):
                    continue  # Independently proved as fully covered by a service selector.
                kind, host = rule.split(',')
                require(domains.covers_subtree(host) if kind == 'DOMAIN-SUFFIX' else domains.matches(host),
                        f'Local supplement rule missing from output: {rule}')
                rendered = '+.' + host if kind == 'DOMAIN-SUFFIX' else host
                if rendered in values:
                    expected_annotations[annotation].add(rendered)
        position = 0
        actual_annotations = {annotation: set() for annotation in expected_annotations}
        sections = [section for provider in names for section in report['annotation_sections'].get(provider, [])]
        for section in sections:
            count = section['entries']
            require(type(count) is int and count > 0, f'Invalid annotation section count: {name}')
            require(isinstance(section['sources'], list) and section['sources']
                    and all(isinstance(source, str) for source in section['sources']), f'Invalid annotation sources: {name}')
            for source in section['sources']:
                if source.startswith('Local supplement / '):
                    require(source in actual_annotations, f'Unknown/misgrouped local annotation: {source}')
                    actual_annotations[source].update(values[position:position + count])
            position += count
        require(position == len(values), f'Annotation sections do not cover payload: {name}')
        require(actual_annotations == expected_annotations, f'Local source annotations differ: {name}')
    for name, sections in report['annotation_sections'].items():
        if not name.endswith('-domain'):
            require(not any(source.startswith('Local supplement / ') for section in sections for source in section['sources']),
                    f'Local domain supplement leaked to non-domain annotations: {name}')


def verify_ai_domain_conflicts(additions):
    for group, other in (('direct-priority', 'proxy'), ('proxy', 'direct-priority')):
        domains = Domains(suffixes={rule.split(',')[1] for rule in additions[group]
                                    if rule.startswith('DOMAIN-SUFFIX,')})
        for rule in additions[other]:
            require(not domains.covers_subtree(rule.split(',')[1]),
                    f'AI {group} suffix covers {other} rule: {rule}')


def verify_ai_supplement(root, policy_path, documents, bodies, report, audit, raw):
    """Independently rebuild the reviewed AI domain contribution from both formats."""
    policy, policy_digest = read_json_input(policy_path)
    repository = 'VPSDance/ai-proxy-rules'
    require(policy['schema_version'] == 1 and policy['repository'] == repository, 'Unknown AI policy schema/source')
    metadata_paths = sorted(key for key in documents if key.startswith('data/providers/'))
    provider_ids = {Path(path).stem for path in metadata_paths}
    require(provider_ids and provider_ids == set(policy['providers']), 'AI provider metadata/classification drift')
    aggregates = {'all': (None, None), 'global': ('global', None), 'cn': ('cn', None)}
    for category in ('coding', 'model', 'media'):
        aggregates[category] = (None, category)
        for scope in ('global', 'cn'):
            aggregates[f'{scope}-{category}'] = (scope, category)
    actual_ids = {Path(path).stem for path in documents if path.startswith('rules/clash/')}
    require(actual_ids == provider_ids | set(aggregates), 'AI Clash provider/aggregate file set differs')
    kinds = {'domain': 'DOMAIN', 'domainSuffix': 'DOMAIN-SUFFIX', 'domainKeyword': 'DOMAIN-KEYWORD',
             'domainRegex': 'DOMAIN-REGEX', 'ipCidr': 'IP-CIDR', 'ipCidr6': 'IP-CIDR6',
             'asn': 'IP-ASN', 'processName': 'PROCESS-NAME'}
    memberships = {}
    provider_rules, scopes, categories = {}, {}, {}
    for metadata_path in metadata_paths:
        provider = Path(metadata_path).stem
        metadata = documents[metadata_path]
        reviewed = policy['providers'][provider]
        require(metadata['provider'] == provider, f'AI metadata identity differs: {provider}')
        scope = metadata.get('scope', 'global')
        require(scope in ('global', 'cn') and reviewed['scope'] == scope, f'AI scope differs: {provider}')
        scopes[provider] = scope
        categories[provider] = set(metadata.get('categories', []))
        require(categories[provider] <= {'coding', 'model', 'media'}, f'Unknown AI category: {provider}')
        for field in ('name', 'description'):
            require(reviewed[field] == metadata[field], f'AI {field} differs: {provider}')
        for field in ('categories', 'aliases', 'allowDangerousDomainSuffix'):
            require(sorted(reviewed[field]) == sorted(metadata.get(field, [])), f'AI {field} differs: {provider}')
        groups = {}
        for group in metadata['groups']:
            require(group['name'] not in groups, f'Duplicate AI metadata group: {provider}')
            converted = set()
            for field, values in group['rules'].items():
                require(field in kinds, f'Unknown AI metadata rule type: {provider}: {field}')
                for value in values:
                    require(type(value) in (str, int), f'Invalid AI metadata value: {provider}: {field}')
                    kind = kinds[field]
                    converted.add(f'{kind},{value}' + (',no-resolve' if field in ('ipCidr', 'ipCidr6', 'asn') else ''))
            groups[group['name']] = converted
        require(set(reviewed['groups']) == set(groups), f'AI metadata group names differ: {provider}')
        for name, values in groups.items():
            require(set(reviewed['groups'][name]) == values, f'AI reviewed metadata rules differ: {provider}: {name}')
        path = f'rules/clash/{provider}.yaml'
        values = string_list(documents[path]['payload'], f'AI provider {provider}')
        require(len(values) == len(set(values)), f'Duplicate AI Clash rules: {provider}')
        require(set(values) == set().union(*groups.values()), f'AI Clash/metadata payload differs: {provider}')
        provider_rules[provider] = set(values)
        for rule in values:
            memberships.setdefault(rule, set()).add(provider)
    for aggregate, (scope, category) in aggregates.items():
        values = string_list(documents[f'rules/clash/{aggregate}.yaml']['payload'], f'AI {aggregate}')
        expected = set().union(*(rules for provider, rules in provider_rules.items()
                                 if (scope is None or scopes[provider] == scope)
                                 and (category is None or category in categories[provider])))
        require(len(values) == len(set(values)) and set(values) == expected, f'AI {aggregate} aggregate differs')
    decisions = {}
    additions = {'proxy': set(), 'direct-priority': set()}
    for entry in policy['rules']:
        rule, decision = entry['rule'], entry['decision']
        require(rule not in decisions and rule in memberships, f'Duplicate/unknown reviewed AI rule: {rule}')
        require(set(entry['providers']) == memberships[rule], f'AI rule attribution differs: {rule}')
        require(isinstance(entry['reason'], str) and entry['reason'].strip(), f'AI decision has no reason: {rule}')
        require(decision in ('proxy', 'direct-priority', 'exclude'), f'Unknown AI decision: {rule}')
        fields = rule.split(',')
        is_domain = fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX')
        rule_scopes = {scopes[provider] for provider in memberships[rule]}
        if not is_domain:
            require(decision == 'exclude', f'AI non-domain rules must remain excluded: {rule}')
        elif len(rule_scopes) != 1:
            require(decision == 'exclude', f'Mixed-scope AI domain must remain excluded: {rule}')
        elif rule_scopes == {'cn'}:
            require(decision in ('direct-priority', 'exclude'), f'Domestic AI domain is not priority direct/excluded: {rule}')
        else:
            require(decision in ('proxy', 'exclude'), f'Global AI domain is not proxy/excluded: {rule}')
        if decision != 'exclude':
            require(is_domain and len(fields) == 2 and fields[1], f'Invalid adopted AI domain rule: {rule}')
            additions[decision].add(rule)
        decisions[rule] = decision
    require(set(decisions) == set(memberships), 'AI policy does not cover every upstream rule')
    verify_ai_domain_conflicts(additions)
    for rule in ('DOMAIN,api.statsig.com', 'DOMAIN-SUFFIX,api.statsig.com',
                 'DOMAIN-SUFFIX,sentry.io', 'DOMAIN,storage.googleapis.com'):
        require(decisions.get(rule) == 'exclude', f'Shared/telemetry AI dependency must remain excluded: {rule}')
    counts = Counter(decisions.values())
    summary = report['ai_supplement']
    require(summary['repository'] == repository, 'AI report repository differs')
    require(summary['provider_count'] == len(provider_ids), 'AI report provider count differs')
    require(summary['unique_rule_count'] == len(decisions), 'AI report rule count differs')
    decisions_allowed = {'proxy', 'direct-priority', 'exclude'}
    require(set(summary['decision_counts']) <= decisions_allowed
            and all(summary['decision_counts'].get(decision, 0) == counts.get(decision, 0)
                    for decision in decisions_allowed), 'AI report decision counts differ')
    require(summary['adopted_unique_count'] == sum(len(values) for values in additions.values()), 'AI adopted count differs')
    require(summary['skipped_unique_count'] == counts['exclude'], 'AI skipped count differs')
    require(summary['policy_sha256'] == policy_digest, 'AI policy hash differs')
    require(summary['policy_reviewed_commit'] == policy['reviewed_commit'], 'AI policy review revision differs')
    if (root / '.git').exists():
        revision = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
        require(summary['source_commit'] == revision, 'AI report source revision differs')
    ai_audit = [entry for entry in audit if entry.get('repository') == repository]
    require(len(ai_audit) == len(provider_ids), 'AI source audit count differs')
    require({entry['provider'] for entry in ai_audit} == provider_ids, 'AI source audit providers differ')
    for entry in ai_audit:
        provider = entry['provider']
        expected_source = f'rules/clash/{provider}.yaml'
        expected_metadata = f'data/providers/{provider}.yaml'
        require(entry['source'] == expected_source and entry['metadata_source'] == expected_metadata,
                f'AI source audit paths differ: {provider}')
        for path_field, hash_field in (('source', 'sha256'), ('metadata_source', 'metadata_sha256')):
            require(entry[hash_field] == hashlib.sha256(bodies[entry[path_field]]).hexdigest(),
                    f'AI source audit hash differs: {provider}: {path_field}')
        expected_counts = Counter(decisions[rule] for rule in provider_rules[provider])
        require(set(entry['decision_counts']) <= decisions_allowed
                and all(entry['decision_counts'].get(decision, 0) == expected_counts.get(decision, 0)
                        for decision in decisions_allowed), f'AI audit decisions differ: {provider}')
        require(entry['rule_count'] == len(provider_rules[provider]), f'AI audit rule count differs: {provider}')
        require(entry['skipped_count'] == expected_counts['exclude'], f'AI audit skipped count differs: {provider}')
        require(entry['adopted_count'] == len(provider_rules[provider]) - expected_counts['exclude'],
                f'AI audit adopted count differs: {provider}')
        require(entry['scope'] == scopes[provider] and entry['name'] == policy['providers'][provider]['name'],
                f'AI audit metadata differs: {provider}')
    raw['ai'].update(additions['proxy'])
    raw['china-priority'].update(additions['direct-priority'])
    print(f'PASS independent AI policy and audit: {len(provider_ids)} providers, {len(decisions)} rules, '
          f'{sum(map(len, additions.values()))} adopted domains', flush=True)
    return additions['proxy'], additions['direct-priority']


def covered_by_scope(rule, rules, domains, ranges):
    fields = rule.split(',')
    kind, value = fields[:2]
    if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
        require(len(fields) == 2 and domain_syntax(value),
                f'Invalid candidate domain syntax before coverage: {rule}')
        return covers_rule(domains, rule)
    if kind in ('IP-CIDR', 'IP-CIDR6') and fields[2:] == ['no-resolve']:
        network = checked_cidr(value)
        require(network.version == (4 if kind == 'IP-CIDR' else 6),
                f'Wrong candidate IP family before coverage: {rule}')
        start, end = int(network.network_address), int(network.broadcast_address)
        position = bisect_right(ranges[network.version], (start, 1 << 129)) - 1
        return position >= 0 and end <= ranges[network.version][position][1]
    return rule in rules


def verify_service_routing(policy_path, report, raw, service):
    """Independently rebuild one service's scope and normal-bucket removals."""
    require(service in ('apple', 'microsoft', 'google'), 'Unknown independently verified service')
    label = service.title()
    policy_content = None
    shared = set()
    if policy_path is not None:
        descriptor = os.open(policy_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f'{label} policy must be a regular file')
            policy_content = stream.read()

        def unique_object(pairs):
            value = {}
            for key, item in pairs:
                require(key not in value, f'Duplicate {label} policy JSON key: {key}')
                value[key] = item
            return value

        policy = json.loads(policy_content, object_pairs_hook=unique_object)
        require(type(policy) is dict and set(policy) == {'schema_version', 'shared_rules'}
                and type(policy['schema_version']) is int and policy['schema_version'] == 1
                and type(policy['shared_rules']) is list, f'Invalid {label} routing policy')
        for entry in policy['shared_rules']:
            require(type(entry) is dict and set(entry) == {'rule', 'reason'}
                    and type(entry['reason']) is str and entry['reason']
                    and entry['reason'].strip() == entry['reason']
                    and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in entry['reason']),
                    f'Invalid shared {label} entry')
            rule = entry['rule']
            require(type(rule) is str, f'Invalid shared {label} rule')
            fields = rule.split(',')
            valid = (len(fields) == 2 and fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX')
                     and '.' in fields[1] and domain_syntax(fields[1]))
            if service in ('google', 'microsoft') and len(fields) >= 2:
                if fields[0] == 'DOMAIN-KEYWORD':
                    valid = len(fields) == 2 and keyword_syntax(fields[1])
                elif service == 'microsoft' and fields[0] in ('IP-CIDR', 'IP-CIDR6'):
                    network = checked_cidr(fields[1])
                    valid = (fields[2:] == ['no-resolve']
                             and network.version == (4 if fields[0] == 'IP-CIDR' else 6))
                elif service == 'microsoft' and fields[0] == 'IP-ASN':
                    valid = fields[2:] == ['no-resolve'] and asn_syntax(fields[1])
            require(valid, f'Invalid shared {label} rule: {rule}')
            require(rule not in shared and rule in raw[service], f'Duplicate/stale shared {label} rule: {rule}')
            shared.add(rule)
    service_rules = raw[service] - shared
    service_classical = [rule for rule in service_rules if not rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,'))
                       and not (rule.startswith(('IP-CIDR,', 'IP-CIDR6,')) and rule.endswith(',no-resolve'))]
    require(all(len(rule.split(',')) == 2 and rule.split(',')[0] in ('DOMAIN-KEYWORD', 'PROCESS-NAME')
                for rule in service_classical),
            f'{label} classical rules must contain only DOMAIN-KEYWORD or PROCESS-NAME before normal domains')
    networks = []
    for rule in service_rules:
        fields = rule.split(',')
        if fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
            require(len(fields) == 2 and domain_syntax(fields[1]),
                    f'Invalid service domain syntax before coverage: {rule}')
        elif fields[0] in ('IP-CIDR', 'IP-CIDR6') and fields[2:] == ['no-resolve']:
            network = checked_cidr(fields[1])
            require(network.version == (4 if fields[0] == 'IP-CIDR' else 6),
                    f'Wrong service IP family before coverage: {rule}')
            networks.append(network)
    domains = Domains({rule.split(',')[1] for rule in service_rules if rule.startswith('DOMAIN,')},
                      {rule.split(',')[1] for rule in service_rules if rule.startswith('DOMAIN-SUFFIX,')})
    ranges = {version: merged_intervals(networks, version) for version in (4, 6)}

    def covered(rule):
        return covered_by_scope(rule, service_rules, domains, ranges)

    require(not any(covered(rule) for rule in shared), f'Shared {label} rule remains inside the {label} scope')
    normal = {'proxy': raw['proxy'] | shared, 'china': set(raw['china'])}
    removed = {group: {rule for rule in rules if covered(rule)} for group, rules in normal.items()}
    expected = {'shared_rules': sorted(shared),
                'removed_from_normal': {group: len(rules) for group, rules in removed.items()},
                'policy_file': Path(policy_path).name if policy_path is not None else None,
                'policy_sha256': hashlib.sha256(policy_content).hexdigest() if policy_content is not None else None}
    service_report = report.get(service + '_routing')
    counts = service_report.get('removed_from_normal') if type(service_report) is dict else None
    require(type(counts) is dict and set(counts) == {'proxy', 'china'}
            and all(type(count) is int and count >= 0 for count in counts.values()),
            f'{label} removed_from_normal must contain nonnegative integer proxy and china counts')
    require(service_report == expected, f'{label} routing scope/removal report differs')
    # Commit the reconstructed buckets only after the policy and report agree.
    raw[service] = service_rules
    for group, rules in normal.items():
        raw[group] = rules - removed[group]
    print(f'PASS independent {label} scope: {len(service_rules)} rules, {len(shared)} shared rules returned to proxy; '
          f'{sum(map(len, removed.values()))} covered normal rules removed', flush=True)
    return removed


def parse_json(content):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f'Duplicate JSON key: {key}')
            result[key] = value
        return result

    return json.loads(content, object_pairs_hook=distinct)


def read_json_input(path):
    content = _read_regular_under(path.parent, path.name)
    return parse_json(content), hashlib.sha256(content).hexdigest()


def only_domains(rules):
    return {rule for rule in rules if rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,'))}


def domain_index(rules):
    return Domains(
        (rule.split(',')[1] for rule in rules if rule.startswith('DOMAIN,')),
        (rule.split(',')[1] for rule in rules if rule.startswith('DOMAIN-SUFFIX,')),
    )


def covers_rule(index, rule):
    kind, _, host = rule.partition(',')
    if kind == 'DOMAIN':
        return index.matches(host)
    return kind == 'DOMAIN-SUFFIX' and index.covers_subtree(host)


def reconstruct_regional(raw, report, path, local_entries):
    policy, digest = read_json_input(path)
    decisions = {host: entry['group'] for entry in policy['mainland_domains'] for host in entry['domains']}
    regional = {rule: entry['group'] for entry in policy['regional_rules'] for rule in entry['rules']}
    require(len(decisions) == sum(len(entry['domains']) for entry in policy['mainland_domains'])
            and len(regional) == sum(len(entry['rules']) for entry in policy['regional_rules']),
            'Duplicate mainland review decision')
    observed = {rule.split(',')[1] for group in OVERSEAS for rule in only_domains(raw[group])
                if rule.split(',')[1].rsplit('.', 1)[-1] in MAINLAND}
    require(observed == set(decisions), f'Mainland review differs from overseas inventory: {observed ^ decisions.keys()}')
    require(set(regional) <= set.union(*raw.values()), 'Reviewed non-TLD regional rule is absent from inputs')
    require(report['foreign_cn_routing'] == {'policy_file': path.name, 'policy_sha256': digest,
                                             'mainland_domains': decisions, 'regional_rules': regional},
            'Foreign CN review report differs')
    expected = {group: set(raw[group]) for group in REGIONAL}
    for group in expected:
        expected[group] = {rule for rule in expected[group] if decisions.get(rule.split(',')[1], group) == group}
    for group in (*OVERSEAS, 'china', *REGIONAL):
        for rule in only_domains(raw[group]):
            destination = regional.get(rule, decisions.get(rule.split(',')[1]))
            if destination in expected:
                expected[destination].add(rule)
    local_scopes = {rule: entry['group'] for entry in local_entries if entry['group'] in REGIONAL
                    for rule in entry['rules']}
    for group in expected:
        expected[group] = {rule for rule in expected[group] if local_scopes.get(rule, group) == group}
    indexes = {group: domain_index(rules) for group, rules in expected.items()}
    for group in (*OVERSEAS, 'china', *REGIONAL):
        for rule in only_domains(raw[group]):
            owners = [name for name, index in indexes.items() if covers_rule(index, rule)]
            require(len(owners) <= 1, f'Multiple regional scopes cover {rule}')
            destination = next(iter(owners), decisions.get(rule.split(',')[1], group))
            if group != destination:
                raw[group].remove(rule)
                raw[destination].add(rule)
    for group in expected:
        require(raw[group] >= expected[group], f'Lost reviewed {group} rules')
    return expected


def verify_allow_boundaries(routing, domains, narrowed_keywords, narrowed_targets, targets):
    retained = [rule.split(',')[1] for rule in routing.payloads.get('allow-classical', ())
                if rule.startswith('DOMAIN-KEYWORD,')]
    for value in routing.payloads.get('reject-domain', ()):
        host = value.removeprefix('+.')
        for keyword in retained:
            require(keyword not in host, f'Allow keyword {keyword!r} shadows reject-domain: {host}')
    print(f'PASS allowlist review: {len(retained)} retained keywords shadow zero reject-domain entries', flush=True)

    narrowed = Domains(suffixes=narrowed_targets)
    for suffix, group in sorted(narrowed_targets.items()):
        for host in (suffix, 'api.' + suffix):
            require(routing.route(host, personal=False) == (targets[group], f'{group}-domain'),
                    f'Reviewed keyword suffix lost: {host}')
        for host in ('near-' + suffix, suffix + '.invalid'):
            require(not any(group in ('allow-domain', 'allow-classical')
                            for _, group in routing.matches(host, personal=False)),
                    f'Allowlist suffix crossed a domain boundary: {host}')
    for group in ('reject', 'proxy', 'apple'):
        name = f'{group}-domain'
        count = 0
        for value in routing.payloads.get(name, ()):
            host = value.removeprefix('+.')
            if not any(keyword in host for keyword in narrowed_keywords) or narrowed.matches(host):
                continue
            if domains['allow'].matches(host) or any(keyword in host for keyword in retained):
                continue
            # The 14-group layout can give a more specific provider precedence.
            matches = routing.matches(host, personal=False)
            first = next(matches, (None, None))
            if first == (targets[group], name):
                count += 1
            else:
                require(first[1] not in ('allow-domain', 'allow-classical'), f'Allowlist shadows {name}: {host}')
        if narrowed_keywords and group in ('reject', 'proxy'):
            require(count > 0, f'No allowlist boundary probes for {name}')
        print(f'PASS allowlist boundaries: {count} unrelated {name} entries retain their routes', flush=True)


def verify_fixed_infrastructure(routing, sources):
    probes = 0
    for rule in set(sources.get('NTPService', ())) | set(sources.get('ChinaDNS', ())) | APPLE_TIMES:
        kind, value, *_ = rule.split(',')
        if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
            for host in (value, 'probe.' + value) if kind == 'DOMAIN-SUFFIX' else (value,):
                require(routing.route(host, personal=False) == ('DIRECT', 'infra-direct-domain'),
                        f'Fixed infrastructure lost domain precedence: {host}')
                probes += 1
        elif kind in ('IP-CIDR', 'IP-CIDR6'):
            network = checked_cidr(value)
            require(routing.route(address=str(network.network_address))
                    == ('DIRECT', 'infra-direct-ipcidr'), f'Fixed infrastructure lost IP precedence: {value}')
            probes += 1
    print(f'PASS fixed infrastructure routing: {probes} DNS and NTP probes use built-in DIRECT', flush=True)


def verify_policy_outputs(args, documents, report, raw, source_payloads, local_entries, ai, domestic_ai,
                          narrowed_keywords, narrowed_targets):
    policies = {group: getattr(args, group.replace('-', '_') + '_group', default)
                for group, default in POLICIES.items()}
    require(report['policy_groups'] == policies, 'Policy labels differ from requested groups')
    local = documents['stash-routing.yaml']
    inline = documents['stash-routing.inline.yaml']
    require(set(local) == {'mode', 'rule-providers', 'rules'} and local['mode'] == 'rule',
            'Invalid local rule fragment')
    counts = report['providers']
    order = [name for name in ORDER if name in counts]
    require(set(order) == set(counts) == set(local['rule-providers']) and report['rule_order'] == order,
            'Unexpected provider or report order')
    require({Path(path).stem for path in documents if Path(path).parent == Path('rules')} == set(counts),
            'Extra or missing generated rule files')
    require(report['provider_count'] == len(counts)
            and report['provider_entries_after_compaction'] == sum(counts.values()), 'Provider totals differ')

    payloads, domains, networks, classical, inline_providers = {}, {}, {}, {}, {}
    references, expanded = [], []
    targets = dict(policies, allow='DIRECT', reject='REJECT')
    targets.update({'priority-ai': policies['ai'], 'priority-proxy': policies['proxy'],
                    'priority-china': policies['china'], 'china-priority': policies['china'],
                    'infra-direct': 'DIRECT'})
    for name in order:
        group, behavior = name.rsplit('-', 1)
        expected = dict(behavior=behavior, format='yaml', path=f'./rules/stash-optimized/{name}.yaml')
        require(local['rule-providers'][name] == expected, f'Unexpected local provider: {name}')
        doc = documents[f'rules/{name}.yaml']
        require(set(doc) == {'payload'}, f'Unexpected YAML mapping: {name}')
        payload = string_list(doc['payload'], name)
        require(counts[name] == len(payload) == len(set(payload)), f'Duplicate or missing rules: {name}')
        payloads[name] = payload
        policy = targets[group]
        rule = f'RULE-SET,{name},{policy}' + (',no-resolve' if behavior == 'ipcidr' else '')
        references.append(rule)
        if behavior != 'classical':
            expanded.append(rule)
            inline_providers[name] = dict(behavior=behavior, type='inline', payload=payload)
        if behavior == 'domain':
            domains[group] = Domains.from_payload(name, payload)
            verify_compact_domains(name, domains[group])
            tlds = {host for host in payload if host.removeprefix('+.') in MAINLAND}
            require(tlds == ({'+.' + host for host in MAINLAND} if group == 'china' else set()),
                    f'Misplaced mainland TLD fallback: {name}')
            if group in OVERSEAS:
                require(not any(host.split('.')[-1] in MAINLAND for host in payload),
                        f'Mainland domain leakage in {name}')
        elif behavior == 'ipcidr':
            networks[group] = [checked_cidr(value) for value in payload]
            for family in (4, 6):
                ranges = merged_intervals(networks[group], family)
                require(sum(end - start + 1 for start, end in ranges)
                        == sum(net.num_addresses for net in networks[group] if net.version == family),
                        f'Overlapping CIDRs: {name}')
        else:
            require(payload == sorted(payload), f'Unordered classical rules: {name}')
            classical[group] = set(payload)
            for entry in payload:
                kind, value, *options = entry.split(',')
                allowed = ('DOMAIN-KEYWORD', 'PROCESS-NAME') if group in SERVICES else (
                    'DOMAIN-KEYWORD', 'PROCESS-NAME', 'IP-CIDR', 'IP-CIDR6', 'IP-ASN')
                require(kind in allowed and options in ([], ['no-resolve'])
                        and (not options or kind == 'IP-ASN'), f'Invalid classical rule: {name}/{entry}')
                verify_primary_rule(entry)
                expanded.append(','.join((kind, value, policy, *options)))
        annotations = report['annotation_sections'][name]
        require(sum(section['entries'] for section in annotations) == len(payload)
                and all(section['entries'] > 0 and section['sources'] for section in annotations),
                f'Unexpected annotation counts: {name}')

    fallbacks = ['GEOIP,CN,' + policies['china'], 'MATCH,' + policies['proxy']]
    require(local['rules'] == references + fallbacks, 'Local scope or precedence differs')
    require(inline == {'mode': 'rule', 'rules': expanded + fallbacks, 'rule-providers': inline_providers},
            'Inline output differs from verified local rules')
    print(f'PASS all eight routing layers and {len(counts)} local/inline providers; zero overseas mainland domains', flush=True)

    # Prove lossless domain/IP compaction across the whole publication as well
    # as the policy-specific scopes whose order is significant.
    all_input = set.union(*raw.values()) | APPLE_TIMES | {
        'DOMAIN-SUFFIX,' + host for host in MAINLAND
    } | {'DOMAIN-SUFFIX,atmeta.com', 'DOMAIN-SUFFIX,threads.com'}
    all_domains = Domains(
        (host for index in domains.values() for host in index.exact),
        (host for index in domains.values() for host in index.suffixes),
    )
    verify_domain_scope('all published domains', all_domains, only_domains(all_input))
    expected_classical = {rule for rule in all_input - only_domains(all_input)
                          if not (rule.startswith(('IP-CIDR,', 'IP-CIDR6,')) and rule.endswith(',no-resolve'))}
    expected_classical.update(f'DOMAIN-KEYWORD,{keyword}' for keyword in
                              ('openai', 'openaicom-api', 'claude', 'colab', 'generativelanguage', 'twimg'))
    actual_classical = set.union(*classical.values())
    require(expected_classical == actual_classical, 'Global classical scope changed')
    duplicate_ai = classical.get('ai', set()) & classical.get('proxy', set())
    require(not duplicate_ai, f'AI classical rules duplicated in Proxy: {sorted(duplicate_ai)}')
    for group in ('reject', 'allow', 'infra-direct'):
        expected = only_domains(raw[group])
        if group == 'allow':
            fixed = domain_index(only_domains(raw['infra-direct']) | APPLE_TIMES)
            expected = {rule for rule in expected if not covers_rule(fixed, rule)}
        if group == 'infra-direct':
            expected |= APPLE_TIMES
        verify_domain_scope(group, domains.get(group, Domains()), expected)
        require(classical.get(group, set()) == {
            rule for rule in raw[group] if not rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,'))
            and not (rule.startswith(('IP-CIDR,', 'IP-CIDR6,')) and rule.endswith(',no-resolve'))
        }, f'{group} classical scope changed')
    regional = reconstruct_regional(raw, report, args.foreign_cn_policy.absolute(), local_entries)
    for group, rules in regional.items():
        verify_domain_scope(group, domains.get(group, Domains()), rules)
    for rule in ai:
        require(covers_rule(domains['ai'], rule), f'AI domain missing: {rule}')
    for rule in domestic_ai:
        require(covers_rule(domains['china-priority'], rule) and not covers_rule(domains['ai'], rule),
                f'Domestic AI policy changed: {rule}')
    verify_local_supplement_output(local_entries, payloads, report)

    routing_indexes = {group + '-domain': index for group, index in domains.items()}
    routing_indexes.update({group + '-ipcidr': {family: merged_intervals(nets, family) for family in (4, 6)}
                            for group, nets in networks.items()})
    routing = RoutingChecks(local, payloads, routing_indexes)
    verify_allow_boundaries(routing, domains, narrowed_keywords, narrowed_targets, targets)
    verify_fixed_infrastructure(routing, source_payloads)

    # Reconstruct the inputs at the service extraction stage. The fixed DNS
    # and NTP scope has already taken precedence over these buckets.
    fixed_rules = raw['infra-direct'] | APPLE_TIMES
    fixed_domains = domain_index(fixed_rules)
    fixed_ranges = {family: merged_intervals(networks.get('infra-direct', ()), family) for family in (4, 6)}
    service_inputs = {
        group: {rule for rule in raw[group] if not covered_by_scope(rule, fixed_rules, fixed_domains, fixed_ranges)}
        for group in ('proxy', 'china', 'google', 'apple', 'microsoft')
    }
    for group in ('google', 'apple', 'microsoft'):
        policy_path = getattr(args, group + '_policy')
        verify_service_routing(policy_path, report, service_inputs, group)
        expected_scopes = (group, 'video', 'ai', 'china-priority')
        for rule in only_domains(service_inputs[group]):
            require(any(covers_rule(domains.get(owner, Domains()), rule) for owner in expected_scopes),
                    f'Reviewed {group} rule lost its service scope: {rule}')
        for rule in report[group + '_routing']['shared_rules']:
            require(not covers_rule(domains[group], rule) and rule not in classical.get(group, set()),
                    f'Shared rule leaked into {group}: {rule}')
        for broad in ('proxy', 'china'):
            require(not any(domains[group].matches(host) for host in domains[broad].exact)
                    and not any(domains[group].covers_subtree(host) for host in domains[broad].suffixes),
                    f'{group} coverage leaked into {broad}')
    print(f'PASS independent domain coverage, control rules, and {len(regional)} regional groups', flush=True)

    pinned = [ipaddress.ip_network(rule.split(',')[1]) for rule in source_payloads.get('ChinaIPs', ())
              if rule.startswith(('IP-CIDR,', 'IP-CIDR6,'))]
    source_ip = [ipaddress.ip_network(rule.split(',')[1]) for rule in all_input
                 if rule.startswith(('IP-CIDR,', 'IP-CIDR6,')) and rule.endswith(',no-resolve')]
    for family in (4, 6):
        all_net = [network for group in networks.values() for network in group]
        require(merged_intervals(source_ip, family) == merged_intervals(all_net, family),
                f'Global IPv{family} CIDR coverage differs')
        for group in ('allow', 'reject', 'infra-direct', 'china-priority'):
            rules = raw[group]
            expected = [ipaddress.ip_network(rule.split(',')[1]) for rule in rules
                        if rule.startswith(('IP-CIDR,', 'IP-CIDR6,')) and rule.endswith(',no-resolve')]
            require(merged_intervals(networks.get(group, ()), family) == merged_intervals(expected, family),
                    f'{group} IPv{family} CIDR coverage differs')
        mainland = merged_intervals(pinned, family)
        china = merged_intervals(networks['china'], family)
        for start, end in mainland:
            idx = bisect_right(china, (start, 1 << 129)) - 1
            require(idx >= 0 and end <= china[idx][1], f'ChinaIPs IPv{family} coverage lost')
        for group in ('apple', 'google', 'proxy'):
            for start, end in merged_intervals(networks.get(group, ()), family):
                index = bisect_right(mainland, (end, 1 << 129)) - 1
                require(index < 0 or mainland[index][1] < start, f'Mainland IPv{family} leaked into {group}')
    print('PASS independent IPv4/IPv6 coverage and ChinaIPs partition', flush=True)


def verify(args):
    root = args.source.absolute()
    output = args.output.absolute()
    if output.is_symlink():
        raise ValueError(f'Verification output must not be a symlink: {output}')
    classification, _ = read_json_input(args.classification)
    entries = classification['entries']
    report = parse_json(_read_regular_under(output, 'report.json'))
    inventory = _yaml_inventory(root)
    checkout = root.parent.parent if root.parts[-2:] == ('rule', 'Clash') else root
    revision = 'unknown'
    if (checkout / '.git').exists():
        revision = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
    require(report['source_commit'] == revision, 'Primary source revision differs')
    actual_directories = {Path(p).parent.as_posix() for p in inventory}
    require(set(entries) == actual_directories - LEGACY, 'Classification does not cover the source directories')
    require(len(entries) == report['classified_sources'], 'Classified source count mismatch')
    require(Counter(e['group'] for e in entries.values()) == classification['counts'], 'Classification counts mismatch')
    source_paths = []
    for directory, entry in entries.items():
        directory_path = Path(directory)
        candidates = [(directory_path / (directory_path.name + suffix + '.yaml')).as_posix()
                      for suffix in ('_Classical_No_Resolve', '_No_Resolve', '_Classical', '')]
        selected = next((path for path in candidates if path in inventory), None)
        require(selected == entry['source'], f'Wrong source variant: {directory}')
        require(entry['group'] in (*GROUPS, 'exclude'), f'Unknown group: {directory}')
        source_paths.append(selected)
    generated_paths = sorted(_yaml_inventory(output))
    ai_root = args.ai_source.absolute()
    ai_paths = (_yaml_inventory(ai_root, 'data/providers', recursive=False)
                | _yaml_inventory(ai_root, 'rules/clash', recursive=False))
    primary, primary_bytes = _read_yaml_tree(root, source_paths)
    ai_documents, ai_bytes = _read_yaml_tree(ai_root, sorted(ai_paths))
    documents = _read_yaml_tree(output, generated_paths)[0]
    audit = parse_json(_read_regular_under(output, 'source-audit.json'))
    primary_audit = {row['directory']: row for row in audit if row.get('repository') == 'blackmatrix7/ios_rule_script'}
    raw = {group: set() for group in GROUPS}
    source_payloads = {}
    narrowed_keywords, narrowed_targets = set(), {}
    total_count = 0
    for directory, entry in entries.items():
        payload = string_list(primary[entry['source']]['payload'], directory)
        source_payloads[directory] = payload
        total_count += len(payload)
        group = entry['group']
        expected = dict(entry, directory=directory, effective_group=group, input_rule_count=len(payload),
                        repository='blackmatrix7/ios_rule_script',
                        sha256=hashlib.sha256(primary_bytes[entry['source']]).hexdigest())
        require(primary_audit.get(directory) == expected, f'Primary source audit differs: {directory}')
        reviewed = reviewed_primary_rules(entry, payload)
        if group == 'allow':
            require('reviewed_keywords' in entry or not any(r.startswith('DOMAIN-KEYWORD,') for r in reviewed),
                    f'Allow source retains keywords without reviewed_keywords: {directory}')
            suffixes = entry.get('keywords_as_suffixes', [])
            replacements = entry.get('keyword_replacements', {})
            routes = entry.get('keyword_routes', {})
            narrowed_keywords.update(suffixes, replacements, routes)
            narrowed_targets.update((host, 'allow') for host in suffixes)
            narrowed_targets.update((host, 'allow') for hosts in replacements.values() for host in hosts)
            for decision in routes.values():
                for host in decision['suffixes']:
                    narrowed_targets[host] = decision['group']
                    raw[decision['group']].add('DOMAIN-SUFFIX,' + host)
        if group != 'exclude':
            raw[group].update(reviewed)
    del primary_bytes, primary
    for rules in raw.values():
        for rule in rules:
            verify_primary_rule(rule)
    require(total_count == report['all_sources_rule_count'], 'Total source count mismatch')
    require(sum(e['group'] != 'exclude' for e in entries.values()) == report['included_sources'],
            'Included source count mismatch')
    print(f'PASS YAML and classification: {len(entries)} sources, {len(generated_paths)} generated files', flush=True)

    local_entries = verify_local_supplement(args.local_supplement.absolute(), report, audit, raw)
    expected_audit_counts = {
        'blackmatrix7/ios_rule_script': len(entries),
        'VPSDance/ai-proxy-rules': report['ai_supplement']['provider_count'],
    }
    if local_entries:
        expected_audit_counts['local-supplement'] = len(local_entries)
    require(dict(Counter(entry.get('repository') for entry in audit)) == expected_audit_counts,
            'Source audit does not identify upstream and local sources')
    ai, domestic_ai = verify_ai_supplement(ai_root, args.ai_policy.absolute(), ai_documents, ai_bytes, report, audit, raw)
    verify_policy_outputs(args, documents, report, raw, source_payloads, local_entries, ai, domestic_ai,
                          narrowed_keywords, narrowed_targets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=WORKSPACE / 'upstream/ios_rule_script/rule/Clash')
    parser.add_argument('--ai-source', type=Path, default=WORKSPACE / 'upstream/ai-proxy-rules')
    parser.add_argument('--ai-policy', type=Path, default=WORKSPACE / 'config/ai-supplement.json')
    parser.add_argument('--local-supplement', type=Path, default=WORKSPACE / 'config/local-supplement.json')
    for group, policy in POLICIES.items():
        parser.add_argument(f'--{group}-group', default=policy)
    for name in ('apple', 'microsoft', 'google', 'foreign-cn'):
        parser.add_argument(f'--{name}-policy', type=Path, default=WORKSPACE / f'config/{name}-routing.json')
    parser.add_argument('--classification', type=Path, default=WORKSPACE / 'config/source-classification.json')
    parser.add_argument('--output', type=Path, default=WORKSPACE / '.local/build')
    args = parser.parse_args()
    try:
        verify(args)
    except (AssertionError, KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
