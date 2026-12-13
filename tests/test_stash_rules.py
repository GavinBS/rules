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
LOCAL_GROUPS = ('proxy-priority', 'allow', 'reject', 'direct-priority', 'proxy', 'direct')
GROUPS = ('proxy-priority', 'allow', 'reject', 'direct-priority', 'apple', 'microsoft', 'proxy', 'direct')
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
            if (not personal and parts[0] == 'RULE-SET'
                    and re.fullmatch(r'proxy-priority-domain(?:-[0-9]{3,})?', parts[1])):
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


def effective_group(entry):
    if entry['group'] == 'direct' and entry.get('priority_hint') == 'direct-priority':
        return 'direct-priority'
    return entry['group']


def reviewed_primary_rules(entry, payload):
    """Reconstruct the expected set before adding any other source's rules."""
    rules = set(payload)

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
        for rule in string_list(entry['rules'], 'local supplement rules'):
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
        values = bucket_payloads.get(name, [])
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
        sections = report['annotation_sections'].get(name, [])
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
    descriptor = os.open(policy_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 'AI policy must be a regular file')
        policy_content = stream.read()
    policy = json.loads(policy_content)
    repository = 'VPSDance/ai-proxy-rules'
    require(policy['schema_version'] == 1 and policy['repository'] == repository, 'Unknown AI policy schema/source')
    metadata_paths = sorted(key for key in documents if key.startswith('data/providers/'))
    provider_ids = {Path(key).stem for key in metadata_paths}
    require(provider_ids and provider_ids == set(policy['providers']), 'AI provider metadata/classification drift')
    aggregates = {'all': (None, None), 'global': ('global', None), 'cn': ('cn', None)}
    for category in ('coding', 'model', 'media'):
        aggregates[category] = (None, category)
        for scope in ('global', 'cn'):
            aggregates[f'{scope}-{category}'] = (scope, category)
    actual_ids = {Path(key).stem for key in documents if key.startswith('rules/clash/')}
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
    additions = {group: set() for group in GROUPS}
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
    require(summary['policy_sha256'] == hashlib.sha256(policy_content).hexdigest(), 'AI policy hash differs')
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
    for group in GROUPS:
        raw[group].update(additions[group])
    print(f'PASS independent AI policy and audit: {len(provider_ids)} providers, {len(decisions)} rules, '
          f'{sum(map(len, additions.values()))} adopted domains', flush=True)


def verify_service_routing(policy_path, report, raw, service):
    """Independently rebuild one service's scope and normal-bucket removals."""
    require(service in ('apple', 'microsoft'), 'Unknown independently verified service')
    label = 'Apple' if service == 'apple' else 'Microsoft'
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
                    and not any(ord(char) < 32 for char in entry['reason']), f'Invalid shared {label} entry')
            rule = entry['rule']
            require(type(rule) is str, f'Invalid shared {label} rule')
            fields = rule.split(',')
            valid = (len(fields) == 2 and fields[0] in ('DOMAIN', 'DOMAIN-SUFFIX')
                     and '.' in fields[1] and domain_syntax(fields[1]))
            if service == 'microsoft' and len(fields) >= 2:
                if fields[0] == 'DOMAIN-KEYWORD':
                    valid = len(fields) == 2 and keyword_syntax(fields[1])
                elif fields[0] in ('IP-CIDR', 'IP-CIDR6'):
                    network = checked_cidr(fields[1])
                    valid = (fields[2:] == ['no-resolve']
                             and network.version == (4 if fields[0] == 'IP-CIDR' else 6))
                elif fields[0] == 'IP-ASN':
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
        fields = rule.split(',')
        kind, value = fields[:2]
        if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
            require(len(fields) == 2 and domain_syntax(value),
                    f'Invalid candidate domain syntax before coverage: {rule}')
        if kind == 'DOMAIN':
            return domains.matches(value)
        if kind == 'DOMAIN-SUFFIX':
            return domains.covers_subtree(value)
        if kind in ('IP-CIDR', 'IP-CIDR6') and fields[2:] == ['no-resolve']:
            network = checked_cidr(value)
            require(network.version == (4 if kind == 'IP-CIDR' else 6),
                    f'Wrong candidate IP family before coverage: {rule}')
            start, end = int(network.network_address), int(network.broadcast_address)
            position = bisect_right(ranges[network.version], (start, 1 << 129)) - 1
            return position >= 0 and end <= ranges[network.version][position][1]
        return rule in service_rules

    require(not any(covered(rule) for rule in shared), f'Shared {label} rule remains inside the {label} scope')
    normal = {'proxy': raw['proxy'] | shared, 'direct': set(raw['direct'])}
    removed = {group: {rule for rule in rules if covered(rule)} for group, rules in normal.items()}
    expected = {'shared_rules': sorted(shared),
                'removed_from_normal': {group: len(rules) for group, rules in removed.items()},
                'policy_file': Path(policy_path).name if policy_path is not None else None,
                'policy_sha256': hashlib.sha256(policy_content).hexdigest() if policy_content is not None else None}
    require(report[service + '_routing'] == expected, f'{label} routing scope/removal report differs')
    # Commit the reconstructed buckets only after the policy and report agree.
    raw[service] = service_rules
    for group, rules in normal.items():
        raw[group] = rules - removed[group]
    print(f'PASS independent {label} scope: {len(service_rules)} rules, {len(shared)} shared rules returned to proxy; '
          f'{sum(map(len, removed.values()))} covered normal rules removed', flush=True)
    return removed


def verify_apple_routing(policy_path, report, raw):
    return verify_service_routing(policy_path, report, raw, 'apple')


def verify(args):
    root = args.source.absolute()
    output = args.output.absolute()
    if output.is_symlink():
        raise ValueError(f'Verification output must not be a symlink: {output}')
    classification = json.loads(_read_regular_under(args.classification.parent, args.classification.name))
    entries = classification['entries']
    report = json.loads(_read_regular_under(output, 'report.json'))
    proxy = report['proxy_group']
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
        require(selected and selected == entry['source'], f'Wrong source variant: {directory}')
        require(effective_group(entry) in (*GROUPS, 'exclude'), f'Unknown group: {directory}')
        source_paths.append(selected)
    generated_paths = sorted(_yaml_inventory(output))
    ai_root = args.ai_source.absolute()
    ai_paths = (_yaml_inventory(ai_root, 'data/providers', recursive=False)
                | _yaml_inventory(ai_root, 'rules/clash', recursive=False))
    primary, primary_bytes = _read_yaml_tree(root, source_paths)
    ai_documents, ai_bytes = _read_yaml_tree(ai_root, sorted(ai_paths))
    documents = _read_yaml_tree(output, generated_paths)[0]
    audit = json.loads(_read_regular_under(output, 'source-audit.json'))
    primary_audit = {row['directory']: row for row in audit if row.get('repository') == 'blackmatrix7/ios_rule_script'}
    raw = {group: set() for group in GROUPS}
    source_payloads = {}
    narrowed_keywords, narrowed_suffixes = set(), set()
    total_count = 0
    for directory, entry in entries.items():
        payload = string_list(primary[entry['source']]['payload'], directory)
        source_payloads[directory] = payload
        total_count += len(payload)
        group = effective_group(entry)
        expected = dict(entry, directory=directory, effective_group=group, input_rule_count=len(payload),
                        repository='blackmatrix7/ios_rule_script',
                        sha256=hashlib.sha256(primary_bytes[entry['source']]).hexdigest())
        require(primary_audit.get(directory) == expected, f'Primary source audit differs: {directory}')
        reviewed = reviewed_primary_rules(entry, payload)
        if group == 'allow':
            require('reviewed_keywords' in entry or not any(r.startswith('DOMAIN-KEYWORD,') for r in reviewed),
                    f'Allow source retains keywords without reviewed_keywords: {directory}')
            domains = entry.get('keywords_as_suffixes', [])
            replacements = entry.get('keyword_replacements', {})
            narrowed_keywords.update(domains, replacements)
            narrowed_suffixes.update(domains, *replacements.values())
        if group != 'exclude':
            raw[group].update(reviewed)
    del primary_bytes
    for rules in raw.values():
        for rule in rules:
            verify_primary_rule(rule)
    require(total_count == report['all_sources_rule_count'], 'Total source count mismatch')
    require(sum(effective_group(e) != 'exclude' for e in entries.values()) == report['included_sources'],
            'Included source count mismatch')
    print(f'PASS YAML and classification: {len(entries)} sources, {len(generated_paths)} generated files', flush=True)

    original_non_domains = {group: {rule for rule in rules if not rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,'))}
                            for group, rules in raw.items()}
    local_entries = verify_local_supplement(args.local_supplement.absolute(), report, audit, raw)
    expected_audit_counts = {
        'blackmatrix7/ios_rule_script': len(entries),
        'VPSDance/ai-proxy-rules': report['ai_supplement']['provider_count'],
    }
    if local_entries:
        expected_audit_counts['local-supplement'] = len(local_entries)
    require(dict(Counter(entry.get('repository') for entry in audit)) == expected_audit_counts,
            'Source audit does not identify upstream and local sources')
    verify_ai_supplement(ai_root, args.ai_policy.absolute(), ai_documents, ai_bytes, report, audit, raw)
    require(all({rule for rule in raw[group] if not rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,'))} == values
                for group, values in original_non_domains.items()), 'Supplement added non-domain behavior')
    apple_removed = verify_apple_routing(args.apple_policy.absolute(), report, raw)
    microsoft_removed = verify_service_routing(args.microsoft_policy.absolute(), report, raw, 'microsoft')
    service_removed = {group: apple_removed[group] | microsoft_removed[group] for group in ('proxy', 'direct')}
    apple = report['apple_group']
    microsoft = report['microsoft_group']
    require(apple == args.apple_group, 'Apple policy reference differs from requested group')
    require(microsoft == args.microsoft_group, 'Microsoft policy reference differs from requested group')

    bucket_payloads = {}
    indexes = {}
    proof_domains = 0
    proof_networks = 0
    for group in GROUPS:
        original_exact, original_suffixes, original_networks, original_classical = set(), set(), [], set()
        for rule in raw[group]:
            fields = rule.split(',')
            kind, value = fields[:2]
            if kind == 'DOMAIN':
                require(len(fields) == 2, f'Domain options unsupported: {rule}')
                original_exact.add(value)
            elif kind == 'DOMAIN-SUFFIX':
                require(len(fields) == 2, f'Domain suffix options unsupported: {rule}')
                original_suffixes.add(value)
            elif kind in ('IP-CIDR', 'IP-CIDR6'):
                network = checked_cidr(value, 4 if kind == 'IP-CIDR' else 6)
                if fields[2:] == ['no-resolve']:
                    original_networks.append(network)
                else:
                    require(len(fields) == 2, f'Unexpected resolving CIDR option: {rule}')
                    original_classical.add(rule)
            else:
                original_classical.add(rule)
        for behavior in ('domain', 'ipcidr', 'classical'):
            name = f'{group}-{behavior}'
            path = f'rules/{name}.yaml'
            values = string_list(documents[path]['payload'], name) if path in documents else []
            require(len(values) == len(set(values)), f'Duplicate payload entries: {name}')
            bucket_payloads[name] = values
            if values:
                require(report['providers'].get(name) == len(values), f'Report count mismatch: {name}')
            if behavior == 'domain':
                before = Domains(original_exact, original_suffixes)
                after = Domains.from_payload(name, values)
                exact, suffixes = after.exact, after.suffixes
                for domain in suffixes:
                    labels = domain.split('.')
                    require(not any('.'.join(labels[index:]) in suffixes for index in range(1, len(labels))),
                            f'Redundant child suffix survived global compaction: {name}: {domain}')
                require(not any(after.covers_subtree(domain) for domain in exact),
                        f'Redundant exact domains survived global compaction: {name}')
                # These two directions prove language equality, including all
                # descendants of suffix rules, not merely sampled hostnames.
                for domain in original_suffixes:
                    require(after.covers_subtree(domain), f'Lost domain subtree: {name}: {domain}')
                for domain in original_exact:
                    require(after.matches(domain), f'Lost exact domain: {name}: {domain}')
                for domain in suffixes:
                    require(before.covers_subtree(domain), f'Expanded domain subtree: {name}: {domain}')
                for domain in exact:
                    require(before.matches(domain), f'Added exact domain: {name}: {domain}')
                # Exercise boundary labels against the independent trie matcher.
                for domain in sorted(original_exact | original_suffixes)[::997]:
                    for host in (domain, 'probe.' + domain, 'a.b.' + domain,
                                 'near-' + domain, domain + '.invalid', 'x' + domain):
                        require(before.matches(host) == after.matches(host), f'Domain boundary changed: {name}: {host}')
                proof_domains += len(original_exact) + len(original_suffixes)
                indexes[name] = after
            elif behavior == 'ipcidr':
                networks = [checked_cidr(value) for value in values]
                ranges = {}
                for version in (4, 6):
                    before = merged_intervals(original_networks, version)
                    after = merged_intervals(networks, version)
                    require(before == after, f'Address coverage changed: {name}: IPv{version}')
                    ranges[version] = after
                    for start, end in after:
                        address_type = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
                        require(address_in_ranges(address_type(start), after), f'Missing network start: {name}')
                        require(address_in_ranges(address_type(end), after), f'Missing network end: {name}')
                proof_networks += len(original_networks)
                indexes[name] = ranges
            else:
                require(values == sorted(original_classical), f'Classical rules, order or options changed: {name}')
    actual_providers = {name for name, values in bucket_payloads.items() if values}
    require(not {'proxy-priority-classical', 'proxy-priority-ipcidr'} & actual_providers,
            'Personal proxy priority must remain domain-only')
    require(set(report['providers']) == actual_providers, 'Unexpected provider in report')
    require({Path(p).stem for p in documents if Path(p).parent == Path('rules')} == actual_providers,
            'Stale/missing rule files')
    require(sum(map(len, bucket_payloads.values())) == report['provider_entries_after_compaction'], 'Compacted total mismatch')
    verify_local_supplement_output(local_entries, bucket_payloads, report, service_removed)
    print(f'PASS semantic coverage: {proof_domains} domain rules and {proof_networks} IPv4/IPv6 ranges', flush=True)

    local = documents['stash-routing.yaml']
    inline = documents['stash-routing.inline.yaml']
    require(local['mode'] == inline['mode'] == 'rule', 'Wrong routing mode')
    for filename in ('stash-routing.yaml', 'stash-routing.inline.yaml', 'stash-routing.remote.yaml'):
        if filename in documents:
            require('proxy-groups' not in documents[filename], f'Generated fragment must not define strategy groups: {filename}')
    for policy in (apple, microsoft):
        require(type(policy) is str and policy and policy.strip() == policy
                and not any(ord(char) < 32 or ord(char) == 127 or char == ',' for char in policy)
                and policy not in ('DIRECT', 'REJECT', 'REJECT-DROP'), 'Invalid service policy reference')
    require(set(local['rule-providers']) == actual_providers, 'Local provider references incomplete')
    inline_names = {name for name in actual_providers if not name.endswith('-classical')}
    require(set(inline['rule-providers']) == inline_names, 'Inline uses missing/unsupported providers')
    for name, provider in local['rule-providers'].items():
        behavior = name.rsplit('-', 1)[1]
        require(provider['behavior'] == behavior and provider['format'] == 'yaml', f'Local type mismatch: {name}')
        require(provider['path'] == f'./rules/stash-optimized/{name}.yaml', f'Local path mismatch: {name}')
        require('url' not in provider and 'payload' not in provider, f'Unexpected local data source: {name}')
        if name in inline_names:
            embedded = inline['rule-providers'][name]
            require(embedded['behavior'] == behavior and embedded['type'] == 'inline', f'Inline type mismatch: {name}')
            require(set(embedded) == {'type', 'behavior', 'payload'}, f'Invalid inline options: {name}')
            require(string_list(embedded['payload'], name) == bucket_payloads[name], f'Inline data mismatch: {name}')

    required_order = [
        'proxy-priority-domain',
        'allow-domain', 'allow-classical', 'allow-ipcidr',
        'reject-domain', 'reject-classical', 'reject-ipcidr',
        'direct-priority-domain', 'direct-priority-classical', 'direct-priority-ipcidr',
        'apple-domain', 'microsoft-domain', 'apple-classical', 'microsoft-classical',
        'proxy-domain', 'direct-domain',
        'proxy-classical', 'direct-classical',
        'apple-ipcidr', 'microsoft-ipcidr', 'proxy-ipcidr', 'direct-ipcidr',
    ]
    expected_order = [name for name in required_order if name in actual_providers]
    time_direct_rules = [
        'DOMAIN-SUFFIX,time.apple.com,DIRECT',
        'DOMAIN-SUFFIX,time.asia.apple.com,DIRECT',
    ] if any(name.startswith('apple-') for name in actual_providers) else []
    require(report['apple_time_direct_rules'] == time_direct_rules, 'Apple time exception report differs')
    expected_rules, expanded = [], []
    time_rules_inserted = False
    for name in expected_order:
        group, behavior = name.rsplit('-', 1)
        if not time_rules_inserted and group in ('apple', 'microsoft', 'proxy', 'direct'):
            expected_rules.extend(time_direct_rules)
            expanded.extend(time_direct_rules)
            time_rules_inserted = True
        policy = (apple if group == 'apple' else microsoft if group == 'microsoft'
                  else proxy if group in ('proxy-priority', 'proxy')
                  else 'REJECT' if group == 'reject' else 'DIRECT')
        reference = f'RULE-SET,{name},{policy}' + (',no-resolve' if behavior == 'ipcidr' else '')
        expected_rules.append(reference)
        if behavior == 'classical':
            for rule in bucket_payloads[name]:
                fields = rule.split(',')
                expanded.append(','.join([fields[0], fields[1], policy] + fields[2:]))
        else:
            expanded.append(reference)
    fallback = ['GEOIP,CN,DIRECT', 'MATCH,' + proxy]
    require(string_list(local['rules'], 'local rules') == expected_rules + fallback, 'Local routing order/options changed')
    require(string_list(inline['rules'], 'inline rules') == expanded + fallback, 'Inline and local routing differ')
    remote_path = 'stash-routing.remote.yaml'
    if remote_path in documents:
        require(string_list(documents[remote_path]['rules'], 'remote rules') == expected_rules + fallback,
                'Remote and local routing differ')
    require(report['rule_order'] == expected_order, 'Reported routing order differs')
    for rule in inline['rules']:
        parts = rule.split(',')
        if parts[0] not in ('RULE-SET', 'GEOIP', 'MATCH'):
            require(len(parts) in (3, 4) and parts[2] in ('DIRECT', 'REJECT', proxy, apple, microsoft), f'Wrong classical target placement: {rule}')
            require(len(parts) == 3 or parts[3] == 'no-resolve', f'Wrong classical option placement: {rule}')
    print(f'PASS config references and order: {len(actual_providers)} local, {len(inline_names)} inline providers', flush=True)

    potato = set(source_payloads['PotatoChat'])
    require(len(potato) == 3 and all(r.startswith('IP-CIDR,') and len(r.split(',')) == 2 for r in potato),
            'PotatoChat source resolving rules changed; review required')
    require(potato <= set(bucket_payloads['proxy-classical']), 'PotatoChat resolving IPs lost or converted')
    for rule in potato:
        kind, network = rule.split(',')
        require(f'{kind},{network},{proxy}' in inline['rules'], 'PotatoChat incorrectly marked no-resolve')

    routing = RoutingChecks(local, bucket_payloads, indexes)
    route = routing.route

    def personally_overridden(host):
        return bool(host and 'proxy-priority-domain' in indexes and indexes['proxy-priority-domain'].matches(host))

    if time_direct_rules:
        for domain in ('time.apple.com', 'time.asia.apple.com'):
            for host in (domain, 'probe.' + domain):
                expected = proxy if personally_overridden(host) else 'DIRECT'
                require(route(host=host)[0] == expected, f'Apple time exception/personal priority differs: {host}')

    whitelist = source_payloads['AdGuardSDNSFilter/Direct']
    conflict_count = 0
    for rule in whitelist:
        kind, host = rule.split(',')
        require(kind == 'DOMAIN', f'Whitelist kind changed: {rule}')
        require(route(host=host, personal=False)[0] == 'DIRECT', f'Original whitelist changed: {host}')
        expected = proxy if personally_overridden(host) else 'DIRECT'
        require(route(host=host)[0] == expected, f'Whitelist/personal priority differs: {host}')
        if any(routing.provider_matches(name, host=host) for name in actual_providers if name.startswith('reject-')):
            conflict_count += 1
    require(conflict_count > 0, 'Whitelist conflict fixture no longer exercises rule precedence')
    require(route(host='5471782.fls.doubleclick.net')[0] == 'DIRECT', 'Known whitelist conflict fails')
    require(route(host='doubleclick.net')[0] == 'REJECT', 'Ad suffix apex not rejected')
    require(route(host='unlisted.doubleclick.net')[0] == 'REJECT', 'Ad suffix subdomain not rejected')
    retained = [rule.split(',')[1] for rule in bucket_payloads['allow-classical']
                if rule.startswith('DOMAIN-KEYWORD,')]
    for value in bucket_payloads['reject-domain']:
        host = value.removeprefix('+.')
        for keyword in retained:
            require(keyword not in host, f'Allow keyword {keyword!r} shadows reject-domain: {host}')
    print(f'PASS allowlist review: {len(retained)} retained keywords shadow zero reject-domain entries', flush=True)

    # Check both sides of every reviewed boundary, independent of personal rules.
    narrowed = Domains(suffixes=narrowed_suffixes)
    for suffix in sorted(narrowed_suffixes):
        for host in (suffix, 'api.' + suffix):
            require(route(host, personal=False) == ('DIRECT', 'allow-domain'),
                    f'Reviewed allowlist suffix lost: {host}')
        for host in ('near-' + suffix, suffix + '.invalid'):
            require(not any(name in ('allow-domain', 'allow-classical')
                            for _, name in routing.matches(host, personal=False)),
                    f'Allowlist suffix crossed a domain boundary: {host}')
    for name, policy in (('reject-domain', 'REJECT'), ('proxy-domain', proxy), ('apple-domain', apple)):
        count = 0
        for value in bucket_payloads[name]:
            host = value.removeprefix('+.')
            if not any(keyword in host for keyword in narrowed_keywords) or narrowed.matches(host):
                continue
            if indexes['allow-domain'].matches(host) or any(keyword in host for keyword in retained):
                continue
            require(route(host, personal=False) == (policy, name), f'Allowlist shadows {name}: {host}')
            count += 1
        if name != 'apple-domain':
            require(count > 0, f'No allowlist boundary probes for {name}')
        print(f'PASS allowlist boundaries: {count} unrelated {name} entries retain their routes', flush=True)

    exceptions = ('ChinaDNS', 'SteamCN', 'Game/GameDownloadCN', 'Cloudflarecn', 'ClubhouseIP', 'NTPService')
    exception_probes = 0
    for directory in exceptions:
        require(effective_group(entries[directory]) == 'direct-priority', f'Missing priority exception: {directory}')
        for rule in source_payloads[directory]:
            kind, value = rule.split(',')[:2]
            if kind == 'DOMAIN':
                probes = [{'host': value}]
            elif kind == 'DOMAIN-SUFFIX':
                probes = [{'host': value}, {'host': 'probe.' + value}]
            else:
                network = ipaddress.ip_network(value)
                probes = [{'address': str(network.network_address)}, {'address': str(network.broadcast_address)}]
            for probe in probes:
                require(route(**probe, personal=False)[0] == 'DIRECT', f'Original priority exception changed: {directory}: {probe}')
                result, provider = route(**probe)
                expected = proxy if personally_overridden(probe.get('host')) else 'DIRECT'
                require(result == expected, f'Priority exception/personal override differs: {directory}: {probe}: {result}/{provider}')
                exception_probes += 1
    print(f'PASS routing exceptions: {len(whitelist)} whitelist rules ({conflict_count} ad overlaps), '
          f'{exception_probes} priority probes, 3 resolving PotatoChat rules', flush=True)

    representative_hosts = {
        'ad.10010.com': 'DIRECT',
        'unlisted.doubleclick.net': 'REJECT',
        'dns.alidns.com': 'DIRECT',
        'doh.pub': 'DIRECT',
        'csgo.wmsj.cn': 'DIRECT',
        'steamcontent.com': 'DIRECT',
        'store.steampowered.com': proxy,
        'api.openai.com': proxy,
        'github.com': proxy,
        'pool.ntp.org': 'DIRECT',
        '0.pool.ntp.org': 'DIRECT',
        'time.nist.gov': 'DIRECT',
        'time1.google.com': 'DIRECT',
        'time4.google.com': 'DIRECT',
        'time.windows.com': 'DIRECT',
        'www.nist.gov': proxy,
        'www.google.com': proxy,
        'www.youtube.com': proxy,
        'www.baidu.com': 'DIRECT',
        'metaaiusercontent.com': proxy,
        'cdn.metaaiusercontent.com': proxy,
        'llamameta.net': proxy,
        'api.llamameta.net': proxy,
        'qoder.com': proxy,
        'api.qoder.com': proxy,
        'dashscope.aliyuncs.com': 'DIRECT',
        'qodercn-jb.oss-cn-hangzhou.aliyuncs.com': 'DIRECT',
        'api.statsig.com': 'REJECT',
        'sentry.io': 'REJECT',
        'sift.com': 'REJECT',
        'claudeusercontent.com': proxy,
        'api.antspace.dev': proxy,
        'jstor.org': 'DIRECT',
        'measure.jstor.org': 'DIRECT',
        'statsigapi.net': 'REJECT',
        'anthropic.com.cn': 'DIRECT',
        'ctexcel.com': 'DIRECT',
        'workbuddy.ai': 'DIRECT',
        'csp-reporting.cloudflare.com': 'REJECT',
        'api-iam.intercom.io': 'REJECT',
        'icloud.com': 'DIRECT',
        'api.icloud.com': 'DIRECT',
        'trip.com': 'DIRECT',
        'api.trip.com': 'DIRECT',
        'login-icloud.com': 'REJECT',
        'httpdns.huaweicloud.com': 'REJECT',
        'admatcher.videostrip.com': 'REJECT',
        'eu-west-101.myhuaweicloud.com': proxy,
        'trae-api-sg.mchost.guru': proxy,
        'probe.trae-api-sg.mchost.guru': proxy,
        'mchost.guru': 'DIRECT',
        'cn.mchost.guru': 'DIRECT',
        'trae.cn': 'DIRECT',
    }
    if 'apple-classical' in actual_providers:
        representative_hosts.update({
            'apple-support.akadns.net': apple,
            'random.apple.com.edgekey.net': apple,
            'foo.akadns.net': proxy,
        })
    if 'microsoft-domain' in actual_providers:
        representative_hosts.update({
            'microsoft.com': microsoft, 'www.microsoft.com': microsoft,
            'github.com': microsoft, 'testflight.github.com': microsoft,
            'bing.com': microsoft, 'onedrive.live.com': microsoft,
            '1drv.ms': microsoft, 'onedrive.com': microsoft,
            '51drv.com': 'DIRECT', 'hellogithub.com': 'DIRECT', 'firestonedrivestore.com': proxy,
            'c.office.com': 'DIRECT', 'dl.delivery.mp.microsoft.com': 'DIRECT',
            'telemetry.microsoft.com': 'REJECT', 'vortex.data.microsoft.com': 'REJECT',
        })
    effective_representatives = {}
    for host, expected in representative_hosts.items():
        baseline, baseline_provider = route(host=host, personal=False)
        require(baseline == expected, f'Original representative route changed: {host}: {baseline}/{baseline_provider}')
        result, provider = route(host=host)
        expected = proxy if personally_overridden(host) else expected
        require(result == expected, f'Representative host changed: {host}: {result}/{provider}')
        effective_representatives[host] = expected
    for host in ('api.statsig.com', 'sift.com', 'unlisted.doubleclick.net'):
        require(route(host=host)[0] == 'REJECT', f'Unlisted advertisement unexpectedly overridden: {host}')
    require(route(address='1.12.12.12')[0] == 'DIRECT', 'Domestic DNS IP is not direct')
    print('PASS representative hosts: ' + json.dumps(effective_representatives, ensure_ascii=False), flush=True)

    personal_rules = {rule for entry in local_entries if entry['group'] == 'proxy-priority' for rule in entry['rules']}
    personal_probes = 0
    for rule in sorted(personal_rules):
        kind, host = rule.split(',')
        probes = [host, 'probe.' + host] if kind == 'DOMAIN-SUFFIX' else [host]
        for target in probes:
            require(route(host=target) == (proxy, 'proxy-priority-domain'), f'Personal rule is not first: {rule}: {target}')
            personal_probes += 1
    if personal_rules:
        print(f'PASS personal proxy priority: {len(personal_rules)} domain rules, {personal_probes} apex/subdomain probes', flush=True)

    # Assert the approved local services only when the selected manifest
    # requests them; an explicitly empty/custom manifest remains supported.
    local_proxy_rules = {rule for entry in local_entries if entry['group'] == 'proxy' for rule in entry['rules']}
    for domain in ('artificialanalysis.ai', 'context7.com'):
        if 'DOMAIN-SUFFIX,' + domain in local_proxy_rules:
            for host in (domain, 'api.' + domain):
                require(route(host=host) == (proxy, 'proxy-domain'), f'Local AI route is not proxy: {host}')

    local_direct_priority = {rule for entry in local_entries if entry['group'] == 'direct-priority'
                             for rule in entry['rules']}
    bilibili_domains = ('bilibili.com', 'biliapi.com', 'biliapi.net')
    if all('DOMAIN-SUFFIX,' + domain in local_direct_priority for domain in bilibili_domains):
        # Exercise the real first-match order: AsianMedia exact API entries
        # used to win over ordinary BiliBili suffix rules in the direct bucket.
        for host in ('api.bilibili.com', 'app.bilibili.com', 'm.bilibili.com', 'www.bilibili.com',
                     'api.biliapi.com', 'app.biliapi.com', 'api.biliapi.net', 'app.biliapi.net',
                     'grpc.biliapi.net', *bilibili_domains):
            require(route(host=host, personal=False) == ('DIRECT', 'direct-priority-domain'),
                    f'Mainland BiliBili API must precede aggregate proxy rules: {host}')
        for host in ('data.bilibili.com', 'cm.ad.bilibili.com', 'dataflow.biliapi.com',
                     'thirdparty.biliapi.com', 'x-tracker.biliapi.net'):
            require(route(host=host, personal=False)[0] == 'REJECT',
                    f'BiliBili direct exception must preserve filtering: {host}')
        for host in ('bilibili.tv', 'www.bilibili.tv', 'biliintl.com', 'api.biliintl.com'):
            require(route(host=host, personal=False) == (proxy, 'proxy-domain'),
                    f'BiliBili international service must retain proxy routing: {host}')
        print('PASS BiliBili routing: mainland APIs direct; filtering and international proxy preserved.', flush=True)

    mainland_video_hosts = ('api.mgtv.com', 'mobileso.bz.mgtv.com',
                            'cache.video.iqiyi.com', 'vv.video.qq.com')
    if all('DOMAIN,' + host in local_direct_priority for host in mainland_video_hosts):
        for host in mainland_video_hosts:
            require(route(host=host, personal=False) == ('DIRECT', 'direct-priority-domain'),
                    f'Mainland video API must precede international aggregate rules: {host}')
        # These are exact-host exceptions, not site-wide or subtree overrides.
        for host in ('probe.api.mgtv.com', 'probe.vv.video.qq.com'):
            require(route(host=host, personal=False) == (proxy, 'proxy-domain'),
                    f'Exact video exception must not cover child hosts: {host}')
        for host in ('probe.mobileso.bz.mgtv.com', 'probe.cache.video.iqiyi.com'):
            require(route(host=host, personal=False) == ('DIRECT', 'direct-domain'),
                    f'Unselected video subdomain must retain ordinary routing: {host}')
        for host in ('iq.com', 'intl.iqiyi.com', 'intl-rcd.iqiyi.com', 'intl-subscription.iqiyi.com',
                     'inter.iqiyi.com', 'tw.iqiyi.com', 'wetv.vip', 'play.wetv.vip', 'wetvinfo.com',
                     'wetv.qq.com', 'iflix.com', 'cctvtxyh5c.liveplay.myqcloud.com'):
            require(route(host=host, personal=False) == (proxy, 'proxy-domain'),
                    f'Unselected international/video host must retain proxy routing: {host}')
        for host in ('as.mgtv.com', 'log.mgtv.com', 'ad.m.iqiyi.com', 'msga.cupid.iqiyi.com',
                     'l.qq.com', 'htrace.wetvinfo.com'):
            require(route(host=host, personal=False)[0] == 'REJECT',
                    f'Mainland video exception must preserve filtering: {host}')
        print('PASS mainland video routing: 4 exact hosts direct; child hosts, international domains and filtering preserved.', flush=True)

    mainland_cloud_entry = next((entry for entry in local_entries
                                 if entry['name'] == 'Alibaba mainland DNS and OSS'), None)
    if mainland_cloud_entry:
        cloud_probes = 0
        # Validate effective routing of every adopted endpoint and its bucket
        # subdomains, including entries compacted with earlier AI exceptions.
        for rule in mainland_cloud_entry['rules']:
            kind, host = rule.split(',')
            probes = (host, 'probe.' + host) if kind == 'DOMAIN-SUFFIX' else (host,)
            for target in probes:
                require(route(host=target, personal=False) == ('DIRECT', 'direct-priority-domain'),
                        f'Mainland cloud endpoint must precede NaSDDNS proxy: {target}')
                cloud_probes += 1
        for host in ('probe.alidns.aliyuncs.com', 'oss-cn-hongkong.aliyuncs.com',
                     'probe.oss-cn-hongkong.aliyuncs.com', 'cn-hongkong.oss.aliyuncs.com',
                     'oss-ap-southeast-1.aliyuncs.com', 'oss-us-west-1.aliyuncs.com',
                     'oss-accelerate.aliyuncs.com', 'oss-cn-hangzhou-internal.aliyuncs.com',
                     'oss-cn-hzfinance.aliyuncs.com', 'cn-hangzhou-finance.oss.aliyuncs.com',
                     'oss-cn-north-2-gov-1.aliyuncs.com', 'ecs.cn-hangzhou.aliyuncs.com'):
            require(route(host=host, personal=False) == (proxy, 'proxy-domain'),
                    f'Unselected cloud service/region must retain proxy routing: {host}')
        for host in ('alime-pic.oss-cn-hangzhou.aliyuncs.com', 'tmea116.oss-cn-beijing.aliyuncs.com'):
            require(route(host=host, personal=False)[0] == 'REJECT',
                    f'Mainland OSS exception must preserve bucket filtering: {host}')
        print(f'PASS mainland cloud routing: {cloud_probes} endpoint/bucket probes; other regions, services and filtering preserved.', flush=True)

    # A synthetic independent oracle catches apex/subdomain/suffix-boundary
    # mistakes in the verifier itself without relying on live source domains.
    fixture = Domains({'exact.example'}, {'suffix.example', 'cn'})
    for host, expected in {
        'exact.example': True, 'child.exact.example': False,
        'suffix.example': True, 'a.b.suffix.example': True,
        'notsuffix.example': False, 'suffix.example.invalid': False,
        'cn': True, 'example.cn': True, 'notcn': False,
    }.items():
        require(fixture.matches(host) == expected, f'Domain verifier fixture failed: {host}')
    print('PASS all independent checks; Stash runtime import/memory was not measured.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=WORKSPACE / 'upstream/ios_rule_script/rule/Clash')
    parser.add_argument('--ai-source', type=Path, default=WORKSPACE / 'upstream/ai-proxy-rules')
    parser.add_argument('--ai-policy', type=Path, default=WORKSPACE / 'config/ai-supplement.json')
    parser.add_argument('--local-supplement', type=Path, default=WORKSPACE / 'config/local-supplement.json')
    parser.add_argument('--apple-policy', type=Path, default=WORKSPACE / 'config/apple-routing.json')
    parser.add_argument('--apple-group', default='Apple')
    parser.add_argument('--microsoft-policy', type=Path, default=WORKSPACE / 'config/microsoft-routing.json')
    parser.add_argument('--microsoft-group', default='Microsoft')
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
