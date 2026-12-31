#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Load explicitly reviewed AI domain supplements; reject unreviewed drift.

Provider metadata and the corresponding Clash payload must agree. The policy
records every rule, including exclusions; no default decision applies to new
rules. YAML is parsed with Ruby/Psych, matching the main project's dependency.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess

REPOSITORY = 'VPSDance/ai-proxy-rules'
RETIRED_AI_PROVIDERS = (
    'muse', 'gemini', 'google-ai', 'meta-ai', 'openai', 'cue', 'claude', 'grok',
    'perplexity', 'cursor', 'copilot', 'manus', 'openrouter', 'huggingface',
    'midjourney', 'poe', 'windsurf',
)
DECISIONS = ('proxy', 'direct-priority', 'exclude')
RULE_TYPES = {
    'domain': 'DOMAIN', 'domainSuffix': 'DOMAIN-SUFFIX',
    'domainKeyword': 'DOMAIN-KEYWORD', 'domainRegex': 'DOMAIN-REGEX',
    'processName': 'PROCESS-NAME', 'ipCidr': 'IP-CIDR',
    'ipCidr6': 'IP-CIDR6', 'asn': 'IP-ASN',
}
AGGREGATES = {'all', 'global', 'cn', 'coding', 'model', 'media'} | {
    f'{scope}-{category}' for scope in ('global', 'cn')
    for category in ('coding', 'model', 'media')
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
  STDOUT.puts(JSON.generate([path, YAML.safe_load(text)]))
end
'''


def _require(condition, message):
    if not condition:
        raise ValueError(f'AI supplement: {message}')


def _directory_fd(root, relative=''):
    """Open a directory chain without following any relative symlink."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in Path(relative).parts:
            _require(part not in ('', '.', '..') and not Path(part).is_absolute(),
                     f'unsafe source path: {relative!r}')
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_regular(root, relative):
    path = Path(relative)
    _require(not path.is_absolute() and '..' not in path.parts,
             f'unsafe source path: {relative!r}')
    parent_fd = _directory_fd(root, str(path.parent))
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent_fd)
        with os.fdopen(fd, 'rb') as stream:
            _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),
                     f'not a regular source file: {relative}')
            return stream.read()
    finally:
        os.close(parent_fd)


def _inventory(root, directory):
    fd = _directory_fd(root, directory)
    try:
        names = sorted(os.listdir(fd))
        _require(all(re.fullmatch(r'[a-z0-9][a-z0-9-]*\.yaml', name) for name in names),
                 f'unexpected source file in {directory}')
        return [name[:-5] for name in names]
    finally:
        os.close(fd)


def _string(value, context):
    _require(type(value) is str and value and '\n' not in value and '\r' not in value,
             f'invalid string: {context}')
    return value


def _strings(values, context):
    _require(type(values) is list, f'invalid list: {context}')
    for value in values:
        _string(value, context)
    _require(len(set(values)) == len(values), f'duplicate values: {context}')
    return sorted(values)


def _validate_rule(rule):
    _string(rule, 'rule')
    parts = rule.split(',')
    kind = parts[0]
    _require(kind in RULE_TYPES.values(), f'unknown rule type: {rule}')
    network = kind in ('IP-CIDR', 'IP-CIDR6', 'IP-ASN')
    _require(len(parts) == (3 if network else 2) and bool(parts[1]),
             f'invalid rule: {rule}')
    if network:
        _require(parts[2] == 'no-resolve', f'network rule must preserve no-resolve: {rule}')
    if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
        _require(bool(re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                                  r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', parts[1])),
                 f'invalid domain: {rule}')
    elif kind in ('IP-CIDR', 'IP-CIDR6'):
        address = ipaddress.ip_network(parts[1], strict=True)
        _require(address.version == (4 if kind == 'IP-CIDR' else 6),
                 f'wrong IP family: {rule}')
    elif kind == 'IP-ASN':
        _require(parts[1].isdigit() and 0 < int(parts[1]) < 2**32, f'invalid ASN: {rule}')
    return rule


def _provider_metadata(provider_id, data):
    allowed = {'provider', 'name', 'description', 'scope', 'categories', 'aliases',
               'allowDangerousDomainSuffix', 'groups'}
    _require(type(data) is dict and set(data) <= allowed,
             f'unknown provider metadata fields: {provider_id}')
    _require(data.get('provider') == provider_id, f'provider identity drift: {provider_id}')
    scope = data.get('scope', 'global')
    _require(scope in ('cn', 'global'), f'unknown scope: {provider_id}: {scope}')
    description = data.get('description', '')
    _require(type(description) is str, f'invalid description: {provider_id}')
    result = {'name': _string(data.get('name'), provider_id),
              'description': description, 'scope': scope}
    for key in ('categories', 'aliases', 'allowDangerousDomainSuffix'):
        result[key] = _strings(data.get(key, []), f'{provider_id}/{key}')
    _require(set(result['categories']) <= {'coding', 'model', 'media'},
             f'unknown categories: {provider_id}')
    groups = data.get('groups')
    _require(type(groups) is list and groups, f'missing groups: {provider_id}')
    result['groups'] = {}
    for group in groups:
        _require(type(group) is dict and set(group) == {'name', 'rules'},
                 f'invalid group metadata: {provider_id}')
        name = _string(group['name'], f'{provider_id}/group')
        _require(name not in result['groups'], f'duplicate group: {provider_id}/{name}')
        mapping = group['rules']
        _require(type(mapping) is dict and set(mapping) <= set(RULE_TYPES),
                 f'unknown rule type in metadata: {provider_id}/{name}')
        rules = []
        for key, values in mapping.items():
            _require(type(values) is list, f'invalid rules: {provider_id}/{name}/{key}')
            for value in values:
                _require(type(value) is str or (key == 'asn' and type(value) is int),
                         f'invalid rule value: {provider_id}/{name}/{key}')
                rule = f'{RULE_TYPES[key]},{value}'
                if key in ('ipCidr', 'ipCidr6', 'asn'):
                    rule += ',no-resolve'
                rules.append(_validate_rule(rule))
        _require(len(set(rules)) == len(rules), f'duplicate group rules: {provider_id}/{name}')
        result['groups'][name] = sorted(rules)
    return result


def _snapshot(source):
    """Read one immutable-in-memory snapshot before making any policy decision."""
    provider_ids = _inventory(source, 'data/providers')
    _require(provider_ids, 'empty provider inventory')
    clash_ids = set(_inventory(source, 'rules/clash')) - AGGREGATES
    _require(clash_ids == set(provider_ids),
             f'Clash/provider inventory drift: added={sorted(clash_ids - set(provider_ids))}, '
             f'missing={sorted(set(provider_ids) - clash_ids)}')
    files = {}
    for provider_id in provider_ids:
        for directory in ('data/providers', 'rules/clash'):
            relative = f'{directory}/{provider_id}.yaml'
            files[relative] = _read_regular(source, relative)
    result = subprocess.run(['ruby', '-e', RUBY_READER],
                            input=json.dumps({path: body.decode('utf-8') for path, body in files.items()}),
                            text=True, capture_output=True)
    _require(result.returncode == 0, f'invalid YAML: {result.stderr.strip()}')
    parsed = dict(json.loads(line) for line in result.stdout.splitlines())
    metadata, payloads = {}, {}
    for provider_id in provider_ids:
        metadata[provider_id] = _provider_metadata(provider_id, parsed[f'data/providers/{provider_id}.yaml'])
        clash = parsed[f'rules/clash/{provider_id}.yaml']
        _require(type(clash) is dict and set(clash) == {'payload'},
                 f'invalid Clash document: {provider_id}')
        payload = _strings(clash['payload'], f'{provider_id}/payload')
        payloads[provider_id] = {_validate_rule(rule) for rule in payload}
        expanded = {rule for rules in metadata[provider_id]['groups'].values() for rule in rules}
        _require(payloads[provider_id] == expanded,
                 f'Clash/metadata rule drift: {provider_id}: '
                 f'Clash-only={sorted(payloads[provider_id] - expanded)}, '
                 f'metadata-only={sorted(expanded - payloads[provider_id])}')
    _require(len({data['name'] for data in metadata.values()}) == len(metadata),
             'duplicate provider names would merge source attribution')
    return metadata, payloads, files


def _json_object(pairs):
    value = {}
    for key, item in pairs:
        _require(key not in value, f'duplicate JSON key: {key}')
        value[key] = item
    return value


def _check_domain_conflicts(decisions):
    """An adopted suffix covers its apex and descendants in either policy."""
    for rule, decision in decisions.items():
        if decision == 'exclude':
            continue
        labels = rule.split(',', 1)[1].split('.')
        for index in range(len(labels)):
            suffix = 'DOMAIN-SUFFIX,' + '.'.join(labels[index:])
            other = decisions.get(suffix)
            _require(other in (None, 'exclude', decision),
                     f'cross-policy conflict: {other}/{suffix} covers {decision}/{rule}')


def load_ai_supplement(source: Path, policy: Path) -> dict:
    """Return reviewed raw rules, source attribution, and reproducible audit data."""
    source, policy = Path(source), Path(policy)
    policy_bytes = _read_regular(policy.parent, policy.name)
    reviewed = json.loads(policy_bytes, object_pairs_hook=_json_object)
    _require(type(reviewed) is dict and set(reviewed) == {
        'schema_version', 'repository', 'reviewed_commit', 'providers', 'rules'}, 'invalid policy schema')
    _require(type(reviewed['schema_version']) is int and reviewed['schema_version'] == 1,
             'unsupported policy schema version')
    _require(reviewed['repository'] == REPOSITORY, 'unexpected policy repository')
    _require(type(reviewed['reviewed_commit']) is str
             and re.fullmatch('[0-9a-f]{40}', reviewed['reviewed_commit']), 'invalid reviewed commit')
    _require(type(reviewed['providers']) is dict, 'invalid policy provider inventory')
    metadata, payloads, files = _snapshot(source)
    expected_ids, actual_ids = set(reviewed['providers']), set(metadata)
    _require(expected_ids == actual_ids,
             f'provider inventory drift: added={sorted(actual_ids - expected_ids)}, '
             f'removed={sorted(expected_ids - actual_ids)}; review config/ai-supplement.json')
    for provider_id, actual in metadata.items():
        expected = reviewed['providers'][provider_id]
        _require(type(expected) is dict and set(expected) == set(actual),
                 f'invalid policy provider metadata: {provider_id}')
        if expected != actual:
            changed = sorted(key for key in actual if expected[key] != actual[key])
            old_groups = expected.get('groups')
            _require(type(old_groups) is dict and all(type(rules) is list for rules in old_groups.values()),
                     f'invalid policy rule groups: {provider_id}')
            for name, rules in old_groups.items():
                _strings(rules, f'policy groups: {provider_id}/{name}')
            before = {rule for rules in old_groups.values() for rule in rules}
            after = {rule for rules in actual['groups'].values() for rule in rules}
            raise ValueError(f'AI supplement: provider metadata/rule-group drift: {provider_id}; '
                             f'changed={changed}, added={sorted(after - before)}, '
                             f'removed={sorted(before - after)}; review config/ai-supplement.json')
    ownership = defaultdict(set)
    for provider_id, rules in payloads.items():
        for rule in rules:
            ownership[rule].add(provider_id)
    _require(type(reviewed['rules']) is list, 'invalid policy decisions')
    decisions = {}
    for entry in reviewed['rules']:
        _require(type(entry) is dict and set(entry) == {'rule', 'providers', 'decision', 'reason'},
                 'invalid rule decision schema')
        rule = _validate_rule(entry['rule'])
        _require(rule not in decisions, f'duplicate decision: {rule}')
        owners = _strings(entry['providers'], f'policy providers: {rule}')
        _require(set(owners) == ownership.get(rule, set()) and owners,
                 f'rule ownership drift: {rule}: reviewed={owners}, actual={sorted(ownership.get(rule, set()))}')
        decision = entry['decision']
        _require(decision in DECISIONS, f'unknown decision: {rule}')
        _string(entry['reason'], f'decision reason: {rule}')
        is_domain = rule.split(',', 1)[0] in ('DOMAIN', 'DOMAIN-SUFFIX')
        scopes = {metadata[owner]['scope'] for owner in owners}
        _require(is_domain or decision == 'exclude', f'only domain supplements may be adopted: {rule}')
        _require(not is_domain or scopes != {'cn'} or decision in ('direct-priority', 'exclude'),
                 f'domestic domain must use direct-priority or exclude: {rule}')
        _require(decision != 'direct-priority' or scopes == {'cn'},
                 f'direct-priority requires exclusively domestic owners: {rule}')
        _require(decision != 'proxy' or scopes == {'global'},
                 f'proxy requires exclusively overseas owners: {rule}')
        decisions[rule] = decision
    _require(set(decisions) == set(ownership),
             f'rule inventory drift: added={sorted(set(ownership) - set(decisions))}, '
             f'removed={sorted(set(decisions) - set(ownership))}; review config/ai-supplement.json')
    _check_domain_conflicts(decisions)
    raw = {group: set() for group in DECISIONS if group != 'exclude'}
    sources = {group: {} for group in raw}
    audit = []
    for provider_id, rules in payloads.items():
        counts = {decision: sum(decisions[rule] == decision for rule in rules) for decision in DECISIONS}
        for group in raw:
            adopted = sorted(rule for rule in rules if decisions[rule] == group)
            if adopted:
                raw[group].update(adopted)
                sources[group]['AI / ' + metadata[provider_id]['name']] = adopted
        relative = f'rules/clash/{provider_id}.yaml'
        meta_relative = f'data/providers/{provider_id}.yaml'
        audit.append({'repository': REPOSITORY, 'provider': provider_id,
                      'name': metadata[provider_id]['name'], 'scope': metadata[provider_id]['scope'],
                      'source': relative, 'sha256': hashlib.sha256(files[relative]).hexdigest(),
                      'metadata_source': meta_relative,
                      'metadata_sha256': hashlib.sha256(files[meta_relative]).hexdigest(),
                      'rule_count': len(rules), 'adopted_count': len(rules) - counts['exclude'],
                      'skipped_count': counts['exclude'], 'decision_counts': counts})
    commit = None
    # Avoid accidentally reporting a parent repository's HEAD for a plain fixture.
    if (source / '.git').exists():
        result = subprocess.run(['git', '-C', str(source), 'rev-parse', 'HEAD'],
                                text=True, capture_output=True)
        _require(result.returncode == 0 and re.fullmatch('[0-9a-f]{40}', result.stdout.strip()),
                 'cannot read source commit')
        commit = result.stdout.strip()
    counts = Counter(decisions.values())
    summary = {'repository': REPOSITORY, 'source_commit': commit,
               'policy_reviewed_commit': reviewed['reviewed_commit'],
               'policy_sha256': hashlib.sha256(policy_bytes).hexdigest(),
               'provider_count': len(metadata), 'unique_rule_count': len(decisions),
               'decision_counts': {decision: counts[decision] for decision in DECISIONS},
               'adopted_unique_count': len(decisions) - counts['exclude'],
               'skipped_unique_count': counts['exclude']}
    return {'raw': raw, 'sources': sources, 'audit': audit, 'summary': summary}
