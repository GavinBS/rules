#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Separate service rules while preserving shared infrastructure and DNS semantics."""
from __future__ import annotations

from bisect import bisect_right
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from rule_syntax import valid_asn, valid_domain


def _require(condition, message):
    if not condition:
        raise ValueError(f'Service routing: {message}')


def _object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, f'duplicate JSON key: {key}')
        result[key] = value
    return result


OVERSEAS_SERVICES = ('video', 'ai', 'google', 'apple', 'microsoft', 'meta', 'x')
PRIORITY_GROUPS = ('priority-ai', 'priority-proxy', 'priority-china')
OVERSEAS_GROUPS = ('priority-ai', 'priority-proxy', *OVERSEAS_SERVICES, 'proxy')
CN_GROUPS = ('apple-cn', 'microsoft-cn', 'google-cn', 'game-cn', 'foreign-cn')
MAINLAND_SUFFIXES = frozenset({'cn', 'xn--fiqs8s', 'xn--fiqz9s'})


def normalize_mainland_rule(rule):
    kind, _, value = rule.partition(',')
    if kind in ('DOMAIN', 'DOMAIN-SUFFIX') and value.rsplit('.', 1)[-1] in ('中国', '中國'):
        return kind + ',' + value.encode('idna').decode('ascii')
    return rule


def domain_host(rule):
    kind, _, value = rule.partition(',')
    return value if kind in ('DOMAIN', 'DOMAIN-SUFFIX') else None


def is_mainland_host(host):
    return host.rsplit('.', 1)[-1] in MAINLAND_SUFFIXES


def _valid_shared_rule(rule, service):
    parts = rule.split(',')
    if len(parts) == 2 and parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
        return '.' in parts[1] and valid_domain(parts[1])
    if len(parts) == 2 and parts[0] == 'DOMAIN-KEYWORD' and service in ('google', 'microsoft'):
        return bool(re.fullmatch(r'[A-Za-z0-9._-]+', parts[1]))
    if service != 'microsoft' or len(parts) != 3 or parts[2] != 'no-resolve':
        return False
    if parts[0] == 'IP-ASN':
        return valid_asn(parts[1])
    if parts[0] in ('IP-CIDR', 'IP-CIDR6'):
        try:
            network = ipaddress.ip_network(parts[1], strict=True)
        except ValueError:
            return False
        return network.version == (4 if parts[0] == 'IP-CIDR' else 6)
    return False


def read_policy_json(path):
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError(f'Cannot safely read policy: {path.name}') from error
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode), 'policy must be a regular file')
        chunks = []
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            chunks.append(part)
        content = b''.join(chunks)
    finally:
        os.close(fd)
    return json.loads(content, object_pairs_hook=_object), hashlib.sha256(content).hexdigest()


def _policy(path, service):
    if path is None:
        return set(), None, None
    policy, digest = read_policy_json(path)
    _require(type(policy) is dict and set(policy) == {'schema_version', 'shared_rules'},
             'invalid policy fields')
    _require(type(policy['schema_version']) is int and policy['schema_version'] == 1,
             'unsupported policy version')
    _require(type(policy['shared_rules']) is list, 'shared_rules must be a list')
    shared = set()
    for entry in policy['shared_rules']:
        _require(type(entry) is dict and set(entry) == {'rule', 'reason'},
                 'invalid shared rule fields')
        for field in ('rule', 'reason'):
            value = entry[field]
            _require(type(value) is str and value.strip() and value.strip() == value
                     and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value), f'invalid {field}')
        _require(_valid_shared_rule(entry['rule'], service),
                 f'invalid shared {service} rule: {entry["rule"]}')
        _require(entry['rule'] not in shared, f'duplicate shared rule: {entry["rule"]}')
        shared.add(entry['rule'])
    return shared, Path(path).name, digest


def _union(sources):
    return {rule for payload in sources.values() for rule in payload}


def _checked_domain(value):
    _require(valid_domain(value),
             f'invalid domain syntax before service extraction: {value}')
    return value


def _checked_network(kind, value):
    network = ipaddress.ip_network(value, strict=True)
    _require(network.version == (4 if kind == 'IP-CIDR' else 6),
             f'IP family mismatch before service extraction: {kind},{value}')
    return network


def rule_coverage(service_rules):
    exact, suffixes = set(), set()
    networks = {4: [], 6: []}
    for rule in service_rules:
        parts = rule.split(',')
        if len(parts) == 2 and parts[0] == 'DOMAIN':
            exact.add(_checked_domain(parts[1]))
        elif len(parts) == 2 and parts[0] == 'DOMAIN-SUFFIX':
            suffixes.add(_checked_domain(parts[1]))
        elif len(parts) == 3 and parts[0] in ('IP-CIDR', 'IP-CIDR6') and parts[2] == 'no-resolve':
            network = _checked_network(parts[0], parts[1])
            networks[network.version].append(network)
    intervals = {family: [(int(net.network_address), int(net.broadcast_address))
                          for net in ipaddress.collapse_addresses(values)]
                 for family, values in networks.items()}
    starts = {family: [start for start, _ in values] for family, values in intervals.items()}

    def covered(rule):
        if rule in service_rules:
            return True
        parts = rule.split(',')
        if len(parts) == 2 and parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
            kind, value = parts
            host = _checked_domain(value)
            if kind == 'DOMAIN' and host in exact:
                return True
            labels = host.split('.')
            return any('.'.join(labels[index:]) in suffixes for index in range(len(labels)))
        if len(parts) == 3 and parts[0] in ('IP-CIDR', 'IP-CIDR6') and parts[2] == 'no-resolve':
            network = _checked_network(parts[0], parts[1])
            start, end = int(network.network_address), int(network.broadcast_address)
            index = bisect_right(starts[network.version], start) - 1
            return index >= 0 and end <= intervals[network.version][index][1]
        # A resolving CIDR is not equivalent to a no-resolve service range.
        # Keywords/processes/ASNs require the identical rule, checked above.
        return False

    return covered


def apply_service_routing(raw, sources, service, policy_path=None):
    """Mutate one service plus normal buckets; preserve other services/exceptions.

    Removal counts are unique raw rule strings per normal bucket, after shared
    rules have returned to proxy. Source occurrences do not inflate those counts.
    All policy and coverage preparation finishes before the caller's data changes.
    """
    _require(service in ('apple', 'microsoft', 'google'), f'unknown service: {service}')
    for group in set(raw) | set(sources):
        _require(set(raw.get(group, ())) == _union(sources.get(group, {})),
                 f'raw/source mismatch: {group}')
    normal_groups = ('proxy', 'china')
    working = {group: {name: list(payload) for name, payload in sources.get(group, {}).items()}
               for group in (service, *normal_groups)}
    shared, policy_file, policy_sha256 = _policy(policy_path, service)
    original = _union(working[service])
    _require(shared <= original,
             f'stale shared rules absent from {service} sources: {sorted(shared - original)}')
    for name, payload in list(working[service].items()):
        remaining = [rule for rule in payload if rule not in shared]
        transferred = [rule for rule in payload if rule in shared]
        if transferred:
            existing = working['proxy'].setdefault(name, [])
            existing.extend(rule for rule in transferred if rule not in existing)
        if remaining:
            working[service][name] = remaining
        else:
            del working[service][name]
    covered = rule_coverage(_union(working[service]))
    _require(not any(covered(rule) for rule in shared),
             f'shared rules remain covered by a broader {service} rule; review the exclusion policy')
    removed = {}
    for group in normal_groups:
        before = _union(working[group])
        for name, payload in list(working[group].items()):
            remaining = [rule for rule in payload if not covered(rule)]
            if remaining:
                working[group][name] = remaining
            else:
                del working[group][name]
        removed[group] = len(before - _union(working[group]))
    for group in working:
        sources[group] = working[group]
        raw[group] = _union(working[group])
    return {'shared_rules': sorted(shared), 'removed_from_normal': removed,
            'policy_file': policy_file, 'policy_sha256': policy_sha256}


def apply_apple_routing(raw, sources, policy_path=None):
    return apply_service_routing(raw, sources, 'apple', policy_path)


def apply_microsoft_routing(raw, sources, policy_path=None):
    return apply_service_routing(raw, sources, 'microsoft', policy_path)


def apply_google_routing(raw, sources, policy_path=None):
    return apply_service_routing(raw, sources, 'google', policy_path)


def _read_cn_policy(path):
    if path is None:
        return {}, {}, {'policy_file': None, 'policy_sha256': None}
    policy, digest = read_policy_json(path)
    _require(type(policy) is dict and set(policy) == {'schema_version', 'mainland_domains', 'regional_rules'},
             'invalid foreign CN policy fields')
    _require(type(policy['schema_version']) is int and policy['schema_version'] == 1,
             'unsupported foreign CN policy version')
    decisions = {}
    for section, value_key, groups in (
        ('mainland_domains', 'domains', ('china', *CN_GROUPS)),
        ('regional_rules', 'rules', CN_GROUPS),
    ):
        entries = policy[section]
        _require(type(entries) is list, f'{section} must be a list')
        reviewed = {}
        for entry in entries:
            _require(type(entry) is dict and set(entry) == {'group', 'reason', value_key},
                     f'invalid {section} entry fields')
            group, reason, values = entry['group'], entry['reason'], entry[value_key]
            _require(group in groups, f'invalid {section} group: {group}')
            _require(type(reason) is str and reason.strip() and reason.strip() == reason
                     and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in reason), 'invalid CN review reason')
            _require(type(values) is list and values, f'{value_key} must be a nonempty list')
            for value in values:
                _require(type(value) is str, f'invalid {value_key} entry: {value!r}')
                host = value if section == 'mainland_domains' else domain_host(value)
                _require(host and '.' in host and valid_domain(host)
                         and is_mainland_host(host) == (section == 'mainland_domains'),
                         f'invalid {section} value: {value}')
                _require(value not in reviewed, f'duplicate CN review: {value}')
                reviewed[value] = group
        decisions[section] = reviewed
    return decisions['mainland_domains'], decisions['regional_rules'], {
        'policy_file': Path(path).name, 'policy_sha256': digest,
    }


def partition_cn_domains(sources, path):
    """Review every overseas mainland host before a service can absorb it."""
    decisions, regional, audit = _read_cn_policy(path)
    observed = set()
    unreviewed = {}
    for group in OVERSEAS_GROUPS:
        for source, payload in sources[group].items():
            for rule in payload:
                host = domain_host(rule)
                if host and is_mainland_host(host):
                    observed.add(host)
                    if host not in decisions:
                        unreviewed.setdefault(host, set()).add(source)
    _require(not unreviewed, 'unreviewed mainland domains: ' + '; '.join(
        f'{host} ({", ".join(sorted(names))})' for host, names in sorted(unreviewed.items())))
    _require(not decisions.keys() - observed,
             f'stale mainland reviews: {sorted(decisions.keys() - observed)}')
    all_rules = set().union(*(_union(group) for group in sources.values()))
    _require(not regional.keys() - all_rules, f'stale regional reviews: {sorted(regional.keys() - all_rules)}')

    # Build explicit scopes from reviewed domains and trusted regional modules.
    regional_scopes = {group: set() for group in CN_GROUPS}
    for group in (*OVERSEAS_GROUPS, *CN_GROUPS, 'china'):
        for payload in sources[group].values():
            for rule in payload:
                destination = regional.get(rule, decisions.get(domain_host(rule), group))
                if destination in CN_GROUPS:
                    regional_scopes[destination].add(rule)
    # Xbox download files and Microsoft Update hosts both originate in GameDownloadCN.
    # Explicit local Microsoft scopes own those exact update hosts.
    explicit = {group: _union({name: rules for name, rules in sources[group].items()
                              if name.startswith('Local supplement / ')})
                for group in CN_GROUPS}
    for group, rules in regional_scopes.items():
        for other, overrides in explicit.items():
            if group != other:
                rules.difference_update(overrides)
    covers = {group: rule_coverage(rules) for group, rules in regional_scopes.items() if rules}
    for group, rules in regional_scopes.items():
        for rule in rules:
            _require(not any(other != group and covered(rule) for other, covered in covers.items()),
                     f'conflicting regional CN scopes: {group}/{rule}')
    domestic = {rule for group in sources.values() for rules in group.values() for rule in rules
                if decisions.get(domain_host(rule)) == 'china'}
    _require(not any(covered(rule) for covered in covers.values() for rule in domestic),
             'foreign CN scope covers a reviewed domestic rule')
    priority = rule_coverage(_union(sources['china-priority']))
    _require(not any(priority(rule) for rules in regional_scopes.values() for rule in rules),
             'China priority covers a reviewed foreign CN scope')

    for group in (*OVERSEAS_GROUPS, *CN_GROUPS, 'china'):
        for source, payload in list(sources[group].items()):
            kept = []
            for rule in payload:
                host = domain_host(rule)
                destination = group
                if host:
                    destination = next((target for target, covered in covers.items() if covered(rule)),
                                       decisions.get(host, group))
                if destination != group:
                    target = sources[destination].setdefault(source, [])
                    if rule not in target:
                        target.append(rule)
                else:
                    kept.append(rule)
            if kept:
                sources[group][source] = kept
            else:
                del sources[group][source]
    audit.update(mainland_domains=dict(sorted(decisions.items())), regional_rules=dict(sorted(regional.items())))
    return audit
