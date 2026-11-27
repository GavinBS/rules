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


def _require(condition, message):
    if not condition:
        raise ValueError(f'Service routing: {message}')


def _object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, f'duplicate JSON key: {key}')
        result[key] = value
    return result


def _valid_shared_rule(rule, service):
    if re.fullmatch(r'DOMAIN(?:-SUFFIX)?,[a-z0-9-]+(?:\.[a-z0-9-]+)+', rule):
        return True
    if service != 'microsoft':
        return False
    parts = rule.split(',')
    if len(parts) == 2 and parts[0] == 'DOMAIN-KEYWORD':
        return bool(re.fullmatch(r'[A-Za-z0-9._-]+', parts[1]))
    if len(parts) != 3 or parts[2] != 'no-resolve':
        return False
    if parts[0] == 'IP-ASN':
        return bool(re.fullmatch(r'[1-9][0-9]*', parts[1])) and int(parts[1]) <= 4294967295
    if parts[0] in ('IP-CIDR', 'IP-CIDR6'):
        try:
            network = ipaddress.ip_network(parts[1], strict=True)
        except ValueError:
            return False
        return network.version == (4 if parts[0] == 'IP-CIDR' else 6)
    return False


def _policy(path, service):
    if path is None:
        return set(), None, None
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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
    policy = json.loads(content, object_pairs_hook=_object)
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
                     and not any(ord(char) < 32 for char in value), f'invalid {field}')
        _require(_valid_shared_rule(entry['rule'], service),
                 f'invalid shared {service} rule: {entry["rule"]}')
        _require(entry['rule'] not in shared, f'duplicate shared rule: {entry["rule"]}')
        shared.add(entry['rule'])
    return shared, path.name, hashlib.sha256(content).hexdigest()


def _union(sources):
    return {rule for payload in sources.values() for rule in payload}


def _checked_domain(value):
    _require(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)*', value),
             f'invalid domain syntax before service extraction: {value}')
    return value


def _checked_network(kind, value):
    network = ipaddress.ip_network(value, strict=True)
    _require(network.version == (4 if kind == 'IP-CIDR' else 6),
             f'IP family mismatch before service extraction: {kind},{value}')
    return network


def _coverage(service_rules):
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
    _require(service in ('apple', 'microsoft'), f'unknown service: {service}')
    for group in set(raw) | set(sources):
        _require(set(raw.get(group, ())) == _union(sources.get(group, {})),
                 f'raw/source mismatch: {group}')
    working = {group: {name: list(payload) for name, payload in sources.get(group, {}).items()}
               for group in (service, 'proxy', 'direct')}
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
    covered = _coverage(_union(working[service]))
    _require(not any(covered(rule) for rule in shared),
             f'shared rules remain covered by a broader {service} rule; review the exclusion policy')
    removed = {}
    for group in ('proxy', 'direct'):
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
