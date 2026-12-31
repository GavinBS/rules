#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Load a small manually reviewed domain supplement without network access."""
from __future__ import annotations

from datetime import date
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from service_routing import CN_GROUPS, OVERSEAS_SERVICES, PRIORITY_GROUPS, normalize_mainland_rule

GROUPS = (*PRIORITY_GROUPS, 'allow', 'reject', 'china-priority', *CN_GROUPS,
          *OVERSEAS_SERVICES, 'proxy', 'china')
ENTRY_FIELDS = {'name', 'group', 'rules', 'reason', 'references', 'reviewed_on'}
OPTIONAL_ENTRY_FIELDS = {'source_comment'}
DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                    r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def _require(condition, message):
    if not condition:
        raise ValueError(f'Local supplement: {message}')


def _read_policy(path):
    """Trust the caller's parent path, but never follow a final file symlink."""
    _require(path.name, 'invalid policy path')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError(f'Local supplement: cannot safely read {path.name}') from error
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode), 'policy must be a regular file')
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return b''.join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def _object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, f'duplicate JSON key: {key}')
        result[key] = value
    return result


def _text(value, field):
    _require(type(value) is str and value and value.strip() == value
             and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value),
             f'invalid {field}')
    return value


def _domain(value):
    return bool(DOMAIN.fullmatch(value)) and not value.rsplit('.', 1)[-1].isdigit()


def _rule(value):
    _text(value, 'rule')
    parts = value.split(',')
    _require(len(parts) == 2 and parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX')
             and _domain(parts[1]), f'invalid domain rule: {value}')
    return parts[0], parts[1]


def _references(values):
    # Locally maintained entries need no external source; supplied URLs stay validated.
    _require(type(values) is list, 'references must be a list')
    seen = set()
    for value in values:
        _text(value, 'reference')
        _require(value not in seen, f'duplicate reference: {value}')
        seen.add(value)
        _require(not any(char.isspace() for char in value) and '\\' not in value,
                 f'invalid reference: {value}')
        try:
            parsed = urlsplit(value)
            valid = (parsed.scheme == 'https' and parsed.username is None
                     and parsed.password is None and parsed.hostname is not None
                     and not parsed.netloc.endswith(':')
                     and _domain(parsed.hostname) and (parsed.port is None or parsed.port > 0))
        except ValueError:
            valid = False
        _require(valid, f'reference must be an HTTPS URL without credentials: {value}')
    return list(values)


def _overlap(left, right):
    left_kind, left_domain = left
    right_kind, right_domain = right
    return (left_domain == right_domain
            or (left_kind == 'DOMAIN-SUFFIX' and right_domain.endswith('.' + left_domain))
            or (right_kind == 'DOMAIN-SUFFIX' and left_domain.endswith('.' + right_domain)))


def load_local_supplement(path: Path) -> dict:
    """Return validated rules, annotations and an audit with no absolute paths."""
    path = Path(path)
    content = _read_policy(path)
    policy = json.loads(content, object_pairs_hook=_object)
    _require(type(policy) is dict and set(policy) == {'schema_version', 'entries'},
             'invalid policy schema')
    _require(type(policy['schema_version']) is int and policy['schema_version'] == 1,
             'unsupported schema version')
    _require(type(policy['entries']) is list, 'entries must be a list')
    digest = hashlib.sha256(content).hexdigest()
    raw = {group: set() for group in GROUPS}
    sources = {group: {} for group in GROUPS}
    audit, prior_rules, names = [], {}, set()
    for entry in policy['entries']:
        _require(type(entry) is dict and ENTRY_FIELDS <= set(entry)
                 <= ENTRY_FIELDS | OPTIONAL_ENTRY_FIELDS, 'invalid entry fields')
        name = _text(entry['name'], 'name')
        _require(name.casefold() not in names, f'duplicate entry name: {name}')
        names.add(name.casefold())
        group = entry['group']
        _require(type(group) is str and group in GROUPS, f'unknown group: {group}')
        source_comment = entry.get('source_comment', True)
        _require(type(source_comment) is bool, 'source_comment must be a boolean')
        reason = _text(entry['reason'], 'reason')
        references = _references(entry['references'])
        reviewed_on = _text(entry['reviewed_on'], 'reviewed_on')
        _require(re.fullmatch(r'\d{4}-\d{2}-\d{2}', reviewed_on), 'invalid reviewed_on date')
        try:
            date.fromisoformat(reviewed_on)
        except ValueError as error:
            raise ValueError('Local supplement: invalid reviewed_on date') from error
        rules = entry['rules']
        _require(type(rules) is list and rules, f'empty or invalid rules: {name}')
        normalized = []
        for rule in rules:
            _text(rule, 'rule')
            rule = normalize_mainland_rule(rule)
            parsed = _rule(rule)
            normalized.append(rule)
            _require(rule not in prior_rules, f'duplicate rule: {rule}')
            for existing, (other_group, other_parsed) in prior_rules.items():
                _require(group == other_group or not _overlap(parsed, other_parsed),
                         f'cross-group conflict: {group}/{rule} overlaps {other_group}/{existing}')
            prior_rules[rule] = group, parsed
            raw[group].add(rule)
        rules = sorted(normalized)
        annotation_name = 'Local supplement / ' + name
        sources[group][annotation_name] = rules
        audit.append({'repository': 'local-supplement', 'source': path.name,
                      'name': name, 'group': group, 'annotation_name': annotation_name,
                      'source_comment': source_comment,
                      'rules': rules, 'reason': reason, 'references': references,
                      'reviewed_on': reviewed_on, 'sha256': digest, 'input_rule_count': len(rules)})
    return {'raw': raw, 'sources': sources, 'audit': audit,
            'summary': {'file': path.name, 'sha256': digest, 'entry_count': len(audit),
                        'rule_count': len(prior_rules),
                        'by_group': {group: len(raw[group]) for group in GROUPS}}}
