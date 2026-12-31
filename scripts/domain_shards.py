#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Split generated domain YAML by rule count without changing rule order."""
from __future__ import annotations

import json
import re

DEFAULT_MAX_RULES = 35_000
PUBLICATION_DOMAIN_SETS = ('china-domain', 'reject-domain')
SHARD_WARNING_PERCENT = 85
_NAME = re.compile(r'[a-z][a-z0-9-]*-domain\Z')
_SECTION_COUNT = re.compile(rb'  # ([1-9][0-9]*) rules\n\Z')


def _require(condition, message):
    if not condition:
        raise ValueError('Domain shards: ' + message)


def shard_capacity_warnings(providers: dict[str, int], shards: dict[str, list[str]],
                            max_rules: int = DEFAULT_MAX_RULES) -> list[str]:
    """Check unnumbered domain files and the last part of each split provider."""
    _require(type(max_rules) is int and max_rules > 0, 'rule limit must be a positive integer')
    candidates = {name for name in providers if _NAME.fullmatch(name)}
    # Earlier parts are full by design. Use publication order even above part 999.
    candidates.update(parts[-1] for parts in shards.values())
    warnings = []
    for name in sorted(candidates):
        count = providers[name]
        if count * 100 < max_rules * SHARD_WARNING_PERCENT:
            continue
        remaining = max_rules - count
        status = f'{remaining} remaining' if remaining >= 0 else f'{-remaining} over limit'
        warnings.append(f'WARNING domain shard capacity: {name} has {count}/{max_rules} rules ({status}). '
                        'Review sharding and client upgrades in docs/upgrading.md.')
    return warnings


def _read_generated(name, content):
    """Read the generator's deliberately narrow, JSON-quoted YAML format."""
    try:
        content.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('Domain shards: input must be UTF-8') from error
    _require(content.endswith(b'\n') and b'\r' not in content and b'\0' not in content,
             'input must use newline-terminated LF lines without NUL')
    lines = content.splitlines(keepends=True)
    expected_header = re.compile(rb'# ' + re.escape(name.encode('ascii')) + rb' \| ([1-9][0-9]*) rules\n\Z')
    match = expected_header.fullmatch(lines[0])
    _require(match is not None, 'missing or mismatched generated file header')
    declared_count = int(match[1])
    try:
        payload_start = lines.index(b'payload:\n')
    except ValueError as error:
        raise ValueError('Domain shards: missing payload mapping') from error
    _require(all(line.startswith(b'# ') for line in lines[1:payload_start]),
             'unexpected generated header content')
    suffix = b''.join(lines[1:payload_start + 1])
    sections, comments, values = [], [], []

    def finish_section():
        if not comments and not values:
            return
        _require(len(comments) >= 2 and values, 'source section requires a title, count and payload')
        count = _SECTION_COUNT.fullmatch(comments[-1])
        _require(count is not None and int(count[1]) == len(values), 'source section count differs from payload')
        sections.append((b''.join(comments[:-1]), values[:]))

    for line in lines[payload_start + 1:]:
        if line == b'\n':
            if comments or values:
                finish_section()
                comments, values = [], []
        elif line.startswith(b'  # '):
            if values:
                finish_section()
                comments, values = [], []
            comments.append(line)
        elif line.startswith(b'  - '):
            _require(comments, 'payload entry has no source section')
            try:
                value = json.loads(line[4:])
            except (ValueError, UnicodeDecodeError) as error:
                raise ValueError('Domain shards: payload entries must be JSON-quoted strings') from error
            _require(type(value) is str and value and not any(char.isspace() for char in value),
                     'payload entries must be nonempty domain strings')
            values.append(line)
        else:
            raise ValueError('Domain shards: unexpected generated payload content')
    finish_section()
    _require(sum(len(values) for _, values in sections) == declared_count,
             'generated file count differs from payload')
    return suffix, sections


def split_domain_file(name: str, content: bytes, max_rules: int = DEFAULT_MAX_RULES) -> list[tuple[str, bytes]]:
    """Return unchanged small files, or numbered parts within the rule limit.

    Read the generator's format, preserving payload lines and source comments.
    A section spanning multiple files repeats its comments with a local count.
    """
    _require(type(name) is str and _NAME.fullmatch(name) is not None, 'invalid logical provider name')
    _require(type(content) is bytes, 'content must be bytes')
    _require(type(max_rules) is int and max_rules > 0, 'rule limit must be a positive integer')
    suffix, sections = _read_generated(name, content)
    if sum(len(lines) for _, lines in sections) <= max_rules:
        return [(name, content)]
    result, pieces = [], []
    part = 1
    count = 0

    def header(index, entries):
        return f'# {name}-{index:03d} | {entries} rules\n'.encode('ascii') + suffix

    def finish_part():
        body = b'\n'.join(comments + f'  # {len(lines)} rules\n'.encode('ascii') + b''.join(lines)
                          for comments, lines in pieces)
        rendered = header(part, count) + body
        _require(0 < count <= max_rules, 'invalid rendered part count')
        result.append((f'{name}-{part:03d}', rendered))

    for comments, lines in sections:
        offset = 0
        while offset < len(lines):
            take = min(max_rules - count, len(lines) - offset)
            pieces.append((comments, lines[offset:offset + take]))
            offset += take
            count += take
            if count == max_rules:
                finish_part()
                part += 1
                pieces, count = [], 0
    if count:
        finish_part()
    return result


def split_annotation_sections(sections: list[dict], counts: list[int]) -> list[list[dict]]:
    """Partition ordered report sections by part sizes without mutating input."""
    _require(type(sections) is list and type(counts) is list, 'sections and counts must be lists')
    _require(all(type(count) is int and count > 0 for count in counts), 'part counts must be positive integers')
    for section in sections:
        _require(type(section) is dict and type(section.get('entries')) is int and section['entries'] > 0,
                 'section entries must be positive integers')
        _require(type(section.get('sources')) is list and section['sources']
                 and all(type(source) is str and source for source in section['sources']), 'invalid section sources')
        _require(type(section.get('merged')) is bool, 'invalid merged annotation flag')
    _require(sum(section['entries'] for section in sections) == sum(counts),
             'annotation and part counts differ')
    output, index, consumed = [], 0, 0
    for count in counts:
        part_sections = []
        while count:
            source = sections[index]
            take = min(count, source['entries'] - consumed)
            part_sections.append(dict(source, sources=list(source['sources']), entries=take))
            count -= take
            consumed += take
            if consumed == source['entries']:
                index += 1
                consumed = 0
        output.append(part_sections)
    return output
