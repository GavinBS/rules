#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Compare two Stash publications and write a Markdown review for maintainers."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from domain_shards import DEFAULT_MAX_RULES, shard_capacity_warnings


SENSITIVE_GROUPS = {'priority-ai', 'priority-proxy', 'priority-china', 'allow', 'infra-direct', 'china-priority'}
SENSITIVE_FILES = {
    'rules/priority-ai-domain.yaml', 'rules/priority-proxy-domain.yaml', 'rules/priority-china-domain.yaml',
    'rules/allow-domain.yaml', 'rules/allow-classical.yaml', 'rules/allow-ipcidr.yaml',
    'rules/infra-direct-domain.yaml', 'rules/infra-direct-ipcidr.yaml',
    'rules/china-priority-domain.yaml', 'rules/china-priority-ipcidr.yaml',
}
POLICY_GUIDE = 'docs/policy-groups.md'
CI_NOTE = (
    'The read-only `build` job ran all unit tests, publication verification, and published-routing checks. '
    'PRs created with `GITHUB_TOKEN` do not run `validate.yml` automatically. '
    'Approve the pending run or run `validate.yml` manually via `workflow_dispatch` on '
    '`automation/update-rules` if branch protection requires it.'
)


class Directory:
    def __init__(self, root: Path):
        self.root = root
        self.paths = {
            path.relative_to(root).as_posix()
            for pattern in ('rules/*.yaml', 'UPSTREAM-LICENSE.txt', 'LICENSES/**/*', POLICY_GUIDE)
            for path in root.glob(pattern) if path.is_file()
        }

    def read(self, path: str) -> bytes:
        return (self.root / path).read_bytes()


class GitRef:
    def __init__(self, repo: Path, ref: str):
        self.repo = repo
        # Resolve once so a moving branch cannot mix revisions within a review.
        self.commit = self.git('rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()
        names = self.git('ls-tree', '-r', '--name-only', '-z', self.commit)
        self.paths = set(names.decode().split('\0')[:-1])

    def git(self, *args: str) -> bytes:
        return subprocess.check_output(['git', '-C', self.repo, *args])

    def read(self, path: str) -> bytes:
        return self.git('show', f'{self.commit}:{path}')


def payload(snapshot, path: str) -> set[str]:
    """Accept only the generator's single mapping and JSON-quoted list entries."""
    if path not in snapshot.paths:
        return set()
    found = False
    rules = set()
    for number, line in enumerate(snapshot.read(path).decode('utf-8').split('\n'), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not found and line == 'payload:':
            found = True
            continue
        if not found or not line.startswith('  - "') or not line.endswith('"'):
            raise ValueError(f'{path}:{number}: unexpected payload syntax')
        try:
            rule = json.loads(line[4:])
        except ValueError as error:
            raise ValueError(f'{path}:{number}: invalid JSON string') from error
        if not rule:
            raise ValueError(f'{path}:{number}: empty rule')
        rules.add(rule)
    if not found:
        raise ValueError(f'{path}: missing payload mapping')
    return rules


def code(value: str) -> str:
    """Keep upstream text on one line and inside its Markdown code span."""
    text = json.dumps(value, ensure_ascii=False)[1:-1].replace('`', r'\u0060')
    return f'`{text}`'


class Review:
    def __init__(self):
        self.flags = []
        self.sections = []

    def section(self, title: str, items: list[str]):
        self.sections.append((title, items))

    def render(self, max_items: int) -> str:
        lines = ['# Rule update review', '', '## Review attention', '']
        lines.extend(f'- **{flag}**' for flag in self.flags)
        if not self.flags:
            lines.append('No high-risk flags triggered.')
        # Bound unusually long entries too. Reserve room for every heading and the CI note.
        remaining = 55_000
        for index, (title, items) in enumerate(self.sections):
            lines.extend(['', title, ''])
            if not items:
                lines.append('None.')
                continue
            budget = remaining // (len(self.sections) - index)
            shown = 0
            for item in items[:max_items]:
                size = len(item.encode('utf-8')) + 3
                if size > budget:
                    break
                lines.append('- ' + item)
                budget -= size
                remaining -= size
                shown += 1
            if shown < len(items):
                lines.append(f'- … {len(items) - shown} more omitted. See the full diff.')
        return '\n'.join([*lines, '', '## CI note', '', CI_NOTE, ''])


def primary_sources(snapshot):
    # AI and local supplement records have no primary source directory.
    audit = json.loads(snapshot.read('reports/source-audit.json'))
    return {(row['repository'], row['directory']): row for row in audit if 'directory' in row}


def review_sources(review, base, new):
    old_pin, pin = (json.loads(tree.read('config/upstream.json')) for tree in (base, new))
    revisions = []
    for before, after in ((old_pin, pin), (old_pin['ai_proxy_rules'], pin['ai_proxy_rules'])):
        revisions.append(f"{code(after['repository'])} {code(before['ref'][:12])} -> {code(after['ref'][:12])}")
    review.section('## Upstream revisions', revisions)

    old, current = primary_sources(base), primary_sources(new)
    added = current.keys() - old.keys()
    removed = old.keys() - current.keys()
    changed = {key for key in old.keys() & current.keys()
               if any(old[key].get(field) != current[key].get(field)
                      for field in ('sha256', 'effective_group'))}
    sensitive = []
    for action, keys in [('Added', added), ('Removed', removed), ('Changed', changed)]:
        for key in sorted(keys):
            groups = {source[key].get('effective_group') for source in (old, current) if key in source}
            for group in sorted(groups & SENSITIVE_GROUPS):
                sensitive.append(f'{action} {code("/".join(key))} ({code(group)})')
    review.section(f'## Primary source audit — {len(added)} added, {len(removed)} removed, '
                   f'{len(changed)} changed\n\nSensitive sources', sensitive)


def review_rules(review, base, new):
    buckets = {}
    keywords = {'Added': [], 'Removed': []}
    resolving = {'Added': [], 'Removed': []}
    for path in sorted(base.paths | new.paths):
        if not (path.startswith('rules/') and path.endswith('.yaml') and path.count('/') == 1):
            continue
        before, after = payload(base, path), payload(new, path)
        added, removed = after - before, before - after
        if not added and not removed:
            continue
        if path in SENSITIVE_FILES:
            buckets[path] = (added, removed)
        if path.endswith('-classical.yaml'):
            for action, rules in [('Added', added), ('Removed', removed)]:
                for rule in sorted(rules):
                    kind, *fields = rule.split(',')
                    if kind == 'DOMAIN-KEYWORD' and fields:
                        keywords[action].append(f'{code(rule)} in {code(path)}')
                    elif kind in ('IP-CIDR', 'IP-CIDR6') and fields and not any(
                            option.strip().lower() == 'no-resolve' for option in fields[1:]):
                        resolving[action].append(f'{code(rule)} in {code(path)}')

    if buckets:
        review.flags.append(f'Security-sensitive buckets changed ({len(buckets)})')
    for path, (added, removed) in buckets.items():
        review.section(f'## Sensitive bucket {code(path)} — {len(added)} added, {len(removed)} removed',
                       [f'Added {code(rule)}' for rule in sorted(added)] +
                       [f'Removed {code(rule)}' for rule in sorted(removed)])
    if not buckets:
        review.section('## Security-sensitive bucket changes', [])
    for title, changes in [('Classical DOMAIN-KEYWORD changes', keywords), ('Resolving IP changes', resolving)]:
        if any(changes.values()):
            review.flags.append(f"{title} ({len(changes['Added'])} added, {len(changes['Removed'])} removed)")
        review.section('## ' + title, [f'{action} {item}' for action, items in changes.items() for item in items])


def licenses(snapshot):
    return {path: hashlib.sha256(snapshot.read(path)).digest() for path in sorted(snapshot.paths)
            if path == 'UPSTREAM-LICENSE.txt' or path.startswith('LICENSES/')}


def review_licenses(review, base, new):
    old, current = licenses(base), licenses(new)
    items = []
    for path in sorted(old.keys() | current.keys()):
        if old.get(path) != current.get(path):
            action = 'Added' if path not in old else 'Removed' if path not in current else 'Modified'
            items.append(f'{action} {code(path)}')
    if items:
        review.flags.append(f'License files changed ({len(items)})')
    review.section('## License changes (SHA-256)', items)


def review_providers(review, base, new):
    old, current = (json.loads(tree.read('reports/report.json')) for tree in (base, new))
    before, after = old['providers'], current['providers']
    counts = []
    for name in sorted(before.keys() | after.keys()):
        if before.get(name) != after.get(name):
            start, end = before.get(name, 0), after.get(name, 0)
            counts.append(f'{code(name)} {start} -> {end} ({end - start:+d})')
    review.section('## Provider count deltas', counts)

    previous, shards = old.get('provider_shards', {}), current.get('provider_shards', {})
    layouts = []
    for name in sorted(previous.keys() | shards.keys()):
        left, right = previous.get(name, []), shards.get(name, [])
        if left != right:
            layouts.append(f'{code(name)} {code(", ".join(left) or "none")} -> {code(", ".join(right) or "none")}')
    old_parts = {part for parts in previous.values() for part in parts}
    new_parts = {part for parts in shards.values() for part in parts}
    added, removed = new_parts - old_parts, old_parts - new_parts
    if layouts:
        review.flags.append(f'Shard layout changed ({len(added)} added, {len(removed)} removed)')
    review.section('## Shard file changes', [f'Added {code("rules/" + part + ".yaml")}' for part in sorted(added)] +
                   [f'Removed {code("rules/" + part + ".yaml")}' for part in sorted(removed)])
    review.section('### Shard layout changes', layouts)

    warnings = shard_capacity_warnings(after, shards, current.get('domain_shard_max_rules', DEFAULT_MAX_RULES))
    if warnings:
        review.flags.append(f'Domain shard capacity warnings ({len(warnings)})')
    review.section('## Capacity warnings', warnings)


def review_policy_guide(review, base, new):
    before, after = (tree.read(POLICY_GUIDE) if POLICY_GUIDE in tree.paths else None
                     for tree in (base, new))
    items = []
    if before != after:
        action = 'Added' if before is None else 'Removed' if after is None else 'Modified'
        items.append(f'{action} {code(POLICY_GUIDE)}')
    review.section('## Policy group guide', items)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--base-dir', type=Path)
    source.add_argument('--base-ref', '--base')
    parser.add_argument('--new-dir', '--head', required=True, type=Path)
    parser.add_argument('--repo', type=Path, help='Git repository for --base-ref (defaults to --new-dir)')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--max-items', type=int, default=50, help='Maximum items per section (default 50)')
    args = parser.parse_args()
    if args.max_items < 1:
        parser.error('--max-items must be at least 1')
    try:
        base = Directory(args.base_dir) if args.base_dir else GitRef(args.repo or args.new_dir, args.base_ref)
        new = Directory(args.new_dir)
        review = Review()
        review_sources(review, base, new)
        review_rules(review, base, new)
        review_licenses(review, base, new)
        review_providers(review, base, new)
        review_policy_guide(review, base, new)
        summary = review.render(args.max_items)
        if args.output:
            args.output.write_text(summary, encoding='utf-8')
        else:
            sys.stdout.write(summary)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
