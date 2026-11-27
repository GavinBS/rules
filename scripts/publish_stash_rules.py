#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Build, verify, and prepare split Stash rules for a GitHub repository.

This command does not contact GitHub, upload files, or run git. It validates a
temporary build before touching published files. Use --check in CI to verify
that the committed publication still matches the pinned upstream snapshot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote

WORKSPACE = Path(__file__).resolve().parents[1]
MANIFEST = 'reports/publish-manifest.json'
REPORT = 'reports/report.json'
RULE_FILE = re.compile(
    r'rules/(?:(?:allow|reject|direct-priority|proxy|direct|apple|microsoft)-(?:domain|ipcidr|classical)'
    r'|proxy-priority-domain)\.yaml\Z'
)
FIXED_FILES = {MANIFEST, REPORT, 'reports/source-audit.json', 'reports/validation.txt',
               'stash.yaml', 'UPSTREAM-LICENSE.txt', 'LICENSES/ai-proxy-rules-MIT.txt'}
RUBY_CONFIG_READER = "require 'yaml'; require 'json'; puts JSON.generate(ARGV.map { |p| YAML.safe_load(File.read(p)) })"


def canonical_json(data):
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def raw_base_url(repository, branch):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9_.-]*', repository):
        raise ValueError('--repository must be a GitHub owner/repository pair')
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]*', branch)
            or '..' in branch or '//' in branch or branch.endswith(('/', '.', '.lock'))
            or any(p.startswith('.') or p.endswith('.lock') for p in branch.split('/'))):
        raise ValueError('--branch must be a regular Git branch/ref name')
    return f'https://raw.githubusercontent.com/{repository}/{quote(branch, safe="")}/rules'


def managed_path(output, relative):
    """Constrain writes/deletions to this command's known publication files."""
    if relative not in FIXED_FILES and RULE_FILE.fullmatch(relative) is None:
        raise ValueError(f'Not a managed publication path: {relative!r}')
    parts = PurePosixPath(relative).parts
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError(f'Invalid publication path: {relative!r}')
    current = output
    for index, part in enumerate(parts):
        current /= part
        if current.is_symlink():
            raise ValueError(f'Refusing a symlink in a managed publication path: {current}')
        if index < len(parts) - 1 and current.exists() and not current.is_dir():
            raise ValueError(f'Expected a directory in publication path: {current}')
    if current.exists() and not current.is_file():
        raise ValueError(f'Expected a file at publication path: {current}')
    return current


def prior_managed_files(output):
    path = managed_path(output, MANIFEST)
    if not path.exists():
        return set()
    manifest = json.loads(path.read_text())
    if manifest.get('schema_version') != 1 or not isinstance(manifest.get('files'), dict):
        raise ValueError('Unrecognized publication manifest; inspect it before rebuilding')
    paths = set(manifest['files']) | {MANIFEST}
    for relative in paths:
        managed_path(output, relative)
    return paths


def verify_remote_config(stage, base_url):
    result = subprocess.run(
        ['ruby', '-e', RUBY_CONFIG_READER, str(stage / 'stash-routing.yaml'),
         str(stage / 'stash-routing.remote.yaml')],
        check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    local, remote = json.loads(result.stdout)
    local_routing = {key: value for key, value in local.items() if key != 'rule-providers'}
    remote_routing = {key: value for key, value in remote.items() if key != 'rule-providers'}
    if remote_routing != local_routing:
        raise ValueError('Remote config changed the verified local routing behavior')
    if remote['rule-providers'].keys() != local['rule-providers'].keys():
        raise ValueError('Remote/local provider sets differ')
    for name, provider in remote['rule-providers'].items():
        expected = {key: value for key, value in local['rule-providers'][name].items() if key != 'path'}
        expected.update(url=f'{base_url}/{name}.yaml', interval=86400)
        if provider != expected:
            raise ValueError(f'Invalid remote provider definition: {name}')


def assemble_publication(stage, output, repository, branch, validation):
    """Collect only split artifacts; retain timestamps when nothing changed."""
    base_url = raw_base_url(repository, branch)
    report = json.loads((stage / 'report.json').read_text())
    providers = report['providers']
    expected_rules = {f'{name}.yaml' for name in providers}
    actual_rules = {p.name for p in (stage / 'rules').glob('*.yaml')}
    if actual_rules != expected_rules:
        raise ValueError('Staged rule files do not match the validated report')
    files = {}
    for filename in sorted(expected_rules):
        relative = 'rules/' + filename
        managed_path(output, relative)
        # Publication puts the audit under reports/ instead of beside rules/.
        content = (stage / relative).read_bytes().replace(
            b'../source-audit.json', b'../reports/source-audit.json')
        files[relative] = content
    files['stash.yaml'] = (stage / 'stash-routing.remote.yaml').read_bytes()
    files['reports/source-audit.json'] = canonical_json(json.loads((stage / 'source-audit.json').read_text()))
    files['reports/validation.txt'] = validation.encode('utf-8')
    files['UPSTREAM-LICENSE.txt'] = (stage / 'UPSTREAM-LICENSE.txt').read_bytes()
    if report.get('ai_supplement'):
        files['LICENSES/ai-proxy-rules-MIT.txt'] = (stage / 'LICENSES/ai-proxy-rules-MIT.txt').read_bytes()
    report['publication'] = {'repository': repository, 'branch': branch, 'rules_base_url': base_url}

    existing_path = managed_path(output, REPORT)
    if existing_path.is_file():
        existing = json.loads(existing_path.read_text())
        old_semantics = {k: v for k, v in existing.items() if k != 'generated_at'}
        new_semantics = {k: v for k, v in report.items() if k != 'generated_at'}
        other_files_equal = all(managed_path(output, rel).is_file()
                                and managed_path(output, rel).read_bytes() == data
                                for rel, data in files.items())
        if old_semantics == new_semantics and other_files_equal and isinstance(existing.get('generated_at'), str):
            report['generated_at'] = existing['generated_at']
    files[REPORT] = canonical_json(report)
    manifest = {
        'schema_version': 1,
        'repository': repository,
        'branch': branch,
        'source_commit': report['source_commit'],
        'files': {relative: hashlib.sha256(data).hexdigest() for relative, data in sorted(files.items())},
    }
    if report.get('source_commits'):
        manifest['source_commits'] = report['source_commits']
    files[MANIFEST] = canonical_json(manifest)
    return files, report


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.publish-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def apply_publication(output, files, check=False):
    previous = prior_managed_files(output)
    # Validate every target and stale path before writing even the first file.
    paths = {relative: managed_path(output, relative) for relative in set(files) | previous}
    changed = sorted(relative for relative, data in files.items()
                     if not paths[relative].is_file() or paths[relative].read_bytes() != data)
    removed = sorted(relative for relative in previous - set(files) if paths[relative].exists())
    if not check:
        # The manifest is the last write. A subsequent git commit snapshots the
        # complete publication; no remote branch is touched by this script.
        for relative in [r for r in changed if r != MANIFEST]:
            atomic_write(paths[relative], files[relative])
        for relative in removed:
            paths[relative].unlink()
        if MANIFEST in changed:
            atomic_write(paths[MANIFEST], files[MANIFEST])
    return {'changed': changed, 'removed': removed, 'check': check}


def publish(args):
    base_url = raw_base_url(args.repository, args.branch)
    source = args.source.resolve()
    output = args.output.resolve()
    classification = args.classification.resolve()
    # TemporaryDirectory is new on every run: disappeared provider buckets can
    # never survive accidentally from an earlier generated build.
    with tempfile.TemporaryDirectory(prefix='stash-publication-') as temporary:
        stage = Path(temporary) / 'build'
        common = ['--source', str(source), '--classification', str(classification), '--output', str(stage)]
        # Preserve final policy path components so readers can reject symlinks.
        common.extend(['--ai-source', str(args.ai_source.resolve()), '--ai-policy', str(args.ai_policy.absolute())])
        common.extend(['--local-supplement', str(args.local_supplement.absolute())])
        common.extend(['--apple-policy', str(args.apple_policy.absolute()), '--apple-group', args.apple_group])
        common.extend(['--microsoft-policy', str(args.microsoft_policy.absolute()), '--microsoft-group', args.microsoft_group])
        subprocess.run(
            [sys.executable, '-B', str(WORKSPACE / 'scripts/build_stash_rules.py'), *common,
             '--proxy-group', args.proxy_group, '--base-url', base_url],
            check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        checked = subprocess.run(
            [sys.executable, '-B', str(WORKSPACE / 'tests/test_stash_rules.py'), *common],
            check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        verify_remote_config(stage, base_url)
        validation = checked.stdout + 'PASS remote provider URLs and refresh intervals; no explicit cache paths; routing matches the verified local config.\n'
        files, report = assemble_publication(stage, output, args.repository, args.branch, validation)
        result = apply_publication(output, files, check=args.check)
    result.update(repository=args.repository, branch=args.branch, provider_count=report['provider_count'],
                  published_files=len(files), output=str(output))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=WORKSPACE / 'upstream/ios_rule_script/rule/Clash')
    parser.add_argument('--ai-source', type=Path, default=WORKSPACE / 'upstream/ai-proxy-rules')
    parser.add_argument('--ai-policy', type=Path, default=WORKSPACE / 'config/ai-supplement.json')
    parser.add_argument('--local-supplement', type=Path, default=WORKSPACE / 'config/local-supplement.json')
    parser.add_argument('--apple-policy', type=Path, default=WORKSPACE / 'config/apple-routing.json')
    parser.add_argument('--microsoft-policy', type=Path, default=WORKSPACE / 'config/microsoft-routing.json')
    parser.add_argument('--classification', type=Path, default=WORKSPACE / 'config/source-classification.json')
    parser.add_argument('--output', type=Path, default=WORKSPACE)
    parser.add_argument('--repository', default='GavinBS/rules')
    parser.add_argument('--branch', default='main')
    parser.add_argument('--proxy-group', default='PROXY')
    parser.add_argument('--apple-group', default='Apple')
    parser.add_argument('--microsoft-group', default='Microsoft')
    parser.add_argument('--check', action='store_true', help='Verify published files without writing or deleting anything')
    args = parser.parse_args()
    try:
        result = publish(args)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        print(f'Publication failed: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            if error.stdout:
                print(error.stdout, file=sys.stderr)
            if error.stderr:
                print(error.stderr, file=sys.stderr)
        raise SystemExit(1)
    if args.check and (result['changed'] or result['removed']):
        print('Published files differ. Regenerate them with this command without --check.', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
