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

from build_stash_rules import (
    LEGACY_RULE_OUTPUTS, POLICY_DEFAULTS, POLICY_GUIDE, RULE_ORDER, add_policy_arguments, render_policy_guide,
)
from service_routing import read_policy_json
from domain_shards import (
    DEFAULT_MAX_RULES, PUBLICATION_DOMAIN_SETS, shard_capacity_warnings,
    split_annotation_sections, split_domain_file,
)

WORKSPACE = Path(__file__).resolve().parents[1]
MANIFEST = 'reports/publish-manifest.json'
REPORT = 'reports/report.json'
SHARD_NUMBER = r'(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,})'
CURRENT_RULES = {f'rules/{group}-{behavior}.yaml' for group, behavior in RULE_ORDER}
CURRENT_RULE_PATTERN = '|'.join(map(re.escape, sorted(CURRENT_RULES))) + (
    rf'|rules/(?:china|reject)-domain-{SHARD_NUMBER}\.yaml'
)
CURRENT_RULE_FILE = re.compile(rf'(?:{CURRENT_RULE_PATTERN})\Z')
RULE_FILE = re.compile(
    rf'(?:{CURRENT_RULE_PATTERN}|' + '|'.join(map(re.escape, sorted(LEGACY_RULE_OUTPUTS)))
    + rf'|rules/direct-domain-{SHARD_NUMBER}\.yaml)\Z'
)
FIXED_FILES = {MANIFEST, REPORT, 'reports/source-audit.json', 'reports/validation.txt',
               'stash.yaml', 'README.md', POLICY_GUIDE, 'UPSTREAM-LICENSE.txt', 'LICENSES/ai-proxy-rules-MIT.txt'}
RUBY_CONFIG_READER = "require 'yaml'; require 'json'; puts JSON.generate(ARGV.map { |p| YAML.safe_load(File.read(p)) })"
RUBY_SHARD_READER = r'''
require 'yaml'
require 'json'
require 'digest'
input = JSON.parse(STDIN.read)
def read_yaml(text)
  document = Psych.parse(text)
  stack = [document]
  until stack.empty?
    node = stack.pop
    if node.is_a?(Psych::Nodes::Mapping)
      keys = node.children.each_slice(2).map { |key, value| key.value }
      raise 'Duplicate YAML key' unless keys.uniq.length == keys.length
    end
    stack.concat(node.children) if node.respond_to?(:children) && node.children
  end
  YAML.safe_load(text)
end
def add_payload(text, digest)
  data = read_yaml(text)
  raise 'Invalid shard payload' unless data.is_a?(Hash) && data.keys == ['payload'] && data['payload'].is_a?(Array)
  data['payload'].each do |value|
    raise 'Invalid shard item' unless value.is_a?(String)
    digest.update(JSON.generate(value) + "\n")
  end
  data['payload'].length
end
counts = {}
input['originals'].each do |name, text|
  expected = Digest::SHA256.new
  total = add_payload(text, expected)
  actual = Digest::SHA256.new
  emitted = 0
  input['shards'][name].each do |part|
    count = add_payload(input['files'][part], actual)
    raise 'Empty shard' unless count > 0
    counts[part] = count
    emitted += count
  end
  raise 'Shard payload order or coverage changed' unless emitted == total && actual.hexdigest == expected.hexdigest
end
puts JSON.generate({counts: counts, before: read_yaml(input['before']), after: read_yaml(input['after'])})
'''


def expand_shard_config(content, shards, base_url):
    """Expand generated provider blocks and rule references without losing comments."""
    text = content.decode('utf-8')
    for name, parts in shards.items():
        pattern = re.compile(r'^  ' + re.escape(name) + r':\n(?:    [^\n]*\n|\n)*', re.MULTILINE)
        matches = list(pattern.finditer(text))
        if len(matches) != 1:
            raise ValueError(f'Expected one generated provider block: {name}')
        block = matches[0].group()
        if len(re.findall(r'^    url: .+$', block, re.MULTILINE)) != 1:
            raise ValueError(f'Expected one remote URL: {name}')
        replacement = ''.join(re.sub(
            r'^    url: .+$', '    url: ' + json.dumps(f'{base_url}/{part}.yaml'),
            block.replace(f'  {name}:\n', f'  {part}:\n', 1), flags=re.MULTILINE) for part in parts)
        text = text[:matches[0].start()] + replacement + text[matches[0].end():]
    rule_pattern = re.compile(r'^(  - )("(?:[^"\\]|\\.)*")([ \t]*(?:#.*)?)$', re.MULTILINE)

    def expand_rule(match):
        rule = json.loads(match.group(2))
        fields = rule.split(',')
        if len(fields) < 3 or fields[0] != 'RULE-SET' or fields[1] not in shards:
            return match.group()
        return '\n'.join(match.group(1) + json.dumps(','.join([fields[0], part, *fields[2:]]))
                         + match.group(3) for part in shards[fields[1]])

    return rule_pattern.sub(expand_rule, text).encode('utf-8')


def verify_domain_shards(before, files, shards, originals, base_url, max_rules):
    """Independently parse YAML and prove payload/routing equivalence before writes."""
    parts = {part: files[f'rules/{part}.yaml'] for names in shards.values() for part in names}
    result = subprocess.run(['ruby', '-e', RUBY_SHARD_READER], input=json.dumps({
        'originals': {name: content.decode('utf-8') for name, content in originals.items()},
        'shards': shards, 'files': {name: content.decode('utf-8') for name, content in parts.items()},
        'before': before.decode('utf-8'), 'after': files['stash.yaml'].decode('utf-8'),
    }), check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    parsed = json.loads(result.stdout)
    if any(count > max_rules for count in parsed['counts'].values()):
        raise ValueError('Published domain shard exceeds the rule count limit')
    expected = parsed['before']
    providers = {}
    for name, provider in expected['rule-providers'].items():
        for part in shards.get(name, [name]):
            providers[part] = (dict(provider, url=f'{base_url}/{part}.yaml')
                               if name in shards else provider)
    rules = []
    for rule in expected['rules']:
        fields = rule.split(',')
        if len(fields) >= 3 and fields[0] == 'RULE-SET' and fields[1] in shards:
            rules.extend(','.join([fields[0], part, *fields[2:]]) for part in shards[fields[1]])
        else:
            rules.append(rule)
    expected.update({'rule-providers': providers, 'rules': rules})
    if parsed['after'] != expected:
        raise ValueError('Domain shards changed provider settings or routing behavior')
    return parsed['counts']


def shard_publication(files, report, base_url, max_rules=DEFAULT_MAX_RULES):
    """Split the two largest domain buckets only at the publication boundary."""
    originals, shards = {}, {}
    before = files['stash.yaml']
    for name in PUBLICATION_DOMAIN_SETS:
        relative = f'rules/{name}.yaml'
        if relative not in files:
            continue
        parts = split_domain_file(name, files[relative], max_rules)
        if len(parts) == 1 and parts[0][0] == name:
            continue
        originals[name] = files.pop(relative)
        shards[name] = [part for part, _ in parts]
        for part, content in parts:
            files[f'rules/{part}.yaml'] = content
    report['provider_shards'] = shards
    report['domain_shard_max_rules'] = max_rules
    if not shards:
        return
    files['stash.yaml'] = expand_shard_config(before, shards, base_url)
    counts = verify_domain_shards(before, files, shards, originals, base_url, max_rules)
    report['providers'] = {part: counts[part] if name in shards else count
                           for name, count in report['providers'].items()
                           for part in shards.get(name, [name])}
    report['provider_count'] = len(report['providers'])
    report['rule_order'] = [part for name in report['rule_order'] for part in shards.get(name, [name])]
    for name, parts in shards.items():
        sections = split_annotation_sections(report['annotation_sections'].pop(name), [counts[part] for part in parts])
        report['annotation_sections'].update(zip(parts, sections))
    report['notes'].append('Numbered China and reject domain files preserve payload order and routing precedence.')
    files['reports/validation.txt'] += (
        f'PASS publication shards: {len(counts)} files from {len(shards)} domain sets; '
        f'each <= {max_rules} rules; ordered payloads and routing preserved.\n'
    ).encode('utf-8')


def config_readme(content):
    """Keep the public README as the provider/rules configuration only."""
    text = content.decode('utf-8')
    start = re.search(r'^rule-providers:', text, re.MULTILINE)
    body = text[start.start():] if start else text
    return ('```yaml\n' + body.rstrip() + '\n```\n').encode('utf-8')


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


def check_output_root(output):
    if output.is_symlink():
        raise ValueError(f'Refusing a symlink as publication output root: {output}')


def managed_path(output, relative):
    """Constrain writes/deletions to this command's known publication files."""
    check_output_root(output)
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
        return {}
    manifest, _ = read_policy_json(path)
    if (not isinstance(manifest, dict) or manifest.get('schema_version') != 1
            or not isinstance(manifest.get('files'), dict)):
        raise ValueError('Unrecognized publication manifest; inspect it before rebuilding')
    return manifest['files']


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


def assemble_publication(stage, output, repository, branch, validation, domain_max_rules=DEFAULT_MAX_RULES):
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
    shard_publication(files, report, base_url, domain_max_rules)
    for warning in shard_capacity_warnings(report['providers'], report.get('provider_shards', {}), domain_max_rules):
        print(warning, file=sys.stderr)
        files['reports/validation.txt'] += (warning + '\n').encode('utf-8')
    files['README.md'] = config_readme(files['stash.yaml'])
    files[POLICY_GUIDE] = render_policy_guide(report)
    for relative in files:
        managed_path(output, relative)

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


def verified_stale_path(output, relative, expected_hash):
    path = managed_path(output, relative)
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected_hash:
        raise ValueError(f'Refusing to delete {relative}: SHA-256 differs from {MANIFEST}')
    return path


def apply_publication(output, files, check=False):
    previous = prior_managed_files(output)
    for relative in files:
        if relative not in FIXED_FILES and not CURRENT_RULE_FILE.fullmatch(relative):
            raise ValueError(f'Not a current publication path: {relative!r}')
    # Validate every target and stale path before writing even the first file.
    paths = {relative: managed_path(output, relative) for relative in files.keys() | previous.keys()}
    new_paths = files.keys() - previous.keys() - {MANIFEST}

    def require_unclaimed(relative):
        if paths[relative].exists():
            raise ValueError(f'Refusing to overwrite unowned file {relative}: not tracked in {MANIFEST}')

    for relative in sorted(new_paths):
        require_unclaimed(relative)
    changed = sorted(relative for relative, data in files.items()
                     if relative in new_paths or not paths[relative].is_file() or paths[relative].read_bytes() != data)
    removed = sorted(relative for relative in previous.keys() - files.keys() if paths[relative].exists())
    for relative in removed:
        verified_stale_path(output, relative, previous[relative])
    if not check:
        # The manifest is the last write. A subsequent git commit snapshots the
        # complete publication; no remote branch is touched by this script.
        for relative in [r for r in changed if r != MANIFEST]:
            if relative in new_paths:
                managed_path(output, relative)
                require_unclaimed(relative)
            atomic_write(paths[relative], files[relative])
        # A stale shard might have been edited while writing the new files.
        for relative in removed:
            verified_stale_path(output, relative, previous[relative]).unlink()
        if MANIFEST in changed:
            atomic_write(paths[MANIFEST], files[MANIFEST])
    return {'changed': changed, 'removed': removed, 'check': check}


def publish(args):
    base_url = raw_base_url(args.repository, args.branch)
    source = args.source.absolute()
    check_output_root(args.output)
    output = args.output.resolve()
    classification = args.classification.absolute()
    # TemporaryDirectory is new on every run: disappeared provider buckets can
    # never survive accidentally from an earlier generated build.
    with tempfile.TemporaryDirectory(prefix='stash-publication-') as temporary:
        stage = Path(temporary) / 'build'
        common = ['--source', str(source), '--classification', str(classification), '--output', str(stage)]
        # Preserve final policy path components so readers can reject symlinks.
        common.extend(['--ai-source', str(args.ai_source.absolute()), '--ai-policy', str(args.ai_policy.absolute())])
        common.extend(['--local-supplement', str(args.local_supplement.absolute())])
        for group in ('apple', 'microsoft', 'google', 'foreign-cn'):
            path = getattr(args, group.replace('-', '_') + '_policy')
            common.extend([f'--{group}-policy', str(path.absolute())])
        for group in POLICY_DEFAULTS:
            common.extend([f'--{group}-group', getattr(args, group.replace('-', '_') + '_group')])
        subprocess.run(
            [sys.executable, '-B', str(WORKSPACE / 'scripts/build_stash_rules.py'), *common,
             '--base-url', base_url],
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
    parser.add_argument('--classification', type=Path, default=WORKSPACE / 'config/source-classification.json')
    parser.add_argument('--output', type=Path, default=WORKSPACE)
    parser.add_argument('--repository', default='GavinBS/rules')
    parser.add_argument('--branch', default='main')
    add_policy_arguments(parser)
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
