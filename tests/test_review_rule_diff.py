#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Exercise publication review and the boundary between the two update jobs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/review_rule_diff.py'
PRIMARY = 'blackmatrix7/ios_rule_script'
AI = 'VPSDance/ai-proxy-rules'


def write(root, path, value):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(value, str):
        value = json.dumps(value)
    target.write_text(value, encoding='utf-8')


def rules(root, name, *values):
    write(root, f'rules/{name}.yaml', '# generated\npayload:\n\n  # source\n' +
          ''.join('  - ' + json.dumps(value) + '\n' for value in values))


def publication(root, revision='a'):
    write(root, 'config/upstream.json', {
        'repository': PRIMARY, 'ref': revision * 40,
        'ai_proxy_rules': {'repository': AI, 'ref': revision.upper() * 40},
    })
    write(root, 'reports/report.json', {'providers': {'proxy-domain': 1}, 'provider_shards': {}})
    write(root, 'reports/source-audit.json', [])
    rules(root, 'proxy-domain', 'test.example')
    write(root, 'UPSTREAM-LICENSE.txt', 'primary license\n')
    write(root, 'LICENSES/ai-proxy-rules-MIT.txt', 'AI license\n')
    for name in ('README.md', 'stash.yaml', 'docs/policy-groups.md'):
        write(root, name, 'publication\n')


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, text=True,
                                   env=git_env()).strip()


def git_env():
    return dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')


def commit_snapshot(root):
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'add', '.')
    git(root, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'base')
    return git(root, 'rev-parse', 'HEAD')


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base, self.new = Path(temp.name) / 'base', Path(temp.name) / 'new'
        for root in (self.base, self.new):
            publication(root)

    def cli(self, *args, check=True):
        return subprocess.run([sys.executable, '-B', SCRIPT, '--new-dir', self.new, *args],
                              capture_output=True, text=True, check=check)

    def summary(self, *args):
        return self.cli('--base-dir', self.base, *args).stdout

    def test_directory_and_git_snapshots_match_byte_for_byte(self):
        rules(self.base, 'allow-domain', 'before.example')
        rules(self.new, 'allow-domain', 'after.example')
        write(self.base, 'LICENSES/nested/old.txt', 'license')
        commit_snapshot(self.base)
        expected = self.summary()
        rules(self.base, 'allow-domain', 'uncommitted.example')
        output = self.new.parent / 'summary.md'
        self.assertEqual(self.cli('--base-ref', 'HEAD', '--repo', self.base, '--output', output).stdout, '')
        self.assertEqual(output.read_bytes(), expected.encode())
        self.assertIn('Removed `LICENSES/nested/old.txt`', expected)
        self.assertEqual(self.summary(), self.summary())

    def test_all_sensitive_buckets(self):
        buckets = {
            'allow-domain': ('one.example', 'two.example'),
            'allow-classical': ('PROCESS-NAME,first', 'PROCESS-NAME,second'),
            'allow-ipcidr': ('192.0.2.0/24', '198.51.100.0/24'),
            'infra-direct-domain': ('old.example', 'new.example'),
            'infra-direct-ipcidr': ('2001:db8::/48', '2001:db8:1::/48'),
            'priority-proxy-domain': ('+.before.example', '+.after.example'),
            'priority-ai-domain': ('old-ai.example', 'new-ai.example'),
            'priority-china-domain': ('old-cn.example', 'new-cn.example'),
            'china-priority-domain': ('old-priority.example', 'new-priority.example'),
            'china-priority-ipcidr': ('203.0.113.0/25', '203.0.113.128/25'),
        }
        for name, (old, new) in buckets.items():
            rules(self.base, name, old)
            rules(self.new, name, new)
        body = self.summary()
        self.assertIn('Security-sensitive buckets changed (10)', body)
        for name, (old, new) in buckets.items():
            with self.subTest(name=name):
                section = body.split(f'`rules/{name}.yaml`')[1].split('\n##')[0]
                self.assertIn(f'Removed `{old}`', section)
                self.assertIn(f'Added `{new}`', section)

    def test_classical_changes_include_moves_and_only_resolving_ips(self):
        rules(self.base, 'reject-classical', 'DOMAIN-KEYWORD,old', 'IP-CIDR,192.0.2.0/24',
              'IP-CIDR6,2001:db8::/48', 'IP-CIDR,198.51.100.0/24,no-resolve')
        rules(self.new, 'apple-classical', 'DOMAIN-KEYWORD,new', 'IP-CIDR,192.0.2.0/24',
              'IP-CIDR6,2001:db8:1::/48,other', 'IP-CIDR6,2001:db8:2::/48,other,NO-RESOLVE',
              'PROCESS-NAME,irrelevant')
        body = self.summary()
        self.assertIn('Classical DOMAIN-KEYWORD changes (1 added, 1 removed)', body)
        self.assertIn('Resolving IP changes (2 added, 2 removed)', body)
        self.assertIn('Removed `DOMAIN-KEYWORD,old`', body)
        self.assertIn('Added `DOMAIN-KEYWORD,new`', body)
        self.assertIn('Removed `IP-CIDR,192.0.2.0/24` in `rules/reject-classical.yaml`', body)
        self.assertIn('Added `IP-CIDR,192.0.2.0/24` in `rules/apple-classical.yaml`', body)
        self.assertIn('Removed `IP-CIDR6,2001:db8::/48`', body)
        self.assertIn('Added `IP-CIDR6,2001:db8:1::/48,other`', body)
        for excluded in ('198.51.100', '2001:db8:2', 'irrelevant'):
            self.assertNotIn(excluded, body)

    def test_license_bytes_and_recursive_paths(self):
        (self.new / 'UPSTREAM-LICENSE.txt').write_bytes(b'primary license\r\n')
        write(self.new, 'LICENSES/sub/new.txt', 'new')
        write(self.base, 'LICENSES/sub/gone.txt', 'gone')
        body = self.summary()
        self.assertIn('License files changed (3)', body)
        self.assertIn('Modified `UPSTREAM-LICENSE.txt`', body)
        self.assertIn('Removed `LICENSES/sub/gone.txt`', body)
        self.assertIn('Added `LICENSES/sub/new.txt`', body)
        self.assertNotIn('ai-proxy-rules-MIT.txt', body)

    def test_pin_transitions_and_primary_source_hashes(self):
        publication(self.new, 'b')

        def source(directory, group, sha):
            return dict(repository=PRIMARY, directory=directory, effective_group=group, sha256=sha * 64)

        for root, sha in ((self.base, 'a'), (self.new, 'b')):
            rows = [source('Normal', 'proxy', sha), source('Allowed', 'allow', sha),
                    source('Stable', 'allow', 'a'), source('Priority', 'priority-proxy', sha),
                    source('Direct', 'infra-direct', sha), {'repository': AI, 'sha256': sha * 64},
                    source('Old' if root == self.base else 'New', 'china', sha)]
            write(root, 'reports/source-audit.json', rows)
        body = self.summary()
        self.assertIn(f'`{PRIMARY}` `aaaaaaaaaaaa` -> `bbbbbbbbbbbb`', body)
        self.assertIn(f'`{AI}` `AAAAAAAAAAAA` -> `BBBBBBBBBBBB`', body)
        self.assertIn('1 added, 1 removed, 4 changed', body)
        for directory in ('Allowed', 'Priority', 'Direct'):
            self.assertIn(f'Changed `{PRIMARY}/{directory}`', body)
        for directory in ('Stable', 'Normal'):
            self.assertNotIn(directory, body)

    def test_reports_group_only_moves_and_guide_changes(self):
        for root, group in ((self.base, 'direct-priority'), (self.new, 'infra-direct')):
            write(root, 'reports/source-audit.json', [
                dict(repository=PRIMARY, directory='NTPService', effective_group=group, sha256='a' * 64),
            ])
        for before, after, action in ((None, 'guide', 'Added'), ('old', 'new', 'Modified'), ('guide', None, 'Removed')):
            with self.subTest(action=action):
                for root, value in ((self.base, before), (self.new, after)):
                    if value is None:
                        (root / 'docs/policy-groups.md').unlink(missing_ok=True)
                    else:
                        write(root, 'docs/policy-groups.md', value)
                summary = self.summary()
                self.assertIn(f'Changed `{PRIMARY}/NTPService` (`infra-direct`)', summary)
                self.assertIn(f'{action} `docs/policy-groups.md`', summary)
                if action == 'Added':
                    base = commit_snapshot(self.base)
                    result = subprocess.run([sys.executable, '-B', SCRIPT, '--base', base, '--head', self.new,
                                             '--repo', self.base], check=True, capture_output=True, text=True)
                    self.assertEqual(result.stdout, summary)

    def test_shard_layout_count_deltas_and_last_shard_capacity(self):
        for root, last, count in ((self.base, 'china-domain-002', 40), (self.new, 'china-domain-003', 85)):
            write(root, 'reports/report.json', {
                'providers': {'china-domain-001': 100, last: count, 'proxy-domain': 100 - count},
                'domain_shard_max_rules': 100,
                'provider_shards': {'china-domain': ['china-domain-001', last]},
            })
        body = self.summary()
        self.assertIn('`proxy-domain` 60 -> 15 (-45)', body)
        self.assertIn('`china-domain-003` 0 -> 85 (+85)', body)
        self.assertIn('Shard layout changed (1 added, 1 removed)', body)
        self.assertIn('Removed `rules/china-domain-002.yaml`', body)
        self.assertIn('Added `rules/china-domain-003.yaml`', body)
        self.assertIn('china-domain-003 has 85/100 rules', body)
        self.assertNotIn('china-domain-001 has', body)

    def test_truncation_is_sorted_per_section_and_bounds_large_bodies(self):
        rules(self.new, 'allow-domain', 'z.example', 'a.example', 'b.example')
        rules(self.new, 'proxy-classical', 'DOMAIN-KEYWORD,two', 'DOMAIN-KEYWORD,one')
        body = self.summary('--max-items', '1')
        self.assertIn('a.example', body)
        self.assertIn('2 more omitted', body)
        self.assertNotIn('b.example', body)
        self.assertIn('DOMAIN-KEYWORD,one', body)
        self.assertNotIn('DOMAIN-KEYWORD,two', body)
        rules(self.new, 'allow-domain', *(f'{i:04d}' + 'x' * 150 for i in range(600)))
        body = self.summary('--max-items', '1000')
        self.assertLess(len(body.encode()), 65536)
        self.assertIn('more omitted', body)
        self.assertIn('## CI note', body)

    def test_clean_summary_and_ignored_comments(self):
        rules(self.base, 'allow-domain', 'test.example', 'example.net')
        write(self.new, 'rules/allow-domain.yaml', 'payload:\n  - "example.net"\n  - "test.example"\n')
        body = self.summary()
        self.assertIn('No high-risk flags triggered.', body)
        self.assertIn('0 added, 0 removed, 0 changed', body)
        self.assertIn('`GITHUB_TOKEN`', body)
        self.assertIn('`validate.yml`', body)
        self.assertIn('`workflow_dispatch`', body)

    def test_invalid_payloads_and_arguments_fail_closed(self):
        for value in ('', '  - "early"', 'payload:\npayload:', 'payload:\n  - 3',
                      'payload:\n  - "broken"quoted"', 'payload:\n- "wrong indent"'):
            with self.subTest(value=value):
                write(self.new, 'rules/proxy-domain.yaml', value)
                result = self.cli('--base-dir', self.base, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('rules/proxy-domain.yaml', result.stderr)
        for args in ([], ['--base-dir', self.base, '--base-ref', 'HEAD'],
                     ['--base-dir', self.base, '--max-items', '0']):
            self.assertIn('error:', self.cli(*args, check=False).stderr)


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = [ROOT / '.github/workflows' / name for name in ('update-rules.yml', 'validate.yml')]
        cls.update, cls.validate = json.loads(subprocess.check_output([
            'ruby', '-ryaml', '-rjson', '-e', 'puts JSON.generate(ARGV.map { |p| Psych.safe_load(File.read(p)) })',
            *paths,
        ]))
        cls.build = cls.update['jobs']['build']
        cls.pr = cls.update['jobs']['create-pr']

    def test_permissions_credentials_and_artifact_boundary(self):
        self.assertEqual(set(self.update['jobs']), {'build', 'create-pr'})
        self.assertEqual(self.update['permissions'], {'contents': 'read'})
        self.assertEqual(self.build['permissions'], {'contents': 'read'})
        self.assertEqual(self.build['if'], "github.ref == 'refs/heads/main'")
        checkouts = [s['with'] for s in self.build['steps'] if s.get('uses', '').startswith('actions/checkout@')]
        self.assertEqual(len(checkouts), 3)
        for options in checkouts:
            self.assertIs(options['persist-credentials'], False)
        self.assertEqual(self.pr['permissions'], {'contents': 'write', 'pull-requests': 'write'})
        self.assertEqual(self.pr['needs'], 'build')
        self.assertEqual(self.pr['if'], "needs.build.outputs.has_changes == 'true'")
        self.assertEqual(self.pr['steps'][0]['with']['ref'], '${{ needs.build.outputs.base_sha }}')
        upload = self.build['steps'][-1]
        download = self.pr['steps'][1]
        self.assertEqual(upload['if'], "steps.package.outputs.has_changes == 'true'")
        self.assertEqual(upload['with']['retention-days'], 1)
        self.assertEqual(upload['with']['name'], download['with']['name'])
        self.assertEqual(upload['with']['path'], download['with']['path'])
        self.assertEqual(set(self.build['outputs']), {
            'base_sha', 'ios_sha', 'ai_sha', 'has_changes', 'bundle_sha256', 'summary_sha256',
        })

    def test_only_the_rolling_branch_can_be_pushed(self):
        self.assertNotIn('HEAD:main', json.dumps(self.update))
        self.assertNotIn('git push', json.dumps(self.build))
        commands = '\n'.join(s.get('run', '') for s in self.pr['steps'])
        pushes = re.findall(r'git push .+', commands)
        self.assertTrue(pushes)
        for push in pushes:
            self.assertRegex(push, r'^git push (?:--force-with-lease=refs/heads/automation/update-rules:\$\{REMOTE_SHA\} )?'
                                   r'origin HEAD:refs/heads/automation/update-rules$')
        self.assertLess(commands.index('hashlib.sha256'), commands.index('git bundle verify'))
        self.assertLess(commands.index('git bundle verify'), commands.index('git push'))
        self.assertIn('gh pr list --base main --head automation/update-rules', commands)
        self.assertIn('gh pr create --base main --head automation/update-rules', commands)
        self.assertIn('gh pr edit', commands)
        self.assertEqual(commands.count('--body-file "$RUNNER_TEMP/update-artifact/pr-summary.md"'), 2)

    def test_workflows_run_the_same_unit_tests(self):
        def tests(job):
            return {file for step in job['steps'] for file in
                    re.findall(r'python3 -B (tests/test_\w+\.py)', step.get('run', ''))}

        # test_stash_rules.py is the publisher's independent verifier, invoked with build arguments.
        expected = {'tests/' + path.name for path in (ROOT / 'tests').glob('test_*.py')
                    if path.name != 'test_stash_rules.py'}
        self.assertIn('tests/test_review_rule_diff.py', expected)
        self.assertEqual(tests(self.build), expected)
        self.assertEqual(tests(self.validate['jobs']['validate']), expected)

    def prepare_checkout(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        origin = root / 'origin'
        publication(origin)
        write(origin, 'scripts/protected.py', 'protected\n')
        for script in (SCRIPT, SCRIPT.with_name('domain_shards.py')):
            shutil.copy(script, origin / 'scripts')
        base = commit_snapshot(origin)
        self.build_dir, self.pr_dir = root / 'build', root / 'pr'
        for target in (self.build_dir, self.pr_dir):
            git(root, 'clone', '-q', '--depth=1', origin.as_uri(), target)
        self.artifact = root / 'update-artifact'
        self.output = root / 'outputs'
        self.env = dict(git_env(), GITHUB_WORKSPACE=str(self.build_dir), GITHUB_OUTPUT=str(self.output),
                        RUNNER_TEMP=str(root), IOS_SHA='a' * 40, AI_SHA='b' * 40, BASE_SHA=base)
        self.package = next(step['run'] for step in self.build['steps'] if step.get('id') == 'package')
        self.digests = next(step['run'] for step in self.pr['steps'] if step['name'] == 'Verify both artifact digests')
        self.gate = next(step['run'] for step in self.pr['steps'] if 'git bundle verify' in step.get('run', ''))

    def run_step(self, command, directory, success=True):
        result = subprocess.run(['bash', '-eo', 'pipefail', '-c', command], cwd=directory, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def test_shallow_checkout_round_trip_no_change_and_digest_failures(self):
        self.prepare_checkout()
        self.run_step(self.package, self.build_dir)
        self.assertEqual(self.output.read_text(), 'has_changes=false\n')
        self.assertFalse(self.artifact.exists())
        write(self.build_dir, 'docs/policy-groups.md', 'review guide')
        rules(self.build_dir, 'allow-domain', 'review.example')
        for name in ('priority-ai-domain', 'priority-proxy-domain', 'priority-china-domain',
                     'infra-direct-domain', 'infra-direct-ipcidr', 'china-priority-domain',
                     'china-priority-ipcidr', 'china-domain-001', 'google-domain', 'foreign-cn-domain'):
            rules(self.build_dir, name, 'review.example')
        self.run_step(self.package, self.build_dir)
        outputs = dict(line.split('=', 1) for line in self.output.read_text().splitlines())
        self.assertEqual(outputs['has_changes'], 'true')
        self.assertEqual(outputs['base_sha'], self.env['BASE_SHA'])
        self.env.update(BUNDLE_SHA256=outputs['bundle_sha256'], SUMMARY_SHA256=outputs['summary_sha256'])
        body = (self.artifact / 'pr-summary.md').read_text()
        self.assertIn('review.example', body)
        self.assertIn('Modified `docs/policy-groups.md`', body)
        for file in ('update.bundle', 'pr-summary.md'):
            path = self.artifact / file
            original = path.read_bytes()
            path.write_bytes(original + b'!')
            self.run_step(self.digests, self.pr_dir, success=False)
            path.write_bytes(original)
        self.run_step(self.digests, self.pr_dir)
        self.run_step(self.gate, self.pr_dir)
        self.assertEqual(git(self.pr_dir, 'branch', '--show-current'), 'automation/update-rules')
        self.assertEqual(git(self.pr_dir, 'rev-parse', 'HEAD'), git(self.build_dir, 'rev-parse', 'HEAD'))

    def test_rejects_renamed_script_invalid_shard_policy_and_symlink(self):
        for path in ('scripts/protected.py', 'rules/china-domain-000.yaml', 'config/ai-supplement.json',
                     'reports/extra.json', '.github/workflows/validate.yml', 'tests/test_fake.py', 'stash.yaml',
                     'docs/extra.md', 'rules/priority-ai-ipcidr.yaml'):
            with self.subTest(path=path):
                self.prepare_checkout()
                if path == 'scripts/protected.py':
                    git(self.build_dir, 'mv', path, 'reports/validation.txt')
                elif path.startswith('rules/'):
                    rules(self.build_dir, Path(path).stem, 'invalid-provider.example')
                elif path == 'stash.yaml':
                    (self.build_dir / path).unlink()
                    (self.build_dir / path).symlink_to('README.md')
                else:
                    write(self.build_dir, path, 'unexpected')
                git(self.build_dir, 'add', '.')
                self.run_step(self.package, self.build_dir)
                failure = self.run_step(self.gate, self.pr_dir, success=False)
                self.assertIn('Unexpected publication', failure.stderr)
                self.assertEqual(git(self.pr_dir, 'rev-parse', 'HEAD'), self.env['BASE_SHA'])

    def test_rejects_extra_commit_even_with_only_managed_paths(self):
        self.prepare_checkout()
        write(self.build_dir, 'README.md', 'first change')
        git(self.build_dir, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qam', 'first')
        write(self.build_dir, 'README.md', 'second change')
        self.run_step(self.package, self.build_dir)
        bundle = self.artifact / 'update.bundle'
        git(self.build_dir, 'bundle', 'create', bundle, self.env['BASE_SHA'] + '..HEAD')
        self.run_step(self.gate, self.pr_dir, success=False)
        self.assertEqual(git(self.pr_dir, 'rev-parse', 'HEAD'), self.env['BASE_SHA'])

    def test_push_creates_then_replaces_only_the_local_review_branch(self):
        self.prepare_checkout()
        origin = self.build_dir.parent / 'origin'
        push = next(step['run'] for step in self.pr['steps'] if 'git push' in step.get('run', ''))
        # Both pushes target only the disposable file:// origin, with divergent tips.
        for directory in (self.build_dir, self.pr_dir):
            self.assertEqual(git(directory, 'remote', 'get-url', '--push', 'origin'), origin.as_uri())
            git(directory, 'switch', '-qc', 'automation/update-rules')
            write(directory, 'README.md', directory.name)
            git(directory, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qam', 'test')
            self.run_step(push, directory)
            self.assertEqual(git(origin, 'rev-parse', 'automation/update-rules'), git(directory, 'rev-parse', 'HEAD'))
            self.assertEqual(git(origin, 'rev-parse', 'main'), self.env['BASE_SHA'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
