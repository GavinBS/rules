#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Find static matches in this project's published Stash rules, without network I/O."""
from __future__ import annotations

import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

WORKSPACE = Path(__file__).resolve().parents[1]
RUBY_READER = r'''
require 'yaml'
require 'json'
JSON.parse(STDIN.read).each do |path|
  text = File.read(path)
  document = Psych.parse(text)
  stack = [document]
  until stack.empty?
    node = stack.pop
    if node.is_a?(Psych::Nodes::Mapping)
      keys = node.children.each_slice(2).map { |key, value| key.value }
      raise "Duplicate YAML key in #{path}" unless keys.uniq.length == keys.length
    end
    stack.concat(node.children) if node.respond_to?(:children) && node.children
  end
  data = YAML.safe_load(text)
  lines = {}
  if document && document.root.is_a?(Psych::Nodes::Mapping)
    document.root.children.each_slice(2) do |key, value|
      if %w[payload rules].include?(key.value) && value.is_a?(Psych::Nodes::Sequence)
        lines[key.value] = value.children.map { |child| child.start_line + 1 }
      end
    end
  end
  puts JSON.generate([path, {data: data, lines: lines}])
end
'''


def _domain(value):
    value = value.lower()
    if value.endswith('.'):
        value = value[:-1]
    try:
        ascii_value = value if value.isascii() else value.encode('idna').decode('ascii')
    except UnicodeError as error:
        raise ValueError(f'Invalid IDNA domain: {value}') from error
    if (not ascii_value or len(ascii_value) > 253
            or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                   for label in ascii_value.split('.'))):
        raise ValueError(f'Invalid domain: {value}')
    return ascii_value


def _ip(value):
    value = value.strip()
    if value.startswith('[') and value.endswith(']'):
        value = value[1:-1]
    if '%' in value:
        raise ValueError('IP addresses with a zone or scope identifier are not supported')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise ValueError(f'Invalid IP address: {value}') from error


def normalize_target(target, supplied_ip=None):
    """Return {input, host, ip}; URL paths/userinfo never become host matches."""
    raw = target.strip()
    if not raw or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError('Target must not be empty or contain whitespace or control characters')
    host, address = None, None
    try:
        address = _ip(raw)
    except ValueError:
        try:
            if '://' not in raw:
                scheme = re.match(r'^([A-Za-z][A-Za-z0-9+.-]*):', raw)
                if scheme:
                    tail = re.split(r'[/?#]', raw[scheme.end():], maxsplit=1)[0]
                    if (scheme.group(1).lower() in ('http', 'https', 'file', 'ftp', 'ftps', 'mailto',
                                                   'javascript', 'data', 'ssh', 'ws', 'wss', 'tel', 'about')
                            or not tail.isdigit()):
                        raise ValueError('Unsupported scheme; HTTP(S) URLs must include ://')
            parsed = urlsplit(raw if '://' in raw else '//' + raw)
            if parsed.scheme and parsed.scheme.lower() not in ('http', 'https'):
                raise ValueError('Only HTTP(S) URLs, bare domains, and IP addresses are supported')
            hostname = parsed.hostname
            port = parsed.port  # Access explicitly so malformed ports raise.
            if not hostname or (port is not None and not 1 <= port <= 65535):
                raise ValueError('URL has no hostname or has an invalid port')
            authority = parsed.netloc.rsplit('@', 1)[-1]
            if authority.endswith(':'):
                raise ValueError('Port must not be empty')
            try:
                address = _ip(hostname)
            except ValueError:
                if ':' in hostname or '%' in hostname or re.fullmatch(r'\d+\.\d+\.\d+\.\d+', hostname):
                    raise ValueError(f'Invalid IP address: {hostname}')
                host = _domain(hostname)
        except ValueError as error:
            raise ValueError(f'Cannot parse target {raw!r}: {error}') from error
    if supplied_ip is not None:
        provided = _ip(supplied_ip)
        if address is not None and address != provided:
            raise ValueError('--ip differs from the IP address in the target')
        address = provided
    return {'input': target, 'host': host, 'ip': address}


def _read_yaml(paths):
    result = subprocess.run(['ruby', '-e', RUBY_READER],
                            input=json.dumps([str(p) for p in paths]), text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return {Path(path): document for path, document in map(json.loads, result.stdout.splitlines())}


def _strings(document, key, path):
    data = document['data']
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        raise ValueError(f'{path} must contain a {key} list')
    values = data[key]
    if any(not isinstance(value, str) for value in values):
        raise ValueError(f'All {key} entries in {path} must be strings')
    lines = document['lines'].get(key)
    if lines is None or len(lines) != len(values):
        raise ValueError(f'Cannot determine line numbers for {key} in {path}')
    return values, lines


def _provider_path(root, name, provider):
    if provider.get('type') == 'inline':
        raise ValueError(f'{name} is an inline provider; this tool reads the separate files in rules/')
    if provider.get('format', 'yaml') != 'yaml':
        raise ValueError(f'Unsupported format for {name}: only YAML is supported')
    if provider.get('url'):
        filename = unquote(urlsplit(provider['url']).path.rsplit('/', 1)[-1])
    elif provider.get('path'):
        filename = Path(provider['path']).name
    else:
        filename = name + '.yaml'
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*\.ya?ml', filename):
        raise ValueError(f'Cannot determine a safe local rule filename for {name}')
    path = root / 'rules' / filename
    try:
        path.resolve().relative_to(root)
    except ValueError as error:
        raise ValueError(f'Rule file points outside the project directory: {path}') from error
    if not path.is_file():
        raise ValueError(f'Missing rule file: {path}')
    return path


def _evaluate(kind, value, host, address, options=()):
    """Return (matched, reason_if_unevaluated), never resolve DNS/ASN/GeoIP."""
    if not value:
        return False, 'Cannot evaluate a rule with an empty condition'
    if any(option != 'no-resolve' for option in options) or len(options) > 1:
        return False, 'Unsupported rule options: ' + ','.join(options)
    if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
        try:
            value = _domain(value)
        except ValueError:
            return False, 'Unsupported domain matching syntax'
        return bool(host and (host == value or (kind == 'DOMAIN-SUFFIX' and host.endswith('.' + value)))), None
    if kind == 'DOMAIN-KEYWORD':
        return bool(host and value.lower() in host), None
    if kind in ('IP-CIDR', 'IP-CIDR6'):
        try:
            network = ipaddress.ip_network(value, strict=True)
            if network.version != (4 if kind == 'IP-CIDR' else 6):
                raise ValueError('IP family mismatch')
        except ValueError:
            return False, 'Invalid or unsupported CIDR syntax'
        if address is None:
            return False, 'No target IP supplied; this tool does not resolve DNS'
        return address.version == network.version and address in network, None
    if kind == 'PROCESS-NAME':
        return False, 'Missing Stash runtime process context'
    if kind == 'IP-ASN':
        return False, 'No ASN database loaded; cannot evaluate autonomous system rules'
    if kind == 'GEOIP':
        return False, 'No GeoIP database loaded; cannot evaluate country or region rules'
    return False, f'Unsupported rule type: {kind}'


def query(root, target, supplied_ip=None):
    """Query published rules; first_match means first *known static* match."""
    root = Path(root).resolve()
    normalized = normalize_target(target, supplied_ip)
    host = normalized['host']
    address = ipaddress.ip_address(normalized['ip']) if normalized['ip'] else None
    config_path = root / 'stash.yaml'
    config_doc = _read_yaml([config_path])[config_path]
    config = config_doc['data']
    routing, routing_lines = _strings(config_doc, 'rules', config_path)
    providers = config.get('rule-providers', {})
    if not isinstance(providers, dict):
        raise ValueError('rule-providers must be a mapping')
    paths = {}
    for rule in routing:
        parts = rule.split(',')
        if parts[0] == 'RULE-SET' and len(parts) >= 3:
            name = parts[1]
            provider = providers.get(name)
            if not isinstance(provider, dict):
                raise ValueError(f'RULE-SET references an undefined provider: {name}')
            if provider.get('behavior') not in ('domain', 'ipcidr', 'classical'):
                raise ValueError(f'Unsupported behavior for {name}')
            paths[name] = _provider_path(root, name, provider)
    documents = _read_yaml(sorted(set(paths.values()))) if paths else {}
    payloads = {name: _strings(documents[path], 'payload', path) for name, path in paths.items()}
    matches, unevaluated, fallback = [], [], None

    def record(provider, path, line, rule, policy, order, matched, reason):
        item = {'provider': provider, 'file': path.relative_to(root).as_posix(),
                'line': line, 'rule': rule, 'policy': policy, 'order': order}
        if reason:
            unevaluated.append(dict(item, reason=reason))
        elif matched:
            matches.append(item)

    for order, (rule, config_line) in enumerate(zip(routing, routing_lines), 1):
        parts = rule.split(',')
        kind = parts[0]
        if kind == 'MATCH' and len(parts) == 2:
            if fallback is None:
                fallback = {'rule': rule, 'policy': parts[1], 'order': order, 'conditional': True,
                            'reason': 'Applies only if no earlier rule matches; unevaluated conditions may change the actual result'}
            break  # Unconditional fallback makes subsequent routing entries unreachable.
        if kind == 'RULE-SET' and len(parts) >= 3:
            name, policy = parts[1:3]
            if any(option != 'no-resolve' for option in parts[3:]) or len(parts) > 4:
                record(name, config_path, config_line, rule, policy, order, False, 'Unsupported RULE-SET options')
                continue
            behavior = providers[name]['behavior']
            path = paths[name]
            values, lines = payloads[name]
            if behavior == 'ipcidr' and address is None:
                # Summarize a whole IP set instead of printing thousands of
                # identical "needs IP" records. Validate its syntax regardless.
                for value in values:
                    try:
                        ipaddress.ip_network(value, strict=True)
                    except ValueError as error:
                        raise ValueError(f'Invalid CIDR in {path}: {value}') from error
                unevaluated.append({'provider': name, 'file': path.relative_to(root).as_posix(),
                                    'rule': rule, 'policy': policy, 'order': order,
                                    'reason': 'No target IP supplied; this tool does not resolve DNS', 'entry_count': len(values)})
                continue
            for value, line in zip(values, lines):
                if behavior == 'domain':
                    rule_kind = 'DOMAIN-SUFFIX' if value.startswith('+.') else 'DOMAIN'
                    body = value[2:] if value.startswith('+.') else value
                    matched, reason = _evaluate(rule_kind, body, host, address)
                elif behavior == 'ipcidr':
                    try:
                        network = ipaddress.ip_network(value, strict=True)
                    except ValueError as error:
                        raise ValueError(f'Invalid CIDR in {path}: {value}') from error
                    matched, reason = address.version == network.version and address in network, None
                else:
                    fields = value.split(',')
                    if len(fields) < 2:
                        matched, reason = False, 'Invalid classical rule'
                    else:
                        matched, reason = _evaluate(fields[0], fields[1], host, address, fields[2:])
                record(name, path, line, value, policy, order, matched, reason)
        elif len(parts) >= 3 and kind != 'RULE-SET':
            matched, reason = _evaluate(kind, parts[1], host, address, parts[3:])
            record(None, config_path, config_line, rule, parts[2], order, matched, reason)
        else:
            record(None, config_path, config_line, rule, None, order, False, 'Invalid or unsupported top-level rule syntax')
    return dict(normalized, first_match=matches[0] if matches else None, matches=matches,
                fallback=fallback, unevaluated=unevaluated, limitations=[
                    'These are static results for the domain and any supplied IP, not live Stash observations; no websites, DNS, reverse lookups, or traffic sniffing are used.',
                    'first_match is the earliest match among evaluated conditions; earlier unevaluated process, ASN, or GeoIP conditions may change the actual route.',
                    'MATCH records the configured fallback only; it does not establish the actual policy for an unmatched domain.',
                ])


def use_color(mode, stream=None):
    """Keep redirected output plain; an explicit choice overrides the environment."""
    if mode != 'auto':
        return mode == 'always'
    stream = sys.stdout if stream is None else stream
    return stream.isatty() and os.environ.get('TERM') != 'dumb' and not os.environ.get('NO_COLOR')


def _policy_label(policy):
    if policy == 'DIRECT':
        return 'Direct (DIRECT)', '32'
    if policy == 'PROXY':
        return 'Selected policy (PROXY)', '36'
    if policy in ('REJECT', 'REJECT-DROP'):
        return f'Blocked ({policy})', '31'
    return f'Policy: {policy}', '35'


def _match_reason(rule):
    parts = [part.strip() for part in rule.split(',')]
    if len(parts) == 1:
        if rule.startswith('+.'):
            kind, value = 'DOMAIN-SUFFIX', rule[2:]
        elif '/' in rule:
            kind, value = 'IP-CIDR', rule
        else:
            kind, value = 'DOMAIN', rule
    else:
        kind, value = parts[:2]
    if kind == 'DOMAIN':
        return f'Domain is exactly {value}'
    if kind == 'DOMAIN-SUFFIX':
        return f'Domain is {value} or one of its subdomains'
    if kind == 'DOMAIN-KEYWORD':
        return f'Domain contains "{value}"'
    if kind in ('IP-CIDR', 'IP-CIDR6'):
        return f'Supplied IP is within {value}'
    return rule


def _pending_reason(reason):
    return {
        'Missing Stash runtime process context': 'Process name: the application making the connection is unknown',
        'No target IP supplied; this tool does not resolve DNS': 'IP ranges: no target IP supplied; the tool will not look it up',
        'No ASN database loaded; cannot evaluate autonomous system rules': 'Network owner (ASN): no ASN database loaded',
        'No GeoIP database loaded; cannot evaluate country or region rules': 'Country or region: no GeoIP database loaded',
    }.get(reason, reason)


def print_text(result, *, details=False, color=False):
    def paint(value, code):
        return f'\033[{code}m{value}\033[0m' if color else value

    def policy_text(policy):
        label, code = _policy_label(policy)
        return paint(label, '1;' + code)

    print(paint('Target: ' + (result['host'] or result['ip']), '1'))
    if result['host'] and result['ip']:
        print('Supplied IP: ' + result['ip'])
    first = result['first_match']
    if first:
        print('Static match: ' + policy_text(first['policy']))
        print('Matched file: ' + paint(f"{first['file']}:{first['line']}", '1'))
        print('Reason: ' + _match_reason(first['rule']))
        if details:
            print(f"Rule order: #{first['order']}, provider: {first['provider'] or 'main configuration'}")
            print('Rule: ' + first['rule'])
        others = result['matches'][1:]
        if others:
            print(f'\nOther matches: {len(others)} (evaluated later; the match above takes precedence):')
            for item in others:
                print(f"  {item['file']}:{item['line']} → " + policy_text(item['policy']))
                print('    ' + _match_reason(item['rule']))
                if details:
                    print(f"    Rule order: #{item['order']}, provider: {item['provider'] or 'main configuration'}; rule: {item['rule']}")
    else:
        print('Static match: ' + paint('Undetermined', '1;33'))
        print('No match was found among the rules this tool can evaluate.')
        if result['host'] and not result['ip']:
            print('If you know the target IP, include it with --ip ADDRESS.')

    if details:
        if result['fallback']:
            print('\nConfigured fallback: ' + policy_text(result['fallback']['policy']))
            print('  Rule: ' + result['fallback']['rule'])
            print('  Applies only if no earlier rule matches; it does not establish the route for this connection.')
        if result['unevaluated']:
            print('\nConditions not evaluated:')
            for reason, count in Counter(item['reason'] for item in result['unevaluated']).items():
                print(f'  {_pending_reason(reason)} ({count} entries)')
            print('  Counts refer to unchecked entries, not matches for this target; IP rule sets count as one entry per file.')

    print()
    if result['unevaluated']:
        print(paint('Note: this is a local rule lookup; the actual IP, process, or other runtime conditions may change the result.', '33'))
    else:
        print(paint('Note: this is a local rule lookup, not a live Stash connection record.', '2'))
    if not details:
        print(paint('Use --details to show rules, their order, and conditions that could not be evaluated.', '2'))


def main():
    parser = argparse.ArgumentParser(description='Find local Stash rules matching a URL or IP and the policy selected by the known conditions.')
    parser.add_argument('target', help='HTTP(S) URL, bare domain, or IPv4/IPv6 address')
    parser.add_argument('--ip', help='optional known target IP; no DNS lookup is performed')
    parser.add_argument('--json', action='store_true', help='output structured matching results')
    parser.add_argument('--details', action='store_true', help='show rules, their order, and unevaluated conditions')
    parser.add_argument('--color', choices=('auto', 'always', 'never'), default='auto',
                        help='text color: auto (default), always, or never; JSON is always plain text')
    parser.add_argument('--root', type=Path, default=WORKSPACE, help='project directory containing stash.yaml and rules/')
    args = parser.parse_args()
    try:
        result = query(args.root, args.target, args.ip)
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f'Query failed: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.strip(), file=sys.stderr)
        raise SystemExit(1)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_text(result, details=args.details, color=use_color(args.color))


if __name__ == '__main__':
    main()
