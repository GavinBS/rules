#!/usr/bin/env python3
# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Group already-compacted rules by source without changing their coverage."""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
import ipaddress
import json


# Broad collections supplement named services instead of taking their headings.
# These names describe upstream rule sets, not ownership of domains or addresses.
AGGREGATE_SOURCES = frozenset({
    'AdGuardSDNSFilter', 'Advertising', 'AdvertisingLite', 'AdvertisingTest',
    'EasyPrivacy', 'Privacy', 'Hijacking',
    'China', 'ChinaMax', 'ChinaMaxNoIP', 'ChinaMaxNoMedia', 'ChinaNoMedia',
    'ChinaMedia', 'ChinaTest', 'ChinaIPs', 'ChinaIPs/ChinaIPsTest', 'ChinaIPsBGP',
    'Global', 'GlobalMedia', 'AsianMedia', 'Proxy', 'ProxyLite',
    'IPTVMainland', 'IPTVOther', 'Game', 'Game/GameDownload', 'Game/GameDownloadCN',
    'Cloud/CloudCN', 'Cloud/CloudGlobal', 'Developer', 'Scholar', 'GlobalScholar',
})


def annotate_bucket(buckets, sources):
    """Return source sections; inputs are a single policy's compacted values.

    A source must supply a surviving domain/classical entry, or cover the entire
    compacted IP range, to name it. Partial IP overlap never implies ownership.
    Bit masks avoid storing a separate set of source names for every ad domain.
    """
    names = sorted(sources, key=lambda name: (name.casefold(), name))
    aggregate_mask = sum(1 << i for i, name in enumerate(names) if name in AGGREGATE_SOURCES)
    domain_owners = dict.fromkeys(buckets['domain'], 0)
    classical_owners = dict.fromkeys(buckets['classical'], 0)
    ip_owners = dict.fromkeys(buckets['ipcidr'], 0)
    ip_contributors = dict.fromkeys(buckets['ipcidr'], 0)
    networks = {version: [] for version in (4, 6)}
    for value in buckets['ipcidr']:
        net = ipaddress.ip_network(value)
        networks[net.version].append((int(net.network_address), int(net.broadcast_address), value))
    for ranges in networks.values():
        ranges.sort()
    starts = {version: [start for start, _, _ in ranges] for version, ranges in networks.items()}

    for i, name in enumerate(names):
        bit = 1 << i
        source_networks = {4: [], 6: []}
        for rule in sources[name]:
            parts = rule.split(',')
            kind, value = parts[:2]
            if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
                rendered = '+.' + value if kind == 'DOMAIN-SUFFIX' else value
                if rendered in domain_owners:
                    domain_owners[rendered] |= bit
            elif kind in ('IP-CIDR', 'IP-CIDR6') and parts[2:] == ['no-resolve']:
                net = ipaddress.ip_network(value)
                source_networks[net.version].append(net)
            elif rule in classical_owners:
                classical_owners[rule] |= bit

        # Multiple adjacent entries from one source may cover a whole output
        # range. Check their union, not just whether one raw line was identical.
        for version, source_ranges in source_networks.items():
            for net in ipaddress.collapse_addresses(source_ranges):
                start, end = int(net.network_address), int(net.broadcast_address)
                position = bisect_right(starts[version], start) - 1
                if position < 0:
                    raise ValueError(f'Source IP is missing from compacted rules: {name}: {net}')
                out_start, out_end, value = networks[version][position]
                if end > out_end:
                    raise ValueError(f'Source IP is not contained in a compacted range: {name}: {net}')
                ip_contributors[value] |= bit
                if start == out_start and end == out_end:
                    ip_owners[value] |= bit

    name_cache = {}

    def source_names(mask, merged=False):
        key = mask, merged
        if key not in name_cache:
            if not mask:
                raise ValueError('A generated rule has no source attribution')
            if not merged:
                specific = mask & ~aggregate_mask
                if specific:
                    mask = specific
                else:
                    # For aggregate-only leftovers, pick a stable representative
                    # rather than repeating every overlapping collection name.
                    candidates = [i for i in range(len(names)) if mask & (1 << i)]
                    chosen = min(candidates, key=lambda i: (len(sources[names[i]]), names[i].casefold(), names[i]))
                    mask = 1 << chosen
            name_cache[key] = tuple(name for i, name in enumerate(names) if mask & (1 << i))
        return name_cache[key]

    result = {}
    for behavior, owners in (('domain', domain_owners), ('ipcidr', ip_owners), ('classical', classical_owners)):
        grouped = defaultdict(list)
        runs = []
        for value in buckets[behavior]:
            merged = behavior == 'ipcidr' and not owners[value]
            mask = ip_contributors[value] if merged else owners[value]
            attribution = source_names(mask, merged)
            key = attribution, merged
            if behavior == 'classical':
                # Preserve existing DNS/process/ASN evaluation order. A service
                # can have more than one consecutive section in this small file.
                if not runs or runs[-1][0] != key:
                    runs.append((key, []))
                runs[-1][1].append(value)
            else:
                grouped[key].append(value)
        if behavior != 'classical':
            runs = sorted(grouped.items(), key=lambda item: (
                all(name in AGGREGATE_SOURCES for name in item[0][0]),
                tuple((name.casefold(), name) for name in item[0][0]), item[0][1],
            ))
        result[behavior] = [dict(sources=list(key[0]), merged=key[1], values=values) for key, values in runs]
    return result


def render_sections(sections):
    lines = []
    for section in sections:
        names = section['sources']
        title = ' / '.join(name.replace('\r', ' ').replace('\n', ' ') for name in names)
        explanation = None
        if section['merged']:
            title += ' (merged IP coverage)'
            explanation = 'No single source covers this complete range.'
        elif len(names) > 1:
            title += ' (shared sources)'
            explanation = 'Present in each listed source.'
        elif names[0] in AGGREGATE_SOURCES:
            title += ' (aggregate)'
            explanation = 'Remaining entries from a broader collection.'
        if lines:
            lines.append('')
        lines.append('  # ' + title)
        if explanation:
            lines.append('  # ' + explanation)
        lines.append(f"  # {len(section['values'])} rules")
        lines.extend('  - ' + json.dumps(value, ensure_ascii=False) for value in section['values'])
    return '\n'.join(lines) + '\n'
