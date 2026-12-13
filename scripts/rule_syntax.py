# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Syntax shared by primary rule conversion and service coverage checks."""
import ipaddress
import re


_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def valid_domain(value):
    # ASCII labels only. Legacy single labels and IP-like domain names are valid.
    return len(value) <= 253 and all(_LABEL.fullmatch(label) for label in value.split('.'))


def valid_asn(value):
    return bool(re.fullmatch(r'[1-9][0-9]{0,9}', value)) and int(value) < 2**32


def valid_cidr(value, version):
    if not isinstance(value, str) or '%' in value or any(ch.isspace() for ch in value):
        return False
    address, _, prefix = value.partition('/')
    if not re.fullmatch(r'0|[1-9][0-9]*', prefix):
        return False
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return False
    if network.version != version:
        return False
    ip = network.network_address
    if version == 6 and ip.ipv4_mapped is not None:
        # Python versions differ in their preferred IPv4-mapped spelling.
        mapped = int(ip.ipv4_mapped)
        return address in (f'::ffff:{ip.ipv4_mapped}', f'::ffff:{mapped >> 16:x}:{mapped & 0xffff:x}')
    return address == str(ip)


def valid_domain_keyword(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9._-]+', value) is not None


def valid_process_name(value):
    return (isinstance(value, str) and bool(value) and value == value.strip()
            and not any(ch in ',/\\' or ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value))
