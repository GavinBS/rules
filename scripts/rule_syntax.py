# Copyright (c) 2026 Gavin
# SPDX-License-Identifier: MIT
"""Syntax shared by primary rule conversion and service coverage checks."""
import re


_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def valid_domain(value):
    # ASCII labels only. Legacy single labels and IP-like domain names are valid.
    return len(value) <= 253 and all(_LABEL.fullmatch(label) for label in value.split('.'))


def valid_asn(value):
    return bool(re.fullmatch(r'[1-9][0-9]{0,9}', value)) and int(value) < 2**32
