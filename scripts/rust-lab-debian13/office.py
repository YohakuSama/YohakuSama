#!/usr/bin/env python3
"""Create an office profile from the installed Rust lab; do not touch services."""
import copy
import os
import stat
import tempfile
from pathlib import Path

import yaml

SOURCE = Path('/root/mihomo-pq-lab-client.yaml')
OUTPUT = Path('/root/mihomo-pq-office-client.yaml')
NODE = 'AnyTLS-Rust'


def build(original):
    if not isinstance(original, dict):
        raise ValueError('Expected a YAML mapping')
    nodes = original.get('proxies')
    groups = original.get('proxy-groups')
    if not isinstance(nodes, list) or not isinstance(groups, list):
        raise ValueError('Missing proxies or proxy-groups')
    if any(not isinstance(x, dict) or not isinstance(x.get('name'), str)
           for x in nodes + groups):
        raise ValueError('Invalid node or group')
    names = [x['name'] for x in nodes + groups]
    if len(set(names)) != len(names):
        raise ValueError('Duplicate node or group names')
    if not {'VLESS-PQ', 'HY2-PQ', NODE, 'ShadowQUIC-Rust'} <= {x['name'] for x in nodes}:
        raise ValueError('Expected four installed nodes')
    anytls = next(x for x in nodes if x['name'] == NODE)
    if anytls.get('type') != 'anytls' or anytls.get('udp') is not True:
        raise ValueError('Installed AnyTLS node does not advertise UDP relay')
    result = copy.deepcopy(original)
    for name in ('Reliable', 'Datagram'):
        matches = [x for x in result['proxy-groups'] if x['name'] == name]
        if len(matches) != 1:
            raise ValueError('Missing group: ' + name)
        group = matches[0]
        choices = group.get('proxies')
        if (group.get('type') != 'select' or not isinstance(choices, list)
                or not choices or any(not isinstance(x, str) for x in choices)
                or group.get('use') or group.get('include-all')
                or group.get('include-all-proxies') or group.get('include-all-providers')):
            raise ValueError('Expected an explicit select group: ' + name)
        group['proxies'] = [NODE] + [x for x in choices if x != NODE]
    # Prove that no other profile settings or nodes were changed.
    check = copy.deepcopy(result)
    for name in ('Reliable', 'Datagram'):
        next(x for x in check['proxy-groups'] if x['name'] == name)['proxies'] = next(
            x for x in original['proxy-groups'] if x['name'] == name)['proxies']
    if check != original:
        raise ValueError('Unexpected profile change')
    return result


def publish(source, output):
    raw = source.read_bytes()
    original = yaml.safe_load(raw)
    result = build(original)
    data = yaml.safe_dump(result, sort_keys=False, allow_unicode=True).encode('utf-8')
    if yaml.safe_load(data) != result:
        raise ValueError('Generated YAML round-trip mismatch')
    if source.read_bytes() != raw:
        raise ValueError('Source changed during processing; retry')
    fd, path = tempfile.mkstemp(prefix='.mihomo-pq-office-', dir=output.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(path, output)
        except FileExistsError:
            info = output.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or output.read_bytes() != data):
                raise ValueError('Output already exists and differs or is unsafe; no overwrite')
    finally:
        os.unlink(path)


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Run as root on the VPS')
    try:
        publish(SOURCE, OUTPUT)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        # YAML parse exceptions can contain credential-bearing excerpts.
        if isinstance(exc, yaml.YAMLError):
            raise SystemExit('Invalid YAML; no profile published') from None
        raise SystemExit(str(exc)) from None
    print('Office profile ready: ' + str(OUTPUT))
    print('Reliable and Datagram default to AnyTLS-Rust; other options retained.')
