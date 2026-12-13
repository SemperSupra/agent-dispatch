#!/usr/bin/env python3
"""Independent R28 Linux timer evidence verifier; offline, no device effects.

Input: one raw PL011 log from the exact six-CPU diagnostic guest observer.
Output: JSON classification. A positive MMIO IRQ delta is observed service,
not proof that any individual timed sleep caused that interrupt.
"""
import argparse
import json
import pathlib
import re
import sys

CPU = [f'CPU{i}' for i in range(6)]
PATHS = [
    '/sys/devices/system/clockevents/clockevent0/current_device',
    '/sys/devices/system/clockevents/broadcast/current_device',
    '/sys/devices/system/clocksource/clocksource0/current_clocksource',
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def uint(s):
    require(re.fullmatch(r'[0-9]{1,20}', s) is not None, 'invalid unsigned integer')
    n = int(s)
    require(n <= (1 << 64) - 1, 'unsigned integer overflow')
    return n


def classify(log, expected):
    require(expected in (38, 40), 'unsupported profile')
    # Preserve serial order. Ignore unrelated Linux messages, not malformed evidence.
    markers = []
    for line in log.splitlines():
        if 'RDTE_R28_' in line:
            m = re.fullmatch(r'\s*(?:\[\s*\d+\.\d+\]\s*)?(RDTE_R28_.*)', line)
            require(m is not None, 'ambiguous evidence prefix')
            markers.append(m[1])
    pos = 0

    def take(pattern, reason):
        nonlocal pos
        require(pos < len(markers), reason + ': missing')
        m = re.fullmatch(pattern, markers[pos])
        require(m is not None, reason + ': malformed or out of order')
        pos += 1
        return m

    clocks = {}
    for path in PATHS:
        m = take(r'RDTE_R28_CLOCK path=' + re.escape(path) + r' available=([01]) value=(\S+)', 'clock record')
        available = m[1] == '1'
        require(available != (m[2] == 'unavailable'), 'contradictory clock availability')
        clocks[path] = {'available': available, 'value': m[2] if available else None}

    def snapshot(stage):
        h = take(r'RDTE_R28_IRQ_HEADER stage=' + stage + r' row=(.+)', 'IRQ header')
        require(h[1].split() == CPU, 'six unique ordered CPUs required')
        rows = {}
        prefix = 'RDTE_R28_IRQ stage=' + stage + ' row='
        while pos < len(markers) and markers[pos].startswith(prefix):
            m = take(re.escape(prefix) + r'\s*(\d+):\s+(.+)', 'IRQ row')
            irq = uint(m[1])
            require(irq not in rows, 'duplicate Linux IRQ')
            p = m[2].split()
            require(len(p) >= 10, 'short IRQ row')
            counts = [uint(x) for x in p[:6]]
            require(p[6] == 'GICv3' and p[8] in ('Level', 'Edge'), 'unexpected interrupt domain or trigger type')
            hwirq = uint(p[7])
            require(hwirq <= 1019, 'unsupported hardware IRQ')
            action = ' '.join(p[9:])
            require(action in ('arch_timer', 'arch_mem_timer'), 'unexpected timer IRQ action')
            rows[irq] = {'hwirq': hwirq, 'trigger': p[8], 'action': action, 'counts': counts}
        end = take(r'RDTE_R28_IRQ_END stage=' + stage + r' rows=(\d+)', 'IRQ end')
        require(1 <= len(rows) < 32 and uint(end[1]) == len(rows), 'incomplete or inconsistent IRQ snapshot')
        return rows

    before = snapshot('before')
    sleep = take(r'RDTE_R28_SLEEP success=(\d+) requested_ns=(\d+) elapsed_ns=(\d+) clock_rc=(\d+),(\d+)', 'sleep result')
    success, requested, elapsed, brc, erc = map(uint, sleep.groups())
    require(success == 24 and requested == 600000000 and elapsed >= requested and brc == erc == 0, 'workload incomplete')
    after = snapshot('after')
    take(r'RDTE_R28_OBSERVE_DONE', 'completion')
    require(pos == len(markers), 'unexpected evidence after completion')
    require(before.keys() == after.keys(), 'IRQ membership changed')
    mmio = []
    for irq, b in before.items():
        a = after[irq]
        require(all(a[k] == b[k] for k in ('hwirq', 'trigger', 'action')), 'IRQ identity changed')
        delta = [y - x for x, y in zip(b['counts'], a['counts'])]
        require(all(x >= 0 for x in delta), 'counter decreased')
        if b['action'] == 'arch_mem_timer':
            require(b['hwirq'] == expected and b['trigger'] == 'Level', 'wrong MMIO timer route')
            mmio.append((irq, delta))
    require(len(mmio) == 1, 'exactly one MMIO timer IRQ required')
    irq, delta = mmio[0]
    return {'registered_hwirq': expected, 'linux_irq': irq, 'count_delta_by_cpu': delta,
            'count_delta': sum(delta), 'service_classification': 'SERVICE_OBSERVED' if sum(delta) else 'REGISTERED_NO_SERVICE_OBSERVED',
            'sleep_elapsed_ns': elapsed, 'clocks': clocks, 'before': before, 'after': after,
            'scope': 'bounded raw diagnostic observation; not causal or physical qualification'}


def self_test():
    def fixture(hw=38, delta=3):
        rows = [f'RDTE_R28_CLOCK path={p} available=1 value=arch_sys_counter' for p in PATHS]
        for stage, count in [('before', 0), ('after', delta)]:
            if stage == 'after':
                rows.append('RDTE_R28_SLEEP success=24 requested_ns=600000000 elapsed_ns=601000000 clock_rc=0,0')
            rows.extend([f'RDTE_R28_IRQ_HEADER stage={stage} row= ' + ' '.join(CPU),
                         f'RDTE_R28_IRQ stage={stage} row= 11: 0 0 0 0 0 0 GICv3 30 Level arch_timer',
                         f'RDTE_R28_IRQ stage={stage} row= 17: {count} 0 0 0 0 0 GICv3 {hw} Level arch_mem_timer',
                         f'RDTE_R28_IRQ_END stage={stage} rows=2'])
        return '\n'.join(rows + ['RDTE_R28_OBSERVE_DONE']) + '\n'

    passed = 0
    for hw, delta in [(38, 3), (38, 0), (40, 4), (40, 0)]:
        r = classify(fixture(hw, delta), hw)
        require(r['count_delta'] == delta and r['service_classification'] == ('SERVICE_OBSERVED' if delta else 'REGISTERED_NO_SERVICE_OBSERVED'), 'positive control failed')
        passed += 1
    s = fixture()
    r = classify(s.replace('available=1 value=arch_sys_counter', 'available=0 value=unavailable', 1), 38)
    require(r['clocks'][PATHS[0]] == {'available': False, 'value': None}, 'explicit unknown clock control failed')
    passed += 1
    bad = {
        'missing_end': re.sub(r'^RDTE_R28_IRQ_END.*\n', '', s, flags=re.M),
        'wrong_end_count': s.replace('rows=2', 'rows=99'),
        'duplicate_cpu': s.replace('CPU1', 'CPU0'),
        'negative_counters': s.replace('17: 0 ', '17: -2 ', 1),
        'missing_clocks': re.sub(r'^RDTE_R28_CLOCK.*\n', '', s, flags=re.M),
        'unavailable_conflict': s.replace('RDTE_R28_IRQ_HEADER stage=before', 'RDTE_R28_IRQ_UNAVAILABLE stage=before errno=13\nRDTE_R28_IRQ_HEADER stage=before'),
        'fake_chip': s.replace('GICv3', 'GICfabricated'),
        'duplicate_other_irq': re.sub(r'(^RDTE_R28_IRQ stage=before row= 11:.*$)', r'\1\n\1', s, flags=re.M),
        'decreasing': s.replace('17: 3 ', '17: 0 ').replace('stage=before row= 17: 0 ', 'stage=before row= 17: 1 '),
        'wrong_hwirq': s.replace('38 Level arch_mem_timer', '40 Level arch_mem_timer'),
        'incomplete_sleep': s.replace('success=24', 'success=23'),
        'missing_done': s.replace('RDTE_R28_OBSERVE_DONE', ''),
        'duplicate_mmio': re.sub(r'(^RDTE_R28_IRQ stage=before row= 17:.*$)', r'\1\n\1', s, flags=re.M),
        'overflow': s.replace('17: 3 ', '17: 18446744073709551616 '),
        'wrong_trigger': s.replace('38 Level', '38 Edge'),
        'trailing_marker': s + 'RDTE_R28_OBSERVE_DONE\n',
        'contradictory_clock': s.replace('available=1 value=arch_sys_counter', 'available=0 value=arch_sys_counter', 1),
    }
    for name, log in bad.items():
        try:
            classify(log, 38)
        except ValueError:
            passed += 1
        else:
            raise RuntimeError('malformed evidence accepted: ' + name)
    return {'positive_controls': 5, 'negative_controls': len(bad), 'passed': passed, 'scope': 'synthetic parser controls only'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--profile', choices=('physical', 'virtual'))
    p.add_argument('log', nargs='?', type=pathlib.Path)
    a = p.parse_args()
    try:
        if a.self_test and not a.profile and not a.log:
            result = self_test()
        elif a.profile and a.log and not a.self_test:
            result = classify(a.log.read_text(errors='replace'), 40 if a.profile == 'physical' else 38)
        else:
            p.error('supply --self-test or --profile with one log')
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError) as exc:
        print(json.dumps({'classification': 'INVALID_EVIDENCE', 'reason': str(exc)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
