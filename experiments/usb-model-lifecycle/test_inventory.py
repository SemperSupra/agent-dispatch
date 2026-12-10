"""Offline controls for the stock paused tablet inventory predicate."""
import json
import pathlib
import sys
import unittest
import zipfile

from inventory import observed

EMPTY = [{'name': 'type', 'type': 'string'}, {'name': 'xhci', 'type': 'child<qemu-xhci>'}]
TARGET = {'name': 'fixture-tablet', 'type': 'child<usb-tablet>'}
ATTACHED = EMPTY + [TARGET]
ROW = '  Device 0.0, Port 1, Speed 480 Mb/s, Product QEMU USB Tablet, ID: fixture-tablet\r\n'


class InventoryTests(unittest.TestCase):
    def test_controls(self):
        self.assertTrue(observed(EMPTY, '', 0))
        self.assertTrue(observed(ATTACHED, ROW, 1))
        self.assertTrue(observed(ATTACHED, ROW.replace('Port 1', 'Port 2'), 1))
        for name, objects, inventory, expected in (
                ('wrong-id', ATTACHED, ROW.replace('fixture-tablet', 'other'), 1),
                ('id-suffix', ATTACHED, ROW.replace('fixture-tablet', 'fixture-tablet-2'), 1),
                ('wrong-type', EMPTY + [{**TARGET, 'type': 'child<usb-mouse>'}], ROW, 1),
                ('wrong-controller', [EMPTY[0], {'name': 'xhci', 'type': 'child<other>'}, TARGET], ROW, 1),
                ('diagnostic', ATTACHED, 'Error: QEMU USB Tablet unavailable', 1),
                ('null', ATTACHED + [None], ROW, 1),
                ('foreign-device', ATTACHED + [{'name': 'other', 'type': 'child<usb-mouse>'}], ROW, 1),
                ('duplicate-controller', ATTACHED + [EMPTY[1]], ROW, 1),
                ('extra-row', ATTACHED, ROW + ROW.replace('Tablet', 'Mouse'), 1),
                ('foreign-hmp-absent', EMPTY, ROW.replace('Tablet', 'Mouse'), 0),
                ('malformed-absent', EMPTY + [{}], '', 0),
                ('no-controller', [], '', 0),
                ('foreign-controller', EMPTY + [{'name': 'other', 'type': 'child<other>'}], '', 0),
                ('duplicate-target', ATTACHED + [TARGET], ROW, 1),
                ('missing-hmp', ATTACHED, '', 1),
                ('missing-qom', EMPTY, ROW, 1),
                ('invalid-expected', ATTACHED, ROW, True)):
            with self.subTest(case=name):
                self.assertFalse(observed(objects, inventory, expected))


def replay_archive(path):
    with zipfile.ZipFile(path) as archive:
        rows = [json.loads(line) for line in archive.read('qmp.jsonl').splitlines()]
    returns = {row['value']['id']: row['value']['return'] for row in rows
               if isinstance(row['value'], dict) and 'return' in row['value']}
    for first, second, expected in ((2, 3, 0), (5, 6, 1), (8, 9, 0), (11, 12, 1), (14, 15, 0)):
        if not observed(returns[first], returns[second], expected):
            raise ValueError(f'archived fixture pair {first}/{second} did not match')
    print('Archived model inventory: 5/5 matched')


if __name__ == '__main__':
    if len(sys.argv) > 1:
        replay_archive(pathlib.Path(sys.argv.pop(1)))
    unittest.main(verbosity=2)
