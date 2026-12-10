"""Inventory predicate scoped to the stock paused tablet fixture."""
import re

ROW = re.compile(r"  Device \d+\.\d+, Port \d+(?:\.\d+)*, Speed \d+(?:\.\d+)? Mb/s, Product QEMU USB Tablet, ID: fixture-tablet")


def observed(objects, inventory, expected):
    if type(expected) is not int or expected not in (0, 1):
        return False
    if not isinstance(objects, list) or not isinstance(inventory, str):
        return False
    if any(not isinstance(obj, dict) or not isinstance(obj.get('name'), str)
           or not isinstance(obj.get('type'), str) for obj in objects):
        return False
    actual = sorted((obj['name'], obj['type']) for obj in objects)
    wanted = [('type', 'string'), ('xhci', 'child<qemu-xhci>')]
    if expected:
        wanted.append(('fixture-tablet', 'child<usb-tablet>'))
    if actual != sorted(wanted):
        return False
    if not expected:
        return inventory == ''
    lines = inventory.splitlines()
    return len(lines) == 1 and ROW.fullmatch(lines[0]) is not None
