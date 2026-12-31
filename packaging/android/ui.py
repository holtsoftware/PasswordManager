#!/usr/bin/env python3
"""Taps something on a connected Android device by its text. Usage: ui.py <text> [<seconds to wait>]"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET


def adb(*args):
    return subprocess.run(["adb", *args], capture_output=True, text=True).stdout


wanted = sys.argv[1].lower()
end = time.time() + float(sys.argv[2] if len(sys.argv) > 2 else 15)
seen = set()
width, height = map(int, re.findall(r"(\d+)x(\d+)", adb("shell", "wm", "size"))[-1])
while True:
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    xml = adb("exec-out", "cat", "/sdcard/ui.xml")
    try:
        nodes = list(ET.fromstring(xml).iter("node"))
    except ET.ParseError:
        nodes = []
    texts = [(node, text) for node in nodes for text in (node.get("text"), node.get("content-desc")) if text]
    seen.update(text for _, text in texts)
    # Exactly this text if there is one: "Add" is a button, but also in "Choose Add to save...".
    for exact in (True, False):
        for node, text in texts:
            if text.lower() == wanted if exact else wanted in text.lower():
                x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", node.get("bounds")))
                if x2 <= x1 or y2 <= y1 or not (0 <= (x1 + x2) // 2 < width and 0 <= (y1 + y2) // 2 < height):
                    continue  # hidden, or on a page that is out of view
                adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
                print(f"tapped {text!r}")
                sys.exit(0)
    if time.time() > end:
        print(f"{wanted!r} not found. On the screen: {sorted(seen)}")
        sys.exit(1)
    time.sleep(1)
