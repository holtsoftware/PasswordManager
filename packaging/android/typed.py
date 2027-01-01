#!/usr/bin/env python3
"""Checks that the login page has exactly this in its fields. The password shows as dots, so only its length counts.
Usage: typed.py <user> <password> < <uiautomator's XML>"""
import sys
import xml.etree.ElementTree as ET

user, password = sys.argv[1:3]
try:
    nodes = list(ET.fromstring(sys.stdin.read()).iter("node"))
except ET.ParseError:
    sys.exit("The screen can't be read")
fields = [node for node in nodes if node.get("class", "").endswith("EditText")]
users = [node.get("text") for node in fields if node.get("password") != "true"]
lengths = [len(node.get("text")) for node in fields if node.get("password") == "true"]
if users != [user] or lengths != [len(password)]:
    sys.exit(f"Typed wrong: {users}, and passwords of {lengths} characters")
