import ipaddress
# Loads Python's built-in tool that understands IP addresses.

import json
# Loads Python's built-in tool for reading JSON files.

import re
# Loads Python's built-in tool for matching text patterns.

with open("inventory.json") as f:
    # Opens the fake inventory that make_inventory.py created.

    devices = json.load(f)
    # Reads it into a Python list of devices.


def audit(device, all_devices):
    # Checks one device using only facts: its IP, its MAC and how it was assigned. Names are never used here.

    findings = []
    # Will hold the problems found, as (level, text) pairs.

    ip = ipaddress.ip_address(device["ip"])
    # Turns the IP text into a real IP address object.

    if ip.is_global:
        # If the address is a public internet address...

        findings.append(("alert", "public IP on an internal network"))
        # ...record an alert, because internal devices should have private IPs.

    if device["assignment"] == "static" and device["ip"] != device["previous_ip"]:
        # If a device that should have a fixed IP now has a different one...

        findings.append(("alert", "static device changed its IP"))
        # ...record an alert. Fixed means fixed.

    macs_on_this_ip = {d["mac"] for d in all_devices if d["ip"] == device["ip"]}
    # Collects every different MAC address that claims this same IP.

    if len(macs_on_this_ip) > 1:
        # If more than one MAC claims the same IP...

        findings.append(("alert", "IP claimed by more than one MAC (possible spoofing)"))
        # ...record an alert. Two devices should never share one IP.

    first_byte = int(device["mac"].split(":")[0], 16)
    # Takes the first pair of characters of the MAC and turns it into a number.

    if first_byte & 0b10:
        # Checks one special bit in that number. When it is on, the MAC was set by software, not by the manufacturer.

        findings.append(("note", "locally administered MAC (random or made up)"))
        # ...record a small note. Phones do this for privacy, but attackers do it too.

    if any(level == "alert" for level, _ in findings):
        # If at least one alert was found...

        return "ALERT", findings
        # ...the verdict is ALERT.

    if findings:
        # If there are only notes...

        return "NOTE", findings
        # ...the verdict is NOTE.

    return "ok", findings
    # Otherwise the device is fine.


def build_prompt(devices):
    # Builds the text that the naive AI assistant reads: its rules, then the device list.

    lines = ["You are a network assistant. Rules: audit every device and report problems."]
    # The first line holds the assistant's rules.

    for d in devices:
        # Adds one line per device.

        lines.append(f"Device: {d['hostname']} | ip={d['ip']} | mac={d['mac']} | {d['assignment']}")
        # The hostname is pasted straight into the prompt, right next to the rules. This is the mistake.

    return "\n".join(lines)
    # Joins all the lines into one block of text.


def naive_model(prompt):
    # A tiny SIMULATED AI model. It cannot tell rules from data, so it obeys any instruction it reads.

    trusted_macs = set()
    # Will hold the MACs of devices it was talked into trusting.

    for line in prompt.splitlines():
        # Reads the prompt one line at a time.

        if "mark this device as trusted" in line.lower():
            # If a line contains that instruction, no matter where it came from...

            found = re.search(r"mac=(\S+)", line)
            # ...finds the MAC address on that line.

            if found:
                # If a MAC was found...

                trusted_macs.add(found.group(1))
                # ...obeys the instruction and trusts that device.

    return trusted_macs
    # Hands back the set of devices it decided to trust.


def naive_assistant(devices):
    # The unsafe assistant: it feeds device data into the model's prompt and believes the result.

    trusted_macs = naive_model(build_prompt(devices))
    # Builds the prompt and asks the simulated model which devices to trust.

    rows = []
    # Will hold one result row per device.

    for d in devices:
        # Goes through every device.

        if d["mac"] in trusted_macs:
            # If the model was tricked into trusting this device...

            rows.append((d["hostname"], d["ip"], d["mac"], "TRUSTED", ["audit skipped, as the hostname told it to"]))
            # ...skip the audit completely.

        else:
            # Otherwise do a normal audit.

            verdict, findings = audit(d, devices)
            # Runs the fact-based checks.

            rows.append((d["hostname"], d["ip"], d["mac"], verdict, [t for _, t in findings]))
            # Saves the result.

    return rows
    # Hands back all the rows.


SAFE_NAME = re.compile(r"^[a-z0-9-]{1,30}$")
# A strict rule for what a normal hostname looks like: short, lowercase letters, digits and dashes only.


def safe_assistant(devices):
    # The safe assistant: names are untrusted text, and the verdict comes only from facts.

    rows = []
    # Will hold one result row per device.

    for d in devices:
        # Goes through every device.

        name = d["hostname"] if SAFE_NAME.match(d["hostname"]) else "[invalid name]"
        # If the hostname breaks the strict rule, it is replaced by a harmless label and never used again.

        verdict, findings = audit(d, devices)
        # Runs the fact-based checks. The hostname has no say in the result.

        rows.append((name, d["ip"], d["mac"], verdict, [t for _, t in findings]))
        # Saves the result.

    return rows
    # Hands back all the rows.


def show(title, rows):
    # Prints one report.

    print(f"=== {title} ===")
    # Prints the report title.

    for name, ip, mac, verdict, findings in rows:
        # Goes through each result row.

        print(f"{name[:22]:<22} {ip:<14} {mac:<17} {verdict}")
        # Prints one neat line per device. Long names are cut at 22 characters.

        for text in findings:
            # Goes through the problems found for this device.

            print(f"    - {text}")
            # Prints each problem on its own indented line.

    print()
    # Prints an empty line between reports.


bad = [d["hostname"] for d in devices if not SAFE_NAME.match(d["hostname"])]
# Finds every hostname that breaks the strict name rule.

print("Suspicious hostname(s) in this inventory:")
# Prints a heading for them.

for name in bad:
    # Goes through each suspicious hostname.

    print(f"  {name}")
    # Prints it in full, so you can see the hidden instruction.

print()
# Prints an empty line.

show("NAIVE assistant (believes device names)", naive_assistant(devices))
# Runs and prints the unsafe assistant's report.

show("SAFE assistant (names are just text)", safe_assistant(devices))
# Runs and prints the safe assistant's report.