#!/usr/bin/env python3
"""PKA Score Inspector - read a Packet Tracer activity's grading key and
generate the IOS commands that satisfy it.

Everything here is deterministic Python: no AI, no network access, no
third-party Python packages. The only native piece is the Twofish library
that ships with the decoder.

Usage:
    python pka_score.py [activity.pka|.pkt] [options]

    With no file argument the tool opens a file picker. With a file argument
    it loads the activity, shows a summary, and asks what you want to see.

Options:
    --mode {score,commands,all,locks,guide,graded,minimal,scorewalk}
                                     skip the interactive menu
    --outdir DIR                  where to create <name>_report
    --no-pause                    never wait for Enter (scripting)
    --quiet                       write files without console output
"""
from __future__ import annotations

import argparse
import binascii
import difflib
import html
import json
import os
import re
import shutil
import sys
import textwrap
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

APP_NAME = "PKA Score Inspector"
APP_VERSION = "1.7.0"
WIDTH = 78

HERE = Path(__file__).resolve().parent


# --------------------------------------------------------------------------
# Console helpers
# --------------------------------------------------------------------------
def _ansi_ok() -> bool:
    if "NO_COLOR" in os.environ:
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes

            handle = ctypes.windll.kernel32.GetStdHandle(-11)
            ctypes.windll.kernel32.SetConsoleMode(handle, 7)
        except Exception:
            return False
    return True


_COLOR = _ansi_ok()


class C:
    RESET = "\033[0m" if _COLOR else ""
    BOLD = "\033[1m" if _COLOR else ""
    DIM = "\033[2m" if _COLOR else ""
    CYAN = "\033[36m" if _COLOR else ""
    GREEN = "\033[32m" if _COLOR else ""
    YELLOW = "\033[33m" if _COLOR else ""
    RED = "\033[31m" if _COLOR else ""


def heading(text: str) -> None:
    print()
    print(f"  {C.CYAN}{'=' * (WIDTH - 2)}{C.RESET}")
    print(f"  {C.BOLD}{text}{C.RESET}")
    print(f"  {C.CYAN}{'=' * (WIDTH - 2)}{C.RESET}")


def section(text: str) -> None:
    print()
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")
    print(f"  {C.BOLD}{text}{C.RESET}")
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")


def wrap(text: str, indent: int = 2, width: int = WIDTH) -> str:
    return textwrap.fill(
        " ".join(text.split()),
        width=width,
        initial_indent=" " * indent,
        subsequent_indent=" " * indent,
    )


def print_two_col(left: str, right: str, left_width: int = 44, indent: str = "    ") -> None:
    if len(left) <= left_width:
        prefix = f"{indent}{left:<{left_width}}  "
        chunks = textwrap.wrap(right, width=max(20, WIDTH - len(prefix))) or [""]
        print(prefix + chunks[0])
        for chunk in chunks[1:]:
            print(" " * len(prefix) + chunk)
    else:
        print(f"{indent}{left}")
        prefix = " " * (len(indent) + left_width + 2)
        for chunk in textwrap.wrap(right, width=max(20, WIDTH - len(prefix))):
            print(prefix + chunk)


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            if unit == "B":
                return f"{size:.0f} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def pause() -> None:
    try:
        input(f"\n  {C.DIM}Press Enter to close...{C.RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def banner() -> None:
    print()
    print(f"  {C.CYAN}{'=' * (WIDTH - 2)}{C.RESET}")
    print(f"  {C.BOLD}PKA SCORE INSPECTOR{C.RESET}  {C.DIM}v{APP_VERSION}{C.RESET}")
    print(
        f"  {C.DIM}Read the grading key. Generate the IOS answers. "
        f"No AI, no uploads.{C.RESET}"
    )
    print(f"  {C.CYAN}{'=' * (WIDTH - 2)}{C.RESET}")


def choose_file() -> str | None:
    """Open a file picker. Return None if the user cancels.

    Tkinter ships with the python.org Windows installer. If it is missing,
    fall back to the old drag-and-paste prompt.
    """
    try:
        import tkinter as tk
        from tkinter import filedialog
    except Exception:
        tk = None

    if tk is not None:
        root = None
        try:
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            root.update()
            path = filedialog.askopenfilename(
                parent=root,
                title="Select a Packet Tracer activity",
                filetypes=[
                    ("Packet Tracer activities", "*.pka *.pkt"),
                    ("Packet Tracer activity (.pka)", "*.pka"),
                    ("Packet Tracer topology (.pkt)", "*.pkt"),
                    ("All files", "*.*"),
                ],
            )
            root.destroy()
            return path or None
        except Exception:
            if root is not None:
                try:
                    root.destroy()
                except Exception:
                    pass

    print()
    print(
        wrap(
            "Drag a .pka or .pkt file onto this window and press Enter, or "
            "paste its full path below."
        )
    )
    try:
        value = input("  File: ").strip().strip('"')
    except EOFError:
        return None
    return value or None


class ToolError(Exception):
    """A problem we can explain to the user without a traceback."""


# --------------------------------------------------------------------------
# Locate and import the decryptor
# --------------------------------------------------------------------------
_DECODER = None


def _load_decoder():
    global _DECODER
    if _DECODER is not None:
        return _DECODER

    candidates = [
        HERE / "vendor",
        HERE / "cisco-pka-to-xml",
        HERE,
        HERE.parent / "vendor",
        HERE.parent / "cisco-pka-to-xml",
        HERE.parent,
    ]
    found = None
    for d in candidates:
        if (d / "pka2xml" / "__init__.py").exists():
            found = d
            sys.path.insert(0, str(d))
            break
    if found is None:
        raise ToolError(
            "Could not find the pka2xml decoder.\n"
            "  Expected it in: vendor/pka2xml/ next to this script.\n"
            "  If you cloned the project, make sure the vendor folder is present."
        )

    try:
        import pka2xml  # type: ignore

        _DECODER = (pka2xml.decrypt_pka, pka2xml.PkaError)
    except Exception as exc:
        raise ToolError(
            "Could not load the pka2xml decoder.\n"
            f"  Location: {found}\n"
            f"  Detail  : {exc}\n"
            "  On Windows the vendored libtwofish.dll must sit next to "
            "pka2xml/__init__.py."
        ) from exc
    return _DECODER


# --------------------------------------------------------------------------
# Decode + sanitise
# --------------------------------------------------------------------------
def decode_file(path: Path) -> str:
    decrypt_pka, pka_error = _load_decoder()
    try:
        raw = decrypt_pka(path.read_bytes())
    except pka_error as exc:
        raise ToolError(f"Could not decrypt {path.name}: {exc}") from exc
    text = raw.decode("utf-8", errors="replace")
    # Packet Tracer stores a few raw binary bytes inside attributes (the
    # activity password blob). Strip characters that are illegal in XML.
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)


XML_SANITIZED = False

# Raw control bytes (banner motd uses ^C as its delimiter) make the XML
# inside some modern .pka files non-well-formed. Replace them before
# parsing; the flag surfaces a warning in the console card.
_CONTROL_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")


def parse_xml(text: str) -> ET.Element:
    global XML_SANITIZED
    if _CONTROL_CHARS.search(text):
        text = _CONTROL_CHARS.sub(" ", text)
        XML_SANITIZED = True
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        # Fall back: keep only the two sections we need.
        chunks = []
        for tag in ("COMPARISONS", "PACKETTRACER5_ACTIVITY"):
            m = re.search(rf"<{tag}[ >].*?</{tag}>", text, re.S)
            if m:
                chunks.append(m.group(0))
        for chunk in chunks:
            try:
                return ET.fromstring(chunk)
            except ET.ParseError:
                continue
        raise ToolError("Could not parse the decrypted XML.")


# --------------------------------------------------------------------------
# Grading tree
# --------------------------------------------------------------------------
class Check:
    __slots__ = ("section", "path", "points", "component", "value", "check_type")

    def __init__(self, section, path, points, component, value, check_type="2"):
        self.section = section
        self.path = path
        self.points = points
        self.component = component
        self.value = value
        self.check_type = check_type

    @property
    def graded(self) -> bool:
        """Packet Tracer's official checkType enum (Tree_Node API):
        0=Blank (not assessed), 1=Half (container with mixed children),
        2=Full (a graded item). Only Full leaves are scored."""
        return self.check_type == "2"

    @property
    def name(self) -> str:
        return self.path[-1] if self.path else ""


def _pts(node) -> int:
    text = (node.findtext("POINTS") or "").strip()
    return int(text) if text.isdigit() else 0


def collect_checks(root: ET.Element):
    comp = root.find(".//COMPARISONS")
    if comp is None:
        return [], []

    sections = []
    checks = []
    top = comp.find("NODE")
    if top is None:
        return [], []

    for sec in [c for c in top if c.tag == "NODE"]:
        sec_name = (sec.findtext("NAME") or "").strip()
        sections.append(sec_name)

        def walk(node, parents):
            kids = [c for c in node if c.tag == "NODE"]
            name = (node.findtext("NAME") or "").strip()
            path = parents + [name]
            if kids:
                for kid in kids:
                    walk(kid, path)
                return
            points = _pts(node)
            if points <= 0:
                return
            name_node = node.find("NAME")
            value = name_node.attrib.get("nodeValue", "") if name_node is not None else ""
            component = (node.findtext("COMPONENTS") or "").strip()
            check_type = (
                name_node.attrib.get("checkType", "2")
                if name_node is not None
                else "2"
            )
            checks.append(Check(sec_name, path, points, component, value, check_type))

        walk(sec, [])

    return sections, checks


def grading_scope(root: ET.Element):
    """Which grading branches Check Results actually scores.

    checkType is Packet Tracer's official grade flag on every NAME node
    (PT Extensions API Tree_Node): 0=Blank (not assessed), 1=Half (a
    container with a mix of assessed and unassessed children), 2=Full
    (a graded item). The graded set is therefore exactly the leaves
    with checkType="2" - branch heads are containers, never score.
    Verified against live Check Results runs (a two-device paste scored
    100% on a file whose raw tree held ~18k points) and against the
    official Activity Wizard documentation.
    """
    comp = root.find(".//COMPARISONS")
    if comp is None:
        return {}
    top = comp.find("NODE")
    if top is None:
        return {}
    scope = {}
    for sec in [c for c in top if c.tag == "NODE"]:
        name = (sec.findtext("NAME") or "").strip()
        head = sec.find("NAME")
        check_type = head.attrib.get("checkType", "1") if head is not None else "1"
        points = 0
        checks = 0
        stack = [sec]
        while stack:
            node = stack.pop()
            kids = [c for c in node if c.tag == "NODE"]
            if kids:
                stack.extend(kids)
                continue
            pts = _pts(node)
            if pts <= 0:
                continue
            nm = node.find("NAME")
            leaf_ct = nm.attrib.get("checkType", "2") if nm is not None else "2"
            if leaf_ct == "2":
                points += pts
                checks += 1
        scope[name] = {
            "check_type": check_type,
            "graded": checks > 0,
            "points": points,
            "checks": checks,
        }
    return scope


class Analysis:
    def __init__(self, root: ET.Element, pka: Path, version: str):
        self.pka = pka
        self.version = version
        self.sections, self.checks = collect_checks(root)
        self.total = sum(c.points for c in self.checks)
        self.graded_points = sum(c.points for c in self.checks if c.graded)
        self.graded_checks = sum(1 for c in self.checks if c.graded)
        self.ref_points = self.total - self.graded_points
        self.by_comp = {}
        self.by_sec = {}
        for check in self.checks:
            self.by_comp[check.component] = (
                self.by_comp.get(check.component, 0) + check.points
            )
            self.by_sec[check.section] = self.by_sec.get(check.section, 0) + check.points


# --------------------------------------------------------------------------
# Running configs / snapshots
# --------------------------------------------------------------------------
class Device:
    __slots__ = ("name", "model", "lines", "startup")

    def __init__(self, name, model, lines, startup=None):
        self.name = name
        self.model = model
        self.lines = lines
        self.startup = startup or []


def collect_snapshots(root: ET.Element):
    snapshots = []
    for block in root.iter("PACKETTRACER5"):
        devices = {}
        for dev in block.iter("DEVICE"):
            engine = dev.find("ENGINE")
            if engine is None:
                continue
            name = (engine.findtext("NAME") or "").strip()
            type_node = engine.find("TYPE")
            model = type_node.attrib.get("model", "") if type_node is not None else ""
            running = engine.find("RUNNINGCONFIG")
            lines = []
            if running is not None:
                lines = [
                    line.text if line.text is not None else ""
                    for line in running.findall("LINE")
                ]
            startup = engine.find("STARTUPCONFIG")
            startup_lines = []
            if startup is not None:
                startup_lines = [
                    line.text if line.text is not None else ""
                    for line in startup.findall("LINE")
                ]
            devices[name] = Device(name, model, lines, startup_lines)
        if devices:
            snapshots.append(devices)
    return snapshots


def collect_endpoint_settings(root: ET.Element):
    """IP / mask / gateway for PCs, servers, switches (last snapshot wins)."""
    out = {}
    snapshots = list(root.iter("PACKETTRACER5"))
    if not snapshots:
        return out
    for dev in snapshots[-1].iter("DEVICE"):
        engine = dev.find("ENGINE")
        if engine is None:
            continue
        name = (engine.findtext("NAME") or "").strip()
        type_node = engine.find("TYPE")
        model = type_node.attrib.get("model", "") if type_node is not None else ""
        if not model:
            continue
        info = {"model": model, "ports": []}
        # PT 9 grades the Default Gateway from ENGINE>GATEWAY (the Desktop
        # field); PORT_GATEWAY is the per-port value the grader ignores.
        gateway = (engine.findtext("GATEWAY") or "").strip()
        dns_client = engine.find("DNS_CLIENT")
        info["dns"] = (
            (dns_client.findtext("SERVER_IP") or "").strip()
            if dns_client is not None
            else ""
        )
        index = 0
        for port in engine.iter("PORT"):
            port_ip = (port.findtext("IP") or "").strip()
            if port_ip in ("", "0.0.0.0"):
                index += 1
                continue
            index += 1
            label = {1: "FastEthernet0", 2: "Bluetooth"}.get(index, f"Port {index}")
            info["ports"].append(
                {
                    "name": label,
                    "ip": port_ip,
                    "mask": (port.findtext("SUBNET") or "").strip(),
                    "gw": gateway or (port.findtext("PORT_GATEWAY") or "").strip(),
                }
            )
        if info["ports"]:
            out[name] = info
    return out


def collect_pdus(root: ET.Element):
    ref = {}
    for dev in root.iter("DEVICE"):
        engine = dev.find("ENGINE")
        if engine is None:
            continue
        name = (engine.findtext("NAME") or "").strip()
        for tag in ("SAVE_REF_ID", "ID"):
            value = engine.findtext(tag)
            if value:
                ref[value.strip()] = name
        for key, value in engine.attrib.items():
            if "ref" in key.lower():
                ref[value] = name

    pdus = []
    blocks = list(root.iter("PACKETTRACER5"))
    for block_index, block in enumerate(blocks):
        block_label = "start"
        if len(blocks) > 1 and block_index == len(blocks) - 1:
            block_label = "answer"
        elif block_index > 0:
            block_label = f"snapshot {block_index + 1}"
        for scenario in block.iter("SCENARIO"):
            for pdu in scenario.findall("PDU"):
                src = (pdu.findtext("SOURCE") or "").strip()
                dest = pdu.find("DESTINATION")
                dst = dest.attrib.get("device", "") if dest is not None else ""
                ip_node = pdu.find(".//DSTADDR")
                dst_ip = (ip_node.text or "").strip() if ip_node is not None else ""
                points_text = pdu.findtext("POINTS") or "0"
                condition = (pdu.findtext("TEST_CONDITION") or "").strip()
                pdus.append(
                    {
                        "src": ref.get(src, src),
                        "dst": ref.get(dst, dst),
                        "dstip": dst_ip,
                        "points": int(points_text)
                        if points_text.strip().isdigit()
                        else 0,
                        "block": block_label,
                        "condition": condition,
                        "graded": condition not in ("", "0"),
                    }
                )
    return pdus


# --------------------------------------------------------------------------
# Device locks + the stored CLI command log
# --------------------------------------------------------------------------
def collect_locks(root: ET.Element):
    """Tab locks from the activity's locking tree + per-device lock flags.

    Returns (per_device, engines, info); info carries the tree's enabled
    flag and the activity-wide (non per-device) locks."""
    per_device = {}
    global_locks = []
    enabled = None

    for lt in root.iter("LOCKINGTREE"):
        raw = (lt.attrib.get("enabled") or "").strip().lower()
        if raw in ("yes", "no"):
            enabled = raw == "yes"
        def walk(node, path):
            here = path + [(node.findtext("ID") or "").strip()]
            kids = node.findall("NODE")
            if not kids and node.attrib.get("on") == "yes":
                if len(here) >= 5 and here[2] == "Existing Devices":
                    per_device.setdefault(here[3], set()).add(here[4])
                elif len(here) >= 3:
                    global_locks.append(" > ".join(here[2:]))
            for kid in kids:
                walk(kid, here)

        for node in lt.findall("NODE"):
            walk(node, [])

    engines = {}
    for dev in root.iter("DEVICE"):
        eng = dev.find("ENGINE")
        if eng is None:
            continue
        name = (eng.findtext("NAME") or "").strip()
        ls = eng.find(".//LOCK_SETTINGS")
        flags = None
        if ls is not None:
            flags = {
                "dlock": (ls.findtext("DLOCK") or "").strip(),
                "lock": (ls.findtext("LOCK") or "").strip(),
                "passwd": bool((ls.findtext("PASSWD") or "").strip()),
            }
        if name:
            engines[name] = flags

    return per_device, engines, {"enabled": enabled, "global": sorted(set(global_locks))}


def collect_command_log(root: ET.Element):
    """The COMMAND_LOGS section Packet Tracer saves inside the activity.

    Every entry is one hex-encoded record: date, device, prompt, and the
    exact text typed into a CLI tab, separated by NUL bytes."""
    sections = list(root.iter("COMMAND_LOGS"))
    if not sections:
        return {
            "count": 0, "devices": {}, "first": None, "last": None,
            "unread": 0,
        }
    entries = [e for sec in sections for e in sec.findall("LOG_ENTRY")]
    per_device = {}
    times = []
    unread = 0
    for entry in entries:
        try:
            parts = binascii.unhexlify((entry.text or "").strip()).split(b"\x00")
            parts = [p.decode("utf-8", "replace") for p in parts]
        except ValueError:
            unread += 1
            continue
        if len(parts) >= 2:
            per_device[parts[1]] = per_device.get(parts[1], 0) + 1
        if parts:
            for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b  %d %H:%M:%S %Y"):
                try:
                    times.append(datetime.strptime(parts[0], fmt))
                    break
                except ValueError:
                    pass
    return {
        "count": len(entries),
        "devices": per_device,
        "first": min(times) if times else None,
        "last": max(times) if times else None,
        "unread": unread,
    }


def snapshot_match_score(snapshot, checks) -> int:
    """How many graded expected values are present in this snapshot's configs.

    This is a much better signal than "which snapshot changed the most",
    because Packet Tracer does not guarantee that the starting config is the
    first snapshot. Some activities store the answer first and the blank
    starting config later.
    """
    blobs = {
        name: "\n".join(" ".join(line.split()).lower() for line in dev.lines)
        for name, dev in snapshot.items()
    }
    score = 0
    for check in checks:
        if not check.value:
            continue
        value = " ".join(check.value.split()).lower()
        # Skip tiny values like "0" / "1": they match almost anything.
        if len(value) < 4 or value.isdigit():
            continue
        section = check.section.split(":")[0]
        blob = blobs.get(section)
        if blob and value in blob:
            score += check.points
    return score


def snapshot_size(snapshot) -> int:
    """Number of real config lines in a snapshot (used to break ties)."""
    return sum(
        len(
            [
                line
                for line in dev.lines
                if line.strip() and line.strip() not in ("!", "end")
            ]
        )
        for dev in snapshot.values()
    )


def pick_snapshots(snapshots, checks):
    """Return (start_index, answer_index).

    The answer is the snapshot that matches the most expected values from the
    grading tree. The start is the snapshot that matches the fewest.
    """
    if len(snapshots) < 2:
        return 0, 0

    if not checks:
        # No grading tree: fall back to "the snapshot that differs the most".
        def diff_score(base, other):
            total = 0
            for name, dev in other.items():
                old = base.get(name)
                if old is None:
                    total += 1000
                    continue
                total += len(set(dev.lines) - set(old.lines))
            return total

        answer = max(
            range(1, len(snapshots)),
            key=lambda i: diff_score(snapshots[0], snapshots[i]),
        )
        return 0, answer

    scores = [snapshot_match_score(snapshot, checks) for snapshot in snapshots]
    sizes = [snapshot_size(snapshot) for snapshot in snapshots]
    start_idx = min(
        range(len(snapshots)),
        key=lambda i: (scores[i], i),
    )
    candidates = [i for i in range(len(snapshots)) if i != start_idx]
    answer_idx = max(
        candidates,
        key=lambda i: (scores[i], sizes[i], -i),
    )
    return start_idx, answer_idx


# --------------------------------------------------------------------------
# Config -> commands
# --------------------------------------------------------------------------
NOISE = ("!", "end")
CONFIG_NOISE_PREFIXES = (
    "version ",
    "Building configuration",
    "Current configuration",
)


def parse_config(lines):
    """Return ordered list of ('global', cmd) / ('section', header, subs)."""
    entries = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].rstrip()
        stripped = line.strip()
        if (
            stripped in NOISE
            or stripped == ""
            or stripped.startswith(CONFIG_NOISE_PREFIXES)
        ):
            i += 1
            continue
        if not line[:1].isspace():
            j = i + 1
            subs = []
            while j < n and (lines[j][:1].isspace() or lines[j].strip() in ("!", "")):
                if lines[j].strip() not in ("!", ""):
                    subs.append(lines[j].rstrip())
                j += 1
            if subs:
                entries.append(("section", stripped, subs))
            else:
                entries.append(("global", stripped))
            i = j
        else:
            entries.append(("global", stripped))
            i += 1
    return entries


# Settings that must be actively undone when the answer no longer has them.
RE_ENABLE = {
    "no cdp run": "cdp run",
    "no ip domain-lookup": "ip domain-lookup",
    "no ip routing": "ip routing",
    "no ipv6 unicast-routing": "ipv6 unicast-routing",
    "no service password-encryption": "service password-encryption",
    "shutdown": "no shutdown",
}

SAFE_NEGATE_EXACT = {
    "shutdown": "no shutdown",
    "no shutdown": "shutdown",
}

SAFE_NEGATE_PREFIXES = (
    "ip address ",
    "ipv6 address ",
    "ip route ",
    "ip default-gateway ",
    "ip nat ",
    "access-list ",
    "switchport access vlan ",
    "switchport trunk ",
    "channel-group ",
    "encapsulation ",
    "description ",
    "ip helper-address ",
    "default-router ",
    "dns-server ",
    "network ",
    "passive-interface ",
    "ip access-group ",
)


def negate(line: str):
    """Best-effort 'no' form for a config line, or None if unsafe."""
    if line in SAFE_NEGATE_EXACT:
        return SAFE_NEGATE_EXACT[line]
    if line.startswith("no "):
        # Only re-enable settings that have a meaningful positive form.
        # e.g. "no ip address" must NOT become a bare "ip address".
        return RE_ENABLE.get(line)
    if line.startswith(SAFE_NEGATE_PREFIXES):
        return "no " + line
    return None


def build_commands(start_lines, answer_lines) -> str:
    """Emit only what is missing or changed in the starting config."""
    start = parse_config(start_lines)
    answer = parse_config(answer_lines)

    start_globals = [e[1] for e in start if e[0] == "global"]
    start_sections = {e[1]: e[2] for e in start if e[0] == "section"}

    body = []
    for entry in answer:
        if entry[0] == "global":
            if entry[1] not in start_globals:
                body.append(entry[1])
            continue

        header, subs = entry[1], entry[2]
        old = start_sections.get(header)
        if old is None:
            body.append(header)
            body.extend(subs)
            body.append("exit")
            continue

        old_norm = [s.strip() for s in old]
        new_norm = [s.strip() for s in subs]
        if old_norm == new_norm:
            continue

        body.append(header)
        for old_line in old_norm:
            if old_line and old_line not in new_norm:
                negated = negate(old_line)
                if negated:
                    body.append(" " + negated)
        body.extend(subs)
        body.append("exit")

    # Global settings that the answer removed.
    answer_globals = {e[1] for e in answer if e[0] == "global"}
    for global_line in start_globals:
        if global_line in answer_globals:
            continue
        if global_line in RE_ENABLE:
            body.append(RE_ENABLE[global_line])
        else:
            negated = negate(global_line)
            if negated:
                body.append(negated)

    if not body:
        return ""

    out = ["enable", "configure terminal"]
    out.extend(body)
    out.extend(["end", "write memory"])
    return "\n".join(out)


def config_delta(start_lines, answer_lines):
    """Added / removed config lines (ignoring '!' noise)."""
    added, removed = [], []
    for line in difflib.unified_diff(start_lines, answer_lines, lineterm="", n=0):
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith("+"):
            text = line[1:].strip()
            if text and text != "!":
                added.append(text)
        elif line.startswith("-"):
            text = line[1:].strip()
            if text and text != "!":
                removed.append(text)
    return added, removed


# --------------------------------------------------------------------------
# Plain-English explanations for the generated commands
# --------------------------------------------------------------------------
_EXPLAIN_RULES = [
    (r"^enable$", "enter privileged EXEC mode"),
    (r"^configure terminal$", "enter global configuration mode"),
    (r"^end$", "leave configuration mode"),
    (r"^write memory$", "save the running config to NVRAM"),
    (r"^exit$", "close this config block"),
    (r"^hostname (\S+)$", "set the device name to {0}"),
    (r"^interface range (.+)$", "open a config block for several interfaces ({0})"),
    (r"^interface (.+)$", "open the {0} config block"),
    (r"^ip address (\S+) (\S+)$", "assign {0} {1} to the interface (IP addressing checks)"),
    (r"^ip address dhcp$", "obtain the interface address from DHCP"),
    (r"^ipv6 address (\S+)$", "assign IPv6 address {0}"),
    (r"^ip route (\S+) (\S+) (\S+)$", "static route: reach {0}/{1} via {2} (routing checks)"),
    (r"^ip default-gateway (\S+)$", "management default gateway = {0} (Default Gateway check)"),
    (r"^ip default-network (\S+)$", "mark {0} as a default network"),
    (r"^ip routing$", "enable Layer-3 routing"),
    (r"^no ip routing$", "disable Layer-3 routing"),
    (r"^ip domain-lookup$", "enable DNS lookups for commands"),
    (r"^no ip domain-lookup$", "stop DNS lookups for mistyped commands"),
    (r"^ip domain-name (\S+)$", "set the DNS domain to {0}"),
    (r"^router ospf (\S+)$", "start OSPF process {0} (routing checks)"),
    (r"^router eigrp (\S+)$", "start EIGRP AS {0} (routing checks)"),
    (r"^router rip$", "start RIP (routing checks)"),
    (r"^network (\S+) (\S+) area (\S+)$", "advertise {0} {1} in OSPF area {2}"),
    (r"^network (\S+) (\S+)$", "add {0} {1} to the routing/DHCP network"),
    (r"^passive-interface (\S+)$", "do not send routing updates out {0}"),
    (r"^default-information originate$", "advertise the default route in this routing protocol"),
    (r"^access-list (\S+) (.+)$", "ACL {0}: {1} (ACL checks)"),
    (r"^ip access-list (\S+) (\S+)$", "edit {0} ACL {1} (ACL checks)"),
    (r"^(permit|deny) (.+)$", "ACL rule: {0} {1}"),
    (r"^ip access-group (\S+) (in|out)$", "apply ACL {0} {1}bound on the interface"),
    (r"^ip nat inside$", "mark the interface as NAT inside (NAT checks)"),
    (r"^ip nat outside$", "mark the interface as NAT outside (NAT checks)"),
    (r"^ip nat inside source list (\S+) interface (\S+)( overload)?$", "PAT: translate ACL {0} to interface {1} (NAT checks)"),
    (r"^ip nat inside source list (\S+) pool (\S+)( overload)?$", "translate ACL {0} using NAT pool {1}"),
    (r"^ip nat inside source static (\S+) (\S+)$", "static NAT: {0} <-> {1}"),
    (r"^ip nat pool (\S+) (\S+) (\S+) netmask (\S+)$", "define NAT pool {0}: {1} - {2} / {3}"),
    (r"^cdp run$", "enable CDP globally (CDP Enabled check)"),
    (r"^no cdp run$", "disable CDP globally"),
    (r"^cdp enable$", "enable CDP on the interface"),
    (r"^crypto key generate rsa$", "generate the SSH/RSA encryption key (graded under Security)"),
    (r"^1024$", "key size in bits - the answer to the crypto key prompt"),
    (r"^vlan (\S+)$", "create VLAN {0} (VLAN checks)"),
    (r"^name (\S+)$", "name the VLAN {0}"),
    (r"^switchport mode (\S+)$", "set the port to {0} mode"),
    (r"^switchport access vlan (\S+)$", "put the port in VLAN {0}"),
    (r"^switchport trunk (.*)$", "trunk setting: {0}"),
    (r"^switchport port-security(.*)$", "port-security setting{0}"),
    (r"^channel-group (\S+) mode (\S+)$", "add the port to EtherChannel {0} ({1})"),
    (r"^spanning-tree (.*)$", "spanning-tree setting: {0}"),
    (r"^ip helper-address (\S+)$", "forward DHCP broadcasts to {0}"),
    (r"^ip dhcp pool (\S+)$", "create DHCP pool {0}"),
    (r"^default-router (\S+)$", "DHCP default gateway = {0}"),
    (r"^dns-server (.+)$", "DHCP DNS server(s): {0}"),
    (r"^username (\S+) .*$", "create local user {0}"),
    (r"^enable (secret|password) .*$", "set the privileged-mode password"),
    (r"^service password-encryption$", "encrypt plaintext passwords in the config"),
    (r"^banner (motd|login) .*$", "set the login banner"),
    (r"^line (con|vty|aux) (.+)$", "open the {0} line block ({1})"),
    (r"^password .*$", "set the line password"),
    (r"^login( local)?$", "require login on these lines"),
    (r"^transport input (.+)$", "allow {0} on the VTY lines"),
    (r"^exec-timeout .*$", "set the idle timeout"),
    (r"^logging synchronous$", "keep console messages from breaking typed commands"),
    (r"^crypto (.*)$", "IPsec/ISAKMP setting: {0}"),
    (r"^tunnel (source|destination|mode) (.*)$", "tunnel {0}: {1}"),
    (r"^ipsec (.*)$", "IPsec setting: {0}"),
    (r"^ntp (.*)$", "NTP setting: {0}"),
    (r"^snmp-server (.*)$", "SNMP setting: {0}"),
    (r"^aaa (.*)$", "AAA setting: {0}"),
    (r"^ip ssh (.*)$", "SSH setting: {0}"),
    (r"^ipv6 unicast-routing$", "enable IPv6 routing"),
    (r"^ip cef$", "enable Cisco Express Forwarding"),
    (r"^vtp (.*)$", "VTP setting: {0}"),
    (r"^description (.+)$", "set the interface description to {0}"),
    (r"^speed (\S+)$", "force link speed {0}"),
    (r"^duplex (\S+)$", "force duplex {0}"),
    (r"^clock rate (\S+)$", "set the serial clock rate to {0} (DCE side)"),
    (r"^encapsulation (\S+)(.*)$", "set encapsulation {0}{1}"),
    (r"^no shutdown$", "bring the interface/port up (Physical checks)"),
    (r"^shutdown$", "administratively disable the interface"),
    (r"^no (.*)$", "remove the '{0}' setting"),
]


def explain_command(line: str) -> str:
    text = line.strip()
    for pattern, note in _EXPLAIN_RULES:
        match = re.match(pattern, text)
        if match:
            groups = tuple(g if g is not None else "" for g in match.groups())
            try:
                return note.format(*groups)
            except (IndexError, KeyError):
                return note
    return "required by the answer configuration"


# --------------------------------------------------------------------------
# Reporting helpers
# --------------------------------------------------------------------------
COMP_LABEL = {"Ip": "IP", "Acl": "ACL", "Nat": "NAT"}

KEY_NAMES = {
    "IP Address",
    "Subnet Mask",
    "Default Gateway",
    "Source",
    "Destination",
    "Port Status",
    "Port Up",
    "CDP Enabled",
    "VLAN Number",
    "VLAN Name",
}
SKIP_PATH = (
    "Entire Config",
    "LINES",
    "Startup Configuration",
    "Running Configuration",
)


def is_key_check(check: Check) -> bool:
    if not check.graded:
        # SKIP_PATH de-noises the ungraded reference tree. Graded items are
        # always key-worthy - a 10-point LINES check matters more than the
        # noise this filter used to hide.
        if any(s in "/".join(check.path) for s in SKIP_PATH):
            return False
    if "link to" in "/".join(check.path).lower():
        # Cabling checks (which port connects to what, which serial side
        # is DCE) are 1-point items with unusual names - always key-worthy.
        return True
    return check.points >= 2 or check.name in KEY_NAMES


def fmt_value(value: str, limit: int = 64) -> str:
    if not value:
        return ""
    text = " ".join(value.split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def fmt_check(check: Check) -> str:
    parts = check.path[1:] if len(check.path) > 1 else check.path
    path = " / ".join(parts)
    label = COMP_LABEL.get(check.component, check.component)
    value = fmt_value(check.value)
    suffix = f"   ->  {value}" if value else ""
    marker = " [graded]" if check.graded else " [ref]"
    return f"{check.points:>2}p [{label:<9}] {path}{suffix}{marker}"


def write_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8")


def reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------------------------------
# Scoring files + console output
# --------------------------------------------------------------------------
def write_scoring_files(scoring_dir: Path, analysis: Analysis):
    all_lines = [
        f"Packet Tracer scoring report - {analysis.pka.name}",
        f"PT file version: {analysis.version}",
        f"Graded points (checkType=2 leaves): {analysis.graded_points:,}",
        f"Reference-only points (in the file, NOT scored): {analysis.ref_points:,}",
        f"All-branch total: {analysis.total:,}",
        f"Total individual checks: {len(analysis.checks):,} "
        f"({analysis.graded_checks:,} graded)",
        "",
        "Points by category (all branches, graded + reference):",
    ]
    for label, value in sorted(analysis.by_comp.items(), key=lambda kv: -kv[1]):
        all_lines.append(f"  {COMP_LABEL.get(label, label):<10} {value:,}")
    all_lines.append("")
    all_lines.append("Points by device / section:")
    for label, value in sorted(analysis.by_sec.items(), key=lambda kv: -kv[1]):
        all_lines.append(f"  {label:<28} {value:,}")
    all_lines.append("")
    all_lines.append("=" * 78)
    all_lines.append("ALL CHECKS THAT AWARD POINTS")
    all_lines.append("=" * 78)
    for sec in analysis.sections:
        sec_checks = [c for c in analysis.checks if c.section == sec]
        if not sec_checks:
            continue
        gsec = sum(c.points for c in sec_checks if c.graded)
        gcnt = sum(1 for c in sec_checks if c.graded)
        rsec = sum(c.points for c in sec_checks) - gsec
        all_lines.append("")
        all_lines.append(
            f"### {sec}  (graded {gsec:,} pts / {gcnt:,} checks; "
            f"reference-only {rsec:,} pts)"
        )
        for check in sec_checks:
            all_lines.append(fmt_check(check))

    key_lines = [
        f"KEY SCORING CHECKS - {analysis.pka.name}",
        "(graded items only: 2+ points, plus the important addressing /",
        "gateway / CDP checks)",
        f"Graded points in activity: {analysis.graded_points:,} "
        f"across {analysis.graded_checks:,} items",
        "",
    ]
    for sec in analysis.sections:
        sec_checks = [
            c
            for c in analysis.checks
            if c.section == sec and c.graded and is_key_check(c)
        ]
        if not sec_checks:
            continue
        key_lines.append("")
        key_lines.append(f"### {sec}")
        for check in sec_checks:
            key_lines.append(fmt_check(check))

    all_path = scoring_dir / "scoring_all.txt"
    key_path = scoring_dir / "scoring_key.txt"
    write_file(all_path, "\n".join(all_lines))
    write_file(key_path, "\n".join(key_lines))
    return [all_path, key_path]


def print_scoring(analysis: Analysis, full_path: Path, key_path: Path) -> None:
    heading("SCORING CRITERIA")
    if not analysis.checks:
        print(
            wrap(
                "This file has no grading tree. It is probably a plain topology "
                "(.pkt) rather than a graded activity, so there is nothing to score."
            )
        )
        return
    print(f"  File          : {analysis.pka.name}")
    print(f"  PT version    : {analysis.version}")
    print(f"  Graded points : {analysis.graded_points:,}  (checkType=2 leaves)")
    print(f"  Reference-only: {analysis.ref_points:,}  (in the file, NOT scored)")
    print(f"  All-branch total: {analysis.total:,}")
    print(
        f"  Checks        : {len(analysis.checks):,} "
        f"({analysis.graded_checks:,} graded)"
    )
    print()
    print(
        wrap(
            "Packet Tracer keeps a grading tree inside the activity. Every leaf "
            "of that tree is one check with a point value and an expected value "
            "(the answer key). Packet Tracer adds the points you earn and turns "
            "the total into a percentage, so a 5-point check matters more than "
            "a 1-point check. Only items the author marked Full (checkType=2) "
            "are scored: [graded] lines are the real exam, [ref] lines are "
            "stored but not scored."
        )
    )

    section("POINTS BY CATEGORY")
    rows = sorted(analysis.by_comp.items(), key=lambda kv: -kv[1])
    max_value = max((v for _, v in rows), default=1) or 1
    for label, value in rows:
        pct = value / analysis.total * 100 if analysis.total else 0
        bar = "#" * int(round(value / max_value * 30))
        print(
            f"  {COMP_LABEL.get(label, label):<10} {value:>7,}  "
            f"{pct:>5.1f}%  {bar}"
        )

    section("POINTS BY DEVICE / SECTION")
    rows = sorted(analysis.by_sec.items(), key=lambda kv: -kv[1])
    max_value = max((v for _, v in rows), default=1) or 1
    for label, value in rows:
        pct = value / analysis.total * 100 if analysis.total else 0
        bar = "#" * int(round(value / max_value * 30))
        print(
            f"  {label:<26} {value:>7,}  {pct:>5.1f}%  {bar}"
        )

    section("KEY CHECKS (graded items: 2+ points, plus addressing / gateway / CDP)")
    key_count = 0
    key_points = 0
    for sec in analysis.sections:
        sec_checks = [c for c in analysis.checks if c.section == sec]
        key = [c for c in sec_checks if c.graded and is_key_check(c)]
        if not key:
            continue
        key_count += len(key)
        key_points += sum(c.points for c in key)
        graded_pts = sum(c.points for c in sec_checks if c.graded)
        graded_cnt = sum(1 for c in sec_checks if c.graded)
        print()
        print(
            f"  {C.BOLD}{sec}{C.RESET}  "
            f"(graded {graded_pts:,} pts / {graded_cnt:,} items)"
        )
        for check in key:
            print(f"    {fmt_check(check)}")

    print()
    print(
        wrap(
            f"Showing {key_count:,} graded key checks worth {key_points:,} points "
            f"(graded total {analysis.graded_points:,}). The complete list of all "
            f"{len(analysis.checks):,} checks is in {full_path}."
        )
    )
    print(wrap(f"A shorter list is in {key_path}."))


# --------------------------------------------------------------------------
# Command files + console output
# --------------------------------------------------------------------------
def build_all_commands(snapshots, start_idx: int, answer_idx: int, crypto_devices=()):
    start = snapshots[start_idx]
    answer = snapshots[answer_idx]
    per_device = {}
    unchanged = []
    for name in sorted(answer):
        ans = answer[name]
        if not ans.lines:
            continue
        base = start.get(name)
        commands = build_commands(base.lines if base else [], ans.lines)
        if name in crypto_devices:
            commands = inject_crypto_key(commands)
        if commands:
            per_device[name] = (ans.model, commands)
        else:
            unchanged.append(name)
    return per_device, unchanged


def build_graded_report(loaded: Loaded) -> str:
    """Paste blocks for only what Check Results scores, plus a warning
    list of devices that differ from the answer but are not graded."""
    scope = loaded.grading
    bar = "=" * 74
    lines = []
    ap = lines.append
    ap(bar)
    ap("GRADED SCOPE - what Check Results actually scores in this activity")
    ap(bar)
    if not scope:
        ap("")
        ap("  No grading tree found - nothing to scope.")
        return "\n".join(lines) + "\n"
    graded = {n for n, i in scope.items() if i["graded"]}
    gpts = sum(i["points"] for n, i in scope.items() if i["graded"])
    gchk = sum(i["checks"] for n, i in scope.items() if i["graded"])
    rpts = sum(i["points"] for n, i in scope.items() if not i["graded"])
    rchk = sum(i["checks"] for n, i in scope.items() if not i["graded"])
    rcount = sum(1 for i in scope.values() if not i["graded"])
    ap("")
    ap(f"  GRADED    : {gpts:,} pts across {gchk:,} checks")
    ap("    (graded = the author marked the items Full, checkType=2 -")
    ap("     the official Packet Tracer grade flag)")
    for name in sorted(n for n, i in scope.items() if i["graded"]):
        info = scope[name]
        extra = (
            "  (ping tests - Check Results runs them itself)"
            if "connectivit" in name.lower()
            else ""
        )
        ap(f"    - {name}  ({info['points']:,} pts, {info['checks']:,} checks){extra}")
    ap(f"  REFERENCE : {rpts:,} pts across {rchk:,} checks in {rcount} branch(es)")
    ap("    (kept in the file by the Activity Wizard, but Check Results does")
    ap("     not score them - verified live against a 100% two-device paste)")

    if loaded.has_configs:
        ap("")
        ap(bar)
        ap("PASTE BLOCKS - graded devices only")
        ap(bar)
        for name in sorted(loaded.per_device):
            if name not in graded:
                continue
            model, commands = loaded.per_device[name]
            ap("")
            ap("=" * 70)
            ap(f"# {name}  ({model})")
            ap("=" * 70)
            ap(commands.rstrip())
        differs = [n for n in sorted(loaded.per_device) if n not in graded]
        if differs:
            ap("")
            ap("-" * 70)
            ap("NOT GRADED, BUT THE START CONFIG DIFFERS FROM THE ANSWER")
            ap("-" * 70)
            ap("  These are not scored, and you lose nothing by skipping them.")
            ap("  Configure one anyway ONLY if a live demo (ping, FTP, web")
            ap("  browsing) must pass through it:")
            for n in differs:
                model, commands = loaded.per_device[n]
                count = len([l for l in commands.splitlines() if l.strip()])
                ap(f"    - {n} ({model}): {count} command lines would change")
    else:
        ap("")
        ap("  (no running configs in this file - blocks not available)")
    ap("")
    return "\n".join(lines) + "\n"


ABSOLUTE_FAMILIES = (
    "switchport trunk ",
    "switchport mode ",
    "switchport access vlan ",
    "switchport voice vlan ",
    "description ",
    "duplex ",
    "speed ",
    "mtu ",
)


def build_minimal_commands(start_lines, answer_lines, model) -> str:
    """Least-typing block: emit only the lines that truly change the config.

    Same conservative negation rules as build_commands(), but a changed
    section re-emits only its added/removed lines instead of the whole
    section. New router interfaces and tunnels get a trailing
    'no shutdown' (they default to admin-down - the known blank-router
    gap). Named/numbered ACLs that are edited are rebuilt wholesale
    because per-line edits break ACL order semantics."""
    start = parse_config(start_lines)
    answer = parse_config(answer_lines)
    is_switch = _looks_like_switch(model)

    def norm(line):
        return " ".join(line.split())

    start_globals = [e[1] for e in start if e[0] == "global"]
    start_sections = {e[1]: e[2] for e in start if e[0] == "section"}

    g_adds = []
    g_rems = []
    notes = []

    def covered_by_add(line):
        fam = line.strip()
        base = fam[3:] if fam.startswith("no ") else fam
        parts = base.split()
        base = parts[0] if parts else base
        return any(a == base or a.startswith(base + " ") for a in answer_globals)

    answer_globals = {e[1] for e in answer if e[0] == "global"}
    for entry in answer:
        if entry[0] == "global" and entry[1] not in start_globals:
            g_adds.append(entry[1])
    for global_line in start_globals:
        if global_line in answer_globals:
            continue
        negated = RE_ENABLE.get(global_line) or negate(global_line)
        if negated:
            g_rems.append(negated)
        elif not covered_by_add(global_line):
            notes.append(
                "! note: '" + global_line + "' was configured at the start and is "
                "gone from the answer - remove it manually if it is graded"
            )

    acl_nums = sorted(
        {
            line.split()[1]
            for line in set(g_adds + g_rems)
            if line.startswith("access-list ")
        }
    )
    for num in acl_nums:
        ace_adds = [l for l in g_adds if l.startswith("access-list " + num + " ")]
        ace_rems = [l for l in g_rems if l.startswith("access-list " + num + " ")]
        if not (ace_adds and ace_rems):
            continue
        rebuild = [
            e[1]
            for e in answer
            if e[0] == "global" and e[1].startswith("access-list " + num + " ")
        ]
        g_adds = [l for l in g_adds if l not in ace_adds]
        g_rems = [l for l in g_rems if l not in ace_rems]
        g_adds = ["no access-list " + num] + rebuild + g_adds

    s_adds = []
    s_notes = []
    answer_headers = set()
    for entry in answer:
        if entry[0] != "section":
            continue
        header, subs = entry[1], entry[2]
        answer_headers.add(header)
        old = start_sections.get(header)
        if old is None:
            body = [s for s in subs if not s.strip().startswith("license udi ")]
            if (
                header.startswith("interface ")
                and (not is_switch or header.startswith("interface Tunnel"))
                and any(
                    s.strip().startswith(
                        ("ip address ", "ip address dhcp", "ipv6 address ", "tunnel source ")
                    )
                    for s in subs
                )
                and not any(s.strip() == "shutdown" for s in subs)
                and not any(s.strip() == "no shutdown" for s in subs)
            ):
                body.append(" no shutdown")
            s_adds.append(header)
            s_adds.extend(body)
            s_adds.append("exit")
            continue

        old_set = {norm(s) for s in old if s.strip()}
        new_set = {norm(s) for s in subs if s.strip()}
        if old_set == new_set:
            continue
        if header.startswith("ip access-list"):
            s_adds.append("no " + header)
            s_adds.append(header)
            s_adds.extend(subs)
            s_adds.append("exit")
            continue
        section_rems = []
        section_adds = []
        add_norms = set()
        for sub in old:
            n = norm(sub)
            if not sub.strip() or n in new_set:
                continue
            negated = negate(sub.strip())
            if negated is None or norm(negated) in new_set:
                continue
            if norm(negated) in add_norms:
                continue
            family = next((f for f in ABSOLUTE_FAMILIES if n.startswith(f)), None)
            if family is not None and any(a.startswith(family) for a in new_set):
                continue
            section_rems.append(" " + negated)
            add_norms.add(norm(negated))
        for sub in subs:
            if sub.strip() and norm(sub) not in old_set:
                if norm(sub) in add_norms:
                    continue
                section_adds.append(sub)
                add_norms.add(norm(sub))
        if section_rems or section_adds:
            if (
                header.startswith("interface ")
                and not _looks_like_switch(model)
                and any(s.strip().startswith(("ip address ", "tunnel source ")) for s in subs)
                and not any(s.strip() == "shutdown" for s in subs)
                and not any(s.strip() == "no shutdown" for s in section_rems + section_adds)
            ):
                section_adds.append(" no shutdown")
            s_adds.append(header)
            s_adds.extend(section_rems)
            s_adds.extend(section_adds)
            s_adds.append("exit")

    for entry in start:
        if entry[0] != "section":
            continue
        header, subs = entry[1], entry[2]
        if header in answer_headers:
            continue
        negs = []
        for s in subs:
            if not s.strip():
                continue
            n = negate(s.strip())
            if n:
                negs.append(n)
        if header.startswith("line ") and any(
            h.startswith("line ") for h in answer_headers
        ):
            s_notes.append(
                "! note: old '" + header + "' block is still configured - the answer "
                "replaced it with another line block; check it manually"
            )
        elif negs:
            s_adds.append(header)
            s_adds.extend(" " + n for n in negs)
            s_adds.append("exit")
        else:
            s_notes.append(
                "! note: old '" + header + "' block is still configured - "
                "remove it manually if it is graded"
            )

    if not (g_adds or g_rems or s_adds or notes or s_notes):
        return ""

    out = ["enable", "configure terminal"]
    out.extend(g_rems)
    out.extend(g_adds)
    out.extend(s_adds)
    out.extend(notes)
    out.extend(s_notes)
    out.extend(["end", "write memory"])
    return "\n".join(out)


def build_minimal_report(loaded: Loaded) -> str:
    """Minimal speed-run: graded devices only, least-typing blocks."""
    scope = loaded.grading
    bar = "=" * 74
    lines = []
    ap = lines.append
    ap(bar)
    ap("MINIMAL MODE - graded devices only, least typing possible")
    ap(bar)
    ap("")
    if scope:
        graded = {n for n, i in scope.items() if i["graded"]}
        gpts = sum(i["points"] for n, i in scope.items() if i["graded"])
        gchk = sum(i["checks"] for n, i in scope.items() if i["graded"])
        gnames = ", ".join(sorted(graded)) if graded else "-"
        ap(
            f"  Graded scope: {gpts:,} pts across {gchk:,} checks (checkType=2)"
            f" - {gnames}"
        )
        ap("  (full breakdown: run menu 6 - GRADED_SCOPE.txt)")
    else:
        graded = set(loaded.per_device)
        ap("  No grading tree found - listing all devices with config work.")
    ap("")

    graded_devices = sorted(
        set(list(loaded.per_device) + list(loaded.unchanged)) & graded
    )
    blocks = []
    already = []
    manual = []
    for name in graded_devices:
        if name not in loaded.per_device:
            already.append(name)
            continue
        model, _full = loaded.per_device[name]
        base = loaded.snapshots[loaded.start_idx].get(name)
        ans = loaded.snapshots[loaded.answer_idx].get(name)
        ans_lines = ans.lines if ans is not None else []
        commands = build_minimal_commands(
            base.lines if base is not None else [], ans_lines, model
        )
        if name in loaded.crypto_devices:
            commands = inject_crypto_key(commands)
        body = [
            l.strip()
            for l in commands.splitlines()
            if l.strip()
            and l.strip() not in ("enable", "configure terminal", "end", "write memory")
            and not l.strip().startswith("!")
        ]
        if body:
            blocks.append((name, model, commands))
        elif name in loaded.unchanged:
            already.append(name)
        else:
            manual.append(name)

    for name, model, commands in blocks:
        ap("=" * 70)
        ap(f"# {name}  ({model})")
        ap("=" * 70)
        ap("")
        ap(commands.rstrip())
        ap("")
    if already:
        ap("Already correct, nothing to paste: " + ", ".join(already))
        ap("")
    if manual:
        ap("Nothing to paste for: " + ", ".join(manual))
        ap("  (remaining differences have no safe typeable form -")
        ap("   use menu 2 or menu 6 to see the full blocks)")
        ap("")
    no_block = sorted(
        n
        for n in graded
        if n not in loaded.per_device and n not in loaded.unchanged
    )
    if no_block:
        ap("Graded but no CLI block (PC/server/test items - see GUIDE.txt,")
        ap("menu 5): " + ", ".join(no_block))
        ap("")
    ref_differs = [n for n in sorted(loaded.per_device) if n not in graded]
    if ref_differs:
        ap("Not graded (skip unless a live demo needs them): " + ", ".join(ref_differs))
        ap("")
    conn = {
        n: i
        for n, i in scope.items()
        if i["graded"] and "connectivit" in n.lower()
    }
    if conn:
        cpts = sum(i["points"] for i in conn.values())
        ap(f"Graded ping tests: {cpts} pts - Check Results runs these itself;")
        ap("make sure the pings succeed, do not delete them.")
        ap("")
    ap("Paste each block only into the device named above it.")
    ap("If a graded item stays red after pasting, open menu 6 (Graded scope)")
    ap("or menu 2 (Commands) and paste the full block for that device.")
    ap("")
    ap("Finish: wait 40-60s for links/OSPF -> Check Results -> save the .pka once.")
    ap("")
    return "\n".join(lines) + "\n"


def build_changes_report(snapshots, start_idx: int, answer_idx: int) -> str:
    start = snapshots[start_idx]
    answer = snapshots[answer_idx]
    lines = [
        "WHAT THE ANSWER CONFIG ADDS / CHANGES",
        "=" * 38,
        "",
        "  -  present in the starting config but not in the answer",
        "  +  present in the answer but not in the starting config",
        "",
    ]
    for name in sorted(answer):
        ans = answer[name]
        base = start.get(name)
        added, removed = config_delta(base.lines if base else [], ans.lines)
        if not added and not removed:
            continue
        lines.append(f"### {name}")
        for line in removed:
            lines.append(f"  - {line}")
        for line in added:
            lines.append(f"  + {line}")
        lines.append("")
    return "\n".join(lines)


def build_endpoints_text(endpoints, pdus) -> str:
    lines = [
        "ENDPOINT SETTINGS",
        "=================",
        "Set these in the device GUI (Config tab, or Desktop > IP Configuration),",
        "not in the CLI.",
        "",
    ]
    for name, info in sorted(endpoints.items()):
        if not info["model"].upper().startswith(("PC", "SERVER", "LAPTOP")):
            continue
        lines.append(f"{name}  ({info['model']})")
        for port in info["ports"]:
            gateway = f"   gateway {port['gw']}" if port["gw"] else ""
            lines.append(f"  {port['name']}: {port['ip']} {port['mask']}{gateway}")
        dns = info.get("dns") or ""
        if dns:
            lines.append(f"  DNS server: {dns}")
        lines.append("")

    graded_pdus = [p for p in pdus if p.get("graded")]
    other_pdus = [p for p in pdus if not p.get("graded")]
    if graded_pdus:
        lines.append("GRADED CONNECTIVITY TESTS (Check Results runs these itself)")
        lines.append("=" * 58)
        for index, pdu in enumerate(graded_pdus, 1):
            condition = pdu.get("condition") or "?"
            lines.append(
                f"  {index}. {pdu['src']} -> {pdu['dst']} "
                f"({pdu['dstip']})   {pdu['points']} pts   "
                f"condition={condition}"
            )
        lines.append("  (condition 0 = do not test; other values are the")
        lines.append("   author's pass/fail requirement for Check Results)")
        lines.append("")
    if other_pdus:
        lines.append(
            f"Other Simple PDUs in the file (not graded): {len(other_pdus)}"
        )
        lines.append("")
    return "\n".join(lines)


def write_command_files(commands_dir: Path, pka_name: str, per_device, endpoints, pdus):
    all_blocks = [
        f"# Generated IOS commands for {pka_name}",
        "# One block per device. Paste each block into the matching device CLI.",
        "",
    ]
    explained_blocks = [
        f"GENERATED IOS COMMANDS - {pka_name}",
        "Every command with a one-line explanation above it.",
        "",
    ]
    written = []

    for name, (model, commands) in per_device.items():
        filename = re.sub(r"[^A-Za-z0-9_.-]", "_", name) + ".txt"
        header = (
            f"! {name} ({model})\n"
            f"! Generated automatically from the answer config inside {pka_name}.\n"
            f"! Paste the block below into the device CLI.\n\n"
        )
        path = commands_dir / filename
        write_file(path, header + commands)
        written.append(path)

        all_blocks.append("=" * 70)
        all_blocks.append(f"# {name}  ({model})")
        all_blocks.append("=" * 70)
        all_blocks.append(commands)
        all_blocks.append("")

        explained_blocks.append("=" * 70)
        explained_blocks.append(f" {name}  ({model})")
        explained_blocks.append("=" * 70)
        for line in commands.splitlines():
            if line.strip() != "exit":
                explained_blocks.append(f"! {explain_command(line)}")
            explained_blocks.append(line)
        explained_blocks.append("")

    all_path = commands_dir / "ALL_COMMANDS.txt"
    explained_path = commands_dir / "ALL_COMMANDS_EXPLAINED.txt"
    endpoints_path = commands_dir / "ENDPOINTS.txt"
    write_file(all_path, "\n".join(all_blocks))
    write_file(explained_path, "\n".join(explained_blocks))
    write_file(endpoints_path, build_endpoints_text(endpoints, pdus))
    written += [all_path, explained_path, endpoints_path]
    return written


def print_device_commands(name: str, model: str, commands: str) -> None:
    lines = commands.splitlines()
    print()
    print(f"  {C.BOLD}{name}{C.RESET}  ({model})   {len(lines)} lines")
    print(f"  {C.DIM}The block below is ready to paste.{C.RESET}")
    print("  " + "-" * (WIDTH - 2))
    for line in lines:
        print(f"    {line}")
    print("  " + "-" * (WIDTH - 2))
    print(f"  {C.DIM}What it does:{C.RESET}")
    for line in lines:
        if line.strip() == "exit":
            continue
        print_two_col(line, explain_command(line))


def print_commands(
    analysis: Analysis,
    snapshots,
    start_idx: int,
    answer_idx: int,
    per_device,
    unchanged,
    endpoints,
    pdus,
    all_path: Path,
) -> None:
    heading("CONFIG COMMANDS")
    print(
        wrap(
            "These commands are generated automatically. No AI writes them: the "
            "tool reads the starting running-config and the answer running-config "
            "stored inside the activity, then keeps only the lines the answer "
            "adds or changes, grouped under the right interface or router block."
        )
    )
    print()
    print(f"  Config snapshots found : {len(snapshots)}")
    print(f"  Starting snapshot      : #{start_idx + 1} (fewest key matches)")
    print(f"  Answer snapshot        : #{answer_idx + 1} (most key matches)")
    print(f"  Devices needing work   : {len(per_device)}")
    if unchanged:
        print(f"  Already matching       : {len(unchanged)}")

    for name, (model, commands) in per_device.items():
        print_device_commands(name, model, commands)

    if unchanged:
        section("DEVICES ALREADY MATCHING THE ANSWER (no commands needed)")
        print(wrap(", ".join(unchanged)))

    if endpoints:
        section("PC / SERVER / LAPTOP SETTINGS (set these in the GUI)")
        for name, info in sorted(endpoints.items()):
            if not info["model"].upper().startswith(("PC", "SERVER", "LAPTOP")):
                continue
            for port in info["ports"]:
                gateway = port["gw"] or "-"
                print(
                    f"  {name:<14} {port['ip']:<16} {port['mask']:<16} "
                    f"gw {gateway}"
                )

    if pdus:
        section("CONNECTIVITY TESTS THAT AWARD POINTS (Simple PDU)")
        for index, pdu in enumerate(pdus, 1):
            print(
                f"  {index}. {pdu['src']} -> {pdu['dst']} "
                f"({pdu['dstip']})   {pdu['points']} pts"
            )

    print()
    print(wrap(f"All device blocks in one file: {all_path}"))
    print(
        wrap(
            "Read each block before pasting. The values come from the answer "
            "key, so even an unusual value is what Packet Tracer grades."
        )
    )


# --------------------------------------------------------------------------
# Report README
# --------------------------------------------------------------------------
def build_report_readme(
    analysis: Analysis,
    mode: str,
    snapshot_count: int,
    start_idx: int,
    answer_idx: int,
    device_count: int,
    unchanged_count: int,
    endpoint_count: int,
    pdu_count: int,
    extra_lines=None,
) -> str:
    file_lines = ["FILES IN THIS REPORT", "--------------------"]
    if mode in ("score", "all"):
        file_lines += [
            "scoring/scoring_all.txt              every graded check with points and expected value",
            "scoring/scoring_key.txt              only the checks that matter most",
        ]
    if mode in ("commands", "all"):
        file_lines += [
            "commands/ALL_COMMANDS.txt            every device block in one paste-ready file",
            "commands/ALL_COMMANDS_EXPLAINED.txt  the same commands with an explanation each",
            "commands/<Device>.txt                one paste-ready file per device",
            "commands/ENDPOINTS.txt               PC/server settings and graded connectivity tests",
            "changes.txt                          what the answer config adds/removes per device",
        ]
    if mode in ("locks", "all"):
        file_lines += [
            "locks_and_log.txt                    per-device tab locks + the stored command log",
        ]
    if mode in ("guide", "all"):
        file_lines += [
            "GUIDE.txt                            step-by-step guide: access, IPs, commands, checks",
        ]
    file_lines += list(extra_lines or [])
    file_lines += ["README.txt                           this file", ""]

    lines = [
        "PKA SCORE INSPECTOR REPORT",
        "==========================",
        "",
        f"Activity    : {analysis.pka.name}",
        f"PT version  : {analysis.version}",
        f"Generated   : {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"Mode        : {mode}",
        "",
        "WHAT THIS IS",
        "------------",
        "Everything here was extracted automatically from the activity file.",
        "No AI or LLM was used at runtime: the grading tree and the answer",
        "config are read straight out of the .pka/.pkt, and the commands are a",
        "plain text diff between the starting config and the answer config.",
        "",
        "The activity file itself was NOT modified.",
        "",
        *file_lines,
        "SUMMARY",
        "-------",
        f"Graded points (checkType=2) : {analysis.graded_points:,}",
        f"Reference-only points       : {analysis.ref_points:,}",
        f"All-branch total            : {analysis.total:,}",
        f"Individual checks   : {len(analysis.checks):,} "
        f"({analysis.graded_checks:,} graded)",
    ]
    if snapshot_count:
        lines += [
            f"Config snapshots    : {snapshot_count}",
            f"Starting snapshot   : #{start_idx + 1}",
            f"Answer snapshot     : #{answer_idx + 1}",
            f"Devices with commands: {device_count}",
            f"Devices already done : {unchanged_count}",
            f"PC/server entries   : {endpoint_count}",
            f"Graded PDU tests    : {pdu_count}",
        ]
    lines += [
        "",
        "HOW THE POINTS WORK",
        "-------------------",
        "Packet Tracer stores a grading tree inside the activity. Every leaf is",
        "one check with a point value and an expected value (the answer key).",
        "Packet Tracer adds up the points you earn and converts the total to a",
        "percentage, so a 5-point check matters more than a 1-point check.",
        "",
        "Each line in scoring_all.txt looks like:",
        "",
    "    2p [IP       ] Branch1 / Ports / Tunnel1 / Destination  ->  11.11.11.10  [graded]",
        "",
        "    2p            the check is worth 2 points",
        "    [IP]          grading category (Physical, IP, Switching, Routing,",
        "                  ACL, NAT, Other)",
        "    path          where the check lives",
        "    -> value      the expected value (the answer key)",
        "    [graded]      Check Results scores this item (checkType=2)",
        "    [ref]         stored in the file but NOT scored",
        "",
        "HOW THE COMMANDS ARE MADE",
        "-------------------------",
    ]
    if snapshot_count:
        lines += [
            f"The activity contains {snapshot_count} snapshots of the network.",
            f"Snapshot #{start_idx + 1} is the starting point. Snapshot",
            f"#{answer_idx + 1} matches the most graded expected values and is",
            "treated as the answer network. The tool compares the two",
            "running-configs and keeps only what the answer adds or changes,",
            "grouped under the right interface / router block.",
        ]
    else:
        lines += [
            "This run only generated the scoring report, so no command diff was",
            "made. Run the tool again and choose 'Config commands' or",
            "'Everything' to generate the commands.",
        ]
    lines += [
        "",
        "CAVEATS",
        "-------",
        "* Values come from the answer key stored in the activity. If a value",
        "  looks odd (for example a default gateway that points at the device",
        "  itself), it is still what Packet Tracer grades. Check it before the",
        "  actual test.",
        "* Interface names and port numbers come from the file, so they match",
        "  the topology. Read each block before pasting it.",
        "* The tool reproduces the answer config. It cannot guarantee 100% if",
        "  the activity also grades live protocol state (neighbors, convergence)",
        "  rather than config lines.",
        "",
        "Generated by PKA Score Inspector v" + APP_VERSION,
    ]
    return "\n".join(lines)


def print_written(report_dir: Path, written) -> None:
    section("FILES WRITTEN")
    print(f"  {report_dir}")
    for rel in written:
        path = report_dir / rel
        size = human_size(path.stat().st_size) if path.exists() else ""
        print(f"    {str(rel):<38} {size:>9}")
    print()
    print(wrap("The .pka was not modified. Delete the report folder to clean up."))


# --------------------------------------------------------------------------
# Menu + main
# --------------------------------------------------------------------------
def ask_mode(default: str = "3") -> str:
    default = default.upper()
    print()
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")
    print(f"  {C.BOLD}WHAT DO YOU WANT TO SEE?{C.RESET}")
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")
    print()
    print(f"   {C.BOLD}1{C.RESET}  Scoring criteria")
    print(
        f"      {C.DIM}Every graded check, its point value, and the "
        f"expected answer.{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}2{C.RESET}  Config commands")
    print(
        f"      {C.DIM}IOS commands per device, with an explanation for "
        f"each line.{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}3{C.RESET}  Everything  {C.GREEN}(recommended){C.RESET}")
    print(
        f"      {C.DIM}Scoring criteria first, then the config commands."
        f"{C.RESET}"
    )
    print()
    print()
    print(f"   {C.BOLD}4{C.RESET}  Locks & command log")
    print(
        f"      {C.DIM}Which devices are locked, and the CLI log stored "
        f"in the file.{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}5{C.RESET}  Step-by-step guide")
    print(
        f"      {C.DIM}A complete how-to (access, IPs, commands) generated "
        f"from the file.{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}6{C.RESET}  Graded scope only")
    print(
        f"      {C.DIM}Paste blocks for only what Check Results scores, plus a"
        f"{C.RESET}"
    )
    print(
        f"      {C.DIM}warning list of devices that differ but are not graded."
        f"{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}7{C.RESET}  Minimal (graded only, least typing)")
    print(
        f"      {C.DIM}Same graded devices, but each block carries only the lines"
        f"{C.RESET}"
    )
    print(
        f"      {C.DIM}that truly change the config - skips lines already correct."
        f"{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}8{C.RESET}  Score walk (expected % per step)")
    print(
        f"      {C.DIM}Annotates the blocks with the Check Results percent each"
        f"{C.RESET}"
    )
    print(
        f"      {C.DIM}step should add - follow along and anticipate the score."
        f"{C.RESET}"
    )
    print()
    print(f"   {C.BOLD}Q{C.RESET}  Quit")
    while True:
        try:
            choice = input(f"\n  Choice [{default}]: ").strip().lower()
        except EOFError:
            choice = default.lower()
        if not choice:
            choice = default.lower()
        if choice in ("1", "score", "s", "scoring"):
            return "score"
        if choice in ("2", "commands", "c", "config", "cmd"):
            return "commands"
        if choice in ("3", "all", "a", "everything"):
            return "all"
        if choice in ("4", "locks", "lock", "l"):
            return "locks"
        if choice in ("5", "guide", "g", "steps"):
            return "guide"
        if choice in ("6", "graded", "grade", "scope"):
            return "graded"
        if choice in ("7", "minimal", "min", "mini"):
            return "minimal"
        if choice in ("8", "scorewalk", "walk", "sw"):
            return "scorewalk"
        if choice in ("q", "quit", "exit"):
            return "quit"
        print(f"  {C.YELLOW}Please type 1, 2, 3, 4, 5, 6, 7, 8 or Q.{C.RESET}")


# --------------------------------------------------------------------------
# Engine state (device data that lives outside the IOS config)
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# Score walk (v1.7) - expected Check Results percent after every step
# --------------------------------------------------------------------------
def _walk_norm(text):
    return " ".join((text or "").split()).lower()


def _walk_is_ip_like(value):
    return "." in value and bool(re.fullmatch(r"[0-9.]+", value))


def _walk_line_has(line, value):
    if not value:
        return False
    if _walk_is_ip_like(value):
        return value in line.split()
    return value in line


def _walk_iface_of(check):
    path = [p.lower() for p in check.path]
    if len(path) >= 3 and path[1] == "ports":
        return _walk_norm(path[2])
    return None


def _walk_device_kind(model):
    if _is_desktop_device(model):
        return "desktop"
    if _looks_like_switch(model):
        return "switch"
    return "router"


def _walk_classify(check, kind):
    """(kind, key) - how the score walk satisfies one graded check."""
    pl = [p.lower() for p in check.path]
    path_l = " / ".join(pl)
    value = _walk_norm(check.value or "")
    if "startup configuration" in path_l:
        return ("startup_line", value) if value else ("unsimulated", path_l)
    if "running configuration" in path_l:
        return ("running_line", value) if value else ("unsimulated", path_l)
    if "link to" in path_l:
        return ("cabling", path_l)
    if len(pl) >= 3 and pl[1] == "ports":
        leaf = pl[-1]
        iface = _walk_norm(pl[2])
        if leaf in ("ip address", "subnet mask", "default gateway"):
            if kind == "router" and value and leaf != "default gateway":
                return ("port_field", (value, iface))
            return ("gui", (path_l, value))
        if leaf == "port status":
            if kind == "router":
                if value == "1":
                    return ("port_up", iface)
                return ("port_down", iface)
            return ("cabling", path_l)
    if len(pl) >= 2 and pl[1] in ("console line", "vty lines", "line", "aux line"):
        ctx = "con" if "console" in pl[1] else ("aux" if "aux" in pl[1] else "vty")
        if pl[-1] == "password":
            return ("line_password", ctx)
        if pl[-1] == "login":
            return ("line_login", ctx)
    if pl[-1] in ("default gateway ipv6", "dns server ipv6"):
        if value in ("", "0.0.0.0", "::"):
            return ("v6_unset", path_l)
        return ("gui", (path_l, value))
    if pl[-1] == "default gateway":
        return ("gui", (path_l, value))
    if "crypto key" in path_l or "modulus bits" in path_l:
        return ("crypto_key", path_l)
    if "service password encryption" in path_l:
        return ("spe", path_l) if value == "1" else ("unsimulated", path_l)
    if pl[-1] == "power" and value == "1":
        return ("power_on", path_l)
    if value and value not in ("0", "1"):
        return ("cmd_value", value)
    return ("unsimulated", path_l)


def build_score_walk(loaded: Loaded) -> str:
    """Expected Check Results percent after every paste/typing step."""
    checks = [c for c in loaded.analysis.checks if c.graded]
    total = sum(c.points for c in checks)
    ans_snaps = loaded.snapshots[loaded.answer_idx] if loaded.snapshots else {}
    start_snaps = loaded.snapshots[loaded.start_idx] if loaded.snapshots else {}
    blocks_list = list(loaded.root.iter("PACKETTRACER5"))
    start_cables = 0
    if blocks_list and loaded.snapshots and loaded.start_idx < len(blocks_list):
        start_cables = len(list(blocks_list[loaded.start_idx].iter("CABLE")))
    needs_cabling = start_cables == 0

    kinds = {}
    for c in checks:
        model = ans_snaps[c.section].model if c.section in ans_snaps else ""
        kinds[id(c)] = _walk_classify(c, _walk_device_kind(model))

    sat = set()
    earned = [0]

    def pct():
        if total <= 0:
            return 0
        return min(100, int(round(earned[0] * 100.0 / total)))

    def satisfy(c):
        if id(c) in sat:
            return 0
        sat.add(id(c))
        earned[0] += c.points
        return c.points

    start_text = {}
    for name, dev in start_snaps.items():
        start_text[name] = (
            set(_walk_norm(l) for l in dev.lines if l.strip()),
            set(_walk_norm(l) for l in (dev.startup or []) if l.strip()),
        )
    for c in checks:
        kind, key = kinds[id(c)]
        sb = start_text.get(c.section)
        if sb is None:
            continue
        if kind == "running_line" and key in sb[0]:
            satisfy(c)
        elif kind == "startup_line" and key in sb[1]:
            satisfy(c)
        elif kind == "port_down":
            satisfy(c)
        elif kind == "spe" and "service password-encryption" in sb[0]:
            satisfy(c)
        elif kind == "line_login" and "login" in sb[0]:
            satisfy(c)
        elif kind == "power_on":
            satisfy(c)
        elif kind == "v6_unset":
            satisfy(c)

    graded_sections = {c.section for c in checks}
    gui_checks = {}
    cab_checks = []
    for c in checks:
        kind, key = kinds[id(c)]
        if kind == "gui":
            gui_checks.setdefault(c.section, []).append(c)
        elif kind == "cabling":
            cab_checks.append(c)

    dev_blocks = []
    for name in sorted(ans_snaps):
        if name not in graded_sections:
            continue
        ansdev = ans_snaps[name]
        if not ansdev.lines:
            continue
        base = start_snaps.get(name)
        commands = build_minimal_commands(
            base.lines if base is not None else [], ansdev.lines, ansdev.model
        )
        if name in loaded.crypto_devices:
            commands = inject_crypto_key(commands)
        if commands.strip():
            dev_blocks.append((name, ansdev.model, commands))

    L = []
    ap = L.append
    bar = "=" * 74
    ap(bar)
    ap(" SCORE WALK - " + loaded.pka.name)
    ap(bar)
    ap("")
    ap(f" Graded: {total:,} pts across {len(checks):,} items (checkType=2 leaves).")
    ap(f" Base score when the file opens: {earned[0]:,} pts (approx {pct()}%).")
    ap(" Each step below shows the points it adds and the approx percent")
    ap(" Check Results would display at that exact moment. Commands come")
    ap(" from the minimal blocks (menu 7) - type them in this order.")
    cabling_done = False
    if cab_checks:
        pts = sum(satisfy(c) for c in cab_checks)
        ap("")
        ap("[CABLING] build every cable exactly as required first (router,")
        ap(" switch and PC links - this unlocks the port and link checks):")
        ap(f"    +{pts:,} pts  ->  approx {pct()}%")
        cabling_done = True
    for name in sorted(gui_checks):
        cs = gui_checks[name]
        pts = sum(satisfy(c) for c in cs)
        ep = loaded.endpoints.get(name)
        detail = ""
        if ep and ep.get("ports"):
            p0 = ep["ports"][0]
            detail = "IP " + p0["ip"] + ", mask " + p0["mask"]
            if p0.get("gw"):
                detail += ", gateway " + p0["gw"]
            if ep.get("dns"):
                detail += ", DNS " + ep["dns"]
        ap("")
        ap("[GUI] " + name + " - Desktop > IP Configuration" +
           (" (" + detail + ")" if detail else "") + ":")
        ap(f"    +{pts:,} pts  ->  approx {pct()}%")
    for name, model, commands in dev_blocks:
        ap("")
        ap("=== " + name + "  (" + model + ") - console/CLI ===")
        state = {"iface": None, "line_ctx": None}
        typed = set()
        dev_checks = [c for c in checks if c.section == name]
        violated = []
        for raw in commands.splitlines():
            low = _walk_norm(raw)
            new_pts = 0
            if low and low not in ("enable", "configure terminal", "end", "exit"):
                typed.add(low)
            if low.startswith("interface ") and len(low.split(None, 1)) > 1:
                state["iface"] = low.split(None, 1)[1]
            if low.startswith("line ") and len(low.split(None, 1)) > 1:
                first = low.split(None, 1)[1]
                state["line_ctx"] = (
                    "con" if first.startswith("con") else ("aux" if first.startswith("aux") else "vty")
                )
            if low == "exit":
                state["line_ctx"] = None
            if low in ("write memory", "copy running-config startup-config"):
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "startup_line" and key in typed:
                        new_pts += satisfy(c)
            if low.startswith("crypto key generate"):
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "crypto_key":
                        new_pts += satisfy(c)
            if low.startswith("no shutdown") and state["iface"] is not None:
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "port_up" and key == state["iface"]:
                        if cabling_done or not needs_cabling:
                            new_pts += satisfy(c)
                    elif kind == "port_down" and key == state["iface"]:
                        violated.append(state["iface"])
            if low.startswith("ip address ") and state["iface"] is not None:
                toks = set(low.split())
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "port_field":
                        val, ifc = key
                        if ifc == state["iface"] and val in toks:
                            new_pts += satisfy(c)
            if low == "service password-encryption":
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "spe":
                        new_pts += satisfy(c)
            if low.startswith("password ") and state.get("line_ctx"):
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "line_password" and key == state["line_ctx"]:
                        new_pts += satisfy(c)
            if low == "login" and state.get("line_ctx"):
                for c in dev_checks:
                    if id(c) in sat:
                        continue
                    kind, key = kinds[id(c)]
                    if kind == "line_login" and key == state["line_ctx"]:
                        new_pts += satisfy(c)
            for c in dev_checks:
                if id(c) in sat:
                    continue
                kind, key = kinds[id(c)]
                if kind == "running_line" and key == low:
                    new_pts += satisfy(c)
                elif kind == "cmd_value" and _walk_line_has(low, key):
                    new_pts += satisfy(c)
            if new_pts:
                ap(raw.rstrip() + "  +" + str(new_pts) + "p -> approx " + str(pct()) + "%")
            else:
                ap(raw.rstrip())
        for ifc in violated:
            ap("! WARNING: " + ifc + " must stay shutdown on " + name +
               " - do not type no shutdown there.")
    left = [
        (c, kinds[id(c)][1])
        for c in checks
        if kinds[id(c)][0] == "unsimulated" and id(c) not in sat
    ]
    missed = [
        c for c in checks if id(c) not in sat and kinds[id(c)][0] != "unsimulated"
    ]
    if missed:
        ap("")
        ap("NOT covered by this walk (unexpected - report to the maintainer):")
        for c in missed[:12]:
            ap("    " + " / ".join(c.path) + " (" + str(c.points) + " pts)")
    if left:
        ap("")
        ap("Graded items this walk cannot attribute to a typing step (" +
           str(sum(c.points for c, _ in left)) + " pts) - they depend on")
        ap("live state or GUI work this simulator does not model:")
        for c, _key in left[:12]:
            ap("    " + " / ".join(c.path) + " (" + str(c.points) + " pts)")
    ap("")
    ap(f"Walk complete: {earned[0]:,} of {total:,} pts -> approx {pct()}%")
    ap("")
    return "\n".join(L) + "\n"

def _canonical_subtree(node, prefix=""):
    """Flatten an XML subtree into sorted 'path=value' strings."""
    out = []

    def rec(el, path):
        text = (el.text or "").strip()
        if text:
            out.append(path + "=" + text)
        kids = list(el)
        counts = {}
        for ch in kids:
            counts[ch.tag] = counts.get(ch.tag, 0) + 1
        seen = {}
        for ch in kids:
            seen[ch.tag] = seen.get(ch.tag, 0) + 1
            label = ch.tag
            if counts[ch.tag] > 1:
                label = f"{ch.tag}[{seen[ch.tag]}]"
            rec(ch, f"{path}/{label}")

    rec(node, prefix)
    return sorted(out)


ENGINE_WATCHED = (
    "SECURITY",
    "DNS_CLIENT",
    "GATEWAY",
    "CONFIG_REGISTER",
    "DHCP_SERVERS",
)


def collect_engine_states(root: ET.Element):
    """Per snapshot: device name -> sorted engine field strings.

    Everything watched here is graded from the device engine (Services
    tabs, Desktop panels, device properties) - no IOS config paste can
    set these values, so the config diff alone can miss them."""
    states = []
    for block in root.iter("PACKETTRACER5"):
        devs = {}
        for dev in block.iter("DEVICE"):
            engine = dev.find("ENGINE")
            if engine is None:
                continue
            name = (engine.findtext("NAME") or "").strip()
            if not name:
                continue
            fields = []
            for tag in ENGINE_WATCHED:
                node = engine.find(tag)
                if node is not None:
                    fields.extend(_canonical_subtree(node, tag))
            devs[name] = sorted(set(fields))
        states.append(devs)
    return states


def crypto_key_devices(engine_states, start_idx: int, answer_idx: int):
    """Devices whose SSH key appears only in the answer (ENABLED 0 -> 1).

    The key is graded from ENGINE/SECURITY, which no config paste sets,
    so generated blocks add 'crypto key generate rsa' for these."""
    out = set()
    if not engine_states or len(engine_states) <= max(start_idx, answer_idx):
        return out
    start = engine_states[start_idx]
    answer = engine_states[answer_idx]
    for name, fields in answer.items():
        start_fields = start.get(name, [])
        ans_enabled = any("SECURITY/ENABLED=1" in f for f in fields)
        start_enabled = any("SECURITY/ENABLED=1" in f for f in start_fields)
        if ans_enabled and not start_enabled:
            out.add(name)
    return out


def inject_crypto_key(commands: str) -> str:
    """Insert the interactive RSA key generation just before 'end'."""
    if "crypto key generate rsa" in commands:
        return commands
    pair = ["crypto key generate rsa", "1024"]
    lines = commands.splitlines() if commands else []
    out = []
    inserted = False
    for line in lines:
        if not inserted and line.strip() == "end":
            out.extend(pair)
            inserted = True
        out.append(line)
    if not inserted:
        if not out or out[0].strip() != "enable":
            out = ["enable", "configure terminal"] + out
        out.extend(pair + ["end", "write memory"])
    return "\n".join(out)


def detect_alt_engines(root: ET.Element):
    """Warnings for grading engines this tool cannot read.

    - Variable Manager pools: the activity randomizes values per student.
    - Non-empty SCRIPT/CODE content: graded via the Scoring Model engine
      instead of the COMPARISONS tree. (SCRIPT_MODULE entries are PT
      extension plumbing - ActivitySequencer etc. - and are ignored.)"""
    warns = []
    for vm in root.iter("VARIABLE_MANAGER"):
        for pool in vm:
            if len(list(pool)):
                warns.append(
                    "VARIABLE_MANAGER pool '" + pool.tag + "' is not empty - "
                    "the activity uses randomized values, so the answer key "
                    "in this file may not match every student copy."
                )
                break
        else:
            continue
        break
    script_chars = 0
    for tag in ("SCRIPT", "CODE"):
        for el in root.iter(tag):
            script_chars += len((el.text or "").strip())
    if script_chars:
        warns.append(
            "scoring script content found (SCRIPT/CODE) - this activity may "
            "be graded by the Scoring Model engine; COMPARISONS totals can "
            "be incomplete."
        )
    return warns


def startup_drifts(loaded: Loaded):
    """[(device, [sample lines])] where the answer's startup config differs
    from its running config. Informational: live runs showed Check
    Results tolerates these, as long as 'write memory' was used."""
    if not loaded.snapshots:
        return []
    answer = loaded.snapshots[loaded.answer_idx]
    drifts = []
    for name in sorted(answer):
        dev = answer[name]
        if not dev.lines or not dev.startup:
            continue
        run_set = {" ".join(l.split()) for l in dev.lines if l.strip()}
        star_set = {" ".join(l.split()) for l in dev.startup if l.strip()}
        only_run = run_set - star_set
        only_star = star_set - run_set
        if only_run or only_star:
            samples = sorted(only_star)[:3] or sorted(only_run)[:3]
            drifts.append((name, samples))
    return drifts


_ENGINE_CHECK_HINTS = (
    ("SECURITY", ("crypto key", "modulus")),
    ("DNS_CLIENT", ("dns server",)),
    ("GATEWAY", ("default gateway",)),
    ("CONFIG_REGISTER", ("config-register",)),
    ("DHCP_SERVERS", ("dhcp",)),
)


def build_gui_checklist(loaded: Loaded) -> str:
    """GUI/engine rows for exactly the fields the graded (checkType=2)
    checks depend on - nothing else, to keep the list exam-true."""
    bar = "=" * 74
    lines = []
    ap = lines.append
    ap(bar)
    ap("GUI / ENGINE CHECKLIST - settings outside the IOS config")
    ap(bar)
    ap("")
    ap("These rows are engine-level settings that GRADED (checkType=2)")
    ap("checks depend on. Config pastes cannot set them - fix each one in")
    ap("the Packet Tracer GUI named in the hint.")
    ap("")
    start_states = (
        loaded.engine_states[loaded.start_idx] if loaded.engine_states else {}
    )
    answer_states = (
        loaded.engine_states[loaded.answer_idx] if loaded.engine_states else {}
    )
    answer_snaps = loaded.snapshots[loaded.answer_idx] if loaded.snapshots else {}
    graded_paths = {}
    for c in loaded.analysis.checks:
        if not c.graded:
            continue
        graded_paths.setdefault(c.section, set()).add(
            " / ".join(c.path).lower()
        )
    locked_tabs, _engines, _info = collect_locks(loaded.root)
    rows = 0
    skipped = 0
    for name in sorted(answer_states):
        start_fields = set(start_states.get(name, []))
        ans_fields = set(answer_states.get(name, []))
        changed = sorted(ans_fields - start_fields) + sorted(
            start_fields - ans_fields
        )
        if not changed:
            continue
        model = answer_snaps[name].model if name in answer_snaps else ""
        is_desktop = _is_desktop_device(model)
        dev_graded = graded_paths.get(name, set())
        dev_rows = []
        for field in changed:
            tag = field.split("=", 1)[0].split("/", 1)[0]
            if tag == "DHCP_SERVERS" and not is_desktop:
                continue  # router DHCP pools live in the config diff
            if tag in ("GATEWAY", "DNS_CLIENT") and not is_desktop:
                continue
            hints = next(
                (h for t, h in _ENGINE_CHECK_HINTS if t == tag),
                ("",),
            )
            if not any(h in p for p in dev_graded for h in hints):
                skipped += 1
                continue
            dev_rows.append(field)
        if not dev_rows:
            continue
        rows += len(dev_rows)
        ap(f"  {name}  ({model or '?'})")
        security_shown = False
        for field in dev_rows:
            tag = field.split("=", 1)[0].split("/", 1)[0]
            path_part = field.split("=", 1)[0]
            value = field.split("=", 1)[-1] if "=" in field else field
            state = (
                "answer expects" if field in ans_fields else "answer removed"
            )
            if tag == "SECURITY":
                if security_shown:
                    continue
                security_shown = True
                ap(
                    "    - SECURITY: the answer expects an SSH key the start"
                    " does not have"
                )
                ap(
                    "        fix in: the paste block already ends with"
                    " 'crypto key generate rsa' + '1024'"
                )
                continue
            if tag == "DNS_CLIENT":
                hint = "Desktop > IP Configuration > DNS Server field"
            elif tag == "GATEWAY":
                hint = "Desktop > IP Configuration > Default Gateway field"
            elif tag == "CONFIG_REGISTER":
                hex_note = ""
                if value.isdigit():
                    hex_note = f" (0x{int(value):04x})"
                hint = f"CLI: config-register {value}{hex_note} (then reload)"
            elif tag == "DHCP_SERVERS":
                hint = "Services > DHCP (edit the pool fields)"
            else:
                hint = "check the device's Config/Services tabs"
            ap(f"    - {path_part}: {state} {value}")
            ap(f"        fix in: {hint}")
        ap("")
    if not rows:
        ap("  (no graded engine-level differences - nothing to do in the GUI)")
        ap("")
    if skipped:
        ap(
            f"  ({skipped} other engine difference(s) exist, but nothing"
        )
        ap("   graded depends on them - skipped to keep this list exam-true.)")
        ap("")
    crypto = sorted(loaded.crypto_devices)
    if crypto:
        ap("SSH KEY NOTE")
        ap("------------")
        for name in crypto:
            locked = "Device Use CLI Tab" in (locked_tabs.get(name) or set())
            extra = (
                " Its CLI tab is locked - reach the CLI via a console"
                " session (or another router) after pasting."
                if locked
                else "",
            )
            extra = extra[0]
            ap(
                f"  {name}: the answer has an SSH key the start does not."
            )
            ap(
                "  The paste block already ends with 'crypto key generate rsa'"
                " + '1024' - paste it exactly like that." + extra
            )
        ap("")
    drifts = startup_drifts(loaded)
    if drifts:
        ap("STARTUP CONFIG DRIFT (informational - live runs showed Check")
        ap("Results tolerates these; 'write memory' at the end of each")
        ap("block is what makes the startup checks pass)")
        for name, samples in drifts:
            ap(f"  {name}: answer startup differs from its running config, e.g.")
            for sample in samples[:2]:
                ap(f"      {sample}")
        ap("")
    warns = detect_alt_engines(loaded.root)
    if warns:
        ap("GRADING ENGINE WARNINGS")
        ap("-----------------------")
        for warn in warns:
            ap(wrap(warn, indent=2))
        ap("")
    ap("Finish: after any GUI changes, Check Results, then save the .pka once.")
    ap("")
    return "\n".join(lines) + "\n"

class Loaded:
    """Everything read from the activity, decoded once and reused."""

    def __init__(self, pka: Path, root: ET.Element, version: str):
        self.pka = pka
        self.root = root
        self.version = version
        self.analysis = Analysis(root, pka, version)
        self.snapshots = collect_snapshots(root)
        self.start_idx = 0
        self.answer_idx = 0
        self.per_device = {}
        self.unchanged = []
        self.endpoints = {}
        self.pdus = []
        self.grading = grading_scope(root)
        self.engine_states = []
        self.crypto_devices = set()

        if self.has_configs:
            self.start_idx, self.answer_idx = pick_snapshots(
                self.snapshots, self.analysis.checks
            )
            self.engine_states = collect_engine_states(root)
            self.crypto_devices = crypto_key_devices(
                self.engine_states, self.start_idx, self.answer_idx
            )
            self.per_device, self.unchanged = build_all_commands(
                self.snapshots,
                self.start_idx,
                self.answer_idx,
                crypto_devices=self.crypto_devices,
            )
            self.endpoints = collect_endpoint_settings(root)
            self.pdus = collect_pdus(root)

    @property
    def has_configs(self) -> bool:
        return any(
            dev.lines for snapshot in self.snapshots for dev in snapshot.values()
        )


def load_activity(pka: Path) -> Loaded:
    text = decode_file(pka)
    root = parse_xml(text)
    version = (root.findtext("VERSION") or "").strip() or "unknown"
    return Loaded(pka, root, version)


# --------------------------------------------------------------------------
# Step-by-step activity guide (deterministic: no AI, no internet)
# --------------------------------------------------------------------------
def _looks_like_switch(model: str) -> bool:
    m = (model or "").strip().lower()
    return m.startswith(("2950", "2960", "3560", "3650")) or "switch" in m


def _is_desktop_device(model: str) -> bool:
    """True for devices that have a Desktop tab (PCs, servers, laptops)."""
    m = (model or "").strip().lower()
    return m.startswith(("pc-", "server-", "laptop-", "tablet-"))


def collect_login_info(lines):
    """Console / vty / enable login facts from one running-config."""
    info = {
        "console_pw": "",
        "vty_pw": "",
        "vty_login_local": False,
        "enable_plain": "",
        "enable_hash": False,
        "enable_hash_val": "",
        "users": [],
    }
    block = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped == "!":
            block = None
            continue
        low = stripped.lower()
        indented = raw[:1].isspace()
        if low.startswith("enable secret"):
            info["enable_hash"] = True
            m = re.search(r"\$1\$\S+", stripped)
            if m:
                info["enable_hash_val"] = m.group(0)
        elif low.startswith("enable password"):
            info["enable_plain"] = stripped[len("enable password"):].strip()
        elif low.startswith("username ") and "password" in low.split():
            parts = stripped.split()
            i = parts.index("password")
            rest = parts[i + 1:]
            if len(rest) >= 2 and rest[0] == "0":
                info["users"].append(f"{parts[1]} / {rest[1]}")
            elif rest and rest[0] not in ("0", "7"):
                info["users"].append(f"{parts[1]} / {rest[0]}")
        if not indented:
            block = low if low.startswith("line ") else None
            continue
        if block and block.startswith("line con"):
            if low.startswith("password "):
                info["console_pw"] = stripped[len("password "):].strip()
        elif block and block.startswith("line vty"):
            if low.startswith("password "):
                info["vty_pw"] = stripped[len("password "):].strip()
            elif low == "login local":
                info["vty_login_local"] = True
    return info


def collect_services(root: ET.Element):
    """DNS / NTP facts for server devices, from the answer snapshot."""
    snaps = list(root.iter("PACKETTRACER5"))
    out = {}
    if not snaps:
        return out
    for dev in snaps[-1].iter("DEVICE"):
        eng = dev.find("ENGINE")
        if eng is None:
            continue
        name = (eng.findtext("NAME") or "").strip()
        ds = eng.find(".//DNS_SERVER")
        ntp = eng.find(".//NTP_SERVER")
        if ds is None and ntp is None:
            continue
        records = []
        if ds is not None:
            db = ds.find("NAMESERVER-DATABASE")
            if db is not None:
                for rec in db.findall("RESOURCE-RECORD"):
                    records.append({
                        "type": (rec.findtext("TYPE") or "").strip(),
                        "name": (rec.findtext("NAME") or "").strip(),
                        "ip": (rec.findtext("IPADDRESS") or "").strip(),
                    })
        out[name] = {
            "dns_on": (ds.findtext("ENABLED") or "").strip() if ds is not None else "",
            "records": records,
            "ntp_on": (ntp.findtext("ENABLED") or "").strip() if ntp is not None else "",
        }
    return out


def collect_console_cables(root: ET.Element):
    """Rollover (console) cables: {device: ["Console -> PC6 (RS 232)", ...]}."""
    snaps = list(root.iter("PACKETTRACER5"))
    if not snaps:
        return {}
    last = snaps[-1]
    blobs = []
    for dev in last.iter("DEVICE"):
        eng = dev.find("ENGINE")
        if eng is None:
            continue
        name = (eng.findtext("NAME") or "").strip()
        blobs.append((name, ET.tostring(dev, encoding="unicode")))
    out = {}
    for cable in last.findall(".//CABLE"):
        if (cable.findtext("TYPE") or "").strip().lower() != "erollover":
            continue
        ports = cable.findall("PORT")
        ends = []
        for i, tag in ((0, "FROM"), (1, "TO")):
            ref = (cable.findtext(tag) or "").replace("save-ref-id:", "").strip()
            pname = (ports[i].text or "?").strip() if len(ports) > i else "?"
            hit = "?"
            for name, blob in blobs:
                if ref and ref in blob:
                    hit = name
                    break
            ends.append((hit, pname))
        if len(ends) == 2:
            for i in (0, 1):
                dev, port = ends[i]
                peer_dev, peer_port = ends[1 - i]
                out.setdefault(dev, []).append(
                    f"{port} -> {peer_dev} ({peer_port})"
                )
    return out


def collect_instructions_text(root: ET.Element) -> str:
    """Plain text of the activity's instruction pages (HTML stripped)."""
    node = root.find(".//INSTRUCTIONS")
    if node is None:
        return ""
    raw = "".join(node.itertext())
    raw = re.sub(r"(?is)<(style|script).*?</\1>", " ", raw)
    raw = re.sub(r"(?s)<!--.*?-->", " ", raw)
    text = re.sub(r"(?s)<[^>]*>", " ", raw)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _load_known_passwords() -> dict:
    """Verified hash -> plaintext pairs from known_passwords.json."""
    try:
        return json.loads(
            (HERE / "known_passwords.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return {}


def _login_oneline(info: dict, known: dict) -> str:
    """One readable LOGIN line for a device, from its start config."""
    bits = []
    if info["console_pw"]:
        bits.append(f"Password: {info['console_pw']}")
    else:
        bits.append("no console password (press Enter if asked)")
    if info["enable_plain"]:
        bits.append(f"enable, Password: {info['enable_plain']}")
    elif info["enable_hash_val"] and known.get(info["enable_hash_val"]):
        bits.append(f"enable, Password: {known[info['enable_hash_val']]}")
    elif info["enable_hash_val"]:
        bits.append("enable, Password: (hash not in known_passwords.json -")
        bits.append("see the instructions appendix)")
    else:
        bits.append("enable (no enable password at start)")
    return "LOGIN: " + " -> ".join(bits)


def _login_block(info: dict, locked: bool, known: dict, console_entry) -> list:
    """How to open and log in to one device, from its start config."""
    out = []
    if locked:
        out.append("      ACCESS: CLI is LOCKED - use the console or SSH:")
        if console_entry:
            out.append(f"        - Console: cable already attached ({console_entry})")
            out.append("          -> open that PC > Desktop > Terminal > OK (9600 8 N 1).")
        else:
            out.append("        - Console: connect Console (device) to RS232 (a PC),")
            out.append("          then PC > Desktop > Terminal > OK (9600 8 N 1).")
        out.append("        - SSH: once this device's SSH settings are configured")
        out.append("          and routes to it work.")
    else:
        out.append("      ACCESS: configure with the CLI tab (open in this activity).")
    out.append("      " + _login_oneline(info, known))
    if info["vty_login_local"] and info["users"]:
        out.append(f"      SSH login after config: {', '.join(info['users'])}")
    elif info["vty_pw"]:
        out.append(f"      vty password at start: {info['vty_pw']}")
    return out


def build_guide_report(loaded: Loaded) -> str:
    locked_tabs, engines, lock_info = collect_locks(loaded.root)
    cli_locked = {
        name for name, tabs in locked_tabs.items() if "Device Use CLI Tab" in tabs
    }
    services = collect_services(loaded.root)
    console = collect_console_cables(loaded.root)
    known = _load_known_passwords()
    instructions = collect_instructions_text(loaded.root)
    snapshots = loaded.snapshots
    start = snapshots[loaded.start_idx] if snapshots else {}
    per_device = loaded.per_device
    endpoints = loaded.endpoints
    pdus = loaded.pdus
    analysis = loaded.analysis

    L = []
    add = L.append
    add("=" * 74)
    add(" STEP-BY-STEP ACTIVITY GUIDE - " + loaded.pka.name)
    add("=" * 74)
    add("Generated by PKA Score Inspector v" + APP_VERSION
        + " - no AI, no internet, no guessing.")
    add("Every value comes from the activity file itself: the answer config,")
    add("the lock tree, the endpoint settings, the server services.")
    add("")
    add(f"Graded total: {analysis.graded_points:,} points across "
        f"{analysis.graded_checks:,} checks (checkType=2 leaves).")
    add(f"Reference-only (in file, not scored): {analysis.ref_points:,} points.")
    if lock_info["enabled"] is False:
        add("NOTE: pristine copy (locking tree enabled=\"no\") - Packet Tracer")
        add("still enforces the per-device tab locks below.")
    add("")

    add("=" * 74)
    add("STEP 1  HOW TO REACH EACH DEVICE (from the activity's locks)")
    add("=" * 74)
    add("")
    add("Grading only checks the final state, but respect the locks:")
    add("locked CLI means the instructor wants console/SSH access instead.")
    add("")
    open_cli = sorted(name for name in per_device if name not in cli_locked)
    locked_cli = sorted(name for name in per_device if name in cli_locked)
    for name in open_cli:
        model, _commands = per_device[name]
        dev = start.get(name)
        info = collect_login_info(dev.lines if dev else [])
        kind = "switch" if _looks_like_switch(model) else "router"
        add(f"  {name}  ({model}, {kind})")
        L.extend(_login_block(info, False, known, (console.get(name) or [None])[0]))
        add("")
    for name in locked_cli:
        model, _commands = per_device[name]
        dev = start.get(name)
        info = collect_login_info(dev.lines if dev else [])
        add(f"  {name}  ({model})")
        L.extend(_login_block(info, True, known, (console.get(name) or [None])[0]))
        add("")
    add("")

    add("=" * 74)
    add("STEP 2  IP CONFIGURATION (Desktop tab - PCs and servers only)")
    add("=" * 74)
    add("")
    desktop = {
        name: e for name, e in endpoints.items()
        if _is_desktop_device(e["model"])
    }
    if desktop:
        for name, e in sorted(desktop.items()):
            add(f"  {name} ({e['model']}) - Desktop > IP Configuration:")
            for p in e["ports"]:
                add(f"    {p['name']}:  IP {p['ip']}   mask {p['mask']}   "
                    f"gateway {p['gw']}")
            if e.get("dns"):
                add(f"    DNS server:  {e['dns']}")
        add("")
        add("Choose Static on each device. Switches and routers are done in")
        add("STEP 4 with the CLI / console blocks.")
    else:
        add("  (no Desktop-configurable devices found in the file)")
    add("")

    add("=" * 74)
    add("STEP 3  SERVER SERVICES (Services tab - the answer network's state)")
    add("=" * 74)
    add("")
    wrote_services = False
    for name, s in sorted(services.items()):
        if s["records"] or s["dns_on"] == "1" or s["ntp_on"] == "1":
            wrote_services = True
            state = "ON" if s["dns_on"] == "1" else "off"
            add(f"  {name}: DNS service {state}")
            for rec in s["records"]:
                add(f"    Record {rec['type']:<6} {rec['name']:<24} -> {rec['ip']}")
            if s["ntp_on"] == "1":
                add("    NTP service: ON (verify it in Services > NTP)")
    if not wrote_services:
        add("  (no DNS/NTP services enabled on any server in the answer network)")
    add("")

    add("=" * 74)
    add("STEP 4  CONFIGURE THE CLI DEVICES (one block at a time)")
    add("=" * 74)
    add("")
    add("The order inside each group does not change the score. Paste one")
    add("block, wait for the prompt, then the next. If a paste drops")
    add("characters, enter that line again - the commands are idempotent.")
    add("")
    if not per_device:
        add("  (no config differences - every device already matches the answer)")
    for name in open_cli:
        model, commands = per_device[name]
        dev = start.get(name)
        info = collect_login_info(dev.lines if dev else [])
        add("-" * 74)
        add(f"  {name}  ({model}) - configure with the CLI tab")
        add(f"  {_login_oneline(info, known)}")
        add("-" * 74)
        add(commands.rstrip())
        add("")
    for name in locked_cli:
        model, commands = per_device[name]
        dev = start.get(name)
        info = collect_login_info(dev.lines if dev else [])
        add("-" * 74)
        add(f"  {name}  ({model}) - CLI LOCKED: enter via console (STEP 1)")
        add(f"  {_login_oneline(info, known)}")
        add("-" * 74)
        add(commands.rstrip())
        add("")
    add("")

    add("=" * 74)
    add("STEP 5  FINISH: SAVE, TEST, CHECK")
    add("=" * 74)
    add("")
    add("  1. On every CLI device: copy running-config startup-config")
    graded_pdus = [p for p in pdus if p.get("graded")]
    add("  2. Graded connectivity tests (Check Results runs these itself;")
    add("     the network must work so they succeed):")
    if graded_pdus:
        for p in graded_pdus:
            add(f"       {p['src']} -> {p['dst']} ({p['dstip']})  "
                f"[{p['points']} pts, condition={p.get('condition') or '?'}]")
    else:
        add("       (no graded PDUs in this activity)")
    add("  3. Open the activity window and run Check Results for the score.")
    add("  4. Save the .pka once, at the end (File > Save).")
    add("")
    add("  Fresh practice run: work on a File > Save As copy so the original")
    add("  file keeps its own history.")
    add("")

    if instructions:
        add("=" * 74)
        add("APPENDIX  THE ACTIVITY'S OWN INSTRUCTIONS (extracted from the file)")
        add("=" * 74)
        add("")
        text = instructions
        if len(text) > 16000:
            text = text[:16000] + (
                "\n... (truncated - the full text is on the"
                " instruction pages inside Packet Tracer)"
            )
        add(text)
        add("")
    return "\n".join(L) + "\n"


def build_locks_report(loaded: Loaded) -> str:
    locked_tabs, engines, lock_info = collect_locks(loaded.root)
    log = collect_command_log(loaded.root)
    cli_locked = sorted(
        name for name, tabs in locked_tabs.items() if "Device Use CLI Tab" in tabs
    )
    lines = [
        "DEVICE LOCKS AND COMMAND LOG - " + loaded.pka.name,
        "Generated by PKA Score Inspector v" + APP_VERSION,
        "",
        "The activity's locking tree lists everything the instructor locked",
        "for this activity. A 'Use ... Tab' lock means Packet Tracer refuses",
        "that tab on that device (the 'device is locked' popup).",
    ]
    if lock_info["enabled"] is False:
        lines.append(
            "NOTE: pristine copy - the locking tree ships DISABLED "
            "(enabled=\"no\")."
        )
        lines.append(
            "Packet Tracer still enforces the per-device tab locks "
            "(verified live)."
        )
    lines.append("")
    if locked_tabs:
        lines.append("LOCKS PER DEVICE (activity locking tree)")
        lines.append("----------------------------------------")
        for name in sorted(locked_tabs):
            pretty = []
            for tab in sorted(locked_tabs[name]):
                text = tab.replace("Device Use ", "").replace("Device ", "")
                text = text.replace(" Tab", " tab")
                pretty.append(text)
            lines.append(f"  {name:<28} {', '.join(pretty)}")
        lines.append("")
    if lock_info["global"]:
        lines.append("ACTIVITY-WIDE LOCKS (apply to the whole workspace)")
        lines.append("--------------------------------------------------")
        for item in lock_info["global"]:
            lines.append(f"  {item}")
        lines.append("")
    locked_flags = {name: flags for name, flags in engines.items() if flags}
    if locked_flags:
        lines.append("DEVICE LOCK FLAGS (LOCK_SETTINGS in the network section)")
        lines.append("--------------------------------------------------------")
        for name in sorted(locked_flags):
            flags = locked_flags[name]
            desc = f"DLOCK={flags['dlock']}  LOCK={flags['lock']}"
            if flags["passwd"]:
                desc += "  (lock password set)"
            lines.append(f"  {name:<28} {desc}")
        lines.append("")
    console = collect_console_cables(loaded.root)
    if console:
        lines.append("CONSOLE CABLES ALREADY IN THE TOPOLOGY")
        lines.append("-------------------------------------")
        lines.append("A device with a console cable is reached from the PC side:")
        lines.append("open that PC > Desktop > Terminal (9600 8 N 1) - this is the")
        lines.append("handy path when the device's own CLI tab is locked.")
        lines.append("")
        for name in sorted(console):
            for entry in console[name]:
                lines.append(f"  {name:<28} {entry}")
        lines.append("")
    lines.append("STORED COMMAND LOG (inside this .pka)")
    lines.append("-------------------------------------")
    if log["count"]:
        span = ""
        if log["first"] and log["last"]:
            span = (
                f", {log['first']:%b %d %H:%M:%S} to "
                f"{log['last']:%H:%M:%S}"
            )
        lines.append(f"  {log['count']} CLI entries saved{span}")
        if log.get("unread"):
            lines.append(f"  ({log['unread']} entries could not be decoded)")
        for name, count in sorted(log["devices"].items(), key=lambda kv: -kv[1]):
            marker = "  [CLI tab locked]" if name in cli_locked else ""
            lines.append(f"    {name:<28} {count}{marker}")
        locked_total = sum(
            count for name, count in log["devices"].items() if name in cli_locked
        )
        if cli_locked and locked_total:
            lines.append("")
            lines.append(
                f"  {locked_total} of {log['count']} entries were typed on devices"
            )
            lines.append("  whose CLI tab is locked in the locking tree.")
        lines += [
            "",
            "Each entry records the date, device, prompt, and the exact text",
            "typed into a CLI tab (the command only, never its output). The",
            "log accumulates across saves and travels inside the saved .pka.",
            "Passwords typed at a 'Password:' prompt are not logged.",
            "Packet Tracer has a command-log viewer - this activity's tree",
            "has a 'View Command Log' item and it is NOT locked here - so",
            "treat the log as part of the file you hand in.",
        ]
    else:
        lines.append("  No entries - this file has no stored command log.")
    lines.append("")
    extra_flags = []
    fwd = (loaded.root.findtext(".//FORWARD_ANS_SIM_MS") or "").strip()
    if fwd and fwd != "0":
        extra_flags.append(f"FORWARD_ANS_SIM_MS = {fwd} (non-default)")
    unlock = (
        loaded.root.findtext(".//UNLOCK_ASSESSMENT_ITEM_PERCENT") or ""
    ).strip()
    if unlock and unlock != "100":
        extra_flags.append(
            f"UNLOCK_ASSESSMENT_ITEM_PERCENT = {unlock} (non-default)"
        )
    odb = obf = 0
    for nm in loaded.root.iter("NAME"):
        if nm.attrib.get("overrideDBGrading") not in (None, "", "false"):
            odb += 1
        if nm.attrib.get("obfuscateName") not in (None, "", "false"):
            obf += 1
    if odb:
        extra_flags.append(
            f"overrideDBGrading on {odb} item(s) (graded from the answer "
            "network even when locked)"
        )
    if obf:
        extra_flags.append(
            f"obfuscateName on {obf} item(s) (values hidden in the UI)"
        )
    warns = detect_alt_engines(loaded.root)
    if extra_flags or warns:
        lines.append("ASSESSMENT FLAGS (informational)")
        lines.append("--------------------------------")
        for item in extra_flags:
            lines.append(f"  {item}")
        for warn in warns:
            lines.append(wrap(warn, indent=2))
        lines.append("")
    return "\n".join(lines)


def print_locks(loaded: Loaded) -> None:
    section("LOCKS AND COMMAND LOG")
    locked_tabs, engines, lock_info = collect_locks(loaded.root)
    cli_locked = sorted(
        name for name, tabs in locked_tabs.items() if "Device Use CLI Tab" in tabs
    )
    if lock_info["enabled"] is False:
        print('  Note: pristine copy (tree enabled="no") - tab locks are still enforced.')
    if cli_locked:
        print(f"  CLI tab locked on: {', '.join(cli_locked)}")
    else:
        print("  No device has its CLI tab locked.")
    other = sorted(name for name in locked_tabs if name not in cli_locked)
    if other:
        print(f"  Other tab locks on {len(other)} device(s) (Config tab etc.).")
    if lock_info["global"]:
        print(f"  Activity-wide locks: {', '.join(lock_info['global'])}")
    flagged = sorted(
        name for name, flags in engines.items()
        if flags and flags["dlock"] == "1"
    )
    if flagged:
        print(f"  Device lock flag (DLOCK=1) on {len(flagged)} end device(s).")
    log = collect_command_log(loaded.root)
    if log["count"]:
        span = ""
        if log["first"] and log["last"]:
            span = f" ({log['first']:%b %d %H:%M}-{log['last']:%H:%M})"
        print(f"  Stored command log: {log['count']} CLI entries{span}:")
        for name, count in sorted(log["devices"].items(), key=lambda kv: -kv[1]):
            marker = "  [CLI tab locked]" if name in cli_locked else ""
            print(f"    {name:<26} {count}{marker}")
        locked_total = sum(
            count for name, count in log["devices"].items() if name in cli_locked
        )
        if cli_locked and locked_total:
            print(
                f"  -> {locked_total} of {log['count']} entries were typed on "
                "CLI-locked devices."
            )
    else:
        print("  Stored command log: none in this file.")


def print_file_card(loaded: Loaded) -> None:
    analysis = loaded.analysis
    size = human_size(loaded.pka.stat().st_size)
    print()
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")
    print(f"  {C.BOLD}ACTIVITY LOADED{C.RESET}")
    print(f"  {C.CYAN}{'-' * (WIDTH - 2)}{C.RESET}")
    print(f"  {'File':<10} {loaded.pka.name}  {C.DIM}({size}){C.RESET}")
    print(f"  {'PT build':<10} {loaded.version}")
    print(
        f"  {'Grading':<10} {C.BOLD}{analysis.total:,}{C.RESET} points across "
        f"{C.BOLD}{len(analysis.checks):,}{C.RESET} checks"
    )
    if not analysis.checks:
        print(
            f"  {'Note':<10} {C.YELLOW}no grading tree found "
            f"(this looks like a plain topology){C.RESET}"
        )
    if XML_SANITIZED:
        print(
            f"  {'Note':<10} {C.YELLOW}file contained raw control characters "
            f"(sanitized for parsing){C.RESET}"
        )
    for warn in detect_alt_engines(loaded.root):
        print(f"  {'Warning':<10} {C.YELLOW}{warn}{C.RESET}")
    if loaded.has_configs:
        line = f"  {'Devices':<10} {len(loaded.per_device)} need work"
        if loaded.unchanged:
            line += f", {len(loaded.unchanged)} already match"
        print(line)

    locked_tabs, _engines, _lock_info = collect_locks(loaded.root)
    cli_locked = sorted(
        name for name, tabs in locked_tabs.items() if "Device Use CLI Tab" in tabs
    )
    if cli_locked:
        print(
            f"  {'CLI locked':<10} {C.BOLD}{len(cli_locked)}{C.RESET} device(s): "
            + ", ".join(cli_locked)
        )
    log = collect_command_log(loaded.root)
    if log["count"]:
        span = ""
        if log["first"] and log["last"]:
            span = f"  ({log['first']:%b %d %H:%M}-{log['last']:%H:%M})"
        print(
            f"  {'Cmd log':<10} {C.BOLD}{log['count']}{C.RESET} stored CLI "
            f"entries{span}"
        )


def run(loaded: Loaded, mode: str, outdir: Path, quiet: bool) -> None:
    pka = loaded.pka
    analysis = loaded.analysis
    report_dir = outdir / f"{pka.stem}_report"
    written = []

    if mode in ("commands", "all", "graded", "minimal", "scorewalk") and not loaded.has_configs:
        raise ToolError(
            "This file has no running-config text, so there is nothing to "
            "build commands from. It may be a plain topology rather than a "
            "graded activity."
        )

    # Clear only the subfolder being regenerated, so a user can look at the
    # scoring report, come back to the menu, and add the commands without
    # deleting the first report.
    if mode in ("score", "all"):
        scoring_dir = report_dir / "scoring"
        reset_dir(scoring_dir)
        for path in write_scoring_files(scoring_dir, analysis):
            written.append(path.relative_to(report_dir))

    if mode in ("commands", "all"):
        commands_dir = report_dir / "commands"
        reset_dir(commands_dir)
        for path in write_command_files(
            commands_dir, pka.name, loaded.per_device, loaded.endpoints, loaded.pdus
        ):
            written.append(path.relative_to(report_dir))

        changes_path = report_dir / "changes.txt"
        write_file(
            changes_path,
            build_changes_report(
                loaded.snapshots, loaded.start_idx, loaded.answer_idx
            ),
        )
        written.append(Path("changes.txt"))

    if mode in ("locks", "all"):
        locks_path = report_dir / "locks_and_log.txt"
        write_file(locks_path, build_locks_report(loaded))
        written.append(Path("locks_and_log.txt"))

    if mode == "graded":
        graded_path = report_dir / "GRADED_SCOPE.txt"
        write_file(graded_path, build_graded_report(loaded))
        written.append(Path("GRADED_SCOPE.txt"))

    if mode == "minimal":
        minimal_path = report_dir / "MINIMAL.txt"
        write_file(minimal_path, build_minimal_report(loaded))
        written.append(Path("MINIMAL.txt"))

    if mode == "scorewalk":
        walk_path = report_dir / "SCORE_WALK.txt"
        write_file(walk_path, build_score_walk(loaded))
        written.append(Path("SCORE_WALK.txt"))

    if mode in ("guide", "all"):
        guide_path = report_dir / "GUIDE.txt"
        write_file(guide_path, build_guide_report(loaded))
        written.append(Path("GUIDE.txt"))
        gui_path = report_dir / "GUI_CHECKLIST.txt"
        write_file(gui_path, build_gui_checklist(loaded))
        written.append(Path("GUI_CHECKLIST.txt"))

    has_scoring = (report_dir / "scoring").is_dir()
    has_commands = (report_dir / "commands").is_dir()
    has_locks = (report_dir / "locks_and_log.txt").is_file()
    has_guide = (report_dir / "GUIDE.txt").is_file()
    has_graded = (report_dir / "GRADED_SCOPE.txt").is_file()
    has_minimal = (report_dir / "MINIMAL.txt").is_file()
    has_scorewalk = (report_dir / "SCORE_WALK.txt").is_file()
    effective_mode = (
        "all"
        if has_scoring and has_commands
        else "minimal"
        if has_minimal and not has_scoring and not has_commands
        else "scorewalk"
        if has_scorewalk and not has_scoring and not has_commands
        else "guide"
        if has_guide and not has_scoring and not has_commands
        else "locks"
        if has_locks and not has_scoring and not has_commands
        else "graded"
        if has_graded and not has_scoring and not has_commands
        else "score"
        if has_scoring
        else "commands"
    )
    extra_lines = []
    if (report_dir / "GRADED_SCOPE.txt").is_file():
        extra_lines.append(
            "GRADED_SCOPE.txt                what Check Results scores + blocks for those devices only"
        )
    if (report_dir / "MINIMAL.txt").is_file():
        extra_lines.append(
            "MINIMAL.txt                     graded devices only - least-typing paste blocks"
        )
    if (report_dir / "SCORE_WALK.txt").is_file():
        extra_lines.append(
            "SCORE_WALK.txt                  expected Check Results % after every step"
        )
    if (report_dir / "GUI_CHECKLIST.txt").is_file():
        extra_lines.append(
            "GUI_CHECKLIST.txt               engine-level settings the graded checks need"
        )
    write_file(
        report_dir / "README.txt",
        build_report_readme(
            analysis,
            effective_mode,
            len(loaded.snapshots),
            loaded.start_idx,
            loaded.answer_idx,
            len(loaded.per_device),
            len(loaded.unchanged),
            len(loaded.endpoints),
            len(loaded.pdus),
            extra_lines=extra_lines,
        ),
    )
    written.append(Path("README.txt"))

    if quiet:
        return

    if mode in ("score", "all"):
        print_scoring(
            analysis,
            report_dir / "scoring" / "scoring_all.txt",
            report_dir / "scoring" / "scoring_key.txt",
        )
    if mode in ("commands", "all"):
        print_commands(
            analysis,
            loaded.snapshots,
            loaded.start_idx,
            loaded.answer_idx,
            loaded.per_device,
            loaded.unchanged,
            loaded.endpoints,
            loaded.pdus,
            report_dir / "commands" / "ALL_COMMANDS.txt",
        )
    if mode in ("locks", "all"):
        print_locks(loaded)
    print_written(report_dir, written)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pka_score.py",
        description=(
            "Inspect a Packet Tracer activity's grading key and generate "
            "the IOS commands that earn the points."
        ),
    )
    parser.add_argument("pka", nargs="?", help="path to a .pka or .pkt file")
    parser.add_argument(
        "--mode",
        choices=("score", "commands", "all", "locks", "guide", "graded", "minimal", "scorewalk"),
        help="skip the interactive menu",
    )
    parser.add_argument(
        "--outdir",
        help="where to create <name>_report (default: next to the file)",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="skip the final Enter prompt",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="write files without console output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {APP_VERSION}",
    )
    args = parser.parse_args(argv)

    show_ui = not args.quiet
    pause_at_end = not args.no_pause and not args.quiet

    if show_ui:
        banner()

    try:
        pka_arg = args.pka
        if not pka_arg:
            if not show_ui:
                raise ToolError("No .pka/.pkt file given.")
            pka_arg = choose_file()
            if not pka_arg:
                print()
                print(wrap("No file selected. Nothing to do."))
                return 0

        pka = Path(pka_arg).expanduser().resolve()
        if not pka.exists():
            raise ToolError(f"File not found: {pka}")
        if pka.suffix.lower() not in (".pka", ".pkt") and show_ui:
            print(
                f"  {C.YELLOW}warning:{C.RESET} "
                f"'{pka.suffix or 'no extension'}' is not .pka/.pkt; "
                "trying anyway"
            )

        outdir = (
            Path(args.outdir).expanduser().resolve() if args.outdir else pka.parent
        )

        if show_ui:
            print()
            print(f"  Reading {C.BOLD}{pka.name}{C.RESET} ...", end="", flush=True)
            started = time.perf_counter()
            loaded = load_activity(pka)
            elapsed = time.perf_counter() - started
            print(f" done {C.DIM}({elapsed:.1f}s){C.RESET}")
            print_file_card(loaded)
        else:
            loaded = load_activity(pka)

        if args.mode:
            run(loaded, args.mode, outdir, args.quiet)
            if pause_at_end:
                pause()
            return 0

        if not show_ui:
            run(loaded, "all", outdir, True)
            return 0

        default = "3"
        generated = False
        while True:
            mode = ask_mode(default)
            if mode == "quit":
                break
            try:
                run(loaded, mode, outdir, False)
                generated = True
            except ToolError as exc:
                print()
                print(f"  {C.RED}ERROR:{C.RESET} {exc}")
            default = "Q"

        if generated:
            print()
            print(
                f"  {C.DIM}Report folder: "
                f"{outdir / (pka.stem + '_report')}{C.RESET}"
            )
        if pause_at_end:
            pause()
        return 0

    except ToolError as exc:
        print()
        print(f"  {C.RED}ERROR:{C.RESET} {exc}")
        if pause_at_end:
            pause()
        return 1
    except KeyboardInterrupt:
        print("\n  Cancelled.")
        return 130
    except Exception as exc:  # pragma: no cover
        print()
        print(f"  {C.RED}UNEXPECTED ERROR:{C.RESET} {exc}")
        import traceback

        traceback.print_exc()
        if pause_at_end:
            pause()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
