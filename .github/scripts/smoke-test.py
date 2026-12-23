#!/usr/bin/env python3
"""Exercise the installed release APK through Android's accessibility tree."""

import argparse
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

PACKAGE = "ai.passman.android"
ACCOUNT = "smokeuser"
MASTER = "Smoke-Passw0rd-2026"
ENTRY = "SmokeEntry"
LOGIN = "smokelogin"
VAULT_TIMEOUT = 120
SDK = os.environ.get("ANDROID_HOME")
ADB = str(Path(SDK) / "platform-tools/adb") if SDK else "adb"
last_ui = ""
current_step = "Check emulator"


def adb(*command, timeout=15):
    result = subprocess.run([ADB, "-s", args.serial, *command], timeout=timeout,
                            capture_output=True, text=True, errors="replace")
    if result.returncode:
        detail = result.stderr or result.stdout
        raise subprocess.SubprocessError(f"adb {' '.join(command)} failed: {detail}")
    return result.stdout.strip()


def shell(*command):
    return adb("shell", *command)


@contextmanager
def step(name):
    global current_step
    current_step = name
    start = time.monotonic()
    yield
    print(f"{name} ({time.monotonic() - start:.1f}s)", flush=True)


def pid():
    # pidof exits 1 when there is no matching process.
    return shell(f"pidof {PACKAGE} || true")


def wait(expected, probe, timeout=30, *, running=True):
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            if running and not pid():
                raise RuntimeError(f"App process died while waiting for {expected}")
            result = probe()
            if result:
                return result
        except (subprocess.SubprocessError, ET.ParseError) as error:
            last_error = f" (last error: {error})"
        time.sleep(0.4)
    raise RuntimeError(f"Timed out waiting for {expected}{last_error}")


def dump():
    global last_ui
    path = "/sdcard/passman-smoke.xml"
    xml = shell(f"rm -f {path} && uiautomator dump {path} >&2 && cat {path}")
    root = ET.fromstring(xml)
    last_ui = xml
    return [n.attrib for n in root.iter("node") if n.get("package") == PACKAGE]


def ui(expected, find, timeout=30):
    return wait(expected, lambda: find(dump()), timeout)


def text(nodes, value):
    return next((n for n in nodes if n["text"] == value), None)


def bounds(node):
    return tuple(map(int, re.findall(r"-?\d+", node["bounds"])))


def centre(node):
    left, top, right, bottom = bounds(node)
    return (left + right) // 2, (top + bottom) // 2


def contains(outer, inner):
    left, top, right, bottom = bounds(outer)
    x, y = centre(inner)
    return left <= x < right and top <= y < bottom


def area(node):
    left, top, right, bottom = bounds(node)
    return (right - left) * (bottom - top)


def field(nodes, label, *, focused=False):
    caption = next((n for n in nodes if n["class"] == "android.widget.TextView"
                    and n["text"] == label), None)
    if caption:
        node = min((n for n in nodes if n["class"] == "android.widget.EditText"
                    and contains(n, caption)), key=area, default=None)
        if node and (not focused or node["focused"] == "true"):
            return node


def add_button(nodes):
    labelled = [n for n in nodes if n["text"] or n["content-desc"]]
    return max((n for n in nodes if n["clickable"] == "true"
                and not any(contains(n, label) for label in labelled)),
               key=lambda n: bounds(n)[3], default=None)


def tap(expected, find, timeout=30, *, top_quarter=False):
    # The form can still be scrolling after the keyboard disappears.
    previous = None

    def stable():
        nonlocal previous
        last, previous = previous, None
        node = find(dump())
        if node:
            previous = node["bounds"]
            if previous == last:
                return node

    node = wait(expected, stable, timeout)
    x, y = centre(node)
    if top_quarter:
        # The three-button navigation bar overlaps the centre of the add button.
        y = (bounds(node)[1] + y) // 2
    shell("input", "tap", str(x), str(y))


def tap_text(label, timeout=30):
    tap(f"visible {label}", lambda nodes: text(nodes, label), timeout)


def hide_keyboard():
    # Back would leave the form if the keyboard were already hidden.
    if "mInputShown=true" in shell("dumpsys", "input_method"):
        shell("input", "keyevent", "4")
        wait("keyboard hidden", lambda: "mInputShown=false" in shell("dumpsys", "input_method"))


def fill(label, value, *, password=False):
    if not re.fullmatch(r"[a-zA-Z0-9-]+", value):
        raise ValueError(f"Unsafe input text for {label}")

    tap(f"{label} field", lambda nodes: field(nodes, label))
    node = ui(f"focus on {label}", lambda nodes: field(nodes, label, focused=True))
    if node["text"]:
        raise RuntimeError(f"Expected an empty {label} field before typing")
    shell("input", "text", value)

    def entered(nodes):
        node = field(nodes, label)
        if node:
            return len(node["text"]) == len(value) if password else node["text"] == value

    ui(f"entered {label} {'length' if password else 'value'}", entered)
    hide_keyboard()


def start():
    adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity", timeout=60)


def welcome(button):
    def target(nodes):
        if all(text(nodes, label) for label in ("PassMan", "Login", "Sign Up")):
            if text(nodes, ENTRY):
                raise RuntimeError(f"{ENTRY} visible before login")
            return text(nodes, button)

    tap(f"{button} on the welcome screen", target)


def home():
    ui("Passwords and Sync passwords", lambda nodes: text(nodes, "Passwords") and any(
        n["content-desc"] == "Sync passwords" for n in nodes), VAULT_TIMEOUT)


def smoke():
    with step("Install and start"):
        if f"package:{PACKAGE}" in shell("pm", "list", "packages", PACKAGE).splitlines():
            adb("uninstall", PACKAGE, timeout=60)
        adb("install", args.apk, timeout=120)
        adb("logcat", "-c")
        start()

    with step("Open sign-up form"):
        welcome("Sign Up")
        ui("Username, Password, Confirm password and Sign Up",
           lambda nodes: field(nodes, "Username") and field(nodes, "Password")
           and field(nodes, "Confirm password") and text(nodes, "Sign Up"))

    with step("Sign up and open vault"):
        fill("Username", ACCOUNT)
        fill("Password", MASTER, password=True)
        fill("Confirm password", MASTER, password=True)
        tap_text("Sign Up")
        home()

    with step("Save entry"):
        tap("unlabelled add button", add_button, top_quarter=True)
        ui("Add and Add field", lambda nodes: text(nodes, "Add") and text(nodes, "Add field"))
        fill("Name", ENTRY)
        fill("Username", LOGIN)
        fill("Password", "Entry-Passw0rd-2026", password=True)
        tap_text("Add")
        home()
        ui(f"saved {ENTRY}", lambda nodes: text(nodes, ENTRY), VAULT_TIMEOUT)

    with step("Force-stop and restart"):
        shell("am", "force-stop", PACKAGE)
        wait("app process to stop", lambda: not pid(), running=False)
        start()
        welcome("Login")

    with step("Log in"):
        ui(f"Username prefilled with {ACCOUNT}",
           lambda nodes: (field(nodes, "Username") or {}).get("text") == ACCOUNT, VAULT_TIMEOUT)
        fill("Password", MASTER, password=True)
        tap_text("Login")
        home()

    with step("Verify decrypted entry"):
        tap_text(ENTRY, VAULT_TIMEOUT)
        ui(f"entry username {LOGIN}", lambda nodes: text(nodes, LOGIN), VAULT_TIMEOUT)


def report_error(message):
    message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error::{message}", file=sys.stderr)


def diagnostics():
    (args.output / "last-ui.xml").write_text(last_ui, encoding="utf-8")
    for name, options in [("logcat", []), ("crash", ["-b", "crash"])]:
        try:
            log = adb("logcat", *options, "-d")
        except (OSError, subprocess.SubprocessError) as error:
            log = str(error)
        (args.output / f"{name}.txt").write_text(log, encoding="utf-8")
        if name == "crash" and PACKAGE in log:
            report_error("Crash buffer: " + "\n".join(log.splitlines()[:10]))


def main():
    if not args.serial.startswith("emulator-"):
        report_error("Expected an emulator- serial")
        return 1
    verified = False
    try:
        args.output.mkdir(parents=True, exist_ok=True)
        verified = any(shell("getprop", key) == "1" for key in ("ro.kernel.qemu", "ro.boot.qemu"))
        if not verified:
            raise RuntimeError("Expected ro.kernel.qemu or ro.boot.qemu to be 1")
        smoke()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        report_error(f"{current_step} failed: {error}")
        if verified:
            diagnostics()
        return 1
    print(f"OK: found {ENTRY} and verified its username after restart and login")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.exit(main())
