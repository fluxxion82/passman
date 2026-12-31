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
PGP_KEYS = Path("data/pgp/src/jvmTest/resources/rfc9980")
PGP_FINGERPRINT = "342E5DB2DE345215CB2C944F7102FFED3B9CF12D"
PGP_MESSAGE = "SmokePgpMessage"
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


def dump(*, picker=False):
    global last_ui
    path = "/sdcard/passman-smoke.xml"
    xml = shell(f"rm -f {path} && uiautomator dump {path} >&2 && cat {path}")
    root = ET.fromstring(xml)
    last_ui = xml
    if picker:
        return [n.attrib for n in root.iter("node") if n.get("package", "").endswith(".documentsui")]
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
    # The PGP form repeats the field label in a heading outside the editor.
    for caption in nodes:
        if caption["class"] != "android.widget.TextView" or caption["text"] != label:
            continue
        node = min((n for n in nodes if n["class"] == "android.widget.EditText"
                    and contains(n, caption)), key=area, default=None)
        if node and (not focused or node["focused"] == "true"):
            return node


def add_button(nodes):
    labelled = [n for n in nodes if n["text"] or n["content-desc"]]
    return max((n for n in nodes if n["clickable"] == "true"
                and not any(contains(n, label) for label in labelled)),
               key=lambda n: bounds(n)[3], default=None)


def navigation_bar_top():
    frames = re.findall(r"type=navigationBars frame=\[\d+,(\d+)\]\[\d+,\d+\] visible=true", shell("dumpsys", "window"))
    return min((int(top) for top in frames), default=None)


def tap(expected, find, timeout=30, *, picker=False):
    # The form can still be scrolling after the keyboard disappears.
    previous = None

    def stable():
        nonlocal previous
        last, previous = previous, None
        node = find(dump(picker=picker))
        if node:
            previous = node["bounds"]
            if previous == last:
                return node

    node = wait(expected, stable, timeout)
    x, y = centre(node)
    # The app draws behind the three-button navigation bar, which takes the taps that land on it.
    limit = navigation_bar_top()
    top = bounds(node)[1]
    if limit is not None and top < limit < bounds(node)[3]:
        y = (top + limit) // 2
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


def description(nodes, label):
    return next((n for n in nodes if n["content-desc"] == label), None)


def drawer_button(nodes):
    title = text(nodes, "Passwords")
    if title:
        x, y = centre(title)
        return next((n for n in nodes if n["clickable"] == "true" and bounds(n)[2] < x
                     and bounds(n)[1] <= y <= bounds(n)[3]), None)


def import_pgp_key(kind):
    name = f"v4-{kind}.asc"
    path = f"/sdcard/Download/{name}"
    adb("push", str(PGP_KEYS / name), path)
    shell("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", f"file://{path}")
    tap("PGP add button", add_button)
    tap_text("Import")

    def document(nodes):
        return text(nodes, name) or text(nodes, name.removesuffix(".asc"))

    def roots(nodes):
        return description(nodes, "Show roots") or description(nodes, "Show navigation drawer")

    # DocumentsUI can reopen in Downloads or start in Recents.
    nodes = wait("Android document picker", lambda: dump(picker=True))
    if not document(nodes) and not text(nodes, "Downloads"):
        tap("document locations", roots, picker=True)
        tap("Downloads folder", lambda ns: text(ns, "Downloads"), picker=True)
    tap(name, document, picker=True)
    ui(f"imported {kind} key", lambda ns: text(ns, PGP_FINGERPRINT)
       and (kind == "public" or text(ns, "Sec/Pub")))
    shell("rm", "-f", path)


def scroll_to(find, *, down=True):
    def locate(nodes):
        target = find(nodes)
        if target:
            return target
        form = max((n for n in nodes if n["scrollable"] == "true"), key=area, default=None)
        if form:
            left, top, right, bottom = bounds(form)
            # Swipe in the form padding, outside the scrollable armored output.
            x = left + (right - left) // 32
            margin = (bottom - top) // 5
            start, end = bottom - margin, top + margin
            if not down:
                start, end = end, start
            shell("input", "swipe", str(x), str(start), str(x), str(end), "300")

    return locate


def execute_pgp(action):
    def button(nodes):
        # The segmented action selector and the full-width submit button share a label.
        width = max((bounds(n)[2] for n in nodes), default=0)
        return next((n for n in nodes if n["clickable"] == "true" and n["enabled"] == "true"
                     and bounds(n)[2] - bounds(n)[0] > width // 2
                     and any(t["text"] == action and contains(n, t) for t in nodes)), None)

    tap(f"execute {action}", scroll_to(button))


def pairing_code_button(nodes):
    for node in nodes:
        for label in (node["text"], node["content-desc"]):
            # The address and public identity show placeholders while their lookups run.
            if label in ("Unavailable", "Unavailable (sign in first)"):
                continue
            message = label.lower()
            if "pairing failed" in message or "unavailable" in message:
                raise RuntimeError(f"Could not generate a pairing code: {label}")
    return text(nodes, "Copy code")


def has_pgp_fixtures():
    # The working tree built the APK. The script can come from a newer revision.
    files = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", "HEAD"], text=True).splitlines()
    if not any("/rfc9980/" in name or name.endswith("/PgpMlKemSelectionTest.kt") for name in files):
        print("Skipping PGP steps: the built revision predates the RFC 9980 fixtures.", flush=True)
        return False
    for name in ("v4-public.asc", "v4-secret.asc"):
        key = PGP_KEYS / name
        if key.as_posix() not in files or not key.is_file():
            raise RuntimeError(f"Missing RFC 9980 fixture in the built checkout: {key}")
    return True


def pgp_smoke():
    with step("Import RFC 9980 test key through PGP Tools"):
        tap("navigation drawer", drawer_button)
        tap_text("PGP Tools")
        ui("PGP key list", lambda nodes: description(nodes, "Sync PGP keys"))
        import_pgp_key("public")
        import_pgp_key("secret")
        tap_text(PGP_FINGERPRINT)
        tap_text("Sub Keys")
        ui("ML-KEM encryption subkey", lambda nodes: text(nodes, "ML-KEM-768+X25519"))
        tap_text("Primary Key")
        tap("PGP tools button", lambda nodes: description(nodes, "Tools"))

    with step("Encrypt with the ML-KEM subkey"):
        fill("Message", PGP_MESSAGE)
        execute_pgp("Encrypt")
        ui("armored ciphertext", lambda nodes: any("-----BEGIN PGP MESSAGE-----" in n["text"] for n in nodes))
        tap("copy ciphertext", lambda nodes: description(nodes, "Copy output"))

    with step("Decrypt and verify the original message"):
        tap("Decrypt selector", scroll_to(lambda nodes: text(nodes, "Decrypt"), down=False))
        tap("ciphertext field", lambda nodes: field(nodes, "Ciphertext"))
        ui("ciphertext focus", lambda nodes: field(nodes, "Ciphertext", focused=True))
        shell("input", "keyevent", "KEYCODE_PASTE")
        ui("pasted ciphertext", lambda nodes: any(n["class"] == "android.widget.EditText"
           and "-----END PGP MESSAGE-----" in n["text"] for n in nodes))
        hide_keyboard()
        # The published RFC test key has no passphrase and no classical encryption subkey.
        execute_pgp("Decrypt")
        ui("decrypted PGP message", scroll_to(lambda nodes: text(nodes, "Output") and text(nodes, PGP_MESSAGE)))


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
        tap("unlabelled add button", add_button)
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

    with step("Verify pairing code"):
        shell("input", "keyevent", "4")
        home()
        tap("navigation drawer", drawer_button)
        tap_text("Settings")
        tap("Manage Paired Devices", scroll_to(lambda nodes: text(nodes, "Manage Paired Devices")))
        ui("Copy code on Manage Paired Devices", scroll_to(pairing_code_button), VAULT_TIMEOUT)
        shell("input", "keyevent", "4")
        ui("Settings after pairing", lambda nodes: text(nodes, "Manage Paired Devices"))
        shell("input", "keyevent", "4")
        home()

    run_pgp = has_pgp_fixtures()
    if run_pgp:
        pgp_smoke()
    return run_pgp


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
        ran_pgp = smoke()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        report_error(f"{current_step} failed: {error}")
        if verified:
            diagnostics()
        return 1
    pgp_status = "PGP steps passed" if ran_pgp else "PGP steps skipped"
    print(f"OK: verified {ENTRY} after restart and login, pairing code available, {pgp_status}")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.exit(main())
