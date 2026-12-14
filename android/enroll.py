"""Pair one debuggable pilot app over trusted USB using only public material."""

import argparse
from pathlib import Path
import subprocess
import time


PACKAGE = "host.exit.pilot"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--server", required=True, type=Path, help="Local enrollment folder, outside Git")
    parser.add_argument("--root", required=True, type=Path, help="Raw public Ed25519 key")
    parser.add_argument("--directory", required=True, type=Path, help="Signed public snapshot")
    args = parser.parse_args()
    prefix = ["adb", "-s", args.serial]

    def app(command, data=None):
        # API 23 lacks shell_v2 and forces a PTY for "adb shell". The raw
        # exec service preserves binary files but has no remote exit status.
        # Require a success marker on reads and verify every staged write.
        mode = "exec-out" if data is None else "exec-in"
        if data is None:
            command = f"{{ {command}; }} && printf EXIT_OK"
        out = subprocess.run(
            [*prefix, mode, f"run-as {PACKAGE} sh -c '{command}'"], input=data,
            stdout=subprocess.PIPE, check=True, timeout=15,
        ).stdout
        if data is None:
            if not out.endswith(b"EXIT_OK"):
                raise SystemExit("Cannot read the pilot's private app folder. Launch the debug app first.")
            return out[:-7]

    root = args.root.read_bytes()
    profile = args.directory.read_bytes()
    if len(root) != 32 or not 1 <= len(profile) <= 65536 or not profile.startswith((b'{"Payload":', b'exit1|')):
        raise SystemExit("Expected a raw public root and a bounded signed directory")
    def read(name):
        return app(f"cat no_backup/{name}")

    device = read("device.der")
    if not device.startswith(b"0") or not 100 <= len(device) <= 8192:
        raise SystemExit("Launch the pilot app once to create its AndroidKeyStore certificate")
    current = read("root.pub") if app("if test -f no_backup/root.pub; then echo yes; fi").strip() else None
    if current is not None and current != root:
        raise SystemExit("A different trust root is already installed")

    args.server.mkdir(mode=0o700, parents=True, exist_ok=True)
    certificate = args.server / "device.der"
    if certificate.exists():
        if certificate.read_bytes() != device:
            raise SystemExit("A different device is already enrolled here")
    else:
        with certificate.open("xb") as file:
            file.write(device)

    for name, data in (("root.pub", root), ("directory.json", profile)):
        file = f"no_backup/{name}"
        app(f"umask 077; cat > {file}.new", data)
        # exec-in can return before the remote writer has drained its pipe.
        for attempt in range(10):
            staged = app(f"if test -f {file}.new; then cat {file}.new; fi")
            if staged == data:
                break
            time.sleep(0.05)
        else:
            raise SystemExit("Staged snapshot readback failed")
        app(f"mv {file}.new {file}")
        if read(name) != data:
            raise SystemExit("Snapshot readback failed")
    print("Device certificate exported and signed profile delivered. Public readback matches.")


if __name__ == "__main__":
    main()
