"""Build the pinned gomobile bridge and verify the actual JNI ELF segments."""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "pilot"
OUT = PILOT / "bin"


def mobile_tool(folder, env):
    # gomobile stamps the main module's absolute replace path in Go build
    # metadata even with -trimpath. Use a relative target in the generated
    # Android go.mod. Leave the module cache and linked binaries untouched.
    module = subprocess.check_output(
        ["go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/mobile"], env=env, cwd=PILOT, text=True
    ).strip()
    source = Path(module) / "cmd/gomobile/bind.go"
    original = source.read_text(encoding="utf-8")
    marker = "if err := f.AddReplace(mod.Path, mod.Version, mod.Dir, \"\"); err != nil {"
    if original.count(marker) != 1:
        raise RuntimeError("Review local module handling in the new gomobile release")
    change = """if mod.Path == "exit.host/pilot" {
                        rel, err := filepath.Rel(filepath.Join(tmpdir, "src-android-"+targetArch), mod.Dir)
                        if err != nil { return nil, err }
                        mod.Dir = filepath.ToSlash(rel)
                    }
                    """
    for path in source.parent.glob("*.go"):
        if path != source and not path.name.endswith("_test.go"):
            shutil.copyfile(path, folder / path.name)
    (folder / "bind.go").write_text(original.replace(marker, change + marker), encoding="utf-8")
    mod = (PILOT / "go.mod").read_text(encoding="utf-8")
    (folder / "go.mod").write_text(mod.replace("module exit.host/pilot",
        "module golang.org/x/mobile/cmd/exitbind", 1), encoding="utf-8")
    shutil.copyfile(PILOT / "go.sum", folder / "go.sum")


def verify(archive):
    expected = {"arm64-v8a", "armeabi-v7a"}
    with zipfile.ZipFile(archive) as bundle:
        libs = [s for s in bundle.namelist() if s.endswith(".so")]
        if {s.split("/")[1] for s in libs} != expected:
            raise RuntimeError(f"Unexpected native libraries: {libs}")
        for lib in libs:
            data = bundle.read(lib)
            for path in (Path.home(), ROOT):
                if any(p.encode().lower() in data.lower() for p in (str(path), path.as_posix())):
                    raise RuntimeError(f"Local build path in {lib}")
            if data[:4] != b"\x7fELF" or data[5] != 1 or data[4] not in (1, 2):
                raise RuntimeError(f"Unexpected ELF format in {lib}")
            wide = data[4] == 2
            offset = struct.unpack_from("<Q" if wide else "<I", data, 32 if wide else 28)[0]
            stride, count = struct.unpack_from("<HH", data, 54 if wide else 42)
            alignments = []
            for index in range(count):
                pos = offset + index * stride
                if struct.unpack_from("<I", data, pos)[0] == 1:
                    alignments.append(struct.unpack_from("<Q" if wide else "<I", data, pos + (48 if wide else 28))[0])
            if not alignments or min(alignments) < 16384:
                raise RuntimeError(f"Unaligned LOAD in {lib}: {alignments}")
            print(f"{lib}: {len(alignments)} LOAD segments aligned to at least 16 KiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="Check an existing APK or AAR only")
    args = parser.parse_args()
    if args.verify:
        verify(args.verify)
        return
    env = os.environ.copy()
    if not env.get("ANDROID_NDK_HOME"):
        env["ANDROID_NDK_HOME"] = str(Path(env["ANDROID_HOME"]) / "ndk" / "27.2.12479018")
    env["GOMAXPROCS"] = "3"
    env["GOFLAGS"] = "-p=3 -buildvcs=false"
    tools = OUT / "tools"
    tools.mkdir(parents=True, exist_ok=True)
    env["PATH"] = str(tools) + os.pathsep + env["PATH"]
    # Keep the temporary binding module below the source tree on one volume.
    for key in ("TMP", "TEMP", "TMPDIR"):
        env[key] = str(OUT)
    for tool in ("gomobile", "gobind"):
        dest = tools / (tool + (".exe" if os.name == "nt" else ""))
        with tempfile.TemporaryDirectory(dir=OUT) as tmp:
            if tool == "gomobile":
                mobile_tool(Path(tmp), env)
                subprocess.run(["go", "build", "-mod=readonly", "-o", dest, "."], env=env, cwd=tmp, check=True)
            else:
                subprocess.run(["go", "build", "-o", dest, "golang.org/x/mobile/cmd/gobind"],
                               env=env, cwd=PILOT, check=True)
    target = "android/arm64,android/arm"
    fresh = OUT / "candidate.aar"
    subprocess.run([
        shutil.which("gomobile", path=env["PATH"]), "bind", f"-target={target}",
        "-androidapi", "23", "-javapkg", "host.exit.core", "-trimpath",
        "-ldflags", "-s -w -extldflags=-Wl,-z,max-page-size=16384,-z,common-page-size=16384",
        "-o", fresh, "./mobile",
    ], env=env, cwd=PILOT, check=True)
    verify(fresh)
    fresh.replace(OUT / "pilot.aar")


if __name__ == "__main__":
    main()
