#!/usr/bin/env python3
"""Exercise firmware inputs through real discovery, lifting, output and projects.

The machine code is a hand-encoded integer return, not output of the loader.
Both targets are analyzed on either host; no target binary is executed.
"""
from pathlib import Path
import json
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "bin" / "decomp"


def run(*args, success=True):
    result = subprocess.run([str(BINARY), *map(str, args)], cwd=ROOT,
                            text=True, capture_output=True)
    if success:
        assert result.returncode == 0, (args, result.stdout, result.stderr)
    else:
        assert result.returncode != 0, (args, result.stdout, result.stderr)
    assert "double free" not in result.stderr.lower(), result.stderr
    return result


def main():
    assert BINARY.is_file(), "build bin/decomp before running firmware_cli.py"
    with tempfile.TemporaryDirectory(prefix="firmware-cli-", dir=ROOT / "build") as temporary:
        directory = Path(temporary)
        x86 = bytes.fromhex("b82a000000c3")
        arm64 = bytes.fromhex("40058052c0035fd6")  # mov w0, #42; ret
        hex_source = b":06000000B82A000000C355\n:0400000500000000F7\n:00000001FF\n"
        srec_source = b"S1090000B82A000000C351\nS5030001FB\nS9030000FC\n"
        fixtures = [("raw", "x86_64", x86), ("raw", "aarch64", arm64),
                    ("ihex", "x86_64", hex_source), ("srec", "x86_64", srec_source)]
        for loader, arch, contents in fixtures:
            path = directory / f"{arch}.{loader}"
            path.write_bytes(contents)
            flags = ["--loader", loader, "--arch", arch, "--base", "0x1000",
                     "--no-gap-scan"]
            info = json.loads(run("info", path, *flags, "--json", "--no-project").stdout)
            assert info["format"] == loader and info["architecture"] == arch, info
            assert info["entry"] == "0x1000" and info["functions"] == 1, info
            assert info["file_size"] == len(contents), info
            memory = json.loads(run("bytes", path, *flags, "--address", "0x1000",
                                    "--length", "4", "--json", "--no-project").stdout)
            expected_bytes = contents[:4] if loader == "raw" else x86[:4]
            assert memory["hex"].replace(" ", "").lower() == expected_bytes.hex(), memory
            output = run("decompile", path, *flags, "--address", "0x1000", "--no-project").stdout
            assert "return" in output and ("42" in output or "0x2a" in output.lower()), output
            run("project", "init", path, *flags)
            project_dir = Path(f"{path}.fdproj")
            assert (project_dir / "loader.json").is_file()
            run("project", "check", path, *flags)
            run("annotate", path, "func", "0x1000", *flags, "--comment", "firmware entry")
            annotated = run("decompile", path, *flags, "--address", "0x1000").stdout
            assert "firmware entry" in annotated, annotated
            mismatched = flags.copy()
            mismatched[mismatched.index("--base") + 1] = "0x2000"
            failure = run("info", path, *mismatched, "--force", success=False)
            assert "loader configuration differs" in failure.stderr, failure.stderr
        zero = directory / "zero.bin"
        zero.write_bytes(x86)
        output = run("decompile", zero, "--loader", "raw", "--arch", "x86_64",
                     "--entry", "0", "--address", "0", "--no-gap-scan", "--no-project").stdout
        assert "return" in output and ("42" in output or "0x2a" in output.lower()), output
        run("info", zero, success=False)
        run("info", zero, "--loader", "raw", success=False)
        run("info", zero, "--loader", "raw", "--arch", "aarch64", "--abi", "win64", success=False)
        catalogue = json.loads(run("loaders", "--json").stdout)
        assert {row["id"] for row in catalogue} >= {"raw", "ihex", "srec"}, catalogue
    print("PASS firmware discovery, decompilation, source identity and project binding (x86-64/ARM64)")


if __name__ == "__main__":
    main()
