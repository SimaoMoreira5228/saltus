#!/usr/bin/env python3
"""Collects the licenses of what a saltus binary links, for the release archives."""

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "packages" / "iroh" / "Cargo.toml"

# NOTE: fetched by bale's CMake build, which has to have run first.
BUNDLED = {
    "BLAKE3": ("_deps/blake3-src", ["LICENSE_A2", "LICENSE_CC0"]),
    "brotli": ("_deps/brotli-src", ["LICENSE"]),
    "LZ4": ("_deps/lz4-src/lib", ["LICENSE"]),
    "tl::expected": ("_deps/tl_expected-src", ["COPYING"]),
    "XZ Utils": ("_deps/xz-src", ["COPYING", "COPYING.0BSD"]),
    "zlib-ng": ("_deps/zlib_ng-src", ["LICENSE.md"]),
    "Zstandard": ("_deps/zstd-src", ["LICENSE"]),
    "libsodium": ("libsodium-stable", ["LICENSE"]),
    "bzip2": ("bzip2-1.0.8", ["LICENSE"]),
}


def section(name, text):
    return f"{'=' * 100}\n{name}\n{'=' * 100}\n\n{text.strip()}\n\n"


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def bundled(cache):
    for name, (directory, files) in BUNDLED.items():
        found = sorted(cache.glob(f"o/*/build/{directory}"))
        if not found:
            raise SystemExit(f"no sources of {name} under {cache}; build first")
        yield section(name, "\n\n".join(read(found[0] / file) for file in files))


def zig_packages(zig_lib, target):
    bale = next(ROOT.glob("zig-pkg/bale-*/LICENSE"))
    yield section("bale", read(bale))
    yield section("Mbed TLS", read(ROOT / "packages" / "mbedtls" / "upstream" / "LICENSE"))

    qr_code = next(ROOT.glob("zig-pkg/*/c/qrcodegen.c"))
    yield section("QR Code generator", read(qr_code).split("*/")[0].lstrip("/* \n"))

    yield section("libc++", read(zig_lib / "libcxx" / "LICENSE.TXT"))
    if "linux" in target:
        yield section("musl", read(zig_lib / "libc" / "musl" / "COPYRIGHT"))
    if "windows" in target:
        yield section("mingw-w64", read(zig_lib / "libc" / "mingw" / "COPYING"))


def crates(triple):
    command = ["cargo", "metadata", "--format-version", "1", "--locked"]
    command += ["--filter-platform", triple, "--manifest-path", str(MANIFEST)]
    metadata = json.loads(subprocess.check_output(command))
    linked = {node["id"] for node in metadata["resolve"]["nodes"]}

    for package in sorted(metadata["packages"], key=lambda package: package["name"]):
        if package["id"] not in linked or package["source"] is None:
            continue

        directory = Path(package["manifest_path"]).parent
        files = sorted(
            path
            for path in directory.iterdir()
            if path.is_file() and path.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))
        )
        texts = [read(path) for path in files]
        heading = f"{package['name']} {package['version']} ({package['license']})"
        yield section(heading, "\n\n".join(texts) or f"Source: {package['repository']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="the zig target that was built")
    parser.add_argument("--rust-target", required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()

    environment = subprocess.check_output(["zig", "env"], text=True)
    zig_lib = Path(environment.split('.lib_dir = "')[1].split('"')[0])

    sections = [
        *zig_packages(zig_lib, arguments.target),
        *bundled(ROOT / ".zig-cache"),
        *crates(arguments.rust_target),
    ]
    arguments.output.write_text("".join(sections), encoding="utf-8")


if __name__ == "__main__":
    main()
