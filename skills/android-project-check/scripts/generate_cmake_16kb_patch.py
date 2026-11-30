#!/usr/bin/env python3
"""Generate a review-only patch for one explicit 4KB CMake linker override."""

import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import stat
import sys


MAX_BYTES = 65536
IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_-]*"
ANDROID_DOC = "https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment"
CMAKE_DOC = "https://cmake.org/cmake/help/latest/command/target_link_options.html"
LIMITATIONS = ("Build configuration proposal only; no Android NDK version is inferred. "
               "No build, ELF/RELRO/APK check or device/runtime compatibility proof is performed. "
               "Review and apply only in a project copy, then rebuild and validate separately.")


class Unsupported(ValueError):
    pass


def reject_links(path):
    for current in reversed((path,) + tuple(path.parents)):
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Symlinks and reparse points are not followed.")


def read_source(root, relative):
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", relative)
            or any(part in {".", ".."} for part in relative.split("/"))
            or relative.split("/")[-1] != "CMakeLists.txt"):
        raise ValueError("Select a normalized relative CMakeLists.txt path using ASCII names and / separators.")
    path = root / relative
    reject_links(path)
    if root not in path.resolve().parents or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("CMake input must be a regular file within the project.")
    with path.open("rb") as stream:
        payload = stream.read(MAX_BYTES + 1)
    if len(payload) > MAX_BYTES:
        raise ValueError("CMake input exceeds 64 KiB.")
    text = payload.decode("utf-8")
    if (text.startswith("\ufeff") or any(char in text for char in "\r\0\v\f\x1c\x1d\x1e\u0085\u2028\u2029")
            or not text.endswith("\n")):
        raise ValueError("Only UTF-8 without BOM, LF newlines and a final newline is supported.")
    return payload, text


def propose(text, target):
    if not re.fullmatch(IDENTIFIER, target):
        raise ValueError("Select a literal target identifier.")
    lines = [line + "\n" for line in text.split("\n")[:-1]]
    active = [(index, line.strip(" \t\n")) for index, line in enumerate(lines)
              if line.strip(" \t\n") and not re.fullmatch(r"[ \t]*#(?!\[)[^\n]*\n", line)]
    commands = [line for _, line in active]
    minimum = re.fullmatch(r"cmake_minimum_required\(VERSION ([0-9]+)\.([0-9]+)(?:\.([0-9]+))?\)", commands[0]) if commands else None
    if (not minimum or tuple(map(int, minimum.groups()[:2])) < (3, 13)
            or len(commands) not in {4, 6}
            or not re.fullmatch(r"project\(" + IDENTIFIER + r" (?:C|CXX)\)", commands[1])
            or not re.fullmatch(r"add_library\(" + re.escape(target) + r" SHARED(?: [A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx))+\)", commands[2])):
        raise Unsupported("Expected only minimum CMake >=3.13, project(name C or CXX), one literal SHARED target and its explicit linker override.")
    bad = 'target_link_options(' + target + ' PRIVATE "-Wl,-z,max-page-size=4096")'
    good = 'target_link_options(' + target + ' PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")'
    if commands[3:] == ["if(ANDROID)", good, "endif()"]:
        return None
    if commands[3:] != [bad]:
        raise Unsupported("Only one exact PRIVATE max-page-size=4096 override is supported; missing, other or conflicting settings require manual review.")
    lines[active[3][0]] = "if(ANDROID)\n    " + good + "\nendif()\n"
    return "".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project_root", type=Path)
    parser.add_argument("--cmake-file", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        root = args.project_root.absolute()
        reject_links(root)
        root = root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("Project root must be an existing directory.")
        if ".." in args.output_dir.parts:
            raise ValueError("Output paths must not contain parent segments.")
        output = args.output_dir.absolute()
        reject_links(output.parent)
        if output.exists() or output.is_symlink():
            raise ValueError("Choose a new output directory; existing paths are preserved.")
        output = output.resolve()
        if output == root or root in output.parents:
            raise ValueError("Output must be outside the project, with an existing parent directory.")
        before, text = read_source(root, args.cmake_file)
        after = propose(text, args.target)
        report = {"status": "already_configured" if after is None else "patch_generated",
                  "rule": "cmake_explicit_4kb_linker_override", "source": args.cmake_file,
                  "target": args.target, "before_sha256": hashlib.sha256(before).hexdigest(),
                  "expected_after_sha256": hashlib.sha256(after.encode("utf-8")).hexdigest() if after is not None else None,
                  "reason": ("The selected target has the supported Android-guarded 16KB options; no patch generated."
                             if after is None else "Replace the explicit 4KB override with Android-guarded max/common 16KB options from official Android guidance."),
                  "references": [ANDROID_DOC, CMAKE_DOC], "limitations": LIMITATIONS}
        # Evidence is create-only; this command never opens a project input for writing.
        output.mkdir()
        if after is not None:
            patch = "".join(difflib.unified_diff(text.splitlines(keepends=True), after.splitlines(keepends=True),
                            fromfile="a/" + args.cmake_file, tofile="b/" + args.cmake_file))
            with (output / "repair.patch").open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(patch)
        with (output / "report.json").open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        code = 3 if after is None else 0
    except Unsupported as error:
        report, code = {"status": "unsupported", "error": str(error)}, 1
    except (OSError, ValueError, RuntimeError) as error:
        report, code = {"status": "invalid", "error": str(error)}, 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
