#!/usr/bin/env python3
"""Read-only APK/AAB native attribution and review-only CMake repair previews."""
import argparse
import difflib
import hashlib
import html
import io
import json
from pathlib import Path
import re
import runpy
import stat
import sys
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

_CHECK = runpy.run_path(str(Path(__file__).with_name("check_apk.py")))
_CMAKE = runpy.run_path(str(Path(__file__).resolve().parents[2] / "android-project-check/scripts/generate_cmake_16kb_patch.py"))
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_ENTRIES = 100000
MAX_AARS = 100
SHA = r"[0-9a-f]{64}"
COORDINATE = r"[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*"
GUIDANCE = ("NDK r28+ defaults to 16KB ELF alignment. For r27 and lower, rebuild source with "
            "-Wl,-z,max-page-size=16384 and -Wl,-z,common-page-size=16384. "
            "Linker flags cannot repair an existing precompiled .so. Recheck ELF/RELRO, final APK ZIP packaging, "
            "and 16KB device runtime separately. AAB input requires bundletool-generated APK checks.")


def within(path, root):
    return path == root or root in path.parents


def markdown_text(value):
    return re.sub(r"([\\`*_{}\[\]()!|#])", r"\\\1", html.escape(value))


def sha256(payload):
    return hashlib.sha256(payload).hexdigest()


def read_file(path, limit):
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError("Input paths must not contain parent segments.")
    _CMAKE["reject_links"](path)
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size > limit:
        raise ValueError("Expected a regular file within the input size limit: " + str(path))
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Input exceeds size limit: " + str(path))
    return raw


def safe_name(name):
    parts = name.rstrip("/").split("/")
    if (not name or "\\" in name or any(part in {"", ".", ".."} for part in parts)
            or any(":" in part for part in parts) or name.startswith("/")
            or any(ord(char) < 32 for char in name)):
        raise ValueError("Unsafe ZIP or relative path: " + repr(name))


def validate_archive(path, suffixes):
    if path.suffix.lower() not in suffixes:
        raise ValueError("Unexpected archive type: " + str(path))
    raw = read_file(path, MAX_ARCHIVE_BYTES)
    with ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError("Archive exceeds entry count limit.")
        seen, total = set(), 0
        for entry in entries:
            safe_name(entry.filename)
            if entry.filename in seen:
                raise ValueError("Duplicate ZIP entry: " + entry.filename)
            seen.add(entry.filename)
            if (entry.flag_bits & 1 or entry.compress_type not in {ZIP_STORED, ZIP_DEFLATED}
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("Encrypted, linked or unsupported ZIP entry: " + entry.filename)
            total += entry.file_size
            if entry.file_size > MAX_ENTRY_BYTES or total > MAX_TOTAL_BYTES:
                raise ValueError("Archive exceeds uncompressed size limit.")
        manifest = "base/manifest/AndroidManifest.xml" if path.suffix.lower() == ".aab" else "AndroidManifest.xml"
        if manifest not in seen or not archive.read(manifest):
            raise ValueError("Expected one nonempty " + manifest)
    return raw


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    raw = read_file(path, MAX_JSON_BYTES)
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique), sha256(raw)


def relative_file(root, name, limit):
    if not isinstance(name, str):
        raise ValueError("Expected a relative file path.")
    safe_name(name)
    path = root / name
    if not within(path, root):
        raise ValueError("File is outside the selected source project.")
    return path, read_file(path, limit)


def aar_inputs(paths, manifest_path):
    artifacts = {Path(path).absolute(): [] for path in paths}
    if manifest_path:
        manifest, digest = load_json(manifest_path)
        if (not isinstance(manifest, dict) or set(manifest) != {"consumer_configuration", "artifacts"}
                or not isinstance(manifest["consumer_configuration"], str) or not manifest["consumer_configuration"].strip()
                or not isinstance(manifest["artifacts"], list)):
            raise ValueError("Expected consumer_configuration and artifacts in dependency manifest.")
        if len(manifest["artifacts"]) > MAX_AARS:
            raise ValueError("Too many AAR manifest records.")
        for record in manifest["artifacts"]:
            if not isinstance(record, dict) or set(record) not in ({"coordinate", "path"}, {"uts_module", "path"}):
                raise ValueError("Each artifact needs path and either coordinate or uts_module.")
            if not isinstance(record["path"], str):
                raise ValueError("Expected an AAR path string.")
            path = (manifest_path.parent / record["path"]).absolute()
            evidence = {"dependency_evidence": {"path": str(manifest_path), "sha256": digest,
                                                 "configuration": manifest["consumer_configuration"]}}
            if "coordinate" in record:
                if not isinstance(record["coordinate"], str) or not re.fullmatch(COORDINATE, record["coordinate"]):
                    raise ValueError("Expected a resolved group:module:version coordinate.")
                evidence.update(source_kind="maven", coordinate=record["coordinate"])
            else:
                if not isinstance(record["uts_module"], str):
                    raise ValueError("Expected a UTS module path string.")
                module = (manifest_path.parent / record["uts_module"]).absolute()
                package, package_digest = load_json(module / "package.json")
                if (not isinstance(package, dict) or not isinstance(package.get("id"), str)
                        or not package["id"].strip() or not within(path, module / "utssdk/app-android/libs")):
                    raise ValueError("UTS evidence requires a module id and an AAR bundled under utssdk/app-android/libs.")
                evidence.update(source_kind="uts", uts_module=package["id"], package_sha256=package_digest)
            declarations = artifacts.setdefault(path, [])
            if evidence not in declarations:
                declarations.append(evidence)
    if len(artifacts) > MAX_AARS:
        raise ValueError("Too many candidate AARs.")
    return artifacts


def scan_app(path, raw):
    kind = path.suffix.lower()[1:]
    libraries = []
    with io.BytesIO(raw) as stream, ZipFile(stream) as archive:
        for entry in archive.infolist():
            pattern = r"(?:[^/]+/)?lib/([^/]+)/([^/]+[.]so)" if kind == "aab" else r"lib/([^/]+)/([^/]+[.]so)"
            match = re.fullmatch(pattern, entry.filename)
            if not match or (kind == "aab" and len(entry.filename.split("/")) != 4):
                continue
            abi, name = match.groups()
            payload = archive.read(entry)
            if kind == "apk":
                result = _CHECK["check_library"](stream, archive, entry, abi)
            else:
                result = {"entry": entry.filename, "abi": abi, "elf": "invalid", "zip": "not_checked_aab"}
                if abi in _CHECK["ELF64_MACHINES"]:
                    try:
                        issues = _CHECK["check_load_segments"](io.BytesIO(payload), len(payload), _CHECK["ELF64_MACHINES"][abi])
                        result.update(elf="fail" if issues else "pass", load_issues=issues)
                    except ValueError as error:
                        result["error"] = str(error)
                elif abi in _CHECK["ABI32"]:
                    result["elf"] = "not_applicable"
                else:
                    result["error"] = "Unsupported Android ABI."
            result.update(sha256=sha256(payload), size_bytes=len(payload))
            libraries.append(result)
    return libraries


def match_aars(artifacts, libraries):
    targets = {(library["abi"], library["entry"].rsplit("/", 1)[-1], library["sha256"]) for library in libraries}
    matches = {}
    for path, declarations in artifacts.items():
        raw = validate_archive(path, {".aar"})
        aar_hash = sha256(raw)
        with ZipFile(io.BytesIO(raw)) as archive:
            for entry in archive.infolist():
                parts = entry.filename.split("/")
                if len(parts) != 3 or parts[0] != "jni" or not parts[2].endswith(".so"):
                    continue
                digest = sha256(archive.read(entry))
                key = parts[1], parts[2], digest
                if key not in targets:
                    continue
                for declaration in declarations or [{"source_kind": "unknown"}]:
                    candidate = {"aar": str(path), "aar_sha256": aar_hash, "entry": entry.filename,
                                 "sha256": digest, **declaration}
                    matches.setdefault(key, []).append(candidate)
    return matches


def load_sources(path):
    if path is None:
        return None, {}
    mapping, _ = load_json(path)
    if (not isinstance(mapping, dict) or set(mapping) != {"project_root", "libraries"}
            or not isinstance(mapping["project_root"], str) or not isinstance(mapping["libraries"], list)):
        raise ValueError("Expected project_root and libraries in source map.")
    root = (path.parent / mapping["project_root"]).absolute()
    if ".." in root.parts:
        raise ValueError("Source root paths must not contain parent segments.")
    _CMAKE["reject_links"](root)
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Source root must be a directory.")
    records = {}
    for record in mapping["libraries"]:
        if (not isinstance(record, dict) or set(record) != {"entry", "cmake_file", "target", "cmake_sha256", "built_library"}
                or not all(isinstance(value, str) for value in record.values())
                or not re.fullmatch(SHA, record["cmake_sha256"]) or record["entry"] in records):
            raise ValueError("Invalid or duplicate source-map record.")
        safe_name(record["entry"])
        records[record["entry"]] = record
    return root, records


def source_evidence(root, record, library):
    try:
        before, text = _CMAKE["read_source"](root, record["cmake_file"])
        if sha256(before) != record["cmake_sha256"]:
            raise ValueError("CMake hash differs from the source map.")
        after = _CMAKE["propose"](text, record["target"])
        built, raw = relative_file(root, record["built_library"], MAX_ENTRY_BYTES)
        if (built.name != "lib" + record["target"] + ".so" or built.name != library["entry"].rsplit("/", 1)[-1]
                or sha256(raw) != library["sha256"]):
            raise ValueError("Built target bytes or library name do not match the packaged library.")
        command = re.search(r"(?m)^[ \t]*add_library\(" + re.escape(record["target"]) + r" SHARED ([^\n]+)\)", text)
        sources = {}
        for source in command.group(1).split():
            # CMake paths are relative to the selected CMake file, not necessarily the root.
            relative = (Path(record["cmake_file"]).parent / source).as_posix()
            _, content = relative_file(root, relative, MAX_ENTRY_BYTES)
            sources[relative] = sha256(content)
        return {"status": "matched", "method": "declared_local_build", "cmake_file": record["cmake_file"],
                "target": record["target"], "cmake_sha256": sha256(before), "built_library": record["built_library"],
                "built_sha256": sha256(raw), "sources": sources,
                "limitation": "User-supplied mapping with matching build bytes; compiler provenance and ownership are not authenticated."}, text, after
    except (OSError, ValueError, RuntimeError) as error:
        return {"status": "insufficient", "reason": str(error)}, None, None


def analyze(path, artifacts, source_root, source_records):
    raw = validate_archive(path, {".apk", ".aab"})
    libraries = scan_app(path, raw)
    matches = match_aars(artifacts, libraries)
    patches, patch_texts, actions = [], {}, []
    for library in libraries:
        key = library["abi"], library["entry"].rsplit("/", 1)[-1], library["sha256"]
        candidates = matches.get(key, [])
        origin_status = "unknown" if not candidates else "single_candidate" if len(candidates) == 1 else "ambiguous"
        library["origin"] = {"status": origin_status, "method": "direct_sha256", "source_kind": candidates[0]["source_kind"] if len(candidates) == 1 else "unknown", "candidates": candidates}
        source, before, after = None, None, None
        if library["entry"] in source_records:
            source, before, after = source_evidence(source_root, source_records[library["entry"]], library)
            library["source"] = source
        category, reason = "none", "No failing applicable static alignment check."
        if library["elf"] == "fail":
            if source is not None:
                if source["status"] == "matched" and not candidates:
                    category, reason = "rebuild_owned_source", "Declared local target has matching build bytes and supported CMake source; review the preview and rebuild a copy."
                    if after is not None:
                        patch_key = source["cmake_file"], source["target"]
                        existing = next((item for item in patches if (item["source"], item["target"]) == patch_key), None)
                        if existing is None:
                            filename = "cmake-%03d.patch" % (len(patches) + 1)
                            patch_texts[filename] = "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True), fromfile="a/" + source["cmake_file"], tofile="b/" + source["cmake_file"]))
                            patches.append({"status": "patch_generated", "path": filename, "source": source["cmake_file"], "target": source["target"], "before_sha256": source["cmake_sha256"], "expected_after_sha256": sha256(after.encode())})
                else:
                    category, reason = "needs_evidence", "Conflicting AAR/source claims." if candidates else source.get("reason", "Insufficient source evidence.")
            elif len(candidates) == 1:
                category, reason = "supplier_upgrade", "Matching precompiled AAR member: request a supported rebuilt SDK; linker flags cannot repair the existing binary."
                actions.append({"entry": library["entry"], "sha256": library["sha256"], "candidate": candidates[0], "action": "request_16kb_rebuilt_aar", "issue_created": False})
            else:
                category, reason = "needs_evidence", "Multiple byte-matching AARs." if candidates else "No exact byte match or source-build evidence."
        elif library["elf"] in {"invalid", "unchecked"}:
            category, reason = "needs_evidence", "Invalid or unchecked ELF input cannot establish remediation."
        elif library["zip"] == "fail":
            category, reason = "packaging", "Fix final APK ZIP alignment and recheck the delivered APK."
        library["remediation"] = {"category": category, "reason": reason, "packaging_required": library["zip"] == "fail"}
    if any("invalid" in (lib["elf"], lib["zip"]) for lib in libraries):
        status = "invalid"
    elif any("fail" in (lib["elf"], lib["zip"]) for lib in libraries):
        status = "fail"
    elif any(lib["abi"] in _CHECK["ELF64_MACHINES"] for lib in libraries):
        status = "pass"
    else:
        status = "not_applicable"
    return {"schema_version": 1, "tool": "pageguard", "status": status, "page_size": 16384,
            "input": {"path": str(path), "kind": path.suffix.lower()[1:], "sha256": sha256(raw), "size_bytes": len(raw)},
            "libraries": libraries, "supplier_actions": actions, "patches": patches,
            "guidance": GUIDANCE, "references": [_CMAKE["ANDROID_DOC"], _CMAKE["CMAKE_DOC"]],
            "boundaries": {"analysis": "static_bytes_and_supplied_evidence", "final_apk_verified": False,
                           "aab_to_apk_verified": False, "relro_verified": False, "device_verified": False,
                           "inputs_modified": False, "issues_created": False}}, patch_texts


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    report = {"schema_version": 1, "tool": "pageguard", "status": "invalid"}
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("archive", type=Path)
        parser.add_argument("--aar", type=Path, action="append", default=[])
        parser.add_argument("--aar-manifest", type=Path)
        parser.add_argument("--source-map", type=Path)
        parser.add_argument("--output-dir", type=Path, required=True)
        args = parser.parse_args(argv)
        artifacts = aar_inputs(args.aar, args.aar_manifest)
        source_root, records = load_sources(args.source_map)
        output = args.output_dir.absolute()
        if ".." in output.parts:
            raise ValueError("Output paths must not contain parent segments.")
        _CMAKE["reject_links"](output.parent)
        inputs = [args.archive, *artifacts, *filter(None, [args.aar_manifest, args.source_map])]
        if output.exists() or output.is_symlink() or any(output == item.absolute() for item in inputs):
            raise ValueError("Choose a new output directory; existing paths are preserved.")
        output = output.resolve()
        if source_root is not None and within(output, source_root):
            raise ValueError("Output must be outside the source project.")
        report, patch_texts = analyze(args.archive, artifacts, source_root, records)
        markdown = ["# PageGuard review preview / 归因与修复建议预览", "", "Static result / 静态结果: **" + report["status"] + "**", ""]
        for lib in report["libraries"]:
            markdown.extend(["- " + markdown_text(lib["entry"]) + ": ELF=" + lib["elf"] + ", ZIP=" + lib["zip"] + "; " + lib["origin"]["status"] + "; " + lib["remediation"]["category"], "  SHA-256: " + lib["sha256"], "  " + markdown_text(lib["remediation"]["reason"])])
        markdown.extend(["", "## Supplier follow-up / 供应商跟进", ""])
        for action in report["supplier_actions"]:
            candidate = action["candidate"]
            label = candidate.get("coordinate") or candidate.get("uts_module") or "Source unknown; one supplied AAR candidate"
            markdown.extend(["- " + markdown_text(label) + ": request a supported 16KB rebuilt AAR.",
                             "  AAR SHA-256: " + candidate["aar_sha256"],
                             "  Native entry: " + markdown_text(candidate["entry"]) + "; SHA-256: " + action["sha256"]])
        if not report["supplier_actions"]:
            markdown.append("No uniquely matched failing precompiled AAR requires supplier follow-up in this report.")
        markdown.extend(["", "## CMake patch previews / CMake 补丁预览", ""])
        for patch in report["patches"]:
            markdown.append("- " + patch["path"] + ": " + markdown_text(patch["source"]) + "; before SHA-256: " + patch["before_sha256"])
        if not report["patches"]:
            markdown.append("No supported patch preview generated.")
        markdown.extend(["", GUIDANCE, "", "Source mappings are supplied declarations with byte checks, not authenticated compiler provenance.", "No project input was modified; no issue was created. Review patches in a project copy."])
        output.mkdir()
        files = {"report.json": json.dumps(report, indent=2, ensure_ascii=True) + "\n", "report.md": "\n".join(markdown) + "\n", **patch_texts}
        for name, content in files.items():
            with (output / name).open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
    except _CHECK["INPUT_ERRORS"] as error:
        report.update(status="invalid", error=str(error))
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return _CHECK["EXIT_CODES"][report["status"]]


if __name__ == "__main__":
    sys.exit(main())
