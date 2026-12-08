"""Check the pinned upstream JNI callback build with the released Toolkit."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile


SAMPLE_COMMIT = "abb0d8ef36a5ee1be5cebc67025678f42970c393"
SOURCES = [
    "hello-jniCallback/app/src/main/cpp/hello-jnicallback.cpp",
    "base/src/main/cpp/logging.cpp",
    "base/src/main/cpp/logging_splitters.h",
    "base/src/main/cpp/include/base/errno_restorer.h",
    "base/src/main/cpp/include/base/logging.h",
    "base/src/main/cpp/include/base/macros.h",
]
CMAKE = "hello-jniCallback/app/src/main/cpp/CMakeLists.txt"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("toolkit", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--profile", choices=["default", "standard"], required=True)
    parser.add_argument("--apk", type=Path, required=True, help="APK path printed by this build's provenance exporter.")
    args = parser.parse_args()
    sample, toolkit, output = (path.resolve() for path in (args.sample, args.toolkit, args.output))
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=sample, text=True).strip() == SAMPLE_COMMIT
    subprocess.run(["git", "diff", "--exit-code", "HEAD"], cwd=sample, check=True)
    output.mkdir()
    app = sample / "hello-jniCallback/app"
    apk = output / "app-debug.apk"
    shutil.copyfile(args.apk, apk)
    for name in ("resolved-aars.json", "native-provenance.json"):
        shutil.copyfile(app / "build/reports/apk-16kb" / name, output / name)
    build_provenance = json.loads((output / "native-provenance.json").read_text(encoding="utf-8"))
    assert digest(apk) == build_provenance["apk_sha256"], "APK does not match this build's native provenance."
    manifest = output / "resolved-aars.json"
    assert digest(manifest) == build_provenance["aar_manifest_sha256"], "AAR manifest does not match this build's native provenance."
    aar_paths = [(manifest.parent / record["path"]).resolve()
                 for record in json.loads(manifest.read_text(encoding="utf-8"))["artifacts"]]
    inputs = [sample / name for name in SOURCES + [CMAKE]] + [
        apk, output / "resolved-aars.json", output / "native-provenance.json",
    ] + aar_paths
    before = {str(path): digest(path) for path in inputs}
    source_map = {"project_root": str(sample), "libraries": []}
    native = []
    with ZipFile(apk) as archive:
        for entry in sorted(archive.namelist()):
            if not entry.startswith("lib/") or not entry.endswith(".so"):
                continue
            abi, name = entry.split("/")[1:]
            sha = hashlib.sha256(archive.read(entry)).hexdigest()
            native.append({"entry": entry, "abi": abi, "sha256": sha})
            if name == "libhello-jnicallback.so":
                built = app / "build/intermediates/merged_native_libs/debug/mergeDebugNativeLibs/out" / entry
                assert digest(built) == sha
                inputs.append(built)
                before[str(built)] = sha
                source_map["libraries"].append({
                    "entry": entry, "cmake_file": CMAKE, "target": "hello-jnicallback",
                    "cmake_sha256": digest(sample / CMAKE), "built_library": built.relative_to(sample).as_posix(),
                })
    write_json(output / "source-map.json", source_map)
    inputs.append(output / "source-map.json")
    before[str(output / "source-map.json")] = digest(output / "source-map.json")
    results = {}

    def run(name, script, extra):
        argv = [sys.executable, "-I", "-B", str(toolkit / "skills" / script), *map(str, extra),
                "--output-dir", str(output / name)]
        result = subprocess.run(argv, capture_output=True)
        (output / (name + ".stdout.json")).write_bytes(result.stdout)
        (output / (name + ".stderr.log")).write_bytes(result.stderr)
        report = json.loads(result.stdout)
        assert report == json.loads((output / name / "report.json").read_text(encoding="utf-8"))
        results[name] = {"argv": argv, "exit_code": result.returncode, "status": report["status"]}
        write_json(output / "commands.json", results)
        return report

    source_args = [sample]
    for source in SOURCES:
        source_args += ["--source-file", source]
    source = run("source", "android-project-check/scripts/check_project.py", source_args)
    provenance = ["--aar-manifest", output / "resolved-aars.json", "--native-provenance", output / "native-provenance.json"]
    aligned = run("apk", "apk-page-size-check/scripts/check_apk.py", [apk, *provenance])
    pageguard = run("pageguard", "apk-page-size-check/scripts/pageguard.py", [
        apk, "--aar-manifest", output / "resolved-aars.json", "--source-map", output / "source-map.json",
    ])
    unchanged = before == {str(path): digest(path) for path in inputs}
    write_json(output / "summary.json", {
        "sample_commit": SAMPLE_COMMIT, "toolkit_version": "v0.15.0", "profile": args.profile,
        "apk_build_path": str(args.apk.resolve()), "apk_sha256": digest(apk),
        "native_libraries": native, "commands": results,
        "aar_inputs": [{"path": str(path), "sha256": before[str(path)]} for path in aar_paths],
        "input_sha256": before, "inputs_unchanged": unchanged,
        "hash_scope": "Before/after this profile's checker calls; build intermediates may change in the next build.",
        "boundaries": {"device_verified": False, "arm16kb_hardware_verified": False,
                       "source_map": "Not verified by the strict CMake prototype; consult each library's reason.",
                       "local_build": "JNI target is built locally; no Maven origin is invented."},
    })
    assert unchanged
    assert results["source"]["exit_code"] == 3 and source["status"] == "no_matches"
    assert source["source_advisories"]["status"] == "no_hints"
    expected_abis = {"arm64-v8a"}
    if args.profile == "default":
        expected_abis |= {"armeabi-v7a", "x86", "x86_64", "riscv64"}
    assert {item["abi"] for item in native} == expected_abis
    for name, report in (("apk", aligned), ("pageguard", pageguard)):
        assert results[name]["exit_code"] == (2 if args.profile == "default" else 0)
        assert report["status"] == ("invalid" if args.profile == "default" else "pass")
        for library in report["libraries"]:
            if library["abi"] == "riscv64":
                assert library["elf"] == "invalid" and library["error"] == "Unsupported Android ABI."
            else:
                assert library["elf"] in {"pass", "not_applicable"} and library["zip"] in {"pass", "compressed"}
    for library in pageguard["libraries"]:
        assert library["origin"]["status"] == "unknown" and not library["origin"]["candidates"]
        if library["entry"].endswith("/libhello-jnicallback.so"):
            assert library["source"]["status"] == "insufficient"
    print(json.dumps({"profile": args.profile, "scanner_results": results, "inputs_unchanged": unchanged}, indent=2))


if __name__ == "__main__":
    main()
