#!/usr/bin/env python3
"""Deterministic Gradle, NDK/CMake/Clang, Kotlin/KSP, and Android logcat failure distiller."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib
from typing import Any


SCHEMA_VERSION = 1
TOOL_NAME = "gradle-lens"
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_PROJECT_FILE_BYTES = 1 * 1024 * 1024
MAX_HISTORY_BYTES = 1 * 1024 * 1024
MAX_PROJECT_FILES = 64
DEFAULT_MAX_BRIEF_LINES = 25
MIN_BRIEF_LINES = 10
MAX_BRIEF_LINES = 60

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)

# Host path redaction patterns (Windows, macOS, Linux, file:// URIs).
WIN_USER_PATH_RE = re.compile(
    r"(?i)(?:file:///)?[A-Za-z]:[/\\]Users[/\\][^/\\\s\"':,;()\[\]{}<>|]+"
)
MAC_USER_PATH_RE = re.compile(r"(?:file://)?/Users/[^/\s\"':,;()\[\]{}<>|]+")
LINUX_USER_PATH_RE = re.compile(r"(?:file://)?/home/[^/\s\"':,;()\[\]{}<>|]+")

# Noise filters for Gradle / Ninja / logcat logs.
NOISE_LINE_PATTERNS = (
    re.compile(r"^\s*(?:Downloading|Downloaded)\s+https?://", re.IGNORECASE),
    re.compile(r"^\s*>\s*IDLE\s*$"),
    re.compile(r"^\s*>\s*Task\s+:[^\s]+\s+(?:UP-TO-DATE|FROM-CACHE|NO-SOURCE|SKIPPED)\s*$"),
    re.compile(r"^\s*<[-=>]+>\s*\d+%\s+(?:INITIALIZING|CONFIGURING|EXECUTING|WAITING)", re.IGNORECASE),
    re.compile(r"^\s*\[[=>.\-\s]{4,}\]\s*\d+%"),
    re.compile(r"^\s*(?:Starting a Gradle Daemon|Gradle Daemon started in|Daemon will be stopped|To honour the JVM settings|Calculating task graph|Reusing configuration cache|Configuration cache entry|Configuration on demand is an incubating feature)", re.IGNORECASE),
    re.compile(r"^\s*(?:Deprecated Gradle features were used|You can use '--warning-mode all'|For more on this, please refer to https://docs\.gradle\.org)", re.IGNORECASE),
    re.compile(r"^\s*\[(?:\d+/\d+)\]\s+(?:Building|Compiling|Scanning|Generating)\s+"),
    re.compile(r"^\s*at\s+(?:org\.gradle\.|java\.base/|jdk\.internal\.|sun\.reflect\.|org\.codehaus\.groovy\.|groovy\.lang\.)"),
    re.compile(r"^\s*\.\.\.\s+\d+\s+more\s*$"),
    re.compile(r"^\s*See https://docs\.gradle\.org/"),
    re.compile(r"^\s*Run with --(?:stacktrace|info|debug|scan)\b"),
    re.compile(r"^\s*Get more help at https://help\.gradle\.org"),
    re.compile(r"^\s*BUILD (?:SUCCESSFUL|FAILED) in \d"),
    re.compile(r"^\s*\d+\s+actionable tasks?:"),
)

LOGCAT_LINE_RE = re.compile(
    r"^\s*\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+([VDIWEFA])\s+([^:]+):\s*(.*)$"
)
LOGCAT_NOISE_TAGS = {
    "ActivityManager",
    "OpenGLRenderer",
    "StudioTransport",
    "SurfaceFlinger",
    "Choreographer",
    "InputDispatcher",
    "ViewRootImpl",
    "BufferQueueProducer",
    "hwcomposer",
    "libc_debug",
    "chatty",
}

TASK_FAILED_RE = re.compile(
    r"(?:Execution failed for task ['\"](:[^'\"]+)['\"]|^\s*>\s*Task\s+(:[^\s]+)\s+FAILED\b)"
)

FAILURE_SIGNAL_RE = re.compile(
    r"(?:FAILURE:\s*Build failed|Execution failed for task|\*\s*What went wrong:|"
    r"\bBUILD FAILED\b|\bFATAL EXCEPTION\b|UnsatisfiedLinkError|dlopen failed|"
    r"\bCMake Error\b|ninja:\s*build stopped|ld(?:\.lld)?:\s*error:|"
    r"clang(?:\+\+)?:\s*error:|fatal error:|"
    r"Could not resolve|Could not find|Failed to resolve|Duplicate class|"
    r"Invalid TOML catalog|Problem:\s*In version catalog|"
    r"UnsupportedClassVersionError|Unsupported class file major version|"
    r"Android Gradle plugin requires Java|Inconsistent JVM-target|"
    r"incompatible version of Kotlin|p_align\s*[:=]\s*4096|not 16\s?KB aligned|"
    r"LOAD segment.*not.*16\s?KB|max-page-size=4096)",
    re.IGNORECASE,
)

SKIP_PROJECT_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    ".cxx",
    "build",
    "node_modules",
    "__pycache__",
    "dist",
    "out",
}


class UnableError(ValueError):
    """Raised when inputs, options, or safety checks prevent analysis (exit 2)."""


class _SafeArgumentParser(argparse.ArgumentParser):
    """Raise UnableError instead of printing raw usage and exiting directly."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI tests
        raise UnableError(message)


def redact_host_paths(text: str) -> str:
    """Replace local Windows/macOS/Linux user home prefixes with <USER_HOME>."""
    if not text:
        return text
    redacted = WIN_USER_PATH_RE.sub(
        lambda m: ("file:///<USER_HOME>" if m.group(0).lower().startswith("file:///") else "<USER_HOME>"),
        text,
    )
    redacted = MAC_USER_PATH_RE.sub(
        lambda m: ("file://<USER_HOME>" if m.group(0).startswith("file://") else "<USER_HOME>"),
        redacted,
    )
    redacted = LINUX_USER_PATH_RE.sub(
        lambda m: ("file://<USER_HOME>" if m.group(0).startswith("file://") else "<USER_HOME>"),
        redacted,
    )
    return redacted


def _is_reparse_point(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def _is_link_or_reparse(path: Path) -> bool:
    return path.is_symlink() or _is_reparse_point(path)


def _reject_links_on_path(path: Path, stop_at: Path | None = None) -> None:
    """Reject symlink or Windows reparse points on path and its ancestors up to stop_at."""
    current = path
    visited: set[Path] = set()
    while current not in visited:
        visited.add(current)
        if _is_link_or_reparse(current):
            raise UnableError(f"Symlinks and reparse points are not allowed: {redact_host_paths(str(current))}")
        if stop_at is not None and current == stop_at:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _read_regular_file(path: Path, max_bytes: int, label: str, stop_at: Path | None = None) -> bytes:
    if ".." in path.parts:
        raise UnableError(f"{label} must not contain parent '..' segments.")
    abs_path = path.absolute()
    _reject_links_on_path(abs_path, stop_at=stop_at)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(f"{label} could not be read: {redact_host_paths(str(path))}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise UnableError(f"{label} must be a regular file: {redact_host_paths(str(path))}")
    if st.st_size > max_bytes:
        raise UnableError(f"{label} exceeds size limit ({max_bytes} bytes): {redact_host_paths(str(path))}")
    try:
        with abs_path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise UnableError(f"{label} could not be opened: {redact_host_paths(str(path))}") from exc
    if len(data) > max_bytes:
        raise UnableError(f"{label} exceeds size limit ({max_bytes} bytes): {redact_host_paths(str(path))}")
    return data


def _read_stdin_bytes(max_bytes: int) -> bytes:
    stream = sys.stdin.buffer
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UnableError(f"Stdin log input exceeds size limit ({max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


def _strip_ansi_and_cr(line: str) -> str:
    cleaned = ANSI_ESCAPE_RE.sub("", line)
    if "\r" in cleaned:
        segments = [seg for seg in cleaned.split("\r") if seg.strip()]
        cleaned = segments[-1] if segments else ""
    return cleaned.rstrip()


def clean_log_lines(raw_text: str) -> tuple[list[str], list[str], list[str]]:
    """Strip noise from raw log text, returning (cleaned_lines, failed_tasks, detected_sources)."""
    cleaned: list[str] = []
    failed_tasks: list[str] = []
    seen_tasks: set[str] = set()
    sources: set[str] = set()
    prev_norm: str | None = None
    seen_stack_frames: set[str] = set()

    for raw_line in raw_text.splitlines():
        line = redact_host_paths(_strip_ansi_and_cr(raw_line))
        stripped = line.strip()
        if not stripped:
            continue

        # Detect log provenance before filtering.
        if stripped.startswith("> Task ") or "Execution failed for task" in stripped or "FAILURE: Build failed" in stripped:
            sources.add("gradle")
        if "CMake Error" in stripped or "CMakeLists.txt" in stripped or "ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES" in stripped:
            sources.add("cmake")
        if "ninja:" in stripped or re.search(r"^\[\d+/\d+\]\s+", stripped):
            sources.add("ninja")
        if "ld.lld:" in stripped or "ld: error:" in stripped or "clang++:" in stripped or "clang:" in stripped:
            sources.add("clang_lld")
        if "ksp" in stripped.lower() or "kotlinc" in stripped.lower() or "org.jetbrains.kotlin" in stripped:
            sources.add("kotlin_ksp")

        logcat_match = LOGCAT_LINE_RE.match(stripped)
        if logcat_match:
            sources.add("logcat")
            level, tag, msg = logcat_match.group(1), logcat_match.group(2).strip(), logcat_match.group(3)
            if level in ("V", "D", "I") and not FAILURE_SIGNAL_RE.search(msg):
                continue
            if level == "W" and tag in LOGCAT_NOISE_TAGS and not FAILURE_SIGNAL_RE.search(msg):
                continue

        task_match = TASK_FAILED_RE.search(stripped)
        if task_match:
            task = task_match.group(1) or task_match.group(2)
            if task and task not in seen_tasks:
                seen_tasks.add(task)
                failed_tasks.append(task)

        if any(pattern.search(stripped) for pattern in NOISE_LINE_PATTERNS):
            continue

        # Deduplicate repeated stack frames across exceptions.
        if stripped.startswith("at ") and "(" in stripped and ")" in stripped:
            if stripped in seen_stack_frames:
                continue
            seen_stack_frames.add(stripped)

        norm_key = re.sub(r"\s+", " ", stripped)
        if norm_key == prev_norm:
            continue
        prev_norm = norm_key
        cleaned.append(stripped)

    return cleaned, failed_tasks, sorted(sources)


def _select_matching_lines(lines: list[str], patterns: tuple[re.Pattern[str], ...], limit: int = 4) -> list[str]:
    hits: list[str] = []
    seen: set[str] = set()
    for line in lines:
        if any(p.search(line) for p in patterns):
            if line not in seen:
                seen.add(line)
                hits.append(line)
                if len(hits) >= limit:
                    break
    return hits


def classify_log(cleaned_lines: list[str], failed_tasks: list[str]) -> list[dict[str, Any]]:
    """Deterministically classify concrete root-cause categories from cleaned log lines."""
    joined = "\n".join(cleaned_lines)
    causes: list[dict[str, Any]] = []
    seen_codes: set[str] = set()

    def add_cause(
        code: str,
        title: str,
        summary: str,
        evidence: list[str],
        severity: str = "error",
    ) -> None:
        if code in seen_codes:
            return
        seen_codes.add(code)
        causes.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "summary": summary,
                "evidence_lines": evidence[:4],
            }
        )

    # 1. ELF 16 KB alignment errors (Play compliance / readelf / check_apk / zipalign)
    elf_16kb_patterns = (
        re.compile(r"LOAD\s+segment.*(?:4096|0x1000|not\s+16\s?KB|alignment)", re.IGNORECASE),
        re.compile(r"p_align\s*[:=]\s*(?:4096|0x1000)\b", re.IGNORECASE),
        re.compile(r"(?:not|fail\w*).*16\s?KB\s+(?:ELF\s+)?align", re.IGNORECASE),
        re.compile(r"16\s?KB\s+page\s+size.*(?:not aligned|incompatible|violation|failed)", re.IGNORECASE),
        re.compile(r"zipalign.*-P\s*16.*(?:FAILED|Verification FAILED)", re.IGNORECASE),
        re.compile(r"max-page-size=4096", re.IGNORECASE),
    )
    elf_hits = _select_matching_lines(cleaned_lines, elf_16kb_patterns)
    if elf_hits:
        add_cause(
            "ELF_16KB_ALIGNMENT_ERROR",
            "ELF / APK 16 KB page-size alignment violation",
            "Native library or APK packaging violates Android 16 KB page-size alignment (PT_LOAD p_align < 16384 or unaligned ZIP entry).",
            elf_hits,
        )

    # 2. Explicit missing CMake 16 KB flag
    cmk_16kb_patterns = (
        re.compile(r"ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES\s*=\s*(?:OFF|FALSE|0)\b", re.IGNORECASE),
        re.compile(r"missing\s+.*(?:-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON|-Wl,-z,max-page-size=16384)", re.IGNORECASE),
        re.compile(r"ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES.*not set", re.IGNORECASE),
    )
    cmk_16kb_hits = _select_matching_lines(cleaned_lines, cmk_16kb_patterns)
    if cmk_16kb_hits:
        add_cause(
            "CMK_16KB_FLAG_MISSING",
            "CMake 16 KB page-size linker/toolchain flag missing or disabled",
            "CMake configuration lacks -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON or -Wl,-z,max-page-size=16384.",
            cmk_16kb_hits,
        )

    # 3. AGP / NDK page-size version mismatch
    agp_ndk_16kb_patterns = (
        re.compile(r"ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES.*(?:not supported|unknown|requires\s+NDK|ignored)", re.IGNORECASE),
        re.compile(r"NDK\s+(?:r?2[0-7]|2[0-7]\.\d+).*16\s?KB", re.IGNORECASE),
        re.compile(r"(?:AGP|Android Gradle Plugin)\s+8\.[0-4]\b.*16\s?KB", re.IGNORECASE),
        re.compile(r"16\s?KB.*(?:requires|upgrade).*(?:NDK\s*(?:r?2[78])|AGP\s*8\.5\.1)", re.IGNORECASE),
        re.compile(r"useLegacyPackaging.*16\s?KB", re.IGNORECASE),
    )
    agp_ndk_hits = _select_matching_lines(cleaned_lines, agp_ndk_16kb_patterns)
    if agp_ndk_hits:
        add_cause(
            "AGP_NDK_PAGE_SIZE_MISMATCH",
            "AGP / NDK version incompatible with 16 KB page-size support",
            "Configured AGP (< 8.5.1) or NDK (< r28 / r27 flexible flag) does not provide 16 KB page-size support.",
            agp_ndk_hits,
        )

    # 4. Android runtime .so load failure (adb logcat UnsatisfiedLinkError / dlopen)
    so_load_patterns = (
        re.compile(r"UnsatisfiedLinkError", re.IGNORECASE),
        re.compile(r"dlopen failed:", re.IGNORECASE),
        re.compile(r"couldn't find \"lib[^\"]+\.so\"", re.IGNORECASE),
        re.compile(r"library \"lib[^\"]+\.so\" not found", re.IGNORECASE),
    )
    so_hits = _select_matching_lines(cleaned_lines, so_load_patterns)
    if so_hits:
        so_text = "\n".join(so_hits)
        lib_match = re.search(r"(lib[A-Za-z0-9_.+-]+\.so)", so_text)
        lib_name = lib_match.group(1) if lib_match else "native library"
        is_16kb_runtime = bool(
            re.search(r"16\s?KB|16384|LOAD segment|program header|page.?size|align", so_text, re.IGNORECASE)
        )
        summary = (
            f"Android runtime failed to load {lib_name} due to 16 KB LOAD/page alignment failure."
            if is_16kb_runtime
            else f"Android runtime failed to load {lib_name} (UnsatisfiedLinkError / dlopen failure)."
        )
        add_cause(
            "ANDROID_RUNTIME_SO_LOAD_FAILURE",
            "Android runtime native library (.so) load failure",
            summary,
            so_hits,
        )
        if is_16kb_runtime and "ELF_16KB_ALIGNMENT_ERROR" not in seen_codes:
            add_cause(
                "ELF_16KB_ALIGNMENT_ERROR",
                "ELF / APK 16 KB page-size alignment violation",
                f"Runtime dlopen reported 16 KB alignment failure while loading {lib_name}.",
                so_hits,
            )

    # 5. Kotlin / KSP ABI or metadata skew
    ksp_patterns = (
        re.compile(r"Module was compiled with an incompatible version of Kotlin", re.IGNORECASE),
        re.compile(r"com\.google\.devtools\.ksp.*(?:NoSuchMethodError|IncompatibleClassChangeError|AbstractMethodError|LinkageError|incompatible|too old|too new)", re.IGNORECASE),
        re.compile(r"ksp[-_ ]?\d+\.\d+\.\d+-\d+\.\d+\.\d+.*(?:incompatible|requires Kotlin|mismatch)", re.IGNORECASE),
        re.compile(r"(?:KSP|Kotlin Symbol Processing).*(?:incompatible|version mismatch|binary version)", re.IGNORECASE),
        re.compile(r"Execution failed for task ['\"]:[^'\"]*ksp[^'\"]*['\"]", re.IGNORECASE),
    )
    ksp_hits = _select_matching_lines(cleaned_lines, ksp_patterns)
    if ksp_hits and (
        re.search(r"incompatible|NoSuchMethodError|AbstractMethodError|LinkageError|binary version|version mismatch|too old|too new", "\n".join(cleaned_lines), re.IGNORECASE)
    ):
        add_cause(
            "KOTLIN_KSP_ABI_SKEW",
            "Kotlin / KSP compiler ABI or metadata version skew",
            "KSP processor or Kotlin library metadata binary version does not match the project's Kotlin compiler version.",
            ksp_hits,
        )

    # 6. AGP / JDK incompatibility or JVM target mismatch
    jdk_patterns = (
        re.compile(r"Android Gradle plugin requires Java \d+ to run", re.IGNORECASE),
        re.compile(r"Unsupported class file major version \d+", re.IGNORECASE),
        re.compile(r"UnsupportedClassVersionError|compiled by a more recent version of the Java Runtime", re.IGNORECASE),
        re.compile(r"compatible with Java \d+ and the consumer needed a component.*Java \d+", re.IGNORECASE),
        re.compile(r"Inconsistent JVM-target compatibility detected", re.IGNORECASE),
    )
    jdk_hits = _select_matching_lines(cleaned_lines, jdk_patterns)
    if jdk_hits:
        add_cause(
            "AGP_JDK_INCOMPATIBLE",
            "AGP / Gradle / Kotlin JDK version incompatibility",
            "Current Gradle JVM or task jvmTarget is incompatible with the configured Android Gradle Plugin or dependencies.",
            jdk_hits,
        )

    # 7. Version Catalog (libs.versions.toml) alias / schema conflict
    catalog_patterns = (
        re.compile(r"Invalid TOML catalog definition", re.IGNORECASE),
        re.compile(r"Problem:\s*In version catalog\b", re.IGNORECASE),
        re.compile(r"libs\.versions\.toml", re.IGNORECASE),
        re.compile(r"Version reference ['\"][^'\"]+['\"] doesn't exist", re.IGNORECASE),
        re.compile(r"(?:Duplicate|Invalid) (?:catalog )?alias\b|Alias ['\"][^'\"]+['\"] is already defined", re.IGNORECASE),
        re.compile(r"Cannot generate accessors for", re.IGNORECASE),
    )
    catalog_hits = _select_matching_lines(cleaned_lines, catalog_patterns)
    if catalog_hits and (
        re.search(r"Invalid|Problem:|Duplicate|doesn't exist|Unresolved|failed|error", "\n".join(catalog_hits), re.IGNORECASE)
        or any("libs.versions.toml" in line for line in catalog_hits)
    ):
        add_cause(
            "VERSION_CATALOG_ALIAS_CONFLICT",
            "Gradle Version Catalog (libs.versions.toml) alias or definition error",
            "Gradle failed to parse or resolve an alias/version reference in libs.versions.toml.",
            catalog_hits,
        )

    # 8. Gradle dependency resolution failure
    dep_patterns = (
        re.compile(r"Could not resolve all (?:files|dependencies) for configuration", re.IGNORECASE),
        re.compile(r"Could not find [A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:", re.IGNORECASE),
        re.compile(r"Failed to resolve:\s*[A-Za-z0-9_.-]+:", re.IGNORECASE),
        re.compile(r"Duplicate class .+ found in modules", re.IGNORECASE),
        re.compile(r"Could not (?:GET|HEAD) ['\"]https?://", re.IGNORECASE),
        re.compile(r"requires libraries and applications that depend on it to compile against version \d+", re.IGNORECASE),
    )
    dep_hits = _select_matching_lines(cleaned_lines, dep_patterns)
    if dep_hits:
        add_cause(
            "GRADLE_DEPENDENCY_RESOLUTION",
            "Gradle dependency resolution or duplicate class conflict",
            "Gradle could not resolve a declared artifact/repository or encountered duplicate classes on the classpath.",
            dep_hits,
        )

    # 9. NDK / Clang linker undefined or duplicate symbol
    linker_patterns = (
        re.compile(r"ld(?:\.lld)?:\s*error:\s*(?:undefined symbol|duplicate symbol|cannot find -l)", re.IGNORECASE),
        re.compile(r"undefined reference to\s+['`\"]", re.IGNORECASE),
        re.compile(r"clang(?:\+\+)?:\s*error:\s*linker command failed", re.IGNORECASE),
    )
    linker_hits = _select_matching_lines(cleaned_lines, linker_patterns)
    if linker_hits:
        add_cause(
            "NDK_LINKER_UNDEFINED_SYMBOL",
            "NDK / ld.lld native linker error",
            "Clang/ld.lld failed to link the native library due to undefined/duplicate symbols or missing link libraries.",
            linker_hits,
        )

    # 10. CMake / Ninja / C++ compile error
    cmake_compile_patterns = (
        re.compile(r"CMake Error at ", re.IGNORECASE),
        re.compile(r"ninja:\s*build stopped:\s*subcommand failed", re.IGNORECASE),
        re.compile(r"fatal error:\s*['\"<][^'\">]+['\">]\s*file not found", re.IGNORECASE),
        re.compile(r"(?:\.(?:c|cc|cpp|cxx|h|hpp):\d+:\d+:\s*error:|C/C\+\+:.*error:)", re.IGNORECASE),
        re.compile(r"Execution failed for task ['\"]:[^'\"]*(?:buildCMake|configureCMake|externalNativeBuild)[^'\"]*['\"]", re.IGNORECASE),
    )
    cmake_hits = _select_matching_lines(cleaned_lines, cmake_compile_patterns)
    if cmake_hits and not (
        len(cmake_hits) == 1
        and "Execution failed for task" in cmake_hits[0]
        and "NDK_LINKER_UNDEFINED_SYMBOL" in seen_codes
    ):
        add_cause(
            "CMAKE_NINJA_COMPILE_ERROR",
            "CMake / Ninja / Clang C/C++ build error",
            "Native CMake configuration or Ninja/Clang compilation failed.",
            cmake_hits,
        )

    # 11. Fallback if failure markers exist but no specific classifier fired
    if not causes:
        has_failure = bool(failed_tasks) or bool(FAILURE_SIGNAL_RE.search(joined)) or bool(
            re.search(r"\b(?:error:|Exception:|Caused by:)\b", joined)
        )
        if has_failure:
            fallback_patterns = (
                re.compile(r"Execution failed for task|^\*\s*What went wrong:|^>\s+"),
                re.compile(r"(?:error:|Caused by:|Exception:|FAILED)", re.IGNORECASE),
            )
            fallback_hits = _select_matching_lines(cleaned_lines, fallback_patterns, limit=5)
            if not fallback_hits:
                fallback_hits = cleaned_lines[:5]
            add_cause(
                "GRADLE_UNKNOWN_FAILURE",
                "Unclassified Gradle / Android build failure",
                "Build or runtime failure detected without a more specific classifier; inspect top deduplicated error lines.",
                fallback_hits,
            )

    return causes


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    nums = [int(part) for part in re.findall(r"\d+", raw)]
    return tuple(nums[:3]) if nums else ()


def _discover_project_files(project_root: Path) -> list[tuple[str, Path]]:
    """Collect a bounded, deterministic list of safe project config files (no symlinks)."""
    candidates: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()

    def add_candidate(rel_posix: str) -> None:
        if rel_posix in seen_rel or len(candidates) >= MAX_PROJECT_FILES:
            return
        target = project_root / rel_posix
        if not _within(target.absolute(), project_root):
            return
        if not target.exists() and not _is_link_or_reparse(target):
            return
        _reject_links_on_path(target.absolute(), stop_at=project_root)
        if target.is_file():
            seen_rel.add(rel_posix)
            candidates.append((rel_posix, target))

    top_files = (
        "gradle/libs.versions.toml",
        "gradle.properties",
        "settings.gradle",
        "settings.gradle.kts",
        "build.gradle",
        "build.gradle.kts",
        "CMakeLists.txt",
    )
    for rel in top_files:
        add_candidate(rel)

    try:
        children = sorted(project_root.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        raise UnableError(f"Could not list project directory: {redact_host_paths(str(project_root))}") from exc

    for child in children:
        if child.name in SKIP_PROJECT_DIRS or child.name.startswith("."):
            continue
        if _is_link_or_reparse(child):
            # Ignore unrelated symlinked directories unless explicitly inspected, but reject symlinks inside inspected slots.
            continue
        if not child.is_dir():
            continue
        mod = child.name
        for rel in (
            f"{mod}/build.gradle",
            f"{mod}/build.gradle.kts",
            f"{mod}/CMakeLists.txt",
            f"{mod}/src/main/cpp/CMakeLists.txt",
            f"{mod}/src/main/jni/CMakeLists.txt",
        ):
            add_candidate(rel)

    return candidates


def _find_line_number(lines: list[str], pattern: re.Pattern[str]) -> int:
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx
    return 1


def correlate_project(
    project_dir: Path,
    root_causes: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Read-only project correlation returning (correlation_summary, extra_causes, repair_plan)."""
    if ".." in project_dir.parts:
        raise UnableError("Project path must not contain parent '..' segments.")
    abs_root = project_dir.absolute()
    _reject_links_on_path(abs_root)
    if not abs_root.is_dir():
        raise UnableError(f"Project path is not an existing directory: {redact_host_paths(str(project_dir))}")

    files = _discover_project_files(abs_root)
    files_checked = [rel for rel, _ in files]
    findings: list[dict[str, Any]] = []
    extra_causes: list[dict[str, Any]] = []
    repairs: list[dict[str, Any]] = []
    cause_codes = {c["code"] for c in root_causes}

    detected_agp: tuple[str, str, int] | None = None  # (version, file, line)
    detected_ndk: tuple[str, str, int] | None = None
    detected_kotlin: tuple[str, str, int] | None = None
    detected_ksp: tuple[str, str, int] | None = None
    gradle_has_flexible_flag = False
    gradle_cmake_file_line: tuple[str, int] | None = None
    cmake_files_shared: list[tuple[str, int, bool, int | None]] = []  # (file, add_lib_line, has_16kb, override_4kb_line)

    for rel, path in files:
        raw = _read_regular_file(path, MAX_PROJECT_FILE_BYTES, f"Project file {rel}", stop_at=abs_root)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()

        if rel == "gradle/libs.versions.toml":
            try:
                toml_data = tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                line_match = re.search(r"line\s+(\d+)", str(exc))
                err_line = int(line_match.group(1)) if line_match else 1
                msg = f"Invalid TOML syntax in gradle/libs.versions.toml: {redact_host_paths(str(exc))}"
                findings.append(
                    {
                        "code": "VERSION_CATALOG_ALIAS_CONFLICT",
                        "file": rel,
                        "line": err_line,
                        "severity": "error",
                        "message": msg,
                    }
                )
                repairs.append(
                    {
                        "code": "VERSION_CATALOG_ALIAS_CONFLICT",
                        "file": rel,
                        "line": err_line,
                        "action": "Fix the TOML syntax or duplicate key/alias definition in gradle/libs.versions.toml.",
                        "snippet": "# Ensure each alias under [versions], [libraries], and [plugins] is unique and valid TOML.",
                    }
                )
                if "VERSION_CATALOG_ALIAS_CONFLICT" not in cause_codes and bool(cause_codes):
                    extra_causes.append(
                        {
                            "code": "VERSION_CATALOG_ALIAS_CONFLICT",
                            "severity": "error",
                            "title": "Gradle Version Catalog (libs.versions.toml) alias or definition error",
                            "summary": msg,
                            "evidence_lines": [f"{rel}:{err_line}: {msg}"],
                        }
                    )
                    cause_codes.add("VERSION_CATALOG_ALIAS_CONFLICT")
                continue

            versions = toml_data.get("versions", {}) if isinstance(toml_data, dict) else {}
            if isinstance(versions, dict):
                for key, val in versions.items():
                    if not isinstance(val, str):
                        continue
                    key_l = key.lower()
                    line_no = _find_line_number(lines, re.compile(rf"^\s*{re.escape(key)}\s*="))
                    if key_l in {"agp", "androidgradleplugin", "android-gradle-plugin"} and detected_agp is None:
                        detected_agp = (val, rel, line_no)
                    elif key_l in {"ndk", "ndkversion", "ndk-version"} and detected_ndk is None:
                        detected_ndk = (val, rel, line_no)
                    elif key_l == "kotlin" and detected_kotlin is None:
                        detected_kotlin = (val, rel, line_no)
                    elif key_l == "ksp" and detected_ksp is None:
                        detected_ksp = (val, rel, line_no)

                # Validate version.ref references in [libraries] and [plugins].
                for section_name in ("libraries", "plugins"):
                    section = toml_data.get(section_name, {})
                    if not isinstance(section, dict):
                        continue
                    for alias, entry in section.items():
                        if isinstance(entry, dict):
                            vref = entry.get("version.ref") or (
                                entry.get("version", {}).get("ref")
                                if isinstance(entry.get("version"), dict)
                                else None
                            )
                            if isinstance(vref, str) and vref not in versions:
                                line_no = _find_line_number(lines, re.compile(rf"^\s*{re.escape(alias)}\s*="))
                                msg = f"Catalog alias '{alias}' references undefined version.ref '{vref}'."
                                findings.append(
                                    {
                                        "code": "VERSION_CATALOG_ALIAS_CONFLICT",
                                        "file": rel,
                                        "line": line_no,
                                        "severity": "error",
                                        "message": msg,
                                    }
                                )
                                repairs.append(
                                    {
                                        "code": "VERSION_CATALOG_ALIAS_CONFLICT",
                                        "file": rel,
                                        "line": line_no,
                                        "action": f"Define '{vref}' under [versions] or update '{alias}' to an existing version.ref.",
                                        "snippet": f"[versions]\n{vref} = \"<version>\"",
                                    }
                                )

        elif rel.endswith("build.gradle") or rel.endswith("build.gradle.kts"):
            for idx, line in enumerate(lines, start=1):
                if detected_ndk is None:
                    ndk_m = re.search(r"""ndkVersion\s*=?\s*["']([^"']+)["']""", line)
                    if ndk_m:
                        detected_ndk = (ndk_m.group(1), rel, idx)
                if detected_agp is None:
                    agp_m = re.search(
                        r"""(?:com\.android\.(?:application|library)["']?\)\s*version\s*["']([^"']+)["']|com\.android\.tools\.build:gradle:([^"'\s]+))""",
                        line,
                    )
                    if agp_m:
                        detected_agp = (agp_m.group(1) or agp_m.group(2), rel, idx)
                if detected_kotlin is None:
                    kt_m = re.search(r"""org\.jetbrains\.kotlin\.android["']?\)\s*version\s*["']([^"']+)["']""", line)
                    if kt_m:
                        detected_kotlin = (kt_m.group(1), rel, idx)
                if detected_ksp is None:
                    ksp_m = re.search(r"""com\.google\.devtools\.ksp["']?\)\s*version\s*["']([^"']+)["']""", line)
                    if ksp_m:
                        detected_ksp = (ksp_m.group(1), rel, idx)
                if "ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON" in line or "max-page-size=16384" in line:
                    gradle_has_flexible_flag = True
                if gradle_cmake_file_line is None and re.search(r"\bexternalNativeBuild\b|\bcmake\s*\{", line):
                    gradle_cmake_file_line = (rel, idx)

            # Check Java/Kotlin jvmTarget mismatch in same Gradle file.
            java_targets = [
                (m.group(1), idx)
                for idx, line in enumerate(lines, start=1)
                for m in re.finditer(r"JavaVersion\.VERSION_(\d+)", line)
            ]
            kt_nums: list[tuple[str, int]] = []
            for idx, line in enumerate(lines, start=1):
                m = re.search(r"""jvmTarget\s*=?\s*(?:JvmTarget\.JVM_|["'])(?:1\.)?(\d+)""", line)
                if m:
                    kt_nums.append((m.group(1), idx))
            if java_targets and kt_nums and java_targets[0][0] != kt_nums[0][0]:
                j_ver, j_line = java_targets[0]
                k_ver, k_line = kt_nums[0]
                findings.append(
                    {
                        "code": "AGP_JDK_INCOMPATIBLE",
                        "file": rel,
                        "line": k_line,
                        "severity": "warning",
                        "message": f"Java compatibility is VERSION_{j_ver} (line {j_line}) while Kotlin jvmTarget is {k_ver} (line {k_line}).",
                    }
                )
                repairs.append(
                    {
                        "code": "AGP_JDK_INCOMPATIBLE",
                        "file": rel,
                        "line": k_line,
                        "action": f"Align Kotlin jvmTarget with Java compatibility (VERSION_{j_ver}) or set jvmToolchain(17).",
                        "snippet": f"kotlinOptions {{ jvmTarget = \"{j_ver}\" }}",
                    }
                )

        elif rel.endswith("CMakeLists.txt"):
            add_lib_line: int | None = None
            has_16kb = False
            override_4kb_line: int | None = None
            for idx, line in enumerate(lines, start=1):
                code_part = line.split("#", 1)[0]
                if add_lib_line is None and re.search(r"\badd_library\s*\(.*\bSHARED\b", code_part):
                    add_lib_line = idx
                if "max-page-size=16384" in code_part or "ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES" in code_part:
                    has_16kb = True
                if override_4kb_line is None and "max-page-size=4096" in code_part:
                    override_4kb_line = idx
            if add_lib_line is not None or override_4kb_line is not None:
                cmake_files_shared.append((rel, add_lib_line or override_4kb_line or 1, has_16kb, override_4kb_line))

    # Cross-check NDK version (< 28) and AGP version (< 8.5.1)
    page_size_context = bool(
        cause_codes
        & {
            "ELF_16KB_ALIGNMENT_ERROR",
            "CMK_16KB_FLAG_MISSING",
            "AGP_NDK_PAGE_SIZE_MISMATCH",
            "ANDROID_RUNTIME_SO_LOAD_FAILURE",
            "CMAKE_NINJA_COMPILE_ERROR",
            "NDK_LINKER_UNDEFINED_SYMBOL",
        }
    )

    if detected_ndk is not None:
        ndk_ver, ndk_file, ndk_line = detected_ndk
        ndk_tuple = _parse_version_tuple(ndk_ver)
        if ndk_tuple and ndk_tuple[0] < 28:
            severity = "error" if page_size_context else "warning"
            msg = (
                f"ndkVersion '{ndk_ver}' is below NDK r28 (which enables 16 KB ELF alignment by default"
                + ("; NDK < r27 also lacks ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES" if ndk_tuple[0] < 27 else "")
                + ")."
            )
            findings.append(
                {
                    "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                    "file": ndk_file,
                    "line": ndk_line,
                    "severity": severity,
                    "message": msg,
                }
            )
            repairs.append(
                {
                    "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                    "file": ndk_file,
                    "line": ndk_line,
                    "action": "Upgrade ndkVersion to 28.x+ (recommended) or pass -Wl,-z,max-page-size=16384 / -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON.",
                    "snippet": 'ndkVersion = "28.2.13676358"',
                }
            )
            if page_size_context and "AGP_NDK_PAGE_SIZE_MISMATCH" not in cause_codes:
                extra_causes.append(
                    {
                        "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                        "severity": "error",
                        "title": "AGP / NDK version incompatible with 16 KB page-size support",
                        "summary": msg,
                        "evidence_lines": [f"{ndk_file}:{ndk_line}: ndkVersion = {ndk_ver}"],
                    }
                )
                cause_codes.add("AGP_NDK_PAGE_SIZE_MISMATCH")

    if detected_agp is not None:
        agp_ver, agp_file, agp_line = detected_agp
        agp_tuple = _parse_version_tuple(agp_ver)
        if agp_tuple and agp_tuple < (8, 5, 1):
            severity = "error" if page_size_context else "warning"
            msg = f"AGP '{agp_ver}' is older than 8.5.1 (required for default uncompressed 16 KB APK ZIP alignment)."
            findings.append(
                {
                    "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                    "file": agp_file,
                    "line": agp_line,
                    "severity": severity,
                    "message": msg,
                }
            )
            repairs.append(
                {
                    "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                    "file": agp_file,
                    "line": agp_line,
                    "action": "Upgrade Android Gradle Plugin to 8.5.1 or newer for 16 KB APK packaging alignment.",
                    "snippet": 'agp = "8.5.1"',
                }
            )
            if page_size_context and "AGP_NDK_PAGE_SIZE_MISMATCH" not in cause_codes:
                extra_causes.append(
                    {
                        "code": "AGP_NDK_PAGE_SIZE_MISMATCH",
                        "severity": "error",
                        "title": "AGP / NDK version incompatible with 16 KB page-size support",
                        "summary": msg,
                        "evidence_lines": [f"{agp_file}:{agp_line}: agp = {agp_ver}"],
                    }
                )
                cause_codes.add("AGP_NDK_PAGE_SIZE_MISMATCH")

    # Check CMake files for 4 KB overrides or missing 16 KB flags
    ndk_is_pre_28 = detected_ndk is not None and bool(_parse_version_tuple(detected_ndk[0])) and _parse_version_tuple(detected_ndk[0])[0] < 28
    for cmk_file, add_line, has_16kb, override_4kb_line in cmake_files_shared:
        if override_4kb_line is not None:
            msg = "Explicit 4 KB linker page-size override (-Wl,-z,max-page-size=4096) breaks 16 KB ELF alignment."
            findings.append(
                {
                    "code": "CMK_16KB_FLAG_MISSING",
                    "file": cmk_file,
                    "line": override_4kb_line,
                    "severity": "error",
                    "message": msg,
                }
            )
            repairs.append(
                {
                    "code": "CMK_16KB_FLAG_MISSING",
                    "file": cmk_file,
                    "line": override_4kb_line,
                    "action": "Replace -Wl,-z,max-page-size=4096 with -Wl,-z,max-page-size=16384.",
                    "snippet": 'target_link_options(<target> PRIVATE "-Wl,-z,max-page-size=16384")',
                }
            )
            if "CMK_16KB_FLAG_MISSING" not in cause_codes and bool(cause_codes):
                extra_causes.append(
                    {
                        "code": "CMK_16KB_FLAG_MISSING",
                        "severity": "error",
                        "title": "CMake 16 KB page-size linker/toolchain flag missing or disabled",
                        "summary": msg,
                        "evidence_lines": [f"{cmk_file}:{override_4kb_line}: max-page-size=4096"],
                    }
                )
                cause_codes.add("CMK_16KB_FLAG_MISSING")
        elif not has_16kb and not gradle_has_flexible_flag and (page_size_context or ndk_is_pre_28):
            target_file = gradle_cmake_file_line[0] if gradle_cmake_file_line else cmk_file
            target_line = gradle_cmake_file_line[1] if gradle_cmake_file_line else add_line
            msg = (
                f"SHARED native target in {cmk_file} (line {add_line}) has neither "
                "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON nor -Wl,-z,max-page-size=16384 configured."
            )
            findings.append(
                {
                    "code": "CMK_16KB_FLAG_MISSING",
                    "file": cmk_file,
                    "line": add_line,
                    "severity": "error" if (page_size_context or ndk_is_pre_28) else "warning",
                    "message": msg,
                }
            )
            repairs.append(
                {
                    "code": "CMK_16KB_FLAG_MISSING",
                    "file": target_file,
                    "line": target_line,
                    "action": "Add -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON to externalNativeBuild.cmake.arguments (NDK r27+) or -Wl,-z,max-page-size=16384 in CMakeLists.txt.",
                    "snippet": 'arguments("-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON")',
                }
            )
            if page_size_context and "CMK_16KB_FLAG_MISSING" not in cause_codes:
                extra_causes.append(
                    {
                        "code": "CMK_16KB_FLAG_MISSING",
                        "severity": "error",
                        "title": "CMake 16 KB page-size linker/toolchain flag missing or disabled",
                        "summary": msg,
                        "evidence_lines": [f"{cmk_file}:{add_line}: add_library(... SHARED ...) without 16 KB flag"],
                    }
                )
                cause_codes.add("CMK_16KB_FLAG_MISSING")

    # Cross-check Kotlin vs KSP version skew
    if detected_kotlin is not None and detected_ksp is not None:
        kt_ver, kt_file, kt_line = detected_kotlin
        ksp_ver, ksp_file, ksp_line = detected_ksp
        ksp_prefix = ksp_ver.split("-", 1)[0]
        if ksp_prefix != kt_ver and not ksp_ver.startswith(kt_ver + "-"):
            msg = f"KSP version '{ksp_ver}' ({ksp_file}:{ksp_line}) does not match Kotlin version '{kt_ver}' ({kt_file}:{kt_line})."
            findings.append(
                {
                    "code": "KOTLIN_KSP_ABI_SKEW",
                    "file": ksp_file,
                    "line": ksp_line,
                    "severity": "error",
                    "message": msg,
                }
            )
            repairs.append(
                {
                    "code": "KOTLIN_KSP_ABI_SKEW",
                    "file": ksp_file,
                    "line": ksp_line,
                    "action": f"Update KSP version prefix to match Kotlin {kt_ver} (e.g. {kt_ver}-<ksp-release>).",
                    "snippet": f'ksp = "{kt_ver}-1.0.28"',
                }
            )
            if "KOTLIN_KSP_ABI_SKEW" not in cause_codes and bool(cause_codes):
                extra_causes.append(
                    {
                        "code": "KOTLIN_KSP_ABI_SKEW",
                        "severity": "error",
                        "title": "Kotlin / KSP compiler ABI or metadata version skew",
                        "summary": msg,
                        "evidence_lines": [f"{ksp_file}:{ksp_line}: ksp = {ksp_ver} vs {kt_file}:{kt_line}: kotlin = {kt_ver}"],
                    }
                )
                cause_codes.add("KOTLIN_KSP_ABI_SKEW")

    correlation = {
        "inspected": True,
        "files_checked": files_checked,
        "detected_versions": {
            "agp": detected_agp[0] if detected_agp else None,
            "ndk": detected_ndk[0] if detected_ndk else None,
            "kotlin": detected_kotlin[0] if detected_kotlin else None,
            "ksp": detected_ksp[0] if detected_ksp else None,
        },
        "findings": findings,
    }
    return correlation, extra_causes, repairs


def _default_repairs_for_causes(root_causes: list[dict[str, Any]], existing_repairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Provide deterministic minimal repair guidance for root causes without project-level pinpoint repairs."""
    covered_codes = {r["code"] for r in existing_repairs}
    repairs = list(existing_repairs)

    guidance_map: dict[str, tuple[str, str]] = {
        "ELF_16KB_ALIGNMENT_ERROR": (
            "Rebuild owned native libraries with NDK r28+ or -Wl,-z,max-page-size=16384; for third-party prebuilt .so libraries, trace the owning AAR with check_apk.py/pageguard.py and upgrade the vendor SDK.",
            'target_link_options(<target> PRIVATE "-Wl,-z,max-page-size=16384")',
        ),
        "CMK_16KB_FLAG_MISSING": (
            "Pass -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON in externalNativeBuild.cmake.arguments (NDK r27+) or set -Wl,-z,max-page-size=16384 in CMakeLists.txt.",
            'arguments("-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON")',
        ),
        "AGP_NDK_PAGE_SIZE_MISMATCH": (
            "Upgrade AGP to 8.5.1+ and NDK to r28+ (or NDK r27 with -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON).",
            'ndkVersion = "28.2.13676358"',
        ),
        "ANDROID_RUNTIME_SO_LOAD_FAILURE": (
            "Verify the .so is packaged for the device ABI, satisfies 16 KB PT_LOAD and ZIP alignment, and exports all required transitive symbols.",
            "python skills/android-jni-doctor/scripts/jni_doctor.py app.apk --abi arm64-v8a --log logcat.txt",
        ),
        "KOTLIN_KSP_ABI_SKEW": (
            "Align the KSP plugin version prefix exactly with the Kotlin Gradle plugin version in gradle/libs.versions.toml.",
            'ksp = "<kotlin-version>-<ksp-release>"',
        ),
        "AGP_JDK_INCOMPATIBLE": (
            "Run Gradle with JDK 17+ (matching your AGP version) and align Java sourceCompatibility/targetCompatibility with Kotlin jvmTarget.",
            "org.gradle.java.home=<path-to-jdk-17>",
        ),
        "VERSION_CATALOG_ALIAS_CONFLICT": (
            "Inspect gradle/libs.versions.toml for duplicate aliases, invalid TOML keys, or missing version.ref entries.",
            "# Ensure [versions], [libraries], and [plugins] aliases are valid and non-conflicting.",
        ),
        "GRADLE_DEPENDENCY_RESOLUTION": (
            "Check repository order (google()/mavenCentral()), verify coordinates/versions, or exclude conflicting transitive modules.",
            "./gradlew :app:dependencies --configuration debugRuntimeClasspath",
        ),
        "NDK_LINKER_UNDEFINED_SYMBOL": (
            "Link the missing library in target_link_libraries(...) and verify C/C++ symbol visibility (extern \"C\" for JNI / C headers).",
            "target_link_libraries(<target> PRIVATE log <missing-lib>)",
        ),
        "CMAKE_NINJA_COMPILE_ERROR": (
            "Fix the first reported CMakeLists.txt directive or C/C++ compiler error line before re-running the native build.",
            "# Inspect the first file:line error in evidence_lines.",
        ),
        "GRADLE_UNKNOWN_FAILURE": (
            "Inspect the top deduplicated error lines and re-run the single failing Gradle task with --stacktrace if more context is needed.",
            "./gradlew <failing-task> --stacktrace",
        ),
    }

    for cause in root_causes:
        code = cause["code"]
        if code in covered_codes:
            continue
        action, snippet = guidance_map.get(
            code,
            ("Inspect the top evidence lines for the failing task.", ""),
        )
        repairs.append(
            {
                "code": code,
                "file": None,
                "line": None,
                "action": action,
                "snippet": snippet,
            }
        )
        covered_codes.add(code)
    return repairs


def _normalize_for_fingerprint(line: str) -> str:
    """Normalize transient timestamps, temp paths, build/worker IDs, and addresses."""
    s = redact_host_paths(line)
    # Remove ISO / logcat / clock timestamps
    s = re.sub(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b", "<TS>", s)
    s = re.sub(r"\b\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+", "<LOGCAT_HDR> ", s)
    s = re.sub(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b", "<TIME>", s)
    # Remove durations
    s = re.sub(r"\b\d+(?:\.\d+)?\s*(?:ms|s|sec|secs|min|mins)\b", "<DUR>", s, flags=re.IGNORECASE)
    # Remove temp directory paths
    s = re.sub(r"(?i)(?:[A-Za-z]:[/\\]Temp|/tmp|/private/var/folders|/var/folders)[^\s\"':,;()\[\]{}<>|]*", "<TMP>", s)
    s = re.sub(r"(?i)<USER_HOME>[/\\]AppData[/\\]Local[/\\]Temp[/\\][^\s\"':,;()\[\]{}<>|]*", "<TMP>", s)
    # Normalize Gradle cache transform hashes & UUIDs
    s = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<UUID>", s, flags=re.IGNORECASE)
    s = re.sub(r"(transforms-\d+[/\\])[0-9a-f]{16,64}", r"\1<HASH>", s, flags=re.IGNORECASE)
    s = re.sub(r"\b(?:daemon|worker|build)[-#\s]*\d+\b", "<WORKER>", s, flags=re.IGNORECASE)
    # Normalize long hex memory addresses (>= 6 hex digits) while preserving page constants like 0x1000/0x4000
    s = re.sub(r"\b0x[0-9a-fA-F]{6,16}\b", "<ADDR>", s)
    # Normalize path separators
    s = s.replace("\\", "/")
    s = re.sub(r"\s+", " ", s).strip().lower()
    return s


def compute_error_fingerprint(
    root_causes: list[dict[str, Any]],
    failed_tasks: list[str],
) -> str | None:
    """Compute a stable SHA-256 error fingerprint across retries."""
    if not root_causes:
        return None
    codes = sorted({c["code"] for c in root_causes})
    tasks = sorted({t.strip() for t in failed_tasks if t.strip()})
    evidence_norm: list[str] = []
    for cause in root_causes:
        for line in cause.get("evidence_lines", [])[:3]:
            norm = _normalize_for_fingerprint(line)
            if norm and norm not in evidence_norm:
                evidence_norm.append(norm)
            if len(evidence_norm) >= 5:
                break
        if len(evidence_norm) >= 5:
            break
    payload = json.dumps(
        {"codes": codes, "tasks": tasks, "evidence": evidence_norm},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _load_history_fingerprints(history_path: Path) -> list[str]:
    raw = _read_regular_file(history_path, MAX_HISTORY_BYTES, "History file")
    try:
        text = raw.decode("utf-8-sig").strip()
    except UnicodeDecodeError as exc:
        raise UnableError("History file must be valid UTF-8.") from exc
    if not text:
        return []
    hashes: list[str] = []
    if text.startswith("[") or text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise UnableError(f"Invalid JSON in history file: {exc}") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("fingerprints"), list):
            items = parsed["fingerprints"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise UnableError("History JSON must be a list of SHA-256 strings or objects with error_fingerprint.")
        for item in items:
            if isinstance(item, str):
                candidate = item.strip()
            elif isinstance(item, dict) and isinstance(item.get("error_fingerprint"), str):
                candidate = item["error_fingerprint"].strip()
            else:
                raise UnableError("Unsupported entry in history JSON.")
            if not SHA256_RE.fullmatch(candidate):
                raise UnableError(f"Invalid SHA-256 fingerprint in history file: {candidate[:32]}")
            hashes.append(candidate.lower())
        return hashes

    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if not SHA256_RE.fullmatch(entry):
            raise UnableError(f"Invalid SHA-256 fingerprint line in history file: {entry[:32]}")
        hashes.append(entry.lower())
    return hashes


def _build_escalation_hint(primary_cause: str | None, repeat_count: int) -> str:
    cause_hints = {
        "ELF_16KB_ALIGNMENT_ERROR": (
            "Stop repeating the same local build edit: check whether the misaligned .so comes from a prebuilt "
            "third-party AAR (run check_apk.py --aar-manifest or pageguard.py) rather than local CMake source."
        ),
        "CMK_16KB_FLAG_MISSING": (
            "Stop retrying partial CMake flags: verify the active NDK version (r28+ recommended) and check for "
            "conflicting max-page-size=4096 overrides in sub-modules or toolchain files."
        ),
        "AGP_NDK_PAGE_SIZE_MISMATCH": (
            "Stop retrying build flags under an unsupported toolchain: upgrade AGP to 8.5.1+ and NDK to r28+, "
            "then clean .cxx/ and build/ caches before rebuilding."
        ),
        "KOTLIN_KSP_ABI_SKEW": (
            "Stop modifying Kotlin source code: align KSP and Kotlin plugin versions in gradle/libs.versions.toml "
            "and check transitive plugin version overrides in settings.gradle(.kts)."
        ),
        "AGP_JDK_INCOMPATIBLE": (
            "Stop editing source files: switch the Gradle JVM (JAVA_HOME / org.gradle.java.home) to JDK 17+ "
            "and align Java/Kotlin jvmTarget."
        ),
        "VERSION_CATALOG_ALIAS_CONFLICT": (
            "Stop rerunning Gradle unchanged: validate gradle/libs.versions.toml structure, unique aliases, and "
            "all version.ref keys before syncing."
        ),
        "GRADLE_DEPENDENCY_RESOLUTION": (
            "Stop retrying the build blindly: inspect repository order, offline mode, proxy settings, or "
            "dependencyInsight for the failing coordinate."
        ),
        "ANDROID_RUNTIME_SO_LOAD_FAILURE": (
            "Stop reinstalling the same APK: inspect the packaged lib/<abi>/*.so ELF alignment and dependencies "
            "with check_apk.py and jni_doctor.py before redeploying."
        ),
    }
    specific = cause_hints.get(
        primary_cause or "",
        "Stop repeating the same edit: change diagnostic strategy, inspect the first root error with --project, or escalate to a human reviewer.",
    )
    return f"LOOP DETECTED ({repeat_count}x identical error_fingerprint). {specific}"


def build_brief_lines(report: dict[str, Any], max_lines: int) -> list[str]:
    """Render a compact, deterministic <= max_lines Markdown brief."""
    status = report["status"]
    inp = report["input"]
    lines: list[str] = []

    if status == "clean":
        lines.append("# Gradle Lens Brief [CLEAN]")
        lines.append(f"- Source: `{inp['source']}` ({inp['raw_lines']} raw lines -> 0 failures)")
        if report["detected_sources"]:
            lines.append(f"- Log types: {', '.join(report['detected_sources'])}")
        lines.append("- Verdict: No Gradle, NDK/CMake, Kotlin/KSP, or Android native runtime failures detected.")
        if report["project_correlation"]["inspected"]:
            corr = report["project_correlation"]
            lines.append(f"- Project files checked: {len(corr['files_checked'])} ({len(corr['findings'])} advisory findings)")
            for finding in corr["findings"][:3]:
                lines.append(f"  - [{finding['code']}] `{finding['file']}:{finding['line']}`: {finding['message']}")
        lines.append("- Boundaries: static log/config analysis only; Gradle was not executed and no files were modified.")
        return lines[:max_lines]

    lines.append("# Gradle Lens Brief [FAILED]")
    ratio = inp["line_compression_ratio"]
    lines.append(
        f"- Primary cause: `{report['primary_cause']}` | Input: `{inp['source']}` "
        f"({inp['raw_lines']} lines -> brief, {ratio:.1f}x)"
    )
    if report["failed_tasks"]:
        lines.append(f"- Failed tasks: {', '.join(f'`{t}`' for t in report['failed_tasks'][:3])}")
    if report["error_fingerprint"]:
        loop_tag = f" | LOOP DETECTED ({report['loop_repeat_count']}x)" if report["loop_detected"] else ""
        lines.append(f"- Fingerprint: `{report['error_fingerprint'][:16]}...`{loop_tag}")
    if report["loop_detected"] and report["escalation_hint"]:
        lines.append(f"- Escalation: {report['escalation_hint']}")

    lines.append("## Root Causes")
    for cause in report["root_causes"][:3]:
        lines.append(f"- `{cause['code']}`: {cause['summary']}")
        for ev in cause["evidence_lines"][:2]:
            snippet = ev if len(ev) <= 160 else ev[:157] + "..."
            lines.append(f"  - `{snippet}`")

    corr = report["project_correlation"]
    if corr["inspected"] and corr["findings"]:
        lines.append("## Project Evidence")
        for finding in corr["findings"][:3]:
            lines.append(f"- `{finding['file']}:{finding['line']}` [{finding['code']}]: {finding['message']}")

    if report["repair_plan"]:
        lines.append("## Minimal Repair Plan")
        for step in report["repair_plan"][:3]:
            loc = f"`{step['file']}:{step['line']}` " if step.get("file") else ""
            lines.append(f"- {loc}{step['action']}")
            if step.get("snippet") and len(lines) < max_lines - 2:
                single_line = step["snippet"].replace("\n", " ; ")
                lines.append(f"  - Suggested: `{single_line}`")

    boundary_line = "- Boundaries: static log/config analysis only; Gradle not run; files unchanged; host paths redacted."
    if len(lines) >= max_lines:
        lines = lines[: max_lines - 1]
    lines.append(boundary_line)
    return lines


def analyze_log(
    raw_bytes: bytes,
    source_label: str,
    *,
    project_dir: Path | None = None,
    previous_fingerprint: str | None = None,
    history_path: Path | None = None,
    max_brief_lines: int = DEFAULT_MAX_BRIEF_LINES,
) -> tuple[int, dict[str, Any]]:
    """Run full deterministic analysis and return (exit_code, report_dict)."""
    if not (MIN_BRIEF_LINES <= max_brief_lines <= MAX_BRIEF_LINES):
        raise UnableError(f"--max-brief-lines must be between {MIN_BRIEF_LINES} and {MAX_BRIEF_LINES}.")

    prev_hashes: list[str] = []
    if previous_fingerprint is not None:
        if not SHA256_RE.fullmatch(previous_fingerprint.strip()):
            raise UnableError("--previous-fingerprint must be a 64-character hex SHA-256 digest.")
        prev_hashes.append(previous_fingerprint.strip().lower())
    if history_path is not None:
        prev_hashes.extend(_load_history_fingerprints(history_path))

    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raw_text = raw_bytes.decode("utf-8", errors="replace")

    raw_line_count = len(raw_text.splitlines())
    cleaned_lines, failed_tasks, detected_sources = clean_log_lines(raw_text)
    root_causes = classify_log(cleaned_lines, failed_tasks)

    if project_dir is not None:
        correlation, extra_causes, project_repairs = correlate_project(project_dir, root_causes)
        if extra_causes:
            # Replace generic fallback if project correlation identified concrete causes.
            root_causes = [c for c in root_causes if c["code"] != "GRADLE_UNKNOWN_FAILURE"]
            existing_codes = {c["code"] for c in root_causes}
            for extra in extra_causes:
                if extra["code"] not in existing_codes:
                    root_causes.append(extra)
                    existing_codes.add(extra["code"])
    else:
        correlation = {
            "inspected": False,
            "files_checked": [],
            "detected_versions": {"agp": None, "ndk": None, "kotlin": None, "ksp": None},
            "findings": [],
        }
        project_repairs = []

    repair_plan = _default_repairs_for_causes(root_causes, project_repairs) if root_causes else project_repairs
    status = "failed" if root_causes else "clean"
    exit_code = 1 if root_causes else 0
    primary_cause = root_causes[0]["code"] if root_causes else None
    fingerprint = compute_error_fingerprint(root_causes, failed_tasks) if root_causes else None

    repeat_matches = sum(1 for h in prev_hashes if fingerprint is not None and h == fingerprint)
    loop_detected = repeat_matches > 0
    loop_repeat_count = (1 + repeat_matches) if fingerprint is not None else 0
    escalation_hint = _build_escalation_hint(primary_cause, loop_repeat_count) if loop_detected else None

    safe_source = redact_host_paths(source_label)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": status,
        "input": {
            "source": safe_source,
            "raw_lines": raw_line_count,
            "raw_bytes": len(raw_bytes),
            "cleaned_lines": len(cleaned_lines),
            "brief_lines": 0,
            "line_compression_ratio": 1.0,
            "byte_compression_ratio": 1.0,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        },
        "detected_sources": detected_sources,
        "failed_tasks": failed_tasks,
        "primary_cause": primary_cause,
        "root_causes": root_causes,
        "error_fingerprint": fingerprint,
        "loop_detected": loop_detected,
        "loop_repeat_count": loop_repeat_count,
        "escalation_hint": escalation_hint,
        "project_correlation": correlation,
        "repair_plan": repair_plan,
        "brief_lines": [],
        "brief_markdown": "",
        "boundaries": {
            "static_log_analysis_only": True,
            "gradle_executed": False,
            "project_files_modified": False,
            "host_paths_redacted": True,
        },
    }

    # First pass to get brief length and compute exact compression ratios.
    draft_lines = build_brief_lines(report, max_brief_lines)
    brief_line_count = len(draft_lines)
    line_ratio = round(raw_line_count / max(brief_line_count, 1), 2) if raw_line_count > 0 else 1.0
    report["input"]["brief_lines"] = brief_line_count
    report["input"]["line_compression_ratio"] = line_ratio

    # Re-render with accurate ratio line, then compute byte compression ratio.
    final_lines = build_brief_lines(report, max_brief_lines)
    brief_md = "\n".join(final_lines) + "\n"
    brief_bytes = len(brief_md.encode("utf-8"))
    report["input"]["brief_lines"] = len(final_lines)
    report["input"]["line_compression_ratio"] = (
        round(raw_line_count / max(len(final_lines), 1), 2) if raw_line_count > 0 else 1.0
    )
    report["input"]["byte_compression_ratio"] = (
        round(len(raw_bytes) / max(brief_bytes, 1), 2) if len(raw_bytes) > 0 else 1.0
    )
    report["brief_lines"] = final_lines
    report["brief_markdown"] = brief_md

    return exit_code, report


def _validate_out_path(out_path: Path, project_dir: Path | None) -> Path:
    if ".." in out_path.parts:
        raise UnableError("--out path must not contain parent '..' segments.")
    abs_out = out_path.absolute()
    _reject_links_on_path(abs_out.parent)
    if not abs_out.parent.is_dir():
        raise UnableError(f"--out parent directory does not exist: {redact_host_paths(str(out_path.parent))}")
    if _is_link_or_reparse(abs_out) or abs_out.exists():
        raise UnableError(f"--out target already exists (create-only): {redact_host_paths(str(out_path))}")
    if project_dir is not None:
        abs_proj = project_dir.absolute()
        if _within(abs_out, abs_proj):
            raise UnableError("--out target must resolve outside --project directory.")
    return abs_out


def _unable_report(error_msg: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": "unable",
        "error": redact_host_paths(error_msg),
        "boundaries": {
            "static_log_analysis_only": True,
            "gradle_executed": False,
            "project_files_modified": False,
            "host_paths_redacted": True,
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="gradle_lens.py",
        description="Distill noisy Gradle/CMake/Ninja/Clang/Kotlin/KSP/logcat failures into a compact, deterministic repair brief.",
    )
    parser.add_argument(
        "log_input",
        help="Path to the build or logcat log file, or '-' to read UTF-8 text from stdin.",
    )
    parser.add_argument(
        "--project",
        type=Path,
        default=None,
        help="Optional read-only Android/Gradle project root for pinpoint file:line correlation.",
    )
    parser.add_argument(
        "--previous-fingerprint",
        default=None,
        help="Optional 64-hex SHA-256 fingerprint from the previous attempt to detect retry loops.",
    )
    parser.add_argument(
        "--history",
        type=Path,
        default=None,
        help="Optional read-only JSON or newline-delimited file of prior SHA-256 fingerprints.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format written to stdout (and --out if supplied). Default: json.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional create-only output file path (fails with exit 2 if target already exists).",
    )
    parser.add_argument(
        "--max-brief-lines",
        type=int,
        default=DEFAULT_MAX_BRIEF_LINES,
        help=f"Maximum lines in the distilled Markdown brief ({MIN_BRIEF_LINES}..{MAX_BRIEF_LINES}, default {DEFAULT_MAX_BRIEF_LINES}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    output_format = "json"
    try:
        args = parser.parse_args(argv)
        output_format = args.format

        validated_out = _validate_out_path(args.out, args.project) if args.out is not None else None

        if args.log_input == "-":
            raw_bytes = _read_stdin_bytes(MAX_LOG_BYTES)
            source_label = "<stdin>"
        else:
            log_path = Path(args.log_input)
            raw_bytes = _read_regular_file(log_path, MAX_LOG_BYTES, "Log input")
            source_label = log_path.name

        exit_code, report = analyze_log(
            raw_bytes,
            source_label,
            project_dir=args.project,
            previous_fingerprint=args.previous_fingerprint,
            history_path=args.history,
            max_brief_lines=args.max_brief_lines,
        )

        rendered = (
            report["brief_markdown"]
            if output_format == "markdown"
            else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        )

        if validated_out is not None:
            try:
                with validated_out.open("x", encoding="utf-8", newline="\n") as handle:
                    handle.write(rendered)
            except FileExistsError as exc:
                raise UnableError(f"--out target already exists (create-only): {redact_host_paths(str(args.out))}") from exc
            except OSError as exc:
                raise UnableError(f"Could not write --out target: {redact_host_paths(str(args.out))}") from exc

        sys.stdout.write(rendered)
        return exit_code
    except UnableError as exc:
        err_report = _unable_report(str(exc))
        if output_format == "markdown":
            sys.stdout.write(f"# Gradle Lens Brief [UNABLE]\n- Error: {err_report['error']}\n")
        else:
            sys.stdout.write(json.dumps(err_report, indent=2, ensure_ascii=False) + "\n")
        sys.stderr.write(f"gradle-lens unable: {err_report['error']}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
