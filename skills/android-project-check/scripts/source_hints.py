"""Bounded, advisory C/C++ page-size source hints; never a semantic proof."""

import hashlib
import re
import stat
from pathlib import PurePosixPath


MAX_FILES = 100
MAX_BYTES = 1024 * 1024
MAX_HINTS = 2000
SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
# Blank literals/comments but preserve line positions. This is deliberately not a C++ parser.
IGNORED = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
SIZE = r"(?:4096|0x1000)(?:[uUlL]*)(?![\w.])"
DEFINITION = re.compile(r"(?:#\s*define\s+(?:PAGE_SIZE|PAGESIZE)\s+\(?\s*" + SIZE
                        + r"|\b(?:const|constexpr)\b[^;=\n]*\b(?:PAGE_SIZE|PAGESIZE)\s*=\s*\(?\s*" + SIZE + r")", re.I)
CONTEXT = re.compile(r"\b\w*(?:page|align)\w*\b", re.I)
ALIGNMENT = re.compile(r"(?:[/%]\s*" + SIZE + r"|&\s*~\s*\(?\s*(?:4095|0xfff)(?:[uUlL]*)(?![\w.]))", re.I)
SHIFT = re.compile(r"(?:>>|<<)\s*(?:12|0xc)(?:[uUlL]*)(?![\w.])", re.I)
API_CALL = re.compile(r"\b(mmap(?:64)?|mprotect|munmap|madvise|msync)\s*\(")
API_LITERAL = re.compile(r"(?<![\w.])" + SIZE + "|" + ALIGNMENT.pattern + "|" + SHIFT.pattern, re.I)
FIXED_MAP = re.compile(r"\bMAP_FIXED(?:_NOREPLACE)?\b")
API_ARITY = {"mprotect": 3, "munmap": 2, "madvise": 3, "msync": 3}


def api_hints(code):
    consumed, previous, number = 0, 0, 1
    for call in API_CALL.finditer(code):
        if call.start() < consumed:
            continue
        number += code.count("\n", previous, call.start())
        previous = call.start()
        start, depth, arguments = call.end(), 1, []
        end = len(code) - 1
        # shortcut: balance parentheses only; complex C++ expressions need semantic analysis.
        for end in range(start, len(code)):
            char = code[end]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    arguments.append(code[start:end])
                    break
            elif char == "," and depth == 1:
                arguments.append(code[start:end])
                start = end + 1
            elif char == ";":
                break
        consumed = end + 1
        if depth:
            continue
        api = call.group(1)
        selected = []
        if api in {"mmap", "mmap64"} and len(arguments) == 6:
            selected.append(arguments[5])
            if FIXED_MAP.search(arguments[3]):
                selected.append(arguments[0])
        elif len(arguments) == API_ARITY.get(api):
            selected.append(arguments[0])
        if any(API_LITERAL.search(argument) for argument in selected):
            yield number, "page_api_alignment_literal"


def find_hints(code):
    for number, line in enumerate(code.splitlines(), 1):
        for statement in line.split(";"):
            rule = "page_size_definition" if DEFINITION.search(statement) else None
            if rule is None and CONTEXT.search(statement):
                if ALIGNMENT.search(statement):
                    rule = "page_alignment_literal"
                elif SHIFT.search(statement):
                    rule = "page_shift_literal"
            if rule:
                yield number, rule
    yield from api_hints(code)


def scan_sources(root, paths):
    report = {"status": "no_hints", "files": [], "hints": [], "errors": []}
    if len(paths) > MAX_FILES:
        report.update(status="invalid", errors=[{"source": ".", "error": "At most 100 source files are allowed."}])
        return report
    for relative in sorted(set(paths)):
        try:
            name = PurePosixPath(relative)
            if (not relative or "\\" in relative or ":" in relative or name.is_absolute()
                    or any(part in {"", ".", ".."} for part in relative.split("/"))
                    or name.suffix.lower() not in SUFFIXES):
                raise ValueError("Expected a project-relative C/C++ file without parent segments.")
            path = root
            for part in name.parts:
                path = path / part
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ValueError("Source symlinks and reparse points are not followed.")
            if root not in path.resolve().parents or not stat.S_ISREG(info.st_mode):
                raise ValueError("Source must be a regular file within the project.")
            with path.open("rb") as stream:
                payload = stream.read(MAX_BYTES + 1)
            if len(payload) > MAX_BYTES:
                raise ValueError("Source file exceeds 1 MiB.")
            report["files"].append({"source": relative, "sha256": hashlib.sha256(payload).hexdigest()})
            text = payload.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            code = IGNORED.sub(lambda match: re.sub(r"[^\n]", " ", match.group()), text)
            for number, rule in find_hints(code):
                if len(report["hints"]) >= MAX_HINTS:
                    raise ValueError("Source hints exceed the 2000-result limit; select fewer files.")
                report["hints"].append({"source": relative, "line": number, "rule": rule})
        except (OSError, ValueError, RuntimeError) as error:
            report["errors"].append({"source": relative, "error": str(error)})
    report["hints"].sort(key=lambda hint: (hint["source"], hint["line"]))
    report["status"] = "invalid" if report["errors"] else "hints" if report["hints"] else "no_hints"
    return report
