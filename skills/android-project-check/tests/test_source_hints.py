import hashlib
import unittest

import test_cli as fixtures


class SourceHints(unittest.TestCase):
    setUp = fixtures.ProjectCheck.setUp
    aar = fixtures.ProjectCheck.aar
    command = fixtures.ProjectCheck.command
    report = fixtures.ProjectCheck.report
    snapshot = fixtures.ProjectCheck.snapshot
    symlink = fixtures.ProjectCheck.symlink

    def source(self, text, relative="app/src/main/cpp/pages.cpp"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_contextual_definitions_and_page_alignment_are_advisory_and_hashed(self):
        self.aar()
        text = "#define PAGE_SIZE 4096\nconstexpr auto page_size = 0x1000;\nauto page_base = address & ~4095;\nauto aligned_page = (address / 4096) * 4096;\n"
        source = self.source(text)
        before = self.snapshot()
        report = self.report(0, "pass", "--source-file", source.relative_to(self.root).as_posix())
        advisory = report["source_advisories"]
        self.assertEqual(advisory["status"], "hints")
        self.assertEqual(advisory["files"], [{"source": "app/src/main/cpp/pages.cpp",
                          "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}])
        self.assertEqual([hint["line"] for hint in advisory["hints"]], [1, 2, 3, 4])
        self.assertEqual([hint["rule"] for hint in advisory["hints"]],
                         ["page_size_definition", "page_size_definition", "page_alignment_literal", "page_alignment_literal"])
        self.assertEqual(self.snapshot(), before)

    def test_unrelated_4096_comments_strings_and_dynamic_page_size_have_no_hints(self):
        self.aar()
        self.source('char buffer[4096];\nint count = 4096;\nauto page_count = 4096;\n'
                    '// #define PAGE_SIZE 4096\n/*\n#define PAGE_SIZE 4096\n*/\n'
                    'const char* s = "PAGE_SIZE = 4096";\n'
                    'auto page_size = sysconf(_SC_PAGESIZE);\n'
                    'auto page_base = address & ~(page_size - 1);\n'
                    'auto buffer = bytes / 4096;\n#define PAGE_SIZE 40960\n')
        report = self.report(0, "pass", "--source-file", "app/src/main/cpp/pages.cpp")
        self.assertEqual(report["source_advisories"]["status"], "no_hints")
        self.assertEqual(report["source_advisories"]["hints"], [])
        self.assertNotIn("source_advisories", self.report())

    def test_page_context_shifts_have_bounded_literal_and_statement_context(self):
        self.aar()
        self.source("auto page_number = address >> 12;\n"
                    "auto page_base = number << 0xcUL;\n"
                    "auto aligned_address = address >> 12U << 12;\n"
                    "auto protocol_field = word >> 12;\n"
                    "auto protocol_value = field << 12;\n"
                    "auto page_count = 0; auto field = word >> 12;\n"
                    "auto page_index = address >> 120;\n"
                    "auto page_base_dynamic = number << page_shift;\n"
                    '// auto page_number = address >> 12;\n'
                    'const char* text = "auto page_base = number << 12;";\n')
        advisory = self.report(0, "pass", "--source-file", "app/src/main/cpp/pages.cpp")["source_advisories"]
        self.assertEqual([(hint["line"], hint["rule"]) for hint in advisory["hints"]],
                         [(1, "page_shift_literal"), (2, "page_shift_literal"), (3, "page_shift_literal")])

    def test_memory_api_hints_select_page_aligned_arguments_across_lines_and_casts(self):
        self.aar()
        self.source("mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096);\n"
                    "mmap64(nullptr, length, PROT_READ, MAP_PRIVATE, fd, (off64_t)(0x1000));\n"
                    "mmap(\n"
                    "    nullptr, length, PROT_READ, MAP_PRIVATE, get_fd(1, 2),\n"
                    "    static_cast<off_t>(count * 4096));\n"
                    "mmap((void*)(address & ~4095), length, PROT_READ, MAP_FIXED | MAP_PRIVATE, fd, 0);\n"
                    "mprotect((void*)(address & ~0xfffUL), length, PROT_READ);\n"
                    "munmap((void*)((address >> 12) << 12), length);\n"
                    "madvise((void*)(address + 4096), length, MADV_DONTNEED);\n"
                    "msync((void*)(address & ~4095), length, MS_SYNC);\n")
        before = self.snapshot()
        advisory = self.report(0, "pass", "--source-file", "app/src/main/cpp/pages.cpp")["source_advisories"]
        self.assertEqual([(hint["line"], hint["rule"]) for hint in advisory["hints"]],
                         [(line, "page_api_alignment_literal") for line in (1, 2, 3, 6, 7, 8, 9, 10)])
        self.assertEqual(before, self.snapshot())

    def test_memory_api_lengths_nonfixed_addresses_and_unrelated_literals_have_no_hints(self):
        self.aar()
        self.source("char buffer[4096]; auto protocol = word >> 12;\n"
                    "mmap((void*)4096, 4096, PROT_READ, MAP_PRIVATE, fd, 0);\n"
                    "mmap64(nullptr, 0x1000, PROT_READ, MAP_PRIVATE, fd, sysconf(_SC_PAGESIZE));\n"
                    "mprotect(address, 4096, PROT_READ);\n"
                    "munmap(address, 4096); madvise(address, 4096, MADV_DONTNEED);\n"
                    "msync(address, 4096, MS_SYNC);\n"
                    "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 40960);\n"
                    "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, offset4096);\n"
                    "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 0x10000);\n"
                    "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, offset & ~(sysconf(_SC_PAGESIZE) - 1));\n"
                    '// mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096);\n'
                    '/* mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096); */\n'
                    'const char* text = "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096)";\n')
        advisory = self.report(0, "pass", "--source-file", "app/src/main/cpp/pages.cpp")["source_advisories"]
        self.assertEqual(advisory["status"], "no_hints")
        self.assertEqual(advisory["hints"], [])

    def test_api_hint_call_lines_handle_lf_crlf_and_cr_newlines(self):
        source = self.source("")
        call = "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096);"
        text = "int count = 1;\n" + call + "\n\n" + call + "\n"
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                source.write_bytes(text.replace("\n", newline).encode("utf-8"))
                advisory = self.report(3, "no_matches", "--source-file", "app/src/main/cpp/pages.cpp")["source_advisories"]
                self.assertEqual([hint["line"] for hint in advisory["hints"]], [2, 4])

    def test_new_hints_preserve_all_exit_codes_and_summary_contract(self):
        self.source("auto page_number = address >> 12;\n"
                    "mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 4096);\n")
        args = ("--source-file", "app/src/main/cpp/pages.cpp")
        for code, status, alignment in ((3, "no_matches", None), (0, "pass", 16384), (1, "fail", 4096)):
            with self.subTest(status=status):
                if alignment is not None:
                    self.aar(entries={fixtures.ARM: fixtures.elf(alignment)})
                baseline = self.report(code, status)
                output = self.folder / status
                report = self.report(code, status, *args, "--output-dir", output)
                advisory = report.pop("source_advisories")
                self.assertEqual(report, baseline)
                self.assertEqual(advisory["status"], "hints")
                self.assertEqual([hint["rule"] for hint in advisory["hints"]],
                                 ["page_shift_literal", "page_api_alignment_literal"])
                markdown = (output / "report.md").read_text(encoding="utf-8")
                self.assertIn("page_shift_literal", markdown)
                self.assertIn("page_api_alignment_literal", markdown)
                self.assertIn("not proof", markdown)
        invalid = self.report(2, "invalid", *args, "--source-file", "missing.cpp")
        self.assertEqual(invalid["artifacts"][0]["status"], "fail")
        self.assertEqual(invalid["source_advisories"]["status"], "invalid")

    def test_hints_preserve_no_matches_and_fail_and_invalid_precedence(self):
        self.source("#define PAGE_SIZE 4096\n")
        args = ("--source-file", "app/src/main/cpp/pages.cpp")
        self.assertEqual(self.report(3, "no_matches", *args)["source_advisories"]["status"], "hints")
        self.aar(entries={fixtures.ARM: fixtures.elf(4096)})
        self.report(1, "fail", *args)
        report = self.report(2, "invalid", *args, "--source-file", "missing.cpp")
        self.assertEqual(report["artifacts"][0]["status"], "fail")
        self.assertEqual(report["source_advisories"]["status"], "invalid")
        self.assertEqual(report["source_advisories"]["hints"][0]["line"], 1)

    def test_source_paths_count_size_encoding_and_links_are_bounded(self):
        source = self.source("#define PAGE_SIZE 4096\n")
        self.aar()
        for value in ("../escape.cpp", str(source.resolve()), "app/../pages.cpp", "app\\pages.cpp", "C:pages.cpp", ".", "missing.cpp"):
            with self.subTest(value=value):
                self.report(2, "invalid", "--source-file", value)
        source.write_bytes(b"x" * (1024 * 1024 + 1))
        self.report(2, "invalid", "--source-file", source.relative_to(self.root).as_posix())
        source.write_bytes(b"\xff")
        self.report(2, "invalid", "--source-file", source.relative_to(self.root).as_posix())
        result = self.report(2, "invalid", *[part for i in range(101) for part in ("--source-file", f"{i}.cpp")])
        self.assertEqual(result["source_advisories"]["files"], [])
        link = self.root / "link.cpp"
        self.symlink(link, source)
        self.report(2, "invalid", "--source-file", "link.cpp")

    def test_source_summary_keeps_review_limit_and_hash(self):
        self.source("#define PAGE_SIZE 4096\n")
        self.aar(entries={})
        output = self.folder / "evidence"
        report = self.report(0, "pass", "--source-file", "app/src/main/cpp/pages.cpp", "--output-dir", output)
        markdown = (output / "report.md").read_text(encoding="utf-8")
        self.assertIn("advisory", markdown)
        self.assertIn("not proof", markdown)
        self.assertIn(report["source_advisories"]["files"][0]["sha256"], markdown)
        self.assertIn("No 64-bit ELF alignment", markdown)


    def test_source_output_limit_and_parent_link_are_invalid(self):
        source = self.source("#define PAGE_SIZE 4096\n" * 2001)
        report = self.report(2, "invalid", "--source-file", "app/src/main/cpp/pages.cpp")
        self.assertEqual(len(report["source_advisories"]["hints"]), 2000)
        self.assertIn("2000-result limit", report["source_advisories"]["errors"][0]["error"])
        self.symlink(self.root / "cpp-alias", source.parent, directory=True)
        report = self.report(2, "invalid", "--source-file", "cpp-alias/pages.cpp")
        self.assertEqual(report["source_advisories"]["files"], [])

    def test_sorted_source_paths_and_duplicate_requests_are_deterministic(self):
        self.source("#define PAGE_SIZE 4096\n", "z.cpp")
        self.source("char buffer[4096];\n", "a.cpp")
        args = ("--source-file", "z.cpp", "--source-file", "a.cpp", "--source-file", "z.cpp")
        report = self.report(3, "no_matches", *args)
        self.assertEqual([item["source"] for item in report["source_advisories"]["files"]], ["a.cpp", "z.cpp"])
        self.assertEqual(len(report["source_advisories"]["hints"]), 1)
        self.assertEqual(self.command(*args).stdout, self.command(*args).stdout)
