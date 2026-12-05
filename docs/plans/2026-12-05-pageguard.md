# PageGuard attribution and review preview plan

Approved scope: additive static APK/AAB attribution and review artifacts, with no input writes, device work, issue creation, or remote publication.

## Decisions and assumptions

Reuse the APK ELF/ZIP routines and the strict CMake `read_source` / `propose` prototype. A separate `pageguard.py` CLI avoids changing existing check_apk JSON, exit codes, Action behavior, or the legacy manifest parser. A candidate AAR is a supplied search set, not a proof of the dependency graph. Exact native bytes are necessary; basename alone never attributes a library. A resolved manifest supports a declared Maven coordinate; a UTS record additionally requires an AAR physically bundled under that module's `utssdk/app-android/libs` and a readable package.json. Both are reported as supplied evidence, not authenticated provenance.

Optional source-map records declare an entry, CMake file, target, CMake SHA, and built library path under an explicit project root. The actual built bytes must equal the packaged bytes, CMake SHA must match, the existing strict SHARED target parser must accept the file, and referenced source files must exist. The report labels this `declared_local_build`, not compiler-authenticated provenance. Merely finding a CMake file never proves source ownership. An AAR match plus a source claim is a conflict and stays ambiguous.

## Implementation and verification

1. Add isolated CLI regression cases first: exact AAR SHA, same name/different bytes, multiple byte matches, no manifest, Maven and UTS evidence, AAB boundary, unsafe ZIP/path and size limits, source hash mismatch, source mapping and no-overwrite. Verify the new tests fail before implementation.
2. Add `skills/apk-page-size-check/scripts/pageguard.py`, keeping JSON schema version 1 and scanner exit codes 0/1/2/3. Generate only report.json, report.md, and supported CMake patch previews in a new external directory. Verify new tests and every existing skill unit suite.
3. Extend aar2uts upgrade JSON additively with per-library byte hashes and `pageguard` advisory details derived from the existing scan. Keep the six existing artifacts and all existing flags/exit behavior. Verify dedicated regression tests plus the complete aar2uts suite.
4. Rebuild the existing arm64 JNI fixture with installed NDK 28.2 and CMake 3.22.1 in retained evidence copies. Apply the preview only to a copy, verify LOAD alignment changes, package the fresh bytes into APK/AAB/AAR, then rerun PageGuard. Preserve source hashes and logs. This proves build/ELF behavior only; final bundletool-generated APK, ZIP delivery and real-device runtime remain separate checks.

## Boundaries

NDK r28+ defaults to 16KB ELF alignment. For r27 and lower, Android's documented max-page-size and common-page-size flags apply when rebuilding source. Flags never repair an existing prebuilt .so. AAB analysis is ELF-only and requires generated final APK inspection. PT_LOAD alignment alone is not RELRO or runtime proof. Unsupported CMake layouts receive manual review advice without an invented patch.
