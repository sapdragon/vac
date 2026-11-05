# Process and file identity (a8848995)

Rebuild of the x86 module `a8848995`, registered in `vac.sln`. Release Win32 artifact: `build/Release/Win32/process_file_identity.dll`.

| Module ID | Version | Worker | Minimum capacity | Report |
|---|---|---|---|---|
| `0x0B2D8276` | 1 | `RunProcessDetails` | `0xD88` | Image, PE digests and sections, signature, token, version strings and process parameters of one PID |
| `0x013B4330` | 1 | `RunFileIdentity` | `0x138` | Open and PE status, size, volume and file IDs of a UTF-8 path and its ancestors |
| `0x0CA11165` | 1 | `RunDirectoryInventory` | `0x1000` | Up to 200 records of a directory and its subdirectories, by path, by volume and file ID, or the user profile |

A smaller capacity returns 4. Otherwise every worker clears and declares 4096 bytes, even when it accepted less, so callers must allocate the full size. The directory report starts with magic `0xEDF00ABC` and version 2. The other two have no magic.

Wire layouts are in `internal/types.hpp`. Original analysis: [ANALYSIS.md](../../analysis/a8848995/ANALYSIS.md). Where it disagrees with the decompile, the decompile wins.

## Things that look wrong and are not

These all come from the original, see the notes in the code.

- No worker calls `BootstrapTeardown`. This binary never tears down.
- `RunFileIdentity` writes into its input and cuts the UTF-8 path, but keeps querying the wide copy, so all ancestor IDs are those of the full path. The 17th ancestor lands on the start of the path copy in the report.
- `PeFile_t` is a sliding window over the file. A seek inside the window does not read again, so relocated bytes stay patched for the next digest. The digests depend on it.
- The layout digest reuses the relocation delta of the digest before it.
- The module path from the mapped file name skips a 32-bit `UNICODE_STRING` header, also for 64-bit targets.

Some of these are memory bugs of the original that are kept on purpose: a version string over 200 chars and a device path over the 260 char buffer run over the stack, a PE with a zero section alignment and an overlay divides by zero, a PE without sections and with an overlay reads in front of its heap block, and a failed seek closes the file so the next read faults. Do not run this build on files you would not run the original on.

## Verification

```text
python tools/ida/fill_orig.py --check modules/process_file_identity
python tests/parity/run_all.py --only process_file_identity
python tools/test_process_file_identity.py
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/process_file_identity.dll <inputVacPacket_ScanId_4.bin>
```

`tools/test_process_file_identity.py` reads its bootstrap seed from `build/a8848995_input/decrypted_payload.bin`. `build/` is not tracked, so the file has to be regenerated on a fresh checkout: decrypt `inputVacPacket_ScanId_4.bin` with the key of its node and check the CRC, as `run_live` does in `tests/parity/run_all.py`. Without it the script exits 1 with `FileNotFoundError` before running a case.

The suite compares all 4096 bytes, the return value and the size for 28 cases, on one machine. That establishes equivalence for those inputs, not for every input or runtime environment.

Two functions of the original are only reachable through a vtable, so the IDA export has no entry for them and they carry no `@orig` tag: `EnterIconDirectory` and `HashIconData`.
