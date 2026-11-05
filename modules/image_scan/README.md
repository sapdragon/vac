# Image scan (33211402)

Worker `0x0CDA6778`, version 1. Original worker at `0x10002F38`. Release Win32 artifact: `build/Release/Win32/image_scan.dll`.

Reports on one PE image, 0xFB8 bytes. The input picks the source:

- PID and flags both zero: open a file by volume serial and file id, then scan it.
- Otherwise: walk the target's loader list, find the image file behind the given address (or behind the process when the
  address is zero), scan the file into `m_Primary` and the image in memory into `m_Secondary`.

For each image: header fields, MD5 of the sections with relocations normalized, the icon, the debug directory, a pattern
scan over the raw bytes, and WinTrust or catalog verification with the signer and issuer.

## Second worker

`0x09D3248C` at `0x10003367` is the thread report, `RunThreadReport` in `internal/proc/thread_report.cpp`. [image_scan_threads](../image_scan_threads/README.md)
registers the same code as `0x0122C7DA`: both originals have the same `.text` apart from build timestamps.

## Layout

| Path | Contents |
|---|---|
| `entry.cpp` | Worker registration and the per-build data |
| `internal/types.hpp` | Input, report and context layouts |
| `internal/scanner.hpp` | Every function shared between the files below |
| `internal/flow/worker.cpp` | `RunImageScan` and the scan of one image |
| `internal/io/` | Windowed reader, memory access that works across bitness |
| `internal/path/path.cpp` | Heap and string helpers that differ from the SDK, path resolving |
| `internal/pe/` | Header parsing, section hashing, resources, debug directory, pattern scan, report output |
| `internal/proc/` | PEB walk for both bitnesses, toolhelp snapshot, region walk |
| `internal/verify/signature.cpp` | WinTrust and catalog verification. Certificates come from `vac::verify` |

`image_scan_threads` compiles `internal/**/*.cpp` as well, so files in `internal/` include each other by relative path and
must not depend on anything outside `sdk/src`. The per-build `internal/module_data.inl` is only included from `entry.cpp`.

`internal/pe/stream_scan_tables.hpp` holds data from the original. `tools/gen_image_scan_stream_tables.py` still writes the
old identifiers and an old path, so rename after regenerating.

## Quirks that stay

See the `@note` comments. The ones most likely to get "fixed" by mistake:

- A failed header parse in memory is overwritten with status 0 when the region has a base address.
- The loader walk of a same-bitness target reports every module with size `0x1000`.
- The worker walks the process with flags from a constant, the input flags only pick file or process mode.
- The path open really is `GENERIC_READ`. The opens by id and for the file index use `FILE_GENERIC_READ`.
- The issuer certificate context leaks, and the `.extra` section is left out of the normal hash by using the raw count.

## Verification

```
python tests/parity/run_all.py --only image_scan
python tools/test_image_scan_edges.py
build/tests/dispatch_parity.exe <original dll> build/Release/Win32/image_scan.dll <input packet>
```

Scanning `0x7FFE0000` differs in the secondary stream MD5 between any two runs, also original against original, because that
page holds live clocks.
