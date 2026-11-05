# Image scan with threads (74aa703a)

Release Win32 artifact: `build/Release/Win32/image_scan_threads.dll`.

| ID | Original | Worker |
|---|---|---|
| `0x05A52008` v1 | `0x10002F38` | `RunImageScan`, shared with [image_scan](../image_scan/README.md) |
| `0x0122C7DA` v1 | `0x10003367` | `RunThreadReport`: thread id, memory flags and start address per thread of a PID |

The project compiles `../image_scan/internal/**/*.cpp` because the original's code is the same as `33211402`, only the keys,
ids and the encrypted blob differ. Each module has its own generated `internal/module_data.inl`.

## Thread report

`../image_scan/internal/proc/thread_report.hpp` has the layout. Up to 253 records, output size `( 16 * records + 55 ) & ~7`.

- The start address is sign extended from 32 bits, also for a 64-bit target.
- `m_eMemoryFlags` is the low half of the allocation base, or-ed with the protection, `0x1000` for a mapped name and `0x2000`
  for a known module. The thread walk never fills the module table, so `0x2000` stays off.
- For a 64-bit target on a system without `NtWow64QueryVirtualMemory64`, like Windows 11, the region stays zero and `0x1000`
  comes from an uninitialized stack buffer in both the original and this rebuild. It matched on every run so far, but that
  buffer has no defined value.

## Verification

The test needs both fixtures. Without the x64 one it stops with `FileNotFoundError` before writing any result.

```
MSBuild modules/image_scan_threads/tests/thread_fixture.vcxproj -p:Configuration=Release -p:Platform=Win32
MSBuild modules/image_scan_threads/tests/thread_fixture.vcxproj -p:Configuration=Release -p:Platform=x64
python tools/test_image_scan_threads.py
python tests/parity/run_all.py --only image_scan_threads
build/tests/dispatch_parity.exe <original dll> build/Release/Win32/image_scan_threads.dll <input packet>
```
