# Process memory map (8d88e017)

Module ID `0x06E048F4`, version 1. The same code ships in `78a6ef0f` with ID `0x0DB55D3C`.
Release Win32 artifact: `build/Release/Win32/process_memory_map.dll`.

Opens the process at input `+0x60`, captures its LDR list, then walks its allocations and writes a report of up to 4096 bytes.
Scanning starts at input `+0x64`. Input `+0x68` caps the image hashes at 32 and a negative value turns them off. Input `+0x6C`
is the trim ratio, zero or less means 6 and 100 or more turns the string blob off. Input `+0x70` is the lowest allocation base
that gets hashed.

## Pipeline

| Step | File | Original |
|---|---|---|
| Open the process, capture the LDR list | `internal/process_context.cpp` | `0x1000924C`, `0x10008B2F` |
| Walk one allocation | `internal/process_context.cpp` | `0x1000674C` |
| Classify and fold regions | `internal/scan.cpp` | `0x10006F44` |
| Image hash table | `internal/image_hash.cpp`, `internal/pe_reader.cpp` | `0x10006A89`, `0x10006D59`, `0x100087DF` |
| Module record table | `internal/module_records.cpp` | `0x10006CBC`, `0x10006E2A` |
| String blob | `internal/string_blob.cpp` | `0x10009CE0` |
| LZ4 block and trimming | `internal/lz4_block.cpp`, `internal/scan.cpp` | `0x10006987`, tail of `0x10006F44` |

The report's status is at `+0x10`: 85 when the scan finished, 78 when bootstrap failed, and 60, 61, 63, 66, 67, 68 or 69 from the
capture. `5` at `+0x20` is the report type, other scanners use the same value.

## The hash path

`CPeReader` is Valve's streaming reader, an 8 KB window over a file or the target's memory. `pe::HashNormalizedPeImage` works on a whole
file in memory and handles relocations differently, so it is not used here. What matters:

- The file is hashed first. A file that fails the normalized hash gets a raw MD5, source 0. Only when that fails too does the image in
  memory get hashed, source 4. A normalized file is source 8.
- File images get the `.extra` overlay section, memory images do not. It is not executable and not hashed. It only matters when the
  relocation directory points into the overlay.
- A relocation type other than 0 or 3 fails the hash. A value that crosses a 4 KB chunk end is patched whole, since the overflow stays in
  the window and reaches the next chunk's hash.

## Valve's oddities that stay

- Trim ratio 100 and up on a report that doesn't fit raises a divide by zero, in the original and here. `analysis/8d88e017/ANALYSIS.md` has
  the reference run.
- Bad relocation block sizes aren't checked and can hang or fault the worker. A raw hash loops forever on a read that keeps failing.
- 32-bit LDR entries record one page instead of SizeOfImage. 32-bit addresses are sign extended.
- Folding a region into a wide record clears the high dword of its base.

## Known differences

- Overlay plus zero `SectionAlignment`: the original divides by zero, `pe::AppendOverlaySection` returns false and the raw hash runs.
- A plain report above about 11141 bytes uses a size-limited LZ4 path in the original, `lz4::Compress` has none. The bytes are the same
  unless the compressed block comes within a few bytes of 11200. That needs a report that barely compresses, and was not reproduced.

## Verification

```text
python tools/ida/fill_orig.py --check modules/process_memory_map
python tests/parity/run_all.py --only process_memory_map
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/process_memory_map.dll <input packet>
build/tests/process_memory_map_regression.exe
python modules/process_memory_map/tests/compare_crafted.py
py -3 analysis/8d88e017/compare_live.py --matrix
py -3 analysis/8d88e017/compare_live.py --pressure --matrix --skip-case no_strings
```

`compare_crafted.py` maps crafted PE files into a target and compares both workers on them: relocations across chunk ends, unknown
relocation types, a relocation table in the overlay, PE64, odd section names, Valve's DOS stub, bad headers, and images only readable from
memory. These runs establish equivalence for the tested cases, not for every process a system can have.
