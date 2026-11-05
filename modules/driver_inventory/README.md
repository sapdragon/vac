# Driver inventory (2023d8c3)

Two workers, both version 1. Release Win32 artifact: `build/Release/Win32/driver_inventory.dll`.

| Worker | Id | Magic | `+0x1C` | Entries |
|---|---|---|---|---|
| Driver inventory | `0x06ACD913` | `0x2F634026` | 1 | 169 at `+0x28`, 12 bytes each |
| Service image digests | `0x06C2B5BB` | `0x538E7074` | 0 | 203 at `+0x24`, 20 bytes each |

Both need 4096 bytes of output and return 4 otherwise. A failed bootstrap reports status 78 and returns 1, a finished
collection returns 0. Teardown always runs. Layouts are in `internal/types.hpp`.

## Files

| File | Original functions |
|---|---|
| `entry.cpp` | the two workers |
| `internal/driver_inventory.cpp` | `collect_driver_service_inventory` and its two small helpers |
| `internal/service_digests.cpp` | `collect_service_image_digests`, `path_expand_service_image`, `path_find_system32_ci`, the file id lookup |
| `internal/string_table.cpp` | the string tables and `pack_driver_string_tables` |
| `internal/pe_file.cpp` | Valve's PE reader, file mode only |

## Driver inventory

Lists active driver services (type mask `0x0B`, state active) from one 64 KB `EnumServicesStatusW` call. `ERROR_MORE_DATA`
is accepted and never continued. Up to 169 services become rows, then every `\Driver` object either flags the row with the
same name hash or adds a row while there is room.

The path stored for a service is the folder of its image path. An empty image path becomes `[group]\display name`. When
the first five bytes of the service name hash to `0xDC8AF399` (`mpksl`, Defender's driver with a random suffix) one more
folder is stripped. Names and paths are packed into the end of the report by `PackDriverStringTables`, which selects whole
strings starting from the least used path, then emits them in row order.

The service name hash seeds with `0x45D71892` and gives the seed for empty input, so this module uses
`util::hashing::PathHashBytes`. `ServiceNameHash` returns zero there and would be wrong.

## Service image digests

Same enumeration, limit 203. The image path goes through `\??\`, `\SystemRoot`, `\SystemDirectory` and `\windows` expansion,
then `system32` becomes `sysnative` and anything without a drive letter gets the Windows directory in front. The file is
opened through its volume serial and file id, and its normalized MD5 goes into the entry: DOS header, raw COFF header,
optional header without the image base, name, address and raw size of each section on disk, then one section.

Entry statuses:

| Status | Meaning |
|---|---|
| 0 | hashed, the digest overlays status and error. All zeros in the digest means hashing failed after a good parse |
| 10 | handle not valid after the open, not reachable in practice |
| 12 | seek failed |
| 13 | read failed. A file with a good MZ under 208 bytes always ends here, the reader takes the DOS stub up front |
| 20 | bad MZ or PE signature, machine, or more than 64 sections |
| 21 | bad optional header size or magic |
| 78 | `OpenFileById` missing |
| 91 / 92 / 93 | no volumes / open by id failed / no volume with that serial |

## Kept oddities

Each of these is in the original and stays. Parts of the code look fixable until you know they are on purpose.

- The `\Driver` directory handle is never closed.
- Rows live in a block of 32 bytes per service but use 16. New objects overflow it when there are more of them than services.
- A service whose file cannot be opened leaves its name hash in the slot, so the last failure stays visible past the entries.
- A failed hash leaves status 0 and the last error of the open.
- Relocations patch the read window in place, and a value that crosses a chunk is already patched when the next chunk is read.
- Zero `SectionAlignment` with an overlay is a divide fault.
- A path of 256 chars or more has no terminator in its buffer and runs into the reader in the same frame.

## SDK use

Taken from the SDK: `pe::SplitAroundDirectory`, `pe::FindSectionByRva`, `pe::SelectHashSection`, `file::OpenByVolumeAndId`,
`file::GetFileSizeOrZero`, `hashing::PathHashBytes`, `encoding::WideToUtf8Bounded`, `wstr::BaseName`, `wstr::Length`,
`StrLenA`, `util::HeapAlloc`, `Md5_t`.

Kept local because the behaviour differs: `pe::HashNormalizedPeImage` and `file::ReadWholeFile` return a bool from a whole
file in memory, while the entry reports status 13, 20, 21 or 12 from a sliding window. `pe::ApplyRelocationsForHash` skips
what the original fails on. `pe::AppendOverlaySection` returns false where the original faults. `wstr::Cat` counts its limit
differently from `AppendPath`. `wstr::PrefixEqualI` folds ASCII only, the original calls `CompareStringW` and `CharUpperW`.

## Verification

`tests/regression.vcxproj` builds `build/tests/driver_inventory_regression.exe`. It finds the original in
`..\vac-research` or takes its path as an argument, and says so plainly in the summary when it runs without one.

The original's collectors and ours run against the same mocked import table. Each case compares the status, all 4096 report
bytes and the logged sequence of API calls with their arguments. It covers failures at every SCM step, the row limits,
object merging, string packing under pressure, path expansion, truncated and corrupt images, relocations, the read window at
awkward offsets, up to 120 real system images, and 1500 images with fuzzed headers.

Live runs matter less here than for other modules. Any `QueryServiceConfigW` failure ends the enumeration. On the machine this
was written on it returns `1813` (`0x715`) for Acx01000, UCPD and UnionFS, in 32-bit and 64-bit processes alike, and Acx01000
is the fifth service. So both workers stop after four services without ever reaching the object walk or the packer. Passing
`run_all.py` and `dispatch_parity` on such a machine says little about those paths, which is why the mocked suite exists.

Paths of 256 chars or more are not compared, both versions read uninitialized stack after them.
