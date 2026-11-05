# System info (a07ed54b)

Module IDs `0x0F8083A0` and `0x0C2232C2`, version 1, two nodes with the same worker; output magic `0xA93E4B10`.
Registered in `vac.sln`; Release Win32 artifact: `build/Release/Win32/system_info.dll`.

Writes a 3072-byte report: system times and tick count, `NtQuerySystemInformation` classes 3, 7, 35, 50, 90 and 103, version
and native system info, the tail of the caller's image name, the `ntdll.dll` timestamp and four syscall numbers read from the
file on disk, identity of the Windows and system directories, a snapshot of the bootstrap import table, three dwords of the module
that called the worker, up to ten volumes, and the target process's handle state and command line. The whole report is then XORed
with the key from the input.

The original ignores the incoming output capacity. Callers must allocate at least 3072 bytes.

## Layout

| File | Original functions |
|---|---|
| `entry.cpp` | the worker, `0x10001920` |
| `internal/pe_file_reader.cpp` | the PE reader with its sliding two-page window, `0x100043AA` to `0x10004D2E` |
| `internal/process_reader.cpp` | the PEB reader for 32-bit and 64-bit targets, `0x10004E8A` to `0x10005638`, `0x100060D0`, `0x10006144` |
| `internal/volumes.cpp` | `0x10003619`, `0x1000382F` |
| `internal/helpers.hpp` | heap wrappers, bounded compares, wide copy |

SDK helpers stand in for `0x10005D4A` (`WideToUtf8Bounded`), `0x10005CF2` (`PathHashBytes`), `0x100035F0` (`BaseName`),
`0x1000447A` (`FindSectionByRva`) and `0x10003EB8` (`GetFileSizeOrZero`).

## Report fields that change on their own

| Bytes | Field | Why |
|---|---|---|
| 32-39, 40-47 | `m_ulSystemTimeStart`, `m_ulSystemTimeEnd` | KUSER system time |
| 48-51, 52-55 | `m_unTickMsStart`, `m_unTickMsEnd` | KUSER tick count |
| 56-63 | `m_ulCurrentTime` | `SystemTimeOfDayInformation.CurrentTime` |
| 1780-1783 | `m_hTargetProcess` | the handle value, not a time |

`tests/parity/volatile/system_info.json` only masks the low bytes that were seen changing between runs of the original.

## Verification

`tests/parity.vcxproj` builds `build/tests/system_info_parity.exe`.

```text
system_info_parity.exe <original-module.dll> build/Release/Win32/system_info.dll <decrypted-input.bin>
```

It injects API faults into the original and the rebuild and compares all 3072 bytes, covering paths a healthy machine does not take:
failed directory, file, seek and read calls, broken or truncated PE files, a 32-bit `ntdll.dll`, failed volume queries, and failed
remote reads against a real WOW64 and a real native 64-bit process. Time fields must land between two runs of the original.

Not covered: a failed `NtQuerySystemInformation` reports uninitialized stack in the original, the same bytes cannot be expected from
a rebuild. The `EReadFlags::Modules` loader walk in `CProcessReader` is ported but its only caller passes `EReadFlags::Parameters`, so it never
runs.

`dispatch_parity.exe` cannot report zero failures for this module. `full_response` and `other_session_id` also fail with the original
against itself, because the time fields are inside the ICE-encrypted report. There is also one real difference in those two cases:
`m_unCallerDword114` reads the header of the image that called the worker, which is `0x1000` in the original and `0x10000000` here
because `e_lfanew` is `0xE8` against `0xE0`.

Only `0x0F8083A0` has a captured packet. A packet for `0x0C2232C2` has to be made by encrypting the same plain input with that node's key.
