# System handles (1da8fb5c)

Module ID `0x002F6DC7`, version 1. Release Win32 artifact: `build/Release/Win32/system_handles.dll`.

Rebuilt from `1da8fb5c`. `9f73e639` (ID `0x0929BC41`) is the same build with rotated data: its `.text`, `.idata` and `.reloc` match byte for byte except the 5 link timestamps in the debug and export directories, and the bootstrap strings decrypt to the same plaintext. Only the ID, node key, per-build input key, RSA key, encrypted blob and DOS stub differ.

## What it reports

Input: pid range at `0x20`/`0x24`, age limit in seconds at `0x28`, flags at `0x2C` (bit 0 keep exited processes, bit 1 filter by age, bit 2 limit strings). Captured packets have all three flags clear and an age limit of 1200.

1. `EnumProcesses` only gives a count. The pid list comes from a Toolhelp snapshot, sorted ascending and capped at 500.
2. `NtQuerySystemInformation(SystemHandleInformation)` builds a per-process mask of object types plus a handle count in the top byte. Pids that own handles but are not in the snapshot are appended and reported first, with zero in the parent field.
3. It walks every pid from the highest listed down to 4 in steps of 4 and calls `OpenProcess` on each. A pid missing from the snapshot that still opens is reported with `0x40000000`.
4. Directory and file name strings are deduplicated by hash, then as many as fit go into the space after the last record, least referenced directories first. Bits 0 and 1 of the parent field say which strings of the record were sent.

## Valve oddities that are kept

- A failed snapshot reports 60 processes.
- The age filter clock is set after the handle-only pass, so those pids compare against stack garbage.
- From pid slot 500 on, the handle-only pass reads pids from the parent list and masks from above its context on the stack. The report can then hold return addresses.
- A failed name query leaves `wszImage` uninitialized and it still goes through the drive lookup and the conversion.
- A full string pool leaves a null text pointer and the emit faults on it. Both DLLs fault, the suite checks that.
- An unaligned highest pid never reaches 0 in the walk.

## Verification

Live comparison cannot settle this module, even the original differs from itself between two calls. On a machine with many processes the out of bounds read above also puts stack contents in the report. So the suite is controlled:

```text
MSBuild modules/system_handles/tests/parity.vcxproj -p:Configuration=Release -p:Platform=Win32
build/tests/system_handles_parity.exe ../vac-research/ptr_0x0A0C21F8_crc_1da8fb5c_HandleList/module.dll [--no-frozen] [--fuzz <cases>] [--only <scenario>]
```

It patches `BootstrapMain` and the teardown in the original, links the rebuild's worker against a fake bootstrap, and gives both the same fake imports. Each case compares all 4096 report bytes and a sentinel behind them, return value, output size, fault code, and the ordered list of import calls with their arguments.

- Scripted scenarios run with 8 flag values, 5 pid ranges, 3 age limits and 2 stack paint values.
- 2000 seeded random worlds.
- Two worlds frozen from the real machine at start: real paths, handle tables and process lists replayed to both sides.

The suite exercises the original's code, the rebuild's source, and `entry.cpp`. It compiles those sources itself, so `BootstrapMain`, `runfunc` and the final DLL are covered by `dispatch_parity` and `tests/parity/run_all.py` instead, not by this suite.
