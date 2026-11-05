# Target handles (762110ce)

Module ID `0x08A9324E`, version 1; output magic `0xB6EC1BED`. Release Win32 artifact: `build/Release/Win32/target_handles.dll`.

Opens a target process, looks up that handle's kernel object in the system handle table, then lists which other processes hold a handle to the same object, with their access rights and the identity of their image file. `system_handles` is a separate module with a different report.

**Safety: the input supplies raw syscall numbers.** Never replay the captured packet and never run `dispatch_parity` on this module. Use only the parity executable below.

## What it does

Input: target pid at `0x60`, use the WOW64 gate at `0x64`, syscall number of `NtQuerySystemInformation` at `0x68`, of `NtOpenProcess` at `0x6C`.

1. Opens the target with access `0x1000`. Falls back to `0x400` only on status 5, which an NT call never returns for access denied, so that fallback is dead in practice.
2. Allocates 8 MiB and reads `SystemHandleInformation`, doubling on `STATUS_INFO_LENGTH_MISMATCH`, until a size over 50 MiB has failed.
3. In the first snapshot finds its own handle to the target: error 13 when it is missing, 114 when it is found twice. Remembers the object and type.
4. Runs 10 passes with a 6 second limit. Each collects holders of that object and type, without itself, deduplicated by pid and access. An empty row follows the first pass.
5. For each row opens the holder and records the last 40 bytes of the image path, volume serial and file index. For the first 11 pids it also counts their handles of the same type in the last snapshot, including those to other objects.

Status is 78 for a failed bootstrap and 44 for a zero syscall number.

## Valve oddities that are kept

- A failed 64-bit open still copies its uninitialized handle variable to the caller, and that value later goes to `CloseHandle`.
- After the buffer limit error the freed pointer stays set, so the cleanup frees it again.
- The path rewrite to `\\.\` assumes an NT device path, whatever the path looks like.
- The input capacity is ignored and 4096 bytes are always written.

## Verification

```text
MSBuild modules/target_handles/tests/parity.vcxproj -p:Configuration=Release -p:Platform=Win32
build/tests/target_handles_parity.exe ../vac-research/ptr_0x0D1F5AE0_crc_762110ce_syscaller/module.dll
build/tests/target_handles_parity.exe ../vac-research/ptr_0x0D1F5AE0_crc_762110ce_syscaller/module.dll --live
build/tests/target_handles_parity.exe ../vac-research/ptr_0x0D1F5AE0_crc_762110ce_syscaller/module.dll --no-syscall-dll build/Release/Win32/target_handles.dll analysis/762110ce/input_plain.bin
```

- Default mode: x86 and x64 handle formats on fake imports, with every NT call in both sides patched out. Compares all 4096 bytes, return value, size, and the ordered list of import calls with arguments.
- `--live`: only the transports, on syscall numbers read from this machine's `ntdll.dll`. `NtOpenProcess` on 3 pids and `NtQuerySystemInformation` on 2 sizes in both DLLs, comparing statuses.
- `--no-syscall-dll`: both final DLLs with the real bootstrap. Only the key bytes of the input are used and every syscall number is forced to zero, so the worker stops at status 44 before any syscall.

What this does not cover: the native x86 `sysenter` path has not run on a 32-bit OS, its bytes were checked against the original instead. The full worker with real syscalls is not run on purpose. The uninitialized handle above is not exercised, since the open is patched out in default mode. Details: [analysis](../../analysis/762110ce/ANALYSIS.md), where the older notes still describe the previous rebuild.
