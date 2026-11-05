# CPUID (f418b1dc)

Module ID `0x023429C3`, version 1; output magic `0xDECBE74A`.
Release Win32 artifact: `build/Release/Win32/cpuid.dll`.

Pins the thread to CPU 0 and walks CPUID leaves from three bases, in this order: `0x00000000`, `0x40000000`,
`0x80000000`. Each leaf is stored as a 24-byte record (leaf, subleaf, eax, ebx, ecx, edx) from report offset 40, up to 169
records. Leaves 4, 7, 0xB, 0xD, 0xF, 0x10, 0x14, 0x17, 0x18 and 0x8000001D also walk their subleaves, each with its own
continuation rule. The walk of a base ends when the leaf passes the maximum leaf that base reported.

Report status (offset 20): 0 ok, 30 CPUID unsupported, 78 bootstrap failed, 234 record table full. The worker returns 4
when the incoming capacity is below 4096; the written size is `40 + 24 * records`.

## Verification

```text
python tests/parity/run_all.py --only cpuid
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/cpuid.dll <input packet>
```

The whole report is deterministic on one machine, no volatile ranges are declared.
