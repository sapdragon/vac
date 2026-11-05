# Service lookup (87f12249)

Module ID `0x0FA94991`, version 1; output magic `0x6E1CA4EA`, report size 4096 bytes.
Release Win32 artifact: `build/Release/Win32/service_lookup.dll`.

Finds one running kernel driver by the hash of its service name (input offset `0x64`) and reports its configuration.
The hash is the seed `0x45D71892`, times 33 plus the byte or-ed with `0x20`, over the UTF-8 name.

1. Opens the service manager and enumerates active drivers (`SERVICE_DRIVER`, `SERVICE_ACTIVE`) into a 64 KB buffer.
2. Takes the first driver whose name hash matches and queries its configuration.
3. Stores name, display name, type, start type, error control, binary path, load order group, dependencies and
   account name.
4. Resolves the binary path (`\??\` prefix, `\SystemRoot`, `\SystemDirectory`, `\windows`), rewrites `system32` to
   `sysnative`, opens the file and stores the NTFS file index and the volume serial.

Return value and status at offset `0x14`:

| Case | Return | Status |
|---|---|---|
| output capacity below 4096 | 4 | untouched |
| bootstrap failed | 1 | 78 |
| anything else | 0 | 0, or the Win32 error of the failing step (also when no driver matches) |

When no driver matches, the status is whatever `GetLastError` holds after the enumeration. With the original filter
that is 0. An earlier rebuild enumerated services and drivers in any state, which does not fit in 64 KB on a normal
machine, so it left `ERROR_MORE_DATA` (234) in the status.

Things that look like bugs and are kept as in the original:

- The `sysnative` rewrite moves the tail of the path one character right without its terminator. It stays terminated
  because the path buffer was zero filled by the copy before.
- The path copy always reads 160 characters from its source.
- The `system32` search checks the first character against `s` twice and never against the pattern itself.
- The service name buffer is never cleared, a name over 63 characters is cut by a failed conversion only.

## Verification

```text
python tests/parity/run_all.py --only service_lookup
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/service_lookup.dll <inputVacPacket_ScanId_4.bin>
```

The captured hash does not match a driver here, so the lookup path is also replayed with the hash of every active
driver. Both DLLs gave identical reports for all of them.
