# Boot config (2909d63a)

Module ID `0x06A79A9E`, version 1; output magic `0x37FCB2BC`, report size 3504 bytes.
Release Win32 artifact: `build/Release/Win32/boot_config.dll`.

Reads the Boot Configuration Data hive through `HKLM\BCD00000000\Objects`. The input carries the GUID of one boot
object, rotated right by three, at offset `0x20`. For that object the worker reads these elements:

| Element | Report | Notes |
|---|---|---|
| `12000002`, `22000011`, `22000012` | status, text and file index | the text is resolved to a file and its NTFS index is stored |
| `12000004` | status and text | text only, no file lookup |
| `12000030`, `25000020`, `16000049`, `16000048` | status and raw value | read straight into the report |

It then walks every subkey under `Objects` (up to 32) and stores each GUID with its `12000002` and `12000004`
elements. The system volume serial is stored too. Wow64 file system redirection is switched off for the whole scan.

The worker ignores the incoming output capacity and always returns 0. The status at offset `0x14` is 78 when the
bootstrap fails, a Win32 error when `Kernel32.dll` or the system directory is missing, and 0 otherwise.

Things that look like bugs and are kept as in the original:

- `Advapi32.dll` is loaded and only freed at the end, nothing is resolved from it.
- The `12000030` value is copied as 32 raw bytes from an uninitialized buffer, so a short value leaks stack bytes.
- The registry keys opened for `Objects` and its subkeys are never closed.
- A value too long for the 32 byte slot keeps its end, not its start. Elements of the same object share one slot, so
  `12000004` appends to what `12000002` wrote.

## Verification

```text
python tests/parity/run_all.py --only boot_config
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/boot_config.dll <inputVacPacket_ScanId_4.bin>
```

The captured GUID does not exist on every machine, so the first success path is only exercised by also replaying the
worker with each object GUID found under `Objects`. Both DLLs gave identical 4096 byte reports for all of them.
