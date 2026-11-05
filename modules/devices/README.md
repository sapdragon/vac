# Devices (40e4df95)

Module ID `0x05EC50DC`, version 1; output magic `0x93FFB624`.
Release Win32 artifact: `build/Release/Win32/devices.dll`.

Enumerates the present SetupAPI devices (`DIGCF_PRESENT | DIGCF_ALLCLASSES`). For each device it joins the hardware IDs and
the compatible IDs into one text buffer and looks for a PCI signature (`VEN_`, `DEV_`, `CC_`) and, failing that, a USB one
(`VID_`, `PID_`, `DevClass_` or `\Class_`, `SubClass_`, `Prot_`). Every new vendor/device/class triple is stored as an 8-byte
entry from report offset 32, up to 508 entries; repeats are dropped.

Report offsets: 20 last error, 24 device count, 28 flags (bit 0 when a property read failed with `0xE000020B`). Last error
is 78 when bootstrap failed, 14 when the 2048-byte property buffer cannot be allocated, 111 when the table is full.
The written size is `(8 * devices + 39) & ~7`.

The original only clears the 32-byte header and the property buffer once at the start, not per device. The rewrite does
the same, so a device whose compatible IDs cannot be read still sees the previous device's text.

## Verification

```text
python tests/parity/run_all.py --only devices
build/tests/dispatch_parity.exe <original module.dll> build/Release/Win32/devices.dll <input packet>
```

Both compare the whole report. The device list is stable between runs on one machine, so no volatile ranges are declared.
