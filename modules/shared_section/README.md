# Shared section (2794a04)

Module ID `0x0E3481C0`, version 1; output magic `0x908D62F2`.
Registered in `vac.sln`; Release Win32 artifact: `build/Release/Win32/shared_section.dll`.

Reads a named section selected by the input identifier, falling back to recursive NT object-directory enumeration when `OpenFileMappingW` returns error 2. Copies 4072 bytes from mapping offset 24 into a 4096-byte response and overwrites response offsets 36 and 40 with the identifier.

**TODO (research): the producer and payload schema remain unknown.** The captured 4232-byte output packet is entirely zero and provides no report fields or execution status. Steam Service's observed 8-byte process-monitor mapping is a separate interface; it does not establish this reader's payload format. See [analysis](../../analysis/2794a04/ANALYSIS.md) and [Steam Service findings](../../analysis/2794a04/STEAMSERVICE.md).

The original ignores the incoming output capacity and writes 4096 bytes. Callers must allocate that much space even when testing another capacity value.

## Verification

`tests/parity.vcxproj` builds `build/tests/shared_section_parity.exe`.

```text
shared_section_parity.exe <original-module.dll>
shared_section_parity.exe <original-module.dll> --live build/Release/Win32/shared_section.dll analysis/2794a04/input_plain.bin
```

55 scripted cases compare all 4096 response bytes, worker return value, output size, and mapping name against the original. Covers direct reading, API-resolution failures, mapping/view failures, recursive lookup, buffer growth, and section-open failure across five identifiers.

Four live cases create unique temporary mappings and compare original/rebuilt DLL workers, including incoming capacities 0, 1, 4095 and 4096. Both suites passed. This establishes equivalence for the tested cases, not every possible runtime environment.
