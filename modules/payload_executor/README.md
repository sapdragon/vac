# payload_executor

Reconstruction of the x86 VAC module `60e41c53`, built on the `recode` branch.

- Module ID: `0x0236ED5F`, version 1.
- ICE key: `c4daf0a489249c0ba5205660c9282d0a782ff725a624ba360029266f9bd2fc1b`.
- Input: 160 bytes. Report: 4096 bytes. Layouts are defined in `internal/types.hpp`.
- Binary source: `analysis/export/60e41c53/decompiled.c` and `funcs.json`.
- Detailed analysis: `analysis/60e41c53/ANALYSIS.md`.

`entry.cpp` registers `RunPayloadExecutor` through `VAC_WORKER`. The worker accepts mutable input because the payload entry point receives a pointer to its data-pointer field. It uses the SDK bootstrap, imports and session. The SDK session matches all 1256 bytes of the original callback block, including the paths at offsets 210 and 730 and the ntdll handle at `0x4E4`.

`internal/unpacker.cpp` parses the private-key container with `util::ParseTlv` and computes modular exponentiation with `Bignum_t`. `internal/base.inc` preserves the original 0x4000-byte base block unchanged (CRC32 `0xF9B311BC`). `internal/module_data.inl` contains generated public-key and bootstrap data.

Regenerate the module data and inspect the original worker node from the repository root:

```powershell
python tools/gen_module_data.py ../vac-research/ptr_0x0D047AF0_crc_60e41c53 modules/payload_executor/internal/module_data.inl
python tools/compare_vac_worker.py --list-nodes ../vac-research/ptr_0x0D047AF0_crc_60e41c53/module.dll
```

Build the solution and test executables:

```powershell
python tests/build_tests.py
```

The DLL is written to `build/Release/Win32/payload_executor.dll`. The project retains its original GUID and is included in `vac.sln` for Debug and Release Win32.

Run the controlled original-versus-rebuild test:

```powershell
build/tests/payload_executor_parity.exe ../vac-research/ptr_0x0D047AF0_crc_60e41c53/module.dll build/Release/Win32/payload_executor.dll analysis/60e41c53/input_plain.bin
python tools/ida/fill_orig.py --check modules/payload_executor
python tests/parity/run_all.py
```

On Windows installations with the Python launcher, `py -3` can replace `python`.

Validation on 2026-11-04: **190 cases, 0 failures**. The 37 worker cases compare return value, output size, the full report, and input mutations. The 153 unpacker cases compare return value, output size, error code, and the full output buffer. Callback cases inspect the complete session block and exercise both a local callback and a short executable fixture. The runner keeps the shared SDK library set loaded so sequential VirtualAlloc calls see the same address-space layout. The dedicated suite is also registered in `tests/parity/run_all.py`.

The full solution and all test projects build successfully. The complete parity runner reports **passed=148, failed=0, regressions=0**, with the baseline unchanged. Results are saved in `build/payload_executor_parity.log` and `build/parity_report.json`. All three original-function signatures pass `fill_orig.py --check`.

Original behavior is preserved: capacity below `0xFD0` returns 4 without changing the output; accepted capacity produces a 4096-byte report. Processing order is allocation, input pointer selection, base CRC, unpacking and selected-memory CRC, protection, entry-point call, then free attempt. Flags are read again after the entry point can mutate input.

The worker supplies zero unpacker capacity, overwrites the bool result with the unpacker error, and computes the selected-memory CRC over the required size even after error 3. The direct VirtualFree call retains the input allocation size. Unlike the old README's MEM_RELEASE description, the original instruction at `0x100026ED` pushes **0x10000** (MEM_FREE), followed by an IAT call at `0x100026F6`; that invalid free-type argument is preserved exactly. MEM_RELEASE would be 0x8000. Bootstrap directory calls also retain the original count of 520 for buffers containing 260 WCHARs.

The controlled fixtures establish parity for the tested inputs in the same environment. They do not establish deterministic dynamic addresses across processes or behavior for invalid pointers.
