# timing_check

Rebuild of `de9615cb`, module ID `0x0D8C40E1` version 1. Reports two tick samples around a small patched stub, plus
`PEB.BeingDebugged`. It has no bootstrap, its input is only read at `+0x64`, and the report is 32 bytes.

## Where it differs from the original
- **Dispatcher:** `de9615cb` is the only build with the old dispatcher, which keeps the report on the stack with
  canaries. The SDK has the newer one every other build uses. Only the 32 report bytes and the RSA tail can be compared,
  because the rest of the original's encrypted report is stack garbage.
- **Executable `.data`:** VAC's loader maps the original read-write-execute. The rebuild links `.data` as executable so
  it also runs under a normal `LoadLibrary`.

## Verification
`python tests/parity/run_all.py --only timing_check`.
