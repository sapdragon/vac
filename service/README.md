# steamservice

A local stand of Steam's service. It runs modules the way the real one does, with no IPC and no Steam client on the other
end. How the original works: `docs/STEAMSERVICE.md`.

| Folder | Contents | Valve's source |
|---|---|---|
| `src/module_manager/` | `CClientModuleManagerBase`, `CClientModuleManagerAsync`, the legacy path | `SteamServiceClient/servicemodulemanagerbase.cpp`, `servicemodulemanagerasync.cpp` |
| `src/image_loader/` | Manual map, relocations, imports, section protection, hidden exports | |
| `src/signature/` | `VerifyValveWin32Signature`, the `VLV` block | |
| `src/process_monitor/` | `VacProcessMonitor::CProvider`, `CClientProcessMonitor`, `ETWWin32` | `common/vacprocessmonitor.cpp` |
| `src/main.cpp` | `/runfunc` and `--call` | |

```
steamservice.exe --call <module.dll> <request> <input file> <output file> [--hidden]
steamservice.exe /runfunc <crc> <request> <file> <output limit>
```

Modules have to pass the signature check. `tools/sign_module.py` makes a local key and signs with it, and the
`STEAMSERVICE_DEV_KEY` environment variable points at the public key. Nothing signed this way passes a real service.

`CClientProcessMonitor` stops any ETW session with its own name when it starts, and the default name is the real
`Steam Event Tracing`. Call `ETWWin32::SetSessionName` first on a machine that runs Steam. `tests/service` already does.

Tests: `python tests/service/run_service_tests.py`.
