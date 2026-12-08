# rdpmulti

> English | [简体中文](README.zh-CN.md)

Allow multiple accounts to connect over Remote Desktop to a single Windows 10/11 client machine at the same time, while the local console session stays alive. The patch is written only into the memory of the running `termsrv.dll`: no files on disk, no registry changes, no services or drivers, and a failed attempt leaves nothing behind.

![rdpmulti main window: all six status rows are green and the button reads "Enabled"](docs/images/gui-main.png)

The window is the whole workflow: live status, one-click enable, check, details, remote account preparation and cleanup, install and uninstall.

> Design and implementation notes are in [implementation-plan.md](docs/implementation-plan.md) (Chinese). Read [DISCLAIMER.md](DISCLAIMER.md) before use. GUI and CLI output are currently in Chinese.

## GUI (recommended)

Download `rdpmulti-v0.3.0-win-x64.exe` from [Releases](https://github.com/31i45/rdpmulti/releases) and double-click it (the zip contains the same `rdpmulti.exe`). **No PowerShell scripts are required**; installation, account preparation, enabling, checking, cleanup and uninstall all happen in one window.

- Requests administrator rights on startup (UAC), because configuring Remote Desktop and reading the system process need it.
- Status overview: system, compatibility, remote service, multi-session patch, program installation and boot auto-apply.
- One-click enable: locate, deploy, apply as SYSTEM and verify.
- Remote account: create a password-protected test account, add it to Remote Desktop Users, enable RDP and firewall rules; clean up and restore later.
- Operation log and details for every step, with readable failure reasons.
- Native Windows 10/11 look: standard window, DWM rounded corners and dark-mode support, Direct2D/DirectWrite rendering, no WebView and no external runtime dependencies.

> The executable is currently unsigned, so SmartScreen may show an "Unknown publisher" prompt. This is normal for unsigned software; only download from this project's Releases and verify the SHA-256 of the exe or zip listed there (the release also ships the raw exe next to the zip).

### Transparency

- The project is open source; every behavior can be checked in the code.
- **No auto-update, no telemetry, no background network access.**
- Only "One-click enable" or CLI `resolve` may contact Microsoft's symbol server (`msdl.microsoft.com`) when no valid plan exists, to download the PDB matching the local `termsrv.dll`; check and apply use no network.
- The GUI does not call, generate or replace any PowerShell script, so there is no "silently swapped script" step.

## Before you start

- Use it only on devices you **own or are explicitly authorized to modify**. It changes the system's default remote session limit and is an unsupported modification.
- Windows updates change `termsrv.dll`; regenerate the plan afterwards. An outdated plan is rejected safely and never written blindly. One-click enable re-locates automatically.
- Validate with a **test account** first before using it with your daily account.
- Rollback at any time: `Restart-Service TermService` rebuilds the service process and the patch disappears immediately. See "Uninstall and restore" for a full removal.

## Capabilities and boundaries

- Multi-account concurrency: different local accounts each get an independent remote session.
- Console preserved: a remote connection no longer kicks the locally signed-in session.
- Zero disk changes: the SHA-256 of `termsrv.dll` is identical before and after applying.
- Supported: Windows 10/11 client x64 (Pro, Enterprise, Education, Pro Education, Pro for Workstations). Patch sites are located at runtime from the exact PDB for the local build; there is no version table to maintain.
- Not supported: multiple sessions for the same account, Home editions, Windows Server (already multi-session), ARM64/x86.

## Support matrix

| Item | Requirement |
| --- | --- |
| OS | Windows 10/11 client x64 (Pro, Enterprise, Education, Pro Education, Pro for Workstations; Home excluded) |
| Tested | Windows 11 Enterprise 26300.9974 / `termsrv.dll` 10.0.26100.9949 |
| Not covered | Windows Server (already multi-session), Windows 10/11 Home (no RDP host), ARM64/x86 |
| Privileges | GUI runs as administrator; `apply` runs from the SYSTEM boot task |
| Network | Only one-click enable or `resolve` may contact the Microsoft symbol server when no valid plan exists; check/apply use no network |
| Version handling | Detects the local build, architecture and edition at runtime; locates patch sites only from the exact PDB for the local `termsrv.dll` (RSDS GUID/age), and refuses when the PDB or structural proof is unavailable. A gate whose symbol is absent in that build is skipped as not present |

## How it works

The locate stage finds the policy sites present in that build's `.text` section of `termsrv.dll` from the exact PDB selected by the binary's RSDS GUID/age. Function RVAs come from `SymFromNameW`, function bounds from `.pdata`, and the in-function patch is synthesized and structurally verified inside that exact range. There is no string-scan fallback: if the PDB is missing or the structure cannot be proven, `resolve` refuses to write a plan. The result is checked against relocations and written to `plan.json` together with the binary and PDB fingerprints.

The apply stage runs as SYSTEM, verifies the original bytes of every item, suspends all target process threads for the whole batch, writes, flushes, and reads back. Any failure triggers an in-order rollback of what was already written.

| Gate | Symbol | Effect |
| --- | --- | --- |
| `single_user` | `CUtils::IsSingleSessionPerUser` | Disables the one-session-per-user limit |
| `console_policy` | `CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce` | Ignores the console session policy |
| `max_sessions` | `CSLQuery::GetMaxSessions` | Sets the startup session cap to 255 |
| `def_policy` | Rejection branch of `CDefPolicy::Query` | Stops rejecting connections on `InUse >= MaxAllowed` |

## Quick start

### 1. Get the program

Download and extract the release from [Releases](https://github.com/31i45/rdpmulti/releases) to get a single `rdpmulti.exe`. You can also build it as described in "Build from source".

### 2. Start it

Double-click `rdpmulti.exe` and choose "Yes" in the UAC prompt. The window reads the local state:

- **System**: OS version, architecture and support verdict.
- **Compatibility**: whether the current `termsrv.dll` is adapted.
- **Remote service**: whether TermService is running.
- **Multi-session patch**: how many of the 4 policy sites are active.
- **Program installation**: whether it is installed in `C:\Program Files\rdpmulti`.
- **Boot auto-apply**: whether the SYSTEM boot task is registered.

### 3. Prepare a remote account

Click "Prepare remote account" and enter an account name and password (default name `rdp_test`). The program will:

- Create a local account (up to 20 characters, Unicode allowed) and add it to Remote Desktop Users (by SID, so localized group names do not matter).
- Enable Remote Desktop (`fDenyTSConnections=0`) and create `rdpmulti-RDP-TCP/UDP-<port>` firewall rules for the actual RDP port (all profiles, matching the built-in RDP rule); built-in rules are left untouched.
- Start or restart TermService if necessary.
- Record the original switches in `%ProgramData%\rdpmulti\prepare-state.json` so cleanup can restore them precisely.
- Show the connectable `IP:port`. Connect from **another device**, not from localhost.

If TermService was restarted, the previous in-memory patch is gone; click "One-click enable" again.

### 4. One-click enable

Click "One-click enable". The program will:

1. Identify the host and confirm it is supported.
2. Check the Remote Desktop environment: if RDP is off, the port is not listening, or `termsrv.dll` is not loaded, it enables RDP, creates `rdpmulti-RDP-*` firewall rules for the actual port, restarts TermService if necessary and waits for the module. The original switches are recorded; cleanup removes the self-created rules and restores the switches.
3. If the plan is missing or does not match the current `termsrv.dll`, locate the patch sites (contacting Microsoft's symbol server if needed).
4. Deploy to `C:\Program Files\rdpmulti`, tighten the ACL and register the SYSTEM boot task.
5. Trigger the task immediately to apply the in-memory patch as SYSTEM.
6. Read back and verify; the status becomes "Enabled".

> This step does not create an account. Use "Prepare remote account" when you need a test account.

### 5. Verify from both ends

From another PC or phone, connect to `machine-ip:port` and sign in with a **different** local account. On the host, run in an elevated PowerShell:

```powershell
qwinsta
```

Both console and the new `rdp-tcp#N` should be "Active". That confirms multi-account concurrency and console preservation.

![qwinsta output: console session 31i45 and rdp-tcp#0 session rdp_test are both Active](docs/images/dual-session.png)

The screenshot above is the acceptance run on Windows 11 Enterprise 26300.9974: after a reboot, without opening rdpmulti first, the console was signed in as `31i45`, then a phone connected as `rdp_test` over port 33389. `console` and `rdp-tcp#0` are both `Active`.

![Remote desktop on a phone: the Start menu shows the rdp_test account](docs/mobile-rdp.jpg)

### 6. Cleanup and uninstall

- After testing, click "Clean up environment": sign out the test account's sessions, delete its profile and account, remove group membership added by this tool, delete the self-created firewall rules, restore the RDP switch, and remove the state file. Only accounts still carrying this tool's comment are deleted; pre-existing accounts are preserved.
- If the app is running inside an RDP session, cleanup restores the switch but does not stop TermService, so it cannot disconnect you.
- To remove the program, clean up first, then click "Uninstall". Uninstall is blocked while a state file still records unrestored changes. It removes the SYSTEM boot task, executable, plan, and the symbol cache, staging plan and last apply error under `%ProgramData%\rdpmulti`; other files you placed in the install directory are kept and a non-empty directory is not force-deleted.
- Windows security audit logs are not deleted; that is system behavior and the program does not attempt to tamper with it.

### About the boot task

- The task runs `apply` as SYSTEM about 30 seconds after boot, with an explicit `C:\Program Files\rdpmulti\plan.json`.
- TermService reloads `termsrv.dll` on every start, which wipes the in-memory patch; the task re-applies it.
- Therefore remote connections may still be rejected **30–60 seconds after a reboot**; wait a moment.
- If the task fails (for example the binary changed after a Windows update), it writes nothing; the status shows "Locate required" or `0/N` (N is the gate count for this build). Click "One-click enable" again.

## Command line (optional)

The GUI covers the whole lifecycle; the CLI is for advanced users, automation and troubleshooting. When started with arguments it reattaches to the parent console and can also be redirected to a file.

> The single executable uses the GUI subsystem: starting it directly from PowerShell/cmd does not wait, and `$LASTEXITCODE` may be empty. For automation use `Start-Process -Wait -PassThru`, e.g. `$p = Start-Process .\rdpmulti.exe -ArgumentList 'check' -Wait -PassThru; $p.ExitCode`.

```text
Usage:
  rdpmulti check   [--plan <path>]
  rdpmulti resolve [--out <path>] [--pdb <file>] [--sym-dir <dir>] [--offline]
  rdpmulti apply   [--plan <path>]

Exit codes: 0 usable / 1 usage error / 2 unsupported / 3 write failed / 4 verification failed
```

- `check` requires administrator: it opens the SYSTEM process to read memory.
- `resolve` writes `plan.json` to the current directory by default. The default symbol cache needs administrator rights to tighten its ACL; normal users should pass `--sym-dir` pointing at their own directory.
- `check` / `apply` read `plan.json` from the **executable's directory** by default; use `--plan` to override.
- `resolve --offline` disables PDB downloads; a matching local PDB is still loaded and verified against the binary's RSDS GUID/age. `--sym-dir` / `--pdb` point at an existing symbol directory or PDB file.
- `apply` must run as SYSTEM; the GUI does this through the registered boot task.

Sample `check` output (messages are in Chinese):

```text
  RDP 多会话        Windows 11 企业版 · 26300.9974 · x64

  主机  ✓ 支持（客户端版 · 企业版）
  模块  ✓ 匹配
  服务  TermService Running (NetworkService)
  补丁  4 项已应用

  结果  ✓ 可用
```

## Security model

- `apply` uses no network and writes no files; `plan.json` is opened read-only.
- Before writing, it verifies SHA-256, image size, timestamp and the `expect` bytes of every item; any mismatch rejects the whole run without writing a byte.
- While writing, it suspends all target process threads, temporarily opens write access via `VirtualProtectEx`, flushes the instruction cache, reads everything back, and restores the original protection.
- A mid-way failure restores what was already written; the worst case is "not applied", not a damaged system.
- No files, no registry, no services, no drivers, no persisted state.
- Install directory ACL: full control for SYSTEM / Administrators, read-only for Users, so a normal user cannot swap the executable or the plan.
- Account preparation writes an account, a profile and a small amount of registry/firewall state; cleanup restores what the program recorded.
- The program contains no auto-update, telemetry or hidden network access; the only possible network access is downloading a PDB from Microsoft's symbol server during locating.

## Day-to-day operations

- **After Windows updates**: open the GUI. If "Compatibility" says re-adapt or the patch shows `0/N`, click "One-click enable"; it re-locates and deploys automatically.
- **Switching versions**: run the new executable and click "One-click enable"; it overwrites the installation and syncs the plan.
- **Status only**: open the window, or click "Check".
- **Temporary restore**: `Restart-Service TermService`, no uninstall needed.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Remote connection fails with `0x704` | Policy rejection at connect time; confirm the status is "Enabled" and the service has not restarted since |
| "Connection limit reached" | Same as above; usually `def_policy` is not applied |
| Host unsupported | Home edition, non-x64, TermService disabled, Server, or build < 10240 |
| Locating refuses on an older build | The matching PDB is missing or the gate structure cannot be proven; there is no scan fallback |
| Compatibility says re-adapt / changed binary | A Windows update replaced `termsrv.dll`; click "One-click enable" to re-locate and deploy |
| Missing plan.json | The default path is next to the executable; use one-click enable or CLI `--plan` |
| Check requires administrator | Start the GUI or PowerShell elevated |
| TermService not running | Account preparation or one-click enable starts it; or run `Start-Service TermService` |
| `qwinsta` shows no rdp-tcp listener | RDP is off or the service was not restarted; run "Prepare remote account" again |
| Locating fails without network | Use CLI `--offline`, or place the PDB in `--sym-dir` / pass `--pdb` |
| Cannot write the symbol cache | The default is `%ProgramData%\rdpmulti\sym` (administrators only); if you use a custom `--sym-dir`, keep it non-writable for normal users |
| Cannot connect shortly after boot | The boot task is delayed 30 seconds; wait 30–60 seconds or start it manually |
| No IME candidate window on a phone | RDP does not forward the input-method popup; enable the touch keyboard on the remote side or use a physical keyboard |

## Uninstall and restore

1. Click "Clean up environment" (if you created a test account) to restore the account, profile, group membership, RDP switch and firewall rules.
2. Click "Uninstall" to remove the SYSTEM boot task, executable, plan, and the symbol cache, staging plan and last apply error under `%ProgramData%\rdpmulti`. A non-empty install directory is kept.
3. To drop the in-memory patch immediately, run `Restart-Service TermService`.

Uninstall removes only this program's executable, plan, boot task, cache and staging data; other files are left intact.

`C:\ProgramData\rdpmulti\sym\termsrv.pdb` is the symbol cache (about 1.8 MB); it is removed by uninstall and can also be deleted manually at any time.

## Build from source

Rust 1.82 or newer is required. Prebuilt packages are available on [Releases](https://github.com/31i45/rdpmulti/releases); build only if you prefer to compile yourself.

```powershell
cargo build --release     # target\release\rdpmulti.exe, single file, static CRT, no external runtime dependencies
cargo test                # 48 unit tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Repository layout:

```text
src/                 Library and main program (host / pe / plan / resolve / apply / check ...)
src/gui/             GUI layout, Direct2D/DirectWrite rendering and interaction
src/win/             Registry, services, accounts, firewall, task scheduler, install and environment prep
src/bin/symprobe.rs  Dev tool: enumerate PDB symbols
src/bin/disas.rs     Dev tool: disassemble and verify patch sites
```

## Known limitations

- No multi-session for the same account (Windows session model).
- The patch must be re-applied after every TermService start; the boot task compensates, with a window of up to 30 seconds.
- Patch sites are determined dynamically from the **local binary and its exact symbols**, not from a hardcoded version table: RSDS → exact PDB → `SymFromNameW` RVA → `.pdata` bounds → in-function synthesis; refusal when the PDB or structural proof is unavailable.
- The Windows App on phones cannot show the remote IME candidate window; enable the touch keyboard or use a physical keyboard.

## Roadmap and open tasks

These are intentions, not commitments; the current release is fully usable without them.

- **Code signing (planned).** The executable is unsigned, so SmartScreen may show "Unknown publisher". An OV/EV Authenticode certificate requires identity verification and a recurring fee. Once one is available, the release workflow will sign `rdpmulti.exe` and timestamp it, and the signer identity will be documented here. Until then, download only from Releases and verify the published SHA-256.
- **English UI (planned).** GUI and CLI messages are Chinese today; an English translation is a separate, self-contained change.
- **Automated end-to-end check (planned).** Windows 10/11 VM tests that reboot, connect a second account and assert `qwinsta` shows two Active sessions. Windows 10 has not yet been run on real hardware.
- **Keeping up with Windows updates (ongoing).** Patch sites are located from the local binary at runtime. A build that cannot be confirmed is refused safely; reports with the `termsrv.dll` version are welcome.

## License

MIT, see [LICENSE](LICENSE).
