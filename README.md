# rdpmulti

> English | [简体中文](README.zh-CN.md)

Allow multiple accounts to connect over Remote Desktop to a single Windows 11 machine at the same time, while the local console session stays alive. The patch is written only into the memory of the running `termsrv.dll`: no files on disk, no registry changes, no services or drivers, and a failed attempt leaves nothing behind.

![Remote desktop on a phone: the Start menu shows the rdp_test account](docs/mobile-rdp.jpg)

> Design notes are in [implementation-plan.md](docs/implementation-plan.md) (Chinese). Read [DISCLAIMER.md](DISCLAIMER.md) before use. CLI and script output are currently in Chinese.

## Before you start

- Use it only on devices you **own or are explicitly authorized to modify**. It changes the system's default remote session limit and is an unsupported modification.
- Windows updates change `termsrv.dll`; regenerate the plan afterwards. An outdated plan is rejected safely and never written blindly.
- Validate with a **test account** first (`scripts\prepare-env.ps1` can create one in one step) before using it with your daily account.
- Rollback at any time: `Restart-Service TermService` rebuilds the service process and the patch disappears immediately. See "Uninstall and restore" for a full removal.

## Capabilities and boundaries

- Multi-account concurrency: different local accounts each get an independent remote session.
- Console preserved: a remote connection no longer kicks the locally signed-in session.
- Zero disk changes: the SHA-256 of `termsrv.dll` is identical before and after applying.
- Supported: Windows 11 client x64 (Pro, Enterprise, Education, Pro Education, Pro for Workstations). Patch sites are located at runtime from the local build; there is no version table to maintain.
- Not supported: multiple sessions for the same account, Home editions, Windows 10 (anchors unverified; `resolve` refuses with `build_not_verified`), Windows Server (different session policy), ARM64/x86.

## Support matrix

| Item | Requirement |
| --- | --- |
| OS | Windows 11 client x64 (Pro, Enterprise, Education, Pro Education, Pro for Workstations; Home excluded) |
| Tested | Windows 11 Enterprise 26300.9974 / `termsrv.dll` 10.0.26100.9949 |
| Not covered | Windows 10 (`resolve` refuses with `build_not_verified`), Windows Server, ARM64/x86 |
| Privileges | `resolve`: normal user; `check`: administrator; `apply`: SYSTEM |
| Network | `resolve` may download a PDB; `check` / `apply` use no network |
| Version handling | Detects the local build, architecture and edition at runtime; locates patch sites via the local PDB, falls back to feature scanning, refuses when neither can confirm |

## How it works

`resolve` locates four policy sites in the `.text` section of `termsrv.dll`: PDB symbols first, feature scanning as a fallback, and it refuses when the two disagree. The result is checked against relocations and written to `plan.json` together with the binary fingerprint.

`apply` runs as SYSTEM, verifies the original bytes of every item, suspends the target process threads, writes, and reads back. Any failure triggers an in-order rollback of what was already written.

| Gate | Symbol | Effect |
| --- | --- | --- |
| `single_user` | `CUtils::IsSingleSessionPerUser` | Disables the one-session-per-user limit |
| `console_policy` | `CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce` | Ignores the console session policy |
| `max_sessions` | `CSLQuery::GetMaxSessions` | Sets the startup session cap to 255 |
| `def_policy` | Rejection branch of `CDefPolicy::Query` | Stops rejecting connections on `InUse >= MaxAllowed` |

## Prerequisites

Confirm all three items on the target machine. Miss any one and connections still fail even with the patch applied.

### 1. System is eligible

Get `rdpmulti.exe` on the target machine: download the prebuilt package from [Releases](https://github.com/31i45/rdpmulti/releases) (same architecture), or build it as described in "Build from source" (`target\release\rdpmulti.exe`).

Run a health check in an administrator PowerShell (no plan is required yet; the host line already gives a verdict):

```powershell
.\rdpmulti.exe check
```

Continue only when the host line shows a supported client edition. A `✗` means Server / Home / non-x64 / unsupported build. Without a plan the exit code is `2` and the module line reports a missing `plan.json`; that is expected.

### 2. Enable Remote Desktop

Recommended: `Settings → System → Remote Desktop → On`.

Equivalent PowerShell (administrator):

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections -Value 0 -Type DWord
Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP
Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-UDP
Restart-Service TermService -Force
```

Confirm the listener (default port 3389; if changed, read the port from the registry first):

```powershell
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' PortNumber).PortNumber
Get-NetTCPConnection -LocalPort 3389 -State Listen
qwinsta      # should list rdp-tcp ... Listen
```

### 3. Prepare a remote account

- The account must have a **password**; remote logon with an empty password is not allowed.
- Add it to `Remote Desktop Users` (use the SID so localized group names do not matter):

```powershell
$g = Get-LocalGroup -SID 'S-1-5-32-555'
Add-LocalGroupMember -Group $g -Member 'YourAccount'
```

- Concurrency requires **different accounts**: a second remote connection with the same account still kicks the first one (Windows session model).
- Optional automation: `scripts\prepare-env.ps1` performs steps 2 and 3 and creates a remote account. The account name is entered interactively (press Enter for the default `rdp_test`, or pass `-TestUser Name`); an existing account is only added to the group and is never deleted by cleanup. `-Remove` fully restores the account, profile, registry entry, firewall rules and RDP switch.

## Lifecycle scripts

| Stage | Command (administrator PowerShell) |
| --- | --- |
| Prepare environment / create remote account | `scripts\prepare-env.ps1` (optionally `-TestUser Name`) |
| Deploy and apply immediately | `scripts\install.ps1 -RunNow` |
| Show current status | `rdpmulti check` |
| Uninstall program and boot task | `scripts\install.ps1 -Uninstall` |
| Clean up the test environment | `scripts\prepare-env.ps1 -Remove` |

Every script prints a disclaimer and waits for Enter; add `-Yes` to skip it in automation.

## Quick start (three commands)

Run in the repository directory or in the extracted release package. `prepare-env` and `install` require administrator; `resolve` works as a normal user.

```powershell
# 1) Prepare the environment: create a remote account, enable RDP and firewall rules
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1

# 2) Generate the plan and deploy (for a source build, replace $exe with .\target\release\rdpmulti.exe)
$exe = '.\rdpmulti.exe'
& $exe resolve --out plan.json
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -RunNow

# 3) After the dual-end verification below, clean up the test environment
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1 -Remove
```

`resolve` must run on the target machine: it downloads the PDB matching the local `termsrv.dll` and writes `plan.json`. **One x64 executable works across all supported Windows 11 builds; there is no per-version rebuild.** Re-run `resolve` after switching machines or installing Windows updates.

With `-RunNow`, the script prints `check exit=...`: `0` means the patch is active (`4 applied`). If it reports a changed binary or a missing plan, re-run `resolve` and install again.

To register the boot task without applying now, drop `-RunNow` and run manually:

```powershell
Start-ScheduledTask -TaskName rdpmulti
& 'C:\Program Files\rdpmulti\rdpmulti.exe' check
```

Then do the **dual-end verification** (do not use localhost):

```powershell
qwinsta    # record that only console is "Active"
```

From another PC or phone, connect to `machine-ip:port` and sign in with a **different** local account. On the host, run:

```powershell
qwinsta    # console and the new rdp-tcp#N should both be "Active"
```

Both sessions being "Active" confirms multi-account concurrency and console preservation.

### About the boot task

- The task runs `apply` as SYSTEM about 30 seconds after boot, with an explicit `C:\Program Files\rdpmulti\plan.json`.
- TermService reloads `termsrv.dll` on every start, which wipes the in-memory patch; the task re-applies it.
- Therefore remote connections may still be rejected **30–60 seconds after a reboot**; wait, or run `Start-ScheduledTask -TaskName rdpmulti`.
- If the task fails (for example the binary changed after a Windows update), it writes nothing; `check` then shows `0/4` or a changed-binary message. Follow the troubleshooting table.

## Temporary trial (no installation)

To try once without registering a boot task, run it directly as SYSTEM:

```powershell
# Requires Sysinternals PsExec
psexec -s -h .\target\release\rdpmulti.exe apply --plan .\plan.json
```

`apply` can also be called from any SYSTEM context (for example a scheduled task you create); it does not depend on the install directory. This approach stops working when TermService next restarts.

## Command reference

```text
Usage:
  rdpmulti check   [--plan <path>]
  rdpmulti resolve [--out <path>] [--pdb <file>] [--sym-dir <dir>] [--offline]
  rdpmulti apply   [--plan <path>]

Exit codes: 0 usable / 1 usage error / 2 unsupported / 3 write failed / 4 verification failed
```

- `check` requires administrator: it opens the SYSTEM process to read memory.
- `resolve` works as a normal user; it writes `plan.json` to the current directory by default.
- `check` / `apply` read `plan.json` from the **executable's directory** by default; use `--plan` to override.
- `resolve --offline` forces feature scanning only; `--sym-dir` / `--pdb` point at an existing symbol directory or PDB file.

Sample `check` output (CLI messages are in Chinese):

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

## Day-to-day operations

- **After Windows updates**: run `check` first. If it reports a changed binary or `0/4`, run `resolve --out plan.json` again on the machine, then run `install.ps1` once to re-register.
- **Switching binaries**: rebuild or replace the executable, then re-run `install.ps1` to install and sync the plan.
- **Status only**: run `check` as administrator; the exit code is script-friendly.
- **Temporary restore**: `Restart-Service TermService`, no uninstall needed.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Remote connection fails with `0x704` | Policy rejection at connect time; confirm `check` shows `4 applied` and the service has not restarted since |
| "Connection limit reached" | Same as above; usually `def_policy` is not applied |
| Host verdict unsupported | Home edition, non-x64, TermService disabled; Server and Windows 10 are out of scope |
| `resolve` reports `build_not_verified` | Windows 10 anchors are unverified; only Windows 11 is supported today |
| Module mismatch / changed binary | A Windows update replaced `termsrv.dll`; run `resolve` and `install` again |
| `check` reports a missing plan.json | Default path is the executable's directory; pass `--plan` or reinstall |
| `check` requires administrator | Use an elevated PowerShell |
| TermService not running | `apply` starts it automatically; or `Start-Service TermService` |
| `qwinsta` shows no rdp-tcp listener | RDP is off or the service was not restarted; see "Prerequisites 2" |
| `resolve` fails without network | Add `--offline`, or place the PDB in `--sym-dir` / pass `--pdb` |
| `resolve` cannot write the symbol cache | Point `--sym-dir` at a writable directory (e.g. `%LOCALAPPDATA%\rdpmulti\sym`) |
| `apply` exits with code 2 | Not running as SYSTEM; use `psexec -s -h` or `Start-ScheduledTask -TaskName rdpmulti` |
| Cannot connect shortly after boot | The boot task is delayed 30 seconds; wait 30–60 seconds or start the task manually |
| Garbled Chinese in PowerShell 5.1 | Scripts decode executable output as UTF-8 explicitly; when capturing manually, set `[Console]::OutputEncoding=[Text.Encoding]::UTF8` first |
| No IME candidate window on a phone | RDP does not forward the input-method popup; enable the touch keyboard on the remote side or use a physical keyboard |

## Uninstall and restore

```powershell
# 1) Remove the program and the boot task
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Uninstall

# 2) Drop the in-memory patch (rebuild the service process)
Restart-Service TermService

# 3) If you created an account with the prepare script: delete it and restore firewall and RDP switches
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1 -Remove
```

Both scripts print a disclaimer and wait for Enter; add `-Yes` for automation. `-Remove` reads the account name from the state file, deletes only accounts created by the script, and reports any pre-existing account it left untouched.

`C:\ProgramData\rdpmulti\sym\termsrv.pdb` is the symbol cache (about 1.8 MB); delete it manually if you no longer need it.

## Build from source

Rust 1.80 or newer is required. Prebuilt packages are available on [Releases](https://github.com/31i45/rdpmulti/releases); build only if you prefer to compile yourself.

```powershell
cargo build --release     # target\release\rdpmulti.exe, about 410 KB, no runtime dependencies
cargo test                # 34 unit tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Repository layout:

```text
src/                 Library and main program (host / pe / plan / resolve / apply / check ...)
src/bin/symprobe.rs  Dev tool: enumerate PDB symbols
src/bin/disas.rs     Dev tool: disassemble and verify patch sites
scripts/             prepare-env.ps1 (environment setup / cleanup), install.ps1 (install / uninstall)
```

## Known limitations

- No multi-session for the same account (Windows session model).
- The patch must be re-applied after every TermService start; the boot task compensates, with a window of up to 30 seconds.
- Patch sites are determined dynamically from the **local binary and its symbols**, not from a hardcoded version table: symbols first, feature scanning as fallback, refusal when neither confirms.
- The Windows App on phones cannot show the remote IME candidate window; enable the touch keyboard or use a physical keyboard.

## License

MIT, see [LICENSE](LICENSE).
