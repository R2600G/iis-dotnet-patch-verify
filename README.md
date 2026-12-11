# nemesiis-iis-patch-verify

Read-only PowerShell check that verifies the fixes for **CVE-2026-142748 (NemesIIS)** and **CVE-2026-105519** are not only installed but **active**, and writes a short HTML report.

> **Installed is not the same as protected.** On a busy IIS server the December .NET update is reported as installed while the vulnerable `System.Web.dll` stays on disk and in memory until the machine restarts. Most "is the KB present?" checks report these servers as fixed. This script does not.

---

## What it checks

| | CVE-2026-142748 "NemesIIS" | CVE-2026-105519 |
|---|---|---|
| Component | ASP.NET runtime compilation, .NET Framework | Internet Information Services (IIS) |
| Impact | Unauthenticated RCE with a single HTTP request (CVSS 9.8) | Unauthenticated access-restriction bypass in ASP.NET Forms-authenticated apps (Critical) |
| Fix | .NET Framework security update, 2026-12-08 | Out-of-band Windows update, 2026-12-10 |
| Exploited | Yes (CISA KEV, 2026-12-09) | Yes |
| How the script decides | Build of every `System.Web.dll` copy on disk, plus install record and restart proof | Install record of the out-of-band KB, plus restart proof |

The two fixes are independent: a server patched for NemesIIS can still be vulnerable to CVE-2026-105519, and the reverse.

## How the verdict is reached

**1. File evidence (NemesIIS).** Every copy of `System.Web.dll` is read and compared with the first fixed build for that OS and .NET line: .NET 4.x and 3.5, 64-bit, 32-bit and both GACs. A single copy below the fixed build means vulnerable. An expected copy that cannot be found or read blocks a green result.

**2. Install evidence.** The required KB is matched strictly to the installed OS and .NET line and looked up in four independent sources, because each one alone misses updates on some systems:

| Source | Why it is used |
|---|---|
| `Get-HotFix` (QFE) | Fast, but date only and known to miss some .NET / CBS updates |
| CBS package registry | Shows `Installed` vs `Install Pending` |
| Windows Update history | Exact time of the install operation |
| Setup event log | "Restart required" and "Installed" events with timestamps |

Offering (parent) KBs such as KB5139772 are shown but never counted as proof.

**3. Restart proof.** A fix counts as active only when a restart after the install is proven: last boot later than the last trace of the install, or the package completing during that restart. A date without a time of day is never compared with a boot on the same day. Pending-restart flags (CBS, Windows Update) and IIS worker processes that started before the install finished are taken into account.

**Rule: green requires all of the above.** Any doubt, including a failed evidence source, gives *Check manually* rather than *Patched*.

## Statuses

| Status | Meaning | Action |
|---|---|---|
| **Not patched** | Vulnerable file on disk and the required KB is missing, or no fix exists for the OS (Server 2012 / 2012 R2) | Patch and restart; isolate if no fix exists |
| **Installed - restart required** | Update present but not yet active. **Still vulnerable.** | Restart |
| **Check manually** | Evidence incomplete or OS / .NET line outside the baseline. See *Why* and *Collection issues* | Investigate, usually restart and re-run |
| **Patched** | Fixed build on every copy, every required KB installed, restart after install proven, nothing pending | None for patching (see *Patched is not clean*) |
| **Unreachable** | Remote connection failed | Fix WinRM or run locally |
| **N/A** | CVE-2026-105519 only: IIS is not installed | None |

**Fix active since** shows when the NemesIIS fix became active (the restart, not the install). It is shown in amber when IIS is present and the fix became active only after exploitation began (first attempts recorded 2026-12-08, about 23:24 UTC).

## Requirements

- Windows PowerShell 3.0 or later (Windows Server 2012 and up). PowerShell 7 is not required.
- Run **elevated** (Run as administrator). Without elevation some evidence cannot be read and the report says so.
- Remote use: WinRM / PowerShell Remoting enabled on the targets.

## Usage

**Double-click (single machine):** `Check-IIS-CVE-2026-142748-105519.cmd`
The launcher asks for elevation, runs the check, saves the report next to the file and opens it.

**PowerShell, local machine:**
```powershell
powershell -ExecutionPolicy Bypass -File .\Check-IIS-CVE-2026-142748-105519.ps1
```

**Many servers, one consolidated report:**
```powershell
.\Check-IIS-CVE-2026-142748-105519.ps1 -ComputerName (Get-Content .\servers.txt) -ReportPath C:\Reports\iis-cve.html
```

**RMM / SCCM / scheduled task:**
```powershell
.\Check-IIS-CVE-2026-142748-105519.ps1 -ExitCode -NoOpen
```

**Export for further processing:**
```powershell
.\Check-IIS-CVE-2026-142748-105519.ps1 -NoOpen -PassThru | Export-Csv .\result.csv -NoTypeInformation
```

| Parameter | Description |
|---|---|
| `-ComputerName` | Targets to check over PowerShell Remoting. Omit for the local machine. |
| `-ReportPath` | HTML report path. Default: current folder, `IIS-CVE-2026-142748-105519_<yyyyMMdd_HHmm>.html` |
| `-NoOpen` | Do not open the report in a browser |
| `-PassThru` | Also return the results as objects |
| `-ExitCode` | Exit with **2** (vulnerable), **1** (could not be verified) or **0** (all patched); implies `-NoOpen` |

Times in the report are in 24-hour format and in each machine's own time zone (EC2 instances often run in UTC).

## Coverage

### CVE-2026-142748 (NemesIIS) - .NET Framework update, 2026-12-08

| OS | .NET | KB | First fixed `System.Web.dll` |
|---|---|---|---|
| Server 2016 / Win10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016 / Win10 1607 | 3.5, 4.6.2-4.7.2 | KB5134786 (OS cumulative update) | 4.7.4152.0 / 2.0.50727.8990 |
| Server 2019 / Win10 1809 | 3.5 + 4.8 | KB5137289 | 4.8.4813.0 / 2.0.50727.9077 |
| Server 2019 / Win10 1809 | 3.5 + 4.7.2 | KB5137290 | 4.7.4152.0 / 2.0.50727.9077 |
| Server 2022 | 3.5 + 4.8 | KB5137287 | 4.8.4813.0 / 2.0.50727.9192 |
| Server 2022 | 3.5 + 4.8.1 | KB5137284 | 4.8.9366.0 / 2.0.50727.9192 |
| Win10 21H2 / 22H2 | 3.5 + 4.8 | KB5137288 | 4.8.4813.0 / 2.0.50727.9192 |
| Win10 21H2 / 22H2 | 3.5 + 4.8.1 | KB5137285 | 4.8.9366.0 / 2.0.50727.9192 |
| Server 2025, Win11 24H2 / 25H2 | 3.5 + 4.8.1 | KB5137282 | 4.8.9366.0 / 2.0.50727.9192 |
| Win11 23H2 | 3.5 + 4.8.1 | KB5137286 | 4.8.9366.0 / 2.0.50727.9192 |
| Win11 26H1 | 4.8.1 / 3.5 | KB5137297 / KB5138063 | 4.8.9366.0 / 2.0.50727.9192 |
| Win11 26H2 | 3.5 + 4.8.1 | KB5137299 | 4.8.10011.0 / 2.0.50727.9192 |
| Server 2012 / 2012 R2 | any | **No update published** | reported as *Not patched* |

### CVE-2026-105519 - out-of-band Windows update, 2026-12-10

| OS | KB | Hotpatch KB |
|---|---|---|
| Server 2025 | KB5143580 | KB5143588 |
| Server 2022 | KB5143584 | - |
| Server 2019 / Win10 1809 | KB5143582 | - |
| Server 2016 / Win10 1607 | KB5143581 | - |
| Win11 24H2 / 25H2 / 26H2 | KB5143579 | KB5143587 |
| Win11 26H1 | KB5143578 | - |
| Win10 21H2 / 22H2 | KB5143583 | - |

Hotpatch KBs are treated as active without a restart.

## Validation

| Item | Method |
|---|---|
| KB mapping, CVE-2026-142748 | Checked against the MSRC Security Update Guide entry (revision 2.1) |
| Fixed builds, Server 2019 + .NET 4.8 | Checked against Microsoft's file list for KB5137289 |
| Fixed builds, all lines | Match the MSRC-derived table of [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) |
| Server 2022 + .NET 4.8 | Field test, full cycle: *Not patched* -> install without restart -> *Installed - restart required* -> restart -> *Patched* (4.8.4813.0) |
| Server 2019 + .NET 4.8 | Field test: *Patched* (4.8.4813.0) |
| Windows 11 26H2 | Field test: *Patched* (4.8.10011.0) |
| KB mapping, CVE-2026-105519 | Third-party summaries of Microsoft's out-of-band guidance; not yet checked against MSRC directly |

Before fleet-wide use, run the script on one machine of each type you operate and confirm the result matches what you know about that machine.

## Limitations

- **Patch state only.** The script does not look for signs of exploitation.
- **CVE-2026-105519 is checked by KB and restart, not by file or build.** The fixed OS builds are not confirmed for every Windows version.
- **Supersedence.** Once a later monthly update replaces the December KBs (January 2027 onward), machines without a December install record show *Check manually*. Add the new KBs to the mapping before reuse.
- **Exposure is approximated.** Whether ASP.NET is enabled per site or application pool is not evaluated, and ASP.NET hosted outside IIS (`w3wp.exe`) is not covered by the worker-process check. IIS install time is taken from the creation time of `C:\inetpub`.
- **Not covered:** CVE-2026-145705 (iis2bleed), fixed by the Windows cumulative update.

## Patched is not clean

Both vulnerabilities were exploited before and after the fixes were released. Attackers were observed searching web roots for `machineKey` and connection strings, and stolen ASP.NET machine keys allow re-entry through ViewState deserialization **after** patching.

For any internet-facing IIS server whose fix became active after 2026-12-08 (amber in *Fix active since*):

1. Review IIS logs since 2026-12-08 for anomalous requests.
2. Look for new or modified `.aspx` / `.ashx` files in web roots and new assemblies in *Temporary ASP.NET Files*.
3. Look for unexpected child processes of `w3wp.exe` (`cmd.exe`, `powershell.exe`, `certutil.exe`) in your EDR.
4. Rotate ASP.NET machine keys and every secret the application pool can read.
5. If indicators are found, isolate the server and treat it as compromised; patching alone does not remove an intruder.

## Safety

The script is read-only. It reads registry values, file versions, the update history, the Setup event log and the process and service lists. It does not install, remove, restart or change anything, does not scan for updates and makes no network connections. The only file it writes is the HTML report, on the machine where it is started.

The `.cmd` launcher runs PowerShell with `-ExecutionPolicy Bypass`. Some EDR products alert on this pattern; for managed fleets prefer running the `.ps1` through your EDR or RMM tooling.

## References

- [MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [MSRC: Customer guidance for the out-of-band IIS security update, CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [.NET Framework December 2026 cumulative update release notes](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)
- [KB5137289 (Server 2019, .NET 3.5 and 4.8)](https://support.microsoft.com/help/5137289)

## Changelog

| Version | Date | Changes |
|---|---|---|
| 1.0.0 | 2026-12-11 | First public release: NemesIIS and CVE-2026-105519, restart proof from four evidence sources, HTML report |

## License and disclaimer

Released under the MIT License. Provided as is, without warranty of any kind. Results depend on the accuracy of the published fix data and on what each machine records; always confirm critical findings independently.
