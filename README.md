# NemesIIS / KuaiGoMiner 2026: indicators, detection rules and an IIS defence checker

Companion data for the CGSEC write-up
**[A 2019 Mining Botnet's Wallet in NemesIIS: a Worm and a Ransomware Delivery](https://cgsec.dev/research/nemesiis-kuaigominer-2026/)**.

The write-up explains what each indicator is and how far the evidence goes. This repository holds the machine-readable parts. No samples are included.

`gunlib-iocs.csv` covers a second, separate operator that the write-up does not describe. See [A second operator: GUNLIB](#a-second-operator-gunlib).

## Contents

| Path | What it is |
|---|---|
| `autohunt-iocs.csv` | 142 indicators: file hashes, domains, addresses, URLs, paths, task names and wallet strings |
| `gunlib-iocs.csv` | 157 indicators for a second operator, the GUNLIB mining worm and its PowerShell ransomware |
| `yara/nemesiis_autohunt.yar` | Six YARA rules |
| `sigma/` | Twelve Sigma rules, one per file |
| `tools/Test-IisChildProcessBlock.ps1` | Checks whether an IIS server can block child processes of `w3wp.exe`, and turns the block on or off |
| `SHA256SUMS` | Checksums of the files in this repository |
| `LICENSE-RULES`, `LICENSE-DATA`, `LICENSE-TOOLS` | Licence texts |

## Status: experimental

- **YARA:** tested on the public samples and on clean files. No rule matched any of 20,325 files from a clean Windows Server 2022 installation, 17,963 files in a Linux container, or three common installers and the 946 files extracted from them.
- **Sigma:** not yet run against a SIEM. Test and tune the rules before you alert on them.
  - Rules 08 to 12 were tested on Sysmon, Security and IIS logs from five lab boots, with our own small matcher. Two loader builds ran in four of them, and each rule matched in at least one. None matched in the fifth, where every loader was blocked, or on eight harmless lookalikes we wrote. False alarms on a busy network are not measured.
- **Checker script:** tested in a lab on Windows Server 2022 with .NET Framework 4.8 only. Not tested with SharePoint or Exchange.

## Indicators

`autohunt-iocs.csv` has six columns: `type`, `indicator`, `note`, `source`, `action`, `status`.

- `source` names who reported the indicator, or the public record it comes from.
- `action` suggests a use: block, sweep, hunt or track. The three actor contact identifiers are marked "match only, do not contact".
- `status` says whether the indicator was reported before, is public data only, or is first described in the write-up.

The indicators are **not defanged**, so that tools can read them. Do not open them in a browser. The write-up shows the same indicators defanged.

### A second operator: GUNLIB

`gunlib-iocs.csv` has the same six columns. It covers a mining worm that calls itself GUNLIB and the PowerShell ransomware it has carried since 22 December 2026. We found no file, server, wallet or code shared with the operator of the write-up.

Four reports describe this kit, and the file builds on them:

- MessFreeSecurity (WeChat, in Chinese; [repost on cn-sec](https://cn-sec.com/archives/5666749.html)) (13 and 14 December): the first seed address, the launcher, the kit's file names and its first mining wallet.
- Previdian, [NemesIIS a Week On](https://blog.previdian.com/nemesiis-cve-2026-142748-mining-worm/) (15 December): the mining worm, its launcher, the `WinDefendUpdate` task, two mutexes and the operator's records.
- iZOOlogic, [Open Directory, Open Season](https://izoologic.com/threat-advisory/open-directory-open-season-how-one-operators-mistake-exposed-a-145-country-nemesiis-worm/) (17 December): the worm, its servers and its first mining wallet.
- Cyfar, [NemesIIS Worm Ransomware: Intact Files Until December 25th](https://cyfar.ca/engagements/nemesiis-worm-ransomware-intact-files-until-december-25th) (28 December): eight ransomware versions of 22 to 25 December, the key file on disk and a decryptor.

What the file adds is the kit's state from 26 to 31 December:

- **Servers:** one more address, the host name `s5`, and HTTPS on port 8443.
- **Encrypted files:** extension `.HappyQQ`, with notes `!RANSOM!.txt` and `!RANSOM!.html`.
- **Key handling:** versions first seen on URLhaus from 29 December write no key file (the first we hold is `7028eb4d`; read from its code). In our runs of two 30 December versions no key file existed, and the key was in the `/RKEY-` request and the `/rkey.tsv` reply from the server. A key file left by an older version was read, reused and deleted.
- **Persistence:** a Run value `NemesiWorm` and an `AppInit_DLLs` entry.
- **Renamed traces:** new mutex names, new status requests, a random worm port in place of 8090.
- **A second web attack (scripts first seen from 29 December):** SQL injection in a login form at `/Login/CheckLogin`, after which SQL Server writes the web shell `px3.aspx` into the web root. It does not use CVE-2026-142748. The kit calls the target Learun, a .NET framework; we could not identify the affected products and did not reproduce the injection.
- **Movement over file shares (30 and 31 December):** a copy of the worm over `C$`, then a remote scheduled task `NemesiWorm`, or a copy in a Startup folder when the task fails. The code we read holds no password list and no SMB exploit.
- **A restart page (30 and 31 December):** `wmrev.aspx` in a web root restarts the kit when a visitor requests it.
- **Lists the kit asks its servers for:** 19 file names. We hold none of them.
- **Hashes:** 100 files of the kit, every one we hold. 88 of them are in no report we found; the other 12 are marked `previously reported`.

`status` has three kinds of value in this file:

- `previously reported`: in one of the three reports above.
- `public data, not in a vendor report we found`: a hash that URLhaus records and no report lists.
- `not in a report we found (<date>)`: first described here. The date is the day we checked the reports.

How far the evidence goes:

- **Hashes** are the files we hold. Each was checked against its hash.
- **Rows that cite a lab run** were observed in an offline virtual machine with no network, in runs of ransomware versions first seen on 28 and 30 December.
- **Rows that cite a static read** come from the scripts' code and were not observed running.
- **Servers** were never contacted. They are listed from the scripts, the reports above and URLhaus records.

The kit has changed daily, so expect these indicators to age quickly.

## YARA rules

| Rule | Matches |
|---|---|
| `Autohunt_Loader_dfsvc` | The loader, by its strings. Misses UPX-packed builds. |
| `Autohunt_Loader_dfsvc_Header` | The loader, packed or not, by its copied `dfsvc.exe` version resource and its fixed PE timestamp. |
| `Autohunt_Worm_Unpacked` | The worm as a file, when it is not packed. |
| `Autohunt_Worm_Memory` | The worm's strings with no file tests, for process memory and memory images. Tried on files and one sandbox memory image, not on a live process. |
| `RNSMWARE_Locked_Ransomware` | The ransomware. |
| `RNSMWARE_Locked_Encrypted_File` | A file the ransomware has encrypted. |

The rule file imports YARA's `pe` module.

```
yara -r yara/nemesiis_autohunt.yar /path/to/scan
```

## Sigma rules

| File | Detects | Log source | Level |
|---|---|---|---|
| `01_…` | The IIS worker process starting a download or script tool | process creation | high |
| `02_…` | A `certutil` URL-cache download to a temp folder | process creation | high |
| `03_…` | Creation of the tasks `WinDefUpd` or `WinDefUpdBoot` | process creation | critical |
| `04_…` | Hidden, encoded PowerShell started through `cmd start /b` | process creation | medium |
| `05_…` | The ransomware's commands before it encrypts | process creation | critical |
| `06_…` | The ransomware's files | file event | critical |
| `07_…` | A non-system process opening `PhysicalDrive0` with write access | file access | high |
| `08_…` | A task with Microsoft Edge's update task name, created for a program outside the Edge folder | process creation | high |
| `09_…` | `SyncHost.exe` written to an `images` folder | file event | critical |
| `10_…` | `PNP_<number>.exe` started from a Temp folder | process creation | critical |
| `11_…` | `ftp.exe` running the script `ftpdl.txt` | process creation | critical |
| `12_…` | The loader requested from an IIS website | IIS log | critical |

Rules 08 to 12 cover the loader:

- Rules 09 to 12 rest on names the attacker can change. They cover builds seen since 16 December 2026; rule 10 covers only the loader builds of 19, 24 and 27 December and ransomware build D.
- Rules 03 and 08 match the attempt to create a task, even if Windows refuses it.
- Rule 12: status 200 means your server handed out the loader and is probably infected. Any other status means a computer asked for it.

Rule 07 needs telemetry that records opens of the raw disk device with the access requested, such as an EDR file-open event. It also fires on software protected with Themida/WinLicense and on disk imaging tools.

## Checker script

NemesIIS needs the IIS worker process to start a compiler. Windows has a setting that blocks child processes of `w3wp.exe`, but it covers every site on the server and breaks sites that compile their own pages. The script shows which sites would break before you turn it on. The tests behind it are in **[Hardening IIS Against NemesIIS: Three Built-in Defences, Tested](https://cgsec.dev/research/hardening-iis-against-nemesiis/)**.

Run it from an elevated PowerShell window:

| Command | What it does |
|---|---|
| `.\Test-IisChildProcessBlock.ps1` | Reports each application as Candidate, Review or Not ready. Changes nothing |
| `… -Audit` | Logs what would be blocked, blocks nothing |
| `… -ShowAudit` | Shows what was logged, by application pool |
| `… -Enable` | Turns the block on. Refuses if any application is not a Candidate, unless you add `-Force` |
| `… -Disable` | Turns block and audit off |

Restart IIS after each change; the script does not do it. When you turn the block on, also clear the `Temporary ASP.NET Files` folders, because pages compiled earlier keep running. If you suspect a compromise, copy the folders first.

**Limits:**

- Install Microsoft's December 2026 updates first. The block does not replace them.
- It does not stop code that already runs inside `w3wp.exe`, or an attacker who holds stolen machine keys.
- In our test, a classic CGI program still started with the block on. `-ShowAudit` does not show it; the Security log does, as event 4688, if process-creation auditing is on.

## Verify the files

```
sha256sum -c SHA256SUMS
```

## Licences

- The rules in `yara/` and `sigma/` are under the Detection Rule License (DRL) 1.1, see `LICENSE-RULES`.
- The script in `tools/` is under the MIT licence, see `LICENSE-TOOLS`.
- `autohunt-iocs.csv` and this README are under Creative Commons Attribution 4.0 International (CC BY 4.0), see `LICENSE-DATA`. Credit CGSEC.

## Corrections

Corrections and new findings are recorded in the Updates section of the write-up, which also gives the contact address.

- **21 December 2026:** removed `dc1d54dab6ec8c00f70137927504e4f222c8395f10760b6beecfcfa94e08249f` from `autohunt-iocs.csv`. It is a harmless 1 KB web page that a sandbox saved under the worm's file name, and it was listed as a worm build in error. If you loaded the earlier file into a blocking tool, remove this hash.
- **21 December 2026:** added `4d5708a0dc9c77e74458cf9b34adeb5ff6eddcdc3cc6474489c02b9a5834aada`, a worm build with a PE timestamp of 11 December that we read from a public sandbox memory image after publication.
- **26 December 2026:** added 11 indicators: ransomware builds B and C and the protected form of C, two loader builds, two worm builds, PrintNotifyPotato, `my.robifirex.com`, loader file names and the XenoRAT task name. Reworded `103.151.53.149`: it is probably another victim (inference).
- **26 December 2026:** added Sigma rules 08 to 12, which cover the loader. No earlier rule changed.
- **26 December 2026:** added seven worm builds and one loader build, first seen between 16 and 25 December.
- **28 December 2026:** added 5 indicators: a loader build of 27 December that collects AI service keys, its report address and its list file, ransomware build D and a worm build of 27 December. Rule 10 now also matches the file name ransomware build D uses. The `cliudbet.com` row now credits Microsoft's Defender rule, which held the domain by 17 December.
- **30 December 2026:** added `gunlib-iocs.csv`, 102 indicators for a second, separate operator (the GUNLIB mining worm and its PowerShell ransomware). No row in `autohunt-iocs.csv` and no rule changed.
- **30 December 2026:** corrected three rows of `gunlib-iocs.csv` and the key-handling line above. They said the ransomware keeps no key file "from 29 December" and that "the 29 Dec version deletes it". That date came from a note in the code. What we hold is a version first seen on 29 December that writes no key file (read, not run) and two 30 December versions in which we observed it. Also added 32 hashes of versions first seen from 27 to 30 December, and a credit to MessFreeSecurity, whose reports of 13 and 14 December predate the two we had cited.
- **31 December 2026:** added eight file hashes to `gunlib-iocs.csv` that Cyfar published (seven ransomware scripts and one file-server script), marked `previously reported`. The file now lists all 95 files of the kit we hold. No other row changed.
- **31 December 2026:** added five file hashes first seen on URLhaus on 30 and 31 December: two ransomware scripts and three worm scripts. The two ransomware scripts were read and not run; their key handling, encryption and unlock code is the same as in `3b620b83`. The file now lists 100 files.
- **1 January 2027:** added 10 rows to `gunlib-iocs.csv` from an offline read of the scripts first seen up to 31 December: the second web attack, movement over file shares (task `NemesiWorm`, `NemesiWorm.ps1` in a Startup folder), the restart page `wmrev.aspx` and its heartbeat file, 22 worm status requests and 19 list names. Five of the list names were reported by MessFreeSecurity; the other rows are in no report we found. No hash and no rule changed.
- **1 January 2027:** added Previdian's report of 15 December to the credits above and to the source of three rows (`mirrors.txt`, the `WinDefendUpdate` task, the `NemSrvV1` mutex). We had missed it. No indicator changed.
