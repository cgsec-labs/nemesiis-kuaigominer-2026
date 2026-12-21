# NemesIIS / KuaiGoMiner 2026: indicators and detection rules

Companion data for the CGSEC write-up
**[A 2019 Mining Botnet's Wallet in NemesIIS: a Worm and a Ransomware Delivery](https://cgsec.dev/research/nemesiis-kuaigominer-2026/)**.

The write-up explains what each indicator is and how far the evidence goes. This repository holds the machine-readable parts. No samples are included.

## Contents

| Path | What it is |
|---|---|
| `autohunt-iocs.csv` | 113 indicators: file hashes, domains, addresses, URLs, paths, task names and wallet strings |
| `yara/nemesiis_autohunt.yar` | Six YARA rules |
| `sigma/` | Seven Sigma rules, one per file |
| `SHA256SUMS` | Checksums of the files above |
| `LICENSE-RULES`, `LICENSE-DATA` | Licence texts |

## Status: experimental

- **YARA:** tested on the public samples and on clean files. No rule matched any of 20,325 files from a clean Windows Server 2022 installation, 17,963 files in a Linux container, or three common installers and the 946 files extracted from them.
- **Sigma:** not yet run against a SIEM. Test and tune the rules before you alert on them.

## Indicators

`autohunt-iocs.csv` has six columns: `type`, `indicator`, `note`, `source`, `action`, `status`.

- `source` names who reported the indicator, or the public record it comes from.
- `action` suggests a use: block, sweep, hunt or track. The three actor contact identifiers are marked "match only, do not contact".
- `status` says whether the indicator was reported before, is public data only, or is first described in the write-up.

The indicators are **not defanged**, so that tools can read them. Do not open them in a browser. The write-up shows the same indicators defanged.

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

Rule 07 needs telemetry that records opens of the raw disk device with the access requested, such as an EDR file-open event. It also fires on software protected with Themida/WinLicense and on disk imaging tools.

## Verify the files

```
sha256sum -c SHA256SUMS
```

## Licences

- The rules in `yara/` and `sigma/` are under the Detection Rule License (DRL) 1.1, see `LICENSE-RULES`.
- `autohunt-iocs.csv` and this README are under Creative Commons Attribution 4.0 International (CC BY 4.0), see `LICENSE-DATA`. Credit CGSEC.

## Corrections

Corrections and new findings are recorded in the Updates section of the write-up, which also gives the contact address.

- **21 December 2026:** removed `dc1d54dab6ec8c00f70137927504e4f222c8395f10760b6beecfcfa94e08249f` from `autohunt-iocs.csv`. It is a harmless 1 KB web page that a sandbox saved under the worm's file name, and it was listed as a worm build in error. If you loaded the earlier file into a blocking tool, remove this hash.
- **21 December 2026:** added `4d5708a0dc9c77e74458cf9b34adeb5ff6eddcdc3cc6474489c02b9a5834aada`, a worm build with a PE timestamp of 11 December that we read from a public sandbox memory image after publication.
