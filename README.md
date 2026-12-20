# nemesiis-kuaigominer-2026

Indicators and detection rules for the CGSEC write-up "A 2019 Mining Botnet's Wallet in NemesIIS: a Worm and a Ransomware Delivery": https://cgsec.dev/research/nemesiis-kuaigominer-2026/. This repository holds the indicator list (`autohunt-iocs.csv`), six YARA rules (`yara/`) and seven Sigma rules (`sigma/`). The rules are experimental: the YARA rules were tested on public samples and on clean files as the write-up describes, and the Sigma rules have not been run against a SIEM, so test them before you rely on them. The indicators in the CSV are not defanged, so that tools can read them; the write-up shows the same indicators defanged, and none of them should be opened in a browser. No samples are included. Check the files with `sha256sum -c SHA256SUMS`.

Licences: the rules in `yara/` and `sigma/` are under the Detection Rule License (DRL) 1.1, see `LICENSE-RULES`.
`autohunt-iocs.csv` and this README are under Creative Commons Attribution 4.0 International (CC BY 4.0), see `LICENSE-DATA`; credit CGSEC.
