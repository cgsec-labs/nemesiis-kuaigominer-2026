import "pe"

rule Autohunt_Loader_dfsvc
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "NemesIIS Autohunt loader (iis.exe / dfsvc.exe / userinit.exe)"
        reference_sha256 = "533b3987c34319dedb77f5eab15badb4a8fb1f55f9c826ce09e78804dd860a7a"
        date = "2026-12-19"
    strings:
        $task  = ".NET Framework NGEN v3.5.30729.5420" ascii wide
        $mutex = "MicrosoftEdgeUpdate_mutex" ascii wide
        $skip  = "--skip-elevate" ascii wide
        $curl  = "cmd /c curl -s -u 123:123 -o " ascii wide
        $excl  = "try{Add-MpPreference -ExclusionPath '" ascii wide
        $post  = "/post.php" ascii wide
        $list1 = "/sys/abc.txt" ascii wide
        $list2 = "/sys/cba.txt" ascii wide
        $run   = "\\run.txt" ascii wide
        $pipe  = "\\\\.\\pipe\\%s\\pipe\\srvsvc" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        ( ($task and $skip) or 5 of them )
}

rule RNSMWARE_Locked_Ransomware
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "Ransomware delivered by the Autohunt loader on 2026-12-13 (.locked, RNSMWARE file marker)"
        reference_sha256 = "4a8002080f0c045d774aabe960d858d1cb034ecd9a6d895d2c500d713be12e04"
        date = "2026-12-19"
    strings:
        $magic   = "RNSMWARE" ascii
        $mutex   = "{3A8F2B71-5C4D-4E9A-8B2F-7D1E6C3A9B54}" ascii wide
        $note    = "!!!READ_ME_TO_RESTORE!!!.txt" ascii wide
        $hostkey = "_hostkey.dat" ascii wide
        $prog    = "_progress.dat" ascii wide
        $prev    = "NOTE_PREVIEW.txt" ascii wide
        $kmaster = "kMasterPub" ascii
        $dry     = "--dry-run" ascii wide
        $docker  = "docker ps -q > %TEMP%\\_c.txt" ascii wide
        $chacha  = "expand 32-byte k" ascii
        $blob    = "RSAFULLPRIVATEBLOB" wide
        $iis     = "inetsrv\\config\\applicationHost.config" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        ( ($magic and $hostkey and $chacha) or ($mutex) or 6 of them )
}

rule RNSMWARE_Locked_Encrypted_File
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "File encrypted by the RNSMWARE/.locked ransomware: 8-byte marker then a 256-byte RSA-wrapped key"
        date = "2026-12-19"
    condition:
        filesize > 264 and uint32be(0) == 0x524E534D and uint32be(4) == 0x57415245
}

rule Autohunt_Worm_Unpacked
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "NemesIIS Autohunt worm, builds that are not packed (sihosts.exe). The Themida-protected build rsvc.exe does not match on disk."
        reference_sha256 = "02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41"
        date = "2026-12-20"
    strings:
        // specific to this worm
        $s_banner = "NemesIIS Autohunt" ascii
        $s_ua     = "User-Agent: autohunt/1.0" ascii
        $s_post   = "/iispost.php" ascii
        $s_task   = "/c schtasks /create /tn WinDefUpdBoot /tr \"" ascii
        $s_mode   = "[mode] random country loop" ascii
        // shared with other NemesIIS exploit tools
        $g_probe  = "NEMESIIS-RCE:" ascii
        $g_hdr    = ",HttpContext.Current.Request.Headers(" ascii
        $g_start  = "System.Diagnostics.Process.Start(New System.Diagnostics.ProcessStartInfo(" ascii
        $g_const  = "#Const P=1" ascii
        $g_winsxs = "netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0." ascii
        $g_ipdeny = "www.ipdeny.com" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and
        2 of ($s_*) and 3 of ($g_*)
}

rule Autohunt_Loader_dfsvc_Header
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "Autohunt / KuaiGoMiner loader family by header, packed or not: fake Microsoft dfsvc.exe version resource plus the fixed PE timestamp 2019-11-24 08:24:20 UTC"
        reference_sha256 = "533b3987c34319dedb77f5eab15badb4a8fb1f55f9c826ce09e78804dd860a7a"
        date = "2026-12-20"
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        pe.machine == pe.MACHINE_AMD64 and
        pe.timestamp == 1574583860 and
        pe.version_info["OriginalFilename"] == "dfsvc.exe"
}

rule Autohunt_Worm_Memory
{
    meta:
        author = "CGSEC"
        license = "Detection Rule License (DRL) 1.1"
        description = "NemesIIS Autohunt worm, same strings as Autohunt_Worm_Unpacked with no file-type or size test, for scans of process memory and memory images. Matches the Themida-protected build rsvc.exe once it has unpacked itself. Tested on files and on one sandbox memory image, not on a live process."
        reference = "memory image of ee149a058f0bfc8c926888de0c80efe6ce600138437f60b26ef5ea8aa46de0d7 (Triage report 261214-cypqzsbw8s)"
        date = "2026-12-20"
    strings:
        // specific to this worm
        $s_banner = "NemesIIS Autohunt" ascii
        $s_ua     = "User-Agent: autohunt/1.0" ascii
        $s_post   = "/iispost.php" ascii
        $s_task   = "/c schtasks /create /tn WinDefUpdBoot /tr \"" ascii
        $s_mode   = "[mode] random country loop" ascii
        // shared with other NemesIIS exploit tools
        $g_probe  = "NEMESIIS-RCE:" ascii
        $g_hdr    = ",HttpContext.Current.Request.Headers(" ascii
        $g_start  = "System.Diagnostics.Process.Start(New System.Diagnostics.ProcessStartInfo(" ascii
        $g_const  = "#Const P=1" ascii
        $g_winsxs = "netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0." ascii
        $g_ipdeny = "www.ipdeny.com" ascii
    condition:
        2 of ($s_*) and 3 of ($g_*)
}
