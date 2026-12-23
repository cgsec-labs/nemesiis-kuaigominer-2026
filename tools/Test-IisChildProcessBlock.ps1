<#
.SYNOPSIS
  Checks whether an IIS server can use Windows' "Do not allow child processes" setting on w3wp.exe, and turns it on or off.
.DESCRIPTION
  With no switch the script only reads. It lists every IIS application and says whether the block is likely to break it.
  The setting goes by file name, so it covers EVERY application pool on the server. It reaches a worker process only when
  that process starts, so recycle the pools or run iisreset after a change. This script never restarts IIS itself.
  Pages that are already compiled keep running after the block, and so would a web shell compiled earlier. Stop IIS, clear the
  "Temporary ASP.NET Files" folders under Framework and Framework64, and start IIS again, both at the start of the audit period
  and when you turn the block on. Otherwise breakage shows up later. If you suspect a compromise, copy the folders first as
  evidence. This script does not clear them.
  CGI note: the block stops a process that w3wp.exe starts under its own identity. In our test IIS still started a CGI program
  under another account (IUSR) while the block was on. The setting's own log (Microsoft-Windows-Security-Mitigations/KernelMode,
  which -ShowAudit reads) recorded neither an audit nor a block event for it. The Security log did record the start, as event
  4688, with process-creation auditing on. Treat this setting as one extra layer and not as a security boundary.
  This does not replace the December 2026 security updates. It does not stop code that already runs inside w3wp.exe, or an
  attacker who holds stolen ASP.NET machine keys.
  Tested on Windows Server 2022 with .NET Framework 4.8 only.
.EXAMPLE
  .\Test-IisChildProcessBlock.ps1              # read-only report
  .\Test-IisChildProcessBlock.ps1 -Audit       # log what would be blocked, block nothing
  .\Test-IisChildProcessBlock.ps1 -ShowAudit   # what was logged, by application pool
  .\Test-IisChildProcessBlock.ps1 -Enable      # block (refuses if an application is not a candidate; -Force overrides)
  .\Test-IisChildProcessBlock.ps1 -Disable     # turn block and audit off
.NOTES
  CGSEC. MIT licence, see LICENSE-TOOLS.
#>
[CmdletBinding(DefaultParameterSetName='Report',SupportsShouldProcess)]
param(
  [Parameter(ParameterSetName='Audit',Mandatory)][switch]$Audit,
  [Parameter(ParameterSetName='ShowAudit',Mandatory)][switch]$ShowAudit,
  [Parameter(ParameterSetName='ShowAudit')][datetime]$Since=(Get-Date).AddDays(-7),
  [Parameter(ParameterSetName='Enable',Mandatory)][switch]$Enable,
  [Parameter(ParameterSetName='Enable')][switch]$Force,
  [Parameter(ParameterSetName='Disable',Mandatory)][switch]$Disable
)
$ErrorActionPreference='Stop'
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){ throw 'Run this from an elevated PowerShell window.' }
$adminDll="$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
if(-not (Test-Path $adminDll)){ throw 'IIS management files were not found. Is IIS installed?' }

function Get-ConfiguredState {
  $c=(Get-ProcessMitigation -Name w3wp.exe).ChildProcess
  $block= if($c){"$($c.DisallowChildProcessCreation)"}else{'NOTSET'}; $aud= if($c){"$($c.Audit)"}else{'NOTSET'}
  [pscustomobject]@{Block=$block;Audit=$aud}
}
function Get-AppReport {
  Add-Type -Path $adminDll
  $sm=New-Object Microsoft.Web.Administration.ServerManager
  $pages='.aspx','.ascx','.master','.ashx','.asmx','.svc','.cshtml','.vbhtml','.asax'
  $allRoots=@($sm.Sites | ForEach-Object { $_.Applications } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.VirtualDirectories['/'].PhysicalPath).TrimEnd('\') })
  foreach($site in $sm.Sites){ foreach($app in $site.Applications){
    $root=[Environment]::ExpandEnvironmentVariables($app.VirtualDirectories['/'].PhysicalPath).TrimEnd('\')
    $pool=$sm.ApplicationPools[$app.ApplicationPoolName]; $clr= if($pool){$pool.ManagedRuntimeVersion}else{'?'}
    $bad=@(); $review=@(); $note=@()
    # programs IIS itself starts for this application
    try {
      $cfg=$sm.GetWebConfiguration($site.Name,$app.Path)
      $h=$cfg.GetSection('system.webServer/handlers')
      $exec=([int]$h['accessPolicy'] -band 4) -ne 0
      foreach($e in $h.GetCollection()){
        $mod=[string]$e['modules']; $sp=[string]$e['scriptProcessor']
        if($mod -match 'FastCgiModule' -and $sp){ $bad+="FastCGI handler '$($e['name'])' starts $sp" }
        elseif($mod -match '^CgiModule$' -and $sp){ $review+="CGI handler '$($e['name'])' starts $sp (see CGI note in the help)" }
        elseif($mod -match '^CgiModule$' -and $exec){ $review+="CGI programs are allowed to run (see CGI note in the help)" }
      }
    } catch { $review+="IIS configuration could not be read: $($_.Exception.InnerException.Message)" }
    if(-not (Test-Path -LiteralPath $root)){ $review+='site folder could not be read' }
    else {
      $wc=Join-Path $root 'web.config'
      if(Test-Path -LiteralPath $wc){ try { [xml]$x=Get-Content -LiteralPath $wc -Raw
        foreach($n in $x.SelectNodes("//*[local-name()='aspNetCore']")){
          if("$($n.hostingModel)" -eq 'inprocess'){ $review+='ASP.NET Core in-process: check with audit' } else { $bad+='ASP.NET Core out-of-process: IIS starts the application as a child process' } } } catch { $review+='web.config could not be parsed' } }
      if($clr){ # managed pool
        $pc=Join-Path $root 'PrecompiledApp.config'
        if(Test-Path -LiteralPath $pc){
          if((Get-Content -LiteralPath $pc -Raw) -match 'updatable\s*=\s*"false"'){ $note+='precompiled, non-updatable' } else { $bad+='precompiled but updatable: pages still compile on the server' }
        } else {
          $skip=@($allRoots | Where-Object { $_ -ne $root -and $_.StartsWith("$root\",[StringComparison]::OrdinalIgnoreCase) })
          $dirs=@($root)+@($app.VirtualDirectories | Where-Object { $_.Path -ne '/' } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) })
          $denied=$null
          $hit=Get-ChildItem -LiteralPath $dirs -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable denied |
            Where-Object { $f=$_; ($pages -contains $f.Extension.ToLower() -or $f.DirectoryName -match '\\App_Code(\\|$)') -and -not ($skip | Where-Object { $f.FullName.StartsWith("$_\",[StringComparison]::OrdinalIgnoreCase) }) } | Select-Object -First 1
          if($hit){ $bad+="compiles on the server (for example $($hit.Name))" } else { $note+='no ASP.NET pages found' }
          if($denied){ $review+='some folders could not be read' }
        }
      } else { $note+='no managed code in the pool' }
    }
    $verdict= if($bad){'Not ready'}elseif($review){'Review'}else{'Candidate'}
    [pscustomobject]@{Site=$site.Name;App=$app.Path;Pool=$app.ApplicationPoolName;Verdict=$verdict;Why=(@($bad)+@($review)+@($note)) -join '; '}
  } }
}
function Get-ServerWarning {
  if(Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'){ 'Exchange Server is installed: this block has not been tested with it.' }
  if(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^1[4-9]\.0$' }){ 'SharePoint appears to be installed: this block has not been tested with it.' }
}
$restart='Recycle the application pools or run iisreset: only worker processes started from now on get the new setting.'
switch($PSCmdlet.ParameterSetName){
  'Report' {
    $s=Get-ConfiguredState; Write-Host "Setting for w3wp.exe: block=$($s.Block) audit=$($s.Audit)"
    foreach($p in Get-Process w3wp -ErrorAction SilentlyContinue){ $m=(Get-ProcessMitigation -Id $p.Id).ChildProcess; Write-Host "  running worker process $($p.Id): block=$($m.DisallowChildProcessCreation) audit=$($m.Audit)" }
    Get-ServerWarning | ForEach-Object { Write-Warning $_ }
    Get-AppReport
    Write-Host "'Candidate' means no known reason for it to break. An application can still start programs from its own code, so use -Audit before -Enable."
  }
  'Audit' { if($PSCmdlet.ShouldProcess('w3wp.exe','Log child processes without blocking them')){ Set-ProcessMitigation -Name w3wp.exe -Enable AuditChildProcess -Disable DisallowChildProcessCreation; $s=Get-ConfiguredState; if($s.Audit -ne 'ON'){ throw "Audit was not switched on (audit=$($s.Audit))." }; Write-Host "Audit is on. $restart" } }
  'ShowAudit' {
    $ev=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Security-Mitigations/KernelMode';Id=3,4;StartTime=$Since} -ErrorAction SilentlyContinue
    $rows=foreach($e in $ev){ $d=@{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
      if($d.ProcessPath -notmatch '\\w3wp\.exe$'){ continue }
      $pool= if($d.ProcessCommandLine -match '-ap "([^"]+)"'){$matches[1]}else{'?'}
      [pscustomobject]@{Pool=$pool;Result=$(if($e.Id -eq 3){'would be blocked'}else{'blocked'});Program=(Split-Path $d.ChildImagePathName -Leaf)} }
    if($rows){ $rows | Group-Object Pool,Result,Program | ForEach-Object { [pscustomobject]@{Pool=$_.Group[0].Pool;Result=$_.Group[0].Result;Program=$_.Group[0].Program;Count=$_.Count} } | Sort-Object Pool,Program }
    else { Write-Host "No child process of w3wp.exe was logged since $Since. This only means something if audit was on and the sites were used." }
  }
  'Enable' {
    $w=@(Get-ServerWarning); $no=@(Get-AppReport | Where-Object { $_.Verdict -ne 'Candidate' })
    if(($w -or $no) -and -not $Force){ $w | ForEach-Object { Write-Warning $_ }; $no | ForEach-Object { Write-Warning "$($_.Site)$($_.App): $($_.Verdict): $($_.Why)" }; throw 'Not switched on: the setting covers every pool on this server and the applications above may break. Use -Force to override.' }
    if($PSCmdlet.ShouldProcess('w3wp.exe','Block all child processes, for every application pool')){ Set-ProcessMitigation -Name w3wp.exe -Enable DisallowChildProcessCreation -Disable AuditChildProcess; $s=Get-ConfiguredState; if($s.Block -ne 'ON'){ throw "The block was not switched on (block=$($s.Block))." }; Write-Host "Block is on. $restart" }
  }
  'Disable' { if($PSCmdlet.ShouldProcess('w3wp.exe','Turn the block and audit off')){ Set-ProcessMitigation -Name w3wp.exe -Disable DisallowChildProcessCreation,AuditChildProcess; $s=Get-ConfiguredState; if($s.Block -eq 'ON' -or $s.Audit -eq 'ON'){ throw "Still on (block=$($s.Block) audit=$($s.Audit))." }; Write-Host "Block and audit are off. $restart" } }
}
