<#
  Switch-Audit OFFLINE-Installer (ohne Internet, fuer gefilterte Netze)
  In diesem Ordner liegen: dieses Skript, python-3.12.x-amd64.exe, wheelhouse\, switch_audit.py u. a.

  Aufruf: diesen Ordner auf den Zielserver kopieren, dann in einer
  PowerShell ALS ADMINISTRATOR in diesem Ordner:
     .\install-offline.ps1
  (Admin nur noetig, wenn noch kein Python >= 3.10 installiert ist.)
#>
$ErrorActionPreference = 'Stop'
$here   = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$Target = 'C:\Tools\switch-audit'

function Find-Python {
    foreach ($c in @({ & py -3 -c "import sys;print(sys.executable)" 2>$null },
                     { & python -c "import sys;print(sys.executable)" 2>$null })) {
        try {
            $exe = (& $c | Select-Object -First 1)
            if ($exe -and (Test-Path $exe)) {
                $v = & $exe -c "import sys;print('%d.%d'%sys.version_info[:2])"
                if ([version]$v -ge [version]'3.10') { return $exe }
            }
        } catch {}
    }
    if (Test-Path 'C:\Program Files\Python312\python.exe') { return 'C:\Program Files\Python312\python.exe' }
    return $null
}

# 1) Python (offline aus dem Ordner)
$py = Find-Python
if (-not $py) {
    $inst = Get-ChildItem $here -Filter 'python-3.*-amd64.exe' | Select-Object -First 1
    if (-not $inst) { throw "Python-Installer nicht im Ordner gefunden." }
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Python fehlt - bitte PowerShell als Administrator starten.' }
    Write-Host "Installiere $($inst.Name) (kein Neustart) ..."
    $p = Start-Process $inst.FullName -ArgumentList '/quiet','/norestart','InstallAllUsers=1','PrependPath=1','Include_launcher=1','Include_test=0' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Python-Installation fehlgeschlagen (ExitCode $($p.ExitCode))." }
    $py = Find-Python
    if (-not $py) { throw 'Python installiert, aber nicht gefunden - neue PowerShell oeffnen und erneut starten.' }
}
Write-Host "Python: $py"

# 2) Dateien nach C:\Tools\switch-audit (switches.csv und runs\ bleiben erhalten)
New-Item -ItemType Directory -Force $Target | Out-Null
foreach ($f in 'switch_audit.py','run.cmd','requirements.txt','README.md','switches.example.csv') {
    if (Test-Path "$here\$f") { Copy-Item "$here\$f" $Target -Force }
}
if (-not (Test-Path "$Target\switches.csv") -and (Test-Path "$Target\switches.example.csv")) {
    Copy-Item "$Target\switches.example.csv" "$Target\switches.csv"
}

# 3) venv + netmiko OFFLINE aus wheelhouse
if (-not (Test-Path "$Target\.venv\Scripts\python.exe")) {
    Write-Host 'Lege Python-Umgebung an ...'
    & $py -m venv "$Target\.venv"
}
& "$Target\.venv\Scripts\python.exe" -m pip install --no-index --find-links "$here\wheelhouse" -r "$Target\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw 'Offline-Installation von netmiko fehlgeschlagen (wheelhouse unvollstaendig?).' }

Write-Host ""
Write-Host "Fertig. Installiert in $Target" -ForegroundColor Green
Write-Host "  1. Switches eintragen:  notepad $Target\switches.csv"
Write-Host "  2. Testlauf:            $Target\run.cmd --only CX-6100-1 SWI00"
