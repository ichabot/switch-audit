<#
  Switch-Audit Installer (Windows / Windows Server)
  Aufruf in einer PowerShell ALS ADMINISTRATOR:
    irm https://raw.githubusercontent.com/ichabot/switch-audit/main/install.ps1 | iex

  - installiert Python 3.12 (falls kein Python >= 3.10 da ist), ohne Neustart
  - laedt das Repo nach C:\Tools\switch-audit (switches.csv und runs\ bleiben bei Updates erhalten)
  - legt eine eigene Python-Umgebung (.venv) mit netmiko an
  Erneut ausfuehren = Update.
#>
$ErrorActionPreference = 'Stop'
$Repo      = 'ichabot/switch-audit'
$Branch    = 'main'
$Target    = 'C:\Tools\switch-audit'
$PyVersion = '3.12.8'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

function Find-Python {
    foreach ($c in @(
        { & py -3 -c "import sys;print(sys.executable)" 2>$null },
        { & python -c "import sys;print(sys.executable)" 2>$null })) {
        try {
            $exe = (& $c | Select-Object -First 1)
            if ($exe -and (Test-Path $exe)) {
                $v = & $exe -c "import sys;print('%d.%d'%sys.version_info[:2])"
                if ([version]$v -ge [version]'3.10') { return $exe }
            }
        } catch {}
    }
    $fixed = 'C:\Program Files\Python312\python.exe'
    if (Test-Path $fixed) { return $fixed }
    return $null
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 1) Python
$py = Find-Python
if (-not $py) {
    if (-not $isAdmin) { throw 'Python fehlt - bitte PowerShell als Administrator starten und erneut ausfuehren.' }
    Write-Host "Python nicht gefunden - installiere Python $PyVersion (kein Neustart) ..."
    $inst = Join-Path $env:TEMP "python-$PyVersion-amd64.exe"
    Invoke-WebRequest "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-amd64.exe" -OutFile $inst -UseBasicParsing
    $sig = Get-AuthenticodeSignature $inst
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
        throw "Signatur des Python-Installers ungueltig ($($sig.Status)) - Abbruch."
    }
    $p = Start-Process $inst -ArgumentList '/quiet','/norestart','InstallAllUsers=1','PrependPath=1','Include_launcher=1','Include_test=0' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Python-Installation fehlgeschlagen (ExitCode $($p.ExitCode))." }
    Remove-Item $inst -Force
    $py = Find-Python
    if (-not $py) { throw 'Python installiert, aber nicht gefunden - neue PowerShell oeffnen und erneut ausfuehren.' }
}
Write-Host "Python: $py"

# 2) Repo herunterladen
$tmp = Join-Path $env:TEMP ("switch-audit-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
$zip = Join-Path $tmp 'repo.zip'
Write-Host "Lade $Repo ($Branch) ..."
Invoke-WebRequest "https://github.com/$Repo/archive/refs/heads/$Branch.zip" -OutFile $zip -UseBasicParsing
Expand-Archive $zip -DestinationPath $tmp
$src = Get-ChildItem $tmp -Directory | Select-Object -First 1

New-Item -ItemType Directory -Force $Target | Out-Null
Get-ChildItem $src.FullName -Force | Where-Object { $_.Name -notin @('switches.csv','runs','.venv') } |
    Copy-Item -Destination $Target -Recurse -Force
if (-not (Test-Path "$Target\switches.csv")) { Copy-Item "$Target\switches.example.csv" "$Target\switches.csv" }
Remove-Item $tmp -Recurse -Force

# 3) Python-Umgebung + netmiko
if (-not (Test-Path "$Target\.venv\Scripts\python.exe")) {
    Write-Host 'Lege Python-Umgebung an ...'
    & $py -m venv "$Target\.venv"
}
& "$Target\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r "$Target\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw 'pip install fehlgeschlagen (Internetzugang/Proxy pruefen).' }

Write-Host ""
Write-Host "Fertig. Installiert in $Target" -ForegroundColor Green
Write-Host "  1. Switches eintragen:  notepad $Target\switches.csv"
Write-Host "  2. Starten:             $Target\run.cmd            (alle)"
Write-Host "                          $Target\run.cmd --only SW-01 (nur einzelne)"
