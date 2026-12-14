<#
  MC Inject Detector - uruchamianie z PowerShella.

  Jednolinijkowiec:
    irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/scan.ps1 | iex

  Z parametrami:
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/scan.ps1))) -MemProcess explorer.exe

  Lokalnie:
    powershell -ExecutionPolicy Bypass -File .\scan.ps1 -Mode all

  Co robi:
    1. podnosi uprawnienia do administratora (Prefetch, USN, BAM),
    2. pobiera NirSoft LastActivityView do %LOCALAPPDATA%\acdetect\lav (jesli go nie ma),
    2b. szuka JDK 17+ z modulem jdk.attach; jesli brak - pobiera przenosny Temurin JDK 21 do %LOCALAPPDATA%\acdetect\jdk,
    3. pobiera mc-inject-detector.jar (lub uzywa lezacego obok skryptu),
    4. uruchamia skan i zapisuje raport JSON na pulpicie.
#>
param(
    [ValidateSet('all', 'live', 'forensics')] [string] $Mode = 'all',
    [int] $Hours = 0,          # 0 = tylko od startu obecnej gry (tryb sesji)
    [string[]] $MemProcess = @(),
    [switch] $NoMemory,
    [switch] $NoLastActivityView,
    [switch] $Usn,
    [string] $McDir = '',
    [string] $BaseUrl = 'https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Home_ = Join-Path $env:LOCALAPPDATA 'acdetect'
New-Item -ItemType Directory -Force -Path $Home_ | Out-Null

# --- 1. administrator --------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # Script may come from "irm | iex" (no file on disk) - save a copy so the elevated window can run it.
    $self = if ($PSCommandPath) { $PSCommandPath } else {
        $p = Join-Path $Home_ 'scan.ps1'
        Invoke-WebRequest -UseBasicParsing "$BaseUrl/scan.ps1" -OutFile $p
        $p
    }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$self`"", '-Mode', $Mode, '-Hours', $Hours, '-BaseUrl', $BaseUrl)
    if ($Usn) { $argList += '-Usn' }
    if ($NoMemory) { $argList += '-NoMemory' }
    if ($NoLastActivityView) { $argList += '-NoLastActivityView' }
    if ($MemProcess.Count -gt 0) { $argList += @('-MemProcess', ($MemProcess -join ',')) }
    if ($McDir) { $argList += @('-McDir', "`"$McDir`"") }
    Write-Host 'Uruchamiam ponownie jako administrator...' -ForegroundColor Yellow
    try {
        Start-Process powershell -Verb RunAs -ArgumentList $argList
        return
    } catch {
        Write-Host 'Brak zgody na administratora - skan bez Prefetch/USN/BAM.' -ForegroundColor Yellow
    }
}

# --- 2. JDK ------------------------------------------------------------------------------------
function Test-Jdk([string] $javaExe) {
    if (-not $javaExe -or -not (Test-Path $javaExe)) { return $false }
    $out = & $javaExe --list-modules 2>$null
    return ($out -match '^jdk\.attach@')
}

$java = $null
$candidates = @()
if ($env:JAVA_HOME) { $candidates += Join-Path $env:JAVA_HOME 'bin\java.exe' }
$cmd = Get-Command java.exe -ErrorAction SilentlyContinue
if ($cmd) { $candidates += $cmd.Source }
$candidates += Get-ChildItem (Join-Path $Home_ 'jdk') -Recurse -Filter java.exe -ErrorAction SilentlyContinue | ForEach-Object FullName
foreach ($c in $candidates) { if (Test-Jdk $c) { $java = $c; break } }

if (-not $java) {
    Write-Host 'Nie znaleziono JDK z jdk.attach - pobieram przenosny Temurin JDK 21 (~190 MB)...' -ForegroundColor Cyan
    $zip = Join-Path $Home_ 'jdk.zip'
    Invoke-WebRequest -UseBasicParsing 'https://api.adoptium.net/v3/binary/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse' -OutFile $zip
    $jdkDir = Join-Path $Home_ 'jdk'
    if (Test-Path $jdkDir) { Remove-Item -Recurse -Force $jdkDir }
    Expand-Archive -Path $zip -DestinationPath $jdkDir
    Remove-Item $zip
    $java = Get-ChildItem $jdkDir -Recurse -Filter java.exe | Select-Object -First 1 -ExpandProperty FullName
    if (-not (Test-Jdk $java)) { throw "Pobrany JDK nie dziala: $java" }
}
Write-Host "JDK: $java"

# --- 3. detector jar ---------------------------------------------------------------------------
$jar = $null
if ($PSScriptRoot) {
    $local = Get-ChildItem $PSScriptRoot -Filter 'mc-inject-detector*.jar' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($local) { $jar = $local.FullName }
}
if (-not $jar) {
    $jar = Join-Path $Home_ 'mc-inject-detector.jar'
    Write-Host "Pobieram detektor z $BaseUrl ..." -ForegroundColor Cyan
    Invoke-WebRequest -UseBasicParsing "$BaseUrl/mc-inject-detector.jar" -OutFile $jar
}

# --- 3b. NirSoft LastActivityView ----------------------------------------------------------------
$lav = Join-Path $Home_ 'lav\LastActivityView.exe'
if (-not $NoLastActivityView -and -not (Test-Path $lav)) {
    try {
        Write-Host 'Pobieram LastActivityView (NirSoft)...' -ForegroundColor Cyan
        $lavZip = Join-Path $Home_ 'lastactivityview.zip'
        Invoke-WebRequest -UseBasicParsing 'https://www.nirsoft.net/utils/lastactivityview.zip' -OutFile $lavZip
        Expand-Archive -Path $lavZip -DestinationPath (Join-Path $Home_ 'lav') -Force
        Remove-Item $lavZip
    } catch {
        Write-Host "Nie udalo sie pobrac LastActivityView ($($_.Exception.Message)) - ten modul zostanie pominiety." -ForegroundColor Yellow
    }
}

# --- 4. scan -----------------------------------------------------------------------------------
$report = Join-Path ([Environment]::GetFolderPath('Desktop')) ("acdetect-report-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
$args_ = @('-jar', $jar, $Mode, '--json', $report)
if ($Hours -gt 0) { $args_ += @('--hours', $Hours) }
if ($Usn) { $args_ += '--usn' }
if ($NoMemory) { $args_ += '--no-memory' }
if (-not $NoLastActivityView -and (Test-Path $lav)) { $args_ += @('--lav', $lav) }
foreach ($p in $MemProcess) { foreach ($q in ($p -split ',')) { if ($q) { $args_ += @('--mem-process', $q) } } }
if ($McDir) { $args_ += @('--mc-dir', $McDir) }
& $java @args_
$code = $LASTEXITCODE
Write-Host ''
switch ($code) {
    0 { Write-Host 'Wynik: brak silnych wskaznikow (0)' -ForegroundColor Green }
    1 { Write-Host 'Wynik: do przejrzenia (1)' -ForegroundColor Yellow }
    2 { Write-Host 'Wynik: PODEJRZANE (2)' -ForegroundColor Red }
    default { Write-Host "Wynik: blad ($code)" -ForegroundColor Red }
}
Write-Host "Raport JSON: $report"
