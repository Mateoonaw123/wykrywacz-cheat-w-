<#
  ============================================================
   BellHub ScreenShare - sprawdzanie gracza
  ============================================================
  Uruchomienie (PowerShell):
    irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/bellhub.ps1 | iex

  Co ten skrypt robi, a czego NIE robi:
    + czyta pamiec procesu gry (tylko odczyt, PROCESS_VM_READ) i szuka sygnatur cheatow
    + sprawdza dzialajaca JVM gry (agenci, klasy, watki, DLL) przez Attach API - bez ladowania czegokolwiek do gry
    + czyta slady systemowe od startu obecnej gry: USN journal, LastActivityView, Prefetch, kosz
    - NIE czyta plikow konta (launcher_accounts, tokeny, hasla, przegladarka)
    - NIE zmienia ani nie usuwa zadnych plikow gry/systemu
    - NIE wysyla nic do internetu: wynik zostaje na tym komputerze
    Zapisy na dysku: raport JSON na pulpicie oraz cache narzedzi w %LOCALAPPDATA%\acdetect
    (detektor, ewentualnie przenosny JDK i LastActivityView). Polaczenia sieciowe: tylko pobranie tych plikow
    z GitHuba / adoptium.net / nirsoft.net, jesli jeszcze ich nie ma.
    Przed startem skrypt sprawdza integralnosc sesji PowerShella i odmawia pracy, jesli komendy sa podmienione.
#>
param(
    [ValidateSet('all', 'live', 'forensics')] [string] $Mode = 'all',
    [int] $Hours = 0,          # 0 = tylko od startu obecnej gry (tryb sesji)
    [string[]] $MemProcess = @(),
    [switch] $NoMemory,
    [switch] $NoLastActivityView,
    [switch] $Usn,
    [string] $McDir = '',
    [string] $BaseUrl = 'https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist',
    [string] $Brand = 'BellHub'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Home_ = Join-Path $env:LOCALAPPDATA 'acdetect'
New-Item -ItemType Directory -Force -Path $Home_ | Out-Null

# --- 0. integralnosc sesji PowerShella -----------------------------------------------------------
# Odmowa pracy, gdy ktos podmienil komendy uzywane przez skrypt (alias/funkcja przykrywajaca cmdlet,
# domyslne parametry, przeciazony 'java'), bo wtedy wynik skanu moglby byc sfalszowany.
function Test-SessionIntegrity {
    $problems = New-Object System.Collections.Generic.List[string]
    $cmdlets = 'Invoke-WebRequest', 'Invoke-RestMethod', 'Invoke-Expression', 'Start-Process', 'Get-ChildItem',
               'Test-Path', 'Expand-Archive', 'Write-Host', 'Write-Output', 'Get-Command', 'Join-Path', 'Remove-Item',
               'New-Item', 'Get-Date', 'Select-Object', 'ForEach-Object', 'Where-Object', 'Out-Null', 'Add-Type',
               'Get-Content', 'Set-Content', 'Out-File', 'Get-Process', 'Get-Item', 'Split-Path'
    foreach ($name in $cmdlets) {
        $all = @(Microsoft.PowerShell.Core\Get-Command -Name $name -All -ErrorAction SilentlyContinue)
        $nonCmdlet = @($all | Microsoft.PowerShell.Core\Where-Object {
            $_.CommandType -ne 'Cmdlet' -and -not ($_.CommandType -eq 'Function' -and $_.Source -like 'Microsoft.PowerShell.*') })
        if ($nonCmdlet.Count -gt 0) { $problems.Add("$name jest przykryty przez: " + (($nonCmdlet | Microsoft.PowerShell.Core\ForEach-Object { "$($_.CommandType) $($_.Source)" }) -join ', ')) }
        foreach ($c in ($all | Microsoft.PowerShell.Core\Where-Object { $_.CommandType -eq 'Cmdlet' })) {
            if ($c.Source -notlike 'Microsoft.PowerShell.*') { $problems.Add("$name pochodzi z nieoczekiwanego modulu: $($c.Source)") }
        }
    }
    foreach ($a in 'irm', 'iex', 'iwr', 'gci', 'gcm', 'echo', 'where', 'foreach', 'select') {
        $al = Microsoft.PowerShell.Core\Get-Command -Name $a -CommandType Alias -ErrorAction SilentlyContinue
        $expected = @{ irm='Invoke-RestMethod'; iex='Invoke-Expression'; iwr='Invoke-WebRequest'; gci='Get-ChildItem'; gcm='Get-Command';
                       echo='Write-Output'; where='Where-Object'; foreach='ForEach-Object'; select='Select-Object' }[$a]
        if ($al -and $al.Definition -ne $expected) { $problems.Add("alias $a wskazuje na $($al.Definition) zamiast $expected") }
    }
    foreach ($f in 'java', 'java.exe', 'powershell', 'powershell.exe') {
        $fn = @(Microsoft.PowerShell.Core\Get-Command -Name $f -CommandType Function, Alias -ErrorAction SilentlyContinue)
        if ($fn.Count -gt 0) { $problems.Add("'$f' jest funkcja/aliasem zamiast programu") }
    }
    if ($PSDefaultParameterValues.Count -gt 0) { $problems.Add('ustawione $PSDefaultParameterValues: ' + (($PSDefaultParameterValues.Keys) -join ', ')) }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { $problems.Add("tryb jezyka: $($ExecutionContext.SessionState.LanguageMode)") }
    return $problems
}

$integrity = Test-SessionIntegrity
if ($integrity.Count -gt 0) {
    Microsoft.PowerShell.Utility\Write-Host ''
    Microsoft.PowerShell.Utility\Write-Host "[$Brand] ODMOWA: sesja PowerShella zostala zmodyfikowana - skan nie zostanie uruchomiony." -ForegroundColor Red
    foreach ($p in $integrity) { Microsoft.PowerShell.Utility\Write-Host "  - $p" -ForegroundColor Red }
    Microsoft.PowerShell.Utility\Write-Host 'Otworz NOWE okno PowerShella (bez profilu: powershell -NoProfile) i uruchom komende ponownie.' -ForegroundColor Yellow
    return
}
Write-Host ''
Write-Host "  $Brand ScreenShare" -ForegroundColor Cyan
Write-Host '  tylko odczyt pamieci | bez plikow konta | bez zapisu w grze | wynik zostaje na tym PC' -ForegroundColor DarkGray
Write-Host ''

# --- 1. administrator --------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # Script may come from "irm | iex" (no file on disk) - save a copy so the elevated window can run it.
    $self = if ($PSCommandPath) { $PSCommandPath } else {
        $p = Join-Path $Home_ 'bellhub.ps1'
        Invoke-WebRequest -UseBasicParsing "$BaseUrl/bellhub.ps1" -OutFile $p
        $p
    }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$self`"", '-Mode', $Mode, '-Hours', $Hours, '-BaseUrl', $BaseUrl, '-Brand', "`"$Brand`"")
    if ($Usn) { $argList += '-Usn' }
    if ($NoMemory) { $argList += '-NoMemory' }
    if ($NoLastActivityView) { $argList += '-NoLastActivityView' }
    if ($MemProcess.Count -gt 0) { $argList += @('-MemProcess', ($MemProcess -join ',')) }
    if ($McDir) { $argList += @('-McDir', "`"$McDir`"") }
    Write-Host "[$Brand] Uruchamiam ponownie jako administrator..." -ForegroundColor Yellow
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
$report = Join-Path ([Environment]::GetFolderPath('Desktop')) ("$Brand-screenshare-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
$args_ = @('-jar', $jar, $Mode, '--json', $report, '--brand', $Brand, '--min', 'MEDIUM')
if ($Hours -gt 0) { $args_ += @('--hours', $Hours) }
if ($Usn) { $args_ += '--usn' }
if ($NoMemory) { $args_ += '--no-memory' }
if (-not $NoLastActivityView -and (Test-Path $lav)) { $args_ += @('--lav', $lav) }
foreach ($p in $MemProcess) { foreach ($q in ($p -split ',')) { if ($q) { $args_ += @('--mem-process', $q) } } }
if ($McDir) { $args_ += @('--mc-dir', $McDir) }
& $java @args_
$code = $LASTEXITCODE
Write-Host ''
if ($code -eq 3 -or $code -lt 0) { Write-Host "[$Brand] Blad uruchomienia skanu ($code)" -ForegroundColor Red }
Write-Host "[$Brand] Pokaz ten werdykt administratorowi przeprowadzajacemu sprawdzanie." -ForegroundColor Cyan
Write-Host "Raport JSON: $report"
