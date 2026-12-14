@echo off
rem MC Inject Detector - pelny skan na Windows (podnosi uprawnienia do administratora).
rem Uzycie: scan-windows.bat [dodatkowe opcje, np. --hours 6 --usn]
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Uruchamiam ponownie jako administrator...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)
set "HERE=%~dp0"
set "JAR=%HERE%mc-inject-detector-0.1.0.jar"
if not exist "%JAR%" set "JAR=%HERE%..\detector\build\libs\mc-inject-detector-0.1.0.jar"
if not exist "%JAR%" (
    echo Nie znaleziono mc-inject-detector-0.1.0.jar - zbuduj projekt: gradlew build
    pause & exit /b 3
)
set "OUT=%USERPROFILE%\Desktop\acdetect-report-%RANDOM%.json"
java -jar "%JAR%" all --json "%OUT%" %*
echo.
echo Kod wyjscia: %errorlevel%  (0 = czysto, 1 = do przejrzenia, 2 = podejrzane)
echo Raport JSON: %OUT%
pause
