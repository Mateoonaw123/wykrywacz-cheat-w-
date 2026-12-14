# MC Inject Detector

Defensywne narzędzie do Minecraft: Java Edition. Wykrywa cheaty **wstrzyknięte do działającej JVM**
oraz **ślady po ich „self destruct”** na dysku. Nie modyfikuje gry: do JVM podłącza się tylko do odczytu
(Attach API + JMX, te same mechanizmy co `jcmd`), nie ładuje do niej żadnego agenta.

## Struktura projektu

```
mc-inject-detector/
├── build.gradle, settings.gradle, gradlew(.bat)   build (Gradle 8.14, Java 17+ bytecode)
├── detector/                                       właściwy detektor
│   └── src/main/java/dev/acdetect/
│       ├── Main.java                               CLI
│       ├── core/      Report, Finding, Severity, Rules, ScanContext, Util
│       ├── live/      JvmLocator, LiveJvmScanner, DiagnosticCommands
│       └── forensics/ MinecraftDir, Temp, Prefetch, UsnJournal, RecycleBin, Bam, EventLog
│   └── src/main/resources/dev/acdetect/default-rules.txt   słowa kluczowe, sygnatury, allow-listy
├── test-agent/                                     NIESZKODLIWY agent testowy (nic nie robi)
├── scripts/scan.ps1                                uruchamianie z PowerShella (też przez irm | iex)
└── scripts/scan-windows.bat                        pełny skan z uprawnieniami administratora
```

## Budowanie

Wymagany **JDK 17 lub 21** (nie samo JRE — potrzebny moduł `jdk.attach`).

```bash
./gradlew build            # Windows: gradlew.bat build
# wynik:
#   detector/build/libs/mc-inject-detector-0.1.0.jar
#   test-agent/build/libs/acdetect-test-agent-0.1.0.jar
```
Jeśli `./gradlew` zgłasza „Permission denied”: `chmod +x gradlew`.

## Użycie

```bash
java -jar mc-inject-detector-0.1.0.jar                # live + forensics, od startu obecnej gry
java -jar mc-inject-detector-0.1.0.jar live           # tylko działająca gra
java -jar mc-inject-detector-0.1.0.jar forensics --hours 6 --usn --json raport.json
java -jar mc-inject-detector-0.1.0.jar live --pid 12345   # konkretna JVM
java -jar mc-inject-detector-0.1.0.jar --mc-dir "C:\Users\X\AppData\Roaming\PrismLauncher\instances\1.21\.minecraft"
```

Na Windows najprościej: `scripts\scan-windows.bat` (sam poprosi o administratora; raport JSON ląduje na pulpicie).

Kod wyjścia: `0` brak wskaźników MEDIUM+, `1` do przejrzenia, `2` HIGH/CRITICAL, `3` błąd argumentów.

## BellHub ScreenShare

Wersja do sprawdzania graczy na serwerze BellHub. Gracz wkleja do PowerShella:

```powershell
irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/bellhub.ps1 | iex
```

Skrypt `bellhub.ps1` działa tak samo jak `scan.ps1` (tryb sesji gry, skan pamięci, USN, LastActivityView),
a dodatkowo:
- wyświetla nagłówek BellHub z listą gwarancji: tylko odczyt pamięci, bez czytania plików konta, bez zmian
  w plikach gry i systemu, bez wysyłania czegokolwiek do internetu. Na dysk trafia tylko raport JSON
  na pulpicie i cache narzędzi w `%LOCALAPPDATA%\acdetect`;
- **sprawdza integralność sesji PowerShella** i odmawia skanu, gdy cmdlety używane przez skrypt są przykryte
  funkcjami lub aliasami (np. podmieniony `Invoke-WebRequest`), gdy alias `irm`/`iex` wskazuje gdzie indziej,
  gdy `java` jest funkcją, gdy ustawiono `$PSDefaultParameterValues` albo gdy tryb języka nie jest `FullLanguage`;
- gracz nie widzi listy plików: w trakcie skanu kręci się kółko z nazwą etapu („Skanowanie pamięci gry…”), a na końcu
  pojawia się tylko duży napis **CZYSTO**, **CHEATER** (CRITICAL) albo **PODEJRZANE** (HIGH, admin sprawdza raport);
- pełny raport (znaleziska, adres pierwszego trafienia w pamięci, forensics) ląduje na pulpicie jako
  `BellHub-screenshare-<data>.txt` i `.json`. Przełącznik `-Details` wypisuje go też w konsoli:
  `& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/bellhub.ps1))) -Details`

Werdykt: CRITICAL daje WYKRYTO CHEATY, HIGH daje PODEJRZANE, a reszta daje CZYSTO (uwagi MEDIUM są wypisane,
ale nie zmieniają werdyktu). Ten sam blok uzyskasz bezpośrednio: `java -jar mc-inject-detector.jar --brand BellHub`.
Sygnatury pamięci dopisujesz w `memory-strings.txt` (w JARze) albo przez `--strings plik.txt`.

## Tryb sesji gry (domyślny)

Gdy Minecraft jest uruchomiony, detektor sprawdza **tylko launcher i katalog gry, na którym teraz grasz**
(`--gameDir` procesu gry, jego `mods/` i `fabric.addMods`). Raportuje też **tylko zdarzenia od chwili uruchomienia
tego procesu gry**. Wszystko starsze z Prefetch, BAM, USN, LastActivityView, temp, kosza i logów zdarzeń jest
odrzucane. Zawartość zainstalowanych modów jest sprawdzana zawsze, bo jest ładowana w obecnej sesji.
Dłuższe okno włączysz przez `--hours 24` (albo `-Hours 24` w `scan.ps1`), a gdy gra nie działa, okno wynosi 24 h.

W tym trybie korzystamy z trzech źródeł:

| Źródło | Jak jest użyte |
|---|---|
| **USN journal** (NTFS) | domyślnie pełny odczyt `fsutil usn readjournal`, filtrowany od startu gry: usunięte jar/dll/exe/.pf/logi, pliki o nazwach cheatów, dziennik wyczyszczony w trakcie sesji |
| **LastActivityView** (NirSoft) | `LastActivityView.exe /scomma`. Uruchomione programy, otwarte jar/dll/exe i crashe od startu gry, a także narzędzia z list `tool`/`antiforensic-tool`. `scan.ps1` pobiera narzędzie do `%LOCALAPPDATA%\acdetect\lav\`, a ścieżkę możesz też podać przez `--lav` |
| **System Informer: Memory → Strings** | to samo wyszukiwanie robione automatycznie: pamięć procesu gry (i procesów z `--mem-process`, np. `explorer.exe`) jest przeszukiwana pod kątem stringów z `memory-strings.txt` (ASCII i UTF-16, tylko odczyt, przez `ReadProcessMemory`). Trafienie w procesie gry daje CRITICAL. Własne stringi dodasz przez `--strings plik.txt`, a stringi krótsze niż 6 znaków są pomijane |

Ręcznie w System Informerze: proces `javaw.exe` → Properties → Memory → Strings → zaznacz „Private” i „Image”,
min. długość 6 → Filter → wklej string. Moduły (DLL) i wątki gry sprawdza też skan live.

## Uruchomienie z PowerShella jednym poleceniem

Wystarczy wkleić do PowerShella (pliki są w folderze `dist/` tego repo):

```powershell
irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/scan.ps1 | iex
```

Z parametrami (`-Mode all|live|forensics`, `-Hours`, `-McDir`, `-MemProcess`, `-NoMemory`, `-NoLastActivityView`):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Mateoonaw123/wykrywacz-cheat-w-/main/dist/scan.ps1))) -MemProcess explorer.exe
```

Skrypt sam poprosi o administratora, znajdzie JDK z `jdk.attach` (a jeśli go nie ma, pobierze przenośny
Temurin JDK 21 do `%LOCALAPPDATA%\acdetect\jdk`), pobierze detektor i zapisze raport JSON na pulpicie.
Bez internetu: `powershell -ExecutionPolicy Bypass -File .\scan.ps1` w folderze `dist/` (użyje JAR-a leżącego obok).

## Co jest sprawdzane

### Live (działająca JVM Minecrafta)
Detektor znajduje JVM-y gry po klasie startowej (vanilla, Fabric/Quilt Knot, Forge/NeoForge, LaunchWrapper,
Lunar/Badlion/Feather po nazwie) i dla każdej:

| Kontrola | Źródło | Przykładowy wynik |
|---|---|---|
| Agent dołączony dynamicznie | `sun.instrument.InstrumentationImpl` w pamięci, `libinstrument`/`instrument.dll` zmapowane, zdarzenia „Dll operation” — bez `-javaagent` w argumentach | CRITICAL |
| Argumenty JVM | `-javaagent` (plus czy JAR nadal istnieje), `-agentpath/-agentlib`, `-Xbootclasspath`, `-noverify`, `DisableAttachMechanism`, `-XX:-UsePerfData`, `jdk.attach.allowAttachSelf`, `fabric.addMods`, `-Dmixin.*` | MEDIUM–CRITICAL |
| Class loadery | `VM.classloaders` — każdy loader spoza allow-listy (Knot, ModLauncher, JDK…) | HIGH |
| Załadowane klasy | sygnatury znanych klientów, nazwy typu KillAura/Aimbot/ClickGui (dzielone po camelCase, więc „esp” ≠ „response”), pakiety spoza Minecrafta w **vanilli** | LOW–CRITICAL |
| Modyfikacja bytecode w locie | sekcja „Classes redefined” z `VM.events` | HIGH / CRITICAL dla `net.minecraft.*` |
| Wątki | nazwy i stosy wywołań (kod z obcych pakietów) | HIGH |
| Biblioteki natywne | `VM.dynlibs`: DLL z temp/Downloads, JNativeHook, **DLL załadowana, a plik już usunięty** (typowy self-destruct) | MEDIUM–CRITICAL |
| Ukryte JVM | proces java z Minecraftem niewidoczny dla Attach API | HIGH |

### Forensics (ślady na dysku)
| Moduł | Co robi | Wymaga |
|---|---|---|
| `minecraft` | mods/ i versions/: klasy w JARach (sygnatury, słowa kluczowe), JAR-y będące agentami, brak metadanych moda, obfuskacja; logs/: dziury w numeracji `RRRR-MM-DD-N.log.gz`, brak `latest.log`, ostrzeżenie JDK „A Java agent has been loaded dynamically”, podejrzane wpisy mixin/mod (czat jest pomijany) | — |
| `temp` | świeże jar/dll/exe/class w %TEMP% i C:\Windows\Temp, JNativeHook, pliki `.attach_pid*`, nieaktualne `hsperfdata` | — |
| `prefetch` | uruchomione injectory / narzędzia anty-forensic, wyczyszczony lub wyłączony Prefetch, zatrzymany SysMain | admin |
| `usn` | dziennik NTFS: usunięte `.pf`, usunięte jar/dll/exe/class i logi MC, pliki o nazwach cheatów, dziennik usunięty lub świeżo odtworzony | admin, `--usn` dla pełnego odczytu |
| `recyclebin` | parsuje `$Recycle.Bin\<SID>\$I*` — oryginalna ścieżka i czas usunięcia | — |
| `bam` | rejestr BAM: programy uruchomione w oknie czasowym, **których pliku już nie ma** | admin |
| `eventlog` | wyczyszczone logi zdarzeń (System 104, Security 1102) | admin dla Security |

### Reguły
`default-rules.txt` (w JARze) zawiera słowa kluczowe, sygnatury pakietów znanych klientów, zaufane pakiety
i loadery oraz nazwy narzędzi. Własne reguły w tym samym formacie dodajesz przez `--rules plik.txt`.

Programy z Prefetch/BAM są oceniane według kategorii: `tool` (injectory/cheaty) daje HIGH, `antiforensic-tool` (np. cleanery)
daje MEDIUM albo HIGH, gdy był uruchomiony w oknie czasowym, `dual-use-tool` (np. System Informer) daje MEDIUM,
a `allowed-tool` tylko INFO. **Autoclickery są domyślnie dozwolone (`allowed-tool: autoclick`)**: usuń tę linię,
jeśli na Twoim serwerze są zabronione.

Klasy w pamięci są porównywane z indeksem wszystkich klas z jarów, z którymi gra została uruchomiona (classpath,
`mods/` katalogu gry z `--gameDir`, `-Dfabric.addMods`, także jar-in-jar). Dzięki temu obfuskowane klasy vanilli
(np. `esp`) i mixiny modów nie dają fałszywych alarmów, a „obce” są tylko klasy, których nie ma w żadnym pliku gry.

## Test z nieszkodliwym agentem

`acdetect-test-agent` wyłącznie ładuje się do JVM i **nie dotyka logiki gry**. Opcje:
`thread` (uśpiony wątek-demon), `redefine` (redefinicja własnej klasy `Marker` jej **oryginalnymi** bajtami — tylko po to,
żeby JVM zapisała zdarzenie „Classes redefined”).

```bash
java -jar acdetect-test-agent-0.1.0.jar                 # lista JVM
java -jar acdetect-test-agent-0.1.0.jar <pid> thread,redefine
java -jar mc-inject-detector-0.1.0.jar live
```
Pakiet `dev.acdetect.testagent` jest w regułach jako „sygnatura”, więc test powinien dać CRITICAL.
Statycznie: dodaj w launcherze argument JVM `-javaagent:C:\ścieżka\acdetect-test-agent-0.1.0.jar`.

## Ograniczenia

- Skan pamięci i LastActivityView były testowane tylko pod kątem kompilacji (C# kompiluje się w PowerShellu),
  nie na Windows. Windows Defender czasem oznacza narzędzia NirSoft jako „PUA”; wtedy moduł LastActivityView jest pomijany.
- **Moduły Windows (prefetch, USN, kosz, BAM, event log) nie były jeszcze uruchomione na Windows** — skompilowane i
  przetestowane tylko na Linuksie. Format daty w `fsutil usn readjournal ... csv` zależy od języka systemu; parser
  próbuje kilku formatów, a gdy żaden nie pasuje, filtr czasu dla USN nie działa (rekordy są wtedy brane bez okna).
- Detektor musi działać jako **ten sam użytkownik** co gra, z JDK. JVM z `-XX:+DisableAttachMechanism` odmówi
  podłączenia (zostanie to zgłoszone).
- Bufor `VM.events` jest krótki (kilkadziesiąt ostatnich zdarzeń na kategorię) — stare redefinicje mogą z niego wypaść;
  `InstrumentationImpl` w pamięci zostaje jednak do końca życia JVM.
- Na zmodowanym kliencie lista „nieznanych pakietów” to normalnie mody — dlatego ma poziom LOW; w vanilli ten sam
  wynik to HIGH.
- Mixiny (Fabric/Forge) transformują klasy przy ładowaniu, więc **nie** pojawiają się jako redefinicje — to dobrze,
  bo nie dają fałszywych alarmów, ale cheat wstrzyknięty jako zwykły mod trzeba łapać skanem mods/ i klas.
- Wątek „Attach Listener” w grze pojawia się także przez sam detektor, więc nie jest używany jako dowód.
- Słowa kluczowe i sygnatury to heurystyka: wynik to materiał do ręcznej weryfikacji, a nie automatyczny wyrok.
