# thx desirepro = free source

> **CS Cheat Check 2.8.3.0 — Full Standalone C++20 + WebView2 Source Code (Offline / Deobfuscated / No Telemetry)**

---

### Контекст

Когда-то `desirepro` решил показаться крутым? написав в личку `thx 30k = free source` — дамп старой **бесплатной** студенческой версии чекера, в которой вообще не было никакой защиты (при том что платную версию он так и не крякнул):

![desirepro discord message](assets/personalmessage.png)

Раз уж зашла речь про «free source» — держите в ответ **его собственный `CsCheatCheck 2.8.3.0` (`cscheatcheck.com`)** в виде чистого, собираемого C++20 проекта:
- с вырезанной самозащитой, обфускацией и антитампером;
- без привязки к серверам `cscheatcheck.com`, лицензий, банов и телеметрии;
- со всеми 156 оригинальными ассетами интерфейса и полностью рабочими нативными Windows-сканерами.

Пользуйтесь на здоровье. Бесплатно.

---

## Что вырезано из оригинала

1. **Самозащита и обфускация**:
   - `SetProcessMitigationPolicy` (`ProcessDynamicCodePolicy` / `ProcessImageLoadPolicy`)
   - Проверка SHA-256 хеша секции `.text` через `PEB->Ldr` и 7-секундный watchdog (`__fastfail(7)`)
   - Compile-time обфускация строк на базе SplitMix64 (`0x53016B0F4F38F0D9` / `0xDE15AA902C850005`)
   - Обфускация таблицы строк фронтенда (все 11 173 вызова `c(0x...)` в `web/assets/index-E8FQjbAj.js` раскрыты в чистый текст) и искусственные блокировки `copy` / `contextmenu`
2. **Облачная привязка, лицензии и телеметрия**:
   - Удалены `DetectionDatabase::LoadFromAPI`, `SecureTransport`, `StartConsentedProfile`, `StartSecurityIncidentReporting`, `LoadCustomerTheme`
   - Убраны блокировки `showNoConnection`, `showLicenseExpired`, `onBanned` — приложение работает **100% автономно**
   - Внешняя `sqlite3.dll` заменена на встроенную системную `winsqlite3.dll`, а `WebView2Loader.dll` слинкована статически (`WebView2LoaderStatic.lib`)

---

## Реализованный функционал (1-в-1 с 2.8.3.0 и 3.1.0.0)

| Раздел | Механизмы и источники данных |
| :--- | :--- |
| **Действия -> NVIDIA** | Бинарный парсер `C:\ProgramData\NVIDIA Corporation\Drs\nvAppTimestamps` (`nvidia_exe` / `GPU` + `nvidia_uwp` / `UWP`, извлечение иконок EXE) |
| **Действия -> ShellBag** | Рекурсивный разбор `BagMRU` (`UsrClass` + `NTUSER`), декодирование root/delegate GUID, дисков, блоков `0xBEEF0004` (UTF-16LE), DOS-дат и статуса `exists`/`deleted` |
| **Действия -> Data Usage** | Нативный ESENT (`esent.lib`) парсер копии `C:\Windows\System32\sru\SRUDB.dat` (`SruDbIdMapTable` + `{973F5D5C-1D90-4944-BE8E-24B94231A174}`), статус службы `DPS`, иконки процессов |
| **Действия -> Activity** | `ShimCache` (`AppCompatCache` `10ts`), прямой бинарный `regf`-парсер `Amcache.hve` (`InventoryApplicationFile`), `UninstallReg`, `InstallerReg` (MSI), `AppCompat` (`PCA`/`Layers`), `BAM`, `Prefetch`, `UserAssist` (ROT-13), `MuiCache`, `RunMRU`, `Run`, `StartupFolder`, `PSHistory`, сырой NTFS `USN Journal` |
| **Игра** | Проверка 109 вводов (102 клавиши + 5 кнопок мыши + 2 скролла) с HUD, детекция скрытых оверлеев (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`) с отметкой на скриншотах мониторов, 5-слойный сканер памяти под x64 CS2 и WOW64 x86 CS:GO, анализ WER (`ReportArchive`/`ReportQueue`) и EventLog `Application` ID `1000` |
| **Среда разработки** | Детекция 30+ IDE, компиляторов, тулчейнов, RE-утилит, отладчиков, движков, VCS, дизайна и AI-инструментов; парсинг проектов (`workspaceStorage`, `storage.json`, `recentProjects.xml`, `ApplicationPrivateSettings.xml`) и артефактов |
| **Steam / Файлы / Браузеры / USB / Досье** | `loginusers.vdf` + `localconfig.vdf` + `avatarcache` + обогащение с `steamcommunity.com`, MFT/USN-индекс файлов, история/загрузки браузеров через `winsqlite3.dll`, `hosts` + DNS-кэш, USB / мониторы / HID-спуферы, локальное досье |

---

## Структура репозитория

```text
.
├── assets/                  # Скриншоты для README
├── resources/               # Иконка приложения, app.rc, app.manifest
├── src/
│   ├── main.cpp             # Точка входа (WinMain)
│   ├── scanners/            # Все нативные сканеры (recent_actions, game, memory, dev_env, steam, browser, file, usb, system_info)
│   ├── util/                # detection_db (офлайн-база правил), dossier_store, win_util, json_util
│   └── webview/             # WebView2 окно (прозрачный сплеш DWM) и JS-мост (bridge)
├── third_party/webview2/    # Заголовки и WebView2LoaderStatic.lib
├── tools/pack_assets.py     # Упаковщик web/ -> src/webview/embedded_assets.cpp
├── web/                     # 156 извлечённых и деобфусцированных ассетов UI
├── CMakeLists.txt
└── build.bat
```

---

## Сборка

Требования: **Windows 10/11 x64**, **Visual Studio 2022 / 2026 (Desktop development with C++)**, **CMake 3.20+**, **Python 3**.

```bat
build.bat
```

Скрипт автоматически:
1. Упакует `web/` в `src/webview/embedded_assets.cpp` через `tools/pack_assets.py`.
2. Найдёт установленную Visual Studio через `vswhere.exe` и сконфигурирует CMake (MSVC x64, Release).
3. Соберёт единый автономный бинарник **`build\CsCheatCheck.exe`** без внешних DLL-зависимостей.

> Для полного доступа к `Amcache.hve`, `SRUDB.dat`, `USN Journal`, `Prefetch` и памяти `cs2.exe и csgo.exe` запускайте собранный `CsCheatCheck.exe` от имени администратора.
