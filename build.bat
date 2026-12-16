@echo off
setlocal
cd /d "%~dp0"

echo [1/3] Packing web/ assets into src/webview/embedded_assets.cpp ...
python tools\pack_assets.py
if errorlevel 1 (
    echo ERROR: pack_assets.py failed. Ensure Python 3 is installed and in PATH.
    exit /b 1
)

echo [2/3] Configuring CMake (MSVC x64) ...
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSDEV="
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VSDEV=%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VSDEV (
    if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" (
        set "VSDEV=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
    ) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
        set "VSDEV=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    ) else if exist "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
        set "VSDEV=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if defined VSDEV (
    call "%VSDEV%" >nul
)

cmake -S . -B build -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 (
    echo ERROR: CMake configure failed. Run from x64 Native Tools Command Prompt or install MSVC x64 + CMake.
    exit /b 1
)

echo [3/3] Building CsCheatCheck.exe ...
cmake --build build
if errorlevel 1 (
    echo ERROR: Build failed.
    exit /b 1
)

echo.
echo SUCCESS: Built %~dp0build\CsCheatCheck.exe
endlocal
