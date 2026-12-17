cmake_minimum_required(VERSION 3.20)
project(CsCheatCheck VERSION 2.8.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

# Optionally regenerate embedded_assets.cpp from web/ whenever web/ changes
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND)
    add_custom_target(pack_web_assets
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/pack_assets.py"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        COMMENT "Packing all 156 web/ assets into src/webview/embedded_assets.cpp"
    )
endif()

add_executable(CsCheatCheck WIN32
    src/main.cpp
    src/util/win_util.cpp
    src/util/detection_db.cpp
    src/util/dossier_store.cpp
    src/webview/embedded_assets.cpp
    src/webview/webview_window.cpp
    src/webview/bridge.cpp
    src/scanners/system_info.cpp
    src/scanners/steam_scanner.cpp
    src/scanners/usb_scanner.cpp
    src/scanners/browser_scanner.cpp
    src/scanners/dev_env_scanner.cpp
    src/scanners/game_scanner.cpp
    src/scanners/memory_scanner.cpp
    src/scanners/file_scanner.cpp
    src/scanners/recent_actions.cpp
    src/scanners/forensic_collectors.cpp
    resources/app.rc
)

target_include_directories(CsCheatCheck PRIVATE
    "${CMAKE_SOURCE_DIR}/src"
    "${CMAKE_SOURCE_DIR}/third_party/webview2/include"
)

target_compile_definitions(CsCheatCheck PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
)

if(MSVC)
    target_compile_options(CsCheatCheck PRIVATE /W3 /utf-8 /bigobj /EHsc)
    # Use single manifest embedded via resources/app.rc (avoid duplicate RT_MANIFEST)
    target_link_options(CsCheatCheck PRIVATE /MANIFEST:NO)
endif()

target_link_libraries(CsCheatCheck PRIVATE
    "${CMAKE_SOURCE_DIR}/third_party/webview2/lib/WebView2LoaderStatic.lib"
    user32
    gdi32
    shell32
    ole32
    oleaut32
    advapi32
    comctl32
    dwmapi
    shlwapi
    setupapi
    cfgmgr32
    dxgi
    psapi
    bcrypt
    wintrust
    windowscodecs
    version
    winhttp
    esent
    crypt32
)
