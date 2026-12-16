// src/main.cpp
// Reconstructed standalone entry point for CS Cheat Check 2.8.3.0
// Removed blocking protections from original WinMain:
//  - SetProcessMitigationPolicy (anti-injection / dynamic code / image load blocks)
//  - PEB->Ldr .text SHA-256 self-integrity check + 7s watchdog thread (__fastfail(7))
//  - Compile-time SplitMix64 stack-string obfuscation
//  - External server/API/license/ban/telemetry gates (SecureTransport, LoadFromAPI, StartConsentedProfile, StartSecurityIncidentReporting)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>

#include "webview/bridge.h"
#include "webview/webview_window.h"

#pragma comment(lib, "comctl32.lib")

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    // Enable Per-Monitor V2 DPI awareness
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);

    // Single-instance check (clean plaintext mutex, no obfuscation)
    HANDLE hMutex = CreateMutexW(nullptr, FALSE, L"Local\\CsCheatCheck_Standalone_Mutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        if (HWND existing = FindWindowW(L"CsCheatCheckStandaloneWindow", nullptr)) {
            if (IsIconic(existing)) ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        return 0;
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    cscc::webview::WebViewWindow window;
    cscc::webview::Bridge bridge(window);

    window.SetMessageCallback([&bridge](const std::string& msg) {
        bridge.OnMessage(msg);
    });
    window.SetReadyCallback([&bridge]() {
        bridge.OnPageReady();
    });

    int exitCode = 1;
    if (window.Create(hInstance, L"CS Cheat Check", 470, 480)) {
        exitCode = window.RunMessageLoop();
    }

    CoUninitialize();
    if (hMutex) CloseHandle(hMutex);
    return exitCode;
}
