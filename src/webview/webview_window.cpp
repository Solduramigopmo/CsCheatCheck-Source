// src/webview/webview_window.cpp
#include "webview/webview_window.h"
#include "webview/embedded_assets.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <objbase.h>
#include <unknwn.h>
#include <WebView2.h>
#include <dwmapi.h>
#include <shlwapi.h>

#include <atomic>
#include <filesystem>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")

namespace cscc::webview {

namespace {

// Minimal dependency-free COM callback wrapper (replaces WRL/WIL)
template <typename Interface, typename A1, typename A2, typename Fn>
class ComCallback final : public Interface {
public:
    explicit ComCallback(Fn fn) : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE Invoke(A1 a1, A2 a2) override {
        return fn_(a1, a2);
    }

private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Interface, typename A1, typename A2, typename Fn>
Interface* MakeCallback(Fn fn) {
    return new ComCallback<Interface, A1, A2, Fn>(std::move(fn));
}

constexpr wchar_t kWndClass[] = L"CsCheatCheckStandaloneWindow";
constexpr const char* kOriginPrefix = "https://cscc.local";

} // namespace

WebViewWindow::~WebViewWindow() {
    if (controller_) { controller_->Close(); controller_->Release(); controller_ = nullptr; }
    if (webview_) { webview_->Release(); webview_ = nullptr; }
    if (env_) { env_->Release(); env_ = nullptr; }
}

bool WebViewWindow::Create(HINSTANCE hInstance, const std::wstring& title, int width, int height) {
    hInstance_ = hInstance;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &WebViewWindow::WndProcStatic;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    // Pure black brush + DwmExtendFrameIntoClientArea(-1) yields alpha=0 glass transparency over desktop
    wc.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
    wc.lpszClassName = kWndClass;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, 0));
    RegisterClassExW(&wc);

    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    int x = (screenW - width) / 2;
    int y = (screenH - height) / 2;

    DWORD style = WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN;
    DWORD exStyle = WS_EX_APPWINDOW;

    hwnd_ = CreateWindowExW(exStyle, kWndClass, title.c_str(), style,
                            x, y, width, height, nullptr, nullptr, hInstance, this);
    if (!hwnd_) return false;

    // Enable true DWM per-pixel alpha transparency for the startup splash animation (no white/black box!)
    MARGINS glassMargins{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(hwnd_, &glassMargins);
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd_, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
    int noRound = 1; // DWMWCP_DONOTROUND during frameless transparent splash
    DwmSetWindowAttribute(hwnd_, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &noRound, sizeof(noRound));
    COLORREF noBorder = 0xFFFFFFFEu; // DWMWA_COLOR_NONE
    DwmSetWindowAttribute(hwnd_, 34 /*DWMWA_BORDER_COLOR*/, &noBorder, sizeof(noBorder));

    // Keep window hidden until WebView2 finishes navigating so there is zero white/black pre-render flash
    InitWebView2();
    return true;
}

int WebViewWindow::RunMessageLoop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

void WebViewWindow::ExecuteScript(std::string utf8Js) {
    {
        std::lock_guard<std::mutex> lk(scriptMtx_);
        pendingScripts_.push(std::move(utf8Js));
    }
    if (hwnd_) PostMessageW(hwnd_, kMsgExecScript, 0, 0);
}

void WebViewWindow::ResizeCentered(int width, int height) {
    if (!hwnd_ || width < 320 || height < 240) return;
    HMONITOR mon = MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    int x = 100, y = 100;
    if (GetMonitorInfoW(mon, &mi)) {
        int mw = mi.rcWork.right - mi.rcWork.left;
        int mh = mi.rcWork.bottom - mi.rcWork.top;
        x = mi.rcWork.left + (mw - width) / 2;
        y = mi.rcWork.top + (mh - height) / 2;
    }
    SetWindowPos(hwnd_, nullptr, x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
    ResizeWebViewToClient();
}

void WebViewWindow::OnShowAgreement() {
    if (!hwnd_) return;
    int cornerPref = 2; // DWMWCP_ROUND for Agreement and Main card
    DwmSetWindowAttribute(hwnd_, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &cornerPref, sizeof(cornerPref));
    ResizeCentered(660, 570);
}

void WebViewWindow::ExpandToMain() {
    if (!hwnd_) return;
    int cornerPref = 2;
    DwmSetWindowAttribute(hwnd_, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &cornerPref, sizeof(cornerPref));
    ResizeCentered(1380, 700);
}

void WebViewWindow::Minimize() {
    if (hwnd_) ShowWindow(hwnd_, SW_MINIMIZE);
}

void WebViewWindow::Close() {
    if (hwnd_) PostMessageW(hwnd_, WM_CLOSE, 0, 0);
}

void WebViewWindow::BeginDrag() {
    if (!hwnd_) return;
    ReleaseCapture();
    SendMessageW(hwnd_, WM_NCLBUTTONDOWN, HTCAPTION, 0);
}

LRESULT CALLBACK WebViewWindow::WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    WebViewWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<WebViewWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<WebViewWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    return self ? self->WndProc(msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT WebViewWindow::WndProc(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_SIZE:
            ResizeWebViewToClient();
            return 0;
        case kMsgExecScript:
            DrainPendingScripts();
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd_, msg, wParam, lParam);
    }
}

void WebViewWindow::InitWebView2() {
    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring userData = std::wstring(tmpDir) + L"CsCheatCheck_WV2";

    auto* envCb = MakeCallback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler, HRESULT, ICoreWebView2Environment*>(
        [this](HRESULT hr, ICoreWebView2Environment* env) -> HRESULT {
            OnEnvironmentCreated(hr, env);
            return S_OK;
        });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, userData.c_str(), nullptr, envCb);
    envCb->Release();
    if (FAILED(hr)) {
        MessageBoxW(hwnd_, L"WebView2 Runtime not found. Please install Microsoft Edge WebView2 Runtime.", L"CS Cheat Check", MB_ICONERROR);
    }
}

void WebViewWindow::OnEnvironmentCreated(HRESULT hr, ICoreWebView2Environment* env) {
    if (FAILED(hr) || !env) {
        MessageBoxW(hwnd_, L"Failed to create WebView2 environment.", L"CS Cheat Check", MB_ICONERROR);
        return;
    }
    env_ = env;
    env_->AddRef();

    auto* ctrlCb = MakeCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>(
        [this](HRESULT hr2, ICoreWebView2Controller* ctrl) -> HRESULT {
            OnControllerCreated(hr2, ctrl);
            return S_OK;
        });
    env_->CreateCoreWebView2Controller(hwnd_, ctrlCb);
    ctrlCb->Release();
}

void WebViewWindow::OnControllerCreated(HRESULT hr, ICoreWebView2Controller* ctrl) {
    if (FAILED(hr) || !ctrl) {
        MessageBoxW(hwnd_, L"Failed to create WebView2 controller.", L"CS Cheat Check", MB_ICONERROR);
        return;
    }
    controller_ = ctrl;
    controller_->AddRef();

    // Critical: set WebView2 DefaultBackgroundColor to ARGB(0,0,0,0) for transparent splash animation!
    ICoreWebView2Controller2* ctrl2 = nullptr;
    if (SUCCEEDED(controller_->QueryInterface(IID_ICoreWebView2Controller2, reinterpret_cast<void**>(&ctrl2))) && ctrl2) {
        COREWEBVIEW2_COLOR transparent{0, 0, 0, 0};
        ctrl2->put_DefaultBackgroundColor(transparent);
        ctrl2->Release();
    }

    controller_->get_CoreWebView2(&webview_);
    if (!webview_) return;

    // Configure settings cleanly (no artificial lockouts)
    ICoreWebView2Settings* settings = nullptr;
    if (SUCCEEDED(webview_->get_Settings(&settings)) && settings) {
        settings->put_IsScriptEnabled(TRUE);
        settings->put_IsWebMessageEnabled(TRUE);
        settings->put_AreDefaultScriptDialogsEnabled(TRUE);
        settings->put_IsStatusBarEnabled(FALSE);
        settings->put_AreDevToolsEnabled(TRUE);
        // Enable native CSS -webkit-app-region: drag support (3.1.0.0 titlebar & EULA drag)
        ICoreWebView2Settings9* settings9 = nullptr;
        if (SUCCEEDED(settings->QueryInterface(IID_ICoreWebView2Settings9, reinterpret_cast<void**>(&settings9))) && settings9) {
            settings9->put_IsNonClientRegionSupportEnabled(TRUE);
            settings9->Release();
        }
        settings->Release();
    }

    // Fallback Mouse1 drag hook for titlebar / EULA header / .draggable regions
    webview_->AddScriptToExecuteOnDocumentCreated(
        L"(function(){"
        L"  if(window.__csccDragHooked) return; window.__csccDragHooked=true;"
        L"  document.addEventListener('mousedown',function(e){"
        L"    if(e.button!==0) return;"
        L"    var t=e.target;"
        L"    if(!t||!t.closest) return;"
        L"    if(t.closest('button,a,input,select,textarea,[role=\"button\"],[role=\"menuitem\"],.no-drag')) return;"
        L"    var inDrag=!!t.closest('.sh-titlebar,.draggable,[data-tauri-drag-region]');"
        L"    if(!inDrag && e.clientY<=48){ inDrag=true; }"
        L"    if(!inDrag){"
        L"      try{ var st=getComputedStyle(t); if(st.webkitAppRegion==='drag'||st.appRegion==='drag') inDrag=true; }catch(_){}"
        L"    }"
        L"    if(inDrag && window.chrome && window.chrome.webview){"
        L"      e.preventDefault();"
        L"      window.chrome.webview.postMessage('dragWindow');"
        L"    }"
        L"  },true);"
        L"})();",
        nullptr);

    // Intercept https://cscc.local/* and serve all 156 embedded assets from memory!
    webview_->AddWebResourceRequestedFilter(L"https://cscc.local/*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL);

    EventRegistrationToken reqToken{};
    auto* reqCb = MakeCallback<ICoreWebView2WebResourceRequestedEventHandler, ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs*>(
        [this](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
            ICoreWebView2WebResourceRequest* req = nullptr;
            if (FAILED(args->get_Request(&req)) || !req) return S_OK;
            LPWSTR uriW = nullptr;
            if (SUCCEEDED(req->get_Uri(&uriW)) && uriW) {
                std::string uri = util::WideToUtf8(uriW);
                CoTaskMemFree(uriW);
                std::string path = "/index.html";
                if (uri.rfind(kOriginPrefix, 0) == 0) {
                    path = uri.substr(std::strlen(kOriginPrefix));
                    if (path.empty() || path == "/") path = "/index.html";
                }
                const EmbeddedAsset* asset = FindEmbeddedAsset(path);
                if (!asset) {
                    // SPA fallback for client-side routes without extension
                    if (path.find('.') == std::string::npos) {
                        asset = FindEmbeddedAsset("/index.html");
                    }
                }
                if (asset && env_) {
                    IStream* stream = SHCreateMemStream(asset->data, static_cast<UINT>(asset->size));
                    if (stream) {
                        std::wstring headers = L"Content-Type: " + util::Utf8ToWide(asset->mime_type) +
                                               L"\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-cache";
                        ICoreWebView2WebResourceResponse* resp = nullptr;
                        if (SUCCEEDED(env_->CreateWebResourceResponse(stream, 200, L"OK", headers.c_str(), &resp)) && resp) {
                            args->put_Response(resp);
                            resp->Release();
                        }
                        stream->Release();
                    }
                }
            }
            req->Release();
            return S_OK;
        });
    webview_->add_WebResourceRequested(reqCb, &reqToken);
    reqCb->Release();

    // Receive JS -> C++ messages
    EventRegistrationToken msgToken{};
    auto* msgCb = MakeCallback<ICoreWebView2WebMessageReceivedEventHandler, ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*>(
        [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
            LPWSTR msgW = nullptr;
            if (SUCCEEDED(args->TryGetWebMessageAsString(&msgW)) && msgW) {
                std::string msg = util::WideToUtf8(msgW);
                CoTaskMemFree(msgW);
                if (onMessage_) onMessage_(msg);
            }
            return S_OK;
        });
    webview_->add_WebMessageReceived(msgCb, &msgToken);
    msgCb->Release();

    // Fire OnReady when initial index.html finishes loading
    EventRegistrationToken navToken{};
    auto* navCb = MakeCallback<ICoreWebView2NavigationCompletedEventHandler, ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs*>(
        [this](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs* args) -> HRESULT {
            BOOL ok = FALSE;
            if (args) args->get_IsSuccess(&ok);
            if (ok && !readyFired_) {
                readyFired_ = true;
                DrainPendingScripts();
                if (onReady_) onReady_();
                if (hwnd_) {
                    ShowWindow(hwnd_, SW_SHOW);
                    UpdateWindow(hwnd_);
                }
            }
            return S_OK;
        });
    webview_->add_NavigationCompleted(navCb, &navToken);
    navCb->Release();

    ResizeWebViewToClient();
    controller_->put_IsVisible(TRUE);
    webview_->Navigate(L"https://cscc.local/index.html");
}

void WebViewWindow::ResizeWebViewToClient() {
    if (!controller_ || !hwnd_) return;
    RECT bounds{};
    GetClientRect(hwnd_, &bounds);
    controller_->put_Bounds(bounds);
}

void WebViewWindow::DrainPendingScripts() {
    if (!webview_) return;
    std::queue<std::string> batch;
    {
        std::lock_guard<std::mutex> lk(scriptMtx_);
        std::swap(batch, pendingScripts_);
    }
    while (!batch.empty()) {
        std::wstring jsW = util::Utf8ToWide(batch.front());
        batch.pop();
        webview_->ExecuteScript(jsW.c_str(), nullptr);
    }
}

} // namespace cscc::webview
