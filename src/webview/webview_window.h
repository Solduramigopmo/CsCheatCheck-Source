// src/webview/webview_window.h
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <functional>
#include <mutex>
#include <queue>
#include <string>

struct ICoreWebView2;
struct ICoreWebView2Controller;
struct ICoreWebView2Environment;

namespace cscc::webview {

class WebViewWindow {
public:
    using MessageCallback = std::function<void(const std::string&)>;
    using ReadyCallback = std::function<void()>;

    WebViewWindow() = default;
    ~WebViewWindow();

    bool Create(HINSTANCE hInstance, const std::wstring& title, int width, int height);
    int RunMessageLoop();

    void SetMessageCallback(MessageCallback cb) { onMessage_ = std::move(cb); }
    void SetReadyCallback(ReadyCallback cb) { onReady_ = std::move(cb); }

    // Thread-safe JS execution on UI thread
    void ExecuteScript(std::string utf8Js);

    // Window operations callable from UI thread
    void ResizeCentered(int width, int height);
    void ExpandToMain();
    void OnShowAgreement();
    void Minimize();
    void Close();
    void BeginDrag();

    HWND Hwnd() const { return hwnd_; }

private:
    static LRESULT CALLBACK WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT WndProc(UINT msg, WPARAM wParam, LPARAM lParam);

    void InitWebView2();
    void OnEnvironmentCreated(HRESULT hr, ICoreWebView2Environment* env);
    void OnControllerCreated(HRESULT hr, ICoreWebView2Controller* ctrl);
    void ResizeWebViewToClient();
    void DrainPendingScripts();

    static constexpr UINT kMsgExecScript = WM_APP + 101;

    HINSTANCE hInstance_ = nullptr;
    HWND hwnd_ = nullptr;
    ICoreWebView2Environment* env_ = nullptr;
    ICoreWebView2Controller* controller_ = nullptr;
    ICoreWebView2* webview_ = nullptr;

    MessageCallback onMessage_;
    ReadyCallback onReady_;

    std::mutex scriptMtx_;
    std::queue<std::string> pendingScripts_;
    bool readyFired_ = false;
};

} // namespace cscc::webview
