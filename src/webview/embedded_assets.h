// src/webview/embedded_assets.h
#pragma once

#include <cstddef>
#include <string_view>

namespace cscc::webview {

struct EmbeddedAsset {
    const char* path;
    const char* mime_type;
    const unsigned char* data;
    std::size_t size;
};

const EmbeddedAsset* FindEmbeddedAsset(std::string_view path);

} // namespace cscc::webview
