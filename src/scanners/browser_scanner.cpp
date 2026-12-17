// src/scanners/browser_scanner.cpp
#include "scanners/browser_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace cscc::scanners {

namespace {

// SQLite open & deserialize flags
constexpr int kSqliteOpenReadOnly  = 0x00000001;
constexpr int kSqliteOpenReadWrite = 0x00000002;
constexpr int kSqliteOk            = 0;
constexpr int kSqliteRow           = 100;
constexpr int kSqliteDone          = 101;
constexpr unsigned int kSqliteDeserFreeOnClose = 1;
constexpr unsigned int kSqliteDeserReadOnly    = 4;

// Dynamically loaded Windows built-in winsqlite3.dll (or sqlite3.dll) — zero external DLL dependency
struct SqliteApi {
    HMODULE mod = nullptr;
    using fn_open_v2      = int (__stdcall*)(const char*, void**, int, const char*);
    using fn_close        = int (__stdcall*)(void*);
    using fn_close_v2     = int (__stdcall*)(void*);
    using fn_prepare_v2   = int (__stdcall*)(void*, const char*, int, void**, const char**);
    using fn_step         = int (__stdcall*)(void*);
    using fn_finalize     = int (__stdcall*)(void*);
    using fn_column_text  = const unsigned char* (__stdcall*)(void*, int);
    using fn_column_int64 = int64_t (__stdcall*)(void*, int);
    using fn_backup_init  = void* (__stdcall*)(void*, const char*, void*, const char*);
    using fn_backup_step  = int (__stdcall*)(void*, int);
    using fn_backup_fin   = int (__stdcall*)(void*);
    using fn_serialize    = unsigned char* (__stdcall*)(void*, const char*, int64_t*, unsigned int);
    using fn_deserialize  = int (__stdcall*)(void*, const char*, unsigned char*, int64_t, int64_t, unsigned int);
    using fn_free         = void (__stdcall*)(void*);

    fn_open_v2      open_v2      = nullptr;
    fn_close        close        = nullptr;
    fn_close_v2     close_v2     = nullptr;
    fn_prepare_v2   prepare_v2   = nullptr;
    fn_step         step         = nullptr;
    fn_finalize     finalize     = nullptr;
    fn_column_text  column_text  = nullptr;
    fn_column_int64 column_int64 = nullptr;
    fn_backup_init  backup_init  = nullptr;
    fn_backup_step  backup_step  = nullptr;
    fn_backup_fin   backup_fin   = nullptr;
    fn_serialize    serialize    = nullptr;
    fn_deserialize  deserialize  = nullptr;
    fn_free         sql_free     = nullptr;

    bool Load() {
        mod = LoadLibraryW(L"winsqlite3.dll");
        if (!mod) mod = LoadLibraryW(L"sqlite3.dll");
        if (!mod) return false;
        open_v2      = reinterpret_cast<fn_open_v2>(GetProcAddress(mod, "sqlite3_open_v2"));
        close        = reinterpret_cast<fn_close>(GetProcAddress(mod, "sqlite3_close"));
        close_v2     = reinterpret_cast<fn_close_v2>(GetProcAddress(mod, "sqlite3_close_v2"));
        prepare_v2   = reinterpret_cast<fn_prepare_v2>(GetProcAddress(mod, "sqlite3_prepare_v2"));
        step         = reinterpret_cast<fn_step>(GetProcAddress(mod, "sqlite3_step"));
        finalize     = reinterpret_cast<fn_finalize>(GetProcAddress(mod, "sqlite3_finalize"));
        column_text  = reinterpret_cast<fn_column_text>(GetProcAddress(mod, "sqlite3_column_text"));
        column_int64 = reinterpret_cast<fn_column_int64>(GetProcAddress(mod, "sqlite3_column_int64"));
        backup_init  = reinterpret_cast<fn_backup_init>(GetProcAddress(mod, "sqlite3_backup_init"));
        backup_step  = reinterpret_cast<fn_backup_step>(GetProcAddress(mod, "sqlite3_backup_step"));
        backup_fin   = reinterpret_cast<fn_backup_fin>(GetProcAddress(mod, "sqlite3_backup_finish"));
        serialize    = reinterpret_cast<fn_serialize>(GetProcAddress(mod, "sqlite3_serialize"));
        deserialize  = reinterpret_cast<fn_deserialize>(GetProcAddress(mod, "sqlite3_deserialize"));
        sql_free     = reinterpret_cast<fn_free>(GetProcAddress(mod, "sqlite3_free"));
        return open_v2 && (close || close_v2) && prepare_v2 && step && finalize && column_text && column_int64;
    }

    void CloseDb(void* conn) const {
        if (!conn) return;
        if (close_v2) close_v2(conn);
        else if (close) close(conn);
    }

    bool SmokeTest(void* conn) const {
        if (!conn) return false;
        void* stmt = nullptr;
        if (prepare_v2(conn, "SELECT 1 FROM sqlite_master LIMIT 1", -1, &stmt, nullptr) != kSqliteOk || !stmt) {
            return false;
        }
        int rc = step(stmt);
        finalize(stmt);
        return (rc == kSqliteRow || rc == kSqliteDone);
    }

    // Tier 0 / Tier 1 serialize -> :memory: deserialize (matching sub_1402CA8D0)
    void* SerializeToMemory(void* srcConn) const {
        if (!srcConn || !serialize || !deserialize || !sql_free) return nullptr;
        int64_t sz = 0;
        unsigned char* buf = serialize(srcConn, "main", &sz, 0);
        if (!buf || sz <= 0) {
            if (buf) sql_free(buf);
            return nullptr;
        }
        void* memConn = nullptr;
        if (open_v2(":memory:", &memConn, kSqliteOpenReadWrite, nullptr) != kSqliteOk || !memConn) {
            sql_free(buf);
            return nullptr;
        }
        int rc = deserialize(memConn, "main", buf, sz, sz, kSqliteDeserFreeOnClose | kSqliteDeserReadOnly);
        if (rc != kSqliteOk) {
            sql_free(buf);
            CloseDb(memConn);
            return nullptr;
        }
        if (!SmokeTest(memConn)) {
            CloseDb(memConn);
            return nullptr;
        }
        return memConn;
    }

    void* BackupToMemory(void* srcConn) const {
        if (!srcConn || !backup_init || !backup_step || !backup_fin) return nullptr;
        void* memConn = nullptr;
        if (open_v2(":memory:", &memConn, kSqliteOpenReadWrite, nullptr) != kSqliteOk || !memConn) {
            return nullptr;
        }
        void* bk = backup_init(memConn, "main", srcConn, "main");
        if (!bk) {
            CloseDb(memConn);
            return nullptr;
        }
        int rc = backup_step(bk, -1);
        backup_fin(bk);
        if (rc != kSqliteDone && rc != kSqliteOk) {
            CloseDb(memConn);
            return nullptr;
        }
        if (!SmokeTest(memConn)) {
            CloseDb(memConn);
            return nullptr;
        }
        return memConn;
    }

    ~SqliteApi() {
        if (mod) FreeLibrary(mod);
    }
};

// Shared-read file copy (handles exclusively-open browser DBs via FILE_SHARE_READ|WRITE|DELETE)
bool CopyFileShared(const std::filesystem::path& src, const std::filesystem::path& dst) {
    HANDLE hIn = CreateFileW(src.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hIn == INVALID_HANDLE_VALUE) {
        return CopyFileW(src.c_str(), dst.c_str(), FALSE) != 0;
    }
    HANDLE hOut = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE) {
        CloseHandle(hIn);
        return false;
    }
    std::vector<char> buf(65536);
    DWORD rd = 0, wr = 0;
    bool ok = true;
    while (ReadFile(hIn, buf.data(), static_cast<DWORD>(buf.size()), &rd, nullptr) && rd > 0) {
        if (!WriteFile(hOut, buf.data(), rd, &wr, nullptr) || wr != rd) {
            ok = false;
            break;
        }
    }
    CloseHandle(hOut);
    CloseHandle(hIn);
    return ok;
}

// 4-tier bulletproof SQLite opener matching CsCheatCheck 2.8.3.0 (sub_1402CA8D0):
// Copies DB + -wal + -shm via CopyFileShared -> Tier 0 (RW WAL replay -> :memory:) ->
// Tier 1 (RO copy) -> Tier 2 (RO original -> sqlite3_backup :memory:) -> Tier 3 (direct RO)
struct SafeSqliteHandle {
    const SqliteApi& sql;
    void* conn = nullptr;
    std::filesystem::path tmpDir;
    std::filesystem::path tmpDb;
    std::filesystem::path tmpWal;
    std::filesystem::path tmpShm;

    SafeSqliteHandle(const SqliteApi& api, const std::filesystem::path& srcDb, int tag) : sql(api) {
        std::error_code ec;
        if (!std::filesystem::exists(srcDb, ec)) return;

        wchar_t baseTmp[MAX_PATH]{};
        GetTempPathW(MAX_PATH, baseTmp);
        tmpDir = std::filesystem::path(baseTmp) /
                 (L"cscc_db_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(tag));
        CreateDirectoryW(tmpDir.c_str(), nullptr);

        tmpDb  = tmpDir / L"target.db";
        tmpWal = tmpDir / L"target.db-wal";
        tmpShm = tmpDir / L"target.db-shm";

        bool copied = CopyFileShared(srcDb, tmpDb);
        if (copied) {
            std::filesystem::path srcWal = srcDb;
            srcWal += L"-wal";
            std::filesystem::path srcShm = srcDb;
            srcShm += L"-shm";
            if (std::filesystem::exists(srcWal, ec)) CopyFileShared(srcWal, tmpWal);
            if (std::filesystem::exists(srcShm, ec)) CopyFileShared(srcShm, tmpShm);

            std::string tmpUtf8 = util::WideToUtf8(tmpDb.wstring());

            // Tier 0: READWRITE on temp copy to trigger WAL replay -> serialize/deserialize or backup to :memory:
            void* rwConn = nullptr;
            if (sql.open_v2(tmpUtf8.c_str(), &rwConn, kSqliteOpenReadWrite, nullptr) == kSqliteOk && rwConn) {
                void* st = nullptr;
                if (sql.prepare_v2(rwConn, "SELECT count(*) FROM sqlite_master", -1, &st, nullptr) == kSqliteOk && st) {
                    sql.step(st);
                    sql.finalize(st);
                }
                if (void* mem = sql.SerializeToMemory(rwConn)) {
                    sql.CloseDb(rwConn);
                    conn = mem;
                    return;
                }
                if (void* mem = sql.BackupToMemory(rwConn)) {
                    sql.CloseDb(rwConn);
                    conn = mem;
                    return;
                }
                if (sql.SmokeTest(rwConn)) {
                    conn = rwConn;
                    return;
                }
                sql.CloseDb(rwConn);
            }

            // Tier 1: READONLY on temp copy -> serialize/deserialize or direct RO
            void* roConn = nullptr;
            if (sql.open_v2(tmpUtf8.c_str(), &roConn, kSqliteOpenReadOnly, nullptr) == kSqliteOk && roConn) {
                if (void* mem = sql.SerializeToMemory(roConn)) {
                    sql.CloseDb(roConn);
                    conn = mem;
                    return;
                }
                if (sql.SmokeTest(roConn)) {
                    conn = roConn;
                    return;
                }
                sql.CloseDb(roConn);
            }
        }

        // Tier 2: READONLY on original -> online sqlite3_backup to :memory:
        std::string origUtf8 = util::WideToUtf8(srcDb.wstring());
        void* origConn = nullptr;
        if (sql.open_v2(origUtf8.c_str(), &origConn, kSqliteOpenReadOnly, nullptr) == kSqliteOk && origConn) {
            if (void* mem = sql.BackupToMemory(origConn)) {
                sql.CloseDb(origConn);
                conn = mem;
                return;
            }
            // Tier 3: Direct READONLY fallback with smoke test
            if (sql.SmokeTest(origConn)) {
                conn = origConn;
                return;
            }
            sql.CloseDb(origConn);
        }
    }

    ~SafeSqliteHandle() {
        if (conn) sql.CloseDb(conn);
        if (!tmpDb.empty())  DeleteFileW(tmpDb.c_str());
        if (!tmpWal.empty()) DeleteFileW(tmpWal.c_str());
        if (!tmpShm.empty()) DeleteFileW(tmpShm.c_str());
        if (!tmpDir.empty()) RemoveDirectoryW(tmpDir.c_str());
    }
};

std::string SafeColStr(const SqliteApi& api, void* stmt, int col) {
    const unsigned char* p = api.column_text(stmt, col);
    return p ? reinterpret_cast<const char*>(p) : std::string();
}

std::wstring GetKnownDir(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring res;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
        res = p;
        CoTaskMemFree(p);
    }
    return res;
}

std::string UrlDecode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() &&
            std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
                if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
                return 0;
            };
            char decoded = static_cast<char>((hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]));
            out.push_back(decoded);
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::string FileUriToWinPath(const std::string& uri) {
    std::string p = uri;
    if (p.rfind("file:///", 0) == 0) {
        p = p.substr(8);
    } else if (p.rfind("file://", 0) == 0) {
        p = "\\\\" + p.substr(7);
    }
    p = UrlDecode(p);
    std::replace(p.begin(), p.end(), '/', '\\');
    return p;
}

// Lightweight JSON field extractors for Firefox moz_annos metaData & downloads.json
std::string ExtractJsonStrField(const std::string& obj, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t pos = obj.find(pat);
    if (pos == std::string::npos) return {};
    pos = obj.find(':', pos + pat.size());
    if (pos == std::string::npos) return {};
    size_t q1 = obj.find('"', pos + 1);
    if (q1 == std::string::npos) return {};
    std::string out;
    for (size_t i = q1 + 1; i < obj.size(); ++i) {
        if (obj[i] == '\\' && i + 1 < obj.size()) {
            char n = obj[++i];
            if (n == '"' || n == '\\' || n == '/') out.push_back(n);
            else if (n == 'n') out.push_back('\n');
            else if (n == 't') out.push_back('\t');
            else out.push_back(n);
        } else if (obj[i] == '"') {
            break;
        } else {
            out.push_back(obj[i]);
        }
    }
    return out;
}

int64_t ExtractJsonIntField(const std::string& obj, const std::string& key, int64_t defVal = 0) {
    std::string pat = "\"" + key + "\"";
    size_t pos = obj.find(pat);
    if (pos == std::string::npos) return defVal;
    pos = obj.find(':', pos + pat.size());
    if (pos == std::string::npos) return defVal;
    ++pos;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t')) ++pos;
    if (pos >= obj.size()) return defVal;
    char* endPtr = nullptr;
    int64_t v = std::strtoll(obj.c_str() + pos, &endPtr, 10);
    return (endPtr != obj.c_str() + pos) ? v : defVal;
}

void EvaluateDownloadMatch(const core::DetectionDatabase& db, BrowserDownloadItem& dl) {
    auto nameHit = db.MatchFileNameOrPath(dl.filename, {});
    if (nameHit.suspicious) {
        dl.catalogSuspicious = true;
        dl.catalogMatchedRule = nameHit.rule;
        dl.catalogMatchBasis = "current_name";
        return;
    }
    auto pathHit = db.MatchFileNameOrPath(dl.filename, dl.targetPath);
    if (pathHit.suspicious) {
        dl.catalogSuspicious = true;
        dl.catalogMatchedRule = pathHit.rule;
        dl.catalogMatchBasis = "current_path";
        return;
    }
    auto urlHit = db.MatchDomainOrUrl(dl.url);
    if (urlHit.suspicious) {
        dl.catalogSuspicious = true;
        dl.catalogMatchedRule = urlHit.rule;
        dl.catalogMatchBasis = "url";
    }
}

void ScanChromiumDb(const SqliteApi& sql, const std::filesystem::path& histDb, const std::string& browserName,
                    const core::DetectionDatabase& db, BrowserScanResult& out, int& tag,
                    int64_t& nextHistId, int64_t& nextDlId) {
    SafeSqliteHandle h(sql, histDb, ++tag);
    if (!h.conn) return;

    // 1. Chromium History (full table, ordered newest first, matching sub_1402E2920)
    {
        void* stmt = nullptr;
        const char* qHist = "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 25000";
        if (sql.prepare_v2(h.conn, qHist, -1, &stmt, nullptr) == kSqliteOk && stmt) {
            while (sql.step(stmt) == kSqliteRow) {
                BrowserHistoryItem item;
                item.id = ++nextHistId;
                item.url = SafeColStr(sql, stmt, 0);
                if (item.url.empty()) continue;
                item.title = SafeColStr(sql, stmt, 1);
                if (item.title.empty()) item.title = item.url;
                item.visitCount = sql.column_int64(stmt, 2);
                item.lastVisit = util::ChromeTimeToIsoString(sql.column_int64(stmt, 3));
                item.browser = browserName;
                item.suspicious = db.MatchDomainOrUrl(item.url).suspicious;
                out.history.push_back(std::move(item));
            }
            sql.finalize(stmt);
        }
    }

    // 2. Chromium Downloads + URL chains (matching sub_1402E5600)
    {
        void* stmt = nullptr;
        const char* qDl =
            "SELECT d.target_path, d.start_time, d.end_time, d.total_bytes, d.received_bytes, d.state, d.tab_url, "
            "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1) "
            "FROM downloads d ORDER BY d.start_time DESC LIMIT 10000";
        if (sql.prepare_v2(h.conn, qDl, -1, &stmt, nullptr) == kSqliteOk && stmt) {
            while (sql.step(stmt) == kSqliteRow) {
                BrowserDownloadItem dl;
                dl.id = ++nextDlId;
                dl.targetPath = SafeColStr(sql, stmt, 0);
                std::filesystem::path tp(util::Utf8ToWide(dl.targetPath));
                dl.filename = util::WideToUtf8(tp.filename().wstring());
                dl.startTime = util::ChromeTimeToIsoString(sql.column_int64(stmt, 1));
                dl.endTime = util::ChromeTimeToIsoString(sql.column_int64(stmt, 2));
                dl.totalBytes = sql.column_int64(stmt, 3);
                dl.receivedBytes = sql.column_int64(stmt, 4);
                dl.state = static_cast<int>(sql.column_int64(stmt, 5));
                std::string chainUrl = SafeColStr(sql, stmt, 7);
                dl.url = !chainUrl.empty() ? chainUrl : SafeColStr(sql, stmt, 6);
                dl.browser = browserName;
                EvaluateDownloadMatch(db, dl);
                out.downloads.push_back(std::move(dl));
            }
            sql.finalize(stmt);
        }
    }
}

void ScanGeckoDownloadsJson(const std::filesystem::path& dlJsonPath, const std::string& browserName,
                            const core::DetectionDatabase& db, BrowserScanResult& out,
                            std::unordered_set<std::string>& seenKeys, int64_t& nextDlId) {
    std::error_code ec;
    if (!std::filesystem::exists(dlJsonPath, ec)) return;
    std::ifstream in(dlJsonPath, std::ios::binary);
    if (!in) return;
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string content = ss.str();
    if (content.empty()) return;

    // Parse each download object inside downloads.json ("url", "path", "startTime", "totalBytes", "succeeded")
    size_t pos = 0;
    while ((pos = content.find("\"url\"", pos)) != std::string::npos) {
        size_t objStart = content.rfind('{', pos);
        size_t objEnd = content.find('}', pos);
        if (objStart == std::string::npos || objEnd == std::string::npos || objEnd <= objStart) {
            pos += 5;
            continue;
        }
        // Extend to enclosing object if nested inside "source":{...}
        size_t outerStart = (objStart > 0) ? content.rfind('{', objStart - 1) : objStart;
        size_t outerEnd = content.find('}', objEnd + 1);
        std::string slice;
        if (outerStart != std::string::npos && outerEnd != std::string::npos && (outerEnd - outerStart) < 4096) {
            slice = content.substr(outerStart, outerEnd - outerStart + 1);
            pos = outerEnd + 1;
        } else {
            slice = content.substr(objStart, objEnd - objStart + 1);
            pos = objEnd + 1;
        }

        std::string url = ExtractJsonStrField(slice, "url");
        std::string target = ExtractJsonStrField(slice, "path");
        if (url.empty() && target.empty()) continue;

        std::string key = util::ToLowerAscii(target + "|" + url);
        if (!seenKeys.insert(key).second) continue;

        BrowserDownloadItem dl;
        dl.id = ++nextDlId;
        dl.url = url;
        dl.targetPath = target;
        if (!target.empty()) {
            std::filesystem::path tp(util::Utf8ToWide(target));
            dl.filename = util::WideToUtf8(tp.filename().wstring());
        }
        int64_t startMs = ExtractJsonIntField(slice, "startTime", 0);
        int64_t endMs = ExtractJsonIntField(slice, "endTime", startMs);
        if (startMs > 0) dl.startTime = util::UnixSecondsToIsoString(startMs / 1000LL);
        if (endMs > 0) dl.endTime = util::UnixSecondsToIsoString(endMs / 1000LL);
        dl.totalBytes = ExtractJsonIntField(slice, "totalBytes", 0);
        dl.receivedBytes = ExtractJsonIntField(slice, "currentBytes", dl.totalBytes);
        dl.state = (slice.find("\"succeeded\":true") != std::string::npos) ? 1 : 2;
        dl.browser = browserName;
        EvaluateDownloadMatch(db, dl);
        out.downloads.push_back(std::move(dl));
    }
}

void ScanGeckoProfile(const SqliteApi& sql, const std::filesystem::path& placesDb, const std::string& browserName,
                      const core::DetectionDatabase& db, BrowserScanResult& out, int& tag,
                      int64_t& nextHistId, int64_t& nextDlId) {
    std::error_code ec;
    if (!std::filesystem::exists(placesDb, ec)) return;

    SafeSqliteHandle h(sql, placesDb, ++tag);
    std::unordered_set<std::string> seenDlKeys;

    if (h.conn) {
        // 1. Firefox/Gecko History (matching sub_1402E4080)
        {
            void* stmt = nullptr;
            const char* q =
                "SELECT p.url, p.title, p.visit_count, p.last_visit_date "
                "FROM moz_places p WHERE p.visit_count > 0 ORDER BY p.last_visit_date DESC LIMIT 25000";
            if (sql.prepare_v2(h.conn, q, -1, &stmt, nullptr) == kSqliteOk && stmt) {
                while (sql.step(stmt) == kSqliteRow) {
                    BrowserHistoryItem item;
                    item.id = ++nextHistId;
                    item.url = SafeColStr(sql, stmt, 0);
                    if (item.url.empty()) continue;
                    item.title = SafeColStr(sql, stmt, 1);
                    if (item.title.empty()) item.title = item.url;
                    item.visitCount = sql.column_int64(stmt, 2);
                    int64_t unixMicros = sql.column_int64(stmt, 3);
                    if (unixMicros > 0) item.lastVisit = util::UnixSecondsToIsoString(unixMicros / 1000000LL);
                    item.browser = browserName;
                    item.suspicious = db.MatchDomainOrUrl(item.url).suspicious;
                    out.history.push_back(std::move(item));
                }
                sql.finalize(stmt);
            }
        }

        // 2. Firefox/Gecko Downloads via moz_annos (destinationFileURI + metaData, matching sub_1402E71C0)
        {
            std::unordered_map<int64_t, std::string> metaByPlace;
            void* mstmt = nullptr;
            const char* qMeta =
                "SELECT a.place_id, a.content FROM moz_annos a "
                "JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id "
                "WHERE attr.name = 'downloads/metaData'";
            if (sql.prepare_v2(h.conn, qMeta, -1, &mstmt, nullptr) == kSqliteOk && mstmt) {
                while (sql.step(mstmt) == kSqliteRow) {
                    metaByPlace[sql.column_int64(mstmt, 0)] = SafeColStr(sql, mstmt, 1);
                }
                sql.finalize(mstmt);
            }

            void* dstmt = nullptr;
            const char* qDl =
                "SELECT a.place_id, p.url, a.content, a.dateAdded, a.lastModified "
                "FROM moz_annos a "
                "JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id "
                "JOIN moz_places p ON a.place_id = p.id "
                "WHERE attr.name = 'downloads/destinationFileURI' "
                "ORDER BY a.dateAdded DESC LIMIT 10000";
            if (sql.prepare_v2(h.conn, qDl, -1, &dstmt, nullptr) == kSqliteOk && dstmt) {
                while (sql.step(dstmt) == kSqliteRow) {
                    int64_t placeId = sql.column_int64(dstmt, 0);
                    BrowserDownloadItem dl;
                    dl.id = ++nextDlId;
                    dl.url = SafeColStr(sql, dstmt, 1);
                    dl.targetPath = FileUriToWinPath(SafeColStr(sql, dstmt, 2));
                    if (!dl.targetPath.empty()) {
                        std::filesystem::path tp(util::Utf8ToWide(dl.targetPath));
                        dl.filename = util::WideToUtf8(tp.filename().wstring());
                    }
                    int64_t addedMicros = sql.column_int64(dstmt, 3);
                    int64_t modMicros = sql.column_int64(dstmt, 4);
                    if (addedMicros > 0) dl.startTime = util::UnixSecondsToIsoString(addedMicros / 1000000LL);
                    if (modMicros > 0) dl.endTime = util::UnixSecondsToIsoString(modMicros / 1000000LL);
                    dl.state = 1;

                    auto mit = metaByPlace.find(placeId);
                    if (mit != metaByPlace.end() && !mit->second.empty()) {
                        int64_t endMs = ExtractJsonIntField(mit->second, "endTime", 0);
                        int64_t fsz = ExtractJsonIntField(mit->second, "fileSize", 0);
                        int64_t st = ExtractJsonIntField(mit->second, "state", 1);
                        if (endMs > 0) dl.endTime = util::UnixSecondsToIsoString(endMs / 1000LL);
                        if (fsz > 0) {
                            dl.totalBytes = fsz;
                            dl.receivedBytes = fsz;
                        }
                        dl.state = static_cast<int>(st);
                    }

                    dl.browser = browserName;
                    EvaluateDownloadMatch(db, dl);
                    seenDlKeys.insert(util::ToLowerAscii(dl.targetPath + "|" + dl.url));
                    out.downloads.push_back(std::move(dl));
                }
                sql.finalize(dstmt);
            }
        }
    }

    // 3. Also scan downloads.json inside the same Gecko profile directory (matching sub_1402EAA30)
    ScanGeckoDownloadsJson(placesDb.parent_path() / L"downloads.json", browserName, db, out, seenDlKeys, nextDlId);
}

void ScanHostsFile(const core::DetectionDatabase& db, BrowserScanResult& out) {
    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::filesystem::path hostsPath = std::filesystem::path(sysDir) / L"drivers" / L"etc" / L"hosts";
    std::ifstream in(hostsPath);
    if (!in) return;
    std::string line;
    std::unordered_set<std::string> seen;
    while (std::getline(in, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream iss(line);
        std::string ip, host;
        if (!(iss >> ip)) continue;
        while (iss >> host) {
            std::string lh = util::ToLowerAscii(host);
            if (!seen.insert(ip + "|" + lh).second) continue;
            HostsEntry he;
            he.ip = ip;
            he.hostname = host;
            he.isBlock = (ip == "0.0.0.0" || ip == "::" ||
                          ((ip == "127.0.0.1" || ip == "::1") && lh != "localhost" && lh != "localhost.localdomain"));
            auto hit = db.MatchDomainOrUrl(host);
            if (hit.suspicious) {
                he.suspicious = true;
                he.matchedRule = hit.rule;
            }
            out.hosts.push_back(std::move(he));
        }
    }
}

struct DNS_CACHE_ENTRY_LOCAL {
    DNS_CACHE_ENTRY_LOCAL* pNext;
    PWSTR pszName;
    WORD wType;
    WORD wDataLength;
    DWORD dwFlags;
};

void ScanDnsCache(const core::DetectionDatabase& db, BrowserScanResult& out) {
    HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
    if (!hDns) return;
    using fn_get_cache = BOOL (WINAPI*)(DNS_CACHE_ENTRY_LOCAL**);
    using fn_free = void (WINAPI*)(void*, int);
    auto getCache = reinterpret_cast<fn_get_cache>(GetProcAddress(hDns, "DnsGetCacheDataTable"));
    auto dnsFree = reinterpret_cast<fn_free>(GetProcAddress(hDns, "DnsFree"));
    if (getCache) {
        DNS_CACHE_ENTRY_LOCAL* head = nullptr;
        if (getCache(&head) && head) {
            std::unordered_set<std::string> seen;
            DNS_CACHE_ENTRY_LOCAL* cur = head;
            while (cur) {
                DNS_CACHE_ENTRY_LOCAL* next = cur->pNext;
                if (cur->pszName) {
                    std::string dom = util::WideToUtf8(cur->pszName);
                    std::string key = util::ToLowerAscii(dom) + ":" + std::to_string(cur->wType);
                    if (!dom.empty() && seen.insert(key).second) {
                        DnsCacheEntry e;
                        e.domain = dom;
                        switch (cur->wType) {
                            case 1:  e.recordType = "A"; break;
                            case 2:  e.recordType = "NS"; break;
                            case 5:  e.recordType = "CNAME"; break;
                            case 6:  e.recordType = "SOA"; break;
                            case 12: e.recordType = "PTR"; break;
                            case 15: e.recordType = "MX"; break;
                            case 16: e.recordType = "TXT"; break;
                            case 28: e.recordType = "AAAA"; break;
                            case 33: e.recordType = "SRV"; break;
                            case 64: e.recordType = "SVCB"; break;
                            case 65: e.recordType = "HTTPS"; break;
                            default: e.recordType = "TYPE" + std::to_string(cur->wType); break;
                        }
                        auto hit = db.MatchDomainOrUrl(dom);
                        e.suspicious = hit.suspicious;
                        e.matchedRule = hit.rule;
                        out.dns.push_back(std::move(e));
                    }
                    if (dnsFree) dnsFree(cur->pszName, 0);
                }
                if (dnsFree) dnsFree(cur, 0);
                cur = next;
            }
        }
    }
    FreeLibrary(hDns);
}

// Parse Gecko profiles.ini to catch custom/relocated profile paths (matching sub_1402D1630)
std::vector<std::filesystem::path> ParseGeckoProfilesIni(const std::filesystem::path& appRoot) {
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    auto iniPath = appRoot / L"profiles.ini";
    if (!std::filesystem::exists(iniPath, ec)) return out;
    std::ifstream in(iniPath);
    if (!in) return out;
    std::string line, curPath;
    bool isRelative = true;
    auto flush = [&]() {
        if (curPath.empty()) return;
        std::wstring wp = util::Utf8ToWide(curPath);
        std::replace(wp.begin(), wp.end(), L'/', L'\\');
        std::filesystem::path p = isRelative ? (appRoot / wp) : std::filesystem::path(wp);
        if (std::filesystem::exists(p / L"places.sqlite", ec)) out.push_back(p / L"places.sqlite");
        curPath.clear();
        isRelative = true;
    };
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
        if (line.empty()) continue;
        if (line.front() == '[') { flush(); continue; }
        if (line.rfind("Path=", 0) == 0) curPath = line.substr(5);
        else if (line.rfind("IsRelative=", 0) == 0) isRelative = (line.substr(11) != "0");
    }
    flush();
    return out;
}

} // namespace

std::wstring ResolveBrowserExecutable(const std::string& browserName) {
    namespace fs = std::filesystem;
    fs::path localApp(GetKnownDir(FOLDERID_LocalAppData));
    fs::path progFiles(GetKnownDir(FOLDERID_ProgramFiles));
    fs::path progFilesX86(GetKnownDir(FOLDERID_ProgramFilesX86));
    fs::path userProfile(GetKnownDir(FOLDERID_Profile));
    std::string low = util::ToLowerAscii(browserName);

    struct ExeCandidate { const char* key; const wchar_t* rel; };
    static const ExeCandidate kLocalCandidates[] = {
        {"chrome",     L"Google\\Chrome\\Application\\chrome.exe"},
        {"chromium",   L"Chromium\\Application\\chrome.exe"},
        {"edge",       L"Microsoft\\Edge\\Application\\msedge.exe"},
        {"brave",      L"BraveSoftware\\Brave-Browser\\Application\\brave.exe"},
        {"opera gx",   L"Programs\\Opera GX\\opera.exe"},
        {"opera",      L"Programs\\Opera\\opera.exe"},
        {"yandex",     L"Yandex\\YandexBrowser\\Application\\browser.exe"},
        {"vivaldi",    L"Vivaldi\\Application\\vivaldi.exe"},
        {"centbrowser",L"CentBrowser\\Application\\chrome.exe"},
        {"iridium",    L"Iridium\\Application\\iridium.exe"},
        {"atom",       L"Mail.Ru\\Atom\\Application\\atom.exe"},
    };
    static const ExeCandidate kPfCandidates[] = {
        {"chrome",      L"Google\\Chrome\\Application\\chrome.exe"},
        {"edge",        L"Microsoft\\Edge\\Application\\msedge.exe"},
        {"brave",       L"BraveSoftware\\Brave-Browser\\Application\\brave.exe"},
        {"firefox",     L"Mozilla Firefox\\firefox.exe"},
        {"librewolf",   L"LibreWolf\\librewolf.exe"},
        {"pale moon",   L"Pale Moon\\palemoon.exe"},
        {"waterfox",    L"Waterfox\\waterfox.exe"},
        {"comodo",      L"Comodo\\Dragon\\dragon.exe"},
        {"thunderbird", L"Mozilla Thunderbird\\thunderbird.exe"},
        {"opera",       L"Opera\\opera.exe"},
    };
    std::error_code ec;
    if (low.find("tor") != std::string::npos && !userProfile.empty()) {
        fs::path p = userProfile / L"Desktop\\Tor Browser\\Browser\\firefox.exe";
        if (fs::exists(p, ec)) return p.wstring();
    }
    for (const auto& c : kLocalCandidates) {
        if (low.find(c.key) != std::string::npos) {
            fs::path p = localApp / c.rel;
            if (fs::exists(p, ec)) return p.wstring();
        }
    }
    for (const auto& c : kPfCandidates) {
        if (low.find(c.key) != std::string::npos) {
            for (const auto& base : {progFiles, progFilesX86}) {
                if (base.empty()) continue;
                fs::path p = base / c.rel;
                if (fs::exists(p, ec)) return p.wstring();
            }
        }
    }
    return {};
}

BrowserScanResult ScanBrowsersHostsAndDns(const core::DetectionDatabase& db,
                                          std::atomic<bool>* cancelFlag) {
    BrowserScanResult out;
    auto isCancelled = [&]() -> bool { return cancelFlag && cancelFlag->load(std::memory_order_relaxed); };
    ScanHostsFile(db, out);
    if (isCancelled()) { out.cancelled = true; return out; }
    ScanDnsCache(db, out);
    if (isCancelled()) { out.cancelled = true; return out; }

    SqliteApi sql;
    if (!sql.Load()) return out;

    namespace fs = std::filesystem;
    fs::path localApp(GetKnownDir(FOLDERID_LocalAppData));
    fs::path roamingApp(GetKnownDir(FOLDERID_RoamingAppData));
    fs::path userProfile(GetKnownDir(FOLDERID_Profile));

    enum class RootDir { Local, Roaming };
    struct ChromiumDef { const char* name; RootDir root; const wchar_t* relPath; };

    // Complete 112-entry Chromium browser catalog extracted verbatim from CsCheatCheck 2.8.3.0 (sub_1402D2D20)
    static const ChromiumDef kChromiumBrowsers[] = {
        {"Chrome",          RootDir::Local,   L"Google\\Chrome\\User Data"},
        {"Chromium",        RootDir::Local,   L"Chromium\\User Data"},
        {"Edge",            RootDir::Local,   L"Microsoft\\Edge\\User Data"},
        {"Brave",           RootDir::Local,   L"BraveSoftware\\Brave-Browser\\User Data"},
        {"Vivaldi",         RootDir::Local,   L"Vivaldi\\User Data"},
        {"Yandex",          RootDir::Local,   L"Yandex\\YandexBrowser\\User Data"},
        {"CentBrowser",     RootDir::Local,   L"CentBrowser\\User Data"},
        {"Iridium",         RootDir::Local,   L"Iridium\\User Data"},
        {"Comodo Dragon",   RootDir::Local,   L"Comodo\\Dragon\\User Data"},
        {"Epic",            RootDir::Local,   L"Epic Privacy Browser\\User Data"},
        {"Maxthon",         RootDir::Local,   L"Maxthon\\Application\\User Data"},
        {"Maxthon",         RootDir::Local,   L"Maxthon\\User Data"},
        {"Chedot",          RootDir::Local,   L"Chedot\\User Data"},
        {"Amigo",           RootDir::Local,   L"Amigo\\User Data"},
        {"Orbitum",         RootDir::Local,   L"Orbitum\\User Data"},
        {"Sputnik",         RootDir::Local,   L"Sputnik\\Sputnik\\User Data"},
        {"Torch",           RootDir::Local,   L"Torch\\User Data"},
        {"Kometa",          RootDir::Local,   L"Kometa\\User Data"},
        {"360 Browser",     RootDir::Local,   L"360Chrome\\Chrome\\User Data"},
        {"UC Browser",      RootDir::Local,   L"UCBrowser\\User Data"},
        {"Atom",            RootDir::Local,   L"Mail.Ru\\Atom\\User Data"},
        {"Uran",            RootDir::Local,   L"uCozMedia\\Uran\\User Data"},
        {"CocCoc",          RootDir::Local,   L"CocCoc\\Browser\\User Data"},
        {"7Star",           RootDir::Local,   L"7Star\\7Star\\User Data"},
        {"Elements",        RootDir::Local,   L"ArcSoft\\Elements Browser\\User Data"},
        {"Elements",        RootDir::Local,   L"Elements Browser\\User Data"},
        {"DCBrowser",       RootDir::Local,   L"DCBrowser\\User Data"},
        {"QQ Browser",      RootDir::Local,   L"Tencent\\QQBrowser\\User Data"},
        {"SRWare Iron",     RootDir::Local,   L"SRWare Iron\\User Data"},
        {"Slimjet",         RootDir::Local,   L"Slimjet\\User Data"},
        {"Superbird",       RootDir::Local,   L"AChromium\\SuperBird\\User Data"},
        {"Superbird",       RootDir::Local,   L"Superbird\\User Data"},
        {"Xpom",            RootDir::Local,   L"Xpom\\User Data"},
        {"Sleipnir",        RootDir::Local,   L"Fenrir Inc\\Sleipnir6\\User Data"},
        {"Sleipnir",        RootDir::Local,   L"Fenrir Inc\\Sleipnir5\\setting\\modules\\ChromiumViewer"},
        {"Kinza",           RootDir::Local,   L"AKinza\\User Data"},
        {"Kinza",           RootDir::Local,   L"Kinza\\User Data"},
        {"Coowon",          RootDir::Local,   L"ACoowon\\User Data"},
        {"Coowon",          RootDir::Local,   L"Coowon\\Coowon\\User Data"},
        {"Liebao",          RootDir::Local,   L"Liebao\\User Data"},
        {"QIP Surf",        RootDir::Local,   L"QIP Surf\\User Data"},
        {"Nichrome",        RootDir::Local,   L"nicedcv\\nichrome\\User Data"},
        {"Nichrome",        RootDir::Local,   L"Nichrome\\User Data"},
        {"Sogou",           RootDir::Local,   L"Sogou\\SogouExplorer\\User Data"},
        {"Sogou",           RootDir::Local,   L"Sogou Explorer\\User Data"},
        {"Sogou",           RootDir::Roaming, L"SogouExplorer\\Webkit"},
        {"Thorium",         RootDir::Local,   L"Thorium\\User Data"},
        {"Sidekick",        RootDir::Local,   L"Sidekick\\User Data"},
        {"Wavebox",         RootDir::Local,   L"WaveboxApp\\User Data"},
        {"Whale",           RootDir::Local,   L"Naver\\Naver Whale\\User Data"},
        {"Ecosia",          RootDir::Local,   L"EcosiaBrowser\\User Data"},
        {"Ecosia",          RootDir::Local,   L"AEcosia\\Ecosia\\User Data"},
        {"Ghost",           RootDir::Local,   L"nicedcv\\app\\User Data"},
        {"Ghost",           RootDir::Local,   L"Ghost Browser\\User Data"},
        {"Ghost",           RootDir::Local,   L"GhostBrowser\\User Data"},
        {"Avast Browser",   RootDir::Local,   L"AVAST Software\\Browser\\User Data"},
        {"AVG Browser",     RootDir::Local,   L"AVG\\Browser\\User Data"},
        {"Norton Browser",  RootDir::Local,   L"Norton\\Norton Secure Browser\\User Data"},
        {"Norton Browser",  RootDir::Local,   L"Norton\\Browser\\User Data"},
        {"Norton Browser",  RootDir::Local,   L"Norton\\Norton Browser\\User Data"},
        {"CCleaner Browser",RootDir::Local,   L"CCleaner Browser\\Application\\User Data"},
        {"CCleaner Browser",RootDir::Local,   L"AChromium\\CCleaner Browser\\User Data"},
        {"CCleaner Browser",RootDir::Local,   L"CCleaner Browser\\User Data"},
        {"Chrome Canary",   RootDir::Local,   L"Google\\Chrome SxS\\User Data"},
        {"Chrome Beta",     RootDir::Local,   L"Google\\Chrome Beta\\User Data"},
        {"Chrome Dev",      RootDir::Local,   L"Google\\Chrome Dev\\User Data"},
        {"Edge Dev",        RootDir::Local,   L"Microsoft\\Edge Dev\\User Data"},
        {"Edge Beta",       RootDir::Local,   L"Microsoft\\Edge Beta\\User Data"},
        {"Edge Canary",     RootDir::Local,   L"Microsoft\\Edge SxS\\User Data"},
        {"Brave Beta",      RootDir::Local,   L"BraveSoftware\\Brave-Browser-Beta\\User Data"},
        {"Brave Nightly",   RootDir::Local,   L"BraveSoftware\\Brave-Browser-Nightly\\User Data"},
        {"360 Safe",        RootDir::Local,   L"360\\360se6\\User Data"},
        {"360 Safe",        RootDir::Local,   L"360se6\\User Data"},
        {"360 Safe",        RootDir::Local,   L"360Browser\\Browser\\User Data"},
        {"Sogou HiSpeed",   RootDir::Local,   L"SogouExplorer\\User Data"},
        {"2345 Explorer",   RootDir::Local,   L"2345Explorer\\User Data"},
        {"Lunascape",       RootDir::Local,   L"Lunascape\\User Data"},
        {"Lunascape",       RootDir::Local,   L"Phoebe\\User Data"},
        {"SRWare Iron",     RootDir::Local,   L"Iron\\User Data"},
        {"Avast Browser",   RootDir::Local,   L"AVAST Software\\SZBrowser\\User Data"},
        {"Maxthon",         RootDir::Local,   L"Maxthon5\\Users"},
        {"Midori",          RootDir::Local,   L"AstianGo\\Midori\\User Data"},
        {"Midori",          RootDir::Local,   L"Midori\\User Data"},
        {"Opera",           RootDir::Roaming, L"Opera Software\\Opera Stable"},
        {"Opera GX",        RootDir::Roaming, L"Opera Software\\Opera GX Stable"},
        {"Opera Dev",       RootDir::Roaming, L"Opera Software\\Opera Developer"},
        {"Opera Beta",      RootDir::Roaming, L"Opera Software\\Opera Next"},
        {"Opera Crypto",    RootDir::Roaming, L"Opera Software\\Opera Crypto Stable"},
        {"Opera Neon",      RootDir::Local,   L"Opera Software\\Opera Neon\\User Data"},
        {"Cromite",         RootDir::Local,   L"Cromite\\User Data"},
        {"Citrio",          RootDir::Local,   L"CatalinaGroup\\Citrio\\User Data"},
        {"Chromodo",        RootDir::Local,   L"Comodo\\Chromodo\\User Data"},
        {"Chromodo",        RootDir::Local,   L"Chromodo\\User Data"},
        {"Arc",             RootDir::Local,   L"Arc\\User Data"},
        {"Arc",             RootDir::Local,   L"Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data"},
        {"Blisk",           RootDir::Local,   L"Blisk\\User Data"},
        {"Dissenter",       RootDir::Local,   L"GabAI\\Dissenter\\User Data"},
        {"Dissenter",       RootDir::Local,   L"Dissenter Browser\\User Data"},
        {"DuckDuckGo",      RootDir::Local,   L"DuckDuckGo\\User Data"},
        {"Supermium",       RootDir::Local,   L"Supermium\\User Data"},
        {"TheWorld",        RootDir::Local,   L"TheWorld 6\\User Data"},
        {"Twinkstar",       RootDir::Local,   L"Twinkstar\\User Data"},
        {"360 Browser",     RootDir::Local,   L"360ChromeX\\Chrome\\User Data"},
        {"360 Safe",        RootDir::Roaming, L"360se6\\User Data"},
        {"Samsung Internet",RootDir::Local,   L"Samsung\\Samsung Browser\\User Data"},
        {"Samsung Internet",RootDir::Local,   L"SamsungBrowser\\User Data"},
        {"Helium",          RootDir::Local,   L"Helium\\User Data"},
        {"Helium",          RootDir::Local,   L"nicedcv\\Helium\\User Data"},
        {"Helium",          RootDir::Local,   L"imput\\Helium\\User Data"},
        {"Dichromate",      RootDir::Local,   L"Dichromate\\User Data"},
        {"Quark",           RootDir::Local,   L"Quark\\User Data"},
        {"Quark",           RootDir::Local,   L"QuarkBrowser\\User Data"},
    };

    // Complete 38-entry Gecko / Firefox-derivative catalog extracted verbatim from sub_1402D2D20
    struct GeckoDef { const char* name; const wchar_t* relPath; };
    static const GeckoDef kGeckoBrowsers[] = {
        {"Firefox",     L"Mozilla\\Firefox\\Profiles"},
        {"Waterfox",    L"Waterfox\\Profiles"},
        {"Waterfox",    L"Waterfox\\Waterfox\\Profiles"},
        {"Waterfox",    L"Mozilla\\Waterfox\\Profiles"},
        {"LibreWolf",   L"LibreWolf\\Profiles"},
        {"LibreWolf",   L"librewolf\\Profiles"},
        {"Pale Moon",   L"Moonchild Productions\\Pale Moon\\Profiles"},
        {"Thunderbird", L"Thunderbird\\Profiles"},
        {"Thunderbird", L"Mozilla\\Thunderbird\\Profiles"},
        {"SeaMonkey",   L"Mozilla\\SeaMonkey\\Profiles"},
        {"Zen",         L"zen\\Profiles"},
        {"Floorp",      L"Floorp\\Profiles"},
        {"Floorp",      L"Noraneko\\Profiles"},
        {"Basilisk",    L"Basilisk-Dev\\Basilisk\\Profiles"},
        {"Basilisk",    L"Moonchild Productions\\Basilisk\\Profiles"},
        {"Basilisk",    L"Basilisk\\Profiles"},
        {"K-Meleon",    L"K-Meleon\\Profiles"},
        {"K-Meleon",    L"K-Meleon"},
        {"Cyberfox",    L"Cyberfox\\Profiles"},
        {"IceDragon",   L"Comodo\\IceDragon\\Profiles"},
        {"Mercury",     L"Mercury\\Profiles"},
        {"Pulse",       L"pulse-browser\\Profiles"},
        {"Pulse",       L"Pulse Browser\\Profiles"},
        {"Midori",      L"Mozilla\\Midori\\Profiles"},
        {"Midori",      L"midori\\Profiles"},
        {"Lunascape",   L"Lunascape\\Lunascape6\\Profiles"},
        {"Ghostery",    L"Ghostery Browser\\Profiles"},
        {"Nicegram",    L"user.nicegram.browser\\Profiles"},
        {"r3dfox",      L"Eclipse Community\\r3dfox\\Profiles"},
        {"Mypal",       L"Mypal68\\Profiles"},
        {"Mypal",       L"Mypal\\Profiles"},
        {"Cliqz",       L"CLIQZ\\CLIQZ\\Profiles"},
        {"Cliqz",       L"Cliqz\\Profiles"},
        {"Dot Browser", L"Dot Browser\\Profiles"},
        {"Dot Browser", L"DotBrowser\\Profiles"},
        {"Dot Browser", L"dothq\\Profiles"},
        {"SlimBrowser", L"FlashPeak\\SlimBrowser\\Profiles"},
        {"SlimBrowser", L"SlimBrowser\\Profiles"},
    };

    int tag = 0;
    int64_t nextHistId = 0, nextDlId = 0;
    std::error_code ec;
    std::unordered_set<std::string> scannedDbPaths;

    auto markScanned = [&](const fs::path& p) -> bool {
        std::string norm = util::ToLowerAscii(util::WideToUtf8(p.lexically_normal().wstring()));
        return scannedDbPaths.insert(norm).second;
    };

    // 1. Scan all 112 Chromium browser roots & all profile subdirectories
    for (const auto& br : kChromiumBrowsers) {
        if (isCancelled()) { out.cancelled = true; break; }
        fs::path userData = (br.root == RootDir::Local ? localApp : roamingApp) / br.relPath;
        if (!fs::exists(userData, ec)) continue;

        // Direct History file (Opera / Opera GX / Maxthon5 / Sleipnir5)
        fs::path directHist = userData / L"History";
        if (fs::exists(directHist, ec) && markScanned(directHist)) {
            ++out.profilesScanned;
            ScanChromiumDb(sql, directHist, br.name, db, out, tag, nextHistId, nextDlId);
        }

        // Enumerate all profile directories (Default, Profile *, Guest Profile, System Profile, or any subdir with History)
        for (const auto& ent : fs::directory_iterator(userData, ec)) {
            if (isCancelled()) { out.cancelled = true; break; }
            if (!ent.is_directory(ec)) continue;
            fs::path subHist = ent.path() / L"History";
            if (fs::exists(subHist, ec) && markScanned(subHist)) {
                ++out.profilesScanned;
                std::string profName = util::WideToUtf8(ent.path().filename().wstring());
                std::string label = (profName == "Default" || profName.empty())
                    ? std::string(br.name)
                    : (std::string(br.name) + " (" + profName + ")");
                ScanChromiumDb(sql, subHist, label, db, out, tag, nextHistId, nextDlId);
            }
        }
    }

    // 2. Scan all 38 Gecko/Firefox-derivative browser profiles (+ profiles.ini)
    for (const auto& g : kGeckoBrowsers) {
        if (isCancelled()) { out.cancelled = true; break; }
        fs::path profRoot = roamingApp / g.relPath;
        if (fs::exists(profRoot.parent_path() / L"profiles.ini", ec)) {
            for (const auto& iniPlaces : ParseGeckoProfilesIni(profRoot.parent_path())) {
                if (isCancelled()) { out.cancelled = true; break; }
                if (markScanned(iniPlaces)) {
                    ++out.profilesScanned;
                    ScanGeckoProfile(sql, iniPlaces, g.name, db, out, tag, nextHistId, nextDlId);
                }
            }
        }
        if (!fs::exists(profRoot, ec)) continue;

        fs::path directPlaces = profRoot / L"places.sqlite";
        if (fs::exists(directPlaces, ec) && markScanned(directPlaces)) {
            ++out.profilesScanned;
            ScanGeckoProfile(sql, directPlaces, g.name, db, out, tag, nextHistId, nextDlId);
        }

        for (const auto& ent : fs::directory_iterator(profRoot, ec)) {
            if (isCancelled()) { out.cancelled = true; break; }
            if (!ent.is_directory(ec)) continue;
            fs::path places = ent.path() / L"places.sqlite";
            if (fs::exists(places, ec) && markScanned(places)) {
                ++out.profilesScanned;
                ScanGeckoProfile(sql, places, g.name, db, out, tag, nextHistId, nextDlId);
            }
        }
    }

    // 3. Tor Browser portable locations (Desktop / UserProfile / Downloads, matching sub_1402D2D20)
    if (!isCancelled() && !userProfile.empty()) {
        const fs::path torPaths[] = {
            userProfile / L"Desktop\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite",
            userProfile / L"Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite",
            userProfile / L"Downloads\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite",
        };
        for (const auto& tp : torPaths) {
            if (fs::exists(tp, ec) && markScanned(tp)) {
                ++out.profilesScanned;
                ScanGeckoProfile(sql, tp, "Tor Browser", db, out, tag, nextHistId, nextDlId);
            }
        }
    }

    // Sort newest-first across all merged browsers
    std::sort(out.history.begin(), out.history.end(), [](const BrowserHistoryItem& a, const BrowserHistoryItem& b) {
        return a.lastVisit > b.lastVisit;
    });
    std::sort(out.downloads.begin(), out.downloads.end(), [](const BrowserDownloadItem& a, const BrowserDownloadItem& b) {
        return a.startTime > b.startTime;
    });

    return out;
}

std::string HistoryBatchToJson(const std::vector<BrowserHistoryItem>& items, size_t offset, size_t count) {
    std::string j = "[";
    size_t end = (std::min)(items.size(), offset + count);
    for (size_t i = offset; i < end; ++i) {
        if (i > offset) j += ",";
        const auto& h = items[i];
        j += "{\"i\":" + std::to_string(h.id) +
             ",\"t\":" + util::JsonQuote(h.title) +
             ",\"u\":" + util::JsonQuote(h.url) +
             ",\"v\":" + util::JsonQuote(h.lastVisit) +
             ",\"c\":" + std::to_string(h.visitCount) +
             ",\"b\":" + util::JsonQuote(h.browser) + "}";
    }
    j += "]";
    return j;
}

std::string DownloadsBatchToJson(const std::vector<BrowserDownloadItem>& items, size_t offset, size_t count) {
    std::string j = "[";
    size_t end = (std::min)(items.size(), offset + count);
    for (size_t i = offset; i < end; ++i) {
        if (i > offset) j += ",";
        const auto& d = items[i];
        j += "{\"id\":" + std::to_string(d.id) +
             ",\"filename\":" + util::JsonQuote(d.filename) +
             ",\"targetPath\":" + util::JsonQuote(d.targetPath) +
             ",\"url\":" + util::JsonQuote(d.url) +
             ",\"startTime\":" + util::JsonQuote(d.startTime) +
             ",\"endTime\":" + util::JsonQuote(d.endTime) +
             ",\"totalBytes\":" + std::to_string(d.totalBytes) +
             ",\"receivedBytes\":" + std::to_string(d.receivedBytes) +
             ",\"state\":" + std::to_string(d.state) +
             ",\"browser\":" + util::JsonQuote(d.browser) +
             ",\"catalogSuspicious\":" + util::JsonBool(d.catalogSuspicious) +
             ",\"catalogMatchedRule\":" + util::JsonQuote(d.catalogMatchedRule) +
             ",\"catalogMatchBasis\":" + util::JsonQuote(d.catalogMatchBasis) + "}";
    }
    j += "]";
    return j;
}

std::string HostsBatchToJson(const std::vector<HostsEntry>& items) {
    std::string j = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) j += ",";
        j += "{\"i\":" + util::JsonQuote(items[i].ip) +
             ",\"h\":" + util::JsonQuote(items[i].hostname) +
             ",\"b\":" + util::JsonBool(items[i].isBlock) + "}";
    }
    j += "]";
    return j;
}

std::string DnsBatchToJson(const std::vector<DnsCacheEntry>& items) {
    std::string j = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) j += ",";
        j += "{\"d\":" + util::JsonQuote(items[i].domain) +
             ",\"t\":" + util::JsonQuote(items[i].recordType) +
             ",\"s\":" + util::JsonBool(items[i].suspicious) + "}";
    }
    j += "]";
    return j;
}

} // namespace cscc::scanners
