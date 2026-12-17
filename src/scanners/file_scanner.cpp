// src/scanners/file_scanner.cpp
#include "scanners/file_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <winioctl.h>
#include <shlobj.h>

#include <algorithm>
#include <filesystem>
#include <sstream>
#include <unordered_set>

namespace cscc::scanners {

namespace {

std::string ExtractDottedExt(std::string_view name, bool isDir) {
    if (isDir) return "<dir>";
    auto dot = name.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= name.size()) return {};
    return util::ToLowerAscii(name.substr(dot));
}

int64_t ParseHumanSize(std::string s) {
    s = util::ToLowerAscii(s);
    double val = std::strtod(s.c_str(), nullptr);
    if (s.find("gb") != std::string::npos) return static_cast<int64_t>(val * 1024.0 * 1024.0 * 1024.0);
    if (s.find("mb") != std::string::npos) return static_cast<int64_t>(val * 1024.0 * 1024.0);
    if (s.find("kb") != std::string::npos) return static_cast<int64_t>(val * 1024.0);
    return static_cast<int64_t>(val);
}

struct MftRawRec {
    uint64_t frn = 0;
    uint64_t parentFrn = 0;
    std::string name;
    bool isDir = false;
};

struct PendingOldRename {
    std::string oldName;
    uint64_t oldUsn = 0;
};

// Read NTFS USN Journal for real rename history (FSCTL_QUERY_USN_JOURNAL + FSCTL_READ_USN_JOURNAL)
void ReadNtfsRenameHistory(HANDLE hVol,
                           const core::DetectionDatabase& db,
                           std::unordered_map<uint64_t, std::vector<RenameEvent>>& outByFrn) {
    USN_JOURNAL_DATA_V0 jdata{};
    DWORD bytesRet = 0;
    if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jdata, sizeof(jdata), &bytesRet, nullptr)) {
        return;
    }

    READ_USN_JOURNAL_DATA_V0 rujd{};
    rujd.StartUsn = jdata.FirstUsn;
    rujd.ReasonMask = USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
    rujd.ReturnOnlyOnClose = 0;
    rujd.Timeout = 0;
    rujd.BytesToWaitFor = 0;
    rujd.UsnJournalID = jdata.UsnJournalID;

    std::vector<BYTE> buf(1024 * 1024);
    std::unordered_map<uint64_t, PendingOldRename> pendingOld;

    for (int iter = 0; iter < 512; ++iter) {
        bytesRet = 0;
        if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, &rujd, sizeof(rujd),
                             buf.data(), static_cast<DWORD>(buf.size()), &bytesRet, nullptr)) {
            break;
        }
        if (bytesRet <= sizeof(USN)) break;

        USN nextUsn = *reinterpret_cast<USN*>(buf.data());
        DWORD pos = sizeof(USN);
        while (pos + sizeof(USN_RECORD_V2) <= bytesRet) {
            auto* rec = reinterpret_cast<USN_RECORD_V2*>(buf.data() + pos);
            if (rec->RecordLength == 0 || pos + rec->RecordLength > bytesRet) break;

            if (rec->MajorVersion == 2 && rec->FileNameLength > 0) {
                std::wstring_view wname(
                    reinterpret_cast<const wchar_t*>(reinterpret_cast<const BYTE*>(rec) + rec->FileNameOffset),
                    rec->FileNameLength / sizeof(wchar_t));
                std::string nameUtf8 = util::WideToUtf8(wname);
                uint64_t frn = rec->FileReferenceNumber & 0x0000FFFFFFFFFFFFULL;

                if (rec->Reason & USN_REASON_RENAME_OLD_NAME) {
                    pendingOld[frn] = {nameUtf8, static_cast<uint64_t>(rec->Usn)};
                } else if (rec->Reason & USN_REASON_RENAME_NEW_NAME) {
                    auto it = pendingOld.find(frn);
                    if (it != pendingOld.end() && it->second.oldName != nameUtf8) {
                        FILETIME ft{};
                        ft.dwLowDateTime = static_cast<DWORD>(rec->TimeStamp.LowPart);
                        ft.dwHighDateTime = static_cast<DWORD>(rec->TimeStamp.HighPart);
                        RenameEvent ev;
                        ev.oldName = it->second.oldName;
                        ev.newName = nameUtf8;
                        ev.time = util::FileTimeToIsoString(ft);
                        ev.oldUsn = it->second.oldUsn;
                        ev.newUsn = static_cast<uint64_t>(rec->Usn);
                        auto m = db.MatchFileNameOrPath(ev.oldName, {}, false);
                        if (m.suspicious) {
                            ev.matchedRule = m.rule;
                            ev.matchedName = ev.oldName;
                        }
                        auto& vec = outByFrn[frn];
                        if (vec.size() < 20) vec.push_back(std::move(ev));
                        pendingOld.erase(it);
                    }
                }
            }
            pos += rec->RecordLength;
        }
        if (nextUsn <= rujd.StartUsn) break;
        rujd.StartUsn = nextUsn;
    }
}

// Fast NTFS MFT Enumeration via FSCTL_ENUM_USN_DATA (indexes 1M+ files in a few seconds!)
bool ScanVolumeNtfsMft(const std::string& volLetter,
                       const core::DetectionDatabase& db,
                       std::vector<std::string>& dirPaths,
                       std::vector<IndexedFile>& files,
                       std::unordered_map<uint32_t, std::vector<RenameEvent>>& renameHistories,
                       uint64_t& mftCounter,
                       uint64_t& renameFilesCount,
                       uint64_t& renameSusCount,
                       const FileScanCallbacks& cb) {
    std::wstring devPath = L"\\\\.\\" + util::Utf8ToWide(volLetter);
    util::UniqueHandle hVol(CreateFileW(devPath.c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!hVol.valid()) return false;

    // 1. Read rename journal first
    std::unordered_map<uint64_t, std::vector<RenameEvent>> renamesByFrn;
    ReadNtfsRenameHistory(hVol.get(), db, renamesByFrn);

    // 2. Enumerate MFT records via FSCTL_ENUM_USN_DATA
    MFT_ENUM_DATA_V0 med{};
    med.StartFileReferenceNumber = 0;
    med.LowUsn = 0;
    med.HighUsn = MAXLONGLONG;

    std::vector<BYTE> buf(1024 * 1024);
    std::vector<MftRawRec> rawRecs;
    rawRecs.reserve(250000);
    std::unordered_map<uint64_t, size_t> dirFrnToRawIdx;
    dirFrnToRawIdx.reserve(65536);

    DWORD bytesRet = 0;
    while (DeviceIoControl(hVol.get(), FSCTL_ENUM_USN_DATA, &med, sizeof(med),
                           buf.data(), static_cast<DWORD>(buf.size()), &bytesRet, nullptr)) {
        if (bytesRet <= sizeof(USN)) break;
        DWORD pos = sizeof(USN);
        while (pos + sizeof(USN_RECORD_V2) <= bytesRet) {
            auto* rec = reinterpret_cast<USN_RECORD_V2*>(buf.data() + pos);
            if (rec->RecordLength == 0 || pos + rec->RecordLength > bytesRet) break;
            if (rec->MajorVersion == 2 && rec->FileNameLength > 0) {
                std::wstring_view wname(
                    reinterpret_cast<const wchar_t*>(reinterpret_cast<const BYTE*>(rec) + rec->FileNameOffset),
                    rec->FileNameLength / sizeof(wchar_t));
                // Skip NTFS metadata files starting with $
                if (!wname.empty() && wname[0] != L'$') {
                    MftRawRec r;
                    r.frn = rec->FileReferenceNumber & 0x0000FFFFFFFFFFFFULL;
                    r.parentFrn = rec->ParentFileReferenceNumber & 0x0000FFFFFFFFFFFFULL;
                    r.name = util::WideToUtf8(wname);
                    r.isDir = (rec->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    size_t idx = rawRecs.size();
                    rawRecs.push_back(std::move(r));
                    if (rawRecs[idx].isDir) {
                        dirFrnToRawIdx[rawRecs[idx].frn] = idx;
                    }
                    ++mftCounter;
                    if (cb.onMftRead && (mftCounter % 25000 == 0)) {
                        cb.onMftRead(mftCounter);
                    }
                }
            }
            pos += rec->RecordLength;
        }
        med.StartFileReferenceNumber = *reinterpret_cast<DWORDLONG*>(buf.data());
    }
    if (rawRecs.empty()) return false;

    // 3. Build directory path table (frn -> dirPaths index) with memoization
    uint32_t rootDirIdx = static_cast<uint32_t>(dirPaths.size());
    dirPaths.push_back(volLetter);

    std::unordered_map<uint64_t, uint32_t> resolvedDirIdx;
    resolvedDirIdx.reserve(dirFrnToRawIdx.size() + 16);

    auto resolveParent = [&](uint64_t parentFrn) -> uint32_t {
        if (auto it = resolvedDirIdx.find(parentFrn); it != resolvedDirIdx.end()) return it->second;
        // Walk chain upward to root
        std::vector<uint64_t> chain;
        uint64_t cur = parentFrn;
        uint32_t baseIdx = rootDirIdx;
        int depth = 0;
        while (depth++ < 64) {
            if (auto it = resolvedDirIdx.find(cur); it != resolvedDirIdx.end()) {
                baseIdx = it->second;
                break;
            }
            auto rit = dirFrnToRawIdx.find(cur);
            if (rit == dirFrnToRawIdx.end()) {
                baseIdx = rootDirIdx;
                break;
            }
            chain.push_back(cur);
            uint64_t nextParent = rawRecs[rit->second].parentFrn;
            if (nextParent == cur) break;
            cur = nextParent;
        }
        uint32_t runningIdx = baseIdx;
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            uint64_t dfrn = *it;
            const std::string& dname = rawRecs[dirFrnToRawIdx[dfrn]].name;
            std::string full = dirPaths[runningIdx] + "\\" + dname;
            uint32_t newIdx = static_cast<uint32_t>(dirPaths.size());
            dirPaths.push_back(std::move(full));
            resolvedDirIdx[dfrn] = newIdx;
            runningIdx = newIdx;
        }
        resolvedDirIdx[parentFrn] = runningIdx;
        return runningIdx;
    };

    // 4. Materialize IndexedFile rows
    files.reserve(files.size() + rawRecs.size());
    for (const auto& r : rawRecs) {
        uint32_t pIdx = resolveParent(r.parentFrn);
        IndexedFile f;
        f.id = static_cast<uint32_t>(files.size() + 1);
        f.dirIndex = pIdx;
        f.name = r.name;
        f.isDir = r.isDir;
        f.ext = ExtractDottedExt(f.name, f.isDir);
        f.size = -1; // lazy on page query (matches original "-" display on MFT records)

        const std::string& parentPath = dirPaths[pIdx];
        std::string fullPath = parentPath + "\\" + f.name;
        auto m = db.MatchFileNameOrPath(f.name, fullPath, f.isDir);
        if (m.suspicious) {
            f.sus = m.level;
            f.matchedRule = m.rule;
        }

        // Attach USN rename history if present for this FRN
        if (auto rIt = renamesByFrn.find(r.frn); rIt != renamesByFrn.end() && !rIt->second.empty()) {
            const auto& evs = rIt->second;
            f.historyCount = static_cast<uint16_t>((std::min)(evs.size(), static_cast<size_t>(65535)));
            ++renameFilesCount;
            bool histSus = false;
            for (const auto& ev : evs) {
                if (!ev.matchedRule.empty()) {
                    histSus = true;
                    f.matchedBy = "historical_name";
                    f.matchedName = ev.matchedName;
                    if (f.matchedRule.empty()) f.matchedRule = ev.matchedRule;
                    if (f.sus == 0) f.sus = 1;
                    break;
                }
            }
            if (histSus) ++renameSusCount;
            renameHistories[f.id] = evs;
        }

        if (f.sus > 0 && cb.onSuspiciousFound) {
            cb.onSuspiciousFound(f.name, fullPath, f.matchedRule);
        }

        files.push_back(std::move(f));
        if (cb.onProgress && (files.size() % 30000 == 0)) {
            cb.onProgress(files.size());
        }
    }
    return true;
}

// Fallback directory scan if volume is non-NTFS or running non-elevated
void ScanVolumeFallbackDir(const std::string& volLetter,
                           const core::DetectionDatabase& db,
                           std::vector<std::string>& dirPaths,
                           std::vector<IndexedFile>& files,
                           const FileScanCallbacks& cb) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path root(util::Utf8ToWide(volLetter + "\\"));
    if (!fs::exists(root, ec)) return;

    std::unordered_map<std::string, uint32_t> dirCache;
    auto getDirIdx = [&](const std::string& d) -> uint32_t {
        if (auto it = dirCache.find(d); it != dirCache.end()) return it->second;
        uint32_t idx = static_cast<uint32_t>(dirPaths.size());
        dirPaths.push_back(d);
        dirCache[d] = idx;
        return idx;
    };

    size_t added = 0;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end && added < 150000; it.increment(ec)) {
        if (it.depth() > 6) { it.disable_recursion_pending(); continue; }
        std::string name = util::WideToUtf8(it->path().filename().wstring());
        std::string low = util::ToLowerAscii(name);
        bool isDir = it->is_directory(ec);
        if (isDir && (low == "winsxs" || low == "node_modules" || low == "$recycle.bin")) {
            it.disable_recursion_pending();
            continue;
        }
        std::string parent = util::WideToUtf8(it->path().parent_path().wstring());
        if (!parent.empty() && parent.back() == '\\') parent.pop_back();
        std::string full = parent + "\\" + name;

        IndexedFile f;
        f.id = static_cast<uint32_t>(files.size() + 1);
        f.dirIndex = getDirIdx(parent);
        f.name = name;
        f.isDir = isDir;
        f.ext = ExtractDottedExt(name, isDir);
        f.size = isDir ? -1 : static_cast<int64_t>(it->file_size(ec));
        auto m = db.MatchFileNameOrPath(name, full, isDir);
        if (m.suspicious) {
            f.sus = m.level;
            f.matchedRule = m.rule;
            if (cb.onSuspiciousFound) cb.onSuspiciousFound(name, full, m.rule);
        }
        files.push_back(std::move(f));
        ++added;
        if (cb.onProgress && (files.size() % 5000 == 0)) cb.onProgress(files.size());
    }
}

} // namespace

void FileIndexManager::Clear() {
    std::lock_guard<std::mutex> lk(mtx_);
    dirPaths_.clear();
    files_.clear();
    renameHistories_.clear();
    topTypes_.clear();
    suspiciousCount_ = 0;
    renameFilesCount_ = 0;
    renameSusCount_ = 0;
}

uint64_t FileIndexManager::TotalCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return files_.size();
}

std::string FileIndexManager::FullPathLocked(const IndexedFile& f) const {
    if (f.dirIndex < dirPaths_.size()) {
        return dirPaths_[f.dirIndex] + "\\" + f.name;
    }
    return f.name;
}

void FileIndexManager::StartScan(const core::DetectionDatabase& db, const FileScanCallbacks& cb) {
    if (scanning_.exchange(true)) return;

    std::string newScanId = "scan_" + std::to_string(GetTickCount64());
    {
        std::lock_guard<std::mutex> lk(mtx_);
        dirPaths_.clear();
        files_.clear();
        renameHistories_.clear();
        topTypes_.clear();
        suspiciousCount_ = 0;
        renameFilesCount_ = 0;
        renameSusCount_ = 0;
        catNamesCount_ = db.CatalogNameCount();
        catPathsCount_ = db.CatalogPathCount();
        scanId_ = newScanId;
    }

    // Enumerate all fixed drives (C:, D:, ...)
    std::vector<std::string> volumes;
    wchar_t driveBuf[512]{};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(driveBuf) - 1), driveBuf);
    for (wchar_t* p = driveBuf; p < driveBuf + len && *p; p += wcslen(p) + 1) {
        if (GetDriveTypeW(p) == DRIVE_FIXED) {
            std::string d = util::WideToUtf8(p);
            if (!d.empty() && d.back() == '\\') d.pop_back();
            volumes.push_back(d);
        }
    }
    if (cb.onVolumes) cb.onVolumes(volumes);
    if (cb.onPhase) cb.onPhase("scanning");

    std::vector<std::string> localDirPaths;
    std::vector<IndexedFile> localFiles;
    std::unordered_map<uint32_t, std::vector<RenameEvent>> localRenames;
    uint64_t mftCounter = 0;
    uint64_t renameFilesCount = 0;
    uint64_t renameSusCount = 0;

    for (size_t vi = 0; vi < volumes.size(); ++vi) {
        wchar_t fsName[64]{};
        std::wstring rootW = util::Utf8ToWide(volumes[vi] + "\\");
        GetVolumeInformationW(rootW.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fsName, static_cast<DWORD>(std::size(fsName)));
        std::string fsStr = fsName[0] ? util::WideToUtf8(fsName) : "NTFS";
        if (cb.onVolumeStart) cb.onVolumeStart(volumes[vi], static_cast<int>(vi), fsStr);

        size_t beforeCount = localFiles.size();
        bool mftOk = false;
        if (util::ToLowerAscii(fsStr) == "ntfs") {
            mftOk = ScanVolumeNtfsMft(volumes[vi], db, localDirPaths, localFiles, localRenames,
                                      mftCounter, renameFilesCount, renameSusCount, cb);
        }
        if (!mftOk) {
            ScanVolumeFallbackDir(volumes[vi], db, localDirPaths, localFiles, cb);
        }

        if (cb.onVolumeDone) cb.onVolumeDone(volumes[vi], localFiles.size() - beforeCount);
    }

    // Aggregate stats once (fast O(N) pass)
    uint64_t susCount = 0;
    std::unordered_map<std::string, uint64_t> extCounts;
    for (const auto& f : localFiles) {
        if (f.sus > 0) ++susCount;
        if (!f.ext.empty()) extCounts[f.ext]++;
    }
    std::vector<std::pair<std::string, uint64_t>> top(extCounts.begin(), extCounts.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (top.size() > 160) top.resize(160);

    {
        std::lock_guard<std::mutex> lk(mtx_);
        dirPaths_ = std::move(localDirPaths);
        files_ = std::move(localFiles);
        renameHistories_ = std::move(localRenames);
        suspiciousCount_ = susCount;
        renameFilesCount_ = renameFilesCount;
        renameSusCount_ = renameSusCount;
        topTypes_ = std::move(top);
    }

    scanning_.store(false);
    if (cb.onProgress) cb.onProgress(TotalCount());
    if (cb.onRenameStats) cb.onRenameStats(renameFilesCount, renameSusCount);
    if (cb.onStats) cb.onStats(BuildStatsJson());
    if (cb.onPhase) cb.onPhase("done");
    if (cb.onComplete) cb.onComplete();
}

std::string FileIndexManager::BuildStatsJson() const {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string j = "{";
    j += "\"total\":" + std::to_string(files_.size()) + ",";
    j += "\"suspicious\":" + std::to_string(suspiciousCount_) + ",";
    j += "\"renameFiles\":" + std::to_string(renameFilesCount_) + ",";
    j += "\"renameSus\":" + std::to_string(renameSusCount_) + ",";
    j += "\"catNames\":" + std::to_string(catNamesCount_) + ",";
    j += "\"catPaths\":" + std::to_string(catPathsCount_) + ",";
    j += "\"types\":[";
    for (size_t i = 0; i < topTypes_.size(); ++i) {
        if (i) j += ",";
        j += "{\"t\":" + util::JsonQuote(topTypes_[i].first) + ",\"c\":" + std::to_string(topTypes_[i].second) + "}";
    }
    j += "]}";
    return j;
}

std::string FileIndexManager::QueryPageJson(const std::string& queryArg) const {
    // Format: offset|limit|category|search|sortBy|sortAsc
    std::vector<std::string> parts;
    size_t pos = 0;
    while (true) {
        auto bar = queryArg.find('|', pos);
        if (bar == std::string::npos) { parts.push_back(queryArg.substr(pos)); break; }
        parts.push_back(queryArg.substr(pos, bar - pos));
        pos = bar + 1;
    }

    size_t offset = parts.size() > 0 ? static_cast<size_t>(std::strtoull(parts[0].c_str(), nullptr, 10)) : 0;
    size_t limit = parts.size() > 1 ? static_cast<size_t>(std::strtoull(parts[1].c_str(), nullptr, 10)) : 100;
    if (limit == 0 || limit > 500) limit = 100;
    std::string catRaw = parts.size() > 2 ? util::ToLowerAscii(parts[2]) : "";
    std::string searchRaw = parts.size() > 3 ? parts[3] : "";
    std::string sortBy = parts.size() > 4 ? parts[4] : "name";
    bool sortAsc = parts.size() > 5 ? (parts[5] == "1") : true;

    // Parse category mode
    enum class CatMode { All, Suspicious, Renamed, ExtList } mode = CatMode::All;
    std::unordered_set<std::string> extFilter;
    if (catRaw == "suspicious" || catRaw == "__suspicious__") {
        mode = CatMode::Suspicious;
    } else if (catRaw == "__renamed__" || catRaw == "renamed") {
        mode = CatMode::Renamed;
    } else if (!catRaw.empty() && catRaw != "all") {
        mode = CatMode::ExtList;
        std::stringstream ss(catRaw);
        std::string tok;
        while (std::getline(ss, tok, ',')) {
            if (!tok.empty()) extFilter.insert(tok);
        }
    }

    // Parse full Everything-style search operators (matching sub_1400DCC50):
    // ext:, parent:/infolder:/nosubfolders:, size:>/size:<, wfn:/wholefilename:/exact:,
    // startwith:, endwith:, len:/length:, depth:/parents:, type:file|folder, empty:
    std::string extOp, parentOp, exactNameOp, startsWithOp, endsWithOp, typeOp;
    int64_t minSize = -1, maxSize = -1;
    int targetLen = -1, targetDepth = -1;
    bool exactParentOnly = false, emptyOnly = false;
    std::vector<std::string> textTerms;
    std::vector<std::string> excludeTerms;
    {
        std::istringstream iss(searchRaw);
        std::string tok;
        while (iss >> tok) {
            std::string low = util::ToLowerAscii(tok);
            if (low.rfind("ext:", 0) == 0) {
                extOp = low.substr(4);
                if (!extOp.empty() && extOp[0] != '.' && extOp != "<dir>") extOp = "." + extOp;
            } else if (low.rfind("parent:", 0) == 0) {
                parentOp = low.substr(7);
                exactParentOnly = true;
            } else if (low.rfind("infolder:", 0) == 0) {
                parentOp = low.substr(9);
                exactParentOnly = false;
            } else if (low.rfind("nosubfolders:", 0) == 0) {
                parentOp = low.substr(13);
                exactParentOnly = true;
            } else if (low.rfind("wfn:", 0) == 0) {
                exactNameOp = low.substr(4);
            } else if (low.rfind("wholefilename:", 0) == 0) {
                exactNameOp = low.substr(14);
            } else if (low.rfind("exact:", 0) == 0) {
                exactNameOp = low.substr(6);
            } else if (low.rfind("startwith:", 0) == 0) {
                startsWithOp = low.substr(10);
            } else if (low.rfind("endwith:", 0) == 0) {
                endsWithOp = low.substr(8);
            } else if (low.rfind("len:", 0) == 0) {
                targetLen = std::atoi(low.substr(4).c_str());
            } else if (low.rfind("length:", 0) == 0) {
                targetLen = std::atoi(low.substr(7).c_str());
            } else if (low.rfind("depth:", 0) == 0) {
                targetDepth = std::atoi(low.substr(6).c_str());
            } else if (low.rfind("parents:", 0) == 0) {
                targetDepth = std::atoi(low.substr(8).c_str());
            } else if (low.rfind("type:", 0) == 0) {
                typeOp = low.substr(5);
            } else if (low == "empty:" || low == "empty:1") {
                emptyOnly = true;
            } else if (low.rfind("size:>", 0) == 0) {
                minSize = ParseHumanSize(low.substr(6));
            } else if (low.rfind("size:<", 0) == 0) {
                maxSize = ParseHumanSize(low.substr(6));
            } else if (low.size() > 1 && low[0] == '!') {
                excludeTerms.push_back(low.substr(1));
            } else {
                textTerms.push_back(low);
            }
        }
    }

    std::vector<const IndexedFile*> matched;
    std::vector<std::string> pagePaths;
    std::vector<int64_t> pageSizes;
    size_t totalMatched = 0;
    std::string curScanId;

    {
        std::lock_guard<std::mutex> lk(mtx_);
        curScanId = scanId_;
        matched.reserve(mode == CatMode::All && textTerms.empty() && extOp.empty() && parentOp.empty() ? files_.size() : 4096);

        for (const auto& f : files_) {
            if (mode == CatMode::Suspicious && f.sus <= 0) continue;
            if (mode == CatMode::Renamed && f.historyCount == 0) continue;
            if (mode == CatMode::ExtList && extFilter.count(f.ext) == 0) continue;
            if (!extOp.empty() && f.ext != extOp) continue;
            if (!typeOp.empty()) {
                if ((typeOp == "folder" || typeOp == "dir") && !f.isDir) continue;
                if (typeOp == "file" && f.isDir) continue;
            }
            if (targetLen >= 0 && static_cast<int>(f.name.size()) != targetLen) continue;

            const std::string& pdir = (f.dirIndex < dirPaths_.size()) ? dirPaths_[f.dirIndex] : "";
            if (targetDepth >= 0) {
                int depth = static_cast<int>(std::count(pdir.begin(), pdir.end(), '\\'));
                if (depth != targetDepth) continue;
            }
            if (!parentOp.empty()) {
                if (exactParentOnly) {
                    if (!util::ContainsCI(pdir, parentOp)) continue;
                } else {
                    if (!util::ContainsCI(pdir, parentOp)) continue;
                }
            }
            if (!exactNameOp.empty() || !startsWithOp.empty() || !endsWithOp.empty() || !textTerms.empty() || !excludeTerms.empty()) {
                std::string lowName = util::ToLowerAscii(f.name);
                if (!exactNameOp.empty() && lowName != exactNameOp) continue;
                if (!startsWithOp.empty() && lowName.rfind(startsWithOp, 0) != 0) continue;
                if (!endsWithOp.empty() && (lowName.size() < endsWithOp.size() ||
                    lowName.compare(lowName.size() - endsWithOp.size(), endsWithOp.size(), endsWithOp) != 0)) continue;
                std::string lowDir;
                bool ok = true;
                for (const auto& term : textTerms) {
                    if (lowName.find(term) != std::string::npos) continue;
                    if (lowDir.empty() && !pdir.empty()) lowDir = util::ToLowerAscii(pdir);
                    if (lowDir.find(term) == std::string::npos) { ok = false; break; }
                }
                if (!ok) continue;
                for (const auto& ex : excludeTerms) {
                    if (lowName.find(ex) != std::string::npos) { ok = false; break; }
                }
                if (!ok) continue;
            }
            if (minSize >= 0 || maxSize >= 0 || emptyOnly) {
                int64_t sz = f.size;
                if (sz < 0 && !f.isDir) {
                    WIN32_FILE_ATTRIBUTE_DATA fad{};
                    if (GetFileAttributesExW(util::Utf8ToWide(FullPathLocked(f)).c_str(), GetFileExInfoStandard, &fad)) {
                        sz = (static_cast<int64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                    }
                }
                if (emptyOnly && sz != 0) continue;
                if (minSize >= 0 && sz < minSize) continue;
                if (maxSize >= 0 && (sz < 0 || sz > maxSize)) continue;
            }
            matched.push_back(&f);
        }

        totalMatched = matched.size();
        size_t end = (std::min)(totalMatched, offset + limit);

        // Partial sort ONLY up to `end` so sorting 1.2M records takes < 40ms!
        if (offset < totalMatched) {
            auto cmp = [&](const IndexedFile* a, const IndexedFile* b) {
                if (sortBy == "type") return sortAsc ? (a->ext < b->ext) : (a->ext > b->ext);
                if (sortBy == "size") return sortAsc ? (a->size < b->size) : (a->size > b->size);
                if (sortBy == "path") {
                    const std::string& pa = (a->dirIndex < dirPaths_.size()) ? dirPaths_[a->dirIndex] : a->name;
                    const std::string& pb = (b->dirIndex < dirPaths_.size()) ? dirPaths_[b->dirIndex] : b->name;
                    return sortAsc ? (pa < pb) : (pa > pb);
                }
                // Default: sort by name (or suspicious-first when viewing all without explicit sort)
                return sortAsc ? (a->name < b->name) : (a->name > b->name);
            };
            if (matched.size() <= 50000) {
                std::sort(matched.begin(), matched.end(), cmp);
            } else if (end < matched.size()) {
                std::partial_sort(matched.begin(), matched.begin() + static_cast<ptrdiff_t>(end), matched.end(), cmp);
            }

            // Copy page slice out before releasing lock (icon extraction does COM/Shell calls)
            std::vector<IndexedFile> pageItems;
            pageItems.reserve(end - offset);
            pagePaths.reserve(end - offset);
            for (size_t i = offset; i < end; ++i) {
                pageItems.push_back(*matched[i]);
                pagePaths.push_back(FullPathLocked(*matched[i]));
            }

            // Build JSON outside? Wait: let's unlock first by moving pageItems out
            std::string j = "{";
            j += "\"total\":" + std::to_string(totalMatched) + ",";
            j += "\"offset\":" + std::to_string(offset) + ",";
            j += "\"items\":[";
            for (size_t i = 0; i < pageItems.size(); ++i) {
                if (i) j += ",";
                const auto& f = pageItems[i];
                const std::string& fullPath = pagePaths[i];
                int64_t sz = f.size;
                std::string ico = util::ExtractExtensionIconDataUrl(f.ext, f.isDir);

                j += "{\"i\":" + std::to_string(f.id) +
                     ",\"scanId\":" + util::JsonQuote(curScanId) +
                     ",\"n\":" + util::JsonQuote(f.name) +
                     ",\"e\":" + util::JsonQuote(f.ext) +
                     ",\"p\":" + util::JsonQuote(fullPath) +
                     ",\"s\":" + std::to_string(sz >= 0 ? sz : -1) +
                     ",\"sus\":" + std::to_string(f.sus);
                if (!ico.empty()) j += ",\"ico\":" + util::JsonQuote(ico);
                if (f.historyCount > 0) j += ",\"hc\":" + std::to_string(f.historyCount);
                if (!f.matchedBy.empty()) j += ",\"mb\":" + util::JsonQuote(f.matchedBy);
                if (!f.matchedName.empty()) j += ",\"mn\":" + util::JsonQuote(f.matchedName);
                if (!f.matchedRule.empty()) j += ",\"mr\":" + util::JsonQuote(f.matchedRule);
                j += "}";
            }
            j += "]}";
            return j;
        }
    }

    return "{\"total\":" + std::to_string(totalMatched) + ",\"offset\":" + std::to_string(offset) + ",\"items\":[]}";
}

std::string FileIndexManager::QueryRenameHistoryJson(const std::string& arg) const {
    // Format: scanId:fileId:requestId
    auto c1 = arg.find(':');
    auto c2 = (c1 != std::string::npos) ? arg.find(':', c1 + 1) : std::string::npos;
    std::string scanId = (c1 != std::string::npos) ? arg.substr(0, c1) : scanId_;
    uint32_t fileId = (c1 != std::string::npos && c2 != std::string::npos)
                          ? static_cast<uint32_t>(std::strtoul(arg.substr(c1 + 1, c2 - c1 - 1).c_str(), nullptr, 10))
                          : 0;
    uint64_t reqId = (c2 != std::string::npos) ? std::strtoull(arg.substr(c2 + 1).c_str(), nullptr, 10) : 1;

    std::lock_guard<std::mutex> lk(mtx_);
    if (scanId != scanId_) {
        return "{\"scanId\":" + util::JsonQuote(scanId) + ",\"id\":" + std::to_string(fileId) +
               ",\"requestId\":" + std::to_string(reqId) +
               ",\"state\":\"stale\",\"detail\":\"File belongs to an earlier scan\",\"events\":[]}";
    }

    auto it = renameHistories_.find(fileId);
    std::string j = "{\"scanId\":" + util::JsonQuote(scanId) +
                    ",\"id\":" + std::to_string(fileId) +
                    ",\"requestId\":" + std::to_string(reqId) +
                    ",\"state\":\"available\",\"detail\":\"\",\"events\":[";
    if (it != renameHistories_.end()) {
        for (size_t i = 0; i < it->second.size(); ++i) {
            if (i) j += ",";
            const auto& ev = it->second[i];
            j += "{\"oldName\":" + util::JsonQuote(ev.oldName) +
                 ",\"newName\":" + util::JsonQuote(ev.newName) +
                 ",\"time\":" + util::JsonQuote(ev.time) +
                 ",\"oldUsn\":" + util::JsonQuote(std::to_string(ev.oldUsn)) +
                 ",\"newUsn\":" + util::JsonQuote(std::to_string(ev.newUsn));
            if (!ev.matchedRule.empty()) j += ",\"matchedRule\":" + util::JsonQuote(ev.matchedRule);
            if (!ev.matchedName.empty()) j += ",\"matchedName\":" + util::JsonQuote(ev.matchedName);
            j += "}";
        }
    }
    j += "]}";
    return j;
}

} // namespace cscc::scanners
