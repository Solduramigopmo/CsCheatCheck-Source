// src/util/dossier_store.cpp
#include "util/dossier_store.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <shlobj.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace cscc::core {

namespace {

// Lightweight line-oriented persistence format (%LOCALAPPDATA%\CsCheatCheck\dossier.tsv)
// Zero external JSON parser dependency, 100% reliable round-trip for UTF-8 fields.
std::string EscapeField(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\t' || c == '\r' || c == '\n') out.push_back(' ');
        else out.push_back(c);
    }
    return out;
}

std::vector<std::string> SplitTabs(const std::string& line) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        auto pos = line.find('\t', start);
        if (pos == std::string::npos) {
            out.push_back(line.substr(start));
            break;
        }
        out.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

} // namespace

std::wstring DossierStore::GetStorePath() const {
    PWSTR p = nullptr;
    std::wstring dir;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p)) && p) {
        dir = std::wstring(p) + L"\\CsCheatCheck";
        CoTaskMemFree(p);
    } else {
        dir = L".\\CsCheatCheckData";
    }
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir + L"\\dossier.tsv";
}

void DossierStore::LoadAndRecordLaunch() {
    std::lock_guard<std::mutex> lk(mtx_);
    std::wstring storePath = GetStorePath();
    std::ifstream in(storePath);
    if (in) {
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            auto cols = SplitTabs(line);
            if (cols.empty()) continue;
            if (cols[0] == "META" && cols.size() >= 3) {
                firstSeen_ = cols[1];
                lastSeen_ = cols[2];
            } else if (cols[0] == "SESS" && cols.size() >= 2) {
                DossierSession s;
                s.ts = cols[1];
                if (cols.size() >= 3 && !cols[2].empty()) {
                    std::stringstream ss(cols[2]);
                    std::string id;
                    while (std::getline(ss, id, ',')) {
                        if (!id.empty()) s.steam.push_back(id);
                    }
                }
                sessions_.push_back(std::move(s));
            } else if (cols[0] == "STEAM" && cols.size() >= 3) {
                DossierSteamAccount a;
                a.steam_id = cols[1];
                a.persona_name = cols[2];
                a.current = false; // refreshed when live Steam scan completes
                steamAccounts_.push_back(std::move(a));
            } else if (cols[0] == "DET" && cols.size() >= 11) {
                DossierDetection d;
                d.project = cols[1];
                d.type = cols[2];
                d.name = cols[3];
                d.path = cols[4];
                d.matched = cols[5];
                d.details = cols[6];
                d.scan_type = cols[7];
                d.first_seen = cols[8];
                d.last_seen = cols[9];
                d.seen_count = (std::max)(1, std::atoi(cols[10].c_str()));
                detections_.push_back(std::move(d));
            }
        }
    }

    std::string now = util::NowIsoString();
    if (firstSeen_.empty()) firstSeen_ = now;
    lastSeen_ = now;

    // Record current launch session at front (newest first)
    DossierSession cur;
    cur.ts = now;
    sessions_.insert(sessions_.begin(), std::move(cur));
    if (sessions_.size() > 50) sessions_.resize(50);

    SaveLocked();
}

void DossierStore::UpdateSteamAccounts(const std::vector<scanners::SteamAccountInfo>& accounts) {
    std::lock_guard<std::mutex> lk(mtx_);
    for (auto& sa : steamAccounts_) sa.current = false;

    std::vector<std::string> liveIds;
    for (const auto& acc : accounts) {
        if (acc.steamId.empty()) continue;
        liveIds.push_back(acc.steamId);
        bool found = false;
        for (auto& sa : steamAccounts_) {
            if (sa.steam_id == acc.steamId) {
                if (!acc.name.empty()) sa.persona_name = acc.name;
                sa.current = true;
                found = true;
                break;
            }
        }
        if (!found) {
            steamAccounts_.push_back({acc.steamId, acc.name, true});
        }
    }

    // Sort current accounts first
    std::stable_sort(steamAccounts_.begin(), steamAccounts_.end(), [](const auto& a, const auto& b) {
        return a.current > b.current;
    });

    if (!sessions_.empty()) {
        sessions_.front().steam = liveIds;
    }
    SaveLocked();
}

void DossierStore::RecordDetection(const std::string& project, const std::string& type,
                                   const std::string& name, const std::string& path,
                                   const std::string& matched, const std::string& details,
                                   const std::string& scanType) {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string now = util::NowIsoString();
    lastSeen_ = now;

    // Deduplicate by (scan_type, name, path)
    std::string lowName = util::ToLowerAscii(name);
    std::string lowPath = util::ToLowerAscii(path);
    for (auto& d : detections_) {
        if (d.scan_type == scanType && util::ToLowerAscii(d.name) == lowName && util::ToLowerAscii(d.path) == lowPath) {
            d.last_seen = now;
            d.seen_count++;
            if (!details.empty()) d.details = details;
            return;
        }
    }

    if (detections_.size() < 500) {
        detections_.push_back({
            project.empty() ? "Local Detection" : project,
            type, name, path, matched, details, scanType, now, now, 1
        });
    }
}

void DossierStore::Save() const {
    std::lock_guard<std::mutex> lk(mtx_);
    SaveLocked();
}

void DossierStore::SaveLocked() const {
    std::ofstream out(GetStorePath(), std::ios::trunc);
    if (!out) return;
    out << "META\t" << EscapeField(firstSeen_) << "\t" << EscapeField(lastSeen_) << "\n";
    for (const auto& s : sessions_) {
        out << "SESS\t" << EscapeField(s.ts) << "\t";
        for (size_t i = 0; i < s.steam.size(); ++i) {
            if (i) out << ",";
            out << EscapeField(s.steam[i]);
        }
        out << "\n";
    }
    for (const auto& a : steamAccounts_) {
        out << "STEAM\t" << EscapeField(a.steam_id) << "\t" << EscapeField(a.persona_name) << "\n";
    }
    for (const auto& d : detections_) {
        out << "DET\t" << EscapeField(d.project) << "\t" << EscapeField(d.type) << "\t"
            << EscapeField(d.name) << "\t" << EscapeField(d.path) << "\t"
            << EscapeField(d.matched) << "\t" << EscapeField(d.details) << "\t"
            << EscapeField(d.scan_type) << "\t" << EscapeField(d.first_seen) << "\t"
            << EscapeField(d.last_seen) << "\t" << d.seen_count << "\n";
    }
}

std::string DossierStore::BuildDetectionHistoryJson() const {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string j = "{";
    j += "\"found\":true,";
    j += "\"first_seen\":" + util::JsonQuote(firstSeen_) + ",";
    j += "\"last_seen\":" + util::JsonQuote(lastSeen_) + ",";

    j += "\"steam_accounts\":[";
    for (size_t i = 0; i < steamAccounts_.size(); ++i) {
        if (i) j += ",";
        const auto& a = steamAccounts_[i];
        j += "{\"steam_id\":" + util::JsonQuote(a.steam_id) +
             ",\"persona_name\":" + util::JsonQuote(a.persona_name) +
             ",\"current\":" + util::JsonBool(a.current) + "}";
    }
    j += "],";

    j += "\"sessions\":[";
    for (size_t i = 0; i < sessions_.size(); ++i) {
        if (i) j += ",";
        j += "{\"ts\":" + util::JsonQuote(sessions_[i].ts) + ",\"steam\":[";
        for (size_t k = 0; k < sessions_[i].steam.size(); ++k) {
            if (k) j += ",";
            j += util::JsonQuote(sessions_[i].steam[k]);
        }
        j += "]}";
    }
    j += "],";

    // Group detections by project/rule name (object map: { "<project>": [ ... ] })
    std::unordered_map<std::string, std::vector<const DossierDetection*>> grouped;
    for (const auto& d : detections_) {
        grouped[d.project].push_back(&d);
    }

    j += "\"detections\":{";
    bool firstGrp = true;
    for (const auto& [proj, list] : grouped) {
        if (!firstGrp) j += ",";
        firstGrp = false;
        j += util::JsonQuote(proj) + ":[";
        for (size_t i = 0; i < list.size(); ++i) {
            if (i) j += ",";
            const auto* d = list[i];
            j += "{\"type\":" + util::JsonQuote(d->type) +
                 ",\"name\":" + util::JsonQuote(d->name) +
                 ",\"path\":" + util::JsonQuote(d->path) +
                 ",\"matched\":" + util::JsonQuote(d->matched) +
                 ",\"details\":" + util::JsonQuote(d->details) +
                 ",\"scan_type\":" + util::JsonQuote(d->scan_type) +
                 ",\"first_seen\":" + util::JsonQuote(d->first_seen) +
                 ",\"last_seen\":" + util::JsonQuote(d->last_seen) +
                 ",\"seen_count\":" + std::to_string(d->seen_count) + "}";
        }
        j += "]";
    }
    j += "}}";
    return j;
}

void DossierStore::ClearAll() {
    std::lock_guard<std::mutex> lk(mtx_);
    detections_.clear();
    sessions_.clear();
    std::error_code ec;
    std::filesystem::remove(GetStorePath(), ec);
}

std::string DossierStore::BuildCleanupDetectionsJson() const {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string j = "[";
    for (size_t i = 0; i < detections_.size(); ++i) {
        if (i) j += ",";
        const auto& d = detections_[i];
        std::string ctype = d.type;
        if (ctype == "action") ctype = "registry";
        j += "{\"id\":\"det_" + std::to_string(i + 1) + "\""
             ",\"type\":" + util::JsonQuote(ctype) +
             ",\"name\":" + util::JsonQuote(d.name) +
             ",\"path\":" + util::JsonQuote(d.path) +
             ",\"detail\":" + util::JsonQuote(d.details.empty() ? d.matched : d.details) +
             ",\"category\":" + util::JsonQuote(d.project) + "}";
    }
    j += "]";
    return j;
}

} // namespace cscc::core
