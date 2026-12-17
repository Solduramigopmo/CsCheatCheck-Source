// src/scanners/forensic_collectors.h
#pragma once

#include "scanners/recent_actions.h"
#include "util/detection_db.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace cscc::scanners {

// Runs the complete CsCheatCheck 2.8.3.0 forensic collector suite (sub_14010B800,
// sub_140203860, sub_1402098B0, sub_14021DE50): TamperInspector, EventLogs,
// Persistence/IFEO/LSA/AppInit/COM/Filters, PCA, FeatureUsage, AppCompat,
// GameConfigStore, NamedPipes, NTFS ADS, RecycleBin, WER, Defender, Firewall,
// PowerShell/Python, ScheduledTasks, RenamedPE, SetupAPI, RDP, CapabilityAccess, etc.
void CollectExtendedForensicArtifacts(const core::DetectionDatabase& db,
                                      const RecentActionsCallbacks& cb,
                                      std::vector<LastActivityEntry>& out);

} // namespace cscc::scanners
