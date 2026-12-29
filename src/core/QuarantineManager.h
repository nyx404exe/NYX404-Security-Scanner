#pragma once

#include "core/Types.h"
#include <string>
#include <vector>

namespace nyx {

class QuarantineManager {
public:
    static std::vector<QuarantineEntry> LoadEntries();

    // Explicitly user-triggered quarantine: copies & neutralizes file in isolated vault,
    // verifies vault integrity, then removes original file.
    static bool QuarantineFile(const ScanResult& scanResult, QuarantineEntry& outEntry, std::string& outError);

    // Restores a quarantined file back to its original path (refuses overwrite if target exists unless overwrite=true).
    static bool RestoreEntry(const std::string& entryId, bool overwrite, std::string& outError);

    // Permanently deletes a quarantined item from the vault.
    static bool DeleteEntry(const std::string& entryId, std::string& outError);
};

} // namespace nyx
