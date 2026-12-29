#pragma once

#include "core/Types.h"
#include <vector>

namespace nyx {

class Storage {
public:
    static AppSettings LoadSettings();
    static bool SaveSettings(const AppSettings& settings);

    static std::vector<ScanResult> LoadHistory();
    static bool AppendHistory(const ScanResult& result, size_t maxEntries = 200);
    static bool ClearHistory();

    static std::vector<LocalSignature> LoadSignatures();
    static bool SaveCustomSignatures(const std::vector<LocalSignature>& allSignatures);
};

} // namespace nyx
