#pragma once

#include "core/Types.h"
#include <cstdint>
#include <string>

namespace nyx {

class StringAnalyzer {
public:
    static StringFindings AnalyzeBuffer(const uint8_t* data, size_t size, size_t minLen = 5);
    static StringFindings AnalyzeFile(const std::wstring& filePath, uint64_t maxScanBytes = 32ULL * 1024ULL * 1024ULL);
};

} // namespace nyx
