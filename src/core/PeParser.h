#pragma once

#include "core/Types.h"
#include <cstdint>
#include <string>
#include <vector>

namespace nyx {

// Safe, strictly bounds-checked PE32/PE32+ static parser.
// Never executes code and never trusts PE offsets without verifying against file size.
class PeParser {
public:
    // Parse PE structures from an in-memory buffer (e.g. unit tests or memory-mapped view).
    // totalFileSize represents the actual on-disk file size (can exceed buffer size if header-capped).
    static PeInfo ParseFromBuffer(const uint8_t* data, size_t bufferSize, uint64_t totalFileSize);

    // Safely inspects a file on disk using read-only file mapping (or bounded header reads for huge files),
    // also computes file metadata, PE VersionInfo, and overall + per-section Shannon entropy.
    static bool AnalyzeFile(
        const std::wstring& filePath,
        FileMetadata& outMeta,
        PeInfo& outPe,
        EntropyReport& outEntropy);
};

} // namespace nyx
