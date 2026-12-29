#pragma once

#include "core/Types.h"
#include <string>

namespace nyx {

class VirusTotalClient {
public:
    // Looks up file reputation by SHA256 hash ONLY (never uploads file contents).
    static VirusTotalResult LookupHash(const std::string& sha256, const std::string& apiKey);

    // Parses VirusTotal v3 /files/{id} JSON response (public for unit testing).
    static VirusTotalResult ParseFileReportJson(const std::string& jsonText);
};

} // namespace nyx
