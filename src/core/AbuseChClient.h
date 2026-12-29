#pragma once

#include "core/Types.h"
#include <string>

namespace nyx {

class AbuseChClient {
public:
    // Looks up SHA256 hash on MalwareBazaar (mb-api.abuse.ch) and ThreatFox (threatfox-api.abuse.ch).
    // Never uploads file binaries.
    static AbuseChResult LookupHash(const std::string& sha256, const std::string& authKey);

    // Public JSON parsers for unit testing
    static void ParseMalwareBazaarJson(const std::string& jsonText, AbuseChResult& inOut);
    static void ParseThreatFoxJson(const std::string& jsonText, AbuseChResult& inOut);
};

} // namespace nyx
