#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace nyx {

enum class RiskLevel {
    Unknown = 0,
    Clean,
    Low,
    Medium,
    High
};

enum class IndicatorCategory {
    Virus,
    Trojan,
    Ransomware,
    Spyware,
    Keylogger,
    SuspiciousCode,
    Pup,
    NetworkBehavior,
    Persistence,
    Integrity
};

enum class IndicatorSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical
};

struct DetectionIndicator {
    std::string id;
    std::string title;
    std::string description;
    std::string evidence;
    IndicatorCategory category = IndicatorCategory::SuspiciousCode;
    IndicatorSeverity severity = IndicatorSeverity::Low;
    int scoreWeight = 0;
    bool isSignatureMatch = false;
};

struct FileMetadata {
    std::wstring fileName;
    std::wstring filePath;
    std::wstring directory;
    std::wstring extension;
    uint64_t fileSize = 0;
    std::string createdUtc;
    std::string modifiedUtc;
    std::string accessedUtc;
    bool isReadOnly = false;
    bool isHidden = false;
    bool isSystem = false;

    // PE VersionInfo
    std::string companyName;
    std::string productName;
    std::string fileDescription;
    std::string fileVersion;
    std::string originalFilename;
    std::string legalCopyright;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawDataOffset = 0;
    uint32_t rawDataSize = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
    bool isExecutable = false;
    bool isWritable = false;
    bool isReadable = false;
    bool isSuspicious = false;
    std::string suspicionReason;
};

struct PeImportDll {
    std::string dllName;
    bool isDelayLoaded = false;
    std::vector<std::string> functions;
    std::vector<std::string> flaggedApis;
};

struct PeInfo {
    bool isValidPe = false;
    bool is64Bit = false;
    bool isDll = false;
    bool isDriver = false;
    bool isDotNet = false;
    bool isMalformed = false;
    bool isTruncated = false;

    uint16_t machine = 0;
    std::string machineName;
    uint32_t timeDateStamp = 0;
    std::string compiledUtc;
    uint16_t subsystem = 0;
    std::string subsystemName;
    uint16_t characteristics = 0;
    uint16_t dllCharacteristics = 0;

    bool hasAslr = false;
    bool hasDep = false;
    bool hasCfg = false;
    bool hasNoSeh = false;
    bool hasForceIntegrity = false;

    uint32_t addressOfEntryPoint = 0;
    std::string entryPointSection;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t headerCheckSum = 0;
    uint32_t computedCheckSum = 0;
    bool checkSumValid = false;

    uint64_t overlayOffset = 0;
    uint64_t overlaySize = 0;
    uint32_t tlsCallbackCount = 0;
    uint32_t exportCount = 0;
    std::vector<std::string> exportedFunctions;
    std::string pdbPath;

    std::vector<PeSectionInfo> sections;
    std::vector<PeImportDll> imports;
    std::vector<std::string> structuralNotes;
};

struct CertificateInfo {
    std::string subject;
    std::string issuer;
    std::string serialNumber;
    std::string thumbprint;
    std::string notBefore;
    std::string notAfter;
    bool isSelfSigned = false;
};

struct SignatureInfo {
    bool checked = false;
    bool isSigned = false;
    bool isTrusted = false;
    bool isCatalogSigned = false;
    bool isExpired = false;
    bool isRevoked = false;
    std::string statusText;
    uint32_t winTrustError = 0;
    CertificateInfo signer;
};

struct EntropyReport {
    double overallEntropy = 0.0;
    double maxSectionEntropy = 0.0;
    bool hasHighEntropy = false;
    bool likelyPacked = false;
    std::vector<double> blockProfile; // up to 64 normalized block entropy samples (0..8)
};

struct StringFindings {
    uint32_t totalStringsExtracted = 0;
    bool truncated = false;
    std::vector<std::string> urls;
    std::vector<std::string> ipAddresses;
    std::vector<std::string> uncPaths;
    std::vector<std::string> registryKeys;
    std::vector<std::string> suspiciousCommands;
    std::vector<std::string> cryptoOrRansomTerms;
    std::vector<std::string> keyloggerOrSpyTerms;
    std::vector<std::string> pdbOrFilePaths;
    std::vector<std::string> sampleStrings;
};

struct VtEngineResult {
    std::string engineName;
    std::string category;
    std::string result;
};

struct VirusTotalResult {
    bool queried = false;
    bool found = false;
    bool errorOccurred = false;
    std::string errorMessage;
    int maliciousCount = 0;
    int suspiciousCount = 0;
    int undetectedCount = 0;
    int harmlessCount = 0;
    int timeoutCount = 0;
    int totalEngines = 0;
    int communityReputation = 0;
    int votesHarmless = 0;
    int votesMalicious = 0;
    std::string scanDateUtc;
    std::string permalink;
    std::vector<VtEngineResult> engineResults;
};

struct AbuseChResult {
    bool queried = false;
    bool malwareBazaarFound = false;
    bool threatFoxFound = false;
    bool errorOccurred = false;
    std::string errorMessage;
    std::string signatureFamily;
    std::string fileType;
    std::string firstSeenUtc;
    std::string lastSeenUtc;
    std::string originCountry;
    std::string threatType;
    int confidenceLevel = 0;
    std::string reporter;
    std::string referenceUrl;
    std::vector<std::string> tags;
};

struct ScanResult {
    std::string scanId;
    std::string scannedAtUtc;
    bool scanCompleted = false;
    bool cancelled = false;
    std::string errorMessage;

    FileMetadata metadata;
    std::string sha256;
    std::string md5;
    PeInfo pe;
    SignatureInfo signature;
    EntropyReport entropy;
    StringFindings strings;
    VirusTotalResult virusTotal;
    AbuseChResult abuseCh;

    std::vector<DetectionIndicator> indicators;
    int riskScore = 0; // 0..100
    RiskLevel riskLevel = RiskLevel::Unknown;
    std::string summaryVerdict;
    std::string technicalReportText;
    double scanDurationMs = 0.0;
};

struct LocalSignature {
    std::string id;
    std::string name;
    std::string sha256;      // optional exact SHA256 (lowercase hex)
    std::string hexPattern;  // optional byte signature (space-separated hex or ASCII token)
    std::string asciiMarker; // optional literal marker
    IndicatorCategory category = IndicatorCategory::Virus;
    IndicatorSeverity severity = IndicatorSeverity::Critical;
    std::string description;
    bool isBuiltIn = false;
};

struct QuarantineEntry {
    std::string id;
    std::wstring originalPath;
    std::wstring fileName;
    std::wstring vaultFilePath;
    std::string sha256;
    uint64_t originalSize = 0;
    int riskScore = 0;
    RiskLevel riskLevel = RiskLevel::Unknown;
    std::string quarantinedAtUtc;
    std::string reason;
};

struct AppSettings {
    bool realtimeEnabled = false;
    std::vector<std::wstring> watchedFolders;
    bool autoCheckVirusTotalHash = true;
    bool autoCheckAbuseChHash = true;
    bool notifyOnCleanRealtime = false;
    uint64_t maxStringScanBytes = 32ULL * 1024ULL * 1024ULL; // 32 MB string cap for huge binaries
    std::string vtApiKey;      // held in memory; persisted ONLY via DPAPI
    std::string abuseChKey;    // held in memory; persisted ONLY via DPAPI
};

inline const char* RiskLevelToString(RiskLevel level) {
    switch (level) {
        case RiskLevel::Clean:   return "CLEAN";
        case RiskLevel::Low:     return "LOW";
        case RiskLevel::Medium:  return "MEDIUM";
        case RiskLevel::High:    return "HIGH";
        default:                 return "UNKNOWN";
    }
}

inline RiskLevel RiskLevelFromString(const std::string& s) {
    if (s == "CLEAN")  return RiskLevel::Clean;
    if (s == "LOW")    return RiskLevel::Low;
    if (s == "MEDIUM") return RiskLevel::Medium;
    if (s == "HIGH")   return RiskLevel::High;
    return RiskLevel::Unknown;
}

inline const char* CategoryToString(IndicatorCategory cat) {
    switch (cat) {
        case IndicatorCategory::Virus:           return "Virus";
        case IndicatorCategory::Trojan:          return "Trojan";
        case IndicatorCategory::Ransomware:      return "Ransomware Indicator";
        case IndicatorCategory::Spyware:         return "Spyware Indicator";
        case IndicatorCategory::Keylogger:       return "Keylogger Indicator";
        case IndicatorCategory::SuspiciousCode:  return "Suspicious Code";
        case IndicatorCategory::Pup:             return "Potentially Unwanted (PUP)";
        case IndicatorCategory::NetworkBehavior: return "Network Behavior";
        case IndicatorCategory::Persistence:     return "Persistence Mechanism";
        case IndicatorCategory::Integrity:       return "File Integrity";
        default:                                 return "Other";
    }
}

inline const char* SeverityToString(IndicatorSeverity sev) {
    switch (sev) {
        case IndicatorSeverity::Info:     return "INFO";
        case IndicatorSeverity::Low:      return "LOW";
        case IndicatorSeverity::Medium:   return "MEDIUM";
        case IndicatorSeverity::High:     return "HIGH";
        case IndicatorSeverity::Critical: return "CRITICAL";
        default:                          return "INFO";
    }
}

} // namespace nyx
