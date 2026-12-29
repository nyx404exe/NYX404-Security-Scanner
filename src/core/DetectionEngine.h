#pragma once

#include "core/Types.h"
#include <memory>
#include <string>
#include <vector>

namespace nyx {

class IDetectionRule {
public:
    virtual ~IDetectionRule() = default;
    virtual std::string Name() const = 0;
    virtual void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>& signatures, std::vector<DetectionIndicator>& outIndicators) const = 0;
};

class DetectionEngine {
public:
    DetectionEngine();

    // Evaluates all modular rules against populated ScanResult (hashes, PE, signature, entropy, strings, optional VT)
    // and fills indicators, riskScore, riskLevel, summaryVerdict, and technicalReportText.
    void Evaluate(ScanResult& result, const std::vector<LocalSignature>& localSignatures) const;

    // Scans a file buffer against local byte/ASCII patterns (used during file scan)
    static void ScanLocalBytePatterns(
        const std::wstring& filePath,
        const std::vector<LocalSignature>& signatures,
        std::vector<DetectionIndicator>& outMatches);

    // Built-in signature seed (safe test signatures + threat feed baseline)
    static std::vector<LocalSignature> GetBuiltInSignatures();

    // Export helpers
    static std::string GenerateTechnicalReportText(const ScanResult& r);
    static std::string ExportScanResultJson(const ScanResult& r);
    static std::string ExportScanResultHtml(const ScanResult& r);

private:
    std::vector<std::unique_ptr<IDetectionRule>> rules_;
};

} // namespace nyx
