#include "core/ScannerService.h"
#include "core/AbuseChClient.h"
#include "core/CryptoHash.h"
#include "core/PeParser.h"
#include "core/SignatureVerifier.h"
#include "core/StringAnalyzer.h"
#include "core/Utils.h"
#include "core/VirusTotalClient.h"

#include <windows.h>
#include <chrono>

namespace nyx {

ScannerService::~ScannerService() {
    Cancel();
    if (worker_.joinable()) worker_.join();
}

void ScannerService::Cancel() {
    cancelRequested_.store(true);
}

ScanResult ScannerService::ScanFileSync(
    const std::wstring& filePath,
    const AppSettings& settings,
    const std::vector<LocalSignature>& signatures,
    const std::atomic<bool>* cancelFlag,
    const std::function<void(const ScanProgress&)>& progressCb,
    bool queryVirusTotal) {

    const auto t0 = std::chrono::steady_clock::now();
    ScanResult res;
    res.scanId = GenerateScanId();
    res.scannedAtUtc = CurrentUtcTimestamp();
    res.metadata.filePath = filePath;

    auto report = [&](int pct, const std::string& stage) {
        if (progressCb) progressCb({pct, stage});
    };

    auto cancelled = [&]() {
        return cancelFlag && cancelFlag->load();
    };

    // Validate input path exists and is a regular file
    DWORD attrs = GetFileAttributesW(filePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        res.errorMessage = "Target path does not exist or is a directory.";
        res.riskLevel = RiskLevel::Unknown;
        DetectionEngine engine;
        engine.Evaluate(res, signatures);
        return res;
    }

    report(8, "Analyzing PE headers, metadata & entropy...");
    if (!PeParser::AnalyzeFile(filePath, res.metadata, res.pe, res.entropy)) {
        res.errorMessage = "Failed to open file for read-only analysis.";
        res.riskLevel = RiskLevel::Unknown;
        DetectionEngine engine;
        engine.Evaluate(res, signatures);
        return res;
    }
    if (cancelled()) { res.cancelled = true; res.errorMessage = "Cancelled"; return res; }

    report(28, "Computing SHA256 & MD5 hashes (BCrypt)...");
    HashResult hr = ComputeFileHashes(filePath, cancelFlag, [&](uint64_t done, uint64_t total) {
        if (total > 0) {
            int sub = 28 + static_cast<int>((done * 24) / total);
            report(sub, "Hashing file (" + FormatFileSize(done) + ")...");
        }
    });
    if (cancelled()) { res.cancelled = true; res.errorMessage = "Cancelled"; return res; }
    if (!hr.success) {
        res.errorMessage = hr.errorMessage;
        res.riskLevel = RiskLevel::Unknown;
        DetectionEngine engine;
        engine.Evaluate(res, signatures);
        return res;
    }
    res.sha256 = hr.sha256;
    res.md5 = hr.md5;

    report(56, "Verifying Authenticode digital signature (WinTrust)...");
    res.signature = SignatureVerifier::VerifyFile(filePath);
    if (cancelled()) { res.cancelled = true; res.errorMessage = "Cancelled"; return res; }

    report(70, "Scanning embedded ASCII/UTF-16 strings...");
    res.strings = StringAnalyzer::AnalyzeFile(filePath, settings.maxStringScanBytes);
    if (cancelled()) { res.cancelled = true; res.errorMessage = "Cancelled"; return res; }

    report(82, "Running local byte signatures...");
    DetectionEngine::ScanLocalBytePatterns(filePath, signatures, res.indicators);
    if (cancelled()) { res.cancelled = true; res.errorMessage = "Cancelled"; return res; }

    if (queryVirusTotal && !settings.vtApiKey.empty()) {
        report(88, "Querying VirusTotal SHA256 reputation...");
        res.virusTotal = VirusTotalClient::LookupHash(res.sha256, settings.vtApiKey);
    }
    if (settings.autoCheckAbuseChHash && !settings.abuseChKey.empty()) {
        report(92, "Querying abuse.ch (MalwareBazaar & ThreatFox)...");
        res.abuseCh = AbuseChClient::LookupHash(res.sha256, settings.abuseChKey);
    }

    report(96, "Evaluating modular heuristic & risk engine...");
    res.scanCompleted = true;
    DetectionEngine engine;
    engine.Evaluate(res, signatures);

    const auto t1 = std::chrono::steady_clock::now();
    res.scanDurationMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
    report(100, "Scan complete.");
    return res;
}

bool ScannerService::StartScanAsync(
    const std::wstring& filePath,
    const AppSettings& settings,
    const std::vector<LocalSignature>& signatures,
    bool queryVirusTotal,
    std::function<void(const ScanProgress&)> onProgress,
    std::function<void(ScanResult)> onComplete) {

    if (scanning_.load()) return false;
    if (worker_.joinable()) worker_.join();

    cancelRequested_.store(false);
    scanning_.store(true);

    worker_ = std::thread([this, filePath, settings, signatures, queryVirusTotal,
                           onProgress = std::move(onProgress),
                           onComplete = std::move(onComplete)]() {
        ScanResult result = ScanFileSync(
            filePath,
            settings,
            signatures,
            &cancelRequested_,
            onProgress,
            queryVirusTotal);
        scanning_.store(false);
        if (onComplete) onComplete(std::move(result));
    });
    return true;
}

} // namespace nyx
