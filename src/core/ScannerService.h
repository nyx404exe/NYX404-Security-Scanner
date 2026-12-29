#pragma once

#include "core/DetectionEngine.h"
#include "core/Types.h"
#include <atomic>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace nyx {

struct ScanProgress {
    int percent = 0;
    std::string stage;
};

class ScannerService {
public:
    ScannerService() = default;
    ~ScannerService();

    // Synchronous safe static scan (useful for unit tests & background real-time checks)
    static ScanResult ScanFileSync(
        const std::wstring& filePath,
        const AppSettings& settings,
        const std::vector<LocalSignature>& signatures,
        const std::atomic<bool>* cancelFlag = nullptr,
        const std::function<void(const ScanProgress&)>& progressCb = nullptr,
        bool queryVirusTotal = false);

    // Asynchronous UI scan (posts progress & completion callbacks)
    bool StartScanAsync(
        const std::wstring& filePath,
        const AppSettings& settings,
        const std::vector<LocalSignature>& signatures,
        bool queryVirusTotal,
        std::function<void(const ScanProgress&)> onProgress,
        std::function<void(ScanResult)> onComplete);

    void Cancel();
    bool IsScanning() const { return scanning_.load(); }

private:
    std::atomic<bool> scanning_{false};
    std::atomic<bool> cancelRequested_{false};
    std::thread worker_;
};

} // namespace nyx
