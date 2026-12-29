#pragma once

#include "core/Types.h"
#include <windows.h>
#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace nyx {

class RealtimeMonitor {
public:
    using ScanCallback = std::function<void(const ScanResult&)>;

    RealtimeMonitor() = default;
    ~RealtimeMonitor();

    bool Start(
        const std::vector<std::wstring>& folders,
        const AppSettings& settings,
        const std::vector<LocalSignature>& signatures,
        ScanCallback onFileScanned);

    void Stop();
    bool IsRunning() const { return running_.load(); }
    void UpdateConfig(const AppSettings& settings, const std::vector<LocalSignature>& signatures);

    static bool IsMonitoredExecutableExtension(const std::wstring& path);

private:
    struct WatchWorker {
        std::wstring folder;
        HANDLE stopEvent = nullptr;
        std::thread thread;
    };

    void WatchFolderLoop(std::wstring folder, HANDLE stopEvent);

    std::atomic<bool> running_{false};
    std::vector<WatchWorker> workers_;
    std::mutex cfgMutex_;
    AppSettings settings_;
    std::vector<LocalSignature> signatures_;
    ScanCallback callback_;
};

} // namespace nyx
