#include "core/RealtimeMonitor.h"
#include "core/ScannerService.h"
#include "core/Utils.h"

#include <windows.h>
#include <chrono>
#include <unordered_map>

namespace nyx {

RealtimeMonitor::~RealtimeMonitor() {
    Stop();
}

bool RealtimeMonitor::IsMonitoredExecutableExtension(const std::wstring& path) {
    size_t dot = path.find_last_of(L'.');
    if (dot == std::wstring::npos) return false;
    std::string ext = ToLowerAscii(WideToUtf8(path.substr(dot)));
    return ext == ".exe" || ext == ".dll" || ext == ".scr" || ext == ".sys" ||
           ext == ".com" || ext == ".ocx" || ext == ".cpl";
}

void RealtimeMonitor::UpdateConfig(const AppSettings& settings, const std::vector<LocalSignature>& signatures) {
    std::lock_guard<std::mutex> lock(cfgMutex_);
    settings_ = settings;
    signatures_ = signatures;
}

bool RealtimeMonitor::Start(
    const std::vector<std::wstring>& folders,
    const AppSettings& settings,
    const std::vector<LocalSignature>& signatures,
    ScanCallback onFileScanned) {

    Stop();
    {
        std::lock_guard<std::mutex> lock(cfgMutex_);
        settings_ = settings;
        signatures_ = signatures;
        callback_ = std::move(onFileScanned);
    }

    if (folders.empty()) return false;
    running_.store(true);

    for (const auto& folder : folders) {
        DWORD attr = GetFileAttributesW(folder.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) continue;

        WatchWorker w;
        w.folder = folder;
        w.stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!w.stopEvent) continue;
        HANDLE ev = w.stopEvent;
        w.thread = std::thread([this, folder, ev]() { WatchFolderLoop(folder, ev); });
        workers_.push_back(std::move(w));
    }

    if (workers_.empty()) {
        running_.store(false);
        return false;
    }
    return true;
}

void RealtimeMonitor::Stop() {
    running_.store(false);
    for (auto& w : workers_) {
        if (w.stopEvent) SetEvent(w.stopEvent);
    }
    for (auto& w : workers_) {
        if (w.thread.joinable()) w.thread.join();
        if (w.stopEvent) CloseHandle(w.stopEvent);
    }
    workers_.clear();
}

void RealtimeMonitor::WatchFolderLoop(std::wstring folder, HANDLE stopEvent) {
    HANDLE hDir = CreateFileW(
        folder.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        nullptr);
    if (hDir == INVALID_HANDLE_VALUE) return;

    HANDLE ioEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEvent) {
        CloseHandle(hDir);
        return;
    }

    std::vector<uint8_t> notifyBuf(64 * 1024);
    std::unordered_map<std::wstring, std::chrono::steady_clock::time_point> recentlyScanned;

    while (running_.load()) {
        OVERLAPPED ov{};
        ov.hEvent = ioEvent;
        ResetEvent(ioEvent);

        DWORD bytesReturned = 0;
        BOOL ok = ReadDirectoryChangesW(
            hDir,
            notifyBuf.data(),
            static_cast<DWORD>(notifyBuf.size()),
            TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
            &bytesReturned,
            &ov,
            nullptr);
        if (!ok && GetLastError() != ERROR_IO_PENDING) break;

        HANDLE waitHandles[2] = {stopEvent, ioEvent};
        DWORD waitRes = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        if (waitRes == WAIT_OBJECT_0 || !running_.load()) {
            CancelIo(hDir);
            break;
        }
        if (waitRes != WAIT_OBJECT_0 + 1) continue;

        if (!GetOverlappedResult(hDir, &ov, &bytesReturned, FALSE) || bytesReturned == 0) continue;

        std::vector<std::wstring> pendingFiles;
        size_t offset = 0;
        while (offset < bytesReturned) {
            auto* fni = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(notifyBuf.data() + offset);
            if (fni->Action == FILE_ACTION_ADDED ||
                fni->Action == FILE_ACTION_RENAMED_NEW_NAME ||
                fni->Action == FILE_ACTION_MODIFIED) {
                std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                std::wstring full = folder;
                if (!full.empty() && full.back() != L'\\' && full.back() != L'/') full.push_back(L'\\');
                full += rel;

                if (IsMonitoredExecutableExtension(full)) {
                    auto now = std::chrono::steady_clock::now();
                    auto it = recentlyScanned.find(full);
                    if (it == recentlyScanned.end() ||
                        std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count() >= 5) {
                        recentlyScanned[full] = now;
                        pendingFiles.push_back(std::move(full));
                    }
                }
            }
            if (fni->NextEntryOffset == 0) break;
            offset += fni->NextEntryOffset;
        }

        // Wait briefly for writer to flush, then scan read-only (never modifies or deletes user file)
        for (const auto& filePath : pendingFiles) {
            if (!running_.load()) break;
            Sleep(350);

            AppSettings cfg;
            std::vector<LocalSignature> sigs;
            ScanCallback cb;
            {
                std::lock_guard<std::mutex> lock(cfgMutex_);
                cfg = settings_;
                sigs = signatures_;
                cb = callback_;
            }

            DWORD attrs = GetFileAttributesW(filePath.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) continue;

            ScanResult res = ScannerService::ScanFileSync(
                filePath, cfg, sigs, nullptr, nullptr, cfg.autoCheckVirusTotalHash);
            if (res.scanCompleted && cb) {
                cb(res);
            }
        }
    }

    CloseHandle(ioEvent);
    CloseHandle(hDir);
}

} // namespace nyx
