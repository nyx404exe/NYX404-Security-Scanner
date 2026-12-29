#include "ui/MainWindow.h"
#include "core/AbuseChClient.h"
#include "core/DetectionEngine.h"
#include "core/Storage.h"
#include "core/Utils.h"
#include "core/VirusTotalClient.h"
#include "ui/Theme.h"

#include <commdlg.h>
#include <dwmapi.h>
#include <shlobj.h>
#include <windowsx.h>
#include <algorithm>
#include <cmath>
#include <thread>

namespace nyx {

namespace {
constexpr int kCtrlHistorySearch = 101;
constexpr int kCtrlVtKey         = 102;
constexpr int kCtrlSigName       = 103;
constexpr int kCtrlSigValue      = 104;
constexpr int kCtrlQuickVtHash   = 105;
constexpr int kCtrlAbuseKey      = 106;
constexpr UINT_PTR kAnimTimerId  = 1;

std::string ReadWindowTextUtf8(HWND h) {
    if (!h) return {};
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(h, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return WideToUtf8(buf);
}

void SetWindowTextUtf8(HWND h, const std::string& text) {
    if (!h) return;
    SetWindowTextW(h, Utf8ToWide(text).c_str());
}
} // namespace

MainWindow::~MainWindow() {
    realtimeMonitor_.Stop();
    scanner_.Cancel();
    RemoveTrayIcon();
    if (editFont_) DeleteObject(editFont_);
    if (darkEditBrush_) DeleteObject(darkEditBrush_);
}

bool MainWindow::Create(HINSTANCE hInst, int nCmdShow) {
    hInst_ = hInst;
    RefreshDataStores();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &MainWindow::WndProcStatic;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
    wc.hIconSm = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(101), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    wc.hbrBackground = CreateSolidBrush(RGB(207, 210, 214));
    wc.lpszClassName = L"NYX404ScannerMainWindow";
    RegisterClassExW(&wc);

    hwnd_ = CreateWindowExW(
        WS_EX_ACCEPTFILES,
        wc.lpszClassName,
        L"NYX404 Security Scanner  |  Advanced PE & Threat Analyzer",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 1340, 860,
        nullptr, nullptr, hInst, this);

    if (!hwnd_) return false;

    ApplyDarkThemeToWindow();
    if (!renderer_.Init(hwnd_)) return false;
    InitChildControls();
    LayoutChildControls();
    SetupTrayIcon();

    if (settings_.realtimeEnabled && !settings_.watchedFolders.empty()) {
        realtimeMonitor_.Start(settings_.watchedFolders, settings_, signatures_, [this](const ScanResult& r) {
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                pendingRealtime_.push_back(r);
            }
            if (hwnd_) PostMessageW(hwnd_, WM_APP_REALTIME_SCAN, 0, 0);
        });
    }

    SetTimer(hwnd_, kAnimTimerId, 16, nullptr);
    ShowWindow(hwnd_, nCmdShow);
    UpdateWindow(hwnd_);
    return true;
}

int MainWindow::RunMessageLoop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

void MainWindow::ApplyDarkThemeToWindow() {
    BOOL dark = FALSE;
    DwmSetWindowAttribute(hwnd_, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    COLORREF captionCol = RGB(198, 201, 206);
    DwmSetWindowAttribute(hwnd_, 35 /* DWMWA_CAPTION_COLOR */, &captionCol, sizeof(captionCol));
    COLORREF textCol = RGB(14, 15, 18);
    DwmSetWindowAttribute(hwnd_, 36 /* DWMWA_TEXT_COLOR */, &textCol, sizeof(textCol));
}

void MainWindow::InitChildControls() {
    darkEditBrush_ = CreateSolidBrush(RGB(242, 243, 245));
    editFont_ = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                            DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

    auto makeEdit = [&](int id, DWORD extraStyle, const wchar_t* cue) -> HWND {
        HWND h = CreateWindowExW(
            0, L"EDIT", L"",
            WS_CHILD | ES_AUTOHSCROLL | extraStyle,
            0, 0, 200, 28,
            hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst_, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(editFont_), TRUE);
        SendMessageW(h, 0x1501 /* EM_SETCUEBANNER */, TRUE, reinterpret_cast<LPARAM>(cue));
        ShowWindow(h, SW_HIDE);
        return h;
    };

    editHistorySearch_ = makeEdit(kCtrlHistorySearch, 0, L"Filter by filename, SHA256, or risk...");
    editVtKey_         = makeEdit(kCtrlVtKey, ES_PASSWORD, L"Enter VirusTotal API v3 Key...");
    editAbuseKey_      = makeEdit(kCtrlAbuseKey, ES_PASSWORD, L"Enter abuse.ch Auth-Key (MalwareBazaar & ThreatFox)...");
    editSigName_       = makeEdit(kCtrlSigName, 0, L"Rule name (e.g. Custom.Trojan.Dropper)");
    editSigValue_      = makeEdit(kCtrlSigValue, 0, L"64-char SHA256 or ASCII/hex pattern...");
    editQuickVtHash_   = makeEdit(kCtrlQuickVtHash, 0, L"Paste 64-char SHA256 hash for VirusTotal lookup...");

    SetWindowTextUtf8(editVtKey_, settings_.vtApiKey);
    SetWindowTextUtf8(editAbuseKey_, settings_.abuseChKey);
}

void MainWindow::LayoutChildControls() {
    float s = renderer_.DpiScale();
    auto place = [&](int idx, HWND h, bool show, float x, float y, float w, float ht) {
        if (!h) return;
        RECT targetRc{
            static_cast<int>(x * s),
            static_cast<int>(y * s),
            static_cast<int>((x + w) * s),
            static_cast<int>((y + ht) * s)
        };
        auto& c = childCache_[idx];
        if (c.visible == show &&
            (!show || (c.rc.left == targetRc.left && c.rc.top == targetRc.top &&
                       c.rc.right == targetRc.right && c.rc.bottom == targetRc.bottom))) {
            return;
        }
        c.visible = show;
        c.rc = targetRc;
        if (!show) {
            ShowWindow(h, SW_HIDE);
            return;
        }
        SetWindowPos(h, nullptr,
                     targetRc.left, targetRc.top,
                     targetRc.right - targetRc.left, targetRc.bottom - targetRc.top,
                     SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    };

    float contentX = 236.0f + 28.0f;
    float contentW = std::max(400.0f, renderer_.Width() - contentX - 32.0f);
    float contentTop = statusBanner_.empty() ? 86.0f : 116.0f;
    float sy = scrollY_[static_cast<int>(currentPage_)];

    place(0, editHistorySearch_, currentPage_ == NavPage::History,
          contentX + 8.0f, contentTop + 13.0f - sy, std::min(360.0f, contentW * 0.45f), 26.0f);

    bool showTi = (currentPage_ == NavPage::ThreatIntel);
    float halfW = (contentW - 16.0f) * 0.5f;
    place(1, editSigName_, showTi && (contentTop + 56.0f - sy > contentTop - 4.0f),
          contentX + 16.0f, contentTop + 56.0f - sy, halfW - 32.0f, 24.0f);
    place(2, editSigValue_, showTi && (contentTop + 106.0f - sy > contentTop - 4.0f),
          contentX + 16.0f, contentTop + 106.0f - sy, halfW - 32.0f, 24.0f);
    place(3, editQuickVtHash_, showTi && (contentTop + 56.0f - sy > contentTop - 4.0f),
          contentX + halfW + 32.0f, contentTop + 56.0f - sy, halfW - 32.0f, 24.0f);

    bool showSet = (currentPage_ == NavPage::Settings);
    place(4, editVtKey_, showSet && (contentTop + 206.0f - sy > contentTop - 4.0f),
          contentX + 18.0f, contentTop + 206.0f - sy, std::min(460.0f, contentW - 260.0f), 26.0f);
    place(5, editAbuseKey_, showSet && (contentTop + 370.0f - sy > contentTop - 4.0f),
          contentX + 18.0f, contentTop + 370.0f - sy, std::min(460.0f, contentW - 260.0f), 26.0f);
}

void MainWindow::SetupTrayIcon() {
    nid_.cbSize = sizeof(nid_);
    nid_.hWnd = hwnd_;
    nid_.uID = 1;
    nid_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid_.uCallbackMessage = WM_APP_TRAY;
    nid_.hIcon = static_cast<HICON>(LoadImageW(hInst_, MAKEINTRESOURCEW(101), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    wcscpy_s(nid_.szTip, L"NYX404 Security Scanner");
    trayCreated_ = Shell_NotifyIconW(NIM_ADD, &nid_) != FALSE;
}

void MainWindow::RemoveTrayIcon() {
    if (trayCreated_) {
        Shell_NotifyIconW(NIM_DELETE, &nid_);
        trayCreated_ = false;
    }
}

void MainWindow::ShowTrayNotification(const std::wstring& title, const std::wstring& body, DWORD iconFlags) {
    if (!trayCreated_) return;
    nid_.uFlags = NIF_INFO;
    nid_.dwInfoFlags = iconFlags;
    wcsncpy_s(nid_.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(nid_.szInfo, body.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid_);
}

void MainWindow::RefreshDataStores() {
    settings_ = Storage::LoadSettings();
    signatures_ = Storage::LoadSignatures();
    history_ = Storage::LoadHistory();
    quarantine_ = QuarantineManager::LoadEntries();
}

void MainWindow::NavigateTo(NavPage page) {
    currentPage_ = page;
    LayoutChildControls();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::PromptAndScanFile() {
    wchar_t fileBuf[MAX_PATH * 4]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = L"Executables & DLLs (*.exe;*.dll;*.sys;*.scr)\0*.exe;*.dll;*.sys;*.scr;*.com;*.ocx;*.cpl\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrTitle = L"Select EXE or DLL to Analyze Safely (NYX404)";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (GetOpenFileNameW(&ofn)) {
        StartScan(fileBuf);
    }
}

void MainWindow::StartScan(const std::wstring& filePath) {
    if (isScanning_) return;
    NavigateTo(NavPage::Scanner);
    scannerTab_ = ScannerTab::Overview;
    scrollY_[static_cast<int>(NavPage::Scanner)] = 0.0f;
    isScanning_ = true;
    scanProgress_ = {2, "Initializing isolated static analysis..."};
    statusBanner_.clear();

    bool queryVt = settings_.autoCheckVirusTotalHash && !settings_.vtApiKey.empty();
    scanner_.StartScanAsync(
        filePath,
        settings_,
        signatures_,
        queryVt,
        [this](const ScanProgress& p) {
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                pendingProgress_ = p;
            }
            if (hwnd_) PostMessageW(hwnd_, WM_APP_SCAN_PROGRESS, 0, 0);
        },
        [this](ScanResult r) {
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                pendingComplete_ = std::make_unique<ScanResult>(std::move(r));
            }
            if (hwnd_) PostMessageW(hwnd_, WM_APP_SCAN_COMPLETE, 0, 0);
        });
}

void MainWindow::TriggerVirusTotalLookupForCurrent() {
    if (!hasCurrentScan_ || currentScan_.sha256.empty() || vtLookupInFlight_) return;
    if (settings_.vtApiKey.empty() && settings_.abuseChKey.empty()) {
        statusBanner_ = "Configure your VirusTotal or abuse.ch API key in Settings first (hash-only lookup).";
        statusBannerColor_ = theme::kMedium;
        return;
    }
    vtLookupInFlight_ = true;
    statusBanner_ = "Querying Cloud Threat Intel by SHA256 (file is NOT uploaded)...";
    statusBannerColor_ = theme::kLow;

    std::string sha = currentScan_.sha256;
    std::string vtKey = settings_.vtApiKey;
    std::string abuseKey = settings_.abuseChKey;
    std::thread([this, sha, vtKey, abuseKey]() {
        std::unique_ptr<VirusTotalResult> vtRes;
        std::unique_ptr<AbuseChResult> abuseRes;
        if (!vtKey.empty()) {
            vtRes = std::make_unique<VirusTotalResult>(VirusTotalClient::LookupHash(sha, vtKey));
        }
        if (!abuseKey.empty()) {
            abuseRes = std::make_unique<AbuseChResult>(AbuseChClient::LookupHash(sha, abuseKey));
        }
        {
            std::lock_guard<std::mutex> lock(asyncMutex_);
            pendingVt_ = std::move(vtRes);
            pendingAbuse_ = std::move(abuseRes);
            pendingVtIsQuick_ = false;
        }
        if (hwnd_) PostMessageW(hwnd_, WM_APP_VT_COMPLETE, 0, 0);
    }).detach();
}

void MainWindow::TriggerQuickVtLookup() {
    if (vtLookupInFlight_) return;
    std::string sha = TrimAscii(ReadWindowTextUtf8(editQuickVtHash_));
    if (sha.size() != 64) {
        statusBanner_ = "Enter a valid 64-character SHA256 hash for VirusTotal lookup.";
        statusBannerColor_ = theme::kMedium;
        return;
    }
    if (settings_.vtApiKey.empty()) {
        statusBanner_ = "Configure your VirusTotal API key in Settings first.";
        statusBannerColor_ = theme::kMedium;
        return;
    }
    vtLookupInFlight_ = true;
    statusBanner_ = "Looking up SHA256 on VirusTotal...";
    statusBannerColor_ = theme::kLow;
    std::string key = settings_.vtApiKey;
    std::thread([this, sha, key]() {
        VirusTotalResult vt = VirusTotalClient::LookupHash(sha, key);
        {
            std::lock_guard<std::mutex> lock(asyncMutex_);
            pendingVt_ = std::make_unique<VirusTotalResult>(std::move(vt));
            pendingVtIsQuick_ = true;
        }
        if (hwnd_) PostMessageW(hwnd_, WM_APP_VT_COMPLETE, 0, 0);
    }).detach();
}

void MainWindow::ExportCurrentReport() {
    if (!hasCurrentScan_) return;
    wchar_t pathBuf[MAX_PATH]{};
    std::wstring defName = currentScan_.metadata.fileName + L"_nyx404_report.txt";
    wcsncpy_s(pathBuf, defName.c_str(), _TRUNCATE);

    OPENFILENAMEW sfn{};
    sfn.lStructSize = sizeof(sfn);
    sfn.hwndOwner = hwnd_;
    sfn.lpstrFilter = L"Text Report (*.txt)\0*.txt\0JSON Report (*.json)\0*.json\0HTML Report (*.html)\0*.html\0";
    sfn.lpstrFile = pathBuf;
    sfn.nMaxFile = MAX_PATH;
    sfn.lpstrDefExt = L"txt";
    sfn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&sfn)) return;

    std::wstring outPath = pathBuf;
    std::string content;
    if (sfn.nFilterIndex == 2 || ToLowerAscii(WideToUtf8(outPath)).ends_with(".json")) {
        content = DetectionEngine::ExportScanResultJson(currentScan_);
    } else if (sfn.nFilterIndex == 3 || ToLowerAscii(WideToUtf8(outPath)).ends_with(".html")) {
        content = DetectionEngine::ExportScanResultHtml(currentScan_);
    } else {
        content = currentScan_.technicalReportText;
    }

    if (WriteAllTextUtf8(outPath, content)) {
        statusBanner_ = "Report exported to " + WideToUtf8(outPath);
        statusBannerColor_ = theme::kClean;
    } else {
        statusBanner_ = "Failed to export report file.";
        statusBannerColor_ = theme::kHigh;
    }
}

void MainWindow::QuarantineCurrentFile() {
    if (!hasCurrentScan_) return;
    std::wstring msg = L"Move this file into the isolated NYX404 Quarantine Vault?\n\n" +
                       currentScan_.metadata.filePath +
                       L"\n\nIt will be wrapped in a non-executable vault format and can be restored anytime from Quarantine Management.";
    if (MessageBoxW(hwnd_, msg.c_str(), L"Confirm Quarantine Action", MB_YESNO | MB_ICONWARNING) != IDYES) {
        return;
    }
    QuarantineEntry entry;
    std::string err;
    if (QuarantineManager::QuarantineFile(currentScan_, entry, err)) {
        quarantine_ = QuarantineManager::LoadEntries();
        statusBanner_ = "File moved safely to Quarantine Vault (" + entry.id + ").";
        statusBannerColor_ = theme::kClean;
    } else {
        statusBanner_ = "Quarantine failed: " + err;
        statusBannerColor_ = theme::kHigh;
    }
}

void MainWindow::ToggleRealtimeProtection() {
    settings_.realtimeEnabled = !settings_.realtimeEnabled;
    if (settings_.realtimeEnabled) {
        if (settings_.watchedFolders.empty()) {
            settings_.realtimeEnabled = false;
            statusBanner_ = "Add at least one watched folder in Settings before enabling Real-Time Protection.";
            statusBannerColor_ = theme::kMedium;
        } else if (realtimeMonitor_.Start(settings_.watchedFolders, settings_, signatures_, [this](const ScanResult& r) {
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                pendingRealtime_.push_back(r);
            }
            if (hwnd_) PostMessageW(hwnd_, WM_APP_REALTIME_SCAN, 0, 0);
        })) {
            statusBanner_ = "Real-Time Folder Protection ACTIVE (" + std::to_string(settings_.watchedFolders.size()) + " folders).";
            statusBannerColor_ = theme::kClean;
        } else {
            settings_.realtimeEnabled = false;
            statusBanner_ = "Failed to start folder monitoring (verify watched folder paths exist).";
            statusBannerColor_ = theme::kHigh;
        }
    } else {
        realtimeMonitor_.Stop();
        statusBanner_ = "Real-Time Folder Protection paused.";
        statusBannerColor_ = theme::kTextSec;
    }
    Storage::SaveSettings(settings_);
}

void MainWindow::AddWatchedFolder() {
    BROWSEINFOW bi{};
    bi.hwndOwner = hwnd_;
    bi.lpszTitle = L"Select folder to monitor for newly created EXE/DLL files:";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;

    wchar_t path[MAX_PATH]{};
    if (SHGetPathFromIDListW(pidl, path)) {
        std::wstring wp(path);
        if (std::find(settings_.watchedFolders.begin(), settings_.watchedFolders.end(), wp) == settings_.watchedFolders.end()) {
            settings_.watchedFolders.push_back(wp);
            Storage::SaveSettings(settings_);
            if (settings_.realtimeEnabled) {
                realtimeMonitor_.Start(settings_.watchedFolders, settings_, signatures_, [this](const ScanResult& r) {
                    {
                        std::lock_guard<std::mutex> lock(asyncMutex_);
                        pendingRealtime_.push_back(r);
                    }
                    if (hwnd_) PostMessageW(hwnd_, WM_APP_REALTIME_SCAN, 0, 0);
                });
            }
            statusBanner_ = "Added watched folder: " + WideToUtf8(wp);
            statusBannerColor_ = theme::kClean;
        }
    }
    CoTaskMemFree(pidl);
}

void MainWindow::SaveSettingsFromControls() {
    settings_.vtApiKey = TrimAscii(ReadWindowTextUtf8(editVtKey_));
    settings_.abuseChKey = TrimAscii(ReadWindowTextUtf8(editAbuseKey_));
    if (Storage::SaveSettings(settings_)) {
        realtimeMonitor_.UpdateConfig(settings_, signatures_);
        statusBanner_ = "Settings saved (API keys protected with Windows DPAPI).";
        statusBannerColor_ = theme::kClean;
    } else {
        statusBanner_ = "Failed to save settings.";
        statusBannerColor_ = theme::kHigh;
    }
}

void MainWindow::AddCustomSignatureFromControls() {
    std::string name = TrimAscii(ReadWindowTextUtf8(editSigName_));
    std::string val = TrimAscii(ReadWindowTextUtf8(editSigValue_));
    if (name.empty() || val.empty()) {
        statusBanner_ = "Enter both a signature rule name and a SHA256 or byte/ASCII pattern.";
        statusBannerColor_ = theme::kMedium;
        return;
    }

    LocalSignature sig;
    sig.id = "CUSTOM-" + GenerateScanId();
    sig.name = name;
    sig.category = IndicatorCategory::Virus;
    sig.severity = IndicatorSeverity::Critical;
    sig.isBuiltIn = false;

    bool isSha = (val.size() == 64 && std::all_of(val.begin(), val.end(), [](unsigned char c) {
        return std::isxdigit(c);
    }));
    if (isSha) {
        sig.sha256 = ToLowerAscii(val);
        sig.description = "User-defined SHA256 threat indicator.";
    } else {
        std::vector<uint8_t> dummy;
        if (HexToBytes(val, dummy) && dummy.size() >= 4) {
            sig.hexPattern = val;
            sig.description = "User-defined hex byte pattern.";
        } else {
            sig.asciiMarker = val;
            sig.description = "User-defined ASCII string signature.";
        }
    }

    signatures_.push_back(std::move(sig));
    Storage::SaveCustomSignatures(signatures_);
    realtimeMonitor_.UpdateConfig(settings_, signatures_);
    SetWindowTextUtf8(editSigName_, "");
    SetWindowTextUtf8(editSigValue_, "");
    statusBanner_ = "Added custom signature '" + name + "' to local threat database.";
    statusBannerColor_ = theme::kClean;
}

bool MainWindow::IsHovered(D2D1_RECT_F rc) const {
    return mousePos_.x >= rc.left && mousePos_.x <= rc.right &&
           mousePos_.y >= rc.top && mousePos_.y <= rc.bottom;
}

void MainWindow::AddClickRegion(D2D1_RECT_F rc, const std::string& id, std::function<void()> cb, bool hand) {
    hitRegions_.push_back({rc, id, std::move(cb), hand});
}

void MainWindow::DrawButton(D2D1_RECT_F rc, const std::string& id, const std::string& label, bool primary, std::function<void()> onClick, bool enabled) {
    bool hover = enabled && IsHovered(rc);
    D2D1_COLOR_F bg = primary
        ? (enabled ? (hover ? theme::kInkHover : theme::kInk) : theme::kTextMuted)
        : (hover ? theme::kCardHover : theme::kCard);
    D2D1_COLOR_F border = primary ? theme::kInk : (hover ? theme::kInk : theme::kBorderBright);
    D2D1_COLOR_F txt = primary ? theme::kWhite : (enabled ? theme::kInk : theme::kTextMuted);

    renderer_.FillRoundedRect(rc, 2.0f, bg);
    renderer_.DrawRoundedRect(rc, 2.0f, border, 1.0f);
    if (hover) {
        renderer_.DrawCornerBrackets(rc, 6.0f, primary ? theme::kRedBright : theme::kInk, 1.4f);
    }
    renderer_.DrawTextUtf8(label, rc, FontStyle::BodyBold, txt,
                           DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    if (enabled && onClick) {
        AddClickRegion(rc, id, std::move(onClick));
    }
}

void MainWindow::DrawToggle(D2D1_RECT_F rc, const std::string& id, bool on, std::function<void()> onClick) {
    D2D1_COLOR_F track = on ? theme::kInk : theme::kCardAlt;
    renderer_.FillRoundedRect(rc, 2.0f, track);
    renderer_.DrawRoundedRect(rc, 2.0f, on ? theme::kInk : theme::kBorderBright, 1.0f);
    float pad = 3.0f;
    float knobW = (rc.bottom - rc.top) - pad * 2.0f;
    float x0 = on ? (rc.right - knobW - pad) : (rc.left + pad);
    renderer_.FillRoundedRect(D2D1::RectF(x0, rc.top + pad, x0 + knobW, rc.bottom - pad), 1.5f, on ? theme::kWhite : theme::kInk);
    AddClickRegion(rc, id, std::move(onClick));
}

void MainWindow::DrawBadge(D2D1_RECT_F rc, const std::string& text, D2D1_COLOR_F color) {
    D2D1_COLOR_F bg{color.r, color.g, color.b, 0.10f};
    renderer_.FillRoundedRect(rc, 2.0f, bg);
    renderer_.DrawRoundedRect(rc, 2.0f, D2D1_COLOR_F{color.r, color.g, color.b, 0.65f}, 1.0f);
    renderer_.DrawTextUtf8(text, rc, FontStyle::Caption, color,
                           DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
}

void MainWindow::DrawScrollbar(D2D1_RECT_F area, float contentHeight) {
    float viewH = area.bottom - area.top;
    int idx = static_cast<int>(currentPage_);
    maxScrollY_[idx] = std::max(0.0f, contentHeight - viewH + 24.0f);
    scrollY_[idx] = std::clamp(scrollY_[idx], 0.0f, maxScrollY_[idx]);
    if (maxScrollY_[idx] <= 1.0f) return;

    float barW = 3.0f;
    float x = area.right - 6.0f;
    float thumbH = std::max(28.0f, (viewH / contentHeight) * viewH);
    float ratio = scrollY_[idx] / maxScrollY_[idx];
    float thumbY = area.top + ratio * (viewH - thumbH);
    renderer_.FillRect(D2D1::RectF(x, area.top + 4.0f, x + barW, area.bottom - 4.0f), theme::Rgba(0x0E0F12, 0.10f));
    renderer_.FillRect(D2D1::RectF(x, thumbY, x + barW, thumbY + thumbH), theme::kInk);
}

void MainWindow::RenderSidebar(float) {
    float w = 236.0f;
    float h = renderer_.Height();
    renderer_.FillRect(D2D1::RectF(0, 0, w, h), theme::kSidebar);
    renderer_.DrawLine(D2D1::Point2F(w, 0), D2D1::Point2F(w, h), theme::kHairline, 1.0f);

    renderer_.FillRect(D2D1::RectF(20.0f, 22.0f, 24.0f, 44.0f), theme::kRed);
    renderer_.FillRect(D2D1::RectF(20.0f, 48.0f, 24.0f, 54.0f), theme::kInk);
    renderer_.DrawTextUtf8("NYX404", D2D1::RectF(34.0f, 18.0f, w - 12.0f, 44.0f), FontStyle::BrandTitle, theme::kInk);
    renderer_.DrawTextUtf8("D E E P   M I N I M A L", D2D1::RectF(34.0f, 44.0f, w - 12.0f, 60.0f), FontStyle::Caption, theme::kTextSec);
    renderer_.DrawLine(D2D1::Point2F(16.0f, 74.0f), D2D1::Point2F(w - 16.0f, 74.0f), theme::kHairline, 1.0f);

    struct NavItem { NavPage page; const char* idx; const char* label; };
    const NavItem items[] = {
        {NavPage::Dashboard,   "01", "DASHBOARD"},
        {NavPage::Scanner,     "02", "FILE SCANNER"},
        {NavPage::History,     "03", "SCAN HISTORY"},
        {NavPage::ThreatIntel, "04", "THREAT INTEL"},
        {NavPage::Quarantine,  "05", "QUARANTINE"},
        {NavPage::Settings,    "06", "SETTINGS"},
        {NavPage::About,       "07", "ABOUT NYX404"}
    };

    float targetY = 94.0f + static_cast<float>(static_cast<int>(currentPage_)) * 44.0f;
    navAnimY_ += (targetY - navAnimY_) * 0.25f;
    if (std::abs(targetY - navAnimY_) < 0.5f) navAnimY_ = targetY;

    D2D1_RECT_F activePill{14.0f, navAnimY_, w - 14.0f, navAnimY_ + 36.0f};
    renderer_.FillRoundedRect(activePill, 2.0f, theme::kInk);
    renderer_.DrawCornerBrackets(activePill, 6.0f, theme::kInk, 1.2f);
    renderer_.FillRect(D2D1::RectF(14.0f, navAnimY_ + 7.0f, 17.0f, navAnimY_ + 29.0f), theme::kRedBright);

    for (int i = 0; i < 7; ++i) {
        float y = 94.0f + static_cast<float>(i) * 44.0f;
        D2D1_RECT_F itemRc{14.0f, y, w - 14.0f, y + 36.0f};
        bool active = (currentPage_ == items[i].page);
        if (!active && IsHovered(itemRc)) {
            renderer_.FillRoundedRect(itemRc, 2.0f, theme::Rgba(0x0E0F12, 0.08f));
        }
        renderer_.DrawTextUtf8(items[i].idx, D2D1::RectF(26.0f, y, 52.0f, y + 36.0f),
                               FontStyle::MonoSmall, active ? theme::kRedBright : theme::kTextMuted,
                               DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        renderer_.DrawTextUtf8(items[i].label, D2D1::RectF(54.0f, y, w - 16.0f, y + 36.0f),
                               active ? FontStyle::BodyBold : FontStyle::Caption, active ? theme::kWhite : theme::kAsh,
                               DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        NavPage target = items[i].page;
        AddClickRegion(itemRc, "nav_" + std::to_string(i), [this, target]() { NavigateTo(target); });
    }

    D2D1_RECT_F foot{14.0f, h - 88.0f, w - 14.0f, h - 16.0f};
    renderer_.FillRoundedRect(foot, 3.0f, theme::kCard);
    renderer_.DrawRoundedRect(foot, 3.0f, theme::kBorder, 1.0f);
    bool rtOn = realtimeMonitor_.IsRunning();
    renderer_.FillRect(D2D1::RectF(24.0f, foot.top + 17.0f, 31.0f, foot.top + 24.0f), rtOn ? theme::kClean : theme::kRed);
    renderer_.DrawTextUtf8(rtOn ? "GUARD // ACTIVE" : "GUARD // STANDBY",
                           D2D1::RectF(38.0f, foot.top + 10.0f, foot.right - 10.0f, foot.top + 30.0f),
                           FontStyle::MonoSmall, rtOn ? theme::kClean : theme::kInk);
    renderer_.DrawTextUtf8("ISOLATED PE TRIAGE v1.0",
                           D2D1::RectF(24.0f, foot.top + 38.0f, foot.right - 10.0f, foot.bottom - 10.0f),
                           FontStyle::MonoSmall, theme::kTextMuted);
}

void MainWindow::RenderPageHeader(const std::string& title, const std::string& subtitle) {
    float x = 264.0f;
    float right = renderer_.Width() - 28.0f;
    renderer_.DrawTextUtf8(ToUpperAscii(title), D2D1::RectF(x, 16.0f, right - 180.0f, 44.0f), FontStyle::PageTitle, theme::kInk);
    renderer_.DrawTextUtf8(subtitle, D2D1::RectF(x, 46.0f, right - 180.0f, 66.0f), FontStyle::Caption, theme::kTextSec);

    DrawButton(D2D1::RectF(right - 168.0f, 20.0f, right, 54.0f), "hdr_scan_btn",
               isScanning_ ? "SCANNING..." : "+ SCAN BINARY", true,
               [this]() { PromptAndScanFile(); }, !isScanning_);

    renderer_.DrawLine(D2D1::Point2F(x, 74.0f), D2D1::Point2F(right, 74.0f), theme::kHairline, 1.0f);

    if (!statusBanner_.empty()) {
        D2D1_RECT_F bRc{x, 80.0f, right, 106.0f};
        renderer_.FillRoundedRect(bRc, 2.0f, D2D1_COLOR_F{statusBannerColor_.r, statusBannerColor_.g, statusBannerColor_.b, 0.14f});
        renderer_.DrawRoundedRect(bRc, 2.0f, statusBannerColor_, 1.0f);
        renderer_.DrawTextUtf8(statusBanner_, D2D1::RectF(bRc.left + 10.0f, bRc.top, bRc.right - 10.0f, bRc.bottom),
                               FontStyle::Caption, theme::kInk,
                               DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }
}

void MainWindow::Render() {
    if (!renderer_.BeginDraw()) return;
    hitRegions_.clear();

    renderer_.DrawDeepMinimalBackdrop(pulsePhase_);
    RenderSidebar(0.0f);

    float contentTop = statusBanner_.empty() ? 86.0f : 116.0f;
    D2D1_RECT_F contentArea{264.0f, contentTop, renderer_.Width() - 16.0f, renderer_.Height() - 12.0f};

    switch (currentPage_) {
        case NavPage::Dashboard:
            RenderPageHeader("Security Dashboard", "Real-time posture, recent scans & threat summary");
            RenderDashboardPage(contentArea);
            break;
        case NavPage::Scanner:
            RenderPageHeader("File Scanner", "Isolated static PE analysis, BCrypt hashing, WinTrust & heuristics");
            RenderScannerPage(contentArea);
            break;
        case NavPage::History:
            RenderPageHeader("Scan History", "Audit trail of analyzed executables and DLLs");
            RenderHistoryPage(contentArea);
            break;
        case NavPage::ThreatIntel:
            RenderPageHeader("Threat Intelligence", "Local signature database & VirusTotal SHA256 lookup");
            RenderThreatIntelPage(contentArea);
            break;
        case NavPage::Quarantine:
            RenderPageHeader("Quarantine Management", "Isolated non-executable vault (user-initiated only)");
            RenderQuarantinePage(contentArea);
            break;
        case NavPage::Settings:
            RenderPageHeader("Settings", "Real-time folder monitoring, DPAPI secret storage & limits");
            RenderSettingsPage(contentArea);
            break;
        case NavPage::About:
            RenderPageHeader("About NYX404", "Architecture, safety guarantees & heuristic methodology");
            RenderAboutPage(contentArea);
            break;
    }

    renderer_.EndDraw();
    LayoutChildControls();
    HWND edits[6] = {editHistorySearch_, editSigName_, editSigValue_, editQuickVtHash_, editVtKey_, editAbuseKey_};
    for (int i = 0; i < 6; ++i) {
        if (childCache_[i].visible && edits[i]) {
            RedrawWindow(edits[i], nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
        }
    }
}

LRESULT CALLBACK MainWindow::WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = reinterpret_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->WndProc(hwnd, msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            BeginPaint(hwnd, &ps);
            Render();
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_SIZE:
            renderer_.Resize(LOWORD(lParam), HIWORD(lParam));
            LayoutChildControls();
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_TIMER:
            if (wParam == kAnimTimerId) {
                float targetY = 94.0f + static_cast<float>(static_cast<int>(currentPage_)) * 44.0f;
                float targetScore = hasCurrentScan_ ? static_cast<float>(currentScan_.riskScore) : 0.0f;
                bool navMoving = std::abs(targetY - navAnimY_) >= 0.5f;
                bool gaugeMoving = (currentPage_ == NavPage::Scanner) && std::abs(targetScore - gaugeAnimScore_) >= 0.2f;
                bool ambientHero = (currentPage_ == NavPage::Dashboard || currentPage_ == NavPage::About);

                if (navMoving || gaugeMoving || isScanning_ || ambientHero) {
                    pulsePhase_ += 0.06f;
                    gaugeAnimScore_ += (targetScore - gaugeAnimScore_) * 0.16f;
                    if (std::abs(targetScore - gaugeAnimScore_) < 0.2f) gaugeAnimScore_ = targetScore;
                    Render();
                }
            }
            return 0;

        case WM_MOUSEMOVE: {
            float s = renderer_.DpiScale();
            mousePos_.x = static_cast<float>(GET_X_LPARAM(lParam)) / s;
            mousePos_.y = static_cast<float>(GET_Y_LPARAM(lParam)) / s;
            std::string hovId;
            bool overHand = false;
            for (auto it = hitRegions_.rbegin(); it != hitRegions_.rend(); ++it) {
                if (IsHovered(it->rect)) {
                    hovId = it->id;
                    overHand = it->handCursor;
                    break;
                }
            }
            SetCursor(LoadCursorW(nullptr, overHand ? IDC_HAND : IDC_ARROW));
            if (hovId != lastHoverId_) {
                lastHoverId_ = hovId;
                Render();
            }
            return 0;
        }

        case WM_LBUTTONUP: {
            float s = renderer_.DpiScale();
            mousePos_.x = static_cast<float>(GET_X_LPARAM(lParam)) / s;
            mousePos_.y = static_cast<float>(GET_Y_LPARAM(lParam)) / s;
            auto regions = hitRegions_; // copy in case callback mutates UI state
            for (auto it = regions.rbegin(); it != regions.rend(); ++it) {
                if (IsHovered(it->rect)) {
                    if (it->onClick) it->onClick();
                    break;
                }
            }
            Render();
            return 0;
        }

        case WM_MOUSEWHEEL: {
            int delta = GET_WHEEL_DELTA_WPARAM(wParam);
            int idx = static_cast<int>(currentPage_);
            scrollY_[idx] = std::clamp(scrollY_[idx] - static_cast<float>(delta) * 0.45f, 0.0f, maxScrollY_[idx]);
            LayoutChildControls();
            Render();
            return 0;
        }

        case WM_DROPFILES: {
            HDROP hDrop = reinterpret_cast<HDROP>(wParam);
            wchar_t path[MAX_PATH]{};
            if (DragQueryFileW(hDrop, 0, path, MAX_PATH)) {
                StartScan(path);
            }
            DragFinish(hDrop);
            return 0;
        }

        case WM_CTLCOLOREDIT: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetTextColor(hdc, RGB(14, 15, 18));
            SetBkColor(hdc, RGB(242, 243, 245));
            return reinterpret_cast<LRESULT>(darkEditBrush_);
        }

        case WM_COMMAND:
            if (HIWORD(wParam) == EN_CHANGE && LOWORD(wParam) == kCtrlHistorySearch) {
                historyFilterText_ = ToLowerAscii(TrimAscii(ReadWindowTextUtf8(editHistorySearch_)));
                scrollY_[static_cast<int>(NavPage::History)] = 0.0f;
                Render();
            }
            return 0;

        case WM_APP_SCAN_PROGRESS: {
            std::lock_guard<std::mutex> lock(asyncMutex_);
            scanProgress_ = pendingProgress_;
            Render();
            return 0;
        }

        case WM_APP_SCAN_COMPLETE: {
            std::unique_ptr<ScanResult> done;
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                done = std::move(pendingComplete_);
            }
            isScanning_ = false;
            if (done) {
                currentScan_ = std::move(*done);
                hasCurrentScan_ = true;
                gaugeAnimScore_ = 0.0f;
                if (currentScan_.scanCompleted) {
                    Storage::AppendHistory(currentScan_);
                    history_ = Storage::LoadHistory();
                } else if (!currentScan_.errorMessage.empty()) {
                    statusBanner_ = currentScan_.errorMessage;
                    statusBannerColor_ = theme::kHigh;
                }
            }
            Render();
            return 0;
        }

        case WM_APP_REALTIME_SCAN: {
            std::vector<ScanResult> batch;
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                batch.swap(pendingRealtime_);
            }
            for (const auto& r : batch) {
                Storage::AppendHistory(r);
                if (r.riskLevel == RiskLevel::High || r.riskLevel == RiskLevel::Medium) {
                    std::wstring alertMsg = r.metadata.fileName + L" flagged as " +
                        Utf8ToWide(RiskLevelToString(r.riskLevel)) +
                        L" (Score " + std::to_wstring(r.riskScore) + L"/100). File was NOT modified.";
                    ShowTrayNotification(L"NYX404 Real-Time Security Alert", alertMsg, NIIF_WARNING);
                    statusBanner_ = "Real-Time Alert: " + WideToUtf8(r.metadata.fileName) +
                                    " (" + RiskLevelToString(r.riskLevel) + ")";
                    statusBannerColor_ = theme::RiskColor(r.riskLevel);
                } else if (settings_.notifyOnCleanRealtime) {
                    ShowTrayNotification(L"NYX404 Real-Time Scan", r.metadata.fileName + L" is CLEAN.", NIIF_INFO);
                }
            }
            history_ = Storage::LoadHistory();
            Render();
            return 0;
        }

        case WM_APP_VT_COMPLETE: {
            std::unique_ptr<VirusTotalResult> vt;
            std::unique_ptr<AbuseChResult> abuse;
            bool isQuick = false;
            {
                std::lock_guard<std::mutex> lock(asyncMutex_);
                vt = std::move(pendingVt_);
                abuse = std::move(pendingAbuse_);
                isQuick = pendingVtIsQuick_;
            }
            vtLookupInFlight_ = false;
            if (isQuick) {
                if (vt) quickVtResult_ = *vt;
            } else if (hasCurrentScan_) {
                if (vt) currentScan_.virusTotal = *vt;
                if (abuse) currentScan_.abuseCh = *abuse;
                currentScan_.indicators.erase(
                    std::remove_if(currentScan_.indicators.begin(), currentScan_.indicators.end(),
                                   [](const DetectionIndicator& d) {
                                       return d.id.rfind("VT-", 0) == 0 || d.id.rfind("ABUSECH-", 0) == 0;
                                   }),
                    currentScan_.indicators.end());
                DetectionEngine engine;
                engine.Evaluate(currentScan_, signatures_);
            }
            if (abuse && (abuse->malwareBazaarFound || abuse->threatFoxFound)) {
                statusBanner_ = "abuse.ch MATCH: " + (abuse->signatureFamily.empty() ? "Known malware IOC" : abuse->signatureFamily);
                statusBannerColor_ = theme::kHigh;
            } else if (vt) {
                if (vt->errorOccurred) {
                    statusBanner_ = vt->errorMessage;
                    statusBannerColor_ = theme::kHigh;
                } else if (vt->found) {
                    statusBanner_ = "VirusTotal: " + std::to_string(vt->maliciousCount) + "/" +
                                    std::to_string(vt->totalEngines) + " malicious detections.";
                    statusBannerColor_ = vt->maliciousCount > 0 ? theme::kHigh : theme::kClean;
                } else {
                    statusBanner_ = vt->errorMessage;
                    statusBannerColor_ = theme::kTextSec;
                }
            } else if (abuse) {
                statusBanner_ = abuse->errorMessage;
                statusBannerColor_ = abuse->errorOccurred ? theme::kHigh : theme::kTextSec;
            }
            Render();
            return 0;
        }

        case WM_DESTROY:
            KillTimer(hwnd, kAnimTimerId);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace nyx
