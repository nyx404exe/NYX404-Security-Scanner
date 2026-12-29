#pragma once

#include "core/QuarantineManager.h"
#include "core/RealtimeMonitor.h"
#include "core/ScannerService.h"
#include "core/Types.h"
#include "ui/D2DRenderer.h"

#include <windows.h>
#include <shellapi.h>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace nyx {

enum class NavPage {
    Dashboard = 0,
    Scanner,
    History,
    ThreatIntel,
    Quarantine,
    Settings,
    About
};

enum class ScannerTab {
    Overview = 0,
    Indicators,
    PeSections,
    Imports,
    Signature,
    Strings,
    VirusTotal,
    Report
};

struct HitRegion {
    D2D1_RECT_F rect{};
    std::string id;
    std::function<void()> onClick;
    bool handCursor = true;
};

class MainWindow {
public:
    static constexpr UINT WM_APP_SCAN_PROGRESS  = WM_APP + 1;
    static constexpr UINT WM_APP_SCAN_COMPLETE  = WM_APP + 2;
    static constexpr UINT WM_APP_REALTIME_SCAN  = WM_APP + 3;
    static constexpr UINT WM_APP_VT_COMPLETE    = WM_APP + 4;
    static constexpr UINT WM_APP_TRAY           = WM_APP + 5;

    MainWindow() = default;
    ~MainWindow();

    bool Create(HINSTANCE hInst, int nCmdShow);
    int RunMessageLoop();

private:
    static LRESULT CALLBACK WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

    void InitChildControls();
    void LayoutChildControls();
    void ApplyDarkThemeToWindow();
    void SetupTrayIcon();
    void RemoveTrayIcon();
    void ShowTrayNotification(const std::wstring& title, const std::wstring& body, DWORD iconFlags);

    void Render();
    void RenderSidebar(float contentTop);
    void RenderPageHeader(const std::string& title, const std::string& subtitle);

    // Implemented in Pages.cpp
    void RenderDashboardPage(D2D1_RECT_F area);
    void RenderScannerPage(D2D1_RECT_F area);
    void RenderHistoryPage(D2D1_RECT_F area);
    void RenderThreatIntelPage(D2D1_RECT_F area);
    void RenderQuarantinePage(D2D1_RECT_F area);
    void RenderSettingsPage(D2D1_RECT_F area);
    void RenderAboutPage(D2D1_RECT_F area);

    // UI Helpers
    bool IsHovered(D2D1_RECT_F rc) const;
    void AddClickRegion(D2D1_RECT_F rc, const std::string& id, std::function<void()> cb, bool hand = true);
    void DrawButton(D2D1_RECT_F rc, const std::string& id, const std::string& label, bool primary, std::function<void()> onClick, bool enabled = true);
    void DrawToggle(D2D1_RECT_F rc, const std::string& id, bool on, std::function<void()> onClick);
    void DrawBadge(D2D1_RECT_F rc, const std::string& text, D2D1_COLOR_F color);
    void DrawScrollbar(D2D1_RECT_F area, float contentHeight);

    // Actions
    void NavigateTo(NavPage page);
    void PromptAndScanFile();
    void StartScan(const std::wstring& filePath);
    void TriggerVirusTotalLookupForCurrent();
    void TriggerQuickVtLookup();
    void ExportCurrentReport();
    void QuarantineCurrentFile();
    void ToggleRealtimeProtection();
    void AddWatchedFolder();
    void SaveSettingsFromControls();
    void AddCustomSignatureFromControls();
    void RefreshDataStores();

    HWND hwnd_ = nullptr;
    HINSTANCE hInst_ = nullptr;
    D2DRenderer renderer_;

    // Native dark-themed child edit controls
    HFONT editFont_ = nullptr;
    HBRUSH darkEditBrush_ = nullptr;
    HWND editHistorySearch_ = nullptr;
    HWND editVtKey_ = nullptr;
    HWND editAbuseKey_ = nullptr;
    HWND editSigName_ = nullptr;
    HWND editSigValue_ = nullptr;
    HWND editQuickVtHash_ = nullptr;
    bool vtKeyVisible_ = false;
    bool abuseKeyVisible_ = false;

    // Navigation & layout state
    NavPage currentPage_ = NavPage::Dashboard;
    ScannerTab scannerTab_ = ScannerTab::Overview;
    float navAnimY_ = 0.0f;
    float scrollY_[7]{};
    float maxScrollY_[7]{};
    float gaugeAnimScore_ = 0.0f;
    float pulsePhase_ = 0.0f;
    D2D1_POINT_2F mousePos_{0.0f, 0.0f};
    std::string lastHoverId_;
    std::vector<HitRegion> hitRegions_;

    struct ChildLayoutCache {
        bool visible = false;
        RECT rc{};
    };
    ChildLayoutCache childCache_[6]{};

    // Core Services & State
    AppSettings settings_;
    std::vector<LocalSignature> signatures_;
    std::vector<ScanResult> history_;
    std::vector<QuarantineEntry> quarantine_;

    ScannerService scanner_;
    RealtimeMonitor realtimeMonitor_;
    bool hasCurrentScan_ = false;
    ScanResult currentScan_;
    ScanProgress scanProgress_{0, ""};
    bool isScanning_ = false;
    bool vtLookupInFlight_ = false;
    VirusTotalResult quickVtResult_;
    std::string statusBanner_;
    D2D1_COLOR_F statusBannerColor_{};

    // Filtering
    std::string historyFilterText_;
    RiskLevel historyRiskFilter_ = RiskLevel::Unknown; // Unknown = All

    // Pending async payloads protected by mutex
    std::mutex asyncMutex_;
    ScanProgress pendingProgress_;
    std::unique_ptr<ScanResult> pendingComplete_;
    std::vector<ScanResult> pendingRealtime_;
    std::unique_ptr<VirusTotalResult> pendingVt_;
    std::unique_ptr<AbuseChResult> pendingAbuse_;
    bool pendingVtIsQuick_ = false;

    NOTIFYICONDATAW nid_{};
    bool trayCreated_ = false;
};

} // namespace nyx
