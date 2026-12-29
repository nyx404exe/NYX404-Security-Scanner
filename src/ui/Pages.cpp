#include "ui/MainWindow.h"
#include "core/DetectionEngine.h"
#include "core/QuarantineManager.h"
#include "core/Storage.h"
#include "core/Utils.h"
#include "ui/Theme.h"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace nyx {

namespace {
void DrawCardBox(D2DRenderer& r, D2D1_RECT_F rc, bool highlight = false) {
    r.FillRoundedRect(rc, 4.0f, theme::kCard);
    r.DrawRoundedRect(rc, 4.0f, highlight ? theme::kRed : theme::kBorder, 1.0f);
    if (highlight) {
        r.DrawCornerBrackets(rc, 10.0f, theme::kRedBright, 1.5f);
    }
}

void DrawKvRow(D2DRenderer& r, float x, float y, float labelW, float totalW,
               const std::string& key, const std::string& val, bool mono = false, D2D1_COLOR_F valColor = theme::kInk) {
    r.DrawTextUtf8(key, D2D1::RectF(x, y, x + labelW, y + 20.0f), FontStyle::Caption, theme::kTextSec);
    r.DrawTextUtf8(val.empty() ? "—" : val,
                   D2D1::RectF(x + labelW + 8.0f, y, x + totalW, y + 20.0f),
                   mono ? FontStyle::MonoSmall : FontStyle::Body, valColor);
}
} // namespace

void MainWindow::RenderDashboardPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::Dashboard)];

    // Poster-Grade "DEEP MINIMAL // NYX404" Hero Banner
    D2D1_RECT_F heroRc{x, y, x + w, y + 210.0f};
    renderer_.FillRoundedRect(heroRc, 4.0f, theme::kCardAlt);
    renderer_.DrawHeroArtwork(heroRc, pulsePhase_);
    renderer_.DrawRoundedRect(heroRc, 4.0f, IsHovered(heroRc) ? theme::kInk : theme::kBorder, 1.0f);
    renderer_.DrawCornerBrackets(heroRc, 14.0f, theme::kInk, 1.5f);
    renderer_.DrawRegistrationMarks(x + 22.0f, y + 18.0f, y + 192.0f);

    renderer_.DrawTextUtf8("N Y X 4 0 4   //   P E   I N T E L L I G E N C E",
                           D2D1::RectF(x + 54.0f, y + 22.0f, x + w * 0.65f, y + 40.0f),
                           FontStyle::MonoSmall, theme::kRed);
    renderer_.DrawTextUtf8("DEEP MINIMAL",
                           D2D1::RectF(x + 52.0f, y + 42.0f, x + w * 0.65f, y + 92.0f),
                           FontStyle::HeroDisplay, theme::kInk);
    renderer_.DrawTextUtf8("S E C U R I T Y   S C A N N E R",
                           D2D1::RectF(x + 54.0f, y + 92.0f, x + w * 0.65f, y + 114.0f),
                           FontStyle::SectionHeader, theme::kAsh);
    renderer_.DrawTextUtf8("Drop any EXE or DLL here for isolated static analysis — BCrypt SHA256, WinTrust verification, PE anomaly inspection & heuristics.",
                           D2D1::RectF(x + 54.0f, y + 118.0f, x + w * 0.54f, y + 156.0f),
                           FontStyle::Caption, theme::kTextSec,
                           DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, true);

    DrawButton(D2D1::RectF(x + 54.0f, y + 162.0f, x + 236.0f, y + 194.0f), "dash_browse",
               "ANALYZE EXECUTABLE", true, [this]() { PromptAndScanFile(); }, !isScanning_);
    DrawButton(D2D1::RectF(x + 246.0f, y + 162.0f, x + 392.0f, y + 194.0f), "dash_go_ti",
               "THREAT SIGNATURES", false, [this]() { NavigateTo(NavPage::ThreatIntel); });
    y += 226.0f;

    // Minimal Telemetry KPI Strip
    int highCount = 0;
    for (const auto& h : history_) {
        if (h.riskLevel == RiskLevel::High) ++highCount;
    }

    float gap = 12.0f;
    float cardW = (w - gap * 3.0f) / 4.0f;
    struct Kpi { std::string idx; std::string title; std::string value; std::string sub; D2D1_COLOR_F accent; };
    Kpi kpis[4] = {
        {"01", "TOTAL SCANS", std::to_string(history_.size()), "Isolated static runs", theme::kInk},
        {"02", "HIGH RISK FLAGS", std::to_string(highCount), "Signatures / strong heuristics", highCount > 0 ? theme::kHigh : theme::kClean},
        {"03", "QUARANTINE VAULT", std::to_string(quarantine_.size()), "User-isolated artifacts", theme::kMedium},
        {"04", "LOCAL IOC RULES", std::to_string(signatures_.size()), "Built-in + custom database", theme::kRed}
    };
    for (int i = 0; i < 4; ++i) {
        float cx = x + static_cast<float>(i) * (cardW + gap);
        D2D1_RECT_F rc{cx, y, cx + cardW, y + 94.0f};
        DrawCardBox(renderer_, rc);
        renderer_.DrawTextUtf8(kpis[i].idx + " // " + kpis[i].title,
                               D2D1::RectF(cx + 14.0f, y + 12.0f, rc.right - 12.0f, y + 28.0f),
                               FontStyle::MonoSmall, theme::kTextSec);
        renderer_.DrawTextUtf8(kpis[i].value, D2D1::RectF(cx + 14.0f, y + 30.0f, rc.right - 12.0f, y + 64.0f),
                               FontStyle::BigScore, kpis[i].accent);
        renderer_.DrawTextUtf8(kpis[i].sub, D2D1::RectF(cx + 14.0f, y + 66.0f, rc.right - 12.0f, y + 84.0f),
                               FontStyle::Caption, theme::kTextMuted);
    }
    y += 110.0f;

    // Real-Time Folder Guard Strip
    D2D1_RECT_F rtRc{x, y, x + w, y + 84.0f};
    DrawCardBox(renderer_, rtRc, realtimeMonitor_.IsRunning());
    renderer_.DrawTextUtf8("REAL-TIME FOLDER GUARD", D2D1::RectF(x + 18.0f, y + 14.0f, rtRc.right - 240.0f, y + 34.0f),
                           FontStyle::SectionHeader, theme::kInk);
    renderer_.DrawTextUtf8(realtimeMonitor_.IsRunning()
                               ? ("ACTIVE — Watching " + std::to_string(settings_.watchedFolders.size()) + " folder(s) for newly created executables (alerts only, never alters files).")
                               : "STANDBY — Enable to inspect newly created EXE/DLL files before opening.",
                           D2D1::RectF(x + 18.0f, y + 40.0f, rtRc.right - 240.0f, y + 72.0f),
                           FontStyle::Caption, theme::kTextSec,
                           DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, true);
    DrawToggle(D2D1::RectF(rtRc.right - 208.0f, y + 28.0f, rtRc.right - 156.0f, y + 54.0f),
               "dash_rt_toggle", realtimeMonitor_.IsRunning(), [this]() { ToggleRealtimeProtection(); });
    DrawButton(D2D1::RectF(rtRc.right - 142.0f, y + 25.0f, rtRc.right - 18.0f, y + 57.0f),
               "dash_cfg_rt", "CONFIGURE", false, [this]() { NavigateTo(NavPage::Settings); });
    y += 100.0f;

    // Recent Scans Card
    float recH = 310.0f;
    D2D1_RECT_F recRc{x, y, x + w, y + recH};
    DrawCardBox(renderer_, recRc);
    renderer_.DrawTextUtf8("Recent Security Scans", D2D1::RectF(x + 18.0f, y + 14.0f, x + 320.0f, y + 38.0f),
                           FontStyle::SectionHeader, theme::kInk);
    DrawButton(D2D1::RectF(recRc.right - 140.0f, y + 12.0f, recRc.right - 16.0f, y + 40.0f),
               "dash_view_hist", "View All History", false, [this]() { NavigateTo(NavPage::History); });

    float ry = y + 52.0f;
    if (history_.empty()) {
        renderer_.DrawTextUtf8("No scans recorded yet. Select or drop an EXE/DLL file to begin.",
                               D2D1::RectF(x + 18.0f, ry + 20.0f, recRc.right - 18.0f, ry + 50.0f),
                               FontStyle::Body, theme::kTextMuted);
    } else {
        size_t count = std::min<size_t>(history_.size(), 5);
        for (size_t i = 0; i < count; ++i) {
            const auto& item = history_[i];
            D2D1_RECT_F row{x + 14.0f, ry, recRc.right - 14.0f, ry + 44.0f};
            if (IsHovered(row)) renderer_.FillRoundedRect(row, 3.0f, theme::kCardHover);
            DrawBadge(D2D1::RectF(row.left + 8.0f, ry + 10.0f, row.left + 88.0f, ry + 34.0f),
                      RiskLevelToString(item.riskLevel), theme::RiskColor(item.riskLevel));
            renderer_.DrawTextStr(item.metadata.fileName,
                                  D2D1::RectF(row.left + 102.0f, ry + 4.0f, row.right - 274.0f, ry + 24.0f),
                                  FontStyle::BodyBold, theme::kInk);
            renderer_.DrawTextUtf8(item.sha256,
                                  D2D1::RectF(row.left + 102.0f, ry + 24.0f, row.right - 274.0f, ry + 42.0f),
                                  FontStyle::MonoSmall, theme::kTextMuted);
            renderer_.DrawTextUtf8("Score: " + std::to_string(item.riskScore) + "/100  |  " + item.scannedAtUtc,
                                  D2D1::RectF(row.right - 268.0f, ry + 10.0f, row.right - 10.0f, ry + 34.0f),
                                  FontStyle::Caption, theme::kTextSec, DWRITE_TEXT_ALIGNMENT_TRAILING);
            AddClickRegion(row, "dash_rec_" + std::to_string(i), [this, i]() {
                currentScan_ = history_[i];
                hasCurrentScan_ = true;
                gaugeAnimScore_ = 0.0f;
                NavigateTo(NavPage::Scanner);
            });
            ry += 48.0f;
        }
    }
    y += recH + 18.0f;

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::Dashboard)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderScannerPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::Scanner)];

    // Progress card when scanning
    if (isScanning_) {
        D2D1_RECT_F progRc{x, y, x + w, y + 102.0f};
        DrawCardBox(renderer_, progRc, true);
        renderer_.DrawTextUtf8("Static Security Analysis in Progress (" + std::to_string(scanProgress_.percent) + "%)",
                               D2D1::RectF(x + 18.0f, y + 14.0f, progRc.right - 140.0f, y + 36.0f),
                               FontStyle::SectionHeader, theme::kInk);
        renderer_.DrawTextUtf8(scanProgress_.stage,
                               D2D1::RectF(x + 18.0f, y + 40.0f, progRc.right - 140.0f, y + 60.0f),
                               FontStyle::Caption, theme::kTextSec);
        DrawButton(D2D1::RectF(progRc.right - 122.0f, y + 16.0f, progRc.right - 16.0f, y + 48.0f),
                   "scan_cancel", "Cancel", false, [this]() { scanner_.Cancel(); });

        D2D1_RECT_F track{x + 18.0f, y + 70.0f, progRc.right - 18.0f, y + 82.0f};
        renderer_.FillRoundedRect(track, 6.0f, theme::kCardAlt);
        float fillW = std::max(14.0f, (track.right - track.left) * (static_cast<float>(scanProgress_.percent) / 100.0f));
        renderer_.FillRoundedRect(D2D1::RectF(track.left, track.top, track.left + fillW, track.bottom), 6.0f, theme::kRed);
        y += 118.0f;
    }

    if (!hasCurrentScan_) {
        D2D1_RECT_F emptyRc{x, y, x + w, y + 210.0f};
        DrawCardBox(renderer_, emptyRc);
        renderer_.DrawCornerBrackets(emptyRc, 12.0f, theme::kInk, 1.4f);
        renderer_.DrawTextUtf8("N Y X 4 0 4   //   I S O L A T E D   S C A N N E R",
                               D2D1::RectF(x + 24.0f, y + 36.0f, x + w - 24.0f, y + 56.0f),
                               FontStyle::MonoSmall, theme::kRed, DWRITE_TEXT_ALIGNMENT_CENTER);
        renderer_.DrawTextUtf8("Select or Drag & Drop an EXE or DLL File",
                               D2D1::RectF(x + 24.0f, y + 66.0f, x + w - 24.0f, y + 96.0f),
                               FontStyle::SectionHeader, theme::kInk, DWRITE_TEXT_ALIGNMENT_CENTER);
        renderer_.DrawTextUtf8("NYX404 performs isolated read-only PE parsing, BCrypt hashing, WinTrust verification, entropy profiling, and heuristic indicator scoring.",
                               D2D1::RectF(x + 60.0f, y + 104.0f, x + w - 60.0f, y + 136.0f),
                               FontStyle::Caption, theme::kTextSec, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, true);
        DrawButton(D2D1::RectF(x + w * 0.5f - 100.0f, y + 150.0f, x + w * 0.5f + 100.0f, y + 184.0f),
                   "scan_empty_pick", "Browse EXE / DLL", true, [this]() { PromptAndScanFile(); }, !isScanning_);
        y += 228.0f;
        float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::Scanner)]);
        renderer_.PopClip();
        DrawScrollbar(area, totalH);
        return;
    }

    const ScanResult& r = currentScan_;

    // Top Summary Banner Card
    D2D1_RECT_F topRc{x, y, x + w, y + 154.0f};
    DrawCardBox(renderer_, topRc, r.riskLevel == RiskLevel::High);
    D2D1_COLOR_F rCol = theme::RiskColor(r.riskLevel);
    renderer_.DrawRiskGauge(D2D1::Point2F(x + 82.0f, y + 77.0f), 54.0f, gaugeAnimScore_, rCol, RiskLevelToString(r.riskLevel));

    float tx = x + 160.0f;
    renderer_.DrawTextStr(r.metadata.fileName, D2D1::RectF(tx, y + 14.0f, topRc.right - 290.0f, y + 40.0f),
                          FontStyle::PageTitle, theme::kInk);
    renderer_.DrawTextStr(r.metadata.filePath, D2D1::RectF(tx, y + 42.0f, topRc.right - 290.0f, y + 60.0f),
                          FontStyle::Caption, theme::kTextMuted);
    renderer_.DrawTextUtf8("SHA256: " + r.sha256, D2D1::RectF(tx, y + 64.0f, topRc.right - 20.0f, y + 82.0f),
                           FontStyle::MonoSmall, theme::kTextSec);
    renderer_.DrawTextUtf8(r.summaryVerdict, D2D1::RectF(tx, y + 86.0f, topRc.right - 20.0f, y + 124.0f),
                           FontStyle::Body, rCol, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, true);
    renderer_.DrawTextUtf8("Heuristic indicators highlight capabilities/anomalies and do not prove a file is malicious.",
                           D2D1::RectF(tx, y + 126.0f, topRc.right - 20.0f, y + 144.0f),
                           FontStyle::Caption, theme::kTextMuted);

    // Action buttons top right
    DrawButton(D2D1::RectF(topRc.right - 278.0f, y + 14.0f, topRc.right - 148.0f, y + 44.0f),
               "scan_vt_btn", vtLookupInFlight_ ? "Checking VT..." : "VT Hash Check", false,
               [this]() { TriggerVirusTotalLookupForCurrent(); }, !vtLookupInFlight_);
    DrawButton(D2D1::RectF(topRc.right - 140.0f, y + 14.0f, topRc.right - 16.0f, y + 44.0f),
               "scan_export_btn", "Export Report", false, [this]() { ExportCurrentReport(); });
    DrawButton(D2D1::RectF(topRc.right - 278.0f, y + 50.0f, topRc.right - 148.0f, y + 80.0f),
               "scan_rescan_btn", "Re-Scan", false, [this]() { StartScan(currentScan_.metadata.filePath); }, !isScanning_);
    DrawButton(D2D1::RectF(topRc.right - 140.0f, y + 50.0f, topRc.right - 16.0f, y + 80.0f),
               "scan_quar_btn", "Quarantine", true, [this]() { QuarantineCurrentFile(); });
    y += 170.0f;

    // Sub-tabs bar
    struct TabDef { ScannerTab tab; std::string label; };
    std::vector<TabDef> tabs = {
        {ScannerTab::Overview,   "Overview"},
        {ScannerTab::Indicators, "Indicators (" + std::to_string(r.indicators.size()) + ")"},
        {ScannerTab::PeSections, "PE & Sections"},
        {ScannerTab::Imports,    "Imports (" + std::to_string(r.pe.imports.size()) + ")"},
        {ScannerTab::Signature,  "Signature"},
        {ScannerTab::Strings,    "Strings"},
        {ScannerTab::VirusTotal, "VirusTotal"},
        {ScannerTab::Report,     "Full Report"}
    };
    float tabX = x;
    float tabW = std::min(126.0f, (w - 28.0f) / static_cast<float>(tabs.size()));
    for (size_t i = 0; i < tabs.size(); ++i) {
        D2D1_RECT_F tr{tabX, y, tabX + tabW, y + 32.0f};
        bool act = (scannerTab_ == tabs[i].tab);
        renderer_.FillRoundedRect(tr, 2.0f, act ? theme::kInk : (IsHovered(tr) ? theme::kCardHover : theme::kCard));
        renderer_.DrawRoundedRect(tr, 2.0f, act ? theme::kInk : theme::kBorder, 1.0f);
        if (act) {
            renderer_.FillRect(D2D1::RectF(tr.left, tr.bottom - 2.0f, tr.right, tr.bottom), theme::kRedBright);
        }
        renderer_.DrawTextUtf8(tabs[i].label, tr, FontStyle::Caption, act ? theme::kWhite : theme::kAsh,
                               DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        ScannerTab target = tabs[i].tab;
        AddClickRegion(tr, "scantab_" + std::to_string(i), [this, target]() {
            scannerTab_ = target;
            scrollY_[static_cast<int>(NavPage::Scanner)] = 0.0f;
        });
        tabX += tabW + 4.0f;
    }
    y += 46.0f;

    // Tab Body
    if (scannerTab_ == ScannerTab::Overview) {
        float halfW = (w - 14.0f) * 0.5f;
        D2D1_RECT_F metaRc{x, y, x + halfW, y + 250.0f};
        DrawCardBox(renderer_, metaRc);
        renderer_.DrawTextUtf8("File Metadata & Hashes", D2D1::RectF(x + 16.0f, y + 12.0f, metaRc.right - 12.0f, y + 34.0f),
                               FontStyle::SectionHeader, theme::kInk);
        float ky = y + 42.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "File Size", FormatFileSize(r.metadata.fileSize)); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "MD5", r.md5, true); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Company", r.metadata.companyName); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Product", r.metadata.productName); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Version", r.metadata.fileVersion); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Created (UTC)", r.metadata.createdUtc); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Modified (UTC)", r.metadata.modifiedUtc); ky += 22.0f;
        DrawKvRow(renderer_, x + 16.0f, ky, 110.0f, halfW - 32.0f, "Scan Time", std::to_string(static_cast<int>(r.scanDurationMs)) + " ms");

        D2D1_RECT_F sigRc{x + halfW + 14.0f, y, x + w, y + 250.0f};
        DrawCardBox(renderer_, sigRc);
        renderer_.DrawTextUtf8("Trust, PE & Entropy Summary", D2D1::RectF(sigRc.left + 16.0f, y + 12.0f, sigRc.right - 12.0f, y + 34.0f),
                               FontStyle::SectionHeader, theme::kInk);
        ky = y + 42.0f;
        DrawKvRow(renderer_, sigRc.left + 16.0f, ky, 115.0f, halfW - 32.0f, "Signature", r.signature.statusText, false,
                  r.signature.isTrusted ? theme::kClean : (r.signature.isSigned ? theme::kMedium : theme::kTextSec)); ky += 22.0f;
        DrawKvRow(renderer_, sigRc.left + 16.0f, ky, 115.0f, halfW - 32.0f, "Signer", r.signature.signer.subject); ky += 22.0f;
        DrawKvRow(renderer_, sigRc.left + 16.0f, ky, 115.0f, halfW - 32.0f, "Architecture",
                  r.pe.isValidPe ? (r.pe.machineName + (r.pe.isDll ? " DLL" : " EXE")) : "Non-PE"); ky += 22.0f;
        DrawKvRow(renderer_, sigRc.left + 16.0f, ky, 115.0f, halfW - 32.0f, "Overall Entropy",
                  std::to_string(r.entropy.overallEntropy).substr(0, 4) + " / 8.00"); ky += 22.0f;
        DrawKvRow(renderer_, sigRc.left + 16.0f, ky, 115.0f, halfW - 32.0f, "Max Sec Entropy",
                  std::to_string(r.entropy.maxSectionEntropy).substr(0, 4) + " / 8.00"); ky += 28.0f;
        renderer_.DrawEntropyBars(D2D1::RectF(sigRc.left + 16.0f, ky, sigRc.right - 16.0f, sigRc.bottom - 14.0f),
                                  r.entropy.blockProfile);
        y += 266.0f;
    } else if (scannerTab_ == ScannerTab::Indicators) {
        if (r.indicators.empty()) {
            D2D1_RECT_F rc{x, y, x + w, y + 80.0f};
            DrawCardBox(renderer_, rc);
            renderer_.DrawTextUtf8("No suspicious indicators or threat signatures triggered for this file.",
                                   D2D1::RectF(x + 18.0f, y + 26.0f, rc.right - 18.0f, y + 54.0f),
                                   FontStyle::Body, theme::kClean);
            y += 96.0f;
        } else {
            for (const auto& ind : r.indicators) {
                D2D1_RECT_F rc{x, y, x + w, y + 88.0f};
                DrawCardBox(renderer_, rc);
                D2D1_COLOR_F scol = theme::SeverityColor(ind.severity);
                DrawBadge(D2D1::RectF(x + 14.0f, y + 12.0f, x + 98.0f, y + 34.0f), SeverityToString(ind.severity), scol);
                DrawBadge(D2D1::RectF(x + 106.0f, y + 12.0f, x + 268.0f, y + 34.0f), CategoryToString(ind.category), theme::kTextSec);
                renderer_.DrawTextUtf8(ind.title, D2D1::RectF(x + 280.0f, y + 12.0f, rc.right - 90.0f, y + 34.0f),
                                       FontStyle::BodyBold, theme::kInk);
                renderer_.DrawTextUtf8("+" + std::to_string(ind.scoreWeight) + " pts",
                                       D2D1::RectF(rc.right - 84.0f, y + 12.0f, rc.right - 14.0f, y + 34.0f),
                                       FontStyle::Caption, scol, DWRITE_TEXT_ALIGNMENT_TRAILING);
                renderer_.DrawTextUtf8(ind.description, D2D1::RectF(x + 14.0f, y + 40.0f, rc.right - 14.0f, y + 60.0f),
                                       FontStyle::Caption, theme::kTextSec);
                renderer_.DrawTextUtf8("Evidence: " + ind.evidence, D2D1::RectF(x + 14.0f, y + 62.0f, rc.right - 14.0f, y + 80.0f),
                                       FontStyle::MonoSmall, theme::kRed);
                y += 98.0f;
            }
        }
    } else if (scannerTab_ == ScannerTab::PeSections) {
        D2D1_RECT_F hdrRc{x, y, x + w, y + 166.0f};
        DrawCardBox(renderer_, hdrRc);
        renderer_.DrawTextUtf8("PE Header & Security Mitigations", D2D1::RectF(x + 16.0f, y + 12.0f, hdrRc.right - 16.0f, y + 34.0f),
                               FontStyle::SectionHeader, theme::kInk);
        if (!r.pe.isValidPe) {
            renderer_.DrawTextUtf8("File is not a valid PE executable.", D2D1::RectF(x + 16.0f, y + 44.0f, hdrRc.right - 16.0f, y + 70.0f),
                                   FontStyle::Body, theme::kMedium);
        } else {
            float colW = (w - 48.0f) * 0.5f;
            float ky = y + 42.0f;
            DrawKvRow(renderer_, x + 16.0f, ky, 115.0f, colW, "Machine", r.pe.machineName);
            DrawKvRow(renderer_, x + 32.0f + colW, ky, 115.0f, colW, "Subsystem", r.pe.subsystemName); ky += 22.0f;
            DrawKvRow(renderer_, x + 16.0f, ky, 115.0f, colW, "Compiled", r.pe.compiledUtc);
            DrawKvRow(renderer_, x + 32.0f + colW, ky, 115.0f, colW, "Entry Section", r.pe.entryPointSection); ky += 22.0f;
            DrawKvRow(renderer_, x + 16.0f, ky, 115.0f, colW, "Mitigations",
                      std::string("ASLR:") + (r.pe.hasAslr ? "Y " : "N ") +
                      "DEP:" + (r.pe.hasDep ? "Y " : "N ") +
                      "CFG:" + (r.pe.hasCfg ? "Y" : "N"));
            DrawKvRow(renderer_, x + 32.0f + colW, ky, 115.0f, colW, "TLS Callbacks", std::to_string(r.pe.tlsCallbackCount)); ky += 22.0f;
            DrawKvRow(renderer_, x + 16.0f, ky, 115.0f, colW, "Overlay", FormatFileSize(r.pe.overlaySize));
            DrawKvRow(renderer_, x + 32.0f + colW, ky, 115.0f, colW, "Checksum",
                      r.pe.checkSumValid ? "Valid / Zero" : "Mismatch", false, r.pe.checkSumValid ? theme::kClean : theme::kMedium); ky += 22.0f;
            DrawKvRow(renderer_, x + 16.0f, ky, 115.0f, w - 32.0f, "Debug PDB", r.pe.pdbPath, true);
        }
        y += 180.0f;

        float secH = 54.0f + static_cast<float>(r.pe.sections.size()) * 28.0f;
        D2D1_RECT_F secRc{x, y, x + w, y + secH};
        DrawCardBox(renderer_, secRc);
        renderer_.DrawTextUtf8("PE Sections (" + std::to_string(r.pe.sections.size()) + ")",
                               D2D1::RectF(x + 16.0f, y + 12.0f, secRc.right - 16.0f, y + 34.0f),
                               FontStyle::SectionHeader, theme::kInk);
        float sy = y + 42.0f;
        for (const auto& s : r.pe.sections) {
            std::ostringstream oss;
            oss << s.name << "  |  VA: 0x" << std::hex << s.virtualAddress
                << "  VSize: 0x" << s.virtualSize
                << "  Raw: 0x" << s.rawDataSize << std::dec
                << "  |  Entropy: " << std::to_string(s.entropy).substr(0, 4)
                << "  |  " << (s.isReadable ? "R" : "-") << (s.isWritable ? "W" : "-") << (s.isExecutable ? "X" : "-");
            if (s.isSuspicious) oss << "  [" << s.suspicionReason << "]";
            renderer_.DrawTextUtf8(oss.str(), D2D1::RectF(x + 16.0f, sy, secRc.right - 16.0f, sy + 24.0f),
                                   FontStyle::MonoSmall, s.isSuspicious ? theme::kRed : theme::kTextSec);
            sy += 28.0f;
        }
        y += secH + 18.0f;
    } else if (scannerTab_ == ScannerTab::Imports) {
        if (r.pe.imports.empty()) {
            D2D1_RECT_F rc{x, y, x + w, y + 72.0f};
            DrawCardBox(renderer_, rc);
            renderer_.DrawTextUtf8("No static import descriptors found (may be packed, .NET, or resource-only).",
                                   D2D1::RectF(x + 18.0f, y + 24.0f, rc.right - 18.0f, y + 48.0f),
                                   FontStyle::Body, theme::kTextSec);
            y += 88.0f;
        } else {
            for (const auto& imp : r.pe.imports) {
                float cardH = imp.flaggedApis.empty() ? 58.0f : 84.0f;
                D2D1_RECT_F rc{x, y, x + w, y + cardH};
                DrawCardBox(renderer_, rc, !imp.flaggedApis.empty());
                renderer_.DrawTextUtf8(imp.dllName + (imp.isDelayLoaded ? " [Delay-Loaded]" : ""),
                                       D2D1::RectF(x + 16.0f, y + 10.0f, rc.right - 160.0f, y + 30.0f),
                                       FontStyle::BodyBold, theme::kInk);
                renderer_.DrawTextUtf8(std::to_string(imp.functions.size()) + " imported APIs",
                                       D2D1::RectF(rc.right - 150.0f, y + 10.0f, rc.right - 16.0f, y + 30.0f),
                                       FontStyle::Caption, theme::kTextSec, DWRITE_TEXT_ALIGNMENT_TRAILING);
                std::string preview;
                for (size_t i = 0; i < std::min<size_t>(imp.functions.size(), 8); ++i) {
                    if (i > 0) preview += ", ";
                    preview += imp.functions[i];
                }
                if (imp.functions.size() > 8) preview += ", ...";
                renderer_.DrawTextUtf8(preview, D2D1::RectF(x + 16.0f, y + 33.0f, rc.right - 16.0f, y + 52.0f),
                                       FontStyle::MonoSmall, theme::kTextMuted);
                if (!imp.flaggedApis.empty()) {
                    std::string fl;
                    for (size_t i = 0; i < imp.flaggedApis.size(); ++i) {
                        if (i > 0) fl += ", ";
                        fl += imp.flaggedApis[i];
                    }
                    renderer_.DrawTextUtf8("Flagged APIs: " + fl,
                                           D2D1::RectF(x + 16.0f, y + 56.0f, rc.right - 16.0f, y + 76.0f),
                                           FontStyle::MonoSmall, theme::kRed);
                }
                y += cardH + 10.0f;
            }
        }
    } else if (scannerTab_ == ScannerTab::Signature) {
        D2D1_RECT_F rc{x, y, x + w, y + 240.0f};
        DrawCardBox(renderer_, rc);
        renderer_.DrawTextUtf8("Authenticode Digital Signature & Certificate",
                               D2D1::RectF(x + 18.0f, y + 14.0f, rc.right - 18.0f, y + 36.0f),
                               FontStyle::SectionHeader, theme::kInk);
        float ky = y + 48.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "WinTrust Status", r.signature.statusText, false,
                  r.signature.isTrusted ? theme::kClean : (r.signature.isSigned ? theme::kHigh : theme::kMedium)); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "Signed", r.signature.isSigned ? (r.signature.isCatalogSigned ? "Yes (Windows Catalog)" : "Yes (Embedded)") : "No"); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "Signer Subject", r.signature.signer.subject); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "Certificate Issuer", r.signature.signer.issuer); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "Serial Number", r.signature.signer.serialNumber, true); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "SHA1 Thumbprint", r.signature.signer.thumbprint, true); ky += 24.0f;
        DrawKvRow(renderer_, x + 18.0f, ky, 130.0f, w - 36.0f, "Validity Window",
                  r.signature.signer.notBefore.empty() ? "—" : (r.signature.signer.notBefore + "  ->  " + r.signature.signer.notAfter));
        y += 256.0f;
    } else if (scannerTab_ == ScannerTab::Strings) {
        auto drawBucket = [&](const std::string& title, const std::vector<std::string>& items, D2D1_COLOR_F col) {
            float bh = 46.0f + static_cast<float>(std::min<size_t>(items.size(), 15)) * 20.0f + (items.empty() ? 22.0f : 6.0f);
            D2D1_RECT_F rc{x, y, x + w, y + bh};
            DrawCardBox(renderer_, rc);
            renderer_.DrawTextUtf8(title + " (" + std::to_string(items.size()) + ")",
                                   D2D1::RectF(x + 16.0f, y + 10.0f, rc.right - 16.0f, y + 32.0f),
                                   FontStyle::SectionHeader, col);
            float sy = y + 38.0f;
            if (items.empty()) {
                renderer_.DrawTextUtf8("None found.", D2D1::RectF(x + 16.0f, sy, rc.right - 16.0f, sy + 20.0f),
                                       FontStyle::Caption, theme::kTextMuted);
            } else {
                for (size_t i = 0; i < std::min<size_t>(items.size(), 15); ++i) {
                    renderer_.DrawTextUtf8(items[i], D2D1::RectF(x + 16.0f, sy, rc.right - 16.0f, sy + 18.0f),
                                           FontStyle::MonoSmall, theme::kTextSec);
                    sy += 20.0f;
                }
            }
            y += bh + 12.0f;
        };
        drawBucket("URLs & Endpoints", r.strings.urls, theme::kLow);
        drawBucket("Suspicious Commands & Shell Execution", r.strings.suspiciousCommands, theme::kHigh);
        drawBucket("Registry Persistence & Policy Paths", r.strings.registryKeys, theme::kMedium);
        drawBucket("Ransomware / Crypto Keywords", r.strings.cryptoOrRansomTerms, theme::kRed);
        drawBucket("Spyware / Keylogger / Credential Keywords", r.strings.keyloggerOrSpyTerms, theme::kRed);
        drawBucket("IPv4 Addresses", r.strings.ipAddresses, theme::kInk);
        drawBucket("Extracted String Samples (Total: " + std::to_string(r.strings.totalStringsExtracted) + ")",
                   r.strings.sampleStrings, theme::kTextSec);
    } else if (scannerTab_ == ScannerTab::VirusTotal) {
        D2D1_RECT_F rc{x, y, x + w, y + 160.0f};
        DrawCardBox(renderer_, rc);
        renderer_.DrawTextUtf8("VirusTotal Reputation (SHA256 Hash Lookup Only — Never Uploads File)",
                               D2D1::RectF(x + 18.0f, y + 14.0f, rc.right - 170.0f, y + 36.0f),
                               FontStyle::SectionHeader, theme::kInk);
        DrawButton(D2D1::RectF(rc.right - 162.0f, y + 12.0f, rc.right - 16.0f, y + 42.0f),
                   "vt_tab_lookup", vtLookupInFlight_ ? "Querying..." : "Query SHA256", true,
                   [this]() { TriggerVirusTotalLookupForCurrent(); }, !vtLookupInFlight_);

        if (!r.virusTotal.queried) {
            renderer_.DrawTextUtf8("Click 'Query SHA256' to check this file's hash against VirusTotal (requires API key in Settings).",
                                   D2D1::RectF(x + 18.0f, y + 54.0f, rc.right - 18.0f, y + 90.0f),
                                   FontStyle::Body, theme::kTextSec);
        } else if (r.virusTotal.errorOccurred || !r.virusTotal.found) {
            renderer_.DrawTextUtf8(r.virusTotal.errorMessage,
                                   D2D1::RectF(x + 18.0f, y + 54.0f, rc.right - 18.0f, y + 90.0f),
                                   FontStyle::Body, r.virusTotal.errorOccurred ? theme::kHigh : theme::kTextSec);
        } else {
            float ky = y + 50.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "Detection Ratio",
                      std::to_string(r.virusTotal.maliciousCount) + " malicious / " +
                      std::to_string(r.virusTotal.suspiciousCount) + " suspicious / " +
                      std::to_string(r.virusTotal.totalEngines) + " total",
                      false, r.virusTotal.maliciousCount > 0 ? theme::kHigh : theme::kClean); ky += 24.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "Community Score",
                      std::to_string(r.virusTotal.communityReputation) +
                      " (Harmless votes: " + std::to_string(r.virusTotal.votesHarmless) +
                      ", Malicious votes: " + std::to_string(r.virusTotal.votesMalicious) + ")"); ky += 24.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "Last Analysis Date", r.virusTotal.scanDateUtc);
        }
        y += 174.0f;

        // abuse.ch (MalwareBazaar & ThreatFox) card
        D2D1_RECT_F acRc{x, y, x + w, y + 150.0f};
        DrawCardBox(renderer_, acRc, r.abuseCh.malwareBazaarFound || r.abuseCh.threatFoxFound);
        renderer_.DrawTextUtf8("abuse.ch Threat Intelligence (MalwareBazaar & ThreatFox)",
                               D2D1::RectF(x + 18.0f, y + 14.0f, acRc.right - 18.0f, y + 36.0f),
                               FontStyle::SectionHeader, theme::kInk);
        if (!r.abuseCh.queried) {
            renderer_.DrawTextUtf8("Click 'VT Hash Check' above or enable auto-lookup in Settings to query MalwareBazaar & ThreatFox by SHA256.",
                                   D2D1::RectF(x + 18.0f, y + 48.0f, acRc.right - 18.0f, y + 84.0f),
                                   FontStyle::Body, theme::kTextSec);
        } else if (r.abuseCh.errorOccurred) {
            renderer_.DrawTextUtf8(r.abuseCh.errorMessage,
                                   D2D1::RectF(x + 18.0f, y + 48.0f, acRc.right - 18.0f, y + 84.0f),
                                   FontStyle::Body, theme::kHigh);
        } else if (!r.abuseCh.malwareBazaarFound && !r.abuseCh.threatFoxFound) {
            renderer_.DrawTextUtf8(r.abuseCh.errorMessage.empty() ? "Hash not listed in MalwareBazaar or ThreatFox." : r.abuseCh.errorMessage,
                                   D2D1::RectF(x + 18.0f, y + 48.0f, acRc.right - 18.0f, y + 84.0f),
                                   FontStyle::Body, theme::kClean);
        } else {
            float ky = y + 46.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "Matched Feeds",
                      std::string(r.abuseCh.malwareBazaarFound ? "MalwareBazaar " : "") +
                      (r.abuseCh.threatFoxFound ? "ThreatFox" : ""), false, theme::kHigh); ky += 24.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "Malware Family", r.abuseCh.signatureFamily, false, theme::kHigh); ky += 24.0f;
            DrawKvRow(renderer_, x + 18.0f, ky, 140.0f, w - 36.0f, "First Seen / Ref",
                      r.abuseCh.firstSeenUtc + (r.abuseCh.referenceUrl.empty() ? "" : ("  |  " + r.abuseCh.referenceUrl)));
        }
        y += 164.0f;

        if (r.virusTotal.found && !r.virusTotal.engineResults.empty()) {
            size_t showN = std::min<size_t>(r.virusTotal.engineResults.size(), 40);
            float eh = 48.0f + static_cast<float>(showN) * 22.0f;
            D2D1_RECT_F erRc{x, y, x + w, y + eh};
            DrawCardBox(renderer_, erRc);
            renderer_.DrawTextUtf8("Antivirus Engine Results (Showing top " + std::to_string(showN) + ")",
                                   D2D1::RectF(x + 16.0f, y + 12.0f, erRc.right - 16.0f, y + 34.0f),
                                   FontStyle::SectionHeader, theme::kInk);
            float ey = y + 40.0f;
            for (size_t i = 0; i < showN; ++i) {
                const auto& er = r.virusTotal.engineResults[i];
                D2D1_COLOR_F col = er.category == "malicious" ? theme::kHigh
                    : (er.category == "suspicious" ? theme::kMedium : theme::kTextSec);
                renderer_.DrawTextUtf8(er.engineName, D2D1::RectF(x + 16.0f, ey, x + 220.0f, ey + 20.0f), FontStyle::BodyBold, theme::kInk);
                renderer_.DrawTextUtf8(er.category, D2D1::RectF(x + 230.0f, ey, x + 350.0f, ey + 20.0f), FontStyle::Caption, col);
                renderer_.DrawTextUtf8(er.result.empty() ? "Clean / Undetected" : er.result,
                                       D2D1::RectF(x + 360.0f, ey, erRc.right - 16.0f, ey + 20.0f), FontStyle::MonoSmall, col);
                ey += 22.0f;
            }
            y += eh + 16.0f;
        }
    } else if (scannerTab_ == ScannerTab::Report) {
        std::vector<std::string> lines;
        std::istringstream iss(r.technicalReportText);
        std::string line;
        while (std::getline(iss, line)) lines.push_back(line);
        float rh = 32.0f + static_cast<float>(lines.size()) * 18.0f;
        D2D1_RECT_F repRc{x, y, x + w, y + rh};
        DrawCardBox(renderer_, repRc);
        float ly = y + 16.0f;
        for (const auto& ln : lines) {
            renderer_.DrawTextUtf8(ln, D2D1::RectF(x + 16.0f, ly, repRc.right - 16.0f, ly + 18.0f),
                                   FontStyle::MonoSmall, theme::kTextSec);
            ly += 18.0f;
        }
        y += rh + 16.0f;
    }

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::Scanner)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderHistoryPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::History)];

    // Filter bar (native edit box sits at x+8, y+18)
    D2D1_RECT_F barRc{x, y, x + w, y + 52.0f};
    DrawCardBox(renderer_, barRc);

    struct FilterOpt { RiskLevel lvl; const char* lbl; };
    const FilterOpt opts[] = {
        {RiskLevel::Unknown, "All"},
        {RiskLevel::High,    "High"},
        {RiskLevel::Medium,  "Medium"},
        {RiskLevel::Low,     "Low"},
        {RiskLevel::Clean,   "Clean"}
    };
    float bx = x + std::min(360.0f, w * 0.45f) + 22.0f;
    for (int i = 0; i < 5; ++i) {
        D2D1_RECT_F pr{bx, y + 11.0f, bx + 68.0f, y + 41.0f};
        bool sel = (historyRiskFilter_ == opts[i].lvl);
        renderer_.FillRoundedRect(pr, 2.0f, sel ? theme::kInk : theme::kCardAlt);
        renderer_.DrawRoundedRect(pr, 2.0f, sel ? theme::kInk : theme::kBorder, 1.0f);
        renderer_.DrawTextUtf8(opts[i].lbl, pr, FontStyle::Caption, sel ? theme::kWhite : theme::kTextSec,
                               DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        RiskLevel target = opts[i].lvl;
        AddClickRegion(pr, "hist_flt_" + std::to_string(i), [this, target]() {
            historyRiskFilter_ = target;
            scrollY_[static_cast<int>(NavPage::History)] = 0.0f;
        });
        bx += 74.0f;
    }

    DrawButton(D2D1::RectF(barRc.right - 122.0f, y + 11.0f, barRc.right - 12.0f, y + 41.0f),
               "hist_clear", "Clear History", false, [this]() {
                   if (MessageBoxW(hwnd_, L"Clear all saved scan history records?", L"Confirm", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                       Storage::ClearHistory();
                       history_.clear();
                   }
               });
    y += 66.0f;

    int shown = 0;
    for (size_t i = 0; i < history_.size(); ++i) {
        const auto& h = history_[i];
        if (historyRiskFilter_ != RiskLevel::Unknown && h.riskLevel != historyRiskFilter_) continue;
        if (!historyFilterText_.empty()) {
            std::string hay = ToLowerAscii(WideToUtf8(h.metadata.fileName) + " " + h.sha256 + " " + RiskLevelToString(h.riskLevel));
            if (hay.find(historyFilterText_) == std::string::npos) continue;
        }
        ++shown;
        D2D1_RECT_F rc{x, y, x + w, y + 62.0f};
        bool hov = IsHovered(rc);
        renderer_.FillRoundedRect(rc, 3.0f, hov ? theme::kCardHover : theme::kCard);
        renderer_.DrawRoundedRect(rc, 3.0f, hov ? theme::kInk : theme::kBorder, 1.0f);
        DrawBadge(D2D1::RectF(x + 14.0f, y + 17.0f, x + 94.0f, y + 45.0f),
                  RiskLevelToString(h.riskLevel), theme::RiskColor(h.riskLevel));
        renderer_.DrawTextStr(h.metadata.fileName, D2D1::RectF(x + 108.0f, y + 10.0f, rc.right - 250.0f, y + 32.0f),
                              FontStyle::BodyBold, theme::kInk);
        renderer_.DrawTextUtf8("SHA256: " + h.sha256, D2D1::RectF(x + 108.0f, y + 34.0f, rc.right - 250.0f, y + 52.0f),
                              FontStyle::MonoSmall, theme::kTextMuted);
        renderer_.DrawTextUtf8("Score: " + std::to_string(h.riskScore) + "/100\n" + h.scannedAtUtc,
                               D2D1::RectF(rc.right - 240.0f, y + 10.0f, rc.right - 14.0f, y + 52.0f),
                               FontStyle::Caption, theme::kTextSec, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true);
        AddClickRegion(rc, "hist_row_" + std::to_string(i), [this, i]() {
            currentScan_ = history_[i];
            hasCurrentScan_ = true;
            gaugeAnimScore_ = 0.0f;
            NavigateTo(NavPage::Scanner);
        });
        y += 70.0f;
    }

    if (shown == 0) {
        D2D1_RECT_F rc{x, y, x + w, y + 72.0f};
        DrawCardBox(renderer_, rc);
        renderer_.DrawTextUtf8("No scan records match the current filter.", D2D1::RectF(x + 18.0f, y + 24.0f, rc.right - 18.0f, y + 48.0f),
                               FontStyle::Body, theme::kTextMuted);
        y += 88.0f;
    }

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::History)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderThreatIntelPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::ThreatIntel)];

    float halfW = (w - 16.0f) * 0.5f;
    D2D1_RECT_F addRc{x, y, x + halfW, y + 178.0f};
    DrawCardBox(renderer_, addRc);
    renderer_.DrawTextUtf8("Add Custom Local Threat Signature", D2D1::RectF(x + 16.0f, y + 12.0f, addRc.right - 16.0f, y + 34.0f),
                           FontStyle::SectionHeader, theme::kInk);
    renderer_.DrawTextUtf8("Rule Name:", D2D1::RectF(x + 16.0f, y + 38.0f, addRc.right - 16.0f, y + 54.0f), FontStyle::Caption, theme::kTextSec);
    renderer_.DrawTextUtf8("SHA256 Hash or Hex/ASCII Pattern:", D2D1::RectF(x + 16.0f, y + 88.0f, addRc.right - 16.0f, y + 104.0f), FontStyle::Caption, theme::kTextSec);
    DrawButton(D2D1::RectF(x + 16.0f, y + 136.0f, x + 210.0f, y + 166.0f), "ti_add_sig",
               "+ Add to Local Database", true, [this]() { AddCustomSignatureFromControls(); });

    D2D1_RECT_F vtRc{x + halfW + 16.0f, y, x + w, y + 178.0f};
    DrawCardBox(renderer_, vtRc);
    renderer_.DrawTextUtf8("VirusTotal Quick SHA256 Lookup", D2D1::RectF(vtRc.left + 16.0f, y + 12.0f, vtRc.right - 16.0f, y + 34.0f),
                           FontStyle::SectionHeader, theme::kInk);
    renderer_.DrawTextUtf8("SHA256 Hash (64 hex chars):", D2D1::RectF(vtRc.left + 16.0f, y + 38.0f, vtRc.right - 16.0f, y + 54.0f), FontStyle::Caption, theme::kTextSec);
    DrawButton(D2D1::RectF(vtRc.left + 16.0f, y + 92.0f, vtRc.left + 190.0f, y + 124.0f), "ti_vt_lookup",
               vtLookupInFlight_ ? "Querying..." : "Check Reputation", true,
               [this]() { TriggerQuickVtLookup(); }, !vtLookupInFlight_);
    if (quickVtResult_.queried) {
        std::string txt = quickVtResult_.found
            ? ("Malicious: " + std::to_string(quickVtResult_.maliciousCount) + "/" + std::to_string(quickVtResult_.totalEngines) +
               " | Reputation: " + std::to_string(quickVtResult_.communityReputation) + " | Date: " + quickVtResult_.scanDateUtc)
            : quickVtResult_.errorMessage;
        renderer_.DrawTextUtf8(txt, D2D1::RectF(vtRc.left + 16.0f, y + 132.0f, vtRc.right - 16.0f, y + 168.0f),
                               FontStyle::Caption, quickVtResult_.maliciousCount > 0 ? theme::kHigh : theme::kTextSec,
                               DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, true);
    }
    y += 194.0f;

    // Signature list
    renderer_.DrawTextUtf8("Local Threat Signature Database (" + std::to_string(signatures_.size()) + " rules)",
                           D2D1::RectF(x, y, x + w, y + 26.0f), FontStyle::SectionHeader, theme::kInk);
    y += 32.0f;

    for (size_t i = 0; i < signatures_.size(); ++i) {
        const auto& s = signatures_[i];
        D2D1_RECT_F rc{x, y, x + w, y + 66.0f};
        DrawCardBox(renderer_, rc);
        DrawBadge(D2D1::RectF(x + 12.0f, y + 10.0f, x + 98.0f, y + 32.0f),
                  s.isBuiltIn ? "BUILT-IN" : "CUSTOM", s.isBuiltIn ? theme::kLow : theme::kRed);
        renderer_.DrawTextUtf8(s.name + "  [" + s.id + "]",
                               D2D1::RectF(x + 108.0f, y + 10.0f, rc.right - 110.0f, y + 32.0f),
                               FontStyle::BodyBold, theme::kInk);
        std::string pat = !s.sha256.empty() ? ("SHA256: " + s.sha256)
            : (!s.hexPattern.empty() ? ("HEX: " + s.hexPattern) : ("ASCII: " + s.asciiMarker));
        renderer_.DrawTextUtf8(pat, D2D1::RectF(x + 12.0f, y + 38.0f, rc.right - 110.0f, y + 58.0f),
                               FontStyle::MonoSmall, theme::kTextSec);
        if (!s.isBuiltIn) {
            DrawButton(D2D1::RectF(rc.right - 96.0f, y + 16.0f, rc.right - 12.0f, y + 48.0f),
                       "ti_del_" + std::to_string(i), "Remove", false, [this, i]() {
                           signatures_.erase(signatures_.begin() + static_cast<ptrdiff_t>(i));
                           Storage::SaveCustomSignatures(signatures_);
                           realtimeMonitor_.UpdateConfig(settings_, signatures_);
                       });
        }
        y += 74.0f;
    }

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::ThreatIntel)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderQuarantinePage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::Quarantine)];

    D2D1_RECT_F infoRc{x, y, x + w, y + 54.0f};
    DrawCardBox(renderer_, infoRc);
    renderer_.DrawTextUtf8("Quarantined files are neutralized inside an isolated non-executable vault (.nyx404quar). Files are ONLY moved here upon explicit user action.",
                           D2D1::RectF(x + 16.0f, y + 10.0f, infoRc.right - 16.0f, y + 44.0f),
                           FontStyle::Body, theme::kTextSec, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true);
    y += 70.0f;

    if (quarantine_.empty()) {
        D2D1_RECT_F rc{x, y, x + w, y + 84.0f};
        DrawCardBox(renderer_, rc);
        renderer_.DrawTextUtf8("Quarantine vault is empty.", D2D1::RectF(x + 18.0f, y + 28.0f, rc.right - 18.0f, y + 54.0f),
                               FontStyle::Body, theme::kTextMuted);
        y += 98.0f;
    } else {
        for (size_t i = 0; i < quarantine_.size(); ++i) {
            const auto& q = quarantine_[i];
            D2D1_RECT_F rc{x, y, x + w, y + 84.0f};
            DrawCardBox(renderer_, rc, true);
            DrawBadge(D2D1::RectF(x + 14.0f, y + 14.0f, x + 94.0f, y + 38.0f),
                      RiskLevelToString(q.riskLevel), theme::RiskColor(q.riskLevel));
            renderer_.DrawTextStr(q.fileName, D2D1::RectF(x + 106.0f, y + 12.0f, rc.right - 220.0f, y + 34.0f),
                                  FontStyle::BodyBold, theme::kInk);
            renderer_.DrawTextStr(L"Original: " + q.originalPath,
                                  D2D1::RectF(x + 14.0f, y + 40.0f, rc.right - 220.0f, y + 58.0f),
                                  FontStyle::Caption, theme::kTextSec);
            renderer_.DrawTextUtf8("SHA256: " + q.sha256 + "  |  " + q.quarantinedAtUtc,
                                   D2D1::RectF(x + 14.0f, y + 60.0f, rc.right - 220.0f, y + 78.0f),
                                   FontStyle::MonoSmall, theme::kTextMuted);

            std::string entryId = q.id;
            DrawButton(D2D1::RectF(rc.right - 208.0f, y + 24.0f, rc.right - 114.0f, y + 58.0f),
                       "quar_rest_" + std::to_string(i), "Restore", false, [this, entryId]() {
                           std::string err;
                           if (QuarantineManager::RestoreEntry(entryId, false, err)) {
                               quarantine_ = QuarantineManager::LoadEntries();
                               statusBanner_ = "File restored safely to original location.";
                               statusBannerColor_ = theme::kClean;
                           } else {
                               statusBanner_ = "Restore failed: " + err;
                               statusBannerColor_ = theme::kHigh;
                           }
                       });
            DrawButton(D2D1::RectF(rc.right - 104.0f, y + 24.0f, rc.right - 14.0f, y + 58.0f),
                       "quar_del_" + std::to_string(i), "Delete", true, [this, entryId]() {
                           if (MessageBoxW(hwnd_, L"Permanently delete this quarantined file from the vault?",
                                           L"Confirm Permanent Deletion", MB_YESNO | MB_ICONWARNING) == IDYES) {
                               std::string err;
                               if (QuarantineManager::DeleteEntry(entryId, err)) {
                                   quarantine_ = QuarantineManager::LoadEntries();
                                   statusBanner_ = "Quarantined artifact permanently deleted.";
                                   statusBannerColor_ = theme::kTextSec;
                               } else {
                                   statusBanner_ = "Delete failed: " + err;
                                   statusBannerColor_ = theme::kHigh;
                               }
                           }
                       });
            y += 94.0f;
        }
    }

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::Quarantine)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderSettingsPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::Settings)];

    // Card 1: Real-Time Protection Toggles
    D2D1_RECT_F rtCard{x, y, x + w, y + 124.0f};
    DrawCardBox(renderer_, rtCard);
    renderer_.DrawTextUtf8("Real-Time Folder Monitoring", D2D1::RectF(x + 18.0f, y + 14.0f, rtCard.right - 80.0f, y + 36.0f),
                           FontStyle::SectionHeader, theme::kInk);
    DrawToggle(D2D1::RectF(rtCard.right - 66.0f, y + 14.0f, rtCard.right - 18.0f, y + 38.0f),
               "set_rt_tog", realtimeMonitor_.IsRunning(), [this]() { ToggleRealtimeProtection(); });
    renderer_.DrawTextUtf8("Enable folder monitoring for newly created EXE/DLL files (alerts only, never modifies files)",
                           D2D1::RectF(x + 18.0f, y + 40.0f, rtCard.right - 80.0f, y + 60.0f),
                           FontStyle::Caption, theme::kTextSec);

    renderer_.DrawTextUtf8("Notify even when newly created files are CLEAN",
                           D2D1::RectF(x + 18.0f, y + 80.0f, rtCard.right - 80.0f, y + 100.0f),
                           FontStyle::Body, theme::kTextSec);
    DrawToggle(D2D1::RectF(rtCard.right - 66.0f, y + 78.0f, rtCard.right - 18.0f, y + 102.0f),
               "set_clean_notif", settings_.notifyOnCleanRealtime, [this]() {
                   settings_.notifyOnCleanRealtime = !settings_.notifyOnCleanRealtime;
                   Storage::SaveSettings(settings_);
                   realtimeMonitor_.UpdateConfig(settings_, signatures_);
               });
    y += 140.0f;

    // Card 2: VirusTotal API Key (DPAPI)
    D2D1_RECT_F vtCard{x, y, x + w, y + 148.0f};
    DrawCardBox(renderer_, vtCard);
    renderer_.DrawTextUtf8("VirusTotal API v3 Integration (DPAPI Encrypted Storage)",
                           D2D1::RectF(x + 18.0f, y + 14.0f, vtCard.right - 80.0f, y + 36.0f),
                           FontStyle::SectionHeader, theme::kInk);
    renderer_.DrawTextUtf8("API key is encrypted using Windows DPAPI (CryptProtectData). Only SHA256 hashes are sent; files are never uploaded.",
                           D2D1::RectF(x + 18.0f, y + 38.0f, vtCard.right - 18.0f, y + 58.0f),
                           FontStyle::Caption, theme::kTextSec);

    // Edit box sits at y + 42 relative to scroll -> exact coordinate: y + 40 in LayoutChildControls (264 - sy)
    float inputRight = x + 18.0f + std::min(460.0f, w - 260.0f);
    DrawButton(D2D1::RectF(inputRight + 10.0f, y + 64.0f, inputRight + 86.0f, y + 94.0f),
               "set_vt_eye", vtKeyVisible_ ? "Hide" : "Show", false, [this]() {
                   vtKeyVisible_ = !vtKeyVisible_;
                   SendMessageW(editVtKey_, EM_SETPASSWORDCHAR, vtKeyVisible_ ? 0 : L'•', 0);
                   InvalidateRect(editVtKey_, nullptr, TRUE);
               });
    DrawButton(D2D1::RectF(inputRight + 94.0f, y + 64.0f, inputRight + 218.0f, y + 94.0f),
               "set_vt_save", "Save Key", true, [this]() { SaveSettingsFromControls(); });

    renderer_.DrawTextUtf8("Automatically query VirusTotal SHA256 reputation during scans",
                           D2D1::RectF(x + 18.0f, y + 104.0f, vtCard.right - 80.0f, y + 126.0f),
                           FontStyle::Body, theme::kTextSec);
    DrawToggle(D2D1::RectF(vtCard.right - 66.0f, y + 102.0f, vtCard.right - 18.0f, y + 126.0f),
               "set_vt_auto", settings_.autoCheckVirusTotalHash, [this]() {
                   settings_.autoCheckVirusTotalHash = !settings_.autoCheckVirusTotalHash;
                   Storage::SaveSettings(settings_);
                   realtimeMonitor_.UpdateConfig(settings_, signatures_);
               });
    y += 164.0f;

    // Card 2b: abuse.ch Auth-Key (MalwareBazaar & ThreatFox)
    D2D1_RECT_F acCard{x, y, x + w, y + 148.0f};
    DrawCardBox(renderer_, acCard);
    renderer_.DrawTextUtf8("abuse.ch Auth-Key (MalwareBazaar & ThreatFox — DPAPI Encrypted)",
                           D2D1::RectF(x + 18.0f, y + 14.0f, acCard.right - 80.0f, y + 36.0f),
                           FontStyle::SectionHeader, theme::kInk);
    renderer_.DrawTextUtf8("Auth-Key from auth.abuse.ch is encrypted with Windows DPAPI. Only SHA256 hashes are checked.",
                           D2D1::RectF(x + 18.0f, y + 38.0f, acCard.right - 18.0f, y + 58.0f),
                           FontStyle::Caption, theme::kTextSec);

    DrawButton(D2D1::RectF(inputRight + 10.0f, y + 64.0f, inputRight + 86.0f, y + 94.0f),
               "set_ac_eye", abuseKeyVisible_ ? "Hide" : "Show", false, [this]() {
                   abuseKeyVisible_ = !abuseKeyVisible_;
                   SendMessageW(editAbuseKey_, EM_SETPASSWORDCHAR, abuseKeyVisible_ ? 0 : L'•', 0);
                   InvalidateRect(editAbuseKey_, nullptr, TRUE);
               });
    DrawButton(D2D1::RectF(inputRight + 94.0f, y + 64.0f, inputRight + 218.0f, y + 94.0f),
               "set_ac_save", "Save Key", true, [this]() { SaveSettingsFromControls(); });

    renderer_.DrawTextUtf8("Automatically query abuse.ch (MalwareBazaar & ThreatFox) during scans",
                           D2D1::RectF(x + 18.0f, y + 104.0f, acCard.right - 80.0f, y + 126.0f),
                           FontStyle::Body, theme::kTextSec);
    DrawToggle(D2D1::RectF(acCard.right - 66.0f, y + 102.0f, acCard.right - 18.0f, y + 126.0f),
               "set_ac_auto", settings_.autoCheckAbuseChHash, [this]() {
                   settings_.autoCheckAbuseChHash = !settings_.autoCheckAbuseChHash;
                   Storage::SaveSettings(settings_);
                   realtimeMonitor_.UpdateConfig(settings_, signatures_);
               });
    y += 164.0f;

    // Card 3: Watched Folders
    float wfH = 66.0f + static_cast<float>(std::max<size_t>(1, settings_.watchedFolders.size())) * 38.0f;
    D2D1_RECT_F wfCard{x, y, x + w, y + wfH};
    DrawCardBox(renderer_, wfCard);
    renderer_.DrawTextUtf8("Watched Folders (" + std::to_string(settings_.watchedFolders.size()) + ")",
                           D2D1::RectF(x + 18.0f, y + 14.0f, wfCard.right - 160.0f, y + 38.0f),
                           FontStyle::SectionHeader, theme::kInk);
    DrawButton(D2D1::RectF(wfCard.right - 144.0f, y + 12.0f, wfCard.right - 16.0f, y + 42.0f),
               "set_add_dir", "+ Add Folder", true, [this]() { AddWatchedFolder(); });

    float fy = y + 54.0f;
    if (settings_.watchedFolders.empty()) {
        renderer_.DrawTextUtf8("No watched folders configured.", D2D1::RectF(x + 18.0f, fy, wfCard.right - 18.0f, fy + 24.0f),
                               FontStyle::Body, theme::kTextMuted);
    } else {
        for (size_t i = 0; i < settings_.watchedFolders.size(); ++i) {
            renderer_.DrawTextStr(settings_.watchedFolders[i],
                                  D2D1::RectF(x + 18.0f, fy + 4.0f, wfCard.right - 110.0f, fy + 28.0f),
                                  FontStyle::MonoSmall, theme::kTextSec);
            DrawButton(D2D1::RectF(wfCard.right - 96.0f, fy, wfCard.right - 16.0f, fy + 28.0f),
                       "set_rem_dir_" + std::to_string(i), "Remove", false, [this, i]() {
                           settings_.watchedFolders.erase(settings_.watchedFolders.begin() + static_cast<ptrdiff_t>(i));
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
                       });
            fy += 38.0f;
        }
    }
    y += wfH + 20.0f;

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::Settings)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

void MainWindow::RenderAboutPage(D2D1_RECT_F area) {
    renderer_.PushClip(area);
    float x = area.left;
    float w = area.right - area.left - 16.0f;
    float y = area.top - scrollY_[static_cast<int>(NavPage::About)];

    D2D1_RECT_F hero{x, y, x + w, y + 166.0f};
    renderer_.FillRoundedRect(hero, 4.0f, theme::kCardAlt);
    renderer_.DrawHeroArtwork(hero, pulsePhase_);
    renderer_.DrawRoundedRect(hero, 4.0f, theme::kBorder, 1.0f);
    renderer_.DrawCornerBrackets(hero, 12.0f, theme::kInk, 1.4f);
    renderer_.DrawRegistrationMarks(x + 22.0f, y + 18.0f, y + 148.0f);
    renderer_.DrawTextUtf8("NYX404 // DEEP MINIMAL",
                           D2D1::RectF(x + 54.0f, y + 28.0f, hero.right - 20.0f, y + 66.0f),
                           FontStyle::HeroDisplay, theme::kInk);
    renderer_.DrawTextUtf8("Built in C++20 with Windows Native APIs (Direct2D, DirectWrite, WIC, BCrypt, WinTrust, Crypt32, WinHTTP).",
                           D2D1::RectF(x + 54.0f, y + 74.0f, hero.right - 20.0f, y + 102.0f),
                           FontStyle::Body, theme::kAsh);
    renderer_.DrawTextUtf8("Designed for transparent, non-destructive static binary triage of Windows EXE & DLL files.",
                           D2D1::RectF(x + 54.0f, y + 102.0f, hero.right - 20.0f, y + 128.0f),
                           FontStyle::Caption, theme::kRed);
    y += 182.0f;

    D2D1_RECT_F safeRc{x, y, x + w, y + 230.0f};
    DrawCardBox(renderer_, safeRc);
    renderer_.DrawTextUtf8("Safety & Integrity Guarantees", D2D1::RectF(x + 18.0f, y + 14.0f, safeRc.right - 18.0f, y + 36.0f),
                           FontStyle::SectionHeader, theme::kInk);
    const char* guarantees[] = {
        "1. Zero Execution: Scanned binaries are strictly opened read-only and are never loaded or executed.",
        "2. System Integrity: Never disables Windows Defender, SmartScreen, or OS security policies.",
        "3. Non-Destructive: Never silently deletes or alters user files; quarantine requires explicit confirmation.",
        "4. Safe PE Parsing: All PE offsets, RVAs, sections, and imports are bounds-checked against file size.",
        "5. Privacy First: VirusTotal queries transmit SHA256 hashes only; API keys are protected via Windows DPAPI.",
        "6. Honest Heuristics: Behavioral & entropy findings are risk indicators and never claimed as proof of malice."
    };
    float gy = y + 46.0f;
    for (const char* g : guarantees) {
        renderer_.DrawTextUtf8(g, D2D1::RectF(x + 18.0f, gy, safeRc.right - 18.0f, gy + 24.0f),
                               FontStyle::Body, theme::kTextSec);
        gy += 28.0f;
    }
    y += 248.0f;

    float totalH = y - (area.top - scrollY_[static_cast<int>(NavPage::About)]);
    renderer_.PopClip();
    DrawScrollbar(area, totalH);
}

} // namespace nyx
