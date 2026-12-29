#include "ui/D2DRenderer.h"
#include "ui/Theme.h"
#include "core/Utils.h"

#include <algorithm>
#include <cmath>

namespace nyx {

bool D2DRenderer::Init(HWND hwnd) {
    hwnd_ = hwnd;
    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, factory_.GetAddressOf()))) {
        return false;
    }
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                   reinterpret_cast<IUnknown**>(dwrite_.GetAddressOf())))) {
        return false;
    }
    CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(wic_.GetAddressOf()));

    auto mkFont = [&](const wchar_t* family, float size, DWRITE_FONT_WEIGHT weight,
                      DWRITE_FONT_STRETCH stretch, Microsoft::WRL::ComPtr<IDWriteTextFormat>& out) {
        dwrite_->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL,
                                  stretch, size, L"en-us", out.GetAddressOf());
        if (out) {
            out->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            DWRITE_TRIMMING trim{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
            out->SetTrimming(&trim, nullptr);
        }
    };

    mkFont(L"Bahnschrift", 44.0f, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_CONDENSED, fmtHero_);
    mkFont(L"Bahnschrift", 22.0f, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_SEMI_CONDENSED, fmtBrand_);
    mkFont(L"Bahnschrift", 22.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STRETCH_NORMAL, fmtTitle_);
    mkFont(L"Segoe UI", 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STRETCH_NORMAL, fmtSection_);
    mkFont(L"Segoe UI", 13.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, fmtBody_);
    mkFont(L"Segoe UI", 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STRETCH_NORMAL, fmtBodyBold_);
    mkFont(L"Segoe UI", 11.2f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, fmtCaption_);
    mkFont(L"Consolas", 12.5f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, fmtMono_);
    mkFont(L"Consolas", 11.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, fmtMonoSmall_);
    mkFont(L"Bahnschrift", 28.0f, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_SEMI_CONDENSED, fmtBigScore_);

    UINT dpi = GetDpiForWindow(hwnd);
    dpiScale_ = dpi ? (static_cast<float>(dpi) / 96.0f) : 1.0f;
    RECT rc{};
    GetClientRect(hwnd, &rc);
    width_ = static_cast<float>(rc.right - rc.left) / dpiScale_;
    height_ = static_cast<float>(rc.bottom - rc.top) / dpiScale_;

    return EnsureDeviceResources();
}

void D2DRenderer::LoadBackdropBitmap() {
    backdropBmp_.Reset();
    if (!target_ || !wic_) return;

    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(201), RT_RCDATA);
    if (!hRes) return;
    DWORD sz = SizeofResource(nullptr, hRes);
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem || sz == 0) return;
    void* ptr = LockResource(hMem);
    if (!ptr) return;

    Microsoft::WRL::ComPtr<IWICStream> stream;
    if (FAILED(wic_->CreateStream(stream.GetAddressOf()))) return;
    if (FAILED(stream->InitializeFromMemory(static_cast<BYTE*>(ptr), sz))) return;

    Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
    if (FAILED(wic_->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, decoder.GetAddressOf()))) return;

    Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(decoder->GetFrame(0, frame.GetAddressOf()))) return;

    Microsoft::WRL::ComPtr<IWICFormatConverter> conv;
    if (FAILED(wic_->CreateFormatConverter(conv.GetAddressOf()))) return;
    if (FAILED(conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppPBGRA,
                                WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) return;

    target_->CreateBitmapFromWicBitmap(conv.Get(), nullptr, backdropBmp_.GetAddressOf());
}

bool D2DRenderer::EnsureDeviceResources() {
    if (target_) return true;
    RECT rc{};
    GetClientRect(hwnd_, &rc);
    D2D1_SIZE_U size = D2D1::SizeU(
        std::max<UINT>(1, rc.right - rc.left),
        std::max<UINT>(1, rc.bottom - rc.top));

    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
    props.dpiX = 96.0f * dpiScale_;
    props.dpiY = 96.0f * dpiScale_;

    if (FAILED(factory_->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(hwnd_, size),
                                                target_.GetAddressOf()))) {
        return false;
    }
    target_->SetDpi(96.0f * dpiScale_, 96.0f * dpiScale_);
    target_->CreateSolidColorBrush(theme::kInk, brush_.GetAddressOf());
    LoadBackdropBitmap();
    return true;
}

void D2DRenderer::DiscardDeviceResources() {
    backdropBmp_.Reset();
    brush_.Reset();
    target_.Reset();
}

void D2DRenderer::Resize(UINT width, UINT height) {
    UINT dpi = GetDpiForWindow(hwnd_);
    dpiScale_ = dpi ? (static_cast<float>(dpi) / 96.0f) : 1.0f;
    width_ = static_cast<float>(std::max<UINT>(1, width)) / dpiScale_;
    height_ = static_cast<float>(std::max<UINT>(1, height)) / dpiScale_;
    if (target_) {
        target_->SetDpi(96.0f * dpiScale_, 96.0f * dpiScale_);
        target_->Resize(D2D1::SizeU(std::max<UINT>(1, width), std::max<UINT>(1, height)));
    }
}

bool D2DRenderer::BeginDraw() {
    if (!EnsureDeviceResources()) return false;
    target_->BeginDraw();
    target_->SetTransform(D2D1::Matrix3x2F::Identity());
    return true;
}

HRESULT D2DRenderer::EndDraw() {
    if (!target_) return E_FAIL;
    HRESULT hr = target_->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) {
        DiscardDeviceResources();
    }
    return hr;
}

void D2DRenderer::Clear(D2D1_COLOR_F color) {
    target_->Clear(color);
}

void D2DRenderer::FillRect(D2D1_RECT_F rc, D2D1_COLOR_F color) {
    brush_->SetColor(color);
    target_->FillRectangle(rc, brush_.Get());
}

void D2DRenderer::FillRoundedRect(D2D1_RECT_F rc, float radius, D2D1_COLOR_F color) {
    brush_->SetColor(color);
    target_->FillRoundedRectangle(D2D1::RoundedRect(rc, radius, radius), brush_.Get());
}

void D2DRenderer::DrawRoundedRect(D2D1_RECT_F rc, float radius, D2D1_COLOR_F color, float strokeWidth) {
    brush_->SetColor(color);
    target_->DrawRoundedRectangle(D2D1::RoundedRect(rc, radius, radius), brush_.Get(), strokeWidth);
}

void D2DRenderer::DrawLine(D2D1_POINT_2F p1, D2D1_POINT_2F p2, D2D1_COLOR_F color, float strokeWidth) {
    brush_->SetColor(color);
    target_->DrawLine(p1, p2, brush_.Get(), strokeWidth);
}

void D2DRenderer::FillCircle(D2D1_POINT_2F center, float radius, D2D1_COLOR_F color) {
    brush_->SetColor(color);
    target_->FillEllipse(D2D1::Ellipse(center, radius, radius), brush_.Get());
}

void D2DRenderer::DrawCircle(D2D1_POINT_2F center, float radius, D2D1_COLOR_F color, float strokeWidth) {
    brush_->SetColor(color);
    target_->DrawEllipse(D2D1::Ellipse(center, radius, radius), brush_.Get(), strokeWidth);
}

void D2DRenderer::DrawDeepMinimalBackdrop(float pulsePhase) {
    // Base silver-ash fog canvas matching the DEEP MINIMAL poster
    Clear(theme::kBg);

    // Subtle radial-like top-left bright mist -> bottom-right deeper silver-ash gradient
    {
        D2D1_GRADIENT_STOP stops[3] = {
            {0.0f, theme::Rgba(0xDCDEE1, 1.0f)},
            {0.55f, theme::Rgba(0xC9CCD1, 1.0f)},
            {1.0f, theme::Rgba(0xB2B6BC, 1.0f)}
        };
        Microsoft::WRL::ComPtr<ID2D1GradientStopCollection> stopCol;
        Microsoft::WRL::ComPtr<ID2D1LinearGradientBrush> grad;
        if (SUCCEEDED(target_->CreateGradientStopCollection(stops, 3, stopCol.GetAddressOf())) &&
            SUCCEEDED(target_->CreateLinearGradientBrush(
                D2D1::LinearGradientBrushProperties(D2D1::Point2F(0.0f, 0.0f), D2D1::Point2F(width_, height_)),
                stopCol.Get(), grad.GetAddressOf()))) {
            target_->FillRectangle(D2D1::RectF(0.0f, 0.0f, width_, height_), grad.Get());
        }
    }

    if (backdropBmp_) {
        D2D1_SIZE_F bmpSz = backdropBmp_->GetSize();
        float targetW = width_ - 236.0f;
        float targetH = height_;
        float scale = std::max(targetW / bmpSz.width, targetH / bmpSz.height);
        float drawW = bmpSz.width * scale;
        float drawH = bmpSz.height * scale;
        float x0 = 236.0f + (targetW - drawW) * 0.65f;
        float y0 = (targetH - drawH) * 0.35f;
        D2D1_RECT_F dest{x0, y0, x0 + drawW, y0 + drawH};
        target_->DrawBitmap(backdropBmp_.Get(), dest, 0.30f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);

        // Silver-ash mist veil so cards & ink typography stay razor sharp
        D2D1_GRADIENT_STOP stops[3] = {
            {0.0f, theme::Rgba(0xD4D6DA, 0.90f)},
            {0.55f, theme::Rgba(0xC9CCD0, 0.72f)},
            {1.0f, theme::Rgba(0xB8BCC2, 0.56f)}
        };
        Microsoft::WRL::ComPtr<ID2D1GradientStopCollection> stopCol;
        Microsoft::WRL::ComPtr<ID2D1LinearGradientBrush> grad;
        if (SUCCEEDED(target_->CreateGradientStopCollection(stops, 3, stopCol.GetAddressOf())) &&
            SUCCEEDED(target_->CreateLinearGradientBrush(
                D2D1::LinearGradientBrushProperties(D2D1::Point2F(236.0f, 0.0f), D2D1::Point2F(width_, height_ * 0.4f)),
                stopCol.Get(), grad.GetAddressOf()))) {
            target_->FillRectangle(D2D1::RectF(236.0f, 0.0f, width_, height_), grad.Get());
        }
    }

    // Animated dark ink-black dissolving ash flecks (matching poster particles)
    for (int i = 0; i < 30; ++i) {
        float seed = static_cast<float>(i) * 1.731f;
        float speed = 0.075f + (i % 5) * 0.022f;
        float t = std::fmod(pulsePhase * speed + seed * 0.13f, 1.0f);
        float px = width_ - t * (width_ - 240.0f);
        float py = std::fmod(seed * 97.0f + std::sin(pulsePhase * 0.4f + seed) * 24.0f, height_);
        if (py < 0) py += height_;
        float sz = 1.4f + static_cast<float>(i % 3) * 1.0f;
        float alpha = 0.14f + 0.16f * std::sin(pulsePhase + seed);
        D2D1_COLOR_F col = (i % 9 == 0) ? theme::Rgba(0xB91C1C, alpha + 0.10f) : theme::Rgba(0x0E0F12, alpha);
        FillRect(D2D1::RectF(px, py, px + sz, py + sz * 1.5f), col);
    }
}

void D2DRenderer::DrawHeroArtwork(D2D1_RECT_F rc, float pulsePhase) {
    // Silver-ash poster canvas inside hero frame
    FillRect(rc, theme::Rgba(0xD5D7DA, 0.94f));
    if (!backdropBmp_) return;

    PushClip(rc);
    D2D1_SIZE_F bmpSz = backdropBmp_->GetSize();
    float rw = rc.right - rc.left;
    float rh = rc.bottom - rc.top;
    float scale = std::max(rw / bmpSz.width, rh / bmpSz.height) * 1.05f;
    float drawW = bmpSz.width * scale;
    float drawH = bmpSz.height * scale;
    float x0 = rc.right - drawW * 0.98f;
    float y0 = rc.top + (rh - drawH) * 0.28f;
    target_->DrawBitmap(backdropBmp_.Get(), D2D1::RectF(x0, y0, x0 + drawW, y0 + drawH),
                        0.96f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);

    // Seamless silver-ash mist fade on the left so stark ink typography pops cleanly without obscuring wings
    D2D1_GRADIENT_STOP stops[3] = {
        {0.0f, theme::Rgba(0xD4D6D9, 0.96f)},
        {0.36f, theme::Rgba(0xD0D3D6, 0.78f)},
        {0.68f, theme::Rgba(0xC8CBCF, 0.04f)}
    };
    Microsoft::WRL::ComPtr<ID2D1GradientStopCollection> stopCol;
    Microsoft::WRL::ComPtr<ID2D1LinearGradientBrush> grad;
    if (SUCCEEDED(target_->CreateGradientStopCollection(stops, 3, stopCol.GetAddressOf())) &&
        SUCCEEDED(target_->CreateLinearGradientBrush(
            D2D1::LinearGradientBrushProperties(D2D1::Point2F(rc.left, rc.top), D2D1::Point2F(rc.right, rc.top)),
            stopCol.Get(), grad.GetAddressOf()))) {
        target_->FillRectangle(rc, grad.Get());
    }

    // Subtle ink-slate / crimson telemetry scan line across the wing silhouette
    float sweep = std::fmod(pulsePhase * 0.14f, 1.0f);
    float sy = rc.top + sweep * rh;
    DrawLine(D2D1::Point2F(rc.left + rw * 0.44f, sy), D2D1::Point2F(rc.right, sy),
             theme::Rgba(0xB91C1C, 0.26f), 1.0f);

    PopClip();
}

void D2DRenderer::DrawCornerBrackets(D2D1_RECT_F rc, float len, D2D1_COLOR_F color, float strokeWidth) {
    DrawLine(D2D1::Point2F(rc.left, rc.top), D2D1::Point2F(rc.left + len, rc.top), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.left, rc.top), D2D1::Point2F(rc.left, rc.top + len), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.right - len, rc.top), D2D1::Point2F(rc.right, rc.top), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.right, rc.top), D2D1::Point2F(rc.right, rc.top + len), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.left, rc.bottom - len), D2D1::Point2F(rc.left, rc.bottom), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.left, rc.bottom), D2D1::Point2F(rc.left + len, rc.bottom), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.right - len, rc.bottom), D2D1::Point2F(rc.right, rc.bottom), color, strokeWidth);
    DrawLine(D2D1::Point2F(rc.right, rc.bottom - len), D2D1::Point2F(rc.right, rc.bottom), color, strokeWidth);
}

void D2DRenderer::DrawRegistrationMarks(float x, float yTop, float yBottom) {
    // Stark ink-black editorial margin lines, '+' crosshair & square markers from the poster
    DrawLine(D2D1::Point2F(x, yTop), D2D1::Point2F(x, yBottom), theme::Rgba(0x0E0F12, 0.35f), 1.0f);
    DrawLine(D2D1::Point2F(x - 6.0f, yTop + 14.0f), D2D1::Point2F(x + 18.0f, yTop + 14.0f), theme::Rgba(0x0E0F12, 0.65f), 1.0f);
    float cy = yBottom - 26.0f;
    DrawLine(D2D1::Point2F(x + 12.0f, cy - 4.0f), D2D1::Point2F(x + 12.0f, cy + 4.0f), theme::kInk, 1.0f);
    DrawLine(D2D1::Point2F(x + 8.0f, cy), D2D1::Point2F(x + 16.0f, cy), theme::kInk, 1.0f);
    FillRect(D2D1::RectF(x + 9.0f, cy - 16.0f, x + 15.0f, cy - 10.0f), theme::kInk);
    FillRect(D2D1::RectF(x + 9.0f, cy - 9.0f, x + 15.0f, cy - 5.0f), theme::kRed);
}

IDWriteTextFormat* D2DRenderer::GetFont(FontStyle style) {
    switch (style) {
        case FontStyle::HeroDisplay:   return fmtHero_.Get();
        case FontStyle::BrandTitle:    return fmtBrand_.Get();
        case FontStyle::PageTitle:     return fmtTitle_.Get();
        case FontStyle::SectionHeader: return fmtSection_.Get();
        case FontStyle::Body:          return fmtBody_.Get();
        case FontStyle::BodyBold:      return fmtBodyBold_.Get();
        case FontStyle::Caption:       return fmtCaption_.Get();
        case FontStyle::Mono:          return fmtMono_.Get();
        case FontStyle::MonoSmall:     return fmtMonoSmall_.Get();
        case FontStyle::BigScore:      return fmtBigScore_.Get();
        default:                       return fmtBody_.Get();
    }
}

void D2DRenderer::DrawTextStr(
    const std::wstring& text,
    D2D1_RECT_F rc,
    FontStyle style,
    D2D1_COLOR_F color,
    DWRITE_TEXT_ALIGNMENT align,
    DWRITE_PARAGRAPH_ALIGNMENT valign,
    bool wordWrap) {
    IDWriteTextFormat* fmt = GetFont(style);
    if (!fmt || text.empty()) return;
    fmt->SetTextAlignment(align);
    fmt->SetParagraphAlignment(valign);
    fmt->SetWordWrapping(wordWrap ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);
    brush_->SetColor(color);
    target_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt, rc, brush_.Get(),
                      D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void D2DRenderer::DrawTextUtf8(
    const std::string& text,
    D2D1_RECT_F rc,
    FontStyle style,
    D2D1_COLOR_F color,
    DWRITE_TEXT_ALIGNMENT align,
    DWRITE_PARAGRAPH_ALIGNMENT valign,
    bool wordWrap) {
    DrawTextStr(Utf8ToWide(text), rc, style, color, align, valign, wordWrap);
}

void D2DRenderer::DrawRiskGauge(D2D1_POINT_2F center, float radius, float score0to100, D2D1_COLOR_F accent, const std::string& label) {
    DrawCircle(center, radius + 5.0f, theme::Rgba(0x0E0F12, 0.22f), 1.0f);
    DrawCircle(center, radius, theme::Rgba(0x0E0F12, 0.14f), 7.0f);

    constexpr float kPi = 3.14159265f;
    for (int i = 0; i < 12; ++i) {
        float ang = (static_cast<float>(i) / 12.0f) * 2.0f * kPi;
        float r0 = radius + 6.0f;
        float r1 = radius + 10.0f;
        DrawLine(D2D1::Point2F(center.x + r0 * std::cos(ang), center.y + r0 * std::sin(ang)),
                 D2D1::Point2F(center.x + r1 * std::cos(ang), center.y + r1 * std::sin(ang)),
                 theme::Rgba(0x0E0F12, 0.35f), 1.0f);
    }

    float clamped = std::clamp(score0to100, 0.0f, 100.0f);
    if (clamped > 0.5f) {
        Microsoft::WRL::ComPtr<ID2D1PathGeometry> geo;
        Microsoft::WRL::ComPtr<ID2D1GeometrySink> sink;
        if (SUCCEEDED(factory_->CreatePathGeometry(geo.GetAddressOf())) &&
            SUCCEEDED(geo->Open(sink.GetAddressOf()))) {
            float startAngle = -kPi / 2.0f;
            float sweep = (clamped / 100.0f) * 2.0f * kPi;
            if (sweep >= 2.0f * kPi - 0.01f) sweep = 2.0f * kPi - 0.01f;
            float endAngle = startAngle + sweep;

            D2D1_POINT_2F pStart{center.x + radius * std::cos(startAngle), center.y + radius * std::sin(startAngle)};
            D2D1_POINT_2F pEnd{center.x + radius * std::cos(endAngle), center.y + radius * std::sin(endAngle)};

            sink->BeginFigure(pStart, D2D1_FIGURE_BEGIN_HOLLOW);
            sink->AddArc(D2D1::ArcSegment(
                pEnd,
                D2D1::SizeF(radius, radius),
                0.0f,
                D2D1_SWEEP_DIRECTION_CLOCKWISE,
                sweep > kPi ? D2D1_ARC_SIZE_LARGE : D2D1_ARC_SIZE_SMALL));
            sink->EndFigure(D2D1_FIGURE_END_OPEN);
            sink->Close();

            brush_->SetColor(accent);
            target_->DrawGeometry(geo.Get(), brush_.Get(), 7.0f);
        }
    }

    D2D1_RECT_F scoreRc{center.x - radius, center.y - 22.0f, center.x + radius, center.y + 12.0f};
    DrawTextUtf8(std::to_string(static_cast<int>(std::round(clamped))), scoreRc, FontStyle::BigScore, theme::kInk,
                 DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);

    D2D1_RECT_F lblRc{center.x - radius, center.y + 14.0f, center.x + radius, center.y + 34.0f};
    DrawTextUtf8(label, lblRc, FontStyle::Caption, accent,
                 DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
}

void D2DRenderer::DrawEntropyBars(D2D1_RECT_F rc, const std::vector<double>& bins) {
    FillRoundedRect(rc, 3.0f, theme::kCardAlt);
    DrawRoundedRect(rc, 3.0f, theme::kBorder, 1.0f);
    if (bins.empty()) return;

    float pad = 10.0f;
    float innerW = (rc.right - rc.left) - pad * 2.0f;
    float innerH = (rc.bottom - rc.top) - pad * 2.0f;
    if (innerW <= 0 || innerH <= 0) return;

    float barW = innerW / static_cast<float>(bins.size());
    float gap = std::min(2.0f, barW * 0.25f);

    float threshY = rc.bottom - pad - (7.0f / 8.0f) * innerH;
    DrawLine(D2D1::Point2F(rc.left + pad, threshY), D2D1::Point2F(rc.right - pad, threshY),
             theme::Rgba(0xB91C1C, 0.45f), 1.0f);

    for (size_t i = 0; i < bins.size(); ++i) {
        double val = std::clamp(bins[i], 0.0, 8.0);
        float h = static_cast<float>(val / 8.0) * innerH;
        float x0 = rc.left + pad + static_cast<float>(i) * barW + gap * 0.5f;
        float x1 = x0 + std::max(1.0f, barW - gap);
        D2D1_COLOR_F col = val >= 7.2 ? theme::kHigh : (val >= 6.2 ? theme::kMedium : theme::kInk);
        FillRect(D2D1::RectF(x0, rc.bottom - pad - h, x1, rc.bottom - pad), col);
    }
}

void D2DRenderer::PushClip(D2D1_RECT_F rc) {
    target_->PushAxisAlignedClip(rc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
}

void D2DRenderer::PopClip() {
    target_->PopAxisAlignedClip();
}

} // namespace nyx
