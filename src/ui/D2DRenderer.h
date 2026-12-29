#pragma once

#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <string>
#include <vector>

namespace nyx {

enum class FontStyle {
    HeroDisplay,
    BrandTitle,
    PageTitle,
    SectionHeader,
    Body,
    BodyBold,
    Caption,
    Mono,
    MonoSmall,
    BigScore
};

class D2DRenderer {
public:
    bool Init(HWND hwnd);
    void Resize(UINT width, UINT height);
    void DiscardDeviceResources();

    bool BeginDraw();
    HRESULT EndDraw();

    float Width() const { return width_; }
    float Height() const { return height_; }
    float DpiScale() const { return dpiScale_; }

    ID2D1HwndRenderTarget* Target() const { return target_.Get(); }

    void Clear(D2D1_COLOR_F color);
    void FillRect(D2D1_RECT_F rc, D2D1_COLOR_F color);
    void FillRoundedRect(D2D1_RECT_F rc, float radius, D2D1_COLOR_F color);
    void DrawRoundedRect(D2D1_RECT_F rc, float radius, D2D1_COLOR_F color, float strokeWidth = 1.0f);
    void DrawLine(D2D1_POINT_2F p1, D2D1_POINT_2F p2, D2D1_COLOR_F color, float strokeWidth = 1.0f);
    void FillCircle(D2D1_POINT_2F center, float radius, D2D1_COLOR_F color);
    void DrawCircle(D2D1_POINT_2F center, float radius, D2D1_COLOR_F color, float strokeWidth = 1.0f);

    // Deep Minimal editorial & tactical primitives
    void DrawDeepMinimalBackdrop(float pulsePhase);
    void DrawHeroArtwork(D2D1_RECT_F rc, float pulsePhase);
    void DrawCornerBrackets(D2D1_RECT_F rc, float len, D2D1_COLOR_F color, float strokeWidth = 1.5f);
    void DrawRegistrationMarks(float x, float yTop, float yBottom);

    void DrawTextStr(
        const std::wstring& text,
        D2D1_RECT_F rc,
        FontStyle style,
        D2D1_COLOR_F color,
        DWRITE_TEXT_ALIGNMENT align = DWRITE_TEXT_ALIGNMENT_LEADING,
        DWRITE_PARAGRAPH_ALIGNMENT valign = DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
        bool wordWrap = false);

    void DrawTextUtf8(
        const std::string& text,
        D2D1_RECT_F rc,
        FontStyle style,
        D2D1_COLOR_F color,
        DWRITE_TEXT_ALIGNMENT align = DWRITE_TEXT_ALIGNMENT_LEADING,
        DWRITE_PARAGRAPH_ALIGNMENT valign = DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
        bool wordWrap = false);

    // Custom visualizations
    void DrawRiskGauge(D2D1_POINT_2F center, float radius, float score0to100, D2D1_COLOR_F accent, const std::string& label);
    void DrawEntropyBars(D2D1_RECT_F rc, const std::vector<double>& bins);

    void PushClip(D2D1_RECT_F rc);
    void PopClip();

private:
    bool EnsureDeviceResources();
    void LoadBackdropBitmap();
    IDWriteTextFormat* GetFont(FontStyle style);

    HWND hwnd_ = nullptr;
    float width_ = 1280.0f;
    float height_ = 800.0f;
    float dpiScale_ = 1.0f;

    Microsoft::WRL::ComPtr<ID2D1Factory> factory_;
    Microsoft::WRL::ComPtr<IDWriteFactory> dwrite_;
    Microsoft::WRL::ComPtr<IWICImagingFactory> wic_;
    Microsoft::WRL::ComPtr<ID2D1HwndRenderTarget> target_;
    Microsoft::WRL::ComPtr<ID2D1SolidColorBrush> brush_;
    Microsoft::WRL::ComPtr<ID2D1Bitmap> backdropBmp_;

    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtHero_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtBrand_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtTitle_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtSection_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtBody_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtBodyBold_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtCaption_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtMono_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtMonoSmall_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> fmtBigScore_;
};

} // namespace nyx
