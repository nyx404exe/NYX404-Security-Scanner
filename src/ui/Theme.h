#pragma once

#include "core/Types.h"
#include <d2d1.h>

namespace nyx::theme {

inline constexpr D2D1_COLOR_F Rgba(uint32_t hex, float alpha = 1.0f) {
    return D2D1_COLOR_F{
        ((hex >> 16) & 0xFF) / 255.0f,
        ((hex >> 8) & 0xFF) / 255.0f,
        (hex & 0xFF) / 255.0f,
        alpha
    };
}

// DEEP MINIMAL Palette — Extracted directly from the Silver-Ash Fog & Ink-Black Artwork
inline constexpr D2D1_COLOR_F kBg           = Rgba(0xCFD2D6); // Silver-ash fog canvas
inline constexpr D2D1_COLOR_F kBgDarkMist   = Rgba(0xB4B8BD); // Deeper peripheral mist
inline constexpr D2D1_COLOR_F kSidebar      = Rgba(0xC6C9CE, 0.90f);
inline constexpr D2D1_COLOR_F kCard         = Rgba(0xE6E8EB, 0.84f); // Frosted bone-ash surface
inline constexpr D2D1_COLOR_F kCardHover    = Rgba(0xF1F2F4, 0.94f);
inline constexpr D2D1_COLOR_F kCardAlt      = Rgba(0xDCDFE3, 0.88f);
inline constexpr D2D1_COLOR_F kBorder       = Rgba(0x0E0F12, 0.16f); // Architectural slate hairline
inline constexpr D2D1_COLOR_F kBorderBright = Rgba(0x0E0F12, 0.42f);
inline constexpr D2D1_COLOR_F kHairline     = Rgba(0x0E0F12, 0.18f);

// Stark Ink-Black & Bone-White Editorial Pair
inline constexpr D2D1_COLOR_F kInk          = Rgba(0x0E0F12); // Primary ink-black text & solid buttons
inline constexpr D2D1_COLOR_F kInkHover     = Rgba(0x23262D);
inline constexpr D2D1_COLOR_F kWhite        = Rgba(0xF6F7F9); // Pure bone white (for text on ink buttons)
inline constexpr D2D1_COLOR_F kAsh          = Rgba(0x2A2D34); // Strong charcoal subheads
inline constexpr D2D1_COLOR_F kTextSec      = Rgba(0x464A54); // Secondary body copy
inline constexpr D2D1_COLOR_F kTextMuted    = Rgba(0x6C717C); // Muted metadata / indices

// Surgical Crimson & Risk Signal Palette (high-contrast on light silver-ash)
inline constexpr D2D1_COLOR_F kRed          = Rgba(0xB91C1C); // Surgical threat crimson
inline constexpr D2D1_COLOR_F kRedBright    = Rgba(0xDC2626);
inline constexpr D2D1_COLOR_F kRedDark      = Rgba(0x7F1D1D);
inline constexpr D2D1_COLOR_F kRedGlow      = Rgba(0xB91C1C, 0.12f);

inline constexpr D2D1_COLOR_F kClean        = Rgba(0x047857); // Deep emerald
inline constexpr D2D1_COLOR_F kLow          = Rgba(0x0369A1); // Deep steel blue
inline constexpr D2D1_COLOR_F kMedium       = Rgba(0xB45309); // Deep burnt amber
inline constexpr D2D1_COLOR_F kHigh         = Rgba(0xB91C1C); // Deep crimson
inline constexpr D2D1_COLOR_F kUnknown      = Rgba(0x525760); // Slate

inline D2D1_COLOR_F RiskColor(RiskLevel lvl) {
    switch (lvl) {
        case RiskLevel::Clean:   return kClean;
        case RiskLevel::Low:     return kLow;
        case RiskLevel::Medium:  return kMedium;
        case RiskLevel::High:    return kHigh;
        default:                 return kUnknown;
    }
}

inline D2D1_COLOR_F SeverityColor(IndicatorSeverity sev) {
    switch (sev) {
        case IndicatorSeverity::Critical: return kHigh;
        case IndicatorSeverity::High:     return kRedBright;
        case IndicatorSeverity::Medium:   return kMedium;
        case IndicatorSeverity::Low:      return kLow;
        default:                          return kTextSec;
    }
}

} // namespace nyx::theme
