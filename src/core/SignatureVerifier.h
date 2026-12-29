#pragma once

#include "core/Types.h"
#include <string>

namespace nyx {

class SignatureVerifier {
public:
    // Verifies Authenticode digital signature (embedded or Windows catalog) via WinTrust
    // and extracts signer certificate details via Crypt32.
    static SignatureInfo VerifyFile(const std::wstring& filePath);
};

} // namespace nyx
