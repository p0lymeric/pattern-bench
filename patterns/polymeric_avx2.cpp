// Source remote: https://github.com/p0lymeric/mewgenics_analysis/blob/3da0a0b4fa0ffdace7c914ba0cb5dd4905b991dc/cpp/amoeba/utilities/signature.hpp

// A slightly messier SIMD pattern searcher implementation.
//
// polymeric 2026
// MIT License

#include "pattern_entry.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(_M_AMD64) || defined(__i386__) || defined(_M_IX86)

#include "polymeric_signature.hpp"

struct polymeric_avx2_scanner : pattern_scanner
{
    virtual std::vector<const byte*> Scan(
        const byte* pattern, const char* mask, const byte* data, size_t length) const override
    {
        auto sig = PatternDescriptor::make(MakeCompactHexPattern(pattern, mask));

        std::vector<const byte*> matches;
        sig.find_callback((uint8_t *)(data), length, [&](uint8_t *result) -> bool {
            matches.push_back(reinterpret_cast<const byte*>(result));
            return true;
        });
        return matches;
    }

    virtual const char* GetName() const override
    {
        return "polymeric (AVX2)";
    }
};

REGISTER_PATTERN(polymeric_avx2_scanner);

#endif
