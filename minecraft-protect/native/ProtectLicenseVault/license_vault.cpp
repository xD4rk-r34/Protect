#include "ProtectNativeApi.h"

#include <Windows.h>
#include <dpapi.h>

#include <cstdint>
#include <cstring>

#pragma comment(lib, "Crypt32.lib")

namespace {
constexpr std::uint32_t kMaxTokenLength = MP_MAX_LICENSE_TOKEN_BYTES;
constexpr std::uint32_t kMaxProtectedTokenLength = MP_MAX_PROTECTED_TOKEN_BYTES;
// Context binding, not a secret. The caller still has to verify the token.
constexpr BYTE kEntropy[] = {
    'M','C','P','r','o','t','e','c','t','-','L','i','c','e','n','s','e','-','v','1'
};

// Buffer contract, unchanged result codes:
// output_length is required. A null input, an empty input, or a null output
// paired with a non-zero capacity is MP_INVALID_ARGUMENT.
// output == nullptr and output_capacity == 0 asks for the size. A non-null
// output shorter than the DPAPI result does too. Both return
// MP_BUFFER_TOO_SMALL, store the required size, and do not write a token.
// Input, output, and the output_length object must not overlap. Overlap is
// MP_INVALID_ARGUMENT and nothing is written. Every other result stores a
// length when output_length does not overlap those buffers: zero after
// MP_INVALID_ARGUMENT, MP_SIZE_LIMIT, or MP_DPAPI_FAILED, and the written
// byte count after MP_OK. Caller buffers are left unchanged unless the
// result is MP_OK.
bool ranges_overlap(std::uintptr_t left, std::size_t left_length,
                    std::uintptr_t right, std::size_t right_length) {
    if (left_length == 0 || right_length == 0) return false;
    if (left_length > UINTPTR_MAX - left || right_length > UINTPTR_MAX - right) return true;
    return left < right + right_length && right < left + left_length;
}

bool length_overlaps(const std::uint32_t* output_length, const std::uint8_t* input,
                     std::uint32_t input_length, const std::uint8_t* output,
                     std::uint32_t output_capacity) {
    const auto length_at = reinterpret_cast<std::uintptr_t>(output_length);
    const auto input_at = reinterpret_cast<std::uintptr_t>(input);
    if (ranges_overlap(length_at, sizeof(*output_length), input_at, input_length)) return true;
    if (output == nullptr || output_capacity == 0) return false;
    return ranges_overlap(length_at, sizeof(*output_length),
                          reinterpret_cast<std::uintptr_t>(output), output_capacity);
}

bool length_overlaps_output(const std::uint32_t* output_length, const std::uint8_t* output,
                            std::uint32_t output_capacity) {
    if (output == nullptr || output_capacity == 0) return false;
    return ranges_overlap(reinterpret_cast<std::uintptr_t>(output_length), sizeof(*output_length),
                          reinterpret_cast<std::uintptr_t>(output), output_capacity);
}

// CryptProtectData / CryptUnprotectData allocate the output with LocalAlloc.
// The description out-parameter is not requested, so there is no second allocation.
// The entropy blob points at static bytes and must not be freed.
bool release_output_blob(DATA_BLOB& blob) {
    if (blob.pbData == nullptr) {
        blob.cbData = 0;
        return true;
    }
    BYTE* data = blob.pbData;
    const DWORD claimed = blob.cbData;
    blob.pbData = nullptr;
    blob.cbData = 0;

    SIZE_T wipe = 0;
    const SIZE_T allocated = LocalSize(data);
    if (allocated > 0) {
        wipe = allocated;
    } else if (claimed > 0 && claimed <= kMaxProtectedTokenLength) {
        wipe = claimed;
    }
    if (wipe > 0) SecureZeroMemory(data, wipe);
    return LocalFree(data) == nullptr;
}

MP_Result transform_token(const std::uint8_t* input, std::uint32_t input_length,
                          std::uint8_t* output, std::uint32_t output_capacity,
                          std::uint32_t* output_length, bool protect) {
    if (output_length == nullptr) return MP_INVALID_ARGUMENT;
    const bool input_usable = input != nullptr && input_length > 0;
    const bool length_overlap = input_usable
        ? length_overlaps(output_length, input, input_length, output, output_capacity)
        : length_overlaps_output(output_length, output, output_capacity);
    const bool buffers_overlap = input_usable && output != nullptr && output_capacity > 0
        && ranges_overlap(reinterpret_cast<std::uintptr_t>(input), input_length,
                          reinterpret_cast<std::uintptr_t>(output), output_capacity);
    if (buffers_overlap || length_overlap) return MP_INVALID_ARGUMENT;

    *output_length = 0;
    if (!input_usable || (output == nullptr && output_capacity != 0)) return MP_INVALID_ARGUMENT;
    if (input_length > (protect ? kMaxTokenLength : kMaxProtectedTokenLength)) {
        return MP_SIZE_LIMIT;
    }

    DATA_BLOB input_blob{};
    input_blob.cbData = input_length;
    input_blob.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(input));
    DATA_BLOB entropy{};
    entropy.cbData = static_cast<DWORD>(sizeof(kEntropy));
    entropy.pbData = const_cast<BYTE*>(kEntropy);
    DATA_BLOB output_blob{};

    const BOOL succeeded = protect
        ? CryptProtectData(&input_blob, L"Minecraft Protect license cache v1", &entropy,
                           nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output_blob)
        : CryptUnprotectData(&input_blob, nullptr, &entropy, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &output_blob);
    const std::uint32_t max_output = protect ? kMaxProtectedTokenLength : kMaxTokenLength;
    if (!succeeded || output_blob.pbData == nullptr || output_blob.cbData == 0
        || output_blob.cbData > max_output) {
        release_output_blob(output_blob);
        return MP_DPAPI_FAILED;
    }

    const DWORD produced = output_blob.cbData;
    if (output == nullptr || output_capacity < produced) {
        if (!release_output_blob(output_blob)) return MP_DPAPI_FAILED;
        *output_length = produced;
        return MP_BUFFER_TOO_SMALL;
    }
    std::memcpy(output, output_blob.pbData, produced);
    if (!release_output_blob(output_blob)) {
        SecureZeroMemory(output, produced);
        return MP_DPAPI_FAILED;
    }
    *output_length = produced;
    return MP_OK;
}
}

MP_Result __cdecl MP_ProtectLicenseToken(const std::uint8_t* input, std::uint32_t input_length,
                                          std::uint8_t* output, std::uint32_t output_capacity,
                                          std::uint32_t* output_length) {
    return transform_token(input, input_length, output, output_capacity, output_length, true);
}

MP_Result __cdecl MP_UnprotectLicenseToken(const std::uint8_t* input, std::uint32_t input_length,
                                            std::uint8_t* output, std::uint32_t output_capacity,
                                            std::uint32_t* output_length) {
    return transform_token(input, input_length, output, output_capacity, output_length, false);
}
