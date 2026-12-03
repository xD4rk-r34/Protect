#include "ProtectNativeApi.h"

#include <Windows.h>
#include <dpapi.h>

#include <cstdint>
#include <cstring>

#pragma comment(lib, "Crypt32.lib")

namespace {
constexpr std::uint32_t kMaxTokenLength = MP_MAX_LICENSE_TOKEN_BYTES;
constexpr std::uint32_t kMaxProtectedTokenLength = MP_MAX_PROTECTED_TOKEN_BYTES;
// Context binding, not a secret. The authenticity of the token must be checked by the caller.
constexpr BYTE kEntropy[] = {
    'M','C','P','r','o','t','e','c','t','-','L','i','c','e','n','s','e','-','v','1'
};

MP_Result transform_token(const std::uint8_t* input, std::uint32_t input_length,
                          std::uint8_t* output, std::uint32_t output_capacity,
                          std::uint32_t* output_length, bool protect) {
    if (output_length != nullptr) *output_length = 0;
    if (input == nullptr || input_length == 0 || output_length == nullptr
        || (output == nullptr && output_capacity != 0)) {
        return MP_INVALID_ARGUMENT;
    }
    if (input_length > (protect ? kMaxTokenLength : kMaxProtectedTokenLength)) {
        return MP_SIZE_LIMIT;
    }
    if (output != nullptr && output_capacity > 0) {
        const auto input_begin = reinterpret_cast<std::uintptr_t>(input);
        const auto output_begin = reinterpret_cast<std::uintptr_t>(output);
        const std::uintptr_t input_end = input_begin + input_length;
        const std::uintptr_t output_end = output_begin + output_capacity;
        if (input_end < input_begin || output_end < output_begin
            || (input_begin < output_end && output_begin < input_end)) {
            return MP_INVALID_ARGUMENT;
        }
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
        if (output_blob.pbData != nullptr) {
            SecureZeroMemory(output_blob.pbData, output_blob.cbData);
            LocalFree(output_blob.pbData);
        }
        return MP_DPAPI_FAILED;
    }

    *output_length = output_blob.cbData;
    if (output == nullptr || output_capacity < output_blob.cbData) {
        SecureZeroMemory(output_blob.pbData, output_blob.cbData);
        LocalFree(output_blob.pbData);
        return MP_BUFFER_TOO_SMALL;
    }
    std::memcpy(output, output_blob.pbData, output_blob.cbData);
    SecureZeroMemory(output_blob.pbData, output_blob.cbData);
    LocalFree(output_blob.pbData);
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
