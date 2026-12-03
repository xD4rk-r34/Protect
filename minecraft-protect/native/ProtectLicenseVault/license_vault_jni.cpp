#include "ProtectNativeApi.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <jni.h>

#include <limits>
#include <vector>

namespace {
void throw_security(JNIEnv* env, const char* message) {
    jclass exception = env->FindClass("java/security/GeneralSecurityException");
    if (exception != nullptr) {
        env->ThrowNew(exception, message);
    }
}

jbyteArray transform(JNIEnv* env, jbyteArray token, bool protect) {
    if (token == nullptr) {
        throw_security(env, "License token is missing.");
        return nullptr;
    }
    const jsize length = env->GetArrayLength(token);
    const jsize limit = protect
        ? static_cast<jsize>(MP_MAX_LICENSE_TOKEN_BYTES)
        : static_cast<jsize>(MP_MAX_PROTECTED_TOKEN_BYTES);
    if (length <= 0 || length > limit) {
        throw_security(env, "License token has an invalid size.");
        return nullptr;
    }

    std::vector<std::uint8_t> input(static_cast<std::size_t>(length));
    env->GetByteArrayRegion(token, 0, length, reinterpret_cast<jbyte*>(input.data()));
    if (env->ExceptionCheck()) {
        SecureZeroMemory(input.data(), input.size());
        return nullptr;
    }

    std::vector<std::uint8_t> output(MP_MAX_PROTECTED_TOKEN_BYTES);
    std::uint32_t output_length = 0;
    const std::uint32_t input_length = static_cast<std::uint32_t>(input.size());
    const MP_Result result = protect
        ? MP_ProtectLicenseToken(input.data(), input_length, output.data(),
                                 static_cast<std::uint32_t>(output.size()), &output_length)
        : MP_UnprotectLicenseToken(input.data(), input_length, output.data(),
                                   static_cast<std::uint32_t>(output.size()), &output_length);
    SecureZeroMemory(input.data(), input.size());
    if (result != MP_OK || output_length == 0
        || output_length > static_cast<std::uint32_t>(std::numeric_limits<jsize>::max())) {
        SecureZeroMemory(output.data(), output.size());
        throw_security(env, protect ? "Could not protect the license token for this Windows user."
                                    : "Could not unlock the license token for this Windows user.");
        return nullptr;
    }

    jbyteArray result_array = env->NewByteArray(static_cast<jsize>(output_length));
    if (result_array == nullptr) {
        SecureZeroMemory(output.data(), output.size());
        return nullptr;
    }
    env->SetByteArrayRegion(result_array, 0, static_cast<jsize>(output_length),
                            reinterpret_cast<const jbyte*>(output.data()));
    SecureZeroMemory(output.data(), output.size());
    if (env->ExceptionCheck()) return nullptr;
    return result_array;
}
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    if (vm == nullptr) return JNI_ERR;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_8) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_8;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_ua_mcprotect_core_NativeLicenseVault_protect0(JNIEnv* env, jclass, jbyteArray token) {
    return transform(env, token, true);
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_ua_mcprotect_core_NativeLicenseVault_unprotect0(JNIEnv* env, jclass, jbyteArray token) {
    return transform(env, token, false);
}
