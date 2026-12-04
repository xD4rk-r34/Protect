#include "ProtectNativeApi.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <jni.h>

#include <array>
#include <string>

namespace {
void throw_io(JNIEnv* env, const char* message) {
    if (env == nullptr || env->ExceptionCheck()) return;
    jclass exception = env->FindClass("java/io/IOException");
    if (exception == nullptr || env->ExceptionCheck()) return;
    env->ThrowNew(exception, message);
}

const char* failure_message(MP_Result result) {
    switch (result) {
    case MP_INVALID_ARGUMENT:
        return "Native SHA-256 received an invalid path.";
    case MP_UNSUPPORTED_FILE:
        return "Native SHA-256 requires a regular file, not a directory or reparse point.";
    case MP_FILE_OPEN_FAILED:
        return "Native SHA-256 could not open the file.";
    case MP_CRYPTO_FAILED:
        return "Native SHA-256 could not hash the file.";
    default:
        return "Native SHA-256 file verification failed.";
    }
}

class ReleasedString final {
public:
    ReleasedString(JNIEnv* env, jstring value) : env_(env), value_(value), chars_(nullptr) {
        if (env_ != nullptr && value_ != nullptr && !env_->ExceptionCheck()) {
            chars_ = env_->GetStringChars(value_, nullptr);
        }
    }
    ~ReleasedString() {
        if (chars_ != nullptr && env_ != nullptr) {
            env_->ReleaseStringChars(value_, chars_);
        }
    }
    ReleasedString(const ReleasedString&) = delete;
    ReleasedString& operator=(const ReleasedString&) = delete;
    const jchar* get() const { return chars_; }

private:
    JNIEnv* env_;
    jstring value_;
    const jchar* chars_;
};

bool copy_path(JNIEnv* env, jstring java_path, std::wstring& path) {
    if (env->ExceptionCheck()) return false;
    const jsize length = env->GetStringLength(java_path);
    if (env->ExceptionCheck() || length < 0) return false;
    bool copy_failed = false;
    {
        ReleasedString characters(env, java_path);
        if (characters.get() == nullptr || env->ExceptionCheck()) return false;
        try {
            path.assign(reinterpret_cast<const wchar_t*>(characters.get()), static_cast<std::size_t>(length));
        } catch (...) {
            copy_failed = true;
        }
    }
    if (copy_failed) {
        throw_io(env, "Native integrity check could not allocate memory for the path.");
        return false;
    }
    return true;
}

jstring sha256_file(JNIEnv* env, jstring java_path) {
    if (env == nullptr || env->ExceptionCheck()) return nullptr;
    if (java_path == nullptr) {
        throw_io(env, "Native integrity check received an invalid path.");
        return nullptr;
    }
    std::wstring path;
    if (!copy_path(env, java_path, path) || env->ExceptionCheck()) return nullptr;
    if (path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received an invalid path.");
        return nullptr;
    }

    std::array<char, MP_SHA256_HEX_CAPACITY> digest{};
    const MP_Result result = MP_Sha256FileW(path.c_str(), digest.data(),
                                            static_cast<std::uint32_t>(digest.size()));
    if (result != MP_OK || env->ExceptionCheck()) {
        SecureZeroMemory(digest.data(), digest.size());
        throw_io(env, failure_message(result));
        return nullptr;
    }
    jstring encoded = env->NewStringUTF(digest.data());
    SecureZeroMemory(digest.data(), digest.size());
    if (encoded == nullptr || env->ExceptionCheck()) return nullptr;
    return encoded;
}

jboolean verify_file(JNIEnv* env, jstring java_path, jstring java_expected) {
    if (env == nullptr || env->ExceptionCheck()) return JNI_FALSE;
    if (java_path == nullptr || java_expected == nullptr) {
        throw_io(env, "Native integrity check received incomplete input.");
        return JNI_FALSE;
    }
    std::wstring path;
    if (!copy_path(env, java_path, path) || env->ExceptionCheck()) return JNI_FALSE;
    const jsize expected_length = env->GetStringLength(java_expected);
    if (env->ExceptionCheck()) return JNI_FALSE;
    if (expected_length != static_cast<jsize>(MP_SHA256_HEX_LENGTH)
        || path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received invalid input.");
        return JNI_FALSE;
    }

    std::array<char, MP_SHA256_HEX_LENGTH> expected{};
    bool ascii = true;
    {
        ReleasedString expected_characters(env, java_expected);
        if (expected_characters.get() == nullptr || env->ExceptionCheck()) return JNI_FALSE;
        for (jsize i = 0; i < expected_length; ++i) {
            if (expected_characters.get()[i] > 0x7f) {
                ascii = false;
                break;
            }
            expected[static_cast<std::size_t>(i)] = static_cast<char>(expected_characters.get()[i]);
        }
    }
    if (!ascii) {
        SecureZeroMemory(expected.data(), expected.size());
        throw_io(env, "Native integrity check received a non-ASCII digest.");
        return JNI_FALSE;
    }

    const MP_Result result = MP_VerifyFileSha256W(path.c_str(), expected.data(),
                                                   static_cast<std::uint32_t>(expected.size()));
    SecureZeroMemory(expected.data(), expected.size());
    if (env->ExceptionCheck()) return JNI_FALSE;
    if (result == MP_OK) return JNI_TRUE;
    if (result == MP_HASH_MISMATCH) return JNI_FALSE;
    throw_io(env, failure_message(result));
    return JNI_FALSE;
}
}

extern "C" JNIEXPORT jstring JNICALL
Java_ua_mcprotect_core_NativeIntegrity_sha256File0(JNIEnv* env, jclass, jstring java_path) {
    try {
        return sha256_file(env, java_path);
    } catch (...) {
        if (env != nullptr && !env->ExceptionCheck()) {
            throw_io(env, "Native SHA-256 failed unexpectedly.");
        }
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_ua_mcprotect_core_NativeIntegrity_verifyFileSha2560(
    JNIEnv* env, jclass, jstring java_path, jstring java_expected) {
    try {
        return verify_file(env, java_path, java_expected);
    } catch (...) {
        if (env != nullptr && !env->ExceptionCheck()) {
            throw_io(env, "Native SHA-256 failed unexpectedly.");
        }
        return JNI_FALSE;
    }
}
