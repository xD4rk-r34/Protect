#include "ProtectNativeApi.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <jni.h>

#include <array>
#include <new>
#include <string>

namespace {
void throw_io(JNIEnv* env, const char* message) {
    jclass exception = env->FindClass("java/io/IOException");
    if (exception != nullptr) {
        env->ThrowNew(exception, message);
    }
}

class ReleasedString final {
public:
    ReleasedString(JNIEnv* env, jstring value) : env_(env), value_(value), chars_(nullptr) {
        if (env_ != nullptr && value_ != nullptr) {
            chars_ = env_->GetStringChars(value_, nullptr);
        }
    }
    ~ReleasedString() {
        if (chars_ != nullptr) {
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
    const jsize length = env->GetStringLength(java_path);
    ReleasedString characters(env, java_path);
    if (characters.get() == nullptr) return false;
    try {
        path.assign(reinterpret_cast<const wchar_t*>(characters.get()), static_cast<std::size_t>(length));
    } catch (const std::bad_alloc&) {
        throw_io(env, "Native integrity check could not read the path.");
        return false;
    }
    return true;
}
}

extern "C" JNIEXPORT jstring JNICALL
Java_ua_mcprotect_core_NativeIntegrity_sha256File0(JNIEnv* env, jclass, jstring java_path) {
    if (java_path == nullptr) {
        throw_io(env, "Native integrity check received an empty path.");
        return nullptr;
    }
    std::wstring path;
    if (!copy_path(env, java_path, path)) return nullptr;
    if (path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received an invalid path.");
        return nullptr;
    }

    std::array<char, MP_SHA256_HEX_CAPACITY> digest{};
    const MP_Result result = MP_Sha256FileW(path.c_str(), digest.data(),
                                            static_cast<std::uint32_t>(digest.size()));
    if (result != MP_OK) {
        SecureZeroMemory(digest.data(), digest.size());
        throw_io(env, "Native SHA-256 file verification failed.");
        return nullptr;
    }
    jstring encoded = env->NewStringUTF(digest.data());
    SecureZeroMemory(digest.data(), digest.size());
    return encoded;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_ua_mcprotect_core_NativeIntegrity_verifyFileSha2560(
    JNIEnv* env, jclass, jstring java_path, jstring java_expected) {
    if (java_path == nullptr || java_expected == nullptr) {
        throw_io(env, "Native integrity check received incomplete input.");
        return JNI_FALSE;
    }
    std::wstring path;
    if (!copy_path(env, java_path, path)) return JNI_FALSE;
    const jsize expected_length = env->GetStringLength(java_expected);
    if (expected_length != static_cast<jsize>(MP_SHA256_HEX_LENGTH)
        || path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received invalid input.");
        return JNI_FALSE;
    }
    ReleasedString expected_characters(env, java_expected);
    if (expected_characters.get() == nullptr) return JNI_FALSE;
    std::array<char, MP_SHA256_HEX_LENGTH> expected{};
    bool ascii = true;
    for (jsize i = 0; i < expected_length; ++i) {
        if (expected_characters.get()[i] > 0x7f) {
            ascii = false;
            break;
        }
        expected[static_cast<std::size_t>(i)] = static_cast<char>(expected_characters.get()[i]);
    }
    if (!ascii) {
        SecureZeroMemory(expected.data(), expected.size());
        throw_io(env, "Native integrity check received a non-ASCII digest.");
        return JNI_FALSE;
    }

    const MP_Result result = MP_VerifyFileSha256W(path.c_str(), expected.data(),
                                                   static_cast<std::uint32_t>(expected.size()));
    SecureZeroMemory(expected.data(), expected.size());
    if (result == MP_OK) return JNI_TRUE;
    if (result == MP_HASH_MISMATCH) return JNI_FALSE;
    throw_io(env, "Native SHA-256 verification could not read or validate the file.");
    return JNI_FALSE;
}
