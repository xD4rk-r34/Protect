package ua.mcprotect.core;

import java.security.GeneralSecurityException;

/** Optional current-Windows-user DPAPI storage for opaque, separately signed license tokens. */
public final class NativeLicenseVault {
    private static final int MAX_TOKEN_BYTES = 64 * 1024;
    private static final int MAX_PROTECTED_TOKEN_BYTES = MAX_TOKEN_BYTES + 4096;

    private NativeLicenseVault() {
    }

    public static boolean isAvailable() {
        return NativeLibraryLoader.loadOptional("ProtectLicenseVault");
    }

    public static byte[] protect(byte[] signedToken) throws GeneralSecurityException {
        validate(signedToken);
        if (!isAvailable()) {
            throw new GeneralSecurityException("Windows DPAPI license storage is not configured.");
        }
        return protect0(signedToken);
    }

    public static byte[] unprotect(byte[] protectedToken) throws GeneralSecurityException {
        if (protectedToken == null || protectedToken.length == 0
                || protectedToken.length > MAX_PROTECTED_TOKEN_BYTES) {
            throw new GeneralSecurityException("Protected license token has an invalid size.");
        }
        if (!isAvailable()) {
            throw new GeneralSecurityException("Windows DPAPI license storage is not configured.");
        }
        return unprotect0(protectedToken);
    }

    private static void validate(byte[] token) throws GeneralSecurityException {
        if (token == null || token.length == 0 || token.length > MAX_TOKEN_BYTES) {
            throw new GeneralSecurityException("License token has an invalid size.");
        }
    }

    private static native byte[] protect0(byte[] signedToken) throws GeneralSecurityException;

    private static native byte[] unprotect0(byte[] protectedToken) throws GeneralSecurityException;
}
