package ua.mcprotect.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.regex.Pattern;

/** Uses the optional Windows SHA-256 helper, with the same Java digest as a portable fallback. */
public final class NativeIntegrity {
    private static final Pattern SHA256 = Pattern.compile("[0-9a-fA-F]{64}");

    private NativeIntegrity() {
    }

    public static boolean isNativeAvailable() {
        return NativeLibraryLoader.loadOptional("ProtectIntegrity");
    }

    public static String sha256(Path file) throws IOException, GeneralSecurityException {
        if (file == null) {
            throw new IllegalArgumentException("File path must not be null.");
        }
        if (isNativeAvailable()) {
            return sha256File0(file.toAbsolutePath().normalize().toString());
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[64 * 1024];
            int count;
            while ((count = input.read(buffer)) != -1) {
                digest.update(buffer, 0, count);
            }
        }
        return toHex(digest.digest());
    }

    public static boolean verifySha256(Path file, String expectedHex)
            throws IOException, GeneralSecurityException {
        if (file == null || expectedHex == null || !SHA256.matcher(expectedHex).matches()) {
            throw new IllegalArgumentException("A file and a 64-character SHA-256 value are required.");
        }
        if (isNativeAvailable()) {
            return verifyFileSha2560(file.toAbsolutePath().normalize().toString(), expectedHex);
        }
        byte[] expected = expectedHex.toLowerCase(Locale.ROOT).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] actual = sha256(file).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(expected, actual);
    }

    private static native String sha256File0(String absolutePath) throws IOException;

    private static native boolean verifyFileSha2560(String absolutePath, String expectedHex) throws IOException;

    private static String toHex(byte[] bytes) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] encoded = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            encoded[i * 2] = alphabet[value >>> 4];
            encoded[i * 2 + 1] = alphabet[value & 0x0f];
        }
        return new String(encoded);
    }
}
