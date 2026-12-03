package ua.mcprotect.obfuscator;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

final class StringCipher {
    private static final int KEY_BYTES = 16;
    private static final int NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final byte[] key;
    private final SecureRandom random;

    StringCipher(byte[] key, SecureRandom random) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("AES-128 key material must be exactly 16 bytes.");
        }
        if (random == null) {
            throw new IllegalArgumentException("A SecureRandom instance is required.");
        }
        this.key = key.clone();
        this.random = random;
    }

    EncryptedString encrypt(String value) throws GeneralSecurityException {
        if (value == null) {
            throw new IllegalArgumentException("String value must not be null.");
        }

        byte[] plaintext = null;
        byte[] nonce = null;
        byte[] encrypted = null;
        try {
            plaintext = value.getBytes(StandardCharsets.UTF_8);
            nonce = new byte[NONCE_BYTES];
            random.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            encrypted = cipher.doFinal(plaintext);

            Base64.Encoder encoder = Base64.getEncoder();
            return new EncryptedString(encoder.encodeToString(encrypted), encoder.encodeToString(nonce));
        } finally {
            // Best-effort cleanup of transient build-time material. The source
            // String and provider-owned key copies cannot be erased here.
            if (plaintext != null) Arrays.fill(plaintext, (byte) 0);
            if (nonce != null) Arrays.fill(nonce, (byte) 0);
            if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
        }
    }

    void clear() {
        Arrays.fill(key, (byte) 0);
    }

    record EncryptedString(String ciphertext, String nonce) {
    }
}
