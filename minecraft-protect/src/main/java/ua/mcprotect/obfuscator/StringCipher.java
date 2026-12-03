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
    private static final int NONCE_PREFIX_BYTES = 8;
    private static final int GCM_TAG_BITS = 128;
    private static final long MAX_NONCE_COUNTER = 0xFFFF_FFFFL;

    private final byte[] key;
    private final byte[] noncePrefix;
    private long nonceCounter;
    private boolean cleared;

    StringCipher(byte[] key, SecureRandom random) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("AES-128 key material must be exactly 16 bytes.");
        }
        if (random == null) {
            throw new IllegalArgumentException("A SecureRandom instance is required.");
        }
        this.key = key.clone();
        this.noncePrefix = new byte[NONCE_PREFIX_BYTES];
        random.nextBytes(this.noncePrefix);
    }

    synchronized EncryptedString encrypt(String value) throws GeneralSecurityException {
        if (cleared) {
            throw new IllegalStateException("String cipher has already been cleared.");
        }
        if (value == null) {
            throw new IllegalArgumentException("String value must not be null.");
        }

        byte[] plaintext = null;
        byte[] nonce = null;
        byte[] encrypted = null;
        try {
            plaintext = value.getBytes(StandardCharsets.UTF_8);
            nonce = nextNonce();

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

    synchronized void clear() {
        if (!cleared) {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(noncePrefix, (byte) 0);
            nonceCounter = 0;
            cleared = true;
        }
    }

    private byte[] nextNonce() throws GeneralSecurityException {
        if (nonceCounter > MAX_NONCE_COUNTER) {
            throw new GeneralSecurityException("AES-GCM nonce space exhausted for this key.");
        }
        byte[] nonce = new byte[NONCE_BYTES];
        System.arraycopy(noncePrefix, 0, nonce, 0, NONCE_PREFIX_BYTES);
        long counter = nonceCounter++;
        for (int index = NONCE_BYTES - 1; index >= NONCE_PREFIX_BYTES; index--) {
            nonce[index] = (byte) counter;
            counter >>>= Byte.SIZE;
        }
        return nonce;
    }

    record EncryptedString(String ciphertext, String nonce) {
    }
}
