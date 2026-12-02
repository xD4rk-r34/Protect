package ua.mcprotect.obfuscator;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

final class StringCipher {
    private final byte[] key;
    private final SecureRandom random;

    StringCipher(byte[] key, SecureRandom random) {
        this.key = key.clone();
        this.random = random;
    }

    EncryptedString encrypt(String value) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        return new EncryptedString(Base64.getEncoder().encodeToString(encrypted),
                Base64.getEncoder().encodeToString(nonce));
    }

    void clear() {
        java.util.Arrays.fill(key, (byte) 0);
    }

    record EncryptedString(String ciphertext, String nonce) {
    }
}
