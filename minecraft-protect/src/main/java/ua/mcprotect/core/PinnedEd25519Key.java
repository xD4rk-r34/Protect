package ua.mcprotect.core;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Loads the release verification key compiled into the trusted project build. */
public final class PinnedEd25519Key {
    // Replace this placeholder with the release public key's Base64-encoded X.509 bytes.
    private static final String PUBLIC_KEY_X509_BASE64 = "REPLACE_WITH_RELEASE_PUBLIC_KEY";

    private PinnedEd25519Key() {
    }

    public static PublicKey load() throws GeneralSecurityException {
        if (PUBLIC_KEY_X509_BASE64.startsWith("REPLACE_")) {
            throw new GeneralSecurityException("Release verification key has not been configured.");
        }
        byte[] encoded = Base64.getDecoder().decode(PUBLIC_KEY_X509_BASE64);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
    }
}
