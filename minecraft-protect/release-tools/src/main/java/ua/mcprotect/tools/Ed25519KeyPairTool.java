package ua.mcprotect.tools;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

/** Offline release utility. Keep the generated private key out of the project and release payload. */
public final class Ed25519KeyPairTool {
    private Ed25519KeyPairTool() {
    }

    public static void main(String[] args) {
        try {
            if (args.length != 1) {
                throw new IllegalArgumentException("Usage: Ed25519KeyPairTool <private-key-output.p8>");
            }
            Path privateKeyPath = Path.of(args[0]).toAbsolutePath().normalize();
            if (Files.exists(privateKeyPath)) {
                throw new IllegalArgumentException("Refusing to overwrite an existing private key file.");
            }
            Path parent = privateKeyPath.getParent();
            if (parent == null) {
                throw new IllegalArgumentException("Private key output must have a parent directory.");
            }
            Files.createDirectories(parent);

            KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
            KeyPair keyPair = generator.generateKeyPair();
            Files.write(privateKeyPath, keyPair.getPrivate().getEncoded(),
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

            String publicKey = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
            System.out.println("Public key (Base64 X.509). Pin this value in PinnedEd25519Key:");
            System.out.println(publicKey);
            System.out.println("Private key saved separately. Keep it offline and never distribute it.");
        } catch (Exception e) {
            System.err.println("ERROR: " + e.getMessage());
            System.exit(2);
        }
    }
}
