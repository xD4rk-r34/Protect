package ua.mcprotect.obfuscator;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Emits a small per-build AES-GCM string decoder into the protected JAR. */
final class StringVaultGenerator implements Opcodes {
    // Keep the ciphertext ceiling aligned with the 40,000-byte source-string
    // limit in MinecraftObfuscator, plus the 16-byte GCM authentication tag.
    private static final int MIN_CIPHERTEXT_BASE64_CHARS = 24;
    private static final int MAX_CIPHERTEXT_BASE64_CHARS = 53_356;
    private static final int NONCE_BASE64_CHARS = 16;

    private StringVaultGenerator() {
    }

    static byte[] create(String internalName, byte[] key, byte[] mask) {
        if (key.length != 16 || mask.length != 16) {
            throw new IllegalArgumentException("String vault key material must be 16 bytes.");
        }
        byte[] encodedKey = new byte[key.length];
        for (int i = 0; i < key.length; i++) {
            encodedKey[i] = (byte) (key[i] ^ mask[i]);
        }

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(V1_8, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, internalName, null, "java/lang/Object", null);
        writer.visitField(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "A", "[B", null, null).visitEnd();
        writer.visitField(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "B", "[B", null, null).visitEnd();
        writer.visitField(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "C",
                "Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/concurrent/ConcurrentHashMap<Ljava/lang/String;Ljava/lang/String;>;", null)
                .visitEnd();

        MethodVisitor initializer = writer.visitMethod(ACC_STATIC, "<clinit>", "()V", null, null);
        initializer.visitCode();
        emitByteArray(initializer, encodedKey);
        initializer.visitFieldInsn(PUTSTATIC, internalName, "A", "[B");
        emitByteArray(initializer, mask);
        initializer.visitFieldInsn(PUTSTATIC, internalName, "B", "[B");
        initializer.visitTypeInsn(NEW, "java/util/concurrent/ConcurrentHashMap");
        initializer.visitInsn(DUP);
        initializer.visitMethodInsn(INVOKESPECIAL, "java/util/concurrent/ConcurrentHashMap", "<init>", "()V", false);
        initializer.visitFieldInsn(PUTSTATIC, internalName, "C", "Ljava/util/concurrent/ConcurrentHashMap;");
        initializer.visitInsn(RETURN);
        initializer.visitMaxs(0, 0);
        initializer.visitEnd();

        MethodVisitor keyMethod = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "k", "()[B", null, null);
        keyMethod.visitCode();
        pushInt(keyMethod, key.length);
        keyMethod.visitIntInsn(NEWARRAY, T_BYTE);
        keyMethod.visitVarInsn(ASTORE, 0);
        for (int i = 0; i < key.length; i++) {
            keyMethod.visitVarInsn(ALOAD, 0);
            pushInt(keyMethod, i);
            keyMethod.visitFieldInsn(GETSTATIC, internalName, "A", "[B");
            pushInt(keyMethod, i);
            keyMethod.visitInsn(BALOAD);
            keyMethod.visitFieldInsn(GETSTATIC, internalName, "B", "[B");
            pushInt(keyMethod, i);
            keyMethod.visitInsn(BALOAD);
            keyMethod.visitInsn(IXOR);
            keyMethod.visitInsn(BASTORE);
        }
        keyMethod.visitVarInsn(ALOAD, 0);
        keyMethod.visitInsn(ARETURN);
        keyMethod.visitMaxs(0, 0);
        keyMethod.visitEnd();

        emitDecryptMethod(writer, internalName);
        writer.visitEnd();
        Arrays.fill(encodedKey, (byte) 0);
        return writer.toByteArray();
    }

    private static void emitDecryptMethod(ClassWriter writer, String owner) {
        MethodVisitor mv = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "d",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", null,
                new String[]{"java/security/GeneralSecurityException"});
        mv.visitCode();

        org.objectweb.asm.Label invalidInput = new org.objectweb.asm.Label();
        org.objectweb.asm.Label validInput = new org.objectweb.asm.Label();
        org.objectweb.asm.Label decrypt = new org.objectweb.asm.Label();

        // Generated call sites use padded Base64, a 12-byte nonce (16 chars),
        // and at most 40,000 plaintext bytes. Reject malformed or oversized
        // arguments before allocating decoded arrays.
        mv.visitVarInsn(ALOAD, 0);
        mv.visitJumpInsn(IFNULL, invalidInput);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitJumpInsn(IFNULL, invalidInput);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        pushInt(mv, MIN_CIPHERTEXT_BASE64_CHARS);
        mv.visitJumpInsn(IF_ICMPLT, invalidInput);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        pushInt(mv, MAX_CIPHERTEXT_BASE64_CHARS);
        mv.visitJumpInsn(IF_ICMPGT, invalidInput);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        pushInt(mv, 3);
        mv.visitInsn(IAND);
        mv.visitJumpInsn(IFNE, invalidInput);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        pushInt(mv, NONCE_BASE64_CHARS);
        mv.visitJumpInsn(IF_ICMPNE, invalidInput);
        mv.visitJumpInsn(GOTO, validInput);

        mv.visitLabel(invalidInput);
        mv.visitTypeInsn(NEW, "java/security/GeneralSecurityException");
        mv.visitInsn(DUP);
        mv.visitLdcInsn("Invalid encrypted string payload.");
        mv.visitMethodInsn(INVOKESPECIAL, "java/security/GeneralSecurityException", "<init>",
                "(Ljava/lang/String;)V", false);
        mv.visitInsn(ATHROW);

        mv.visitLabel(validInput);
        // Include both encoded inputs in the cache identity. The delimiter is
        // outside the Base64 alphabet, so this composite key is unambiguous.
        mv.visitTypeInsn(NEW, "java/lang/StringBuilder");
        mv.visitInsn(DUP);
        mv.visitMethodInsn(INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitIntInsn(BIPUSH, ':');
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(C)Ljava/lang/StringBuilder;", false);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(ASTORE, 10);

        mv.visitFieldInsn(GETSTATIC, owner, "C", "Ljava/util/concurrent/ConcurrentHashMap;");
        mv.visitVarInsn(ALOAD, 10);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/util/concurrent/ConcurrentHashMap", "get",
                "(Ljava/lang/Object;)Ljava/lang/Object;", false);
        mv.visitInsn(DUP);
        mv.visitJumpInsn(IFNULL, decrypt);
        mv.visitTypeInsn(CHECKCAST, "java/lang/String");
        mv.visitInsn(ARETURN);

        mv.visitLabel(decrypt);
        mv.visitInsn(POP);
        mv.visitMethodInsn(INVOKESTATIC, "java/util/Base64", "getDecoder", "()Ljava/util/Base64$Decoder;", false);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/util/Base64$Decoder", "decode", "(Ljava/lang/String;)[B", false);
        mv.visitVarInsn(ASTORE, 2);
        mv.visitVarInsn(ALOAD, 2);
        mv.visitInsn(ARRAYLENGTH);
        pushInt(mv, 16);
        mv.visitJumpInsn(IF_ICMPLE, invalidInput);

        mv.visitMethodInsn(INVOKESTATIC, "java/util/Base64", "getDecoder", "()Ljava/util/Base64$Decoder;", false);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/util/Base64$Decoder", "decode", "(Ljava/lang/String;)[B", false);
        mv.visitVarInsn(ASTORE, 3);
        mv.visitVarInsn(ALOAD, 3);
        mv.visitInsn(ARRAYLENGTH);
        pushInt(mv, 12);
        mv.visitJumpInsn(IF_ICMPNE, invalidInput);

        mv.visitLdcInsn("AES/GCM/NoPadding");
        mv.visitMethodInsn(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/Cipher;", false);
        mv.visitVarInsn(ASTORE, 4);

        // Reconstruct the AES key only for this decrypt operation, then erase
        // the temporary byte array after SecretKeySpec has copied it.
        mv.visitMethodInsn(INVOKESTATIC, owner, "k", "()[B", false);
        mv.visitVarInsn(ASTORE, 9);
        mv.visitTypeInsn(NEW, "javax/crypto/spec/SecretKeySpec");
        mv.visitInsn(DUP);
        mv.visitVarInsn(ALOAD, 9);
        mv.visitLdcInsn("AES");
        mv.visitMethodInsn(INVOKESPECIAL, "javax/crypto/spec/SecretKeySpec", "<init>",
                "([BLjava/lang/String;)V", false);
        mv.visitVarInsn(ASTORE, 5);
        mv.visitVarInsn(ALOAD, 9);
        mv.visitInsn(ICONST_0);
        mv.visitMethodInsn(INVOKESTATIC, "java/util/Arrays", "fill", "([BB)V", false);

        mv.visitTypeInsn(NEW, "javax/crypto/spec/GCMParameterSpec");
        mv.visitInsn(DUP);
        pushInt(mv, 128);
        mv.visitVarInsn(ALOAD, 3);
        mv.visitMethodInsn(INVOKESPECIAL, "javax/crypto/spec/GCMParameterSpec", "<init>", "(I[B)V", false);
        mv.visitVarInsn(ASTORE, 6);

        mv.visitVarInsn(ALOAD, 4);
        mv.visitFieldInsn(GETSTATIC, "javax/crypto/Cipher", "DECRYPT_MODE", "I");
        mv.visitVarInsn(ALOAD, 5);
        mv.visitVarInsn(ALOAD, 6);
        mv.visitMethodInsn(INVOKEVIRTUAL, "javax/crypto/Cipher", "init",
                "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", false);
        mv.visitVarInsn(ALOAD, 4);
        mv.visitVarInsn(ALOAD, 2);
        mv.visitMethodInsn(INVOKEVIRTUAL, "javax/crypto/Cipher", "doFinal", "([B)[B", false);
        mv.visitVarInsn(ASTORE, 7);

        mv.visitTypeInsn(NEW, "java/lang/String");
        mv.visitInsn(DUP);
        mv.visitVarInsn(ALOAD, 7);
        mv.visitFieldInsn(GETSTATIC, "java/nio/charset/StandardCharsets", "UTF_8", "Ljava/nio/charset/Charset;");
        mv.visitMethodInsn(INVOKESPECIAL, "java/lang/String", "<init>",
                "([BLjava/nio/charset/Charset;)V", false);
        mv.visitVarInsn(ASTORE, 8);
        // The String constructor copies the decoded bytes; erase the temporary
        // plaintext buffer while preserving the original interned-String behavior.
        mv.visitVarInsn(ALOAD, 7);
        mv.visitInsn(ICONST_0);
        mv.visitMethodInsn(INVOKESTATIC, "java/util/Arrays", "fill", "([BB)V", false);
        mv.visitVarInsn(ALOAD, 8);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "intern", "()Ljava/lang/String;", false);
        mv.visitVarInsn(ASTORE, 8);

        mv.visitFieldInsn(GETSTATIC, owner, "C", "Ljava/util/concurrent/ConcurrentHashMap;");
        mv.visitVarInsn(ALOAD, 10);
        mv.visitVarInsn(ALOAD, 8);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/util/concurrent/ConcurrentHashMap", "putIfAbsent",
                "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false);
        mv.visitInsn(POP);
        mv.visitVarInsn(ALOAD, 8);
        mv.visitInsn(ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private static void emitByteArray(MethodVisitor mv, byte[] bytes) {
        pushInt(mv, bytes.length);
        mv.visitIntInsn(NEWARRAY, T_BYTE);
        for (int i = 0; i < bytes.length; i++) {
            mv.visitInsn(DUP);
            pushInt(mv, i);
            pushInt(mv, bytes[i]);
            mv.visitInsn(BASTORE);
        }
    }

    private static void pushInt(MethodVisitor mv, int value) {
        if (value >= -1 && value <= 5) {
            mv.visitInsn(ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            mv.visitIntInsn(BIPUSH, value);
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            mv.visitIntInsn(SIPUSH, value);
        } else {
            mv.visitLdcInsn(value);
        }
    }
}
