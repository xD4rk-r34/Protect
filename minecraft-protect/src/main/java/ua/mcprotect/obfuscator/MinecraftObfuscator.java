package ua.mcprotect.obfuscator;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.DigestInputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.regex.Pattern;

/** Custom, Minecraft-metadata-aware bytecode transformation pipeline. */
final class MinecraftObfuscator implements Opcodes {
    private static final int MAX_CLASS_BYTES = 64 * 1024 * 1024;
    private static final int MAX_TEXT_RESOURCE_BYTES = 1_048_576;
    private static final int MAX_RESOURCE_SCAN_BYTES = 16 * 1024 * 1024;
    private static final Pattern TEXT_RESOURCE = Pattern.compile(
            "(?i).+\\.(json|toml|properties|cfg|txt|ya?ml|xml|mcmeta|lang|accesswidener|refmap)$");
    private static final Set<String> SERIALIZATION_HOOKS = Set.of(
            "serialVersionUID", "serialPersistentFields", "readObject", "writeObject",
            "readObjectNoData", "readResolve", "writeReplace");
    private static final String MIXIN_ANNOTATION = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final String FORGE_MOD_ANNOTATION = "Lnet/minecraftforge/fml/common/Mod;";
    private static final String NEOFORGE_MOD_ANNOTATION = "Lnet/neoforged/fml/common/Mod;";
    private static final String KOTLIN_METADATA_ANNOTATION = "Lkotlin/Metadata;";

    Result protect(Path inputArgument, Path outputArgument, Path mappingArgument, Path keepFile)
            throws IOException, GeneralSecurityException {
        Path input = inputArgument.toRealPath();
        Path output = outputArgument.toAbsolutePath().normalize();
        Path mapping = mappingArgument.toAbsolutePath().normalize();
        if (!Files.isRegularFile(input)) {
            throw new IOException("Input is not a regular JAR file.");
        }
        if (input.equals(output) || output.equals(mapping) || input.equals(mapping)) {
            throw new IOException("Input JAR, output JAR, and private mapping must be different paths.");
        }
        if (Files.exists(output) || Files.exists(mapping)) {
            throw new IOException("Output or mapping already exists; choose fresh paths.");
        }

        Path outputParent = output.getParent();
        Path mapParent = mapping.getParent();
        if (outputParent == null || mapParent == null) {
            throw new IOException("Output JAR and mapping must have parent directories.");
        }
        Files.createDirectories(outputParent);
        Files.createDirectories(mapParent);

        SecureRandom random = new SecureRandom();
        byte[] nameKey = new byte[32];
        byte[] stringKey = new byte[16];
        byte[] keyMask = new byte[16];
        random.nextBytes(nameKey);
        random.nextBytes(stringKey);
        random.nextBytes(keyMask);
        StringCipher stringCipher = new StringCipher(stringKey, random);
        Path tempJar = null;
        Path tempMap = null;
        try {
            Analysis analysis = analyze(input, keepFile);
            NameMaps nameMaps = createNameMaps(analysis.classes(), analysis.stringReferences(),
                    analysis.resourceTexts(), analysis.entryNames(), nameKey);
            Set<String> plannedEntries = new HashSet<>(analysis.entryNames());
            for (String mappedClass : nameMaps.classNames().values()) {
                plannedEntries.add(mappedClass + ".class");
            }
            String helperName = chooseVaultName(plannedEntries, random);
            String helperEntry = helperName + ".class";
            tempJar = output.resolveSibling(output.getFileName() + "." + randomId(random) + ".tmp");
            tempMap = mapping.resolveSibling(mapping.getFileName() + "." + randomId(random) + ".tmp");

            int encryptedStrings = 0;
            int unencryptedLargeStrings = 0;
            int processedClasses = 0;
            Set<String> expectedClasses = new HashSet<>();
            Map<String, String> preservedResourceHashes = new LinkedHashMap<>();
            try (JarFile jar = new JarFile(input.toFile(), false);
                 JarOutputStream jarOut = new JarOutputStream(Files.newOutputStream(tempJar,
                         StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE))) {
                Enumeration<JarEntry> entries = jar.entries();
                Set<String> emitted = new HashSet<>();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    String name = entry.getName();
                    if (isOldSignature(name) || name.equalsIgnoreCase("META-INF/INDEX.LIST")) {
                        continue;
                    }

                    boolean classEntry = name.endsWith(".class");
                    byte[] transformedClass = null;
                    String outputName = name;
                    if (classEntry) {
                        if (name.startsWith("META-INF/versions/")) {
                            throw new IOException("Multi-release JARs are not supported by this Protect build.");
                        }
                        byte[] original = readBounded(jar.getInputStream(entry), MAX_CLASS_BYTES, name);
                        TransformResult transformed = transformClass(original, nameMaps, stringCipher, helperName);
                        transformedClass = transformed.bytes();
                        outputName = transformed.className() + ".class";
                        expectedClasses.add(outputName);
                        encryptedStrings += transformed.encryptedStrings();
                        unencryptedLargeStrings += transformed.unencryptedLargeStrings();
                        processedClasses++;
                    }
                    if (!emitted.add(outputName)) {
                        throw new IOException("Obfuscated JAR has a duplicate output entry: " + outputName);
                    }

                    JarEntry outputEntry = new JarEntry(outputName);
                    if (entry.getTime() >= 0) {
                        outputEntry.setTime(entry.getTime());
                    }
                    if (entry.getComment() != null) {
                        outputEntry.setComment(entry.getComment());
                    }
                    jarOut.putNextEntry(outputEntry);
                    if (classEntry) {
                        jarOut.write(transformedClass);
                    } else {
                        MessageDigest digest = MessageDigest.getInstance("SHA-256");
                        try (InputStream resource = new DigestInputStream(jar.getInputStream(entry), digest)) {
                            resource.transferTo(jarOut);
                        }
                        preservedResourceHashes.put(outputName, toHex(digest.digest(), 32));
                    }
                    jarOut.closeEntry();
                }

                if (processedClasses == 0) {
                    throw new IOException("No Java bytecode classes were found. Resource packs need integrity signing, not bytecode obfuscation.");
                }
                if (encryptedStrings > 0) {
                    JarEntry vault = new JarEntry(helperEntry);
                    jarOut.putNextEntry(vault);
                    jarOut.write(StringVaultGenerator.create(helperName, stringKey, keyMask));
                    jarOut.closeEntry();
                    expectedClasses.add(helperEntry);
                }
            }

            verifyPreservedResources(tempJar, preservedResourceHashes);
            verifyOutputClasses(tempJar, expectedClasses);
            Files.writeString(tempMap, formatMapping(nameMaps), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            moveNewFile(tempMap, mapping);
            moveNewFile(tempJar, output);
            return new Result(processedClasses, nameMaps.classNames().size(), nameMaps.fieldNames().size(), nameMaps.methodNames().size(),
                    encryptedStrings, unencryptedLargeStrings, analysis.metadata().keepClasses().size(),
                    analysis.nestedJarCount(), preservedResourceHashes.size(), expectedClasses.size());
        } finally {
            try {
                if (tempJar != null) {
                    Files.deleteIfExists(tempJar);
                }
                if (tempMap != null) {
                    Files.deleteIfExists(tempMap);
                }
            } finally {
                stringCipher.clear();
                java.util.Arrays.fill(nameKey, (byte) 0);
                java.util.Arrays.fill(stringKey, (byte) 0);
                java.util.Arrays.fill(keyMask, (byte) 0);
            }
        }
    }

    private static Analysis analyze(Path input, Path keepFile) throws IOException {
        ProjectMetadata metadata;
        Map<String, ClassInfo> classes = new LinkedHashMap<>();
        Set<String> entryNames = new LinkedHashSet<>();
        Set<String> stringReferences = new HashSet<>();
        List<String> resourceTexts = new ArrayList<>();
        long resourceScanBytes = 0;
        int nestedJars = 0;

        try (JarFile jar = new JarFile(input.toFile(), false)) {
            metadata = ProjectMetadata.read(jar, keepFile);
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!entryNames.add(name)) {
                    throw new IOException("Input JAR contains duplicate entries: " + name);
                }
                if (name.endsWith(".jar")) {
                    nestedJars++;
                }
                if (entry.isDirectory() || !name.endsWith(".class")) {
                    if (TEXT_RESOURCE.matcher(name).matches() && entry.getSize() >= 0
                            && entry.getSize() <= MAX_TEXT_RESOURCE_BYTES
                            && resourceScanBytes + entry.getSize() <= MAX_RESOURCE_SCAN_BYTES) {
                        byte[] bytes = readBounded(jar.getInputStream(entry), MAX_TEXT_RESOURCE_BYTES, name);
                        resourceScanBytes += bytes.length;
                        try {
                            resourceTexts.add(StandardCharsets.UTF_8.newDecoder()
                                    .onMalformedInput(CodingErrorAction.REPORT)
                                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString());
                        } catch (CharacterCodingException ignored) {
                            // Binary or non-UTF8 resources are not used to infer reflection names.
                        }
                    }
                    continue;
                }
                if (name.startsWith("META-INF/versions/")) {
                    throw new IOException("Multi-release JARs are not supported by this Protect build.");
                }
                byte[] bytes = readBounded(jar.getInputStream(entry), MAX_CLASS_BYTES, name);
                ClassNode node = new ClassNode(ASM9);
                new ClassReader(bytes).accept(node, 0);
                String pathClassName = name.substring(0, name.length() - ".class".length());
                if (!pathClassName.equals(node.name)) {
                    throw new IOException("Class entry path does not match its internal name: " + name);
                }
                if (classes.putIfAbsent(node.name, summarize(node, metadata)) != null) {
                    throw new IOException("JAR has duplicate class definitions: " + node.name.replace('/', '.'));
                }
                collectStringReferences(node, stringReferences);
            }
        }
        if (classes.isEmpty()) {
            throw new IOException("No Java bytecode classes were found.");
        }
        markSerializationClasses(classes);
        return new Analysis(metadata, classes, entryNames, stringReferences, resourceTexts, nestedJars);
    }

    private static ClassInfo summarize(ClassNode node, ProjectMetadata metadata) {
        boolean protectedClass = metadata.keepsClass(node.name)
                || hasClassAnnotation(node, MIXIN_ANNOTATION)
                || hasClassAnnotation(node, FORGE_MOD_ANNOTATION)
                || hasClassAnnotation(node, NEOFORGE_MOD_ANNOTATION)
                || hasClassAnnotation(node, KOTLIN_METADATA_ANNOTATION)
                || hasAnyClassAnnotation(node)
                || (node.recordComponents != null && !node.recordComponents.isEmpty())
                || (node.access & ACC_INTERFACE) != 0
                || (node.access & (ACC_PUBLIC | ACC_PROTECTED)) != 0
                || hasAnnotations(node.visibleTypeAnnotations, node.invisibleTypeAnnotations)
                || node.name.equals("module-info") || node.name.endsWith("package-info");
        List<MemberInfo> fields = new ArrayList<>();
        for (FieldNode field : node.fields) {
            fields.add(new MemberInfo(field.name, field.desc, field.access,
                    hasFieldAnnotations(field)));
        }
        List<MemberInfo> methods = new ArrayList<>();
        for (MethodNode method : node.methods) {
            methods.add(new MemberInfo(method.name, method.desc, method.access, hasMethodAnnotations(method)));
        }
        boolean serializable = "java/lang/Enum".equals(node.superName)
                || node.interfaces.contains("java/io/Serializable")
                || node.interfaces.contains("java/io/Externalizable")
                || node.fields.stream().anyMatch(field -> field.name.equals("serialVersionUID")
                        || field.name.equals("serialPersistentFields"))
                || node.methods.stream().anyMatch(method -> SERIALIZATION_HOOKS.contains(method.name));
        return new ClassInfo(node.name, node.access, protectedClass, serializable, node.superName,
                List.copyOf(node.interfaces), fields, methods);
    }

    private static void markSerializationClasses(Map<String, ClassInfo> classes) {
        Set<String> serializable = new HashSet<>();
        for (ClassInfo info : classes.values()) {
            if (info.serializationSensitive()) {
                serializable.add(info.name());
            }
        }
        boolean changed;
        do {
            changed = false;
            for (ClassInfo info : classes.values()) {
                if (serializable.contains(info.name())) {
                    continue;
                }
                if (serializable.contains(info.superName())
                        || info.interfaces().stream().anyMatch(serializable::contains)) {
                    serializable.add(info.name());
                    changed = true;
                }
            }
        } while (changed);
        for (Map.Entry<String, ClassInfo> entry : classes.entrySet()) {
            ClassInfo info = entry.getValue();
            if (serializable.contains(info.name()) && !info.protectedClass()) {
                entry.setValue(new ClassInfo(info.name(), info.access(), true, true, info.superName(),
                        info.interfaces(), info.fields(), info.methods()));
            }
        }
    }

    private static NameMaps createNameMaps(Map<String, ClassInfo> classes, Set<String> stringReferences,
                                           List<String> resourceTexts, Set<String> entryNames, byte[] secret)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        Map<String, String> classNames = new LinkedHashMap<>();
        Set<String> usedClassNames = new HashSet<>(classes.keySet());
        for (ClassInfo info : classes.values()) {
            if (info.protectedClass() || info.serializationSensitive()
                    || classNameReferenced(info.name(), stringReferences, resourceTexts, entryNames)) {
                continue;
            }
            String input = "C\0" + info.name();
            byte[] digest = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
            int separator = info.name().lastIndexOf('/');
            String packageName = separator < 0 ? "" : info.name().substring(0, separator + 1);
            String candidate = null;
            for (int bytes = 5; bytes <= digest.length; bytes++) {
                String attempt = packageName + "P" + toHex(digest, bytes);
                if (usedClassNames.add(attempt)) {
                    candidate = attempt;
                    break;
                }
            }
            if (candidate == null) {
                int suffix = 0;
                do {
                    candidate = packageName + "P" + toHex(digest, digest.length) + Integer.toString(++suffix, 36);
                } while (!usedClassNames.add(candidate));
            }
            classNames.put(info.name(), candidate);
        }

        Map<MemberKey, String> fields = new LinkedHashMap<>();
        Map<MemberKey, String> methods = new LinkedHashMap<>();
        for (ClassInfo info : classes.values()) {
            if (info.protectedClass()) {
                continue;
            }
            Set<String> usedFields = new HashSet<>();
            Set<String> usedMethods = new HashSet<>();
            info.fields().forEach(field -> usedFields.add(field.name()));
            info.methods().forEach(method -> usedMethods.add(method.name()));

            for (MemberInfo field : info.fields()) {
                if ((field.access() & ACC_PRIVATE) == 0 || field.hasAnnotations()
                        || field.name().equals("serialVersionUID") || field.name().equals("serialPersistentFields")
                        || referencesName(field.name(), stringReferences, resourceTexts)) {
                    continue;
                }
                MemberKey key = new MemberKey(info.name(), field.name(), field.descriptor());
                fields.put(key, keyedName(mac, "F", key, usedFields));
            }
            for (MemberInfo method : info.methods()) {
                if ((method.access() & ACC_PRIVATE) == 0 || method.hasAnnotations()
                        || (method.access() & ACC_NATIVE) != 0 || method.name().startsWith("<")
                        || SERIALIZATION_HOOKS.contains(method.name())
                        || referencesName(method.name(), stringReferences, resourceTexts)) {
                    continue;
                }
                MemberKey key = new MemberKey(info.name(), method.name(), method.descriptor());
                methods.put(key, keyedName(mac, "M", key, usedMethods));
            }
        }
        return new NameMaps(classNames, fields, methods);
    }

    private static String keyedName(Mac mac, String kind, MemberKey key, Set<String> usedNames) {
        String input = kind + '\0' + key.owner() + '\0' + key.name() + '\0' + key.descriptor();
        byte[] digest = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
        for (int bytes = 5; bytes <= digest.length; bytes++) {
            String candidate = "q" + toHex(digest, bytes);
            if (usedNames.add(candidate)) {
                return candidate;
            }
        }
        int suffix = 0;
        String candidate;
        do {
            candidate = "q" + toHex(digest, digest.length) + Integer.toString(++suffix, 36);
        } while (!usedNames.add(candidate));
        return candidate;
    }

    private static TransformResult transformClass(byte[] input, NameMaps maps, StringCipher stringCipher,
                                                  String helperName)
            throws GeneralSecurityException {
        ClassNode original = new ClassNode(ASM9);
        new ClassReader(input).accept(original, ClassReader.SKIP_DEBUG);
        ClassNode remapped = new ClassNode(ASM9);
        original.accept(new ClassRemapper(remapped, memberRemapper(maps)));

        int encrypted = 0;
        int tooLarge = 0;
        for (MethodNode method : remapped.methods) {
            for (AbstractInsnNode instruction : method.instructions.toArray()) {
                if (!(instruction instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String value) || value.isEmpty()) {
                    continue;
                }
                if (value.getBytes(StandardCharsets.UTF_8).length > 40_000) {
                    tooLarge++;
                    continue;
                }
                StringCipher.EncryptedString sealed = stringCipher.encrypt(value);
                InsnList replacement = new InsnList();
                replacement.add(new LdcInsnNode(sealed.ciphertext()));
                replacement.add(new LdcInsnNode(sealed.nonce()));
                replacement.add(new MethodInsnNode(INVOKESTATIC, helperName, "d",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false));
                method.instructions.insertBefore(ldc, replacement);
                method.instructions.remove(ldc);
                encrypted++;
            }
        }

        InsnList constantInitializers = new InsnList();
        for (FieldNode field : remapped.fields) {
            if (!(field.value instanceof String value) || (field.access & (ACC_STATIC | ACC_FINAL))
                    != (ACC_STATIC | ACC_FINAL) || (field.access & ACC_PRIVATE) == 0) {
                continue;
            }
            if (value.getBytes(StandardCharsets.UTF_8).length > 40_000) {
                tooLarge++;
                continue;
            }
            StringCipher.EncryptedString sealed = stringCipher.encrypt(value);
            field.value = null;
            constantInitializers.add(new LdcInsnNode(sealed.ciphertext()));
            constantInitializers.add(new LdcInsnNode(sealed.nonce()));
            constantInitializers.add(new MethodInsnNode(INVOKESTATIC, helperName, "d",
                    "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false));
            constantInitializers.add(new org.objectweb.asm.tree.FieldInsnNode(PUTSTATIC, remapped.name,
                    field.name, field.desc));
            encrypted++;
        }
        if (constantInitializers.size() > 0) {
            MethodNode classInitializer = null;
            for (MethodNode method : remapped.methods) {
                if (method.name.equals("<clinit>") && method.desc.equals("()V")) {
                    classInitializer = method;
                    break;
                }
            }
            if (classInitializer == null) {
                classInitializer = new MethodNode(ASM9, ACC_STATIC, "<clinit>", "()V", null, null);
                classInitializer.instructions.add(constantInitializers);
                classInitializer.instructions.add(new InsnNode(RETURN));
                remapped.methods.add(classInitializer);
            } else {
                classInitializer.instructions.insert(constantInitializers);
            }
        }
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        remapped.accept(writer);
        return new TransformResult(writer.toByteArray(), remapped.name, encrypted, tooLarge);
    }

    private static Remapper memberRemapper(NameMaps maps) {
        return new Remapper(ASM9) {
            @Override
            public String map(String internalName) {
                return maps.classNames().getOrDefault(internalName, internalName);
            }

            @Override
            public String mapInnerClassName(String name, String ownerName, String innerName) {
                String mapped = maps.classNames().get(name);
                if (mapped == null || innerName == null) {
                    return innerName;
                }
                return mapped.substring(mapped.lastIndexOf('/') + 1);
            }

            @Override
            public String mapFieldName(String owner, String name, String descriptor) {
                return maps.fieldNames().getOrDefault(new MemberKey(owner, name, descriptor), name);
            }

            @Override
            public String mapMethodName(String owner, String name, String descriptor) {
                return maps.methodNames().getOrDefault(new MemberKey(owner, name, descriptor), name);
            }
        };
    }

    private static void collectStringReferences(ClassNode node, Set<String> references) {
        for (FieldNode field : node.fields) {
            if (field.value instanceof String value) {
                references.add(value);
            }
        }
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode instruction : method.instructions) {
                if (instruction instanceof LdcInsnNode ldc && ldc.cst instanceof String value) {
                    references.add(value);
                }
            }
        }
    }

    private static boolean referencesName(String name, Set<String> codeStrings, List<String> resources) {
        if (name.length() < 3 || codeStrings.contains(name)) {
            return true;
        }
        for (String resource : resources) {
            if (resource.contains(name)) {
                return true;
            }
        }
        return false;
    }

    private static boolean classNameReferenced(String internalName, Set<String> codeStrings,
                                               List<String> resources, Set<String> entryNames) {
        String binaryName = internalName.replace('/', '.');
        String simpleName = internalName.substring(internalName.lastIndexOf('/') + 1);
        for (String value : codeStrings) {
            if (value.contains(internalName) || value.contains(binaryName)
                    || (simpleName.length() >= 3 && value.contains(simpleName + "."))) {
                return true;
            }
        }
        for (String resource : resources) {
            if (resource.contains(internalName) || resource.contains(binaryName)
                    || (simpleName.length() >= 3 && resource.contains(simpleName))) {
                return true;
            }
        }
        if (simpleName.length() >= 3) {
            String packagePrefix = internalName.contains("/")
                    ? internalName.substring(0, internalName.lastIndexOf('/') + 1) : "";
            for (String entryName : entryNames) {
                if (entryName.startsWith(packagePrefix) && !entryName.endsWith(".class")
                        && entryName.substring(entryName.lastIndexOf('/') + 1).startsWith(simpleName + ".")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasClassAnnotation(ClassNode node, String descriptor) {
        return hasAnnotation(node.visibleAnnotations, descriptor) || hasAnnotation(node.invisibleAnnotations, descriptor);
    }

    private static boolean hasAnyClassAnnotation(ClassNode node) {
        return (node.visibleAnnotations != null && !node.visibleAnnotations.isEmpty())
                || (node.invisibleAnnotations != null && !node.invisibleAnnotations.isEmpty());
    }

    private static boolean hasAnnotations(List<? extends AnnotationNode> visible,
                                          List<? extends AnnotationNode> invisible) {
        return (visible != null && !visible.isEmpty()) || (invisible != null && !invisible.isEmpty());
    }

    private static boolean hasMethodAnnotations(MethodNode method) {
        if (hasAnnotations(method.visibleAnnotations, method.invisibleAnnotations)
                || hasAnnotations(method.visibleTypeAnnotations, method.invisibleTypeAnnotations)
                || method.annotationDefault != null) {
            return true;
        }
        return hasParameterAnnotations(method.visibleParameterAnnotations)
                || hasParameterAnnotations(method.invisibleParameterAnnotations);
    }

    private static boolean hasFieldAnnotations(FieldNode field) {
        return hasAnnotations(field.visibleAnnotations, field.invisibleAnnotations)
                || hasAnnotations(field.visibleTypeAnnotations, field.invisibleTypeAnnotations);
    }

    private static boolean hasParameterAnnotations(List<AnnotationNode>[] annotations) {
        if (annotations == null) {
            return false;
        }
        for (List<AnnotationNode> parameter : annotations) {
            if (parameter != null && !parameter.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnnotation(List<AnnotationNode> annotations, String descriptor) {
        if (annotations == null) {
            return false;
        }
        for (AnnotationNode annotation : annotations) {
            if (descriptor.equals(annotation.desc)) {
                return true;
            }
        }
        return false;
    }

    private static String chooseVaultName(Set<String> entries, SecureRandom random) {
        for (int attempts = 0; attempts < 100; attempts++) {
            byte[] suffix = new byte[8];
            random.nextBytes(suffix);
            String name = "ua/mcprotect/runtime/v" + toHex(suffix, suffix.length);
            if (!entries.contains(name + ".class")) {
                return name;
            }
        }
        throw new IllegalStateException("Could not allocate a unique runtime string-vault class name.");
    }

    private static boolean isOldSignature(String name) {
        String upper = name.toUpperCase(java.util.Locale.ROOT);
        if (!upper.startsWith("META-INF/")) {
            return false;
        }
        String leaf = upper.substring("META-INF/".length());
        if (leaf.contains("/")) {
            return false;
        }
        return leaf.endsWith(".SF") || leaf.endsWith(".RSA") || leaf.endsWith(".DSA")
                || leaf.endsWith(".EC") || leaf.startsWith("SIG-");
    }

    private static byte[] readBounded(InputStream input, long maximum, String entryName) throws IOException {
        try (InputStream stream = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[64 * 1024];
            int count;
            long total = 0;
            while ((count = stream.read(buffer)) != -1) {
                total += count;
                if (total > maximum) {
                    throw new IOException("JAR entry exceeds the processing limit: " + entryName);
                }
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        }
    }

    /** Confirms every copied non-class JAR entry still has the same name and bytes. */
    private static void verifyPreservedResources(Path outputJar, Map<String, String> expectedHashes)
            throws IOException, GeneralSecurityException {
        try (JarFile jar = new JarFile(outputJar.toFile(), false)) {
            for (Map.Entry<String, String> expected : expectedHashes.entrySet()) {
                JarEntry entry = jar.getJarEntry(expected.getKey());
                if (entry == null) {
                    throw new IOException("A preserved resource is missing from output: " + expected.getKey());
                }
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                try (InputStream input = new DigestInputStream(jar.getInputStream(entry), digest)) {
                    input.transferTo(java.io.OutputStream.nullOutputStream());
                }
                String actual = toHex(digest.digest(), 32);
                if (!MessageDigest.isEqual(expected.getValue().getBytes(StandardCharsets.US_ASCII),
                        actual.getBytes(StandardCharsets.US_ASCII))) {
                    throw new IOException("A preserved resource changed while writing output: " + expected.getKey());
                }
            }
        }
    }

    /** Parses each emitted class, verifies its entry name, and checks method stack types without loading Minecraft. */
    private static void verifyOutputClasses(Path outputJar, Set<String> expectedClasses) throws IOException {
        Set<String> actualClasses = new HashSet<>();
        try (JarFile jar = new JarFile(outputJar.toFile(), false)) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String path = entry.getName();
                if (!path.endsWith(".class")) {
                    continue;
                }
                if (!actualClasses.add(path)) {
                    throw new IOException("Output JAR contains duplicate class entry: " + path);
                }
                byte[] bytes = readBounded(jar.getInputStream(entry), MAX_CLASS_BYTES, path);
                ClassNode node = new ClassNode(ASM9);
                try {
                    new ClassReader(bytes).accept(node, 0);
                } catch (RuntimeException malformed) {
                    throw new IOException("Could not parse output class: " + path, malformed);
                }
                String declaredPath = node.name + ".class";
                if (!path.equals(declaredPath)) {
                    throw new IOException("Output class name does not match its JAR path: " + path);
                }
                for (MethodNode method : node.methods) {
                    if (method.instructions == null || method.instructions.size() == 0
                            || (method.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
                        continue;
                    }
                    try {
                        Analyzer<BasicValue> analyzer = new Analyzer<>(new BasicVerifier());
                        analyzer.analyze(node.name, method);
                    } catch (AnalyzerException | RuntimeException invalidBytecode) {
                        throw new IOException("Bytecode verification failed for " + node.name + "."
                                + method.name + method.desc, invalidBytecode);
                    }
                }
            }
        }
        if (!actualClasses.equals(expectedClasses)) {
            Set<String> missing = new HashSet<>(expectedClasses);
            missing.removeAll(actualClasses);
            Set<String> unexpected = new HashSet<>(actualClasses);
            unexpected.removeAll(expectedClasses);
            throw new IOException("Output class inventory mismatch. Missing=" + missing + ", unexpected=" + unexpected);
        }
    }

    private static String formatMapping(NameMaps maps) {
        StringBuilder result = new StringBuilder("# Minecraft Protect private map v2\n");
        maps.classNames().entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(entry -> result.append("CLASS\t").append(entry.getKey().replace('/', '.'))
                        .append('\t').append(entry.getValue().replace('/', '.')).append('\n'));
        maps.fieldNames().entrySet().stream()
                .sorted(Map.Entry.comparingByKey(MemberKey.ORDER))
                .forEach(entry -> result.append("FIELD\t").append(entry.getKey().owner().replace('/', '.'))
                        .append('\t').append(entry.getKey().name()).append('\t').append(entry.getKey().descriptor())
                        .append('\t').append(entry.getValue()).append('\n'));
        maps.methodNames().entrySet().stream()
                .sorted(Map.Entry.comparingByKey(MemberKey.ORDER))
                .forEach(entry -> result.append("METHOD\t").append(entry.getKey().owner().replace('/', '.'))
                        .append('\t').append(entry.getKey().name()).append('\t').append(entry.getKey().descriptor())
                        .append('\t').append(entry.getValue()).append('\n'));
        return result.toString();
    }

    private static void moveNewFile(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target);
        }
    }

    private static String toHex(byte[] bytes, int count) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] result = new char[count * 2];
        for (int i = 0; i < count; i++) {
            int value = bytes[i] & 0xff;
            result[i * 2] = alphabet[value >>> 4];
            result[i * 2 + 1] = alphabet[value & 0x0f];
        }
        return new String(result);
    }

    private static String randomId(SecureRandom random) {
        byte[] id = new byte[12];
        random.nextBytes(id);
        return toHex(id, id.length);
    }

    record Result(int classes, int renamedClasses, int renamedFields, int renamedMethods, int encryptedStrings,
                  int skippedLargeStrings, int metadataKeptClasses, int nestedJars, int preservedResources,
                  int verifiedClasses) {
    }

    private record Analysis(ProjectMetadata metadata, Map<String, ClassInfo> classes, Set<String> entryNames,
                            Set<String> stringReferences, List<String> resourceTexts, int nestedJarCount) {
    }

    private record ClassInfo(String name, int access, boolean protectedClass, boolean serializationSensitive,
                             String superName, List<String> interfaces, List<MemberInfo> fields,
                             List<MemberInfo> methods) {
    }

    private record MemberInfo(String name, String descriptor, int access, boolean hasAnnotations) {
    }

    private record MemberKey(String owner, String name, String descriptor) {
        private static final java.util.Comparator<MemberKey> ORDER = java.util.Comparator
                .comparing(MemberKey::owner).thenComparing(MemberKey::name).thenComparing(MemberKey::descriptor);
    }

    private record NameMaps(Map<String, String> classNames, Map<MemberKey, String> fieldNames,
                            Map<MemberKey, String> methodNames) {
    }

    private record TransformResult(byte[] bytes, String className, int encryptedStrings, int unencryptedLargeStrings) {
    }
}
