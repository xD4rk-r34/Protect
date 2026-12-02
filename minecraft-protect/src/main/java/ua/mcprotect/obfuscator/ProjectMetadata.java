package ua.mcprotect.obfuscator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/** Finds classes that are named by Minecraft metadata and therefore must keep their names. */
final class ProjectMetadata {
    private static final int MAX_METADATA_BYTES = 1_048_576;

    private final Set<String> keepClasses = new HashSet<>();
    private final Set<String> keepPackagePrefixes = new HashSet<>();

    static ProjectMetadata read(JarFile jar, Path keepFile) throws IOException {
        ProjectMetadata result = new ProjectMetadata();
        if (keepFile != null) {
            result.readKeepFile(keepFile);
        }

        Set<String> mixinConfigs = new HashSet<>();
        JarEntry fabricEntry = jar.getJarEntry("fabric.mod.json");
        if (fabricEntry != null) {
            Map<String, Object> fabric = asObject(parseJson(readText(jar, fabricEntry), fabricEntry.getName()),
                    fabricEntry.getName());
            result.readFabricEntrypoints(fabric.get("entrypoints"));
            result.readLanguageAdapters(fabric.get("languageAdapters"));
            result.readFabricMixinReferences(fabric.get("mixins"), mixinConfigs);
        }

        JarEntry manifestEntry = jar.getJarEntry(JarFile.MANIFEST_NAME);
        if (manifestEntry != null) {
            try (InputStream input = jar.getInputStream(manifestEntry)) {
                Manifest manifest = new Manifest(input);
                Attributes attributes = manifest.getMainAttributes();
                for (String attributeName : List.of("Main-Class", "Premain-Class", "Agent-Class", "Launcher-Agent-Class")) {
                    String className = attributes.getValue(attributeName);
                    if (className != null) {
                        result.keepClasses.add(toInternalName(className));
                    }
                }
                String configs = attributes.getValue("MixinConfigs");
                if (configs != null) {
                    for (String config : configs.split(",")) {
                        if (!config.isBlank()) {
                            mixinConfigs.add(config.trim());
                        }
                    }
                }
            }
        }

        Enumeration<JarEntry> entries = jar.entries();
        while (entries.hasMoreElements()) {
            JarEntry entry = entries.nextElement();
            String name = entry.getName();
            if (!entry.isDirectory() && name.startsWith("META-INF/services/")) {
                String serviceName = name.substring("META-INF/services/".length());
                if (!serviceName.isBlank()) {
                    result.keepClasses.add(toInternalName(serviceName));
                    for (String line : readText(jar, entry).split("\\R")) {
                        int comment = line.indexOf('#');
                        String provider = (comment >= 0 ? line.substring(0, comment) : line).trim();
                        if (!provider.isEmpty()) {
                            result.keepClasses.add(toInternalName(provider));
                        }
                    }
                }
            }
            if (name.endsWith(".mixins.json")) {
                mixinConfigs.add(name);
            }
        }
        for (String mixinConfig : mixinConfigs) {
            result.readMixinConfig(jar, mixinConfig);
        }
        return result;
    }

    boolean keepsClass(String internalName) {
        if (keepClasses.contains(internalName)) {
            return true;
        }
        for (String prefix : keepPackagePrefixes) {
            if (internalName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    Set<String> keepClasses() {
        return Collections.unmodifiableSet(keepClasses);
    }

    private void readKeepFile(Path keepFile) throws IOException {
        for (String rawLine : Files.readAllLines(keepFile, StandardCharsets.UTF_8)) {
            String line = rawLine.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            if (line.endsWith(".**")) {
                keepPackagePrefixes.add(line.substring(0, line.length() - 3).replace('.', '/') + "/");
            } else {
                String internalName = toInternalName(line);
                keepClasses.add(internalName);
            }
        }
    }

    private void readFabricEntrypoints(Object value) throws IOException {
        if (value == null) {
            return;
        }
        Map<String, Object> entrypoints = asObject(value, "fabric.mod.json entrypoints");
        for (Object entries : entrypoints.values()) {
            for (Object entry : asList(entries)) {
                String className;
                if (entry instanceof String entryName) {
                    className = classPart(entryName);
                } else if (entry instanceof Map<?, ?> entryObject && entryObject.get("value") instanceof String entryName) {
                    className = classPart(entryName);
                } else {
                    throw new IOException("Unsupported Fabric entrypoint form in fabric.mod.json.");
                }
                keepClasses.add(toInternalName(className));
            }
        }
    }

    private void readLanguageAdapters(Object value) throws IOException {
        if (value == null) {
            return;
        }
        Map<String, Object> adapters = asObject(value, "fabric.mod.json languageAdapters");
        for (Object adapterClass : adapters.values()) {
            if (!(adapterClass instanceof String className)) {
                throw new IOException("Unsupported Fabric language adapter value.");
            }
            keepClasses.add(toInternalName(className));
        }
    }

    private void readFabricMixinReferences(Object value, Set<String> configs) throws IOException {
        if (value == null) {
            return;
        }
        for (Object reference : asList(value)) {
            if (reference instanceof String name) {
                configs.add(name);
            } else if (reference instanceof Map<?, ?> object && object.get("config") instanceof String name) {
                configs.add(name);
            } else {
                throw new IOException("Unsupported Mixin reference in fabric.mod.json.");
            }
        }
    }

    private void readMixinConfig(JarFile jar, String entryName) throws IOException {
        String normalized = entryName.replace('\\', '/');
        if (normalized.startsWith("/") || normalized.matches(".*(^|/)\\.\\.(/|$).*")) {
            throw new IOException("Unsafe Mixin config path in JAR metadata: " + entryName);
        }
        JarEntry entry = jar.getJarEntry(normalized);
        if (entry == null) {
            throw new IOException("Mixin config referenced by the mod is missing: " + normalized);
        }
        Map<String, Object> config = asObject(parseJson(readText(jar, entry), normalized), normalized);
        String packageName = config.get("package") instanceof String name ? name : "";
        for (String section : List.of("mixins", "client", "server")) {
            Object values = config.get(section);
            if (values == null) {
                continue;
            }
            for (Object value : asList(values)) {
                if (!(value instanceof String className)) {
                    throw new IOException("Unsupported class entry in Mixin config: " + normalized);
                }
                keepClasses.add(toInternalName(qualifyMixinClass(className, packageName)));
            }
        }
        if (config.get("plugin") instanceof String plugin) {
            keepClasses.add(toInternalName(qualifyMixinClass(plugin, packageName)));
        }
    }

    private static String qualifyMixinClass(String name, String packageName) {
        if (name.contains(".") || packageName.isBlank()) {
            return name;
        }
        return packageName + "." + name;
    }

    private static String classPart(String entrypoint) {
        int methodSeparator = entrypoint.indexOf("::");
        return methodSeparator < 0 ? entrypoint : entrypoint.substring(0, methodSeparator);
    }

    private static String toInternalName(String className) throws IOException {
        String normalized = className.replace('.', '/');
        if (normalized.isBlank() || normalized.startsWith("/") || normalized.contains("..")
                || normalized.indexOf('\\') >= 0 || normalized.indexOf(';') >= 0 || normalized.indexOf('[') >= 0) {
            throw new IOException("Invalid class name in protection metadata: " + className);
        }
        return normalized;
    }

    private static String readText(JarFile jar, JarEntry entry) throws IOException {
        if (entry.getSize() > MAX_METADATA_BYTES) {
            throw new IOException("Metadata entry is too large: " + entry.getName());
        }
        byte[] bytes;
        try (InputStream input = jar.getInputStream(entry); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int count;
            int total = 0;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > MAX_METADATA_BYTES) {
                    throw new IOException("Metadata entry is too large: " + entry.getName());
                }
                output.write(buffer, 0, count);
            }
            bytes = output.toByteArray();
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Metadata is not valid UTF-8: " + entry.getName(), e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object value, String label) throws IOException {
        if (!(value instanceof Map<?, ?> map)) {
            throw new IOException("Expected a JSON object in " + label + ".");
        }
        return (Map<String, Object>) map;
    }

    private static List<Object> asList(Object value) throws IOException {
        if (value == null) {
            throw new IOException("Expected a JSON array or value in Minecraft metadata.");
        }
        if (value instanceof List<?> list) {
            return new ArrayList<>(list);
        }
        return List.of(value);
    }

    private static Object parseJson(String text, String label) throws IOException {
        try {
            return MiniJson.parse(text);
        } catch (IllegalArgumentException e) {
            throw new IOException("Could not parse " + label + ": " + e.getMessage(), e);
        }
    }
}
