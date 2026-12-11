package org.acivllas;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/** Synthetic JARs and folders only: no sample files are needed. */
public final class JavaTracesCheck {
    private static void require(boolean ok, String what) { if (!ok) throw new AssertionError(what); }

    private static Path jar(Path dir, String name, Manifest manifest, String... entries) throws IOException {
        Path file = dir.resolve(name);
        try (var out = manifest == null ? new JarOutputStream(Files.newOutputStream(file))
                : new JarOutputStream(Files.newOutputStream(file), manifest)) {
            for (String entry : entries) {
                int size = 16;
                int at = entry.indexOf('=');
                if (at > 0) { size = Integer.parseInt(entry.substring(at + 1)); entry = entry.substring(0, at); }
                out.putNextEntry(new JarEntry(entry));
                out.write(new byte[size]);
                out.closeEntry();
            }
        }
        return file;
    }

    private static Manifest agent() {
        var manifest = new Manifest();
        var main = manifest.getMainAttributes();
        main.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        main.putValue("Premain-Class", "x.A");
        main.putValue("Main-Class", "x.B");
        main.putValue("Can-Retransform-Classes", "true");
        return manifest;
    }

    public static void main(String[] args) throws IOException {
        Path dir = Files.createTempDirectory("javatraces-");
        require(JavaTraces.familyJar(jar(dir, "names.jar", null, "net/java/f.class", "net/java/g.class", "net/java/n.class")),
                "three family class names");
        require(JavaTraces.familyJar(jar(dir, "blobs.jar", null, "net/java/a", "net/java/b", "net/java/c")), "three fixed encrypted parts");
        require(JavaTraces.familyJar(jar(dir, "descriptors.jar", null, "mod_d.class", "addon3.json", "addon4.json")), "fixed descriptors");
        require(JavaTraces.knownEntry(15809, 1560095081L), "known fingerprint of net/java/l.class");
        require(!JavaTraces.knownEntry(15809, 1L), "same size, other content");
        require(!JavaTraces.knownEntry(1, 1560095081L), "same content hash, other size");
        require(!JavaTraces.familyJar(jar(dir, "two.jar", null, "net/java/f.class", "net/java/n.class")),
                "two family names are not enough");
        require(JavaTraces.familyJar(jar(dir, "payload.jar", null, "64FV7OQUIMC8I=600000")), "payload id with a real size");
        require(!JavaTraces.familyJar(jar(dir, "smallpayload.jar", null, "64FV7OQUIMC8I=1000")), "payload id with a tiny size");
        require(!JavaTraces.familyJar(jar(dir, "otherid.jar", null, "AAAAAAAAAAAAA=600000")), "unknown 13-character entry");
        require(JavaTraces.familyJar(jar(dir, "structure.jar", agent(), "fabric.mod.json", "META-INF/mods.toml")),
                "agent + Main-Class + Fabric and Forge metadata");
        require(!JavaTraces.familyJar(jar(dir, "forgeonly.jar", agent(), "META-INF/mods.toml")), "agent with Forge metadata only");
        require(!JavaTraces.familyJar(jar(dir, "ordinary.jar", null, "META-INF/mods.toml", "a/B.class")), "ordinary mod");
        Files.writeString(dir.resolve("notajar.jar"), "plain text");
        require(!JavaTraces.familyJar(dir.resolve("notajar.jar")), "a file that is not a JAR");

        Path cache = Files.createDirectory(dir.resolve("data"));
        Files.writeString(cache.resolve("version_manifest.csv"),
                "64FV7OQUIMC8I;0.9.12;1794131283435;2278288;da6d279532f476704ebcd95a11863e2007db5130;;\r\n"
                + "64FV7OQIINAAB;0.9.11;1793734720724;2425448;ef8edbd7924db269e7e405f4571c28ede807ee85;;\r\n",
                StandardCharsets.ISO_8859_1);
        require(JavaTraces.looksLikeCache(cache), "injector data folder");
        Path other = Files.createDirectory(dir.resolve("other"));
        Files.writeString(other.resolve("version_manifest.csv"), "{\"latest\":{\"release\":\"1.20.1\"}}");
        require(!JavaTraces.looksLikeCache(other), "a different version_manifest.csv");
        require(!JavaTraces.looksLikeCache(dir.resolve("missing")), "missing folder");

        for (String id : JavaTraces.PAYLOAD_IDS) require(id.matches("[0-9A-Z]{13}"), "payload id format " + id);
        var types = JavaTraces.parseLoaderStats(
                "ClassLoader         Parent              CLD*               Classes   ChunkSz   BlockSz  Type\n"
                + "0x0000000800a1c000  0x0000000800a1b000  0x00007ff8d4f2a1e0     1234     56789     54321  a.B$C\n"
                + "0x0000000000000000  0x0000000000000000  0x00007ff8d4f2b2f0     8000    999999    888888  <boot class loader>\n"
                + "0x0000000800b00000  0x0000000800a1c000  0x00007ff8d4f2c300       77      1111      1000  a.B$C\n");
        require(types != null && types.size() == 2, "two loader types");
        require(types.get("a.B$C")[0] == 2 && types.get("a.B$C")[1] == 1311, "loader counts add up");
        require(JavaTraces.parseLoaderStats("no table") == null, "no table");
        System.out.println("JavaTracesCheck OK");
    }
}
