package org.acivllas;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Traces of the Java side of the analysed cheat family (loader JAR + the files its injector keeps on disk).
 * Everything is read locally and nothing but one bit per rule leaves the process.
 *
 * What the analysed sample showed (loader f6tlxjd.jar, downloaded data folder, injector console):
 *  - the injector asks for administrator rights and starts "java -jar f6tlxjd.jar" elevated; that JAR is the
 *    family JAR (net/java/{f,g,h,k,l,n,y}.class, the version payload as a 13-character entry such as 64FV7OQUIMC8I);
 *  - an elevated process hides its command line from the game, so it cannot be found by arguments, only by
 *    image name, and the JAR it runs sits on disk (temp folder, downloads...) while it runs;
 *  - the injector keeps a data folder with version_manifest.csv (13-character id; version; time; size; SHA-1);
 *  - the payload is defined inside the game without any file, so only loaded classes and thread stacks show it.
 */
final class JavaTraces {
    private JavaTraces() {}

    /** Entry names of the analysed family (net.java.*). Looked up only; never loaded or run. */
    static final String[] FAMILY = {"net/java/f.class", "net/java/g.class", "net/java/h.class",
            "net/java/k.class", "net/java/l.class", "net/java/n.class", "net/java/y.class"};
    /** Besides the classes, entries that are fixed in every build (the encrypted parts and the descriptors). */
    private static final String[] MARKERS = {"net/java/f.class", "net/java/g.class", "net/java/h.class", "net/java/i.class",
            "net/java/k.class", "net/java/l.class", "net/java/n.class", "net/java/r.class", "net/java/s.class",
            "net/java/t.class", "net/java/y.class", "net/java/a", "net/java/b", "net/java/c", "net/java/d", "net/java/e",
            "mod_d.class", "addon3.json", "addon4.json"};
    /**
     * (uncompressed size << 32 | CRC-32) of the entries that two different builds of the loader have in common.
     * Only the padding entry (random name and size) and the embedded payload differ between builds, so a JAR is
     * recognised by content even when it is renamed, repacked under another file name, or its entries are renamed.
     */
    private static final Set<Long> KNOWN = Set.of(
            (1055L << 32) | 0xE1C1C49EL /* net/java/f.class */,
            (15135L << 32) | 0x6855186EL /* net/java/g.class */,
            (475L << 32) | 0x960A8E73L /* net/java/h.class */,
            (539L << 32) | 0xC89CE0B5L /* net/java/i.class */,
            (602L << 32) | 0xFB4E432DL /* net/java/r.class */,
            (681L << 32) | 0x602DBC95L /* net/java/s.class */,
            (513L << 32) | 0x30EF2569L /* net/java/t.class */,
            (2108L << 32) | 0xE8B4FE8FL /* net/java/n.class */,
            (2058L << 32) | 0x044959D9L /* net/java/y.class */,
            (1984L << 32) | 0x3692B2F0L /* net/java/k.class */,
            (15809L << 32) | 0x5CFD2969L /* net/java/l.class */,
            (613L << 32) | 0xA820A957L /* mod_d.class */,
            (17474L << 32) | 0xE76129BEL /* net/java/b */,
            (398089L << 32) | 0x02989F59L /* net/java/c */,
            (106215L << 32) | 0xD9C63100L /* net/java/d */,
            (7103L << 32) | 0x2BCA7C1CL /* l.png */,
            (275L << 32) | 0x04C066AFL /* addon3.json */,
            (372L << 32) | 0x8B4DCC1BL /* addon4.json */,
            (214419L << 32) | 0x9987340DL /* net/java/a */,
            (14152L << 32) | 0x56C53333L /* net/java/e */);
    static boolean knownEntry(long size, long crc) { return KNOWN.contains((size << 32) | (crc & 0xFFFFFFFFL)); }

    /** Payload entry names = first column of the injector's version_manifest.csv (one id per released version). */
    static final Set<String> PAYLOAD_IDS = Set.of(
            "64FV7OQUIMC8I", "64FV7OQIINAAB", "64FV7P4H2NO7Q", "58FV7P792NPFN",
            "5GFV7P3VIM5AK", "5OFV7PFTIMB0V", "5OFV7PFK2MRCD", "5GFV7PF7IN7FU",
            "5GFV7PEG2NQKM", "58FV7P9L2MVOU", "58FV7PBA2NV18", "F0FV7PAOIMC1I",
            "5KFV7PAG2M8DA", "5KFV7PAL2NI90", "5KFV7PKH2NJF6", "5KFV7PNI2NF9E",
            "5KFV7PNNIMP75", "5KFV7PMV2M27G", "6KFV7PM32NCT6", "6KFV7PSC2NG2S",
            "F0FV7PPL2N11Q", "9GFV7Q0CINBA2", "5OFV7Q022N7FS", "5GFV7Q3C2MLFP",
            "5GFV7Q2L2MJKD", "68FV7Q2F2MULC", "68FV7QC5INELA", "6GFV7QC52MISG",
            "6GFV7QFMIMBLR", "48FV7QFB2M16E", "6OFV7QFAINK2M", "6OFV7QF12ML60",
            "F8FV7QE42MPR1", "44FV7QR62NNV3", "6SFV7QQP2MJMM", "6SFV7R6NIMPFN",
            "6SFV7R6KINGJH", "6SFV7R6A2N2MF", "6CFV7R04IN5M2", "F8FV7R3T2N4VK",
            "9SFV7RL9IMUK3", "9SFV7RL22NVGL", "9SFV7RL7IM9UU", "9SFV7RL52NKSR",
            "9CFV7RL4IM0HL", "9CFV7RKRIMLID", "68FV7RKR2NNOU", "60FV7RKO2MEKE",
            "60FV7RKH2MIIT", "6OFV7RKMIN5N9");
    private static final long PAYLOAD_MIN_SIZE = 500_000;
    private static final long JAR_MIN = 500_000, JAR_MAX = 512L * 1024 * 1024; // the padding has a random size
    private static final long RESCAN = TimeUnit.SECONDS.toNanos(45);
    private static final long DIAGNOSTICS_GAP = TimeUnit.MINUTES.toNanos(3);
    /** First line of version_manifest.csv: id;version;millis;size;sha1;url;. */
    static final Pattern MANIFEST_LINE = Pattern.compile("[0-9A-Z]{13};\\d+(\\.\\d+)*;\\d{10,14};\\d+;[0-9a-f]{40};.*");
    /** The loader classes, as they appear in a stack trace or class lookup. */
    private static final Pattern FAMILY_CLASS = Pattern.compile("net\\.java\\.[a-z]");

    // ------------------------------------------------------------------ JAR contents

    /** Class names of the family, a payload id, or the structure: agent + Main-Class + Forge and Fabric metadata. */
    static boolean familyJar(Path file) {
        try (var jar = new java.util.jar.JarFile(file.toFile())) {
            int seen = 0;
            for (String entry : MARKERS) if (jar.getEntry(entry) != null) seen++;
            if (seen >= 3) return true;
            int same = 0, scanned = 0;
            for (var entries = jar.entries(); entries.hasMoreElements() && scanned++ < 20_000; ) {
                var entry = entries.nextElement();
                if (knownEntry(entry.getSize(), entry.getCrc()) && ++same >= 3) return true;
            }
            for (String id : PAYLOAD_IDS) {
                var payload = jar.getEntry(id);
                if (payload != null && payload.getSize() >= PAYLOAD_MIN_SIZE) return true;
            }
            var manifest = jar.getManifest();
            if (manifest == null) return false;
            var main = manifest.getMainAttributes();
            boolean agent = main.getValue("Premain-Class") != null && main.getValue("Main-Class") != null
                    && "true".equalsIgnoreCase(main.getValue("Can-Retransform-Classes"));
            // The sample is a Fabric and a Forge mod in one JAR; requiring both keeps ordinary mods out.
            boolean modMetadata = jar.getEntry("fabric.mod.json") != null && jar.getEntry("META-INF/mods.toml") != null;
            return agent && modMetadata;
        } catch (IOException | RuntimeException unreadable) { return false; }
    }

    // ------------------------------------------------------------------ files on disk (flag 512)

    private static final Map<String, Boolean> JARS = new HashMap<>();
    private static long lastScan;
    private static boolean lastResult;

    /** A family JAR in the usual drop locations, or the injector's data folder. Cached for a short time. */
    static synchronized boolean diskFound() {
        long now = System.nanoTime();
        if (lastScan != 0 && now - lastScan < RESCAN) return lastResult;
        boolean found;
        try { found = scanJars() || scanCacheFolders(); }
        catch (RuntimeException failed) { found = false; }
        lastScan = now;
        lastResult = found;
        return found;
    }

    private static void add(Set<Path> out, String value) {
        if (value == null || value.isBlank()) return;
        try { out.add(Path.of(value).toAbsolutePath().normalize()); } catch (RuntimeException invalid) { /* skip */ }
    }

    private static Set<Path> temps() {
        var temps = new LinkedHashSet<Path>();
        add(temps, System.getProperty("java.io.tmpdir"));
        add(temps, System.getenv("TEMP"));
        add(temps, System.getenv("TMP"));
        return temps;
    }

    private static Set<Path> homes() {
        var homes = new LinkedHashSet<Path>();
        String home = System.getProperty("user.home");
        if (home != null && !home.isBlank()) {
            add(homes, home);
            add(homes, Path.of(home, "Downloads").toString());
            add(homes, Path.of(home, "Desktop").toString());
        }
        add(homes, System.getenv("APPDATA"));
        add(homes, System.getenv("LOCALAPPDATA"));
        add(homes, System.getenv("PROGRAMDATA"));
        add(homes, System.getenv("PUBLIC"));
        String root = System.getenv("SystemRoot");
        if (root != null && !root.isBlank()) add(homes, Path.of(root, "Temp").toString());
        add(homes, System.getProperty("user.dir")); // the game folder
        return homes;
    }

    private static List<Path> childDirectories(Path dir, int limit) {
        var out = new ArrayList<Path>();
        try (var listing = Files.list(dir)) {
            for (Path child : (Iterable<Path>) listing.limit(limit)::iterator)
                if (Files.isDirectory(child)) out.add(child);
        } catch (IOException | RuntimeException unreadable) { /* not readable */ }
        return out;
    }

    private static boolean scanJars() {
        var dirs = new LinkedHashSet<Path>();
        for (Path temp : temps()) { dirs.add(temp); dirs.addAll(childDirectories(temp, 300)); }
        dirs.addAll(homes());
        int opened = 0;
        for (Path dir : dirs) {
            try (var listing = Files.list(dir)) {
                for (Path file : (Iterable<Path>) listing.limit(5000)::iterator) {
                    Path name = file.getFileName();
                    if (name == null || !name.toString().toLowerCase(Locale.ROOT).endsWith(".jar")) continue;
                    long size, modified;
                    try { size = Files.size(file); modified = Files.getLastModifiedTime(file).toMillis(); }
                    catch (IOException | RuntimeException gone) { continue; }
                    if (size < JAR_MIN || size > JAR_MAX) continue;
                    String key = file + "|" + size + "|" + modified;
                    Boolean known = JARS.get(key);
                    if (known == null) {
                        if (opened++ >= 40) continue; // large folders are covered over several scans
                        known = familyJar(file);
                        JARS.put(key, known);
                    }
                    if (known) return true;
                }
            } catch (IOException | RuntimeException unreadable) { /* folder not readable */ }
        }
        if (JARS.size() > 4000) JARS.clear();
        return false;
    }

    private static boolean scanCacheFolders() {
        var roots = new LinkedHashSet<Path>(homes());
        roots.addAll(temps());
        var more = new LinkedHashSet<Path>();
        for (Path root : roots) {
            add(more, root.resolve(".minecraft").toString());
            add(more, root.resolve("Documents").toString());
        }
        roots.addAll(more);
        for (Path root : roots) {
            if (looksLikeCache(root)) return true;
            for (Path child : childDirectories(root, 500)) if (looksLikeCache(child)) return true;
        }
        return false;
    }

    /** The injector's data folder: version_manifest.csv in its own format. */
    static boolean looksLikeCache(Path dir) {
        Path manifest = dir.resolve("version_manifest.csv");
        try {
            if (!Files.isRegularFile(manifest) || Files.size(manifest) > (1 << 20)) return false;
            try (var lines = Files.lines(manifest, StandardCharsets.ISO_8859_1)) {
                return lines.findFirst().map(line -> MANIFEST_LINE.matcher(line.strip()).matches()).orElse(false);
            }
        } catch (IOException | RuntimeException unreadable) { return false; }
    }

    // ------------------------------------------------------------------ other Java processes (flag 1024)

    /**
     * Windows: another console java.exe (the game runs as javaw.exe) whose command line this process cannot read.
     * That is what an elevated process looks like from a normal one. Process names come from a snapshot, which
     * works for elevated processes too. Weak signal: only informs.
     */
    static boolean foreignJava() {
        if (!com.sun.jna.Platform.isWindows()) return false;
        try {
            var kernel = com.sun.jna.platform.win32.Kernel32.INSTANCE;
            var snapshot = kernel.CreateToolhelp32Snapshot(com.sun.jna.platform.win32.Tlhelp32.TH32CS_SNAPPROCESS,
                    new com.sun.jna.platform.win32.WinDef.DWORD(0));
            if (snapshot == null || com.sun.jna.platform.win32.WinBase.INVALID_HANDLE_VALUE.equals(snapshot)) return false;
            try {
                var entry = new com.sun.jna.platform.win32.Tlhelp32.PROCESSENTRY32.ByReference();
                long self = ProcessHandle.current().pid();
                if (!kernel.Process32First(snapshot, entry)) return false;
                do {
                    String exe = com.sun.jna.Native.toString(entry.szExeFile).toLowerCase(Locale.ROOT);
                    long pid = entry.th32ProcessID.longValue();
                    if (exe.equals("java.exe") && pid != self && unreadable(pid)) return true;
                } while (kernel.Process32Next(snapshot, entry));
            } finally { kernel.CloseHandle(snapshot); }
        } catch (RuntimeException | LinkageError unavailable) { return false; }
        return false;
    }

    private static boolean unreadable(long pid) {
        return ProcessHandle.of(pid).map(p -> p.info().arguments().isEmpty() && p.info().commandLine().isEmpty())
                .orElse(false);
    }

    // ------------------------------------------------------------------ classes inside the JVM (flag 8)

    /**
     * Family classes that are defined in the running JVM although no file backs them: looked up by name in the
     * boot, system and context loaders without initialising anything, and in the stacks of all threads.
     * Two different names are enough: single-letter classes in net.java are the loader itself.
     */
    static boolean definedFamily() {
        var found = new HashSet<String>();
        var loaders = new LinkedHashSet<ClassLoader>();
        loaders.add(null); // boot loader
        loaders.add(ClassLoader.getSystemClassLoader());
        loaders.add(Thread.currentThread().getContextClassLoader());
        loaders.add(JavaTraces.class.getClassLoader());
        for (String entry : FAMILY) {
            String name = entry.substring(0, entry.length() - ".class".length()).replace('/', '.');
            for (ClassLoader loader : loaders) {
                try { Class.forName(name, false, loader); found.add(name); break; }
                catch (ClassNotFoundException | LinkageError | RuntimeException absent) { /* not defined here */ }
            }
        }
        try {
            for (var stack : Thread.getAllStackTraces().values())
                for (StackTraceElement frame : stack)
                    if (FAMILY_CLASS.matcher(frame.getClassName()).matches()) found.add(frame.getClassName());
        } catch (RuntimeException unavailable) { /* best effort */ }
        return found.size() >= 2;
    }

    // ------------------------------------------------------------------ diagnostics for the client log

    private static long lastDiagnostics;
    private static String lastLoaderTypes = "";
    private static final Set<String> REPORTED_FRAMES = new HashSet<>();

    /**
     * Lines for the client log, at most every few minutes: the class loader types of the JVM when the set changes,
     * and stack frames of classes outside every named loader and module (what a class defined by a custom loader or
     * by JNI looks like). Used to find out what an injected payload looks like; it sets no flag.
     */
    static synchronized List<String> diagnostics() {
        long now = System.nanoTime();
        if (lastDiagnostics != 0 && now - lastDiagnostics < DIAGNOSTICS_GAP) return List.of();
        lastDiagnostics = now;
        var out = new ArrayList<String>();
        Map<String, int[]> loaders = loaderTypes();
        if (loaders != null) {
            String types = String.join(",", loaders.keySet());
            if (!types.equals(lastLoaderTypes)) {
                lastLoaderTypes = types;
                var line = new StringBuilder("class loader types (loaders/classes):");
                loaders.forEach((type, n) -> line.append(' ').append(type).append('=').append(n[0]).append('/').append(n[1]).append(';'));
                out.add(line.toString());
            }
        }
        for (String frame : orphanFrames())
            if (REPORTED_FRAMES.size() < 300 && REPORTED_FRAMES.add(frame)) out.add("stack frame outside named loaders and modules: " + frame);
        return out;
    }

    /** VM.classloader_stats through the platform MBean server; null when the JVM does not provide it. */
    static Map<String, int[]> loaderTypes() {
        try {
            var server = java.lang.management.ManagementFactory.getPlatformMBeanServer();
            var name = new javax.management.ObjectName("com.sun.management:type=DiagnosticCommand");
            Object result = server.invoke(name, "vmClassloaderStats", new Object[] {new String[0]},
                    new String[] {String[].class.getName()});
            return parseLoaderStats(String.valueOf(result));
        } catch (javax.management.JMException | RuntimeException | LinkageError unavailable) { return null; }
    }

    /** Columns: loader, parent, CLD*, classes, chunk size, block size, type (the type may contain spaces). */
    static Map<String, int[]> parseLoaderStats(String text) {
        var types = new TreeMap<String, int[]>();
        for (String line : text.split("\\R")) {
            String[] c = line.trim().split("\\s+", 7);
            if (c.length < 7 || !c[0].startsWith("0x")) continue;
            try {
                int[] sum = types.computeIfAbsent(c[6].trim(), k -> new int[2]);
                sum[0]++;
                sum[1] += Integer.parseInt(c[3]);
            } catch (NumberFormatException skip) { /* header or footer */ }
        }
        return types.isEmpty() ? null : types;
    }

    private static boolean synthetic(String className) {
        return className.contains("$$Lambda") || className.contains("/0x") || className.contains("$Proxy")
                || className.startsWith("jdk.internal.reflect.") || className.startsWith("sun.reflect.")
                || className.startsWith("com.sun.proxy.");
    }

    static List<String> orphanFrames() {
        var out = new LinkedHashSet<String>();
        try {
            for (var entry : Thread.getAllStackTraces().entrySet())
                for (StackTraceElement frame : entry.getValue())
                    if (frame.getClassLoaderName() == null && frame.getModuleName() == null && !synthetic(frame.getClassName()))
                        out.add(frame.getClassName() + " [thread " + entry.getKey().getName() + "]");
        } catch (RuntimeException unavailable) { /* best effort */ }
        return new ArrayList<>(out);
    }
}
