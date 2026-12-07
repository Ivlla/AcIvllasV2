package org.acivllas;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Traces of native code injected into the running game (signal 256). Replaces the old
 * "private PAGE_EXECUTE_READ region of 64 KiB+" heuristic, which matched JIT code from GPU drivers,
 * overlays (Discord, Steam, OBS, RTSS) and antivirus hooks and produced many false alerts.
 *
 * Every rule here needs a concrete trait of an injected JNI loader, the way public injectable cheats
 * (Mujina, MujinaBaseV2, Ripterms Ghost) are built:
 *  1. A native library outside the Java runtime that imports JNI_GetCreatedJavaVMs (it looks the JVM up
 *     on its own instead of being loaded by Java) and exports no JNI_OnLoad / Java_* entry points, which
 *     every library loaded by System.loadLibrary (LWJGL, JNA, Netty, OpenAL...) has. Windows and Linux.
 *  2. Windows: executable private memory whose allocation starts with a PE image header,
 *     i.e. a DLL that was mapped by hand instead of by the Windows loader.
 *  3. Windows: LWJGL OpenGL entry points patched with a jump (inline hook on Java_org_lwjgl_* exports).
 *     Overlays hook opengl32/dxgi, not LWJGL exports, so they do not match.
 * Everything is read locally; only the one bit leaves the process.
 */
final class NativeScan {
    private NativeScan() {}

    static boolean injected() {
        try {
            if (com.sun.jna.Platform.isWindows()) return Windows.injected();
            if (com.sun.jna.Platform.isLinux()) return Linux.injected();
        } catch (RuntimeException | LinkageError unavailable) { /* best effort only */ }
        return false;
    }

    /** Decision shared by both platforms, kept separate so it can be tested. */
    static boolean loaderTraits(boolean importsJvmLookup, boolean exportsJni) {
        return importsJvmLookup && !exportsJni;
    }

    static boolean jniExport(String name) {
        return name.startsWith("Java_") || name.startsWith("JNI_OnLoad");
    }

    private static Path javaHome() {
        try { return Path.of(System.getProperty("java.home", "")).toAbsolutePath().normalize(); }
        catch (RuntimeException bad) { return null; }
    }

    private static boolean underJavaHome(Path file, Path home) {
        if (home == null) return false;
        String a = file.toString().toLowerCase(Locale.ROOT), b = home.toString().toLowerCase(Locale.ROOT);
        return a.startsWith(b);
    }

    // ---------------------------------------------------------------- Linux

    static final class Linux {
        private static final Map<String, Boolean> CACHE = new HashMap<>();

        static synchronized boolean injected() {
            Path maps = Path.of("/proc/self/maps");
            if (!Files.isReadable(maps)) return false;
            Set<String> libraries = new HashSet<>();
            try (var lines = Files.lines(maps)) {
                lines.forEach(line -> {
                    // address perms offset dev inode path
                    String[] parts = line.trim().split("\\s+", 6);
                    if (parts.length < 6 || parts[1].indexOf('x') < 0) return;
                    String path = parts[5];
                    if (!path.startsWith("/") || path.endsWith(" (deleted)") || !path.contains(".so")) return;
                    libraries.add(path);
                });
            } catch (IOException | RuntimeException unavailable) { return false; }
            Path home = javaHome();
            for (String library : libraries) {
                Path file = Path.of(library);
                if (underJavaHome(file, home)) continue;
                String key;
                try { key = library + "|" + Files.size(file) + "|" + Files.getLastModifiedTime(file).toMillis(); }
                catch (IOException | RuntimeException gone) { continue; }
                Boolean hit = CACHE.computeIfAbsent(key, k -> suspicious(file));
                if (hit) return true;
            }
            return false;
        }

        /** Reads only the ELF dynamic symbol table of the file. */
        static boolean suspicious(Path file) {
            try (var raf = new RandomAccessFile(file.toFile(), "r")) {
                long length = raf.length();
                if (length < 64 || length > 512L * 1024 * 1024) return false;
                ByteBuffer header = read(raf, 0, 64);
                if (header.getInt(0) != 0x464C457F) return false; // \x7FELF (little endian read)
                if (header.get(4) != 2 || header.get(5) != 1) return false; // 64-bit little endian only
                long shoff = header.getLong(0x28);
                int shentsize = header.getShort(0x3A) & 0xFFFF;
                int shnum = header.getShort(0x3C) & 0xFFFF;
                if (shoff <= 0 || shentsize < 64 || shnum == 0 || shnum > 4096
                        || shoff + (long) shentsize * shnum > length) return false;
                ByteBuffer sections = read(raf, shoff, shentsize * shnum);
                for (int i = 0; i < shnum; i++) {
                    int at = i * shentsize;
                    if (sections.getInt(at + 4) != 11) continue; // SHT_DYNSYM
                    long symOff = sections.getLong(at + 0x18), symSize = sections.getLong(at + 0x20);
                    int link = sections.getInt(at + 0x28);
                    long entsize = sections.getLong(at + 0x38);
                    if (entsize < 24 || link < 0 || link >= shnum) return false;
                    int strAt = link * shentsize;
                    long strOff = sections.getLong(strAt + 0x18), strSize = sections.getLong(strAt + 0x20);
                    if (symOff + symSize > length || strOff + strSize > length
                            || symSize > 64L * 1024 * 1024 || strSize > 64L * 1024 * 1024) return false;
                    ByteBuffer syms = read(raf, symOff, (int) symSize);
                    byte[] strings = new byte[(int) strSize];
                    raf.seek(strOff);
                    raf.readFully(strings);
                    boolean imports = false, exports = false;
                    for (long s = 0; s + entsize <= symSize; s += entsize) {
                        int nameAt = syms.getInt((int) s);
                        int shndx = syms.getShort((int) s + 6) & 0xFFFF;
                        String name = cString(strings, nameAt);
                        if (name.isEmpty()) continue;
                        if (shndx == 0) { if (name.equals("JNI_GetCreatedJavaVMs")) imports = true; }
                        else if (jniExport(name)) exports = true;
                    }
                    return loaderTraits(imports, exports);
                }
            } catch (IOException | RuntimeException unreadable) { return false; }
            return false;
        }

        private static ByteBuffer read(RandomAccessFile raf, long offset, int size) throws IOException {
            byte[] data = new byte[size];
            raf.seek(offset);
            raf.readFully(data);
            return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        }

        private static String cString(byte[] data, int at) {
            if (at < 0 || at >= data.length) return "";
            int end = at;
            while (end < data.length && data[end] != 0 && end - at < 256) end++;
            return new String(data, at, end - at, StandardCharsets.ISO_8859_1);
        }
    }

    // ---------------------------------------------------------------- Windows

    static final class Windows {
        private static final Map<String, Boolean> LOADER_CACHE = new HashMap<>();
        private static final Set<Long> CLEAN_ALLOCATIONS = new HashSet<>();
        /** OpenGL entry points that injected cheats hook in LWJGL to get a render callback. */
        private static final String[] LWJGL_TARGETS = {
                "Java_org_lwjgl_opengl_GL11C_glClear", "Java_org_lwjgl_opengl_GL11_nglClear",
                "Java_org_lwjgl_opengl_GL11C_glDrawArrays", "Java_org_lwjgl_opengl_GL11C_nglDrawElements",
                "Java_org_lwjgl_opengl_GL11C_glFlush", "Java_org_lwjgl_opengl_GL11C_glFinish"};

        static synchronized boolean injected() {
            var kernel = com.sun.jna.platform.win32.Kernel32.INSTANCE;
            var self = kernel.GetCurrentProcess();
            Path home = javaHome();
            int pid = Math.toIntExact(ProcessHandle.current().pid());
            for (var module : com.sun.jna.platform.win32.Kernel32Util.getModules(pid)) {
                long base = com.sun.jna.Pointer.nativeValue(module.modBaseAddr);
                Path path;
                try { path = Path.of(module.szExePath()).toAbsolutePath().normalize(); }
                catch (RuntimeException bad) { continue; }
                String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
                if (name.startsWith("lwjgl") && hookedExports(self, base)) return true;
                if (underJavaHome(path, home)) continue;
                String key = path + "|" + Long.toHexString(base);
                if (LOADER_CACHE.computeIfAbsent(key, k -> loaderModule(self, base))) return true;
            }
            return manuallyMappedImage(self);
        }

        /** Imports JNI_GetCreatedJavaVMs from jvm.dll and has no JNI exports. */
        private static boolean loaderModule(com.sun.jna.platform.win32.WinNT.HANDLE self, long base) {
            Pe pe = Pe.at(memory(self), base);
            if (pe == null) return false;
            boolean imports = pe.importsFrom(memory(self), "jvm.dll", "JNI_GetCreatedJavaVMs");
            if (!imports) return false;
            for (String export : pe.exportNames(memory(self))) if (jniExport(export)) return false;
            return true;
        }

        private static boolean hookedExports(com.sun.jna.platform.win32.WinNT.HANDLE self, long base) {
            Pe pe = Pe.at(memory(self), base);
            if (pe == null) return false;
            Map<String, Long> exports = pe.exports(memory(self), Set.of(LWJGL_TARGETS));
            for (long address : exports.values()) {
                byte[] code = read(self, address, 12);
                if (code == null) continue;
                long target = jumpTarget(code, address, memory(self));
                // A compiler tail call (jmp to an import or inside the DLL) always lands in a loaded image.
                // An inline hook lands in a trampoline in private memory or in a manually mapped DLL.
                if (target != 0 && !insideImage(self, target)) return true;
            }
            return false;
        }

        /** Destination of a jump at the very start of a function, or 0 when the function does not start with one. */
        static long jumpTarget(byte[] c, long address, Mem memory) {
            int b0 = c[0] & 0xFF, b1 = c[1] & 0xFF;
            if (b0 == 0xE9) return address + 5 + leInt(c, 1);                              // jmp rel32
            if (b0 == 0xFF && b1 == 0x25) {                                                 // jmp [rip+disp32]
                byte[] slot = memory.read(address + 6 + leInt(c, 2), 8);
                return slot == null ? 0 : ByteBuffer.wrap(slot).order(ByteOrder.LITTLE_ENDIAN).getLong();
            }
            if (b0 == 0x68 && (c[5] & 0xFF) == 0xC3) return leInt(c, 1) & 0xFFFFFFFFL;       // push imm32; ret
            if ((b0 == 0x48 && b1 == 0xB8 && (c[10] & 0xFF) == 0xFF && (c[11] & 0xFF) == 0xE0)   // mov rax, imm64; jmp rax
                    || (b0 == 0x49 && b1 == 0xBB && (c[10] & 0xFF) == 0x41 && (c[11] & 0xFF) == 0xFF))
                return ByteBuffer.wrap(c, 2, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
            return 0;
        }

        private static int leInt(byte[] b, int at) {
            return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8 | (b[at + 2] & 0xFF) << 16 | (b[at + 3] & 0xFF) << 24;
        }

        private static boolean insideImage(com.sun.jna.platform.win32.WinNT.HANDLE self, long address) {
            var info = new com.sun.jna.platform.win32.WinNT.MEMORY_BASIC_INFORMATION();
            var written = com.sun.jna.platform.win32.Kernel32.INSTANCE.VirtualQueryEx(self,
                    new com.sun.jna.Pointer(address), info, new com.sun.jna.platform.win32.BaseTSD.SIZE_T(info.size()));
            if (written.longValue() == 0) return true; // cannot tell: do not report
            return info.state.intValue() == 0x1000 && info.type.intValue() == 0x1000000; // MEM_COMMIT, MEM_IMAGE
        }

        /** Executable MEM_PRIVATE memory whose allocation begins with a valid PE header. */
        private static boolean manuallyMappedImage(com.sun.jna.platform.win32.WinNT.HANDLE self) {
            var kernel = com.sun.jna.platform.win32.Kernel32.INSTANCE;
            var info = new com.sun.jna.platform.win32.WinNT.MEMORY_BASIC_INFORMATION();
            long address = 0;
            Set<Long> seen = new HashSet<>();
            while (address >= 0 && address < 0x7FFFFFFF0000L) {
                var written = kernel.VirtualQueryEx(self, new com.sun.jna.Pointer(address), info,
                        new com.sun.jna.platform.win32.BaseTSD.SIZE_T(info.size()));
                if (written.longValue() == 0) break;
                long size = info.regionSize.longValue();
                int protect = info.protect.intValue();
                boolean executable = (protect & 0xF0) != 0 && (protect & 0x100) == 0; // EXECUTE_*, not PAGE_GUARD
                if (info.state.intValue() == 0x1000 && info.type.intValue() == 0x20000 && executable) {
                    long allocation = com.sun.jna.Pointer.nativeValue(info.allocationBase);
                    if (seen.add(allocation) && !CLEAN_ALLOCATIONS.contains(allocation)) {
                        if (Pe.at(memory(self), allocation) != null) return true;
                        CLEAN_ALLOCATIONS.add(allocation);
                    }
                }
                long next = com.sun.jna.Pointer.nativeValue(info.baseAddress) + size;
                if (next <= address) break;
                address = next;
            }
            CLEAN_ALLOCATIONS.retainAll(seen);
            return false;
        }

        /** ReadProcessMemory on our own process: an unreadable address returns null instead of crashing. */
        static byte[] read(com.sun.jna.platform.win32.WinNT.HANDLE self, long address, int size) {
            if (address <= 0 || size <= 0) return null;
            var buffer = new com.sun.jna.Memory(size);
            var got = new com.sun.jna.ptr.IntByReference();
            if (!com.sun.jna.platform.win32.Kernel32.INSTANCE.ReadProcessMemory(self,
                    new com.sun.jna.Pointer(address), buffer, size, got) || got.getValue() != size) return null;
            return buffer.getByteArray(0, size);
        }

        /** Memory source for the PE reader; in the game it is our own process. */
        interface Mem { byte[] read(long address, int size); }

        static Mem memory(com.sun.jna.platform.win32.WinNT.HANDLE self) { return (a, n) -> read(self, a, n); }

        static String readString(Mem self, long address) {
            StringBuilder out = new StringBuilder();
            while (out.length() < 512) {
                int chunk = (int) Math.min(64, 4096 - (address & 4095));
                byte[] data = self.read(address, chunk);
                if (data == null) return out.toString();
                for (byte b : data) {
                    if (b == 0) return out.toString();
                    out.append((char) (b & 0xFF));
                }
                address += chunk;
            }
            return out.toString();
        }

        /** Minimal reader of a PE image already mapped in memory (RVA = offset from base). */
        static final class Pe {
            final long base;
            final long exportRva, importRva;
            final boolean wide;

            private Pe(long base, long exportRva, long importRva, boolean wide) {
                this.base = base; this.exportRva = exportRva; this.importRva = importRva; this.wide = wide;
            }

            static Pe at(Mem self, long base) {
                byte[] dos = self.read(base, 64);
                if (dos == null || dos[0] != 'M' || dos[1] != 'Z') return null;
                int lfanew = le(dos, 0x3C);
                if (lfanew < 64 || lfanew > 4096) return null;
                byte[] nt = self.read(base + lfanew, 24 + 240);
                if (nt == null || nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0) return null;
                int magic = (nt[24] & 0xFF) | (nt[25] & 0xFF) << 8;
                int dirs;
                if (magic == 0x20B) dirs = 24 + 112;
                else if (magic == 0x10B) dirs = 24 + 96;
                else return null;
                return new Pe(base, le(nt, dirs) & 0xFFFFFFFFL, le(nt, dirs + 8) & 0xFFFFFFFFL, magic == 0x20B);
            }

            boolean importsFrom(Mem self, String dll, String function) {
                if (importRva == 0) return false;
                for (int i = 0; i < 1024; i++) {
                    byte[] d = self.read(base + importRva + i * 20L, 20);
                    if (d == null) return false;
                    long thunks = le(d, 0) & 0xFFFFFFFFL, nameRva = le(d, 12) & 0xFFFFFFFFL;
                    long iat = le(d, 16) & 0xFFFFFFFFL;
                    if (nameRva == 0 && thunks == 0 && iat == 0) return false;
                    if (!readString(self, base + nameRva).equalsIgnoreCase(dll)) continue;
                    long table = thunks != 0 ? thunks : iat;
                    int width = wide ? 8 : 4;
                    for (int t = 0; t < 4096; t++) {
                        byte[] entry = self.read(base + table + (long) t * width, width);
                        if (entry == null) break;
                        long value = wide ? ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN).getLong()
                                : le(entry, 0) & 0xFFFFFFFFL;
                        if (value == 0) break;
                        if (wide ? value < 0 : (value & 0x80000000L) != 0) continue; // import by ordinal
                        if (readString(self, base + (value & 0x7FFFFFFFL) + 2).equals(function)) return true;
                    }
                    // jvm.dll imported but the name table was bound/erased: still a loader
                    if (thunks == 0) return true;
                }
                return false;
            }

            List<String> exportNames(Mem self) {
                List<String> names = new ArrayList<>();
                if (exportRva == 0) return names;
                byte[] dir = self.read(base + exportRva, 40);
                if (dir == null) return names;
                int count = Math.min(le(dir, 24), 65536);
                long namesRva = le(dir, 32) & 0xFFFFFFFFL;
                byte[] table = count > 0 ? self.read(base + namesRva, count * 4) : null;
                if (table == null) return names;
                for (int i = 0; i < count; i++) names.add(readString(self, base + (le(table, i * 4) & 0xFFFFFFFFL)));
                return names;
            }

            Map<String, Long> exports(Mem self, Set<String> wanted) {
                Map<String, Long> found = new HashMap<>();
                if (exportRva == 0) return found;
                byte[] dir = self.read(base + exportRva, 40);
                if (dir == null) return found;
                int functions = Math.min(le(dir, 20), 65536), count = Math.min(le(dir, 24), 65536);
                long funcRva = le(dir, 28) & 0xFFFFFFFFL, namesRva = le(dir, 32) & 0xFFFFFFFFL;
                long ordRva = le(dir, 36) & 0xFFFFFFFFL;
                if (count <= 0 || functions <= 0) return found;
                byte[] names = self.read(base + namesRva, count * 4);
                byte[] ordinals = self.read(base + ordRva, count * 2);
                byte[] funcs = self.read(base + funcRva, functions * 4);
                if (names == null || ordinals == null || funcs == null) return found;
                for (int i = 0; i < count && found.size() < wanted.size(); i++) {
                    String name = readString(self, base + (le(names, i * 4) & 0xFFFFFFFFL));
                    if (!wanted.contains(name)) continue;
                    int ordinal = (ordinals[i * 2] & 0xFF) | (ordinals[i * 2 + 1] & 0xFF) << 8;
                    if (ordinal >= functions) continue;
                    found.put(name, base + (le(funcs, ordinal * 4) & 0xFFFFFFFFL));
                }
                return found;
            }

            private static int le(byte[] b, int at) {
                return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8 | (b[at + 2] & 0xFF) << 16 | (b[at + 3] & 0xFF) << 24;
            }
        }
    }
}
