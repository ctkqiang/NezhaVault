// NezhaVault 零依赖 Java 16+ 原始二进制帧客户端示例（支持单文件直接运行）。
// 仅使用 JDK 标准库（UnixDomainSocketAddress + SocketChannel），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   java demo/java/GetSecret.java testing
//   java demo/java/GetSecret.java testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> java demo/java/GetSecret.java prod_api.1 --raw

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

public class GetSecret {
    private static final int REQ_MAGIC = 0x4E5A5631;
    private static final int RESP_MAGIC = 0x4E5A5231;
    private static final byte OP_SECRET_GET = 0x11;
    private static final int TAG_NAME = 0x0001;
    private static final int TAG_VALUE = 0x0002;
    private static final int TAG_VERSION = 0x0003;
    private static final short FLAG_EXPLICIT_VERSION = 0x0001;

    private static int rotl(int x, int n) {
        return Integer.rotateLeft(x, n & 31);
    }

    private static int p0(int x) {
        return x ^ rotl(x, 9) ^ rotl(x, 17);
    }

    private static int p1(int x) {
        return x ^ rotl(x, 15) ^ rotl(x, 23);
    }

    public static byte[] sm3(byte[] data) {
        int[] h = {
            0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
            0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
        };
        long bitLen = (long) data.length * 8L;
        int pad = ((56 - ((data.length + 1) % 64)) + 64) % 64;
        byte[] msg = new byte[data.length + 1 + pad + 8];
        System.arraycopy(data, 0, msg, 0, data.length);
        msg[data.length] = (byte) 0x80;
        ByteBuffer.wrap(msg, msg.length - 8, 8).order(ByteOrder.BIG_ENDIAN).putLong(bitLen);

        int[] w = new int[68];
        ByteBuffer bb = ByteBuffer.wrap(msg).order(ByteOrder.BIG_ENDIAN);
        for (int off = 0; off < msg.length; off += 64) {
            for (int i = 0; i < 16; i++) {
                w[i] = bb.getInt(off + i * 4);
            }
            for (int j = 16; j < 68; j++) {
                w[j] = p1(w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15))
                        ^ rotl(w[j - 13], 7) ^ w[j - 6];
            }
            int a = h[0], b = h[1], c = h[2], d = h[3];
            int e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int j = 0; j < 64; j++) {
                int tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
                int ss1 = rotl(rotl(a, 12) + e + rotl(tj, j), 7);
                int ss2 = ss1 ^ rotl(a, 12);
                int ff = j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
                int gg = j < 16 ? (e ^ f ^ g) : ((e & f) | (~e & g));
                int tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
                int tt2 = gg + hh + ss1 + w[j];
                d = c;
                c = rotl(b, 9);
                b = a;
                a = tt1;
                hh = g;
                g = rotl(f, 19);
                f = e;
                e = p0(tt2);
            }
            h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
            h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;
        }
        ByteBuffer out = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN);
        for (int word : h) out.putInt(word);
        return out.array();
    }

    public static byte[] hmacSm3(byte[] key, byte[] data) {
        byte[] k = new byte[64];
        if (key.length > 64) {
            System.arraycopy(sm3(key), 0, k, 0, 32);
        } else {
            System.arraycopy(key, 0, k, 0, key.length);
        }
        byte[] inner = new byte[64 + data.length];
        byte[] outer = new byte[96];
        for (int i = 0; i < 64; i++) {
            inner[i] = (byte) (k[i] ^ 0x36);
            outer[i] = (byte) (k[i] ^ 0x5c);
        }
        System.arraycopy(data, 0, inner, 64, data.length);
        System.arraycopy(sm3(inner), 0, outer, 64, 32);
        return sm3(outer);
    }

    private static byte[] hexDecode(String s) {
        if ((s.length() & 1) != 0) throw new IllegalArgumentException("odd hex length");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static Map<String, String> loadEnvFile(Path path) {
        Map<String, String> m = new HashMap<>();
        if (!Files.isRegularFile(path)) return m;
        try {
            for (String raw : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                String line = raw.trim();
                if (line.startsWith("export ")) line = line.substring(7).trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int eq = line.indexOf('=');
                if (eq < 0) continue;
                String k = line.substring(0, eq).trim();
                String v = line.substring(eq + 1).trim();
                if (v.length() >= 2 && ((v.startsWith("\"") && v.endsWith("\""))
                        || (v.startsWith("'") && v.endsWith("'")))) {
                    v = v.substring(1, v.length() - 1);
                }
                m.put(k, v);
            }
        } catch (IOException ignored) {
        }
        return m;
    }

    private static void readExact(SocketChannel ch, ByteBuffer dst) throws IOException {
        while (dst.hasRemaining()) {
            int r = ch.read(dst);
            if (r < 0) throw new IOException("unexpected EOF from vault");
        }
        dst.flip();
    }

    private static byte[] tlv(int tag, byte[] val) {
        ByteBuffer b = ByteBuffer.allocate(4 + val.length).order(ByteOrder.BIG_ENDIAN);
        b.putShort((short) tag).putShort((short) val.length).put(val);
        return b.array();
    }

    public static void main(String[] args) {
        boolean raw = false;
        String keySpec = "testing";
        for (String a : args) {
            if ("--raw".equals(a)) raw = true;
            else if (!a.startsWith("-")) keySpec = a;
        }
        try {
            String home = System.getProperty("user.home", "");
            String envPath = System.getenv("NEZHA_ENV");
            if (envPath == null || envPath.isEmpty()) envPath = home + "/.nezha/admin.env";
            Map<String, String> fcfg = loadEnvFile(Path.of(envPath));

            java.util.function.BiFunction<String, String, String> pick = (k, fb) -> {
                String v = System.getenv(k);
                if (v != null && !v.isEmpty()) return v;
                String fv = fcfg.get(k);
                if (fv != null && !fv.isEmpty()) return fv;
                return fb;
            };

            String sockPath = pick.apply("NEZHA_SOCKET", home + "/.nezha/nezha.sock");
            String devId = pick.apply("NEZHA_DEV_ID", "");
            String capId = pick.apply("NEZHA_CAP_ID", pick.apply("NEZHA_ADMIN_ID", ""));
            String capKeyHex = pick.apply("NEZHA_CAP_KEY", pick.apply("NEZHA_ADMIN_KEY", ""));
            if (capId.isEmpty() || capKeyHex.isEmpty()) {
                throw new IllegalStateException("missing NEZHA_CAP_ID/NEZHA_CAP_KEY");
            }
            byte[] capKey = hexDecode(capKeyHex);
            byte authType = devId.isEmpty() ? (byte) 1 : (byte) 2;
            byte[] principal = (devId.isEmpty() ? "admin" : devId).getBytes(StandardCharsets.UTF_8);
            byte[] capIdBytes = capId.getBytes(StandardCharsets.UTF_8);

            String name = keySpec;
            Integer version = null;
            int dot = keySpec.lastIndexOf('.');
            if (dot >= 0) {
                name = keySpec.substring(0, dot);
                String vs = keySpec.substring(dot + 1);
                if (vs.startsWith("v")) vs = vs.substring(1);
                int parsed = Integer.parseInt(vs);
                if (name.isEmpty() || parsed <= 0) {
                    throw new IllegalArgumentException("invalid key.version: " + keySpec);
                }
                version = parsed;
            }

            ByteArrayOutputStream bodyOut = new ByteArrayOutputStream();
            bodyOut.write(tlv(TAG_NAME, name.getBytes(StandardCharsets.UTF_8)));
            short flags = 0;
            if (version != null) {
                flags = FLAG_EXPLICIT_VERSION;
                byte[] vb = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(version).array();
                bodyOut.write(tlv(TAG_VERSION, vb));
            }
            byte[] body = bodyOut.toByteArray();

            int authLen = 40 + principal.length + capIdBytes.length;
            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            ByteBuffer hdr = ByteBuffer.allocate(48).order(ByteOrder.BIG_ENDIAN);
            hdr.putInt(REQ_MAGIC)
               .put((byte) 1)
               .put(OP_SECRET_GET)
               .putShort(flags)
               .putInt(body.length)
               .putInt(authLen)
               .putLong(1L)
               .putLong(Instant.now().getEpochSecond())
               .put(nonce);

            ByteBuffer prefix = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN);
            prefix.put(authType)
                  .put((byte) 1)
                  .putShort((short) principal.length)
                  .putShort((short) capIdBytes.length)
                  .putShort((short) 0);

            ByteArrayOutputStream transcript = new ByteArrayOutputStream();
            transcript.write(hdr.array());
            transcript.write(prefix.array());
            transcript.write(principal);
            transcript.write(capIdBytes);
            transcript.write(body);
            byte[] mac = hmacSm3(capKey, transcript.toByteArray());

            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            frame.write(hdr.array());
            frame.write(prefix.array());
            frame.write(mac);
            frame.write(principal);
            frame.write(capIdBytes);
            frame.write(body);

            try (SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                ch.connect(UnixDomainSocketAddress.of(sockPath));
                ByteBuffer wb = ByteBuffer.wrap(frame.toByteArray());
                while (wb.hasRemaining()) ch.write(wb);

                ByteBuffer rh = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN);
                readExact(ch, rh);
                if (rh.getInt(0) != RESP_MAGIC) throw new IOException("bad response magic");
                int status = Byte.toUnsignedInt(rh.get(5));
                if (status != 0) throw new IOException("vault error status=" + status);
                int rblen = rh.getInt(8);

                ByteBuffer rb = ByteBuffer.allocate(rblen).order(ByteOrder.BIG_ENDIAN);
                readExact(ch, rb);
                byte[] rbody = rb.array();
                byte[] val = null;
                int gotVer = 0;
                for (int off = 0; off + 4 <= rbody.length;) {
                    int tag = Short.toUnsignedInt(rb.getShort(off));
                    int len = Short.toUnsignedInt(rb.getShort(off + 2));
                    if (tag == TAG_VALUE) {
                        val = Arrays.copyOfRange(rbody, off + 4, off + 4 + len);
                    } else if (tag == TAG_VERSION && len == 4) {
                        gotVer = rb.getInt(off + 4);
                    }
                    off += 4 + len;
                }
                if (val == null) throw new IOException("missing TAG_VALUE");
                if (raw) {
                    System.out.write(val);
                    System.out.flush();
                } else {
                    System.out.printf("[java] %s (v%d) = %s%n",
                            keySpec, gotVer, new String(val, StandardCharsets.UTF_8));
                }
            }
        } catch (Exception e) {
            System.err.println("[java] error: " + e.getMessage());
            System.exit(1);
        }
    }
}
