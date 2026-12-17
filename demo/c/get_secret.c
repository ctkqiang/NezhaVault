/* NezhaVault 零依赖 C11 原始二进制帧客户端示例。
 * 仅使用 POSIX/C11 标准库（无 OpenSSL/libcurl 依赖），内置 SM3 与 HMAC-SM3。
 *
 * 编译与用法：
 *   cc -O2 demo/c/get_secret.c -o /tmp/nezha-demo-c
 *   /tmp/nezha-demo-c testing
 *   /tmp/nezha-demo-c testing.1 --raw
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define REQ_MAGIC 0x4E5A5631u
#define RESP_MAGIC 0x4E5A5231u
#define OP_SECRET_GET 0x11u
#define TAG_NAME 0x0001u
#define TAG_VALUE 0x0002u
#define TAG_VERSION 0x0003u
#define FLAG_EXPLICIT 0x0001u

static inline uint32_t rotl32(uint32_t x, unsigned n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}
static inline uint32_t p0(uint32_t x) { return x ^ rotl32(x, 9) ^ rotl32(x, 17); }
static inline uint32_t p1(uint32_t x) { return x ^ rotl32(x, 15) ^ rotl32(x, 23); }

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static void sm3(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    size_t pad = (56u - ((len + 1u) % 64u) + 64u) % 64u;
    size_t total = len + 1u + pad + 8u;
    uint8_t *msg = (uint8_t *)calloc(1, total);
    if (!msg) exit(1);
    if (len > 0) memcpy(msg, data, len);
    msg[len] = 0x80;
    put_be64(msg + total - 8, (uint64_t)len * 8u);

    uint32_t w[68];
    for (size_t off = 0; off < total; off += 64) {
        for (int i = 0; i < 16; i++) w[i] = be32(msg + off + i * 4);
        for (int j = 16; j < 68; j++) {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ rotl32(w[j - 3], 15)) ^
                   rotl32(w[j - 13], 7) ^ w[j - 6];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int j = 0; j < 64; j++) {
            uint32_t tj = (j < 16) ? 0x79cc4519u : 0x7a879d8au;
            uint32_t ss1 = rotl32(rotl32(a, 12) + e + rotl32(tj, (unsigned)j), 7);
            uint32_t ss2 = ss1 ^ rotl32(a, 12);
            uint32_t ff = (j < 16) ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
            uint32_t gg = (j < 16) ? (e ^ f ^ g) : ((e & f) | (~e & g));
            uint32_t tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
            uint32_t tt2 = gg + hh + ss1 + w[j];
            d = c;
            c = rotl32(b, 9);
            b = a;
            a = tt1;
            hh = g;
            g = rotl32(f, 19);
            f = e;
            e = p0(tt2);
        }
        h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
        h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;
    }
    free(msg);
    for (int i = 0; i < 8; i++) put_be32(out + i * 4, h[i]);
}

static void hmac_sm3(const uint8_t *key, size_t klen, const uint8_t *data, size_t dlen, uint8_t out[32]) {
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (klen > 64) {
        sm3(key, klen, k);
    } else {
        memcpy(k, key, klen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    uint8_t *inner = (uint8_t *)malloc(64 + dlen);
    if (!inner) exit(1);
    memcpy(inner, ipad, 64);
    if (dlen > 0) memcpy(inner + 64, data, dlen);
    uint8_t ih[32];
    sm3(inner, 64 + dlen, ih);
    free(inner);

    uint8_t outer[96];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, ih, 32);
    sm3(outer, 96, out);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *s, uint8_t *out, size_t max_out) {
    size_t n = strlen(s);
    if ((n & 1u) || n / 2u > max_out) return -1;
    for (size_t i = 0; i < n / 2u; i++) {
        int hi = hex_val(s[i * 2]), lo = hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2u);
}

static void read_env_kv(const char *path, const char *key, char *dst, size_t dst_sz) {
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[512];
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "export ", 7) == 0) p += 7;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *v = p + klen + 1;
            size_t vl = strlen(v);
            while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r' || v[vl - 1] == ' ')) vl--;
            if (vl >= 2 && ((v[0] == '"' && v[vl - 1] == '"') || (v[0] == '\'' && v[vl - 1] == '\''))) {
                v++;
                vl -= 2;
            }
            if (vl >= dst_sz) vl = dst_sz - 1;
            memcpy(dst, v, vl);
            dst[vl] = '\0';
            break;
        }
    }
    fclose(fp);
}

static void pick_cfg(const char *env_file, const char *key, char *dst, size_t dst_sz) {
    dst[0] = '\0';
    const char *e = getenv(key);
    if (e && e[0]) {
        snprintf(dst, dst_sz, "%s", e);
        return;
    }
    read_env_kv(env_file, key, dst, dst_sz);
}

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, buf + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

int main(int argc, char **argv) {
    int raw = 0;
    const char *key_spec = "testing";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--raw") == 0) raw = 1;
        else if (argv[i][0] != '-') key_spec = argv[i];
    }

    const char *home = getenv("HOME");
    if (!home) home = "";
    char env_file[512];
    const char *ne = getenv("NEZHA_ENV");
    if (ne && ne[0]) snprintf(env_file, sizeof(env_file), "%s", ne);
    else snprintf(env_file, sizeof(env_file), "%s/.nezha/admin.env", home);

    char sock_path[256], dev_id[128], cap_id[64], cap_key_hex[128];
    pick_cfg(env_file, "NEZHA_SOCKET", sock_path, sizeof(sock_path));
    if (!sock_path[0]) snprintf(sock_path, sizeof(sock_path), "%s/.nezha/nezha.sock", home);
    pick_cfg(env_file, "NEZHA_DEV_ID", dev_id, sizeof(dev_id));
    pick_cfg(env_file, "NEZHA_CAP_ID", cap_id, sizeof(cap_id));
    if (!cap_id[0]) pick_cfg(env_file, "NEZHA_ADMIN_ID", cap_id, sizeof(cap_id));
    pick_cfg(env_file, "NEZHA_CAP_KEY", cap_key_hex, sizeof(cap_key_hex));
    if (!cap_key_hex[0]) pick_cfg(env_file, "NEZHA_ADMIN_KEY", cap_key_hex, sizeof(cap_key_hex));

    uint8_t cap_key[32];
    if (!cap_id[0] || hex_decode(cap_key_hex, cap_key, 32) != 32) {
        fprintf(stderr, "[c] error: missing or invalid NEZHA_CAP_ID/NEZHA_CAP_KEY\n");
        return 1;
    }

    char name[128];
    uint32_t ver = 0;
    int has_ver = 0;
    const char *dot = strrchr(key_spec, '.');
    if (dot) {
        size_t nlen = (size_t)(dot - key_spec);
        if (nlen == 0 || nlen >= sizeof(name)) {
            fprintf(stderr, "[c] error: invalid key.version: %s\n", key_spec);
            return 1;
        }
        memcpy(name, key_spec, nlen);
        name[nlen] = '\0';
        const char *vs = dot + 1;
        if (*vs == 'v') vs++;
        char *endp = NULL;
        unsigned long pv = strtoul(vs, &endp, 10);
        if (!*vs || *endp || pv == 0 || pv > 0xFFFFFFFFul) {
            fprintf(stderr, "[c] error: invalid version in %s\n", key_spec);
            return 1;
        }
        ver = (uint32_t)pv;
        has_ver = 1;
    } else {
        snprintf(name, sizeof(name), "%s", key_spec);
    }

    uint8_t body[256];
    size_t blen = 0;
    size_t name_len = strlen(name);
    put_be16(body + blen, TAG_NAME);
    put_be16(body + blen + 2, (uint16_t)name_len);
    memcpy(body + blen + 4, name, name_len);
    blen += 4 + name_len;
    uint16_t flags = 0;
    if (has_ver) {
        flags = FLAG_EXPLICIT;
        put_be16(body + blen, TAG_VERSION);
        put_be16(body + blen + 2, 4);
        put_be32(body + blen + 4, ver);
        blen += 8;
    }

    uint8_t auth_type = dev_id[0] ? 2 : 1;
    const char *principal = dev_id[0] ? dev_id : "admin";
    size_t plen = strlen(principal), clen = strlen(cap_id);
    uint32_t auth_len = (uint32_t)(40 + plen + clen);

    uint8_t hdr[48];
    put_be32(hdr + 0, REQ_MAGIC);
    hdr[4] = 1;
    hdr[5] = OP_SECRET_GET;
    put_be16(hdr + 6, flags);
    put_be32(hdr + 8, (uint32_t)blen);
    put_be32(hdr + 12, auth_len);
    put_be64(hdr + 16, 1);
    put_be64(hdr + 24, (uint64_t)time(NULL));
    int rfd = open("/dev/urandom", O_RDONLY);
    if (rfd < 0 || read_exact(rfd, hdr + 32, 16) != 0) {
        fprintf(stderr, "[c] error: urandom failed\n");
        if (rfd >= 0) close(rfd);
        return 1;
    }
    close(rfd);

    uint8_t prefix[8] = { auth_type, 1, 0, 0, 0, 0, 0, 0 };
    put_be16(prefix + 2, (uint16_t)plen);
    put_be16(prefix + 4, (uint16_t)clen);

    uint8_t transcript[512];
    size_t tlen = 0;
    memcpy(transcript + tlen, hdr, 48); tlen += 48;
    memcpy(transcript + tlen, prefix, 8); tlen += 8;
    memcpy(transcript + tlen, principal, plen); tlen += plen;
    memcpy(transcript + tlen, cap_id, clen); tlen += clen;
    memcpy(transcript + tlen, body, blen); tlen += blen;

    uint8_t mac[32];
    hmac_sm3(cap_key, 32, transcript, tlen, mac);

    uint8_t frame[560];
    size_t flen = 0;
    memcpy(frame + flen, hdr, 48); flen += 48;
    memcpy(frame + flen, prefix, 8); flen += 8;
    memcpy(frame + flen, mac, 32); flen += 32;
    memcpy(frame + flen, principal, plen); flen += plen;
    memcpy(frame + flen, cap_id, clen); flen += clen;
    memcpy(frame + flen, body, blen); flen += blen;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("[c] socket");
        return 1;
    }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("[c] connect");
        close(fd);
        return 1;
    }
    if (write_all(fd, frame, flen) != 0) {
        perror("[c] write");
        close(fd);
        return 1;
    }

    uint8_t rh[32];
    if (read_exact(fd, rh, 32) != 0) {
        fprintf(stderr, "[c] error: short response header\n");
        close(fd);
        return 1;
    }
    if (be32(rh) != RESP_MAGIC) {
        fprintf(stderr, "[c] error: bad response magic\n");
        close(fd);
        return 1;
    }
    if (rh[5] != 0) {
        fprintf(stderr, "[c] error: vault status=%u\n", rh[5]);
        close(fd);
        return 1;
    }
    uint32_t rblen = be32(rh + 8);
    if (rblen > 8192) {
        fprintf(stderr, "[c] error: response too large\n");
        close(fd);
        return 1;
    }
    uint8_t rbody[8192];
    if (read_exact(fd, rbody, rblen) != 0) {
        fprintf(stderr, "[c] error: short response body\n");
        close(fd);
        return 1;
    }
    close(fd);

    const uint8_t *val = NULL;
    size_t vlen = 0;
    uint32_t got_ver = 0;
    for (size_t off = 0; off + 4 <= rblen;) {
        uint16_t tag = be16(rbody + off);
        uint16_t len = be16(rbody + off + 2);
        if (off + 4 + len > rblen) break;
        if (tag == TAG_VALUE) {
            val = rbody + off + 4;
            vlen = len;
        } else if (tag == TAG_VERSION && len == 4) {
            got_ver = be32(rbody + off + 4);
        }
        off += 4 + len;
    }
    if (!val) {
        fprintf(stderr, "[c] error: missing TAG_VALUE\n");
        return 1;
    }
    if (raw) {
        fwrite(val, 1, vlen, stdout);
    } else {
        printf("[c] %s (v%u) = %.*s\n", key_spec, got_ver, (int)vlen, (const char *)val);
    }
    return 0;
}
