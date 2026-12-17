// NezhaVault 零依赖 C++17 原始二进制帧客户端示例。
// 仅使用 C++17 与 POSIX 标准头文件，内置 SM3 与 HMAC-SM3。
//
// 编译与用法：
//   c++ -std=c++17 -O2 demo/raw/cpp/get_secret.cc -o /tmp/nezha-demo-cpp
//   /tmp/nezha-demo-cpp testing
//   /tmp/nezha-demo-cpp testing.1 --raw

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace nezha {

constexpr uint32_t kReqMagic = 0x4E5A5631u;
constexpr uint32_t kRespMagic = 0x4E5A5231u;
constexpr uint8_t kOpSecretGet = 0x11u;
constexpr uint16_t kTagName = 0x0001u;
constexpr uint16_t kTagValue = 0x0002u;
constexpr uint16_t kTagVersion = 0x0003u;
constexpr uint16_t kFlagExplicit = 0x0001u;

inline uint32_t rotl(uint32_t x, unsigned n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}
inline uint32_t p0(uint32_t x) { return x ^ rotl(x, 9) ^ rotl(x, 17); }
inline uint32_t p1(uint32_t x) { return x ^ rotl(x, 15) ^ rotl(x, 23); }

void append_be16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
}
void append_be32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v >> 24));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
}
void append_be64(std::vector<uint8_t> &b, uint64_t v) {
    for (int i = 56; i >= 0; i -= 8) b.push_back(static_cast<uint8_t>(v >> i));
}
uint16_t read_be16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t read_be32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

std::array<uint8_t, 32> sm3(const uint8_t *data, size_t len) {
    uint32_t h[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    append_be64(msg, static_cast<uint64_t>(len) * 8u);

    uint32_t w[68];
    for (size_t off = 0; off < msg.size(); off += 64) {
        for (int i = 0; i < 16; i++) w[i] = read_be32(msg.data() + off + i * 4);
        for (int j = 16; j < 68; j++) {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)) ^
                   rotl(w[j - 13], 7) ^ w[j - 6];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int j = 0; j < 64; j++) {
            uint32_t tj = (j < 16) ? 0x79cc4519u : 0x7a879d8au;
            uint32_t ss1 = rotl(rotl(a, 12) + e + rotl(tj, static_cast<unsigned>(j)), 7);
            uint32_t ss2 = ss1 ^ rotl(a, 12);
            uint32_t ff = (j < 16) ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
            uint32_t gg = (j < 16) ? (e ^ f ^ g) : ((e & f) | (~e & g));
            uint32_t tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
            uint32_t tt2 = gg + hh + ss1 + w[j];
            d = c; c = rotl(b, 9); b = a; a = tt1;
            hh = g; g = rotl(f, 19); f = e; e = p0(tt2);
        }
        h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
        h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
    }
    return out;
}

std::array<uint8_t, 32> hmac_sm3(const std::vector<uint8_t> &key, const std::vector<uint8_t> &data) {
    std::array<uint8_t, 64> k{};
    if (key.size() > 64) {
        auto s = sm3(key.data(), key.size());
        std::copy(s.begin(), s.end(), k.begin());
    } else {
        std::copy(key.begin(), key.end(), k.begin());
    }
    std::vector<uint8_t> inner(64 + data.size());
    std::array<uint8_t, 96> outer{};
    for (size_t i = 0; i < 64; i++) {
        inner[i] = k[i] ^ 0x36;
        outer[i] = k[i] ^ 0x5c;
    }
    std::copy(data.begin(), data.end(), inner.begin() + 64);
    auto ih = sm3(inner.data(), inner.size());
    std::copy(ih.begin(), ih.end(), outer.begin() + 64);
    return sm3(outer.data(), outer.size());
}

std::vector<uint8_t> hex_decode(const std::string &s) {
    if (s.size() % 2 != 0) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); i++) {
        out[i] = static_cast<uint8_t>(std::stoul(s.substr(i * 2, 2), nullptr, 16));
    }
    return out;
}

std::unordered_map<std::string, std::string> load_env_file(const std::string &path) {
    std::unordered_map<std::string, std::string> m;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        auto trim = [](std::string s) {
            size_t a = s.find_first_not_of(" \t\r\n");
            if (a == std::string::npos) return std::string{};
            size_t b = s.find_last_not_of(" \t\r\n");
            return s.substr(a, b - a + 1);
        };
        line = trim(line);
        if (line.rfind("export ", 0) == 0) line = trim(line.substr(7));
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(line.substr(0, eq));
        std::string v = trim(line.substr(eq + 1));
        if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\''))) {
            v = v.substr(1, v.size() - 2);
        }
        m[k] = v;
    }
    return m;
}

struct Config {
    std::string socket_path;
    uint8_t auth_type;
    std::string principal;
    std::string cap_id;
    std::vector<uint8_t> cap_key;
};

Config load_config() {
    const char *home_c = std::getenv("HOME");
    std::string home = home_c ? home_c : "";
    const char *ne = std::getenv("NEZHA_ENV");
    std::string env_path = (ne && ne[0]) ? ne : (home + "/.nezha/admin.env");
    auto file_cfg = load_env_file(env_path);
    auto pick = [&](const char *k, const std::string &fb = "") -> std::string {
        if (const char *v = std::getenv(k); v && v[0]) return v;
        if (auto it = file_cfg.find(k); it != file_cfg.end() && !it->second.empty()) return it->second;
        return fb;
    };
    std::string sock = pick("NEZHA_SOCKET", home + "/.nezha/nezha.sock");
    std::string dev = pick("NEZHA_DEV_ID");
    std::string cid = pick("NEZHA_CAP_ID", pick("NEZHA_ADMIN_ID"));
    std::string ckey = pick("NEZHA_CAP_KEY", pick("NEZHA_ADMIN_KEY"));
    if (cid.empty() || ckey.empty()) {
        throw std::runtime_error("missing NEZHA_CAP_ID/NEZHA_CAP_KEY");
    }
    auto key_bytes = hex_decode(ckey);
    if (key_bytes.size() != 32) throw std::runtime_error("cap key must be 32 bytes");
    return Config{sock, uint8_t(dev.empty() ? 1 : 2), dev.empty() ? "admin" : dev, cid, std::move(key_bytes)};
}

void read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("socket read failed");
        }
        if (r == 0) throw std::runtime_error("unexpected EOF");
        got += static_cast<size_t>(r);
    }
}

std::pair<std::string, uint32_t> get_secret(const std::string &key_spec, const Config &cfg) {
    std::string name = key_spec;
    uint32_t ver = 0;
    bool has_ver = false;
    if (auto dot = key_spec.rfind('.'); dot != std::string::npos) {
        name = key_spec.substr(0, dot);
        std::string vs = key_spec.substr(dot + 1);
        if (!vs.empty() && vs[0] == 'v') vs.erase(0, 1);
        if (name.empty() || vs.empty()) throw std::runtime_error("invalid key.version: " + key_spec);
        size_t pos = 0;
        unsigned long pv = std::stoul(vs, &pos, 10);
        if (pos != vs.size() || pv == 0) throw std::runtime_error("invalid version in " + key_spec);
        ver = static_cast<uint32_t>(pv);
        has_ver = true;
    }

    std::vector<uint8_t> body;
    append_be16(body, kTagName);
    append_be16(body, static_cast<uint16_t>(name.size()));
    body.insert(body.end(), name.begin(), name.end());
    uint16_t flags = 0;
    if (has_ver) {
        flags = kFlagExplicit;
        append_be16(body, kTagVersion);
        append_be16(body, 4);
        append_be32(body, ver);
    }

    uint32_t auth_len = static_cast<uint32_t>(40 + cfg.principal.size() + cfg.cap_id.size());
    std::vector<uint8_t> hdr;
    append_be32(hdr, kReqMagic);
    hdr.push_back(1);
    hdr.push_back(kOpSecretGet);
    append_be16(hdr, flags);
    append_be32(hdr, static_cast<uint32_t>(body.size()));
    append_be32(hdr, auth_len);
    append_be64(hdr, 1);
    append_be64(hdr, static_cast<uint64_t>(std::time(nullptr)));
    std::ifstream ur("/dev/urandom", std::ios::binary);
    std::array<uint8_t, 16> nonce{};
    ur.read(reinterpret_cast<char *>(nonce.data()), 16);
    if (!ur) throw std::runtime_error("urandom read failed");
    hdr.insert(hdr.end(), nonce.begin(), nonce.end());

    std::vector<uint8_t> prefix;
    prefix.push_back(cfg.auth_type);
    prefix.push_back(1);
    append_be16(prefix, static_cast<uint16_t>(cfg.principal.size()));
    append_be16(prefix, static_cast<uint16_t>(cfg.cap_id.size()));
    append_be16(prefix, 0);

    std::vector<uint8_t> transcript;
    transcript.insert(transcript.end(), hdr.begin(), hdr.end());
    transcript.insert(transcript.end(), prefix.begin(), prefix.end());
    transcript.insert(transcript.end(), cfg.principal.begin(), cfg.principal.end());
    transcript.insert(transcript.end(), cfg.cap_id.begin(), cfg.cap_id.end());
    transcript.insert(transcript.end(), body.begin(), body.end());
    auto mac = hmac_sm3(cfg.cap_key, transcript);

    std::vector<uint8_t> frame;
    frame.insert(frame.end(), hdr.begin(), hdr.end());
    frame.insert(frame.end(), prefix.begin(), prefix.end());
    frame.insert(frame.end(), mac.begin(), mac.end());
    frame.insert(frame.end(), cfg.principal.begin(), cfg.principal.end());
    frame.insert(frame.end(), cfg.cap_id.begin(), cfg.cap_id.end());
    frame.insert(frame.end(), body.begin(), body.end());

    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error("socket failed");
    struct Guard {
        int fd;
        ~Guard() { ::close(fd); }
    } guard{fd};

    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", cfg.socket_path.c_str());
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        throw std::runtime_error("connect failed: " + cfg.socket_path);
    }

    size_t sent = 0;
    while (sent < frame.size()) {
        ssize_t w = ::write(fd, frame.data() + sent, frame.size() - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("write failed");
        }
        sent += static_cast<size_t>(w);
    }

    uint8_t rh[32];
    read_exact(fd, rh, 32);
    if (read_be32(rh) != kRespMagic) throw std::runtime_error("bad response magic");
    if (rh[5] != 0) throw std::runtime_error("vault error status=" + std::to_string(rh[5]));
    uint32_t rblen = read_be32(rh + 8);
    std::vector<uint8_t> rbody(rblen);
    read_exact(fd, rbody.data(), rblen);

    std::string val;
    bool found = false;
    uint32_t got_ver = 0;
    for (size_t off = 0; off + 4 <= rbody.size();) {
        uint16_t tag = read_be16(rbody.data() + off);
        uint16_t len = read_be16(rbody.data() + off + 2);
        if (off + 4 + len > rbody.size()) break;
        if (tag == kTagValue) {
            val.assign(reinterpret_cast<const char *>(rbody.data() + off + 4), len);
            found = true;
        } else if (tag == kTagVersion && len == 4) {
            got_ver = read_be32(rbody.data() + off + 4);
        }
        off += 4 + len;
    }
    if (!found) throw std::runtime_error("missing TAG_VALUE");
    return {val, got_ver};
}

}  // namespace nezha

int main(int argc, char **argv) {
    bool raw = false;
    std::string key_spec = "testing";
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--raw") raw = true;
        else if (argv[i][0] != '-') key_spec = argv[i];
    }
    try {
        auto cfg = nezha::load_config();
        auto [val, ver] = nezha::get_secret(key_spec, cfg);
        if (raw) {
            std::cout.write(val.data(), static_cast<std::streamsize>(val.size()));
        } else {
            std::cout << "[cpp] " << key_spec << " (v" << ver << ") = " << val << "\n";
        }
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "[cpp] error: " << e.what() << "\n";
        return 1;
    }
}
