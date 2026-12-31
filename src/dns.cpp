// SPDX-License-Identifier: GPL-3.0-or-later
#include "dns.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <cctype>

#include "util.hpp"

namespace six::dns {
namespace {

uint16_t u16(std::span<const uint8_t> p, size_t i) { return uint16_t(p[i] << 8 | p[i + 1]); }

// Reads a name at pos and moves pos past it. Follows a bounded number of pointers.
// raw gets the name as it is written without pointers.
bool readName(std::span<const uint8_t> p, size_t& pos, std::string* out, std::string* raw = nullptr) {
    size_t i = pos;
    bool jumped = false;
    for (int hops = 0; hops < 128; ++hops) {
        if (i >= p.size()) return false;
        uint8_t n = p[i];
        if (n == 0) {
            if (!jumped) pos = i + 1;
            if (raw) *raw += '\0';
            return true;
        }
        if ((n & 0xc0) == 0xc0) {
            if (i + 1 >= p.size()) return false;
            if (!jumped) pos = i + 2;
            jumped = true;
            i = size_t(n & 0x3f) << 8 | p[i + 1];
            continue;
        }
        if (n > 63 || i + 1 + n > p.size()) return false;
        if (out) {
            if (!out->empty()) *out += '.';
            for (size_t k = 0; k < n; ++k) {
                unsigned char c = p[i + 1 + k];
                *out += c > 32 && c < 127 ? char(std::tolower(c)) : '?';
            }
            if (out->size() > 255) return false;
        }
        if (raw) raw->append(reinterpret_cast<const char*>(p.data()) + i, 1u + n);
        if (raw && raw->size() > 255) return false;
        i += 1 + n;
    }
    return false;
}

}  // namespace

std::optional<Message> parse(std::span<const uint8_t> p) {
    if (p.size() < 12 || u16(p, 4) != 1) return std::nullopt;
    Message m;
    m.id = u16(p, 0);
    m.response = p[2] & 0x80;
    m.cut = p[2] & 0x02;
    m.rcode = p[3] & 0x0f;
    size_t pos = 12;
    if (!readName(p, pos, &m.name) || pos + 4 > p.size()) return std::nullopt;
    m.type = u16(p, pos);
    pos += 4;
    for (int n = u16(p, 6); n > 0; --n) {
        if (!readName(p, pos, nullptr) || pos + 10 > p.size()) break;
        uint16_t type = u16(p, pos), len = u16(p, pos + 8);
        pos += 10;
        if (pos + len > p.size()) break;
        if ((type == kA && len == 4) || (type == kAaaa && len == 16)) {
            Addr a;
            a.v6 = type == kAaaa;
            std::memcpy(a.ip.data(), p.data() + pos, len);
            m.addresses.push_back(a);
        }
        pos += len;
    }
    return m;
}

std::vector<uint8_t> question(uint16_t id, const std::string& name, uint16_t type) {
    std::vector<uint8_t> q{uint8_t(id >> 8), uint8_t(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    for (size_t i = 0; i < name.size();) {
        size_t e = name.find('.', i);
        if (e == std::string::npos) e = name.size();
        size_t n = e - i;
        if (n == 0 || n > 63) return {};
        q.push_back(uint8_t(n));
        q.insert(q.end(), name.begin() + long(i), name.begin() + long(e));
        i = e + 1;
    }
    for (uint8_t b : {0, type >> 8, type & 255, 0, 1}) q.push_back(b);
    return q;
}

bool unhelpful(std::span<const uint8_t> p) {
    if (p.size() < 12) return true;
    int rcode = p[3] & 15;
    bool authority = p[2] & 4, cut = p[2] & 2, looksUp = p[3] & 0x80;
    return rcode == 2 || rcode == 4 || rcode == 5 || (rcode == 0 && !authority && !cut && !looksUp && u16(p, 6) == 0 && u16(p, 10) == 0);
}

bool lacksAaaa(std::span<const uint8_t> p) {
    auto m = parse(p);
    if (!m || !m->response || m->type != kAaaa || m->rcode == 3 || m->cut) return false;
    // ::ffff:192.0.2.1 is no address that a network could carry.
    return std::ranges::all_of(m->addresses, [](auto& a) { return std::ranges::equal(std::span(a.ip).first(12), std::array<uint8_t, 12>{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}); });
}

std::vector<uint8_t> askForA(std::vector<uint8_t> q) {
    size_t pos = 12;
    if (q.size() < 12 || !readName(q, pos, nullptr) || pos + 4 > q.size()) return {};
    q[pos] = 0, q[pos + 1] = kA;
    return q;
}

size_t roomFor(std::span<const uint8_t> q) {
    size_t pos = 12;
    // The OPT record says it, usually the only one after the question.
    if (q.size() < 12 || u16(q, 6) || u16(q, 8) || !u16(q, 10) || !readName(q, pos, nullptr) || pos + 15 > q.size() || q[pos + 4] != 0 || u16(q, pos + 5) != 41) return 512;
    return std::max<size_t>(512, u16(q, pos + 7));
}

std::vector<uint8_t> dns64(std::span<const uint8_t> p, size_t most) {
    auto m = parse(p);
    std::string asked;
    size_t pos = 12;
    if (!m || !m->response || m->type != kA || m->rcode != 0 || m->addresses.empty() || !readName(p, pos, nullptr, &asked)) return {};
    const uint8_t type[] = {0, kAaaa};
    std::vector<uint8_t> r(p.begin(), p.begin() + 12);
    r[3] &= 0xdf;  // nobody has signed this
    std::fill(r.begin() + 6, r.end(), uint8_t(0));
    r.insert(r.end(), asked.begin(), asked.end());
    r.insert(r.end(), type, type + 2);
    r.insert(r.end(), {0, 1});
    pos += 4;
    uint16_t records = 0;
    for (int n = u16(p, 6); n > 0; --n) {
        std::string owner, target;
        if (!readName(p, pos, nullptr, &owner) || pos + 10 > p.size()) break;
        const uint16_t kind = u16(p, pos), len = u16(p, pos + 8);
        // Without the SOA record at hand, ten minutes are the most.
        const uint32_t ttl = std::min<uint32_t>(uint32_t(u16(p, pos + 4)) << 16 | u16(p, pos + 6), 600);
        pos += 10;
        if (pos + len > p.size()) break;
        if (size_t at = pos; kind == 5 && readName(p, at, nullptr, &target)) {
        } else if (kind == kA && len == 4) {
            Addr a;
            std::memcpy(a.ip.data(), p.data() + pos, 4);
            a = nat64(a);
            target.assign(a.ip.begin(), a.ip.end());
        }
        pos += len;
        if (target.empty()) continue;
        if (owner == asked) owner = {char(0xc0), 12};
        if (r.size() + owner.size() + 10 + target.size() > most) {
            r[2] |= 2;
            break;
        }
        r.insert(r.end(), owner.begin(), owner.end());
        for (uint32_t b : {0u, kind == kA ? uint32_t(kAaaa) : 5u, 0u, 1u, ttl >> 24, ttl >> 16, ttl >> 8, ttl, uint32_t(target.size() >> 8), uint32_t(target.size())}) r.push_back(uint8_t(b));
        r.insert(r.end(), target.begin(), target.end());
        ++records;
    }
    r[6] = uint8_t(records >> 8), r[7] = uint8_t(records);
    return r;
}

std::vector<uint8_t> local(std::span<const uint8_t> packet, bool behindNat64) {
    // Some resolvers leave these questions without an answer for a long time.
    static const char* nameless[] = {".8.e.f.ip6.arpa", ".9.e.f.ip6.arpa", ".a.e.f.ip6.arpa", ".b.e.f.ip6.arpa",
                                     ".6.0.0.0.6.6.0.0.8.b.d.0.1.0.0.2.ip6.arpa", ".6.66.100.in-addr.arpa"};
    auto m = parse(packet);
    if (!m || m->response) return {};
    const bool gateway = behindNat64 && m->name.ends_with(".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa");
    if (gateway || std::ranges::any_of(nameless, [&](auto zone) { return m->name.ends_with(zone); })) {
        auto r = question(m->id, m->name, m->type);
        if (!r.empty()) r[2] = 0x85, r[3] = 0x83;  // there is no such name
        return r;
    }
    const bool prefix = behindNat64 && m->name == "ipv4only.arpa";
    if (!prefix && m->name != "localhost" && !m->name.ends_with(".localhost")) return {};
    auto r = question(m->id, m->name, m->type);
    if (r.empty()) return {};
    r[2] = 0x81;
    r[3] = 0x80;
    if (m->type != kA && m->type != kAaaa) return r;
    std::vector<Addr> all{*Addr::parse(m->type == kA ? "127.0.0.1" : "::1")};
    if (prefix) all = {*Addr::parse("192.0.0.170"), *Addr::parse("192.0.0.171")};
    r[7] = uint8_t(all.size());
    for (Addr a : all) {
        if (prefix && m->type == kAaaa) a = nat64(a);
        uint8_t len = a.v6 ? 16 : 4;
        for (int b : {0xc0, 12, 0, int(m->type), 0, 1, 0, 0, 0, 60, 0, int(len)}) r.push_back(uint8_t(b));
        r.insert(r.end(), a.ip.begin(), a.ip.begin() + len);
    }
    return r;
}

std::optional<std::vector<Addr>> ask(const std::vector<Addr>& resolvers, const std::string& name, uint16_t type) {
    static uint16_t id = uint16_t(getpid());
    auto r = askRaw(resolvers, question(++id, name, type));
    if (!r) return std::nullopt;
    return parse(*r)->addresses;
}

std::optional<std::vector<uint8_t>> askRaw(const std::vector<Addr>& resolvers, std::span<const uint8_t> q) {
    if (q.size() < 12) return std::nullopt;
    const size_t first = preferred;
    for (size_t i = 0; i < 2 * resolvers.size(); ++i) {
        size_t which = (first + i) % resolvers.size();
        Fd fd(socket(resolvers[which].v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
        sockaddr_storage ss;
        socklen_t len = resolvers[which].to(ss);
        if (!fd || connect(fd.get(), reinterpret_cast<sockaddr*>(&ss), len) < 0 || send(fd.get(), q.data(), q.size(), 0) < 0) continue;
        pollfd pf{fd.get(), POLLIN, 0};
        // A slow one gets as long as systems give it, once nobody was faster.
        while (poll(&pf, 1, i < resolvers.size() ? 1500 : 5000) > 0) {
            uint8_t b[4096];
            ssize_t n = recv(fd.get(), b, sizeof b, 0);
            if (n <= 0) break;
            auto m = parse({b, size_t(n)});
            if (!m || !m->response || m->id != u16(q, 0)) continue;
            if ((m->rcode != 0 && m->rcode != 3) || unhelpful({b, size_t(n)}) || (m->cut && m->addresses.empty())) break;
            preferred = which;
            return std::vector<uint8_t>(b, b + n);
        }
    }
    return std::nullopt;
}

}  // namespace six::dns
