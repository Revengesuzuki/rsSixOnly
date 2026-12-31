// SPDX-License-Identifier: GPL-3.0-or-later
#include "addr.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>

#include <algorithm>
#include <cstring>
#include <span>

namespace six {

std::optional<Addr> Addr::from(const sockaddr_storage& ss, size_t len) {
    Addr a;
    if (ss.ss_family == AF_INET && len >= 8) {
        auto& s = reinterpret_cast<const sockaddr_in&>(ss);
        std::memcpy(a.ip.data(), &s.sin_addr, 4);
        a.port = ntohs(s.sin_port);
        return a;
    }
    if (ss.ss_family == AF_INET6 && len >= 24) {
        auto& s = reinterpret_cast<const sockaddr_in6&>(ss);
        a.port = ntohs(s.sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&s.sin6_addr)) {
            std::memcpy(a.ip.data(), s.sin6_addr.s6_addr + 12, 4);
            return a;
        }
        a.v6 = true;
        std::memcpy(a.ip.data(), &s.sin6_addr, 16);
        return a;
    }
    return std::nullopt;
}

std::optional<Addr> Addr::parse(const std::string& text, uint16_t port) {
    Addr a;
    a.port = port;
    if (inet_pton(AF_INET, text.c_str(), a.ip.data()) == 1) return a;
    a.v6 = true;
    auto percent = text.find('%');
    if (inet_pton(AF_INET6, text.substr(0, percent).c_str(), a.ip.data()) != 1) return std::nullopt;
    // fe80::1%eth0, as routers announce their name server
    if (percent != std::string::npos && !(a.zone = if_nametoindex(text.c_str() + percent + 1))) return std::nullopt;
    return a;
}

socklen_t Addr::to(sockaddr_storage& ss) const {
    ss = {};
    if (v6) {
        auto& s = reinterpret_cast<sockaddr_in6&>(ss);
        s.sin6_family = AF_INET6;
        s.sin6_port = htons(port);
        std::memcpy(&s.sin6_addr, ip.data(), 16);
        s.sin6_scope_id = zone;
        return sizeof s;
    }
    auto& s = reinterpret_cast<sockaddr_in&>(ss);
    s.sin_family = AF_INET;
    s.sin_port = htons(port);
    std::memcpy(&s.sin_addr, ip.data(), 4);
    return sizeof s;
}

Addr Addr::host() const {
    Addr a = *this;
    a.port = 0;
    return a;
}

Scope Addr::scope() const {
    static const Addr inside[] = {*parse(kApp6), *parse(kGate6), *parse(kApp4), *parse(kGate4)};
    for (auto& i : inside)
        if (i == host()) return Scope::Inside;
    if (v6) {
        in6_addr a;
        std::memcpy(&a, ip.data(), 16);
        if (IN6_IS_ADDR_UNSPECIFIED(&a)) return Scope::Any;
        if (IN6_IS_ADDR_LOOPBACK(&a)) return Scope::Loopback;
        if (IN6_IS_ADDR_MULTICAST(&a)) return Scope::Multicast;
        if (IN6_IS_ADDR_LINKLOCAL(&a)) return Scope::LinkLocal;
        return Scope::External;
    }
    if (ip[0] == 0) return Scope::Any;
    if (ip[0] == 127) return Scope::Loopback;
    if (ip[0] == 100 && ip[1] == 66 && ip[2] == 6 && ip[3] == 255) return Scope::Broadcast;  // of the private link
    if (ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255) return Scope::Broadcast;
    if (ip[0] >= 224 && ip[0] < 240) return Scope::Multicast;
    // RFC 5737 blocks and class E. They never exist on a real network.
    if (ip[0] >= 240 || (ip[0] == 192 && ip[1] == 0 && ip[2] == 2) || (ip[0] == 198 && ip[1] == 51 && ip[2] == 100) ||
        (ip[0] == 203 && ip[1] == 0 && ip[2] == 113))
        return Scope::TestNet;
    return Scope::External;
}

static constexpr std::array<uint8_t, 12> kNat64{0, 0x64, 0xff, 0x9b};

Addr nat64(const Addr& v4) {
    Addr a = v4;
    a.v6 = true;
    std::ranges::copy(kNat64, a.ip.begin());
    std::copy_n(v4.ip.begin(), 4, a.ip.begin() + 12);
    return a;
}

std::optional<Addr> behindNat64(const Addr& v6) {
    if (!v6.v6 || !std::ranges::equal(kNat64, std::span(v6.ip).first(12))) return std::nullopt;
    Addr a;
    a.port = v6.port;
    std::copy_n(v6.ip.begin() + 12, 4, a.ip.begin());
    return a;
}

bool privateIpv4(const Addr& a) {
    auto& i = a.ip;
    return i[0] == 0 || i[0] == 10 || i[0] == 127 || i[0] >= 224 || (i[0] == 100 && (i[1] & 0xc0) == 64) || (i[0] == 169 && i[1] == 254) ||
           (i[0] == 172 && (i[1] & 0xf0) == 16) || (i[0] == 192 && i[1] == 168) || (i[0] == 192 && i[1] == 0 && i[2] == 0);
}

std::string Addr::ipText() const {
    char b[INET6_ADDRSTRLEN] = {};
    inet_ntop(v6 ? AF_INET6 : AF_INET, ip.data(), b, sizeof b);
    return b;
}

std::string Addr::text() const {
    auto p = std::to_string(port);
    return v6 ? "[" + ipText() + "]:" + p : ipText() + ":" + p;
}

}  // namespace six
