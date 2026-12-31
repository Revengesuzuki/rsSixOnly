// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/socket.h>

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>

namespace six {

enum class Scope { Any, Loopback, Inside, LinkLocal, Multicast, Broadcast, TestNet, External };

// An IP address with a port. IPv4-mapped IPv6 addresses are stored as IPv4,
// because that is what the kernel sends.
struct Addr {
    bool v6 = false;
    std::array<uint8_t, 16> ip{};
    uint16_t port = 0;
    uint32_t zone = 0;  // the interface of a link-local address, set by parse only

    static std::optional<Addr> from(const sockaddr_storage& ss, size_t len);
    static std::optional<Addr> parse(const std::string& text, uint16_t port = 0);

    socklen_t to(sockaddr_storage& ss) const;
    Scope scope() const;
    // Whether a server on this address can be reached from outside.
    bool reachable() const {
        auto s = scope();
        return s == Scope::Any || s == Scope::Inside || s == Scope::Multicast || s == Scope::Broadcast || s == Scope::LinkLocal;
    }
    Addr host() const;            // same address, port 0
    std::string ipText() const;
    std::string text() const;     // 192.0.2.1:80 or [2001:db8::1]:80
    auto operator<=>(const Addr&) const = default;
};

// Addresses of the private link between the program and the relay. With fd00
// addresses, the C library would sort the IPv4 address of a name first.
inline constexpr const char* kApp6 = "2001:db8:66:6::2";
inline constexpr const char* kGate6 = "2001:db8:66:6::1";
inline constexpr const char* kApp4 = "100.66.6.2";
inline constexpr const char* kGate4 = "100.66.6.1";

// A NAT64 gateway reaches an IPv4 address through the IPv6 one that ends with it,
// after the prefix 64:ff9b::/96 (RFC 6052).
Addr nat64(const Addr& v4);
std::optional<Addr> behindNat64(const Addr& v6);
// Such a gateway passes nothing on to private addresses and the like.
bool privateIpv4(const Addr& v4);

}  // namespace six
