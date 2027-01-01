// SPDX-License-Identifier: GPL-3.0-or-later
#include "ports.hpp"

#include <netinet/in.h>

#include <cstdio>
#include <sstream>

namespace six {
namespace {

std::string readAll(int fd) {
    std::string s;
    char b[16384];
    for (ssize_t n; s.size() < 1 << 20 && (n = pread(fd, b, sizeof b, off_t(s.size()))) > 0;) s.append(b, size_t(n));
    return s;
}

// "0100007F:1F90": each group of 32 bits is printed as one number.
std::optional<Addr> address(const std::string& hex, bool v6) {
    sockaddr_storage ss{};
    unsigned port = 0, w[4] = {};
    size_t words = v6 ? 4 : 1;
    if (hex.size() != words * 8 + 5 || std::sscanf(hex.c_str() + words * 8, ":%4x", &port) != 1) return std::nullopt;
    for (size_t i = 0; i < words; ++i)
        if (std::sscanf(hex.c_str() + i * 8, "%8x", &w[i]) != 1) return std::nullopt;
    if (v6) {
        auto& s = reinterpret_cast<sockaddr_in6&>(ss);
        s.sin6_family = AF_INET6;
        s.sin6_port = htons(uint16_t(port));
        std::memcpy(&s.sin6_addr, w, 16);
    } else {
        auto& s = reinterpret_cast<sockaddr_in&>(ss);
        s.sin_family = AF_INET;
        s.sin_port = htons(uint16_t(port));
        std::memcpy(&s.sin_addr, w, 4);
    }
    return Addr::from(ss, sizeof ss);
}

}  // namespace

void lookAtPorts(const SocketTables& tables, Run& run, double now) {
    std::set<std::pair<Proto, uint16_t>> open[2], loopback;
    std::set<uint16_t> inside;
    for (size_t i = 0; i < tables.size(); ++i) {
        if (!tables[i]) return;
        bool udp = i >= 2;
        std::istringstream all(readAll(tables[i].get()));
        std::string line;
        std::getline(all, line);  // the header
        while (std::getline(all, line)) {
            std::istringstream in(line);
            std::string number, local, remote, state;
            in >> number >> local >> remote >> state;
            if (i == 1 && state == "02")  // SYN_SENT
                if (auto to = address(remote, true); to && (run.waiting6.size() < kMostRemembered || run.waiting6.contains(*to))) run.waiting6[*to] = now;
            if (state != (udp ? "07" : "0A") || !remote.ends_with(":0000")) continue;
            auto a = address(local, i % 2);
            if (!a || !a->port) continue;
            std::pair port{udp ? Proto::Udp : Proto::Tcp, a->port};
            if (a->reachable()) open[a->v6].insert(port);
            else if (!a->v6) loopback.insert(port);
            if (!udp && a->scope() == Scope::Loopback) inside.insert(a->port);
        }
    }
    auto others = open[0];
    others.insert(open[1].begin(), open[1].end());
    for (auto& [proto, port] : others)
        if (proto == Proto::Tcp) ++run.reachable[port];
    for (uint16_t port : inside)
        if (!others.contains({Proto::Tcp, port})) ++run.inside[port];
    for (auto& p : open[0]) {
        auto& seen = run.open[p];
        ++seen.v4;
        seen.both += open[1].contains(p);
    }
    for (auto& p : loopback)
        if (!open[0].contains(p)) ++run.open[p].loopback;
}

}  // namespace six
