// SPDX-License-Identifier: GPL-3.0-or-later
#include "netlink.hpp"

#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <unistd.h>

#include <cstring>
#include <fstream>
#include <vector>

#include "util.hpp"

namespace six::nl {
namespace {

class Request {
public:
    Request(uint16_t type, uint16_t flags) : b_(sizeof(nlmsghdr)) {
        head().nlmsg_type = type;
        head().nlmsg_flags = uint16_t(NLM_F_REQUEST | NLM_F_ACK | flags);
    }
    template <class T> void body(const T& t) { raw(&t, sizeof t); }
    void raw(const void* p, size_t n) {
        auto* c = static_cast<const uint8_t*>(p);
        b_.insert(b_.end(), c, c + n);
        b_.resize(NLMSG_ALIGN(b_.size()));
    }
    void attr(uint16_t type, const void* p, size_t n) {
        size_t at = open(type);
        raw(p, n);
        reinterpret_cast<rtattr*>(&b_[at])->rta_len = uint16_t(RTA_LENGTH(n));
    }
    size_t open(uint16_t type) {
        size_t at = b_.size();
        rtattr a{0, type};
        raw(&a, sizeof a);
        return at;
    }
    void close(size_t at) { reinterpret_cast<rtattr*>(&b_[at])->rta_len = uint16_t(b_.size() - at); }

    void send(const std::string& what) {
        head().nlmsg_len = uint32_t(b_.size());
        Fd fd(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
        if (!fd || ::send(fd.get(), b_.data(), b_.size(), 0) < 0) failErrno(what);
        alignas(nlmsghdr) char r[8192];
        ssize_t n = recv(fd.get(), r, sizeof r, 0);
        auto* h = reinterpret_cast<nlmsghdr*>(r);
        if (n < ssize_t(sizeof(nlmsghdr) + sizeof(nlmsgerr)) || h->nlmsg_type != NLMSG_ERROR)
            throw SetupError(what + ": unexpected netlink reply");
        if (int e = static_cast<nlmsgerr*>(NLMSG_DATA(h))->error) {
            errno = -e;
            failErrno(what);
        }
    }

private:
    nlmsghdr& head() { return *reinterpret_cast<nlmsghdr*>(b_.data()); }
    std::vector<uint8_t> b_;
};

int index(const std::string& name) {
    unsigned i = if_nametoindex(name.c_str());
    if (!i) failErrno("interface " + name);
    return int(i);
}

size_t width(const Addr& a) { return a.v6 ? 16 : 4; }

}  // namespace

void makeVeth(const std::string& name, const std::string& peer, int peerNamespace) {
    Request r(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    // Two different numbers, because the kernel can take a second to notice that
    // the link is up if both ends have the same one. Small numbers may belong to
    // tunnel interfaces that the kernel adds to every new network.
    ifinfomsg here{}, there{};
    here.ifi_index = 6601;
    there.ifi_index = 6602;
    r.body(here);
    r.attr(IFLA_IFNAME, name.c_str(), name.size() + 1);
    size_t info = r.open(IFLA_LINKINFO);
    r.attr(IFLA_INFO_KIND, "veth", 5);
    size_t data = r.open(IFLA_INFO_DATA), p = r.open(VETH_INFO_PEER);
    r.body(there);
    r.attr(IFLA_IFNAME, peer.c_str(), peer.size() + 1);
    r.attr(IFLA_NET_NS_FD, &peerNamespace, sizeof peerNamespace);
    r.close(p);
    r.close(data);
    r.close(info);
    r.send("creating a veth pair");
}

void up(const std::string& name) {
    Request r(RTM_NEWLINK, 0);
    ifinfomsg m{};
    m.ifi_index = index(name);
    m.ifi_flags = m.ifi_change = IFF_UP;
    r.body(m);
    r.send("bringing up " + name);
}

void address(const std::string& name, const Addr& a, int prefix) {
    Request r(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE);
    ifaddrmsg m{};
    m.ifa_family = a.v6 ? AF_INET6 : AF_INET;
    m.ifa_prefixlen = uint8_t(prefix);
    m.ifa_index = unsigned(index(name));
    if (a.v6) m.ifa_flags = IFA_F_NODAD;
    r.body(m);
    r.attr(IFA_LOCAL, a.ip.data(), width(a));
    r.attr(IFA_ADDRESS, a.ip.data(), width(a));
    if (!a.v6 && prefix < 31) {
        // Without it, a program that asks for the broadcast address gets the
        // address itself.
        uint8_t all[4];
        for (int i = 0; i < 4; ++i) all[i] = uint8_t(a.ip[size_t(i)] | (0xffffffffu >> prefix) >> (24 - 8 * i));
        r.attr(IFA_BROADCAST, all, 4);
    }
    r.send("adding " + a.ipText());
}

void removeLoopback4() {
    Request r(RTM_DELADDR, 0);
    ifaddrmsg m{};
    m.ifa_family = AF_INET;
    m.ifa_prefixlen = 8;
    m.ifa_index = unsigned(index("lo"));
    r.body(m);
    uint8_t a[4] = {127, 0, 0, 1};
    r.attr(IFA_LOCAL, a, 4);
    r.send("removing 127.0.0.1");
}

// The kernel adds the address, and the route for multicast, in its own time after
// the link came up. A program that starts earlier cannot use them.
void waitForLinkLocal(const std::string& name) {
    for (int i = 0; i < 1000; ++i) {
        std::ifstream f("/proc/self/net/if_inet6");
        std::string ip, number, prefix, scope, flags, interface;
        while (f >> ip >> number >> prefix >> scope >> flags >> interface)
            if (interface == name && ip.starts_with("fe80") && !(std::stoul(flags, nullptr, 16) & IFA_F_TENTATIVE)) return;
        usleep(2000);
    }
}

void defaultVia(const std::string& name, const Addr& g) {
    Request r(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE);
    rtmsg m{};
    m.rtm_family = g.v6 ? AF_INET6 : AF_INET;
    m.rtm_table = RT_TABLE_MAIN;
    m.rtm_protocol = RTPROT_STATIC;
    m.rtm_scope = RT_SCOPE_UNIVERSE;
    m.rtm_type = RTN_UNICAST;
    r.body(m);
    r.attr(RTA_GATEWAY, g.ip.data(), width(g));
    int i = index(name);
    r.attr(RTA_OIF, &i, sizeof i);
    r.send("adding a default route");
}

void everythingIsLost6() {
    Request r(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE);
    rtmsg m{};
    m.rtm_family = AF_INET6;
    m.rtm_table = RT_TABLE_MAIN;
    m.rtm_protocol = RTPROT_STATIC;
    m.rtm_scope = RT_SCOPE_UNIVERSE;
    m.rtm_type = RTN_BLACKHOLE;
    r.body(m);
    r.send("adding a route that leads nowhere");
}

void everythingIsLocal(bool v6) {
    Request r(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE);
    rtmsg m{};
    m.rtm_family = v6 ? AF_INET6 : AF_INET;
    // Not the local table: that one is read first and would swallow the replies.
    m.rtm_table = RT_TABLE_MAIN;
    m.rtm_protocol = RTPROT_STATIC;
    m.rtm_scope = v6 ? RT_SCOPE_UNIVERSE : RT_SCOPE_HOST;
    m.rtm_type = RTN_LOCAL;
    r.body(m);
    int i = index("lo");
    r.attr(RTA_OIF, &i, sizeof i);
    r.send("adding the relay route");
}

}  // namespace six::nl
