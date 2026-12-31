// SPDX-License-Identifier: GPL-3.0-or-later
#include "judge.hpp"

#include <algorithm>
#include <cstdlib>
#include <tuple>

namespace six {
namespace {

bool outbound(const Event& e) { return e.act == Act::Connect || e.act == Act::Send; }

bool outside(const Addr& a) {
    auto s = a.scope();
    return s == Scope::External || s == Scope::TestNet;
}

// Finds things in a run by address. A crawler talks to thousands of them, and
// going through all events for each one would take minutes.
struct Index {
    const Run& run;
    std::map<Addr, std::vector<std::string>> names;
    std::map<Addr, std::vector<const Event*>> out;
    // IPv6 addresses that no name led to, by program, protocol and port, and
    // whether anything was sent there.
    std::map<std::tuple<std::string, Proto, uint16_t>, bool> fixed6;

    explicit Index(const Run& r) : run(r) {
        for (auto& [name, l] : r.lookups) {
            for (auto& a : l.a) names[a].push_back(name);
            for (auto& a : l.aaaa) names[a].push_back(name);
        }
        for (auto& [e, n] : r.events) {
            if (!outbound(e)) continue;
            out[e.addr.host()].push_back(&e);
            if (e.addr.v6 && outside(e.addr) && namesOf(e.addr).empty()) fixed6[{e.who, e.proto, e.addr.port}] |= e.act == Act::Send;
        }
    }

    const std::vector<std::string>& namesOf(const Addr& a) const {
        static const std::vector<std::string> nobody;
        auto it = names.find(a.host());
        return it == names.end() ? nobody : it->second;
    }

    // Whether an event at one of the name's addresses fits.
    template <class F> bool any(const std::string& name, bool four, F fits) const {
        auto it = run.lookups.find(name);
        if (it == run.lookups.end()) return false;
        auto at = [&](const Addr& a) {
            auto e = out.find(a);
            return e != out.end() && std::ranges::any_of(e->second, [&](const Event* p) { return fits(*p); });
        };
        return (four && std::ranges::any_of(it->second.a, at)) || std::ranges::any_of(it->second.aaaa, at);
    }

    // Did the program try IPv6 for this name with the same protocol? A UDP connect
    // sends nothing: resolvers use it to sort addresses, so it only counts against
    // another UDP connect.
    bool triedIpv6(const std::string& name, const Event& v4) const {
        return any(name, false, [&](const Event& e) { return e.proto == v4.proto && (e.proto != Proto::Udp || e.act == Act::Send || v4.act == Act::Connect); });
    }

    // Resolvers also run those address checks when a name has several IPv4 addresses
    // and the program goes on over TCP.
    bool addressCheck(const std::string& name, const Event& v4) const {
        return v4.proto == Proto::Udp && v4.act == Act::Connect &&
               any(name, true, [&](const Event& e) { return e.act == Act::Connect && e.proto == Proto::Tcp && e.addr.port == v4.addr.port; });
    }

    bool touched(const std::string& name) const {
        return any(name, true, [](const Event&) { return true; });
    }

    bool touched(const Addr& a) const {
        auto at = [&](const Addr& x) {
            auto it = out.find(x.host());
            return it != out.end() && std::ranges::any_of(it->second, [&](const Event* e) { return e->addr == x; });
        };
        // Some programs find out the prefix of the gateway and use it themselves.
        return at(a) || (!a.v6 && at(nat64(a)));
    }

    // A program can also carry both kinds of address with it, as a DNS server does
    // with the root servers.
    bool alsoFixedIpv6(const Event& v4) const {
        auto it = fixed6.find({v4.who, v4.proto, v4.addr.port});
        return it != fixed6.end() && (v4.proto != Proto::Udp || it->second || v4.act == Act::Connect);
    }
};

struct Judge {
    const Context& ctx;
    const Run* normal;
    const Index& six;
    const Index* full;  // of the normal run
    Verdict v;
    std::set<std::string> notes;
    std::set<Addr> quietUdp;  // connected to, but never sent to
    std::set<std::string> unchecked;

    std::map<std::tuple<Kind, std::string, Proto, std::string>, size_t> added;

    mutable bool hidSome = false;

    bool ignored(const std::string& host, uint16_t port) const {
        bool yes = ctx.ignore.contains(host) || ctx.ignore.contains(":" + std::to_string(port)) ||
                   ctx.ignore.contains(host + ":" + std::to_string(port));
        hidSome |= yes;
        return yes;
    }

    // Connecting a UDP socket sends nothing. Programs do it to learn which
    // address of their own faces a network, and any destination will do.
    bool sendsNothing(const Event& e, const std::vector<std::string>& names) const {
        if (e.proto != Proto::Udp || e.act != Act::Connect) return false;
        if (!normal) return names.empty();
        auto arrived = [&](Addr a) {
            a.port = e.addr.port;
            return normal->udpArrived.contains(a);
        };
        return !arrived(e.addr) && std::ranges::none_of(names, [&](auto& name) {
            auto it = normal->lookups.find(name);
            return it != normal->lookups.end() && (std::ranges::any_of(it->second.a, arrived) || std::ranges::any_of(it->second.aaaa, arrived));
        });
    }

    void add(Kind k, std::string target, const Event& e, std::string why, int n) {
        auto [it, first] = added.try_emplace({k, target, e.proto, e.who}, v.findings.size());
        if (!first) {
            v.findings[it->second].count += n;
            return;
        }
        v.findings.push_back({k, std::move(target), e.proto, e.who, std::move(why), n});
    }

    void contact(const Event& e, int n, bool fromNormal) {
        const Index& r = fromNormal ? *full : six;
        std::string tail = fromNormal ? " Seen in the normal run; without IPv4 the program never got to this address." : "";
        auto& names = r.namesOf(e.addr);
        bool silent = sendsNothing(e, names);
        if (silent && !names.empty()) return;
        if (names.empty()) {
            if (ignored(e.addr.ipText(), e.addr.port)) return;
            if (silent) {
                quietUdp.insert(e.addr);
                return;
            }
            if (e.addr.scope() == Scope::TestNet) {
                notes.insert(e.addr.text() + " belongs to a block that no real network uses, not counted.");
                return;
            }
            if (r.alsoFixedIpv6(e)) return;
            auto h = ctx.hostsFile.find(e.addr.host());
            add(Kind::Literal, e.addr.port ? e.addr.text() : e.addr.ipText(), e,
                (h != ctx.hostsFile.end() ? "The address comes from /etc/hosts (" + h->second + ")."
                                          : "No DNS answer in this run contained this address.") + tail, n);
            return;
        }
        for (auto& name : names)
            if (ignored(name, e.addr.port) || r.triedIpv6(name, e) || r.addressCheck(name, e)) return;
        auto& name = names.front();
        for (size_t i = 1; i < names.size() && i < 4; ++i)
            tail += (i == 1 ? " The address also belongs to " : ", ") + names[i];
        if (names.size() > 1) tail += names.size() > 4 ? " and others." : ".";
        auto& l = r.run.lookups.at(name);
        std::string target = e.addr.port ? name + ":" + std::to_string(e.addr.port) : name;
        Known k;
        if (auto it = ctx.known.find(name); it != ctx.known.end()) k = it->second;
        if (!l.aaaa.empty()) {
            add(Kind::AaaaIgnored, target, e,
                "The name also answered " + l.aaaa.begin()->ipText() + ", and only " + e.addr.ipText() + " was tried." + tail, n);
        } else if (ctx.nat64 && fromNormal && l.askedAaaa) {
            // It would have got an address there, and the run ended before that.
        } else if (ctx.nat64 && l.askedAaaa) {
            add(Kind::NoIpv6Address, target, e, "The program got no IPv6 address, although the name server of a network with NAT64 makes one up. "
                "It asks another name server, or it checks signatures itself.", n);
        } else if (ctx.nat64) {
            add(Kind::NoAaaaQuery, target, e, "Only the A record was requested. With NAT64, the name server always has an AAAA record." + tail, n);
        } else if (l.askedAaaa && k.hasAaaa.value_or(false)) {
            unchecked.insert(name + " has an AAAA record, but the answer with it did not reach the program.");
        } else if (l.askedAaaa || (k.hasAaaa && !*k.hasAaaa)) {
            add(Kind::NoIpv6Address, target, e, "The name resolves to " + e.addr.ipText() +
                (k.hasAaaa ? " and has no AAAA record." : ", and the DNS server gave no usable answer about an AAAA record.") + tail, n);
        } else {
            add(Kind::NoAaaaQuery, target, e,
                std::string("Only the A record was requested. ") +
                    (k.hasAaaa ? "The name does have an AAAA record." : "Whether an AAAA record exists could not be checked.") + tail, n);
        }
    }

    // The gateway passes nothing on to a private address, so a name that has only
    // such a one stays out of reach.
    void behindGateway(const Event& e, int n) {
        auto four = ctx.nat64 && (e.proto == Proto::Tcp || e.act == Act::Send) ? behindNat64(e.addr) : std::nullopt;
        if (!four || !privateIpv4(*four)) return;
        auto& names = six.namesOf(e.addr);
        const std::string name = names.empty() ? four->ipText() : names.front();
        if (!ignored(name, e.addr.port))
            add(Kind::NoIpv6Address, name + ":" + std::to_string(e.addr.port), e,
                "The name resolves to " + four->ipText() + " only. That is no public address, and a NAT64 gateway passes nothing on to it.", n);
    }

    void refused(const Run& r, const Event& e, int n) {
        if (e.proto != Proto::Tcp || !r.refused6.contains(e.addr)) return;
        auto& names = six.namesOf(e.addr);
        std::string name = names.empty() ? e.addr.ipText() : names.front();
        if (!ignored(name, e.addr.port))
            add(Kind::Refused, name + ":" + std::to_string(e.addr.port), e,
                "The server refused the connection to " + e.addr.text() + " and accepted one over IPv4.", n);
    }

    // Finding others on the local network. Often an extra, so it is only
    // mentioned, unless the command fails without it.
    void group(const Run& r, const Event& e, int n, bool fails) {
        auto s = e.addr.scope();
        if (e.act != Act::Send || e.addr.v6 || (s != Scope::Multicast && s != Scope::Broadcast) || ignored(e.addr.ipText(), e.addr.port)) return;
        if (std::ranges::any_of(r.events, [&](auto& p) {
                return p.first.act == Act::Send && p.first.addr.v6 && p.first.addr.scope() == Scope::Multicast && p.first.addr.port == e.addr.port;
            })) return;
        std::string how = s == Scope::Multicast ? "multicast" : "broadcast";
        if (fails)
            add(Kind::Literal, e.addr.text(), e, "The program searches the local network with IPv4 " + how + " only, and the command fails without IPv4.", n);
        else
            notes.insert(e.who + " searched the local network with IPv4 " + how + " only, port " + std::to_string(e.addr.port) + ". Not counted.");
    }

    // The normal run has a name server with an IPv6 address, listed first, and one
    // with an IPv4 address. Without IPv4 there is only the first one, except when
    // no normal run takes place.
    void nameServers(const Run& r) {
        auto asked = [&](const Event& e, const char* ip) { return outbound(e) && e.addr == *Addr::parse(ip, 53); };
        auto askedSix = [&](const Run& run, const Event& e) {
            return std::ranges::any_of(run.events, [&](auto& p) { return p.first.who == e.who && asked(p.first, kGate6); });
        };
        for (auto& [e, n] : (normal ? *normal : r).events)
            if (asked(e, kGate4) && !ignored(e.addr.ipText(), 53) && !askedSix(r, e) && !(normal && askedSix(*normal, e)))
                add(Kind::NameServer, "port 53", e, "/etc/resolv.conf also had a name server with an IPv6 address, and the program did not ask it.", n);
    }

    // Ping and the like. They only count when the command fails without them.
    void otherPackets(const Run* normal, const Run& r, bool unexplained) {
        auto other = [](const Event& e) { return e.proto == Proto::Other && outbound(e) && outside(e.addr); };
        bool again = std::ranges::any_of(r.events, [&](auto& p) { return other(p.first); });
        const Run& run = again || !normal ? r : *normal;
        for (auto& [e, n] : run.events) {
            if (!other(e)) continue;
            if (unexplained && !e.addr.v6) contact(e, n, !again && normal);
            else notes.insert(e.who + " sent packets without TCP or UDP, as ping does. Those are not checked.");
        }
    }

    // A TCP port that the normal run opened by number, and that the run without
    // IPv4 never opened or tried to. Other ports may be there. A program that
    // chooses its numbers itself has another one instead.
    static bool lost(const Run& normal, const Run& r, const Event& e) {
        if (e.act != Act::Listen || !normal.tcpBound.contains(e.addr.port) || r.tcpBound.contains(e.addr.port)) return false;
        // A run that failed has other reasons to open fewer ports.
        if (normal.stopped != r.stopped || normal.exitCode != r.exitCode) return false;
        // Stopped after a few seconds, r may not have got that far.
        auto it = normal.open.find({e.proto, e.addr.port});
        if (normal.stopped && (it == normal.open.end() || it->second.v4 + it->second.loopback < 20)) return false;
        return std::ranges::none_of(r.tcpBound, [&](uint16_t port) { return port && !normal.tcpBound.contains(port); });
    }

    // Reports what r opened on IPv4 only. The other run helps to tell a service,
    // which has the same port each time, from test servers, checks at startup and
    // UDP clients that choose where they send from.
    void listeners(const Run& r, const Run* other, bool fromNormal) {
        std::set<std::pair<Proto, uint16_t>> six, brief, link;
        for (auto& [e, n] : r.events) {
            if (!server(e) || !e.addr.v6) continue;
            // Some servers open a port over IPv6 only to see whether it is free.
            std::pair port{e.proto, e.addr.port};
            auto it = r.open.find(port);
            if (it != r.open.end() && it->second.v4 >= 5 && it->second.both * 2 < it->second.v4) brief.insert(port);
            else (e.addr.scope() == Scope::LinkLocal ? link : six).insert(port), v.seen6 += fromNormal ? 0 : n;
        }
        // Some programs take the first address of the machine, and without IPv4
        // that can be a link-local one.
        std::set<std::pair<Proto, uint16_t>> later;
        if (fromNormal && other) {
            for (auto& [e, n] : other->events)
                if (server(e) && e.addr.scope() == Scope::LinkLocal) later.emplace(e.proto, e.addr.port);
            for (auto& [e, n] : other->events)
                if (server(e) && e.addr.v6 && e.addr.scope() != Scope::LinkLocal) later.erase({e.proto, e.addr.port});
        }
        for (auto& [e, n] : r.events) {
            if (!server(e) || e.addr.v6 || six.contains({e.proto, e.addr.port}) || ignored(e.addr.ipText(), e.addr.port)) continue;
            // The program held the port on 127.0.0.1 and asked for all addresses as
            // well. The kernel refuses that, and only the list of sockets shows it.
            if (auto it = r.open.find({e.proto, e.addr.port}); it != r.open.end() && it->second.v4 == 0 && it->second.loopback >= 5) continue;
            // A link-local address serves the local network only. That is enough
            // next to one chosen address or a group, but not next to 0.0.0.0.
            bool moved = later.contains({e.proto, e.addr.port}), local = moved || link.contains({e.proto, e.addr.port});
            if (local && e.addr.scope() != Scope::Any) {
                if (e.addr.scope() == Scope::Inside)
                    notes.insert(e.who + " opened port " + std::to_string(e.addr.port) + " over IPv6 on a link-local address only. Other networks cannot reach it there.");
                continue;
            }
            // A run that ended before any port was open says nothing about ports.
            bool none = !other || std::ranges::none_of(other->events, [&](auto& p) {
                return server(p.first) && p.first.proto == e.proto && !(local && p.first.addr.scope() == Scope::LinkLocal);
            });
            bool gone = fromNormal && !none && !moved && lost(r, *other, e);
            if (fromNormal && !none && !moved && !gone) continue;
            if (asked(r, e) && (none || gone || asked(*other, e)))
                add(Kind::Listener, "port " + std::to_string(e.addr.port), e,
                    "Bound to " + e.addr.ipText() + (local ? ", and over IPv6 only on a link-local address, which other networks cannot reach." : brief.contains({e.proto, e.addr.port}) ? ", and the same port did not stay open over IPv6." : ", and nothing listened on the same port over IPv6.") +
                        (fromNormal && none ? " Seen in the normal run; without IPv4 the program opened no port" + std::string(local ? " but that one." : ".") : gone ? " Seen in the normal run; without IPv4 the program did not try to open it." : ""), n);
            else if (e.proto == Proto::Tcp)
                notes.insert(e.who + " listened on IPv4 only, on a port that is different in each run. Not counted.");
        }
    }

    // Without another IPv4 address, getaddrinfo with AI_ADDRCONFIG refuses
    // 127.0.0.1 as well. No call shows that, so this looks for programs that
    // asked for the machine's addresses and used 127.0.0.1 only when it had one.
    void loopback(const Run& normal, const Run& r, const Run& spare) {
        auto uses = [](const Run& run, const Event& e, bool samePort) {
            return std::ranges::any_of(run.events, [&](auto& p) {
                auto& o = p.first;
                return o.act == e.act && o.proto == e.proto && o.who == e.who && !o.addr.v6 && o.addr.scope() == Scope::Loopback &&
                       (!samePort || o.addr == e.addr);
            });
        };
        for (auto& [e, n] : normal.events) {
            if (e.act == Act::Bind || (e.proto == Proto::Udp && e.act == Act::Connect)) continue;  // resolvers do the latter to sort addresses
            if (e.addr.v6 || e.addr.scope() != Scope::Loopback || !r.askedOwn.contains(e.who) || ignored(e.addr.ipText(), e.addr.port)) continue;
            bool fixed = uses(spare, e, true) && !uses(r, e, true);
            if (fixed || (uses(spare, e, false) && !uses(r, e, false)))
                add(Kind::Loopback, fixed && e.addr.port ? e.addr.text() : e.addr.ipText(), e,
                    "The command works once this machine has any IPv4 address, even one that leads nowhere. "
                    "getaddrinfo with AI_ADDRCONFIG does not return 127.0.0.1 without one.", n);
        }
    }

    static bool local4(const Event& e) { return !e.addr.v6 && e.addr.scope() == Scope::Loopback; }
    static bool opens(const Event& e) { return e.act == Act::Listen || e.act == Act::UdpBind; }

    // --no-loopback4: what the program did at 127.0.0.1 now counts, unless it did
    // the same over IPv6.
    void withoutLoopback(const Run& r) {
        const Run& full = normal ? *normal : r;
        for (auto& [e, n] : r.events) {
            if (e.addr.v6 && e.addr.scope() == Scope::Loopback && (opens(e) || e.act == Act::Send || (e.act == Act::Connect && e.proto == Proto::Tcp))) v.seen6 += n;
            if (!local4(e) || e.addr.port == 0 || ignored(e.addr.ipText(), e.addr.port)) continue;
            if (e.act == Act::Bind || e.act == Act::UdpBind) {
                bool six = std::ranges::any_of(r.events, [&](auto& p) { return opens(p.first) && p.first.addr.v6 && p.first.proto == e.proto && p.first.addr.port == e.addr.port; });
                if (!six && listened(full, e))
                    add(Kind::Listener, "port " + std::to_string(e.addr.port), e, "Bound to " + e.addr.ipText() + ", and nothing listened on the same port over IPv6.", n);
            } else if (e.act == Act::Send || (e.act == Act::Connect && e.proto == Proto::Tcp)) {
                bool six = std::ranges::any_of(r.events, [&](auto& p) { return outbound(p.first) && p.first.addr.v6 && p.first.proto == e.proto && p.first.who == e.who && p.first.addr.port == e.addr.port; });
                // Nobody ever answered there: nothing is lost.
                auto it = full.open.find({e.proto, e.addr.port});
                bool answered = !normal || listened(full, e) || (it != full.open.end() && it->second.v4 + it->second.loopback > 0);
                if (!six && answered) add(Kind::NoLoopback, e.addr.text(), e, "The program did not try the same port over IPv6.", n);
            }
        }
        if (!normal) return;
        for (auto& [e, n] : normal->events) {
            if (!local4(e) || ignored(e.addr.ipText(), e.addr.port) || !lost(*normal, r, e)) continue;
            bool six = std::ranges::any_of(normal->events, [&](auto& p) { return opens(p.first) && p.first.addr.v6 && p.first.proto == e.proto && p.first.addr.port == e.addr.port; });
            if (!six) add(Kind::Listener, "port " + std::to_string(e.addr.port), e, "Bound to " + e.addr.ipText() + " in the normal run. Without it the program did not try to open the port.", n);
        }
    }

    // The command failed, and it works again as soon as 127.0.0.1 is back. Names
    // the programs that used it.
    void missedLoopback(const Run& r, const Run& kept) {
        const std::string why = "The command fails without 127.0.0.1 and works again with it, on a network that has only IPv6 otherwise.";
        bool hidden = ignored("127.0.0.1", 0);
        for (int wide : {0, 1, 2}) {
            for (auto& [e, n] : kept.events) {
                if (!local4(e) || e.act == Act::Bind) continue;
                if (ignored(e.addr.ipText(), e.addr.port)) {
                    hidden = true;
                    continue;
                }
                if (e.proto == Proto::Udp && e.act == Act::Connect && wide < 2) continue;  // often only an address check
                bool six = std::ranges::any_of(r.events, [&](auto& p) { return p.first.act == e.act && p.first.addr.v6 && p.first.proto == e.proto && p.first.who == e.who && p.first.addr.port == e.addr.port; });
                if (six && wide < 1) continue;
                add(Kind::NoLoopback, e.addr.port && normal && normal->events.contains(e) ? e.addr.text() : e.addr.ipText(), e, why, n);
            }
            if (!v.findings.empty()) return;
        }
        // What the user wants to ignore may well be the reason.
        if (!hidden) add(Kind::NoLoopback, "127.0.0.1", {Act::Connect, Proto::Other, *Addr::parse("127.0.0.1"), "the command"}, why, 1);
    }

    static bool listened(const Run& run, const Event& e) {
        return std::ranges::any_of(run.events, [&](auto& p) { return opens(p.first) && p.first.proto == e.proto && p.first.addr.port == e.addr.port; });
    }
    static bool server(const Event& e) {
        return (e.act == Act::Listen || e.act == Act::UdpBind) && e.addr.reachable();
    }
    // Was this port asked for by number?
    static bool asked(const Run& r, const Event& e) {
        if (e.act == Act::Listen) return r.tcpBound.contains(e.addr.port);
        return std::ranges::any_of(r.events, [&](auto& p) { return p.first.act == Act::UdpBind && p.first.addr.port == e.addr.port; });
    }
};

}  // namespace

bool worksLike(const Run& normal, const Run& run) {
    if (run.stopped) return normal.stopped;
    return run.exitCode == 0 && !(normal.stopped && run.seconds * 2 < normal.seconds);
}

void compare(Verdict& v, const Verdict& there, const Run& r, bool works) {
    v.compared = true;
    std::vector<bool> matched(there.findings.size());
    auto find = [&](const Finding& f, bool sameProgram) -> const Finding* {
        const Finding* hit = nullptr;
        for (size_t i = 0; i < there.findings.size(); ++i) {
            auto& g = there.findings[i];
            if (g.target != f.target || g.proto != f.proto || (sameProgram && g.who != f.who)) continue;
            matched[i] = true;
            if (!hit || g.kind == f.kind) hit = &g;
        }
        return hit;
    };
    const Index seen(r);
    for (auto& f : v.findings) {
        const Finding* g = find(f, true);
        if (!g) g = find(f, false);
        if (g) {
            f.nat64 = true;
            if (g->kind != f.kind || f.kind == Kind::NoIpv6Address) f.nat64Why = g->evidence;
            continue;
        }
        switch (f.kind) {
            case Kind::Literal: case Kind::NoAaaaQuery: case Kind::AaaaIgnored: case Kind::NoIpv6Address: case Kind::Refused: {
                // The target is a name or an address, with a port unless it is no TCP or UDP.
                auto colon = f.target.rfind(':');
                const std::string host = f.target.substr(0, colon);
                const uint16_t port = colon == std::string::npos ? uint16_t(0) : uint16_t(std::strtoul(f.target.c_str() + colon + 1, nullptr, 10));
                std::set<Addr> six;
                if (auto it = r.lookups.find(host); it != r.lookups.end()) six = it->second.aaaa;
                if (auto a = Addr::parse(host); a && !a->v6) six.insert(nat64(*a));
                for (Addr a : six) {
                    a.port = port;
                    if (f.nat64 || !seen.touched(a)) continue;
                    f.nat64 = false;
                    f.nat64Why = "The program used " + a.ipText() + (behindNat64(a) ? ", an address of the gateway." : ".");
                }
                break;
            }
            case Kind::Listener:
                for (auto& [e, n] : r.events)
                    if (e.addr.v6 && e.proto == f.proto && Judge::opens(e) && f.target == "port " + std::to_string(e.addr.port)) f.nat64 = false;
                break;
            case Kind::NameServer: case Kind::NoFallback: case Kind::SlowFallback: case Kind::OtherAnswer: break;
            case Kind::Loopback: case Kind::NoLoopback: case Kind::OwnAddress:
                if (works) f.nat64 = false, f.nat64Why = "The command works there.";
                else if (there.unexplained) f.nat64 = true;
        }
    }
    for (size_t i = 0; i < there.findings.size(); ++i) {
        if (matched[i]) continue;
        Finding f = there.findings[i];
        f.evidence += " Seen only on the network with NAT64.";
        f.nat64 = true;
        v.findings.push_back(std::move(f));
    }
    std::set<std::string> notes(v.notes.begin(), v.notes.end());
    notes.insert(there.notes.begin(), there.notes.end());
    if (there.unexplained) v.unchecked.push_back("The command also fails on a network with NAT64, and nothing shows why.");
    else if (v.unexplained && works) notes.insert("On a network with NAT64 the command works.");
    for (auto& s : r.blind)
        if (std::ranges::find(v.unchecked, s) == v.unchecked.end()) v.unchecked.push_back(s);
    v.notes.assign(notes.begin(), notes.end());
}

const char* title(Kind k) {
    switch (k) {
        case Kind::Literal: return "IPv4 address used directly";
        case Kind::NoAaaaQuery: return "IPv6 address never looked up";
        case Kind::AaaaIgnored: return "IPv6 address known but not tried";
        case Kind::Listener: return "Listens on IPv4 only";
        case Kind::Refused: return "Destination refuses IPv6";
        case Kind::NameServer: return "Name server asked over IPv4 only";
        case Kind::NoIpv6Address: return "Destination has no IPv6 address";
        case Kind::Loopback: return "127.0.0.1 used only with another IPv4 address";
        case Kind::NoLoopback: return "127.0.0.1 needed";
        case Kind::OwnAddress: return "IPv4 address of this machine needed";
        case Kind::NoFallback: return "Never goes back to IPv4";
        case Kind::SlowFallback: return "Goes back to IPv4 late";
        case Kind::OtherAnswer: return "Answers differently over IPv6";
    }
    return "";
}

std::set<std::string> namesToCheck(const Run* normal, const Run& sixOnly) {
    std::set<std::string> out;
    for (auto* r : {normal, &sixOnly})
        if (r)
            for (auto& [name, l] : r->lookups)
                if (l.aaaa.empty()) out.insert(name);
    return out;
}

Verdict judge(const Run* normal, const Run& r, const Context& ctx, const Run* spare, const Run* kept, const Run* again) {
    const Index six(r);
    const auto usual = normal ? std::make_optional<Index>(*normal) : std::nullopt;
    Judge j{ctx, normal, six, usual ? &*usual : nullptr, {}, {}, {}, {}, {}};
    if (!r.started) {
        j.v.unchecked.push_back("The command could not be started.");
        return std::move(j.v);
    }
    for (auto& [e, n] : r.events) {
        if (e.act == Act::Bind && !e.addr.v6 && outside(e.addr) && !j.ignored(e.addr.ipText(), e.addr.port)) {
            if (ctx.own.contains(e.addr.host())) j.add(Kind::Literal, e.addr.ipText(), e, "The program tried to bind to this address.", n);
            else j.notes.insert("The program tried to bind to " + e.addr.ipText() + ". This machine has no such address, so that fails with IPv4 as well.");
        }
        if (e.act == Act::Connect && e.proto == Proto::Tcp && e.addr.scope() == Scope::Broadcast && !j.ignored(e.addr.ipText(), e.addr.port))
            j.add(Kind::Literal, e.addr.text(), e, "Programs get this address when they could not read an address, for example an IPv6 one.", n);
        if (!outbound(e) || !outside(e.addr) || e.proto == Proto::Other) continue;
        if (e.addr.v6)
            // A UDP connect alone is an address check, not traffic.
            j.v.seen6 += e.proto == Proto::Udp && e.act == Act::Connect && !r.udpArrived.contains(e.addr) ? 0 : n,
                j.refused(r, e, n), j.behindGateway(e, n);
        else
            j.contact(e, n, false);
    }
    if (normal)
        for (auto& [e, n] : normal->events) {
            if (!outbound(e) || !outside(e.addr) || e.addr.v6 || e.proto == Proto::Other) continue;
            auto& names = usual->namesOf(e.addr);
            if (j.sendsNothing(e, names)) continue;
            bool again = names.empty() ? six.touched(e.addr) : std::ranges::any_of(names, [&](auto& s) { return six.touched(s); });
            if (!again) j.contact(e, n, true);
        }
    j.nameServers(r);
    if (!ctx.loopback4) j.withoutLoopback(r);
    auto works = [&](const Run& run) { return worksLike(*normal, run); };
    bool fails = normal && works(*normal) && !works(r);
    bool unexplained = fails && j.v.findings.empty();
    const Run& full = normal ? *normal : r;
    for (auto& [e, n] : full.events) j.group(full, e, n, unexplained);
    j.otherPackets(normal, r, unexplained);
    j.listeners(r, normal, false);
    if (normal) j.listeners(*normal, &r, true);
    bool recovers = fails && spare && works(*spare);
    if (fails && kept && works(*kept) && j.v.findings.empty()) j.missedLoopback(r, *kept);
    if (recovers && j.v.findings.empty()) j.loopback(*normal, r, *spare);
    if (recovers && again && !works(*again) && j.v.findings.empty())
        j.add(Kind::OwnAddress, "any", {Act::Bind, Proto::Other, {}, r.askedOwn.size() == 1 ? *r.askedOwn.begin() : "the command"},
              "The command fails each time this machine has no IPv4 address, and works with one that leads nowhere.", 1);
    j.v.unexplained = fails && j.v.findings.empty();
    j.v.recovers = j.v.unexplained && recovers;

    for (auto& [name, l] : r.lookups) {
        if (!l.aaaa.empty() || !l.a.empty()) continue;
        auto it = ctx.known.find(name);
        if (it == ctx.known.end() || !it->second.hasA.value_or(false) || it->second.hasAaaa.value_or(true)) continue;
        if (std::ranges::none_of(j.v.findings, [&](auto& f) { return f.target.starts_with(name + ":"); }))
            j.notes.insert(name + " was looked up and has only an IPv4 address, but no connection to it was seen.");
    }
    j.unchecked.insert(r.blind.begin(), r.blind.end());
    j.v.unchecked.assign(j.unchecked.begin(), j.unchecked.end());
    if (j.v.findings.empty()) {
        auto network = [](const Run& run) {
            return std::ranges::any_of(run.events, [](auto& p) {
                auto& e = p.first;
                return e.proto != Proto::Other && ((outbound(e) && outside(e.addr)) || Judge::server(e));
            });
        };
        if (normal && network(*normal) && !network(r)) {
            if (!fails) j.v.unchecked.push_back("Only the normal run used the network. Files that it left behind may have kept the second run from doing the same.");
        } else if (j.v.seen6 == 0 && !fails) {
            bool any = false, beyond = false, more = false, search = false, serves = false;
            for (auto* run : {normal, &r}) {
                if (!run) continue;
                any |= !run->events.empty() || !run->lookups.empty();
                more |= std::ranges::any_of(run->events, [](auto& p) {
                    auto s = p.first.addr.scope();
                    return s != Scope::Loopback && !(s == Scope::Inside && p.first.addr.port == 53);
                });
                for (auto& [e, n] : run->events) {
                    auto s = e.addr.scope();
                    search |= e.act == Act::Send && (s == Scope::Multicast || s == Scope::Broadcast);
                    serves |= Judge::server(e);
                }
                beyond |= !run->lookups.empty() || std::ranges::any_of(run->events, [](auto& p) { return p.first.addr.scope() != Scope::Loopback; });
            }
            if (search && !serves)
                j.v.unchecked.push_back("The command only searched the local network with multicast or broadcast. Nobody answers there, so what it does with an answer was not seen.");
            else j.v.unchecked.push_back(std::string(!any      ? "The command used neither TCP nor UDP"
                                                : !beyond ? (ctx.loopback4 ? "The command only talked to this machine itself, which works without IPv4 as well" : "The command only looked at this machine itself")
                                                : !more   ? "The command only asked the name server"
                                                          : "The command opened no connection beyond this machine and no server port") +
                                    ", so there was nothing to check.");
        }
        if (fails)
            j.v.unchecked.push_back((r.stopped       ? std::string("The command had to be stopped")
                                     : r.exitCode == 0 ? "The command ended by itself"
                                                       : "The command failed (exit " + std::to_string(r.exitCode) + ")") +
                                    (ctx.loopback4 ? " only without IPv4, and no IPv4 use was seen that explains it" : " only without IPv4 and 127.0.0.1, and nothing was seen that explains it") +
                                    (j.hidSome ? ", except perhaps what --ignore hides. " : ". ") +
                                    (recovers && again && works(*again) ? "The next run without IPv4 worked, so it fails now and then."
                                     : recovers ? "It worked again with an IPv4 address that leads nowhere, so it may look for an address of its own."
                                              : "Files that the first run left behind can also cause this."));
        if (!normal && r.exitCode != 0 && !r.stopped)
            j.v.unchecked.push_back("The command failed (exit " + std::to_string(r.exitCode) +
                                    "). Leave out --once to see whether it also fails with IPv4.");
    }
    if (auto& q = j.quietUdp; !q.empty())
        j.notes.insert("The program connected a UDP socket to " + q.begin()->text() +
                       (q.size() > 1 ? " and " + std::to_string(q.size() - 1) + " more" : "") +
                       (normal ? " but sent nothing. Programs do that to find their own address."
                               : ". Leave out --once to see whether it sends anything."));
    if (normal && normal->exitCode != 0 && !normal->stopped)
        for (auto& [e, n] : normal->events)
            if (e.act == Act::Connect && e.proto == Proto::Tcp && e.addr.scope() == Scope::Loopback && !ctx.hostPorts.contains(e.addr.port) && !Judge::listened(*normal, e)) {
                const std::string port = std::to_string(e.addr.port);
                j.notes.insert("Nothing listened on port " + port + " of this machine during the run. If a service outside the run does, --host-port " + port + " lets the command reach it.");
            }
    for (auto& s : r.relayNotes) j.notes.insert(s);
    j.v.notes.assign(j.notes.begin(), j.notes.end());
    return std::move(j.v);
}

}  // namespace six
