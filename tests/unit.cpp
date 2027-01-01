// SPDX-License-Identifier: GPL-3.0-or-later
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "dns.hpp"
#include "judge.hpp"
#include "observer.hpp"
#include "ports.hpp"
#include "relay.hpp"
#include "report.hpp"
#include "same.hpp"

using namespace six;

static int bad = 0;
#define CHECK(x) ((x) ? void() : (void)(std::printf("%s:%d: %s\n", __FILE__, __LINE__, #x), ++bad))

static Addr at(const char* ip, uint16_t port = 443) { return *Addr::parse(ip, port); }

static Run run(std::vector<Event> events, bool a = true, bool aaaa = true) {
    Run r;
    r.exitCode = 0;
    for (auto& e : events) {
        r.events[e]++;
        if (e.act == Act::Listen) r.tcpBound.insert(e.addr.port);
    }
    Lookup l;
    l.askedA = a;
    l.askedAaaa = aaaa;
    if (a) l.a.insert(at("198.51.100.7", 0));
    if (aaaa) l.aaaa.insert(at("2001:db8::7", 0));
    r.lookups["x.test"] = l;
    return r;
}

int main() {
    const auto T = Proto::Tcp, U = Proto::Udp;
    const Addr v4 = at("198.51.100.7"), v6 = at("2001:db8::7");
    const std::string p = "prog";
    Context ctx;

    // addresses
    sockaddr_storage ss;
    socklen_t n = at("2001:db8::7", 80).to(ss);
    CHECK(Addr::from(ss, n)->text() == "[2001:db8::7]:80");
    CHECK(!Addr::from(ss, 3));
    CHECK(at("127.9.9.9").scope() == Scope::Loopback);
    CHECK(at("0.0.0.0").scope() == Scope::Any);
    CHECK(at("169.254.169.254").scope() == Scope::External);
    CHECK(at("203.0.113.5").scope() == Scope::TestNet);
    CHECK(at("240.0.0.0").scope() == Scope::TestNet);
    CHECK(at("fe80::1").scope() == Scope::LinkLocal);

    // DNS
    auto q = dns::question(7, "Www.Example.test", dns::kAaaa);
    auto m = dns::parse(q);
    CHECK(m && m->name == "www.example.test" && m->type == dns::kAaaa && !m->response);
    CHECK(dns::question(1, std::string(64, 'a'), dns::kA).empty());
    for (size_t i = 0; i < q.size(); ++i) dns::parse({q.data(), i});  // must not read past the end
    CHECK(!m->cut);
    auto loop = q;
    loop[2] |= 2;
    CHECK(dns::parse(loop)->cut);
    loop[12] = 0xc0;
    loop[13] = 12;
    CHECK(!dns::parse(loop));
    auto l = dns::parse(dns::local(dns::question(9, "app.localhost", dns::kAaaa)));
    CHECK(l && l->id == 9 && l->response && l->addresses.size() == 1 && l->addresses[0].ipText() == "::1");
    CHECK(dns::local(q).empty());
    {
        auto answer = [](uint8_t flags, uint8_t more, uint8_t answers, uint8_t extra) {
            return dns::unhelpful(std::vector<uint8_t>{0, 7, flags, more, 0, 1, 0, answers, 0, 0, 0, extra});
        };
        CHECK(answer(0x81, 0x82, 0, 0) && answer(0x81, 0x84, 0, 0) && answer(0x81, 0x85, 0, 0));
        CHECK(!answer(0x81, 0x80, 0, 0) && !answer(0x81, 0x83, 0, 0) && !answer(0x81, 3, 0, 0) && !answer(0x81, 0x81, 0, 0));
        CHECK(answer(0x81, 0, 0, 0));  // does not look names up for others
        CHECK(!answer(0x85, 0, 0, 0) && !answer(0x83, 0, 0, 0) && !answer(0x81, 0, 1, 0) && !answer(0x81, 0, 0, 1));
        CHECK(dns::unhelpful(std::vector<uint8_t>(11, 0x80)));
    }
    {
        auto near = Addr::parse("fe80::1%lo", 53);
        sockaddr_storage ss;
        CHECK(near && near->zone == if_nametoindex("lo") && near->to(ss) == sizeof(sockaddr_in6));
        CHECK(reinterpret_cast<sockaddr_in6&>(ss).sin6_scope_id == near->zone);
        CHECK(!Addr::parse("fe80::1%nosuch0") && !Addr::parse("fe80::1%") && !Addr::parse("127.0.0.1%lo") && Addr::parse("fe80::1")->zone == 0);
    }
    l = dns::parse(dns::local(dns::question(9, "4.3.2.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", 12)));
    CHECK(l && l->response && l->rcode == 3 && l->type == 12);
    CHECK(dns::local(dns::question(9, "1.0.0.127.in-addr.arpa", 12)).empty());

    // a program that tries both families is fine
    auto v = judge(nullptr, run({{Act::Connect, T, v4, p}, {Act::Connect, T, v6, p}}), ctx);
    CHECK(v.code() == 0);
    // IPv4 only, although an IPv6 address was known
    v = judge(nullptr, run({{Act::Connect, T, v4, p}}), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::AaaaIgnored);
    // resolvers sort addresses with UDP connects, which is not use...
    v = judge(nullptr, run({{Act::Connect, U, v4, p}, {Act::Connect, U, v6, p}, {Act::Connect, T, v6, p}}), ctx);
    CHECK(v.code() == 0);
    // ...and does not excuse a TCP connection over IPv4 only
    v = judge(nullptr, run({{Act::Connect, U, v4, p}, {Act::Connect, U, v6, p}, {Act::Connect, T, v4, p}}), ctx);
    CHECK(v.code() == 1 && v.findings.size() == 1);
    // only the A record was requested
    ctx.known["x.test"] = {true, true};
    v = judge(nullptr, run({{Act::Send, U, v4, p}}, true, false), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::NoAaaaQuery);
    v = judge(nullptr, run({{Act::Connect, U, v4, p}, {Act::Connect, T, v4, p}}, true, false), ctx);
    CHECK(v.findings.size() == 1 && v.findings[0].proto == T);
    v = judge(nullptr, run({{Act::Connect, U, v4, p}}, true, false), ctx);
    CHECK(v.findings.size() == 1);
    // a UDP connect to a fixed address counts only if something was sent there
    const Addr far = at("8.8.8.8", 80);
    auto probe = run({{Act::Connect, U, far, p}, {Act::Connect, T, v6, p}});
    v = judge(&probe, probe, ctx);
    CHECK(v.code() == 0 && v.notes.size() == 1);
    CHECK(judge(nullptr, probe, ctx).code() == 0);
    auto sends = probe;
    sends.udpArrived.insert(far);
    v = judge(&sends, probe, ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::Literal);
    // fixed addresses of both kinds for the same service
    v = judge(nullptr, run({{Act::Connect, T, at("8.8.8.8", 53), p}, {Act::Connect, T, at("2001:4860:4860::8888", 53), p}}), ctx);
    CHECK(v.code() == 0);
    v = judge(nullptr, run({{Act::Connect, T, at("8.8.8.8", 53), p}, {Act::Connect, T, at("2001:4860:4860::8888", 54), p}}), ctx);
    CHECK(v.code() == 1);
    ctx.known["x.test"] = {true, false};
    v = judge(nullptr, run({{Act::Send, U, v4, p}}, true, false), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::NoIpv6Address);
    // the question about IPv6 was asked and nothing useful came back
    ctx.known["x.test"] = {true, std::nullopt};
    auto unanswered = run({{Act::Connect, T, v4, p}}, true, false);
    unanswered.lookups["x.test"].askedAaaa = true;
    v = judge(nullptr, unanswered, ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("no usable answer") != std::string::npos);
    ctx.known["x.test"] = {true, true};
    v = judge(nullptr, unanswered, ctx);
    CHECK(v.code() == 2 && v.unchecked[0].find("did not reach") != std::string::npos);
    ctx.known["x.test"] = {true, false};
    // seen only while IPv4 worked
    auto normal = run({{Act::Connect, T, v4, p}});
    v = judge(&normal, run({}, false, true), ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("normal run") != std::string::npos);
    // the same over UDP, where only the arrival of a packet counts
    normal = run({{Act::Connect, U, v4, p}});
    normal.udpArrived.insert(v4);
    v = judge(&normal, run({}, false, true), ctx);
    CHECK(v.code() == 1 && v.findings[0].target == "x.test:443" && v.findings[0].proto == U);
    normal.udpArrived.clear();
    v = judge(&normal, run({}, false, true), ctx);
    CHECK(v.code() == 2);
    normal = run({{Act::Connect, T, v4, p}});
    // reached over IPv6 the second time
    v = judge(&normal, run({{Act::Connect, T, v6, p}}), ctx);
    CHECK(v.code() == 0);

    // the destination refuses IPv6
    auto closed = run({{Act::Connect, T, v6, p}});
    closed.refused6.insert(v6);
    v = judge(nullptr, closed, ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::Refused && v.findings[0].target == "x.test:443");

    // listeners
    Run r;
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}}), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::Listener);
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 80), p}}), ctx);
    CHECK(v.code() == 0);
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 81), p}}), ctx);
    CHECK(v.code() == 1);
    v = judge(nullptr, run({{Act::Listen, T, at("127.0.0.1", 80), p}, {Act::Connect, T, at("127.0.0.1", 80), p}}), ctx);
    CHECK(v.code() == 2);

    // over IPv6 the port is open to the local network only...
    const Event link{Act::Listen, T, at("fe80::1", 5357), p};
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 5357), p}, link}), ctx);
    CHECK(v.code() == 1 && v.findings[0].target == "port 5357" && v.findings[0].evidence.find("link-local") != std::string::npos);
    CHECK(judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 5357), p}, link, {Act::Listen, T, at(kApp6, 5357), p}}), ctx).code() == 0);
    // ...which is only mentioned if the program chose an address over IPv4 as well
    normal = run({{Act::Listen, T, at(kApp4, 5357), p}, link});
    for (auto& second : {normal, run({link})}) {
        v = judge(&normal, second, ctx);
        CHECK(v.code() == 0 && v.notes.size() == 1 && v.notes[0].find("link-local") != std::string::npos);
    }
    CHECK(judge(nullptr, run({link}), ctx).notes.empty());
    normal = run({{Act::Listen, T, at("0.0.0.0", 5357), p}, link});
    v = judge(&normal, run({link}), ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("no port but that one") != std::string::npos);
    CHECK(judge(&normal, normal, ctx).findings.size() == 1);
    CHECK(judge(&normal, run({link, {Act::Listen, T, at("::", 5357), p}}), ctx).code() == 0);

    r = run({{Act::Listen, T, at("0.0.0.0", 50051), p}});
    CHECK(judge(&r, r, ctx).findings.size() == 1 && judge(&r, r, ctx).findings[0].target == "port 50051");
    auto other = run({{Act::Listen, T, at("0.0.0.0", 50052), p}});
    v = judge(&other, r, ctx);
    CHECK(v.code() == 2 && v.notes.size() == 1);
    Run early;
    CHECK(judge(&early, r, ctx).findings.size() == 1);
    v = judge(&r, early, ctx);
    CHECK(v.findings.size() == 1 && v.findings[0].evidence.find("normal run") != std::string::npos);
    r.tcpBound.clear();
    CHECK(judge(nullptr, r, ctx).findings.empty());
    // the port was open over IPv6 for a moment only, so it does not count
    auto brief = run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 80), p}});
    brief.open[{T, 80}] = {20, 1};
    v = judge(nullptr, brief, ctx);
    CHECK(v.code() == 1 && v.findings[0].target == "port 80");
    CHECK(v.findings[0].evidence.find("stay open") != std::string::npos);
    auto never = run({{Act::Listen, T, at("0.0.0.0", 80), p}});
    never.open[{T, 80}] = {20, 0};
    CHECK(judge(nullptr, never, ctx).findings[0].evidence.find("stay open") == std::string::npos);
    brief.open[{T, 80}] = {20, 19};
    CHECK(judge(nullptr, brief, ctx).code() == 0);
    brief.open[{T, 80}] = {2, 0};  // too short to tell
    CHECK(judge(nullptr, brief, ctx).code() == 0);
    // Asked for all addresses, but holds the port on 127.0.0.1 only.
    auto taken = run({{Act::UdpBind, U, at("127.0.0.1", 111), p}, {Act::UdpBind, U, at("0.0.0.0", 111), p}, {Act::Listen, T, at("::", 111), p}});
    CHECK(judge(nullptr, taken, ctx).code() == 1);
    taken.open[{U, 111}] = {0, 0, 20};
    CHECK(judge(nullptr, taken, ctx).code() == 0);
    taken.open[{U, 111}] = {1, 0, 20};
    CHECK(judge(nullptr, taken, ctx).code() == 1);
    // The first address of the machine: IPv4 with IPv4, link-local without.
    auto lone = run({{Act::Listen, T, at("fe80::1", 80), p}}), both = run({{Act::Listen, T, at("fe80::1", 80), p}, {Act::Listen, T, at("::", 80), p}});
    auto any4 = run({{Act::Listen, T, at("0.0.0.0", 80), p}}), own4 = run({{Act::Listen, T, at(kApp4, 80), p}});
    v = judge(&any4, lone, ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("other networks") != std::string::npos);
    CHECK(judge(&any4, both, ctx).code() == 0);
    lone.events[{Act::Listen, T, at("::", 81), p}]++;
    v = judge(&any4, lone, ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("opened no port") == std::string::npos);
    lone.events.erase({Act::Listen, T, at("::", 81), p});
    v = judge(&own4, lone, ctx);
    CHECK(v.code() == 0 && v.notes.size() == 1);
    // multicast
    r = run({{Act::UdpBind, U, at("239.255.255.250", 1900), p}});
    CHECK(judge(nullptr, r, ctx).findings.size() == 1);
    // a port on the broadcast address
    CHECK(judge(nullptr, run({{Act::UdpBind, U, at("100.66.6.255", 9000), p}}), ctx).findings.size() == 1);
    r = run({{Act::Send, U, at("224.0.0.251", 5353), p}});
    CHECK(judge(nullptr, r, ctx).notes.size() == 1);
    r = run({{Act::Send, U, at("224.0.0.251", 5353), p}, {Act::Send, U, at("ff02::fb", 5353), p}});
    CHECK(judge(nullptr, r, ctx).notes.empty());
    CHECK(judge(nullptr, r, ctx).unchecked[0].find("only searched the local network") != std::string::npos);
    normal = run({{Act::Send, U, at("224.0.0.251", 5353), p}});
    r = run({});
    r.exitCode = 1;
    v = judge(&normal, r, ctx);
    CHECK(v.code() == 1 && v.findings[0].target == "224.0.0.251:5353");
    CHECK(at("100.66.6.255").scope() == Scope::Broadcast);
    // a UDP client that sends from a port of its choice is no server
    auto first = run({{Act::UdpBind, U, at("0.0.0.0", 17901), p}}), second = run({{Act::UdpBind, U, at("0.0.0.0", 21144), p}});
    CHECK(judge(&first, second, ctx).findings.empty());
    CHECK(judge(&first, first, ctx).findings.size() == 1);
    CHECK(judge(nullptr, first, ctx).findings.size() == 1);
    // binding to an address
    r = run({{Act::Bind, T, at("8.8.8.8", 80), p}});
    CHECK(judge(nullptr, r, ctx).findings.empty());
    ctx.own.insert(at("8.8.8.8", 0));
    CHECK(judge(nullptr, r, ctx).findings.size() == 1);

    // an IPv6 address that the program read as an IPv4 one
    r = run({{Act::Connect, T, at("255.255.255.255", 80), p}});
    v = judge(nullptr, r, ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("could not read") != std::string::npos);
    // name servers
    r = run({{Act::Send, U, at(kGate4, 53), p}});
    v = judge(nullptr, r, ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::NameServer);
    CHECK(judge(nullptr, run({{Act::Send, U, at(kGate4, 53), p}, {Act::Send, U, at(kGate6, 53), p}}), ctx).findings.empty());
    CHECK(judge(&r, run({{Act::Send, U, at(kGate6, 53), p}}), ctx).findings.empty());
    CHECK(judge(&r, run({}), ctx).findings.size() == 1);  // the run without IPv4 has no such server
    {
        auto both = run({{Act::Send, U, at(kGate4, 53), p}, {Act::Send, U, at(kGate6, 53), p}});
        CHECK(judge(&both, run({}), ctx).findings.empty());
    }
    // raw packets count when the command fails without them
    normal = run({{Act::Send, Proto::Other, v4, p}});
    CHECK(judge(&normal, normal, ctx).findings.empty());
    r = normal;
    r.exitCode = 1;
    v = judge(&normal, r, ctx);
    CHECK(v.findings.size() == 1 && v.findings[0].kind == Kind::AaaaIgnored);
    r.events[{Act::Send, Proto::Other, v6, p}] = 1;
    CHECK(judge(&normal, r, ctx).findings.empty());

    // anything unobserved keeps the answer from being "fine"
    r = run({{Act::Connect, T, v6, p}});
    r.blind.insert("x");
    CHECK(judge(nullptr, r, ctx).code() == 2);

    // the second run had nothing left to do
    normal = run({{Act::Connect, T, v6, p}});
    v = judge(&normal, run({}), ctx);
    CHECK(v.code() == 2 && v.unchecked.size() == 1 && v.unchecked[0].find("Only the normal run") == 0);

    // a program that only asks the name server
    v = judge(nullptr, run({{Act::Send, U, at(kGate6, 53), p}}), ctx);
    CHECK(v.code() == 2 && v.unchecked[0].find("name server") != std::string::npos);

    // a failed command without a normal run to compare with
    r = run({{Act::Connect, T, v6, p}});
    r.exitCode = 1;
    CHECK(judge(nullptr, r, ctx).code() == 2);
    normal = r;
    CHECK(judge(&normal, r, ctx).code() == 0);

    {
        // --no-loopback4
        Context gone = ctx;
        gone.loopback4 = false;
        const Addr lo = at("127.0.0.1", 6379), lo6 = at("::1", 6379);
        auto served = run({{Act::Listen, T, lo, p}, {Act::Connect, T, lo, "client"}});
        auto tried = run({{Act::Bind, T, lo, p}, {Act::Connect, T, lo, "client"}});
        v = judge(&served, tried, gone);
        CHECK(v.code() == 1 && v.findings.size() == 2 && v.findings[0].kind != v.findings[1].kind);
        CHECK(judge(&served, tried, ctx).code() == 2);
        // both loopback addresses: one is enough
        auto two = run({{Act::Bind, T, lo, p}, {Act::Listen, T, lo6, p}, {Act::Connect, T, lo6, "client"}, {Act::Connect, T, lo, "client"}});
        CHECK(judge(&served, two, gone).code() == 0);
        CHECK(judge(&served, two, ctx).code() == 2);
        // nobody ever answered at that port
        auto idle = run({{Act::Connect, T, lo, p}, {Act::Listen, T, lo6, p}}), other = run({{Act::Connect, T, at("127.0.0.1", 9), p}, {Act::Listen, T, lo6, p}});
        CHECK(judge(&other, other, gone).code() == 0);
        CHECK(judge(&idle, idle, gone).code() == 1);
        // a failure that only 127.0.0.1 cures
        auto broken = run({});
        broken.exitCode = 1;
        v = judge(&served, broken, gone);
        CHECK(v.code() == 2 && v.unexplained);
        v = judge(&served, broken, gone, nullptr, &served);
        CHECK(v.code() == 1 && v.findings[0].kind == Kind::NoLoopback && v.findings[0].target == "127.0.0.1:6379" && !v.unexplained);
        CHECK(judge(&served, broken, gone, nullptr, &broken).code() == 2);
        // one of two ports is lost
        auto pair = run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 81), p}}), rest = run({{Act::Listen, T, at("::", 81), p}});
        v = judge(&pair, rest, ctx);
        CHECK(v.code() == 1 && v.findings.size() == 1 && v.findings[0].target == "port 80");
        auto moved = run({{Act::Listen, T, at("::", 81), p}, {Act::Listen, T, at("0.0.0.0", 82), p}});
        moved.tcpBound.insert(82);
        CHECK(std::ranges::none_of(judge(&pair, moved, ctx).findings, [](auto& f) { return f.target == "port 80"; }));
        rest.exitCode = 1;
        CHECK(judge(&pair, rest, ctx).findings.empty());
        rest.exitCode = 0, pair.stopped = rest.stopped = true;
        CHECK(judge(&pair, rest, ctx).findings.empty());  // too short to tell
        pair.open[{T, 80}] = {30, 0};
        CHECK(judge(&pair, rest, ctx).code() == 1);
    }
    {
        // 127.0.0.1 is out of reach without another IPv4 address
        const Addr db = at("127.0.0.1", 5432);
        auto with4 = run({{Act::Connect, T, db, p}, {Act::Connect, T, at("127.0.0.1", 40001), p}});
        auto spare = run({{Act::Connect, T, db, p}, {Act::Connect, T, at("127.0.0.1", 40002), p}});
        auto r = run({{Act::Connect, T, at("127.0.0.1", 40003), p}});
        r.exitCode = 1;
        v = judge(&with4, r, ctx);
        CHECK(v.code() == 2 && v.unexplained);
        CHECK(judge(&with4, r, ctx, &spare).findings.empty());  // nobody asked for the machine's addresses
        r.askedOwn.insert(p);
        v = judge(&with4, r, ctx, &spare);
        CHECK(v.findings.size() == 1 && v.findings[0].kind == Kind::Loopback && v.findings[0].target == "127.0.0.1:5432" && !v.unexplained);
        // the C library sorts addresses with UDP connects, and that is no use
        for (auto* x : {&with4, &spare}) x->events[{Act::Connect, U, db, p}] = 1;
        CHECK(judge(&with4, r, ctx, &spare).findings.size() == 1);
        spare.exitCode = 1;
        CHECK(judge(&with4, r, ctx, &spare).findings.empty());
        // the same with a port that changes
        with4 = run({{Act::Connect, T, at("127.0.0.1", 40001), p}});
        spare = run({{Act::Connect, T, at("127.0.0.1", 40002), p}});
        r.events.clear();
        v = judge(&with4, r, ctx, &spare);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1");
        // it ended by itself with IPv4 and hangs without
        r = run({{Act::Connect, T, v6, p}});
        r.stopped = true;
        v = judge(&with4, r, ctx);
        CHECK(v.code() == 2 && v.unchecked[0].find("had to be stopped") != std::string::npos);
        CHECK(judge(&r, r, ctx).code() == 0);
    }

    {
        // a server that ends early and says that all is well
        auto serves = run({{Act::Listen, T, at("::1", 5000), p}, {Act::Listen, T, at("127.0.0.1", 5000), p}});
        serves.tcpBound = {5000}, serves.stopped = true, serves.seconds = 10;
        auto r = run({{Act::Listen, T, at("::1", 5000), p}, {Act::Bind, T, at("127.0.0.1", 5000), p}});
        r.tcpBound = {5000}, r.seconds = 1;
        auto c = ctx;
        c.loopback4 = false;
        v = judge(&serves, r, c);
        CHECK(v.unexplained && v.code() == 2 && v.unchecked.back().find("ended by itself") != std::string::npos);
        auto kept = serves;
        kept.events[{Act::Connect, U, at("127.0.0.1", 5000), p}] = 1;  // the C library sorts addresses this way
        v = judge(&serves, r, c, nullptr, &kept);
        CHECK(v.findings.size() == 1 && v.findings[0].kind == Kind::NoLoopback && v.findings[0].target == "127.0.0.1:5000" && v.findings[0].proto == T);
        CHECK(judge(&serves, r, c, nullptr, &r).findings.empty());
        r.seconds = 8;  // it would have ended with IPv4 as well
        CHECK(judge(&serves, r, c).code() == 0);
        // it works as soon as the machine has any IPv4 address
        auto fine = run({{Act::Connect, T, v6, p}}), bare = run({});
        bare.exitCode = 1;
        bare.askedOwn.insert(p);
        v = judge(&fine, bare, ctx, &fine);
        CHECK(v.recovers && v.code() == 2);
        v = judge(&fine, bare, ctx, &fine, nullptr, &bare);
        CHECK(v.findings.size() == 1 && v.findings[0].kind == Kind::OwnAddress && v.findings[0].who == p);
        CHECK(judge(&fine, bare, ctx, &fine, nullptr, &fine).code() == 2);  // it fails now and then
    }

    {
        // what counts as which kind of address
        const std::pair<const char*, Scope> kinds[] = {
            {"100.66.6.255", Scope::Broadcast}, {"100.66.6.254", Scope::External}, {"100.66.7.255", Scope::External}, {"100.67.6.255", Scope::External}, {"8.66.6.255", Scope::External},
            {"255.255.255.255", Scope::Broadcast}, {"255.255.255.254", Scope::TestNet}, {"255.255.0.255", Scope::TestNet}, {"255.0.255.255", Scope::TestNet},
            {"192.0.2.9", Scope::TestNet}, {"192.0.3.9", Scope::External}, {"192.1.2.9", Scope::External}, {"191.0.2.9", Scope::External},
            {"198.51.100.9", Scope::TestNet}, {"198.51.99.9", Scope::External}, {"198.50.100.9", Scope::External}, {"197.51.100.9", Scope::External},
            {"203.0.112.9", Scope::External}, {"203.1.113.9", Scope::External}, {"202.0.113.9", Scope::External}, {"223.255.255.255", Scope::External},
            {"224.0.0.1", Scope::Multicast}, {"239.255.255.255", Scope::Multicast}, {kApp4, Scope::Inside}, {kGate6, Scope::Inside}, {"ff02::1", Scope::Multicast}, {"::1", Scope::Loopback}, {"::", Scope::Any}};
        for (auto& [ip, scope] : kinds)
            if (at(ip).scope() != scope) std::printf("%s:%d: %s\n", __FILE__, __LINE__, ip), ++bad;
        // an IPv4 address in every form that a program can hand to the kernel
        for (auto ip : {"192.0.2.77", "8.8.4.4"}) {
            n = at(ip, 81).to(ss);
            CHECK(n == sizeof(sockaddr_in) && Addr::from(ss, n) == at(ip, 81) && Addr::from(ss, 8) == at(ip, 81) && !Addr::from(ss, 7));
            n = at((std::string("::ffff:") + ip).c_str(), 81).to(ss);
            CHECK(Addr::from(ss, n) == at(ip, 81) && Addr::from(ss, 24) == at(ip, 81) && !Addr::from(ss, 23));
        }

        // DNS answers with several records, and damaged ones
        auto answer = dns::question(9, "a.test", dns::kA);
        answer[2] = 0x81, answer[7] = 3;
        auto record = [&](uint8_t type, std::vector<uint8_t> data) {
            for (int b : {0xc0, 12, 0, int(type), 0, 1, 0, 0, 0, 60, 0, int(data.size())}) answer.push_back(uint8_t(b));
            answer.insert(answer.end(), data.begin(), data.end());
        };
        record(5, {1, 'b', 0});
        record(dns::kA, {8, 8, 8, 8});
        record(dns::kA, {8, 8, 4, 4});
        auto a = dns::parse(answer);
        CHECK(a && a->addresses.size() == 2 && a->addresses[1].ipText() == "8.8.4.4");
        answer.pop_back();
        CHECK(dns::parse(answer)->addresses.size() == 1);
        answer[answer.size() - 4] = 3;  // an A record has four bytes
        CHECK(dns::parse(answer)->addresses.size() == 1);
        auto two = dns::question(9, "a.test", dns::kA);
        two[5] = 2;
        CHECK(!dns::parse(two));
        CHECK(!dns::question(1, std::string(63, 'a') + ".test", dns::kA).empty() && dns::question(1, "a..b", dns::kA).empty());
        CHECK(dns::parse(dns::question(1, std::string(63, 'a'), dns::kA))->name.size() == 63);
        CHECK(dns::parse(dns::question(1, "a b\x7f_-", dns::kA))->name == "a?b?_-");
        std::string longest;
        for (int i = 0; i < 5; ++i) longest += (i ? "." : "") + std::string(60, 'a');
        CHECK(!dns::parse(dns::question(1, longest, dns::kA)));
        auto text = dns::local(dns::question(9, "localhost", 16));  // no TXT record, but the name exists
        CHECK(dns::parse(text) && dns::parse(text)->rcode == 0 && dns::parse(text)->addresses.empty());
        auto own4 = dns::parse(dns::local(dns::question(9, "localhost", dns::kA)));
        CHECK(own4 && own4->addresses.size() == 1 && own4->addresses[0].ipText() == "127.0.0.1");
        CHECK(dns::local(dns::local(dns::question(9, "localhost", dns::kA))).empty());
    }
    {
        // NAT64 and DNS64
        CHECK(nat64(at("192.0.2.33")).ipText() == "64:ff9b::c000:221" && behindNat64(nat64(at("192.0.2.33"))) == at("192.0.2.33"));
        CHECK(!behindNat64(at("192.0.2.33")) && !behindNat64(at("64:ff9b:1::c000:221")));
        for (auto ip : {"10.0.0.1", "172.31.0.1", "192.168.1.1", "100.127.0.1", "169.254.1.1", "127.0.0.1", "224.0.0.1", "192.0.0.170", "0.0.0.0"}) CHECK(privateIpv4(at(ip)));
        for (auto ip : {"8.8.8.8", "172.32.0.1", "100.128.0.1", "192.0.2.1", "11.0.0.1", "192.169.0.1", "223.255.255.255"}) CHECK(!privateIpv4(at(ip)));
        auto reply = [](const std::string& name, uint16_t type, int rcode, std::vector<std::pair<int, std::vector<uint8_t>>> records) {
            auto r = dns::question(9, name, type);
            r[2] = 0x81, r[3] = uint8_t(0xa0 | rcode), r[7] = uint8_t(records.size());
            for (auto& [kind, data] : records) {
                for (int b : {0xc0, 12, 0, kind, 0, 1, 0, 1, 0, 0, 0, int(data.size())}) r.push_back(uint8_t(b));  // a TTL of 65536
                r.insert(r.end(), data.begin(), data.end());
            }
            return r;
        };
        const Addr six = at("2001:db8::7"), mapped = [] { Addr a = at("::1"); a.ip = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}; return a; }();
        auto bytes = [](const Addr& a) { return std::vector<uint8_t>(a.ip.begin(), a.ip.end()); };
        CHECK(dns::lacksAaaa(reply("a.test", dns::kAaaa, 0, {})) && dns::lacksAaaa(reply("a.test", dns::kAaaa, 2, {})));
        CHECK(!dns::lacksAaaa(reply("a.test", dns::kAaaa, 3, {})) && !dns::lacksAaaa(reply("a.test", dns::kA, 0, {})) && !dns::lacksAaaa(dns::question(1, "a.test", dns::kAaaa)));
        CHECK(!dns::lacksAaaa(reply("a.test", dns::kAaaa, 0, {{28, bytes(six)}})) && dns::lacksAaaa(reply("a.test", dns::kAaaa, 0, {{28, bytes(mapped)}})));
        CHECK(dns::askForA(dns::question(7, "a.test", dns::kAaaa)) == dns::question(7, "a.test", dns::kA) && dns::askForA({1, 2, 3}).empty());
        // an alias, the address of its target, and a signature that no longer fits
        auto alias = reply("www.a.test", dns::kA, 0, {{5, {1, 'b', 0xc0, 16}}});
        alias[7] = 3;
        for (int b : {1, 98, 0xc0, 16, 0, 46, 0, 1, 0, 0, 0, 60, 0, 2, 9, 9, 0xc0, 40, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 4, 4}) alias.push_back(uint8_t(b));
        auto made = dns::dns64(alias, 512);
        auto m = dns::parse(made);
        CHECK(m && m->type == dns::kAaaa && m->id == 9 && m->addresses.size() == 1 && m->addresses[0].ipText() == "64:ff9b::808:404" && made[7] == 2 && !(made[3] & 0x20) && !m->cut);
        CHECK(std::string(made.begin(), made.end()).find(std::string("\1b\1a\4test\0\0\x1c\0\1\0\0\0<\0\x10", 20)) != std::string::npos);  // the address belongs to the target
        CHECK(std::string(made.begin(), made.end()).find(std::string("\0\5\0\1\0\0\2X", 8)) != std::string::npos);  // ten minutes at most
        CHECK(dns::dns64(reply("a.test", dns::kA, 0, {}), 512).empty() && dns::dns64(reply("a.test", dns::kA, 3, {{1, {1, 2, 3, 4}}}), 512).empty() && dns::dns64(reply("a.test", dns::kAaaa, 0, {{28, bytes(six)}}), 512).empty());
        std::vector<std::pair<int, std::vector<uint8_t>>> lots(100, {1, {8, 8, 8, 8}});
        auto big = dns::dns64(reply("a.test", dns::kA, 0, lots), 512);
        CHECK(big.size() <= 512 && dns::parse(big)->cut && dns::parse(big)->addresses.size() == 17);
        CHECK(!dns::parse(dns::dns64(reply("a.test", dns::kA, 0, lots), 4096))->cut);
        for (auto packet : {alias, big, reply("a.test", dns::kA, 0, lots)})
            for (size_t i = 0; i < packet.size(); ++i) {  // must not read past the end
                std::vector<uint8_t> part(packet.begin(), packet.begin() + long(i));
                dns::dns64(part, 512), dns::lacksAaaa(part), dns::askForA(part), dns::roomFor(part), dns::local(part, true);
            }
        auto q = dns::question(1, "a.test", dns::kAaaa);
        CHECK(dns::roomFor(q) == 512);
        q[11] = 1;
        for (int b : {0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0}) q.push_back(uint8_t(b));
        CHECK(dns::roomFor(q) == 1232);
        q[q.size() - 8] = 0, q[q.size() - 7] = 100;
        CHECK(dns::roomFor(q) == 512);
        auto prefix = dns::parse(dns::local(dns::question(9, "ipv4only.arpa", dns::kAaaa), true));
        CHECK(prefix && prefix->addresses.size() == 2 && prefix->addresses[1].ipText() == "64:ff9b::c000:ab");
        CHECK(dns::parse(dns::local(dns::question(9, "ipv4only.arpa", dns::kA), true))->addresses[0].ipText() == "192.0.0.170");
        const std::string reverse = "1.2.2.0.0.0.0.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa";
        CHECK(dns::local(dns::question(9, "ipv4only.arpa", dns::kAaaa)).empty() && dns::local(dns::question(9, reverse, 12)).empty());
        CHECK(dns::parse(dns::local(dns::question(9, reverse, 12), true))->rcode == 3);

        // what a finding means there
        Context plain, gate;
        gate.nat64 = true;
        plain.known["x.test"] = {true, false};
        const Addr made4 = nat64(v4);
        auto net = [&](std::vector<Event> events, bool aaaa) {
            Run r = run(std::move(events), true, aaaa);
            auto& l = r.lookups["x.test"];
            l.aaaa.clear();
            if (aaaa) l.aaaa.insert(nat64(at("198.51.100.7", 0)));
            return r;
        };
        Run normal = run({{Act::Connect, T, v4, p}}), alone = normal;
        normal.lookups["x.test"].aaaa.clear(), alone.lookups["x.test"].aaaa.clear();
        alone.exitCode = 1;
        auto both = [&](const Run& there) {
            Verdict v = judge(&normal, alone, plain);
            compare(v, judge(&normal, there, gate), there, worksLike(normal, there));
            return v;
        };
        auto v = both(net({{Act::Connect, T, made4, p}}, true));
        CHECK(v.findings.size() == 1 && v.findings[0].kind == Kind::NoIpv6Address && v.findings[0].nat64 == false);
        CHECK(json(v, "1", &normal, &alone, &alone).find("\"nat64\": {\"exit_code\": 1") != std::string::npos && markdown(v).find("no dependency there") != std::string::npos && annotations(v).find("no dependency there") != std::string::npos);
        CHECK(json(judge(&normal, alone, plain), "1", &normal, &alone).find("nat64") == std::string::npos);
        v = both(net({{Act::Connect, T, v4, p}}, true));
        CHECK(v.findings.size() == 1 && v.findings[0].nat64 == true && v.findings[0].nat64Why.find("only 198.51.100.7 was tried") != std::string::npos);
        v = both(net({{Act::Connect, T, v4, p}}, false));  // it asked another name server
        CHECK(v.findings.size() == 1 && v.findings[0].nat64 == true);
        Run other = run({{Act::Connect, T, at("8.8.8.8"), p}}, false, false);
        other.lookups.clear();
        other.exitCode = 1;
        v = both(other);  // it ended before it got to the name
        CHECK(v.findings.size() == 2 && !v.findings[0].nat64 && v.findings[1].nat64 == true && v.findings[1].target == "8.8.8.8:443");
        CHECK(v.unchecked.empty());
        std::ostringstream shown;
        print(shown, v);
        CHECK(shown.str().find("With NAT64: unknown") != std::string::npos && shown.str().find("2 IPv4 dependencies, 1 with NAT64") != std::string::npos);
    }
    {
        // the kernel's lists of sockets
        auto table = [](const std::string& rows) {
            FILE* f = std::tmpfile();
            std::fputs(("  sl  local_address rem_address   st\n" + rows).c_str(), f);
            std::fflush(f);
            Fd fd(dup(fileno(f)));
            std::fclose(f);
            return fd;
        };
        SocketTables t;
        Run seen;
        lookAtPorts(t, seen, 1);
        CHECK(seen.open.empty());
        const std::string zero6(32, '0');
        t[0] = table("   0: 0706:1F94 00000000:0000 0A 0\n   0: 00000000:1F90 00000000:0000 0A 0\n   1: 0100007F:1F91 00000000:0000 0A 0\n   2: 0100007F:1F90 00000000:0000 0A 0\n"
                     "   3: 0100007F:1F92 0100007F:9999 0A 0\n   4: 00000000:1F93 00000000:0000 01 0\n   5: 00000000:1F95 00000000:0000 0A 0\n");
        t[1] = table("   2: B80D0120000000000000000002000000:C001 B80D0120000005000000000007000000:01BB 02 0\n   3: " + zero6 + ":1F90 B80D0120000005000000000008000000:01BB 01 0\n   0: " + zero6 + ":1F90 " + zero6 + ":0000 0A 0\n   1: 00000000000000000000000001000000:1F95 " + zero6 + ":0000 0A 0\n");
        t[2] = table("   0: 02064264:0035 00000000:0000 07 0\n   1: 00000000:0036 00000000:0000 0A 0\n   2: 00000000:0000 00000000:0000 07 0\n");
        t[3] = table("");
        lookAtPorts(t, seen, 1);
        lookAtPorts(t, seen, 1);
        CHECK(seen.open.size() == 4);
        CHECK(seen.waiting6.size() == 1 && seen.waiting6.begin()->first.text() == "[2001:db8:5::7]:443" && seen.waiting6.begin()->second == 1);
        const std::pair<Proto, uint16_t> all{T, 8080}, inside{T, 8081}, only4{T, 8085}, udp{U, 53};
        CHECK(seen.open[only4].v4 == 2 && seen.open[only4].both == 0);  // ::1 cannot be reached from outside
        CHECK(seen.open[all].v4 == 2 && seen.open[all].both == 2 && seen.open[all].loopback == 0);
        CHECK(seen.open[inside].loopback == 2 && seen.open[inside].v4 == 0);
        CHECK(seen.open[udp].v4 == 2 && seen.open[udp].both == 0);
    }
    {
        // --ignore: a name, an address, a port, or both
        for (auto what : {"x.test", ":443", "x.test:443"}) {
            Context c;
            c.ignore.insert(what);
            CHECK(judge(nullptr, run({{Act::Connect, T, v4, p}}), c).findings.empty());
            CHECK(judge(nullptr, run({{Act::Connect, T, at("8.8.8.8", 80), p}}), c).findings.size() == 1);
        }
        // the same connection twice is one finding, another program is another one
        auto twice = run({{Act::Connect, T, at("8.8.8.8", 80), p}, {Act::Send, T, at("8.8.8.8", 80), p}, {Act::Connect, T, at("8.8.8.8", 80), "other"}});
        v = judge(nullptr, twice, Context{});
        CHECK(v.findings.size() == 2 && v.findings[0].count + v.findings[1].count == 3);
        v = judge(nullptr, run({{Act::Connect, T, at("192.0.2.1", 80), p}}), Context{});
        CHECK(v.code() == 2 && v.notes.size() == 1 && v.notes[0].find("no real network") != std::string::npos);
        // sent over UDP to both kinds of address, or only looked at one
        CHECK(judge(nullptr, run({{Act::Send, U, v4, p}, {Act::Send, U, v6, p}}), Context{}).code() == 0);
        CHECK(judge(nullptr, run({{Act::Send, U, v4, p}, {Act::Connect, U, v6, p}}), Context{}).code() == 1);
        CHECK(judge(nullptr, run({{Act::Send, U, at("8.8.8.8", 53), p}, {Act::Send, U, at("2001:4860::8", 53), p}}), Context{}).code() == 0);
        CHECK(judge(nullptr, run({{Act::Send, U, at("8.8.8.8", 53), p}, {Act::Connect, U, at("2001:4860::8", 53), p}}), Context{}).code() == 1);
        // looked up, and the answer was not used
        Context c;
        c.known["x.test"] = {true, false};
        auto empty = run({{Act::Connect, T, at("2001:4860::8", 80), p}}, false, false);
        v = judge(nullptr, empty, c);
        CHECK(v.code() == 0 && v.notes.size() == 1 && v.notes[0].find("only an IPv4 address") != std::string::npos);
        c.known["x.test"] = {true, true};
        CHECK(judge(nullptr, empty, c).notes.empty());
        c.known["x.test"] = {false, false};
        CHECK(judge(nullptr, empty, c).notes.empty());
        c.known.clear();
        CHECK(judge(nullptr, empty, c).notes.empty());
        // why there is no answer
        auto why = [&](const Run& r) {
            auto w = judge(nullptr, r, Context{});
            return w.code() == 2 && w.unchecked.size() == 1 ? w.unchecked[0] : "";
        };
        Run none;
        none.exitCode = 0;
        CHECK(why(none).find("neither TCP nor UDP") != std::string::npos);
        auto asks = none;
        asks.lookups["x.test"].askedA = true;
        CHECK(why(asks).find("only asked the name server") != std::string::npos);
        asks.events[{Act::Send, U, at(kGate6, 53), p}] = 1;
        CHECK(why(asks).find("only asked the name server") != std::string::npos);
        asks.events[{Act::Send, U, at(kGate6, 54), p}] = 1;
        CHECK(why(asks).find("no connection beyond this machine") != std::string::npos);
        auto local = none;
        local.events[{Act::Connect, T, at("127.0.0.1", 80), p}] = 1;
        CHECK(why(local).find("only talked to this machine itself") != std::string::npos);
        local.events[{Act::Send, U, at("ff02::fb", 5353), p}] = 1;
        CHECK(why(local).find("multicast or broadcast") != std::string::npos);
        local.events[{Act::Listen, T, at("0.0.0.0", 80), p}] = 1;
        local.tcpBound.clear();
        CHECK(why(local).find("no server port") != std::string::npos);
        none.started = false;
        CHECK(why(none).find("could not be started") != std::string::npos);
    }
    {
        // what --ignore hides may be the reason for a failure
        auto fine = run({{Act::Connect, T, v4, p}}, true, false), fails = fine;
        fails.exitCode = 1;
        auto c = ctx;
        c.ignore = {":443"};
        CHECK(judge(&fine, fails, c).unchecked[0].find("except perhaps what --ignore hides") != std::string::npos);
        c.ignore = {":444"};
        fine.events.clear(), fails.events.clear();
        CHECK(judge(&fine, fails, c).unchecked[0].find("--ignore") == std::string::npos);
        // a database that runs on the machine
        const Event db{Act::Connect, T, at("127.0.0.1", 5432), p};
        auto alone = run({db}, false, false);
        auto hint = [&](const Context& c) {
            auto n = judge(&alone, alone, c).notes;
            return std::ranges::count_if(n, [](auto& s) { return s.find("--host-port 5432") != std::string::npos; });
        };
        CHECK(hint(ctx) == 0);
        alone.exitCode = 1;
        CHECK(hint(ctx) == 1);
        alone.stopped = true;
        CHECK(hint(ctx) == 0);
        alone.stopped = false;
        c.hostPorts = {5432};
        CHECK(hint(c) == 0);
        alone.events[{Act::Listen, T, at("127.0.0.1", 5432), p}] = 1;
        CHECK(hint(ctx) == 0);
    }
    {
        // --no-loopback4: UDP, programs with a port on both, and what is ignored
        Context c;
        c.loopback4 = false;
        const Addr four = at("127.0.0.1", 5353), six = at("::1", 5353);
        CHECK(judge(nullptr, run({{Act::Send, U, four, p}}), c).findings.size() == 1);
        CHECK(judge(nullptr, run({{Act::Send, U, four, p}, {Act::Send, U, six, p}}), c).code() == 0);
        CHECK(judge(nullptr, run({{Act::Send, U, four, p}, {Act::Send, U, six, "other"}}), c).findings.size() == 1);
        CHECK(judge(nullptr, run({{Act::Send, U, four, p}, {Act::Send, U, at("::1", 5354), p}}), c).findings.size() == 1);
        CHECK(judge(nullptr, run({{Act::Send, U, four, p}, {Act::Connect, T, six, p}}), c).findings.size() == 1);
        CHECK(judge(nullptr, run({{Act::Connect, U, four, p}}), c).findings.empty());
        CHECK(judge(nullptr, run({{Act::UdpBind, U, four, p}}), c).findings.size() == 1);
        CHECK(judge(nullptr, run({{Act::UdpBind, U, four, p}, {Act::UdpBind, U, six, p}}), c).code() == 0);
        CHECK(judge(nullptr, run({{Act::UdpBind, U, four, p}, {Act::Listen, T, six, p}}), c).findings.size() == 1);
        // nobody answered in the normal run
        auto asks = run({{Act::Connect, T, four, p}});
        CHECK(judge(&asks, asks, c).findings.empty());
        auto answers = asks;
        answers.open[{T, 5353}] = {0, 0, 1};
        CHECK(judge(&answers, asks, c).findings.size() == 1);
        // a port on 127.0.0.1 that the program did not try again
        auto serves = run({{Act::Listen, T, at("127.0.0.1", 80), p}, {Act::Listen, T, at("::1", 81), p}}), less = run({{Act::Listen, T, at("::1", 81), p}});
        CHECK(judge(&serves, less, c).findings.size() == 1);
        serves.events[{Act::Listen, T, at("::1", 80), p}] = 1;
        CHECK(judge(&serves, less, c).findings.empty());
        // The command fails, and what it used is to be ignored.
        auto fails = run({});
        fails.exitCode = 1;
        auto kept = run({{Act::Connect, T, four, p}});
        CHECK(judge(&kept, fails, c, nullptr, &kept).findings.size() == 1);
        CHECK(judge(&kept, fails, c, nullptr, &kept).findings[0].target == "127.0.0.1:5353");
        auto silent = run({});
        v = judge(&silent, fails, c, nullptr, &silent);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1" && v.findings[0].who == "the command");
        c.ignore.insert(":5353");
        CHECK(judge(&kept, fails, c, nullptr, &kept).code() == 2);
        c.ignore = {"127.0.0.1"};
        CHECK(judge(&silent, fails, c, nullptr, &silent).code() == 2);
    }

    {
        // things that do not count, before and after one that does
        const Addr far4 = at("8.8.8.8", 80);
        Context c;
        c.ignore = {"8.8.4.4", ":53"};
        auto mixed = run({{Act::Connect, Proto::Other, at("1.1.1.1", 0), p}, {Act::Connect, T, at("1.0.0.1", 53), p}, {Act::Connect, T, at("8.8.4.4", 80), p}, {Act::Connect, T, far4, p},
                          {Act::Connect, U, at("8.8.8.8", 81), p}, {Act::Listen, T, at("127.0.0.1", 1), p}, {Act::Listen, T, at("0.0.0.0", 82), p}, {Act::Send, Proto::Other, at("9.9.9.9", 0), p}});
        v = judge(&mixed, mixed, c);
        CHECK(v.findings.size() == 2 && v.findings[0].target == "8.8.8.8:80" && v.findings[1].target == "port 82");
        v = judge(&mixed, run({}), c);
        CHECK(v.findings.size() == 2 && v.findings[0].evidence.find("Seen in the normal run") != std::string::npos);
        // one address is reached again, the other is not
        auto pair = run({{Act::Connect, T, far4, p}, {Act::Connect, T, at("9.9.9.9", 80), p}});
        auto one = run({{Act::Connect, T, far4, p}});
        v = judge(&pair, one, Context{});
        CHECK(v.findings.size() == 2 && v.findings[0].evidence.find("Seen in") == std::string::npos && v.findings[1].evidence.find("Seen in") != std::string::npos);
        // name servers
        const Event ask4{Act::Send, U, at(kGate4, 53), p}, ask6{Act::Send, U, at(kGate6, 53), p};
        CHECK(judge(nullptr, run({ask4}), Context{}).findings.size() == 1 && judge(nullptr, run({ask4, ask6}), Context{}).findings.empty());
        CHECK(judge(nullptr, run({ask4}), c).findings.empty());
        // A packet went to another address of the same name.
        auto named = run({{Act::Connect, U, v4, p}});
        named.lookups["x.test"].a.insert(at("198.51.100.8", 0));
        named.udpArrived = {at("198.51.100.8", 443)};
        CHECK(judge(&named, named, Context{}).findings.size() == 1);
        named.udpArrived = {at("198.51.100.8", 444)};
        CHECK(judge(&named, named, Context{}).findings.empty());
        named.udpArrived = {at("8.8.8.8", 443)};
        CHECK(judge(&named, named, Context{}).findings.empty());
        // searches
        for (auto& [ip, word] : {std::pair{"255.255.255.255", "broadcast"}, std::pair{"239.1.1.1", "multicast"}}) {
            auto search = run({{Act::Send, U, at(ip, 80), p}});
            v = judge(&search, search, Context{});
            CHECK(v.notes.size() == 1 && v.notes[0].find(word) != std::string::npos);
            Context quiet;
            quiet.ignore = {":80"};
            CHECK(judge(&search, search, quiet).notes.empty());
        }
    }
    {
        // Two names have the same address, and nobody can tell which one was meant.
        auto shared = run({{Act::Connect, T, v4, p}});
        shared.lookups["a.test"] = shared.lookups["x.test"];
        v = judge(nullptr, shared, Context{});
        CHECK(v.findings.size() == 1 && v.findings[0].target == "a.test:443" && v.findings[0].evidence.ends_with(" The address also belongs to x.test."));
    }
    {
        // --no-loopback4: which of the programs is named after a failure
        Context c;
        c.loopback4 = false;
        const Addr a = at("127.0.0.1", 7000), b = at("127.0.0.1", 7001);
        auto kept = run({{Act::Connect, T, a, p}, {Act::Connect, T, b, p}, {Act::Connect, U, at("127.0.0.1", 7002), p}, {Act::Bind, T, b, p}, {Act::Connect, T, at("8.8.8.8", 1), "z"}});
        auto fails = run({{Act::Connect, T, at("::1", 7000), p}});
        fails.exitCode = 1;
        auto ok = run({{Act::Connect, T, a, p}});
        ok.open[{T, 7001}] = {0, 0, 1};
        v = judge(&ok, fails, c, nullptr, &kept);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1" && v.findings[0].proto == T);
        // The IPv6 attempt was made by another program, over another protocol or to another port.
        for (Event e : {Event{Act::Connect, T, at("::1", 7000), "other"}, Event{Act::Connect, U, at("::1", 7000), p}, Event{Act::Connect, T, at("::1", 7009), p}, Event{Act::Listen, T, at("::1", 7000), p}}) {
            auto f = run({e});
            f.exitCode = 1;
            v = judge(&ok, f, c, nullptr, &ok);
            CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1:7000" && v.findings[0].who == p);
        }
        // with the port tried over IPv6 too, it is still the only explanation
        v = judge(&ok, fails, c, nullptr, &ok);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1:7000");
        // ::1 alone is an answer here, a UDP connect to it is not
        CHECK(judge(nullptr, run({{Act::Connect, T, at("::1", 80), p}}), c).code() == 0 && judge(nullptr, run({{Act::Send, U, at("::1", 80), p}}), c).code() == 0);
        CHECK(judge(nullptr, run({{Act::Listen, T, at("::1", 80), p}}), c).code() == 0 && judge(nullptr, run({{Act::Connect, U, at("::1", 80), p}}), c).code() == 2);
        CHECK(judge(nullptr, run({{Act::Connect, T, at("fe80::1", 80), p}}), c).code() == 2);
        // several ports, of which one is to be ignored and one has no number
        c.ignore = {":7000"};
        v = judge(nullptr, run({{Act::Connect, T, at("127.0.0.1", 0), p}, {Act::Connect, T, a, p}, {Act::Connect, T, b, p}}), c);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "127.0.0.1:7001");
        auto two = run({{Act::Listen, T, a, p}, {Act::Listen, T, b, p}, {Act::Listen, T, at("::1", 7005), p}});
        v = judge(&two, run({{Act::Listen, T, at("::1", 7005), p}}), c);
        CHECK(v.findings.size() == 1 && v.findings[0].target == "port 7001");
    }

    {
        // Programs are named with their script, and nothing else that was typed.
        char dir[] = "/tmp/unit.XXXXXX";
        const std::string script = std::string(mkdtemp(dir)) + "/client.sh";
        std::ofstream(script) << "read x\n";
        auto named = [](std::vector<const char*> argv) {
            argv.push_back(nullptr);
            int in[2], started[2];
            (void)!pipe(in), (void)!pipe2(started, O_CLOEXEC);
            pid_t child = fork();
            if (child == 0) {
                dup2(in[0], 0);
                execvp(argv[0], const_cast<char* const*>(argv.data()));
                _exit(1);
            }
            char b;
            close(started[1]);
            (void)!read(started[0], &b, 1);  // ends when the new program is in place
            auto name = who(child);
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            for (int fd : {in[0], in[1], started[0]}) close(fd);
            return name;
        };
        auto name = named({"sh", script.c_str(), "--password", "hunter2"});
        CHECK(name.ends_with("sh client.sh"));
        name = named({"sh", "-c", "read hunter2; true"});
        CHECK(name.ends_with("sh"));
        CHECK(named({"cat", "-", "hunter2"}).find("hunter2") == std::string::npos);
        unlink(script.c_str()), rmdir(dir);
    }

    // reports: names chosen by others stay data
    Verdict bad1;
    bad1.findings.push_back({Kind::Literal, "a|b<i>", T, "x\"\\\n\xff%", "why", 1});
    auto j = json(bad1, "1", &normal, nullptr);
    CHECK(j.find("\"program\": \"x\\\"\\\\\\u000a?%\"") != std::string::npos);
    CHECK(j.find("\"exit_code\": 1, \"stopped\": false}, \"without_ipv4\": null") != std::string::npos);
    auto md = markdown(bad1);
    CHECK(md.find("<code>a&#124;b&#60;i&#62;</code>") != std::string::npos);
    auto an = annotations(bad1);
    CHECK(an.find("%0A") != std::string::npos && an.find("%25") != std::string::npos && an.find('\n') == an.size() - 1);

    {
        // GitHub reads commands from every line that a program prints, also after
        // spaces, and those with ## from the middle of a line.
        Verdict v;
        v.findings.push_back({Kind::Literal, "##[error]x.test:1", T, "::error::pwned", "##[debug]why", 1});
        v.notes.push_back("##[group]n");
        v.unchecked.push_back("::notice::u\n::error::second");
        std::ostringstream o;
        print(o, v);
        std::istringstream lines(o.str() + json(v, "1", nullptr, nullptr));
        for (std::string line; std::getline(lines, line);) {
            CHECK(line.find("##[") == std::string::npos);
            auto start = line.find_first_not_of(" \t");
            CHECK(start == std::string::npos || line.compare(start, 2, "::") != 0);
        }
        CHECK(json(v, "1", nullptr, nullptr).find("##\\u005berror]x.test:1") != std::string::npos);
        for (int i = 0; i < 20000; ++i) v.findings.push_back({Kind::Literal, "a", T, "p" + std::to_string(i), "why", 1});
        CHECK(markdown(v).size() < 1000000);  // GitHub takes no larger summary
    }

    Verdict many;
    for (int i = 0; i < 40; ++i) many.findings.push_back({Kind::Literal, "10.0.0." + std::to_string(i) + ":1", T, "p", "why", 1});
    std::ostringstream shown;
    print(shown, many);
    CHECK(shown.str().find("10.0.0.4:1") != std::string::npos && shown.str().find("10.0.0.5:1") == std::string::npos);
    CHECK(shown.str().find("35 more") != std::string::npos && shown.str().find("40 IPv4 dependencies") != std::string::npos);
    CHECK(json(many, "1", nullptr, nullptr).find("10.0.0.39:1") != std::string::npos);

    {
        // An event that was already waiting must not reach a new descriptor that got the same number.
        int one[2], two[2], fresh[2];
        CHECK(pipe(one) == 0 && pipe(two) == 0 && pipe(fresh) == 0);
        CHECK(write(one[1], "x", 1) == 1 && write(two[1], "x", 1) == 1);
        Loop loop;
        int calls = 0, wrong = 0;
        auto first = [&](int other) {
            return [&, other](uint32_t) {
                if (calls++) return;
                loop.drop(other);
                dup2(fresh[0], other);  // closes the old one
                loop.watch(other, EPOLLIN, [&](uint32_t) { ++wrong; });
            };
        };
        loop.watch(one[0], EPOLLIN, first(two[0]));
        loop.watch(two[0], EPOLLIN, first(one[0]));
        loop.turn(0);
        CHECK(calls == 1 && wrong == 0);
        CHECK(write(fresh[1], "x", 1) == 1);
        loop.turn(0);
        CHECK(wrong == 1);
    }

    {
        // --broken-ipv6: who goes back to IPv4, and when.
        const Addr six = at("2001:db8:5::7"), four = at("198.51.100.7"), six2 = at("2001:db8:5::8");
        struct Try { double at; Addr to; const char* who = "app"; };
        auto lossy = [&](std::vector<Try> tries, std::map<Addr, double> waiting, double seconds, int exit = 0) {
            Run r;
            r.lookups["dual.test"].a = {four.host()}, r.lookups["dual.test"].aaaa = {six.host(), six2.host()};
            r.lookups["dual.test"].askedAaaa = r.lookups["none.test"].askedAaaa = true;
            r.lookups["none.test"].a = {at("198.51.100.8").host()};
            r.lookups["six.test"].aaaa = {at("2001:db8:5::9").host()};
            for (auto& t : tries) r.attempts.push_back({t.at, t.who, t.to});
            r.waiting6 = waiting;
            r.seconds = seconds, r.exitCode = exit;
            return r;
        };
        auto stopped = [](Run r) { return r.stopped = true, r.stoppedAt = r.seconds, r.exitCode = 143, r; };
        const Run fine = lossy({}, {}, 0.1);
        auto says = [](const Verdict& v, const char* text) {
            for (auto& f : v.findings) if (f.evidence.find(text) != std::string::npos) return true;
            for (auto* all : {&v.notes, &v.unchecked}) for (auto& s : *all) if (s.find(text) != std::string::npos) return true;
            return false;
        };
        auto v = judgeLoss(&fine, lossy({{0, six}, {0.25, four}}, {{six, 0.2}}, 0.5), {});
        CHECK(v.code() == 0 && says(v, "turned to IPv4 after 0.2 seconds"));
        v = judgeLoss(&fine, lossy({{0, six}, {130, four}}, {{six, 130}}, 131), {});
        CHECK(v.code() == 1 && v.findings[0].kind == Kind::SlowFallback && v.findings[0].target == "dual.test:443" && says(v, "instead of 0.1 seconds"));
        CHECK(json(v, "x", &fine, &fine).find("\"does-not-cope\"") != std::string::npos && json(v, "x", &fine, &fine).find("\"broken_ipv6\": {") != std::string::npos);
        CHECK(judgeLoss(&fine, lossy({{0, six}, {9.9, four}}, {}, 11), {}).code() == 0);
        CHECK(judgeLoss(&fine, lossy({{0, six}, {10, four}}, {}, 11), {}).code() == 1);
        // Several addresses, one after the other, and a second connection.
        v = judgeLoss(&fine, lossy({{0, six}, {5, six2}, {10, four}, {20, six}, {23, four}}, {}, 24), {});
        CHECK(v.code() == 1 && says(v, "10 seconds at most, 13 seconds in all"));
        // Right after the first one, a second one hangs.
        CHECK(judgeLoss(&fine, lossy({{0, six}, {0.3, four}, {0.4, six}}, {{six, 60}}, 60), {}).code() == 1);
        // The second connection hangs. The first one was fine.
        v = judgeLoss(&fine, lossy({{0, six}, {0.3, four}, {5, six}}, {{six, 9}}, 9, 1), {});
        CHECK(v.code() == 1 && v.findings[0].kind == Kind::NoFallback && says(v, "gave up after 4.0 seconds and did not try IPv4. The program also got an IPv4 address"));
        // Both at once, IPv4 first.
        CHECK(judgeLoss(&fine, lossy({{0, four}, {0.3, six}}, {{six, 5}}, 60), {}).code() == 0);
        // Given up quickly: a finding only if the command fails.
        CHECK(judgeLoss(&fine, lossy({{0, six}}, {{six, 0.4}}, 60), {}).code() == 2);
        CHECK(judgeLoss(&fine, lossy({{0, six}}, {{six, 1}}, 1, 1), {}).code() == 1);
        CHECK(judgeLoss(&fine, lossy({{0, six}}, {{six, 3}}, 60), {}).code() == 1);
        // Stopped from outside.
        CHECK(says(judgeLoss(&fine, stopped(lossy({{0, six}}, {{six, 3}}, 3)), {}), "more time") );
        v = judgeLoss(&fine, stopped(lossy({{0, six}}, {{six, 12}}, 12)), {});
        CHECK(v.code() == 1 && says(v, "still waiting after 12 seconds"));
        CHECK(judgeLoss(&fine, stopped(lossy({{0, six}}, {{six, 3}}, 12)), {}).code() == 1);
        // Another program that is fast does not cover up for this one.
        CHECK(judgeLoss(&fine, lossy({{0, six}, {0.1, six, "b"}, {0.3, four, "b"}}, {{six, 60}}, 60), {}).findings.size() == 1);
        // A name without an IPv4 address leaves no choice.
        Context ctx;
        const Run only6 = lossy({{0, at("2001:db8:5::9")}}, {{at("2001:db8:5::9"), 60}}, 60, 1);
        CHECK(namesWithoutIpv4(only6) == std::set<std::string>{"six.test"});
        CHECK(says(judgeLoss(&fine, only6, ctx), "got no IPv4 address for the name"));
        ctx.known["six.test"].hasA = false;
        CHECK(judgeLoss(&fine, only6, ctx).code() == 2);
        ctx.known["six.test"].hasA = true;
        CHECK(says(judgeLoss(&fine, only6, ctx), "has an IPv4 address, and the program did not get it"));
        // Fixed addresses, of one kind and of both.
        const Addr fixed = at("2001:db8:7::1");
        v = judgeLoss(&fine, lossy({{0, fixed}}, {{fixed, 60}}, 60), {});
        CHECK(v.code() == 1 && v.findings[0].target == "[2001:db8:7::1]:443");
        CHECK(judgeLoss(&fine, lossy({{0, fixed}, {1, at("8.8.8.8")}}, {}, 60), {}).code() == 0);
        // Nothing to look at.
        CHECK(judgeLoss(&fine, lossy({{0, four}}, {}, 1), {}).code() == 0);
        CHECK(judgeLoss(&fine, lossy({{0, at("198.51.100.8")}}, {}, 1), {}).code() == 2);
        CHECK(judgeLoss(&fine, lossy({{0, at("8.8.8.8")}}, {}, 1), {}).code() == 0);
        CHECK(judgeLoss(&fine, lossy({{0, at("::1")}}, {}, 1), {}).code() == 2);
        CHECK(judgeLoss(nullptr, lossy({}, {}, 1, 3), {}).code() == 2);
        ctx.ignore = {"dual.test"};
        CHECK(judgeLoss(&fine, lossy({{0, six}}, {{six, 60}}, 60), ctx).code() == 2);
    }

    {
        // --same-answers
        auto data = [](const std::string& s) { return Answer{Outcome::Data, s, 0}; };
        auto http = [&](const std::string& body, const std::string& head = "", const std::string& status = "200 OK") { return data("HTTP/1.1 " + status + "\r\n" + head + "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body); };
        auto same = [](const Round& r) { return compareAnswers(r).same; };
        const std::string six = kAsker6, four = kAsker4;
        CHECK(same({http("a"), http("a"), http("a"), http("a")}) == Same::Yes);
        CHECK(same({http("a"), http("b"), http("b"), http("a")}) == Same::No);
        CHECK(same({http("a"), http("b"), http("a"), http("b")}) == Same::Yes);  // two workers in turn
        CHECK(same({http("n 1"), http("n 2"), http("n 3"), http("n 4")}) == Same::Yes);
        CHECK(same({http("n 1 x"), http("n 2 y"), http("n 3 y"), http("n 4 x")}) == Same::No);
        CHECK(same({http("a"), http("a", "", "429 No"), http("a", "", "429 No"), http("a", "", "429 No")}) == Same::Unclear);
        CHECK(same({http("a"), http("a", "", "403 No"), http("a", "", "403 No"), http("a")}) == Same::No);
        // the address of the one who asks, in all spellings
        for (std::string s : {six, "[" + six + "]", std::string("2001:0DB8:0051:0100:0000:0000:0000:0066"), std::string("2001:db8:51:100:0:0:0:66"), std::string("2001%3Adb8%3A51%3A100%3A%3A66")})
            for (std::string f : {four, "::ffff:" + four, std::string("::ffff:c633:6442"), std::string("[0000:0000:0000:0000:0000:ffff:c633:6442]")}) {
                auto c = compareAnswers({http("<" + f + ":1>"), http("<" + s + ":2>"), http("<" + s + ":3>"), http("<" + f + ":4>")});
                CHECK(c.same == Same::Yes && c.address);
            }
        CHECK(same({http("2001:db8:51:100::661"), http("x"), http("x"), http("2001:db8:51:100::661")}) == Same::No && !compareAnswers({http(four + "1"), http(four + "1"), http(four + "1"), http(four + "1")}).address);
        CHECK(same({http(four), http("2001"), http("2001"), http(four)}) == Same::No);
        // headers
        CHECK(same({http("a", "ETag: 1\r\n"), http("a", "ETag: 2\r\n"), http("a", "ETag: 2\r\n"), http("a", "ETag: 1\r\n")}) == Same::Yes);
        auto c = compareAnswers({http("a", "K: hunter2\r\n"), http("a", "k:hunter3\r\n"), http("a", "k: hunter3\r\n"), http("a", "K: hunter2\r\n")});
        CHECK(c.same == Same::No && c.why.find("hunter") == std::string::npos);
        CHECK(same({http("a", "X: 1\r\n"), http("a"), http("a"), http("a", "X: 1\r\n")}) == Same::No && same({http("a", "X: 1\r\n"), http("a"), http("a"), http("a")}) == Same::Yes);
        // pieces of different sizes, and one that lies about its size
        const std::string chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        CHECK(same({http("abcd"), data(chunked + "4\r\nabcd\r\n0\r\n\r\n"), data(chunked + "1\r\na\r\n3\r\nbcd\r\n0\r\n\r\n"), http("abcd")}) == Same::Yes);
        CHECK(same({data(chunked + "fffffff\r\nab"), data(chunked + "zz"), data(chunked + "4"), data(chunked + "\r\n")}) != Same::No);
        // an address in two pieces
        CHECK(same({http(four + "\n"), data(chunked + "4\r\n2001\r\n11\r\n:db8:51:100::66\n\r\n0\r\n\r\n"), http(six + "\n"), http(four + "\n")}) == Same::Yes);
        // an address that was shortened on purpose, or written as a number
        for (auto [a, b] : std::vector<std::pair<std::string, std::string>>{
                 {"198.51.100.0", "2001:db8:51:100::"}, {"198.51.100.0/24", "2001:DB8:51:100::/64"}, {"198.51.100.0\\/24", "2001:db8:51::\\/48"}, {"198.51.0.0/16", "2001:db8::/32"},
                 {"198.51.100.xxx", "2001:db8:51:xxxx:xxxx:xxxx:xxxx:xxxx"}, {"198.51.100.***", "2001:db8:51:100:*"}, {"198.51.*.*", "2001:db8:*"}, {"198.51.100", "2001:db8:51:100"}, {"198.51.100.x", "2001:0db8:0051:0100:0000:0000:0000:0000"},
                 {"::ffff:198.51.100.0", "2001%3adb8%3A51%3A100%3a%3a"}, {"198.51.100.0", "2001:db8:51:100::1:2"}, {"198.51.100.66/32", "2001:db8:51:100::66/128"}, {"3325256770", "42540766411380520570659252784450240614"}, {"-969710526", "0x20010db8005101000000000000000066"},
                 {"1113863110", "20010db8005101000000000000000066"}, {"0xC6336442", "2001:db8:51:100::66"}, {"ip-198-51-100-66", "ip-2001-db8-51-100--66"}, {"66.100.51.198.in-addr.arpa", "6.6.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.1.5.0.0.8.b.d.0.1.0.0.2.ip6.arpa"}})
            for (std::string around : {"you: %, hi", "%: ok", "[%]", "<b>%</b>", "%"}) {
                auto in = [&](const std::string& x) { return http(std::string(around).replace(around.find('%'), 1, x)); };
                const bool fine = same({in(a), in(b), in(b), in(a)}) == Same::Yes;
                if (!fine) std::printf("%s and %s in %s\n", a.c_str(), b.c_str(), around.c_str());
                CHECK(fine);
            }
        // but a cut one that is no address any more, and other numbers, count
        for (auto [a, b] : std::vector<std::pair<std::string, std::string>>{{"198.51.100.0", "2001"}, {"198.51.100.0", "2001:db80::"}, {"198", "2001"}, {"198.51.100.300", "2001:db8::"}, {"198.51.7.0", "2001:db8::"}, {"198.51.100.0/24 a", "2001:db8::/32 b"}, {"198.51.100.0/24a", "2001:db8::/24b"}, {"-969710526", "0"}, {"198.51", "2001:db8:"}, {"198.51.100.0.7", "2001:db8::"}})
            CHECK(same({http(a), http(b), http(b), http(a)}) == Same::No);
        // others first
        const std::string hint = "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n";
        CHECK(compareAnswers({data(hint + http("a").text), http("a"), http("a"), data(hint + http("a").text)}).same == Same::Yes);
        CHECK(!complete(hint) && complete(hint + "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na") && !complete(hint + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na"));
        // one that does not end in time
        auto slow = [&](const std::string& x) { Answer s = http(x); s.cut = true; return s; };
        CHECK(compareAnswers({http("ab"), slow("a"), slow("a"), http("ab")}).why == "The answer over IPv6 did not end within 10 seconds, and the one over IPv4 did." && same({http("ab"), slow("a"), http("ab"), http("ab")}) == Same::Unclear);
        // answers that were cut, by their size and by the time
        auto page = [&](const std::string& ip) {
            std::string s = "HTTP/1.1 200 OK\r\n\r\n{";
            while (s.size() < kMostText) s += "\"" + ip + "\",";
            return Answer{Outcome::Data, s.substr(0, kMostText), 0, true};
        };
        CHECK(same({page(four), page(six), page(six), page(four)}) == Same::Yes);
        CHECK(same({page(four), page(four + "0"), page(four + "0"), page(four)}) == Same::No);
        auto shortened = [](Answer a) { return a.cut = true, a; };
        CHECK(same({shortened(data("a\nb\nc\n")), shortened(data("a\nb\n")), shortened(data("a\nb\n")), shortened(data("a\nb\nc\n"))}) == Same::Yes);
        CHECK(same({data("a\nb\nc\n"), shortened(data("a\nb\n")), shortened(data("a\nb\n")), data("a\nb\nc\n")}) == Same::No);
        // content of another length each time
        c = compareAnswers({http("a b\nhi\n"), http("a\nho\n"), http("a b c\nho\n"), http("a b c d\nhi\n")});
        CHECK(c.same == Same::No && c.why.find("\"hi\" over IPv4 and \"ho\"") != std::string::npos);
        c = compareAnswers({http("a b\nhi\n"), http("a\nhi\n"), http("a b c\nhi\n"), http("a b c d\nhi\n")});
        CHECK(c.same == Same::Yes && c.changing);
        // the end of a limit that counts for each address, and other numbers
        CHECK(same({http("reset 1798743394"), http("reset 1798743395"), http("reset 1798743395"), http("reset 1798743394")}) == Same::Yes);
        CHECK(same({http("n 1798743394"), http("n 1798753395"), http("n 1798753395"), http("n 1798743394")}) == Same::No && same({http("n 12"), http("n 13"), http("n 13"), http("n 12")}) == Same::No);
        CHECK(same({http("a", "RateLimit-Reset: 9\r\n"), http("a", "RateLimit-Reset: 8\r\n"), http("a", "RateLimit-Reset: 8\r\n"), http("a", "RateLimit-Reset: 9\r\n")}) == Same::Yes);
        // answers that say little
        CHECK(compareAnswers({http("a", "", "404 Not Found"), http("a", "", "404 Not Found"), http("a", "", "404 Not Found"), http("a", "", "404 Not Found")}).error == "HTTP/1.1 404 Not Found");
        CHECK(compareAnswers({http("a"), http("a"), http("a"), http("a")}).error.empty() && compareAnswers({data("HTTP/1.1 "), data("HTTP/1.1 "), data("HTTP/1.1 "), data("HTTP/1.1 ")}).error.empty());
        const Answer alert = data("\x15\x03\x01");
        CHECK(same({alert, alert, alert, alert}) == Same::Unclear && compareAnswers({alert, alert, alert, alert}).why.find("TLS") != std::string::npos);
        // no answer
        const Answer refused{Outcome::Refused, "", 0}, closed{Outcome::Closed, "", 0}, silent{Outcome::Silent, "", 0};
        CHECK(same({refused, refused, refused, refused}) == Same::Unclear && same({closed, closed, closed, closed}) == Same::Unclear);
        CHECK(settled({{silent, silent, silent, silent}}) && !settled({{closed, closed, closed, closed}}) && !settled({{http("a"), silent, silent, http("a")}}));
        CHECK(same({http("a"), silent, silent, http("a")}) == Same::No && same({http("a"), silent, http("a"), http("a")}) == Same::Unclear);
        CHECK(complete("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab") && !complete("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na") && !complete("HTTP/1.1 200 OK\r\n\r\nab"));
        CHECK(complete("HTTP/1.1 204 No\r\n\r\n") && complete(chunked + "1\r\na\r\n0\r\n\r\n") && !complete(chunked + "1\r\na\r\n") && !complete("220 hi\r\n"));
        CHECK(request({"a.test", 80, "/x", true}).starts_with("GET /x HTTP/1.1\r\nHost: a.test\r\n") && request({"a.test", 81, "/", true}).find("Host: a.test:81\r\n") != std::string::npos);
        // the verdict
        const Round good{http("a"), http("a"), http("a"), http("a")}, other{http("a"), http("b"), http("b"), http("a")};
        auto asked = [&](std::vector<Round> rounds, bool given = false, uint16_t port = 80) {
            Asked a{{"localhost", port, "/", given}, std::move(rounds)};
            a.begun = a.settled = true;
            return a;
        };
        auto verdict = [&](std::vector<Asked> all, Context ctx = {}) {
            Run r = run({{Act::Listen, T, at("::", 80), p}});
            r.asked = std::move(all);
            return judgeSame(r, ctx);
        };
        CHECK(verdict({asked({good})}).code() == 0);
        auto w = verdict({asked({other, other, other})});
        CHECK(w.code() == 1 && w.findings[0].who == p && w.findings[0].target == "port 80" && json(w, "x", &normal, nullptr).find("\"different-answers\"") != std::string::npos);
        CHECK(verdict({asked({good, other, other})}).code() == 2);
        const Round odd{http("a"), closed, http("b"), http("a")};
        CHECK(verdict({asked({other, odd, other, odd, other})}).code() == 1 && verdict({asked({other, odd, other, odd, odd, odd})}).code() == 2);
        CHECK(!settled({}) && !settled({other, other}) && settled({other, odd, other, other}) && settled({other, good}) && settled({odd, odd, odd, odd, odd, odd}) && !settled({odd, odd, odd, odd, odd}));
        const Round nobody{silent, silent, silent, silent};
        CHECK(verdict({asked({nobody, nobody, nobody})}).code() == 2);
        CHECK(verdict({asked({nobody, nobody, nobody}), asked({good}, false, 81)}).code() == 0);
        CHECK(verdict({asked({nobody, nobody, nobody}, true), asked({good}, true, 81)}).code() == 2);
        CHECK(verdict({}).code() == 2);
        Context hides;
        hides.ignore = {":80"};
        CHECK(verdict({asked({other, other, other})}, hides).code() == 2);
        Asked cut{{"localhost", 80, "/", false}, {}};
        CHECK(verdict({cut}).unchecked[0] == "The command ended before port 80 was asked.");
        {
            Run r;
            r.asked = {cut, cut};
            CHECK(judgeSame(r, {}).unchecked == std::vector<std::string>{"The command did not open port 80, so nobody could ask there."});
            r.inside[80] = 3;
            CHECK(judgeSame(r, {}).unchecked[0].starts_with("Port 80 is open on 127.0.0.1 or ::1 alone."));
        }
        cut.begun = cut.six = true;
        CHECK(verdict({cut}).unchecked[0] == "The command ended while port 80 was asked over IPv6.");
    }

    // Nothing in a text from elsewhere controls the terminal.
    CHECK(oneLine("a\x1b[2J\xc2\x9b" "31m\x9b \xc3\xa9 \xe2\x82\xac \xff\xc2") == "a?[2J?31m? \xc3\xa9 \xe2\x82\xac ??");

    std::printf("%d failed\n", bad);
    return bad != 0;
}
