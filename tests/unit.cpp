// SPDX-License-Identifier: GPL-3.0-or-later
#include <algorithm>
#include <cstdio>
#include <sstream>

#include "dns.hpp"
#include "judge.hpp"
#include "report.hpp"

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

    Verdict many;
    for (int i = 0; i < 40; ++i) many.findings.push_back({Kind::Literal, "10.0.0." + std::to_string(i) + ":1", T, "p", "why", 1});
    std::ostringstream shown;
    print(shown, many);
    CHECK(shown.str().find("10.0.0.4:1") != std::string::npos && shown.str().find("10.0.0.5:1") == std::string::npos);
    CHECK(shown.str().find("35 more") != std::string::npos && shown.str().find("40 IPv4 dependencies") != std::string::npos);
    CHECK(json(many, "1", nullptr, nullptr).find("10.0.0.39:1") != std::string::npos);

    std::printf("%d failed\n", bad);
    return bad != 0;
}
