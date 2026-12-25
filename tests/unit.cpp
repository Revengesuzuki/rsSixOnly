// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdio>

#include "dns.hpp"
#include "judge.hpp"

using namespace six;

static int bad = 0;
#define CHECK(x) ((x) ? void() : (void)(std::printf("%s:%d: %s\n", __FILE__, __LINE__, #x), ++bad))

static Addr at(const char* ip, uint16_t port = 443) { return *Addr::parse(ip, port); }

static Run run(std::vector<Event> events, bool a = true, bool aaaa = true) {
    Run r;
    r.exitCode = 0;
    for (auto& e : events) r.events[e]++;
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
    CHECK(at("fe80::1").scope() == Scope::LinkLocal);

    // DNS
    auto q = dns::question(7, "Www.Example.test", dns::kAaaa);
    auto m = dns::parse(q);
    CHECK(m && m->name == "www.example.test" && m->type == dns::kAaaa && !m->response);
    CHECK(dns::question(1, std::string(64, 'a'), dns::kA).empty());
    for (size_t i = 0; i < q.size(); ++i) dns::parse({q.data(), i});  // must not read past the end
    auto loop = q;
    loop[12] = 0xc0;
    loop[13] = 12;
    CHECK(!dns::parse(loop));
    auto l = dns::parse(dns::localhost(dns::question(9, "app.localhost", dns::kAaaa)));
    CHECK(l && l->id == 9 && l->response && l->addresses.size() == 1 && l->addresses[0].ipText() == "::1");
    CHECK(dns::localhost(q).empty());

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
    ctx.known["x.test"] = {true, false};
    v = judge(nullptr, run({{Act::Send, U, v4, p}}, true, false), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::NoIpv6Address);
    // seen only while IPv4 worked
    auto normal = run({{Act::Connect, T, v4, p}});
    v = judge(&normal, run({}, false, true), ctx);
    CHECK(v.code() == 1 && v.findings[0].evidence.find("normal run") != std::string::npos);
    // reached over IPv6 the second time
    v = judge(&normal, run({{Act::Connect, T, v6, p}}), ctx);
    CHECK(v.code() == 0);

    // listeners
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}}), ctx);
    CHECK(v.code() == 1 && v.findings[0].kind == Kind::Listener);
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 80), p}}), ctx);
    CHECK(v.code() == 0);
    v = judge(nullptr, run({{Act::Listen, T, at("0.0.0.0", 80), p}, {Act::Listen, T, at("::", 81), p}}), ctx);
    CHECK(v.code() == 1);
    v = judge(nullptr, run({{Act::Listen, T, at("127.0.0.1", 80), p}, {Act::Connect, T, at("127.0.0.1", 80), p}}), ctx);
    CHECK(v.code() == 2);

    // anything unobserved keeps the answer from being "fine"
    auto r = run({{Act::Connect, T, v6, p}});
    r.blind.insert("x");
    CHECK(judge(nullptr, r, ctx).code() == 2);

    // a failed command without a normal run to compare with
    r = run({{Act::Connect, T, v6, p}});
    r.exitCode = 1;
    CHECK(judge(nullptr, r, ctx).code() == 2);
    normal = r;
    CHECK(judge(&normal, r, ctx).code() == 0);

    std::printf("%d failed\n", bad);
    return bad != 0;
}
