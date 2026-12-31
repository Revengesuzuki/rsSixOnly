// SPDX-License-Identifier: GPL-3.0-or-later
#include "report.hpp"

#include <algorithm>
#include <cstdio>

#include "util.hpp"

namespace six {
namespace {

const char* protoName(Proto p) { return p == Proto::Udp ? "udp" : p == Proto::Tcp ? "tcp" : "other"; }

std::string how(const Finding& f) { return f.proto == Proto::Other ? "" : std::string(" (") + protoName(f.proto) + ")"; }

const char* id(Kind k) {
    switch (k) {
        case Kind::Literal: return "address-used-directly";
        case Kind::NoAaaaQuery: return "ipv6-never-looked-up";
        case Kind::AaaaIgnored: return "ipv6-not-tried";
        case Kind::Listener: return "listens-on-ipv4-only";
        case Kind::NoIpv6Address: return "destination-without-ipv6";
        case Kind::Refused: return "destination-refuses-ipv6";
        case Kind::NameServer: return "name-server-over-ipv4-only";
        case Kind::Loopback: return "loopback-needs-ipv4-address";
        case Kind::NoLoopback: return "loopback-ipv4-needed";
        case Kind::OwnAddress: return "own-ipv4-address-needed";
        case Kind::NoFallback: return "no-ipv4-fallback";
        case Kind::SlowFallback: return "slow-ipv4-fallback";
        case Kind::OtherAnswer: return "different-answer-over-ipv6";
    }
    return "";
}

bool utf8(const std::string& s) {
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t n = c < 0x80 ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
        if (n == 0 || i + n > s.size()) return false;
        for (size_t k = 1; k < n; ++k)
            if ((static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80) return false;
        i += n;
    }
    return true;
}

std::string quoted(const std::string& s) {
    bool plain = !utf8(s);  // file names can hold any byte
    std::string out = "\"";
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        if (c == '"' || c == '\\') out += '\\', out += ch;
        else if (c < 0x20) {
            char b[8];
            std::snprintf(b, sizeof b, "\\u%04x", c);
            out += b;
        } else if (c == '[' && out.ends_with("##")) out += "\\u005b";  // see oneLine
        else out += plain && c >= 0x80 ? '?' : ch;
    }
    return out + "\"";
}

std::string list(const std::vector<std::string>& v) {
    std::string out = "[";
    for (auto& s : v) out += (out.size() > 1 ? ", " : "") + quoted(s);
    return out + "]";
}

std::string runJson(const Run* r) {
    if (!r) return "null";
    return "{\"exit_code\": " + std::to_string(r->exitCode) + ", \"stopped\": " + (r->stopped ? "true" : "false") + "}";
}

// Program and host names must not turn into markup or links.
std::string cell(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (std::string_view("|<>&*_`[]\\~.@#:").find(c) != std::string_view::npos) out += "&#" + std::to_string(int(c)) + ";";
        else out += static_cast<unsigned char>(c) < 0x20 ? ' ' : c;
    }
    return out;
}

std::string commandText(const std::string& s) {
    std::string out;
    for (char c : s) out += c == '%' ? "%25" : c == '\r' ? "%0D" : c == '\n' ? "%0A" : std::string(1, c);
    return out;
}

// A program with a built-in list of servers would fill the screen. People see
// the first few findings of one kind and program, the JSON report has them all.
struct Shown {
    std::vector<Finding> findings;
    std::vector<std::string> rest;
};

Shown shorten(const Verdict& v) {
    constexpr int kMost = 5;
    Shown s;
    std::map<std::pair<Kind, std::string>, int> seen;
    for (auto& f : v.findings)
        if (++seen[{f.kind, f.who}] <= kMost) s.findings.push_back(f);
    for (auto& [k, n] : seen)
        if (n > kMost) s.rest.push_back(std::to_string(n - kMost) + " more of the kind \"" + title(k.first) + "\" from " + k.second);
    return s;
}

// What a finding means on a network with NAT64.
std::string there(const Finding& f) {
    return std::string("With NAT64: ") + (!f.nat64 ? "unknown, this did not come up in that run." : *f.nat64 ? "a dependency there too." : "no dependency there.") +
           (f.nat64Why.empty() ? "" : " " + f.nat64Why);
}

std::string headline(const Verdict& v) {
    if (v.same && v.code() == 0) return "the same answers over IPv4 and IPv6";
    if (v.loss && v.code() == 0) return "no long wait for lost IPv6 packets in what this run did";
    if (v.code() == 0) return "no IPv4 dependency in what this run did";
    if (v.code() == 2) return "could not check";
    if (v.same) return std::to_string(v.findings.size()) + (v.findings.size() == 1 ? " answer differs" : " answers differ") + " between IPv4 and IPv6";
    if (v.loss) return std::to_string(v.findings.size()) + (v.findings.size() == 1 ? " connection does" : " connections do") + " not cope with lost IPv6 packets";
    std::string out = std::to_string(v.findings.size()) + (v.findings.size() == 1 ? " IPv4 dependency" : " IPv4 dependencies");
    if (v.compared) out += ", " + std::to_string(std::ranges::count_if(v.findings, [](auto& f) { return f.nat64.value_or(false); })) + " with NAT64";
    return out;
}

}  // namespace

void print(std::ostream& o, const Verdict& v) {
    o << "\n";
    auto s = shorten(v);
    for (auto& f : s.findings) {
        o << oneLine(title(f.kind) + (": " + f.target) + how(f)) << "\n";
        o << oneLine("    " + f.who + (f.count > 1 ? ", " + std::to_string(f.count) + " times" : "")) << "\n";
        o << oneLine("    " + f.evidence) << "\n";
        if (v.compared) o << oneLine("    " + there(f)) << "\n";
    }
    for (auto& r : s.rest) o << oneLine("... and " + r) << "\n";
    for (auto& n : v.notes) o << oneLine("note: " + n) << "\n";
    o << "rssixonly: " << headline(v) << "\n";
    for (auto& u : v.unchecked) o << oneLine((v.code() == 1 ? "  also: " : "  ") + u) << "\n";
}

std::string json(const Verdict& v, const std::string& version, const Run* normal, const Run* sixOnly, const Run* nat64) {
    const char* results[] = {"no-dependency", "dependency", "could-not-check"};
    if (v.same) results[0] = "same-answers", results[1] = "different-answers";
    if (v.loss) results[0] = "copes", results[1] = "does-not-cope";
    std::string out = std::string(kReportStart) + quoted(version) + ",\n  \"exit_code\": " + std::to_string(v.code()) +
                      ",\n  \"result\": " + quoted(results[v.code()]) + ",\n  \"findings\": [";
    for (size_t i = 0; i < v.findings.size(); ++i) {
        auto& f = v.findings[i];
        out += (i ? ",\n    {" : "\n    {") + std::string("\"kind\": ") + quoted(id(f.kind)) + ", \"target\": " + quoted(f.target) +
               ", \"protocol\": " + quoted(protoName(f.proto)) + ", \"program\": " + quoted(f.who) + ", \"count\": " + std::to_string(f.count) +
               ",\n     \"evidence\": " + quoted(f.evidence);
        if (v.compared) out += std::string(",\n     \"nat64\": ") + (!f.nat64 ? "null" : *f.nat64 ? "true" : "false") + ", \"nat64_evidence\": " + quoted(f.nat64Why);
        out += "}";
    }
    out += v.findings.empty() ? "]" : "\n  ]";
    return out + ",\n  \"unchecked\": " + list(v.unchecked) + ",\n  \"notes\": " + list(v.notes) + ",\n  \"runs\": {\"normal\": " +
           runJson(normal) + (v.same ? "" : (v.loss ? ", \"broken_ipv6\": " : ", \"without_ipv4\": ") + runJson(sixOnly)) + (v.compared ? ", \"nat64\": " + runJson(nat64) : "") + "}\n}\n";
}

std::string markdown(const Verdict& v) {
    std::string out = "### rsSixOnly: " + headline(v) + "\n\n";
    if (auto s = shorten(v); !v.findings.empty()) {
        out += "| Finding | Where | Program | Evidence |\n|---|---|---|---|\n";
        for (auto& f : s.findings)
            out += std::string("| ") + title(f.kind) + " | <code>" + cell(f.target) + "</code>" + how(f) + " | <code>" +
                   cell(f.who) + "</code> | " + cell(f.evidence + (v.compared ? " " + there(f) : "")) + " |\n";
        out += "\n";
        for (auto& r : s.rest) out += "- And " + cell(r) + "\n";
    }
    for (auto& u : v.unchecked) out += "- Not checked: " + cell(u) + "\n";
    for (auto& n : v.notes) out += "- Note: " + cell(n) + "\n";
    if (constexpr size_t kMost = 900000; out.size() > kMost) {  // GitHub takes one megabyte
        out.resize(out.rfind('\n', kMost) + 1);
        out += "\nThe rest does not fit here. The report of `--json` has everything.\n";
    }
    return out + "\n";
}

std::string annotations(const Verdict& v) {
    std::string out;
    for (auto& f : shorten(v).findings)
        out += std::string("::warning title=") + title(f.kind) + "::" + commandText(f.target + " - " + f.who + ". " + f.evidence + (v.compared ? " " + there(f) : "")) + "\n";
    return out;
}

}  // namespace six
