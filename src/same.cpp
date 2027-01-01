// SPDX-License-Identifier: GPL-3.0-or-later
// Whether a server gives the same answers over IPv4 and IPv6.
#include "same.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>

namespace six {
namespace {

char lower(char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : c; }

std::string lower(std::string s) {
    for (char& c : s) c = lower(c);
    return s;
}

bool alnum(char c) { return (c >= '0' && c <= '9') || (lower(c) >= 'a' && lower(c) <= 'z') || static_cast<unsigned char>(c) >= 0x80; }

// Takes the place of an address in an answer.
const std::string kSomebody = "<address>";

// The whole address as one decimal number.
std::string decimal(const Addr& a, bool turned) {
    std::vector<uint8_t> bytes(a.ip.begin(), a.ip.begin() + (a.v6 ? 16 : 4));
    if (turned) std::ranges::reverse(bytes);
    std::string out;
    while (std::ranges::any_of(bytes, [](uint8_t b) { return b != 0; })) {
        int rest = 0;
        for (auto& b : bytes) {
            const int n = rest << 8 | b;
            b = uint8_t(n / 10), rest = n % 10;
        }
        out.insert(out.begin(), char('0' + rest));
    }
    return out;
}

// Every way in which programs write the addresses of the two machines.
const std::vector<std::string>& spellings() {
    static const std::vector<std::string> all = [] {
        std::vector<std::string> out;
        for (const char* text : {kAsker6, kApp6, kAsker4, kApp4}) {
            const Addr a = *Addr::parse(text);
            char b[80];
            if (a.v6) {
                std::string full, plain;
                for (size_t i = 0; i < 16; i += 2) {
                    std::snprintf(b, sizeof b, "%02x%02x", a.ip[i], a.ip[i + 1]);
                    full += (i ? ":" : "") + std::string(b), plain += b;
                }
                std::string whole;
                for (size_t i = 0; i < 16; i += 2) {
                    std::snprintf(b, sizeof b, "%x", a.ip[i] << 8 | a.ip[i + 1]);
                    whole += (i ? ":" : "") + std::string(b);
                }
                std::string backwards;
                for (size_t i = plain.size(); i-- > 0;) backwards += std::string(1, plain[i]) + (i ? "." : "");
                for (auto& s : {full, whole, plain, "0x" + plain, std::string(text), backwards, backwards + ".ip6.arpa", decimal(a, false)}) out.push_back(s);
            } else {
                std::snprintf(b, sizeof b, "::ffff:%x:%x", a.ip[0] << 8 | a.ip[1], a.ip[2] << 8 | a.ip[3]);
                const std::string hex = std::string(b).substr(7);
                for (auto& s : {"0000:0000:0000:0000:0000:ffff:" + hex, "0:0:0:0:0:ffff:" + hex, std::string("0000:0000:0000:0000:0000:ffff:") + text, std::string("0:0:0:0:0:ffff:") + text, std::string("::ffff:") + text, std::string(b), std::string(text)}) out.push_back(s);
                const std::string backwards = std::to_string(a.ip[3]) + "." + std::to_string(a.ip[2]) + "." + std::to_string(a.ip[1]) + "." + std::to_string(a.ip[0]);
                out.push_back(backwards), out.push_back(backwards + ".in-addr.arpa");
                // As one number, in both orders of the bytes, and as programs show it that have no unsigned ones.
                for (bool turned : {false, true}) {
                    uint32_t n = 0;
                    for (size_t i = 0; i < 4; ++i) n = n << 8 | a.ip[turned ? 3 - i : i];
                    std::snprintf(b, sizeof b, "%08x", n);
                    out.push_back(b), out.push_back("0x" + std::string(b));
                    out.push_back(decimal(a, turned));
                    if (n >> 31) out.push_back(std::to_string(int32_t(n)));
                }
            }
        }
        // ip-198-51-100-66 and the like in names of machines and files.
        for (size_t i = 0, n = out.size(); i < n; ++i)
            for (char c : {'-', '_'}) {
                if (out[i].find_first_of(".:") == std::string::npos || out[i].ends_with("arpa")) continue;
                out.push_back(out[i]);
                std::ranges::replace_if(out.back(), [](char x) { return x == '.' || x == ':'; }, c);
            }
        // In links, a colon is often written as %3A.
        for (size_t i = 0, n = out.size(); i < n; ++i) {
            std::string s;
            for (char c : out[i]) s += c == ':' ? "%3a" : std::string(1, c);
            if (s != out[i]) out.push_back(s);
        }
        std::ranges::sort(out, [](auto& a, auto& b) { return a.size() > b.size(); });
        return out;
    }();
    return all;
}

bool digit(char c) { return c >= '0' && c <= '9'; }

// Servers that protect their visitors write 198.51.100.0, 198.51.100.xxx or
// 2001:db8:51::, often with the length of the network. How many characters such an
// address has at i, or 0. s is in lower case.
size_t shortened(const std::string& s, size_t i) {
    auto at = [&](size_t k) { return k < s.size() ? s[k] : '\0'; };
    auto has = [&](size_t k, const char* what) { return s.compare(k, std::char_traits<char>::length(what), what) == 0; };
    size_t k = i + (has(i, "::ffff:") ? 7 : 0);
    if (has(k, "198.51.")) {
        k += 7;
        for (int group = 3; group <= 4; ++group) {
            size_t n = 0;
            const char c = at(k);
            while (n < 3 && (digit(c) ? digit(at(k + n)) : (c == 'x' || c == '*') && at(k + n) == c)) ++n;
            const std::string text = s.substr(k, n);
            if (n == 0 || (digit(c) && (std::stoi(text) > 255 || (group == 3 && text != "100" && text != "0")))) return 0;
            k += n;
            if (group == 3) {
                if (at(k) != '.' || (!digit(at(k + 1)) && at(k + 1) != 'x' && at(k + 1) != '*')) break;
                ++k;
            }
        }
        if (alnum(at(k)) || at(k) == '*' || (at(k) == '.' && alnum(at(k + 1)))) return 0;
        return k - i;
    }
    k = i;
    auto colon = [&](size_t j) -> size_t { return at(j) == ':' ? 1 : has(j, "%3a") ? 3 : 0; };
    for (const char* part : {"2001", "db8"}) {
        if (part[0] == 'd' && at(k) == '0') ++k;
        if (!has(k, part)) return 0;
        k += part[0] == 'd' ? 3 : 4;
        if (part[0] == '2') {
            if (!colon(k)) return 0;
            k += colon(k);
        }
    }
    if (alnum(at(k))) return 0;
    size_t last = 0, colons = 0;  // at the end: how long the last one is, and how many
    for (;;) {
        const char c = at(k);
        if (size_t n = colon(k)) last = n, ++colons, k += n;
        else if (digit(c) || (c >= 'a' && c <= 'f') || c == 'x' || c == '*') last = colons = 0, ++k;
        else break;
    }
    if (colons % 2) k -= last;  // a colon after the address
    return alnum(at(k)) ? 0 : k - i;
}

// The length of a network after an address, as in /24. JSON can have \/ there.
size_t networkLength(const std::string& s, size_t i) {
    size_t k = i;
    if (k < s.size() && s[k] == '\\') ++k;
    if (s.compare(k, 3, "%2f") == 0) k += 3;
    else if (k < s.size() && s[k] == '/') ++k;
    else return 0;
    size_t n = 0;
    while (k + n < s.size() && digit(s[k + n])) ++n;
    return n == 0 || n > 3 || (k + n < s.size() && alnum(s[k + n])) ? 0 : k + n - i;
}

// Takes out the addresses. An address has to stand alone: 198.51.100.66 is not
// in 198.51.100.661.
std::string withoutAddresses(const std::string& s, bool& found) {
    const std::string low = lower(s);
    std::string out;
    for (size_t i = 0; i < s.size();) {
        size_t hit = 0;
        if (i == 0 || !alnum(s[i - 1])) {
            for (auto& a : spellings())
                if (low[i] == a[0] && low.compare(i, a.size(), a) == 0 && (i + a.size() == s.size() || !alnum(s[i + a.size()]))) {
                    hit = a.size();
                    break;
                }
            if (!hit) hit = shortened(low, i);
        }
        if (!hit) {
            out += s[i++];
            continue;
        }
        found = true;
        i += hit;
        // An IPv6 address with a port is in brackets.
        if (out.ends_with('[') && i < s.size() && s[i] == ']') out.pop_back(), ++i;
        i += networkLength(low, i);
        out += kSomebody;
    }
    return out;
}

struct Parts {
    std::string first;                            // the status line, empty if this is not HTTP
    std::map<std::string, std::string> headers;
    std::string content;
};

std::string unchunked(const std::string& s) {
    std::string out;
    for (size_t at = 0; at < s.size();) {
        size_t end = s.find("\r\n", at), n = 0, digits = 0;
        if (end == std::string::npos) return s;
        for (; at + digits < end && digits < 7; ++digits) {
            char c = lower(s[at + digits]);
            if (c >= '0' && c <= '9') n = n * 16 + size_t(c - '0');
            else if (c >= 'a' && c <= 'f') n = n * 16 + size_t(c - 'a' + 10);
            else break;
        }
        if (digits == 0) return s;
        if (n == 0) break;
        out.append(s, end + 2, n);
        at = end + 2 + n + 2;
    }
    return out;
}

// Where the answer itself begins. A server can send others first, such as 103 Early Hints.
size_t afterHints(const std::string& s) {
    size_t at = 0;
    while (s.compare(at, 5, "HTTP/") == 0 && s.compare(at + std::min<size_t>(8, s.size() - at), 2, " 1") == 0) {
        const size_t end = s.find("\r\n\r\n", at);
        if (end == std::string::npos || end + 4 == s.size()) break;
        at = end + 4;
    }
    return at;
}

Parts split(const std::string& all) {
    const std::string s = all.substr(afterHints(all));
    Parts p;
    size_t end = s.find("\r\n\r\n"), skip = 4;
    if (size_t bare = s.find("\n\n"); bare < end) end = bare, skip = 2;
    if (!s.starts_with("HTTP/") || end == std::string::npos) return p.content = s, p;
    for (size_t at = 0; at < end;) {
        size_t stop = std::min(s.find('\n', at), end);
        std::string line = s.substr(at, stop - at);
        while (line.ends_with('\r')) line.pop_back();
        if (at == 0) p.first = line;
        else if (size_t c = line.find(':'); c != std::string::npos) {
            size_t v = line.find_first_not_of(" \t", c + 1);
            p.headers[lower(line.substr(0, c))] += (v == std::string::npos ? "" : line.substr(v)) + "\n";
        }
        at = stop + 1;
    }
    p.content = s.substr(end + skip);
    if (auto it = p.headers.find("transfer-encoding"); it != p.headers.end() && lower(it->second).find("chunked") != std::string::npos) p.content = unchunked(p.content);
    // They follow from the rest, and how the content was sent may depend on its length.
    for (auto name : {"content-length", "etag", "transfer-encoding"}) p.headers.erase(name);
    return p;
}

// Words and single other characters.
std::vector<std::string_view> tokens(std::string_view s) {
    std::vector<std::string_view> out;
    for (size_t i = 0, n; i < s.size(); i += n) {
        for (n = 0; i + n < s.size() && alnum(s[i + n]);) ++n;
        n = std::max<size_t>(n, 1);
        out.push_back(s.substr(i, n));
    }
    return out;
}

std::vector<std::string_view> lines(std::string_view s) {
    std::vector<std::string_view> out;
    while (!s.empty()) {
        size_t n = std::min(s.find('\n'), s.size());
        out.push_back(s.substr(0, n));
        s.remove_prefix(std::min(n + 1, s.size()));
    }
    return out;
}

std::string shown(std::string_view s) {
    constexpr size_t kMost = 60;
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.remove_suffix(1);
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    if (s.empty()) return "nothing";
    size_t n = std::min(s.size(), kMost);
    while (n < s.size() && n > 0 && (static_cast<unsigned char>(s[n]) & 0xc0) == 0x80) --n;  // not in the middle of a letter
    return "\"" + std::string(s.substr(0, n)) + (n < s.size() ? "...\"" : "\"");
}

// Two times of day in seconds or milliseconds, an hour apart at most. A server that
// limits requests by address tells everybody another end of the limit.
bool clock(std::string_view a, std::string_view b) {
    auto digits = [](std::string_view s) { return std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; }); };
    if (a.size() != b.size() || (a.size() != 10 && a.size() != 13) || !digits(a) || !digits(b)) return false;
    const long long x = std::stoll(std::string(a)), y = std::stoll(std::string(b));
    return std::abs(x - y) <= (a.size() == 10 ? 3600 : 3600000);
}

using Four = std::array<std::string, 4>;

struct TextDifference {
    bool differs = false, loose = false;
    std::string four, six;
};

TextDifference compareText(const Four& t) {
    TextDifference d;
    if (t[0] == t[1] && t[1] == t[2] && t[2] == t[3]) return d;
    std::array<std::vector<std::string_view>, 4> w;
    for (size_t i = 0; i < 4; ++i) w[i] = tokens(t[i]);
    if (w[0].size() == w[1].size() && w[1].size() == w[2].size() && w[2].size() == w[3].size()) {
        for (size_t i = 0; i < w[0].size(); ++i)
            if (w[0][i] == w[3][i] && w[1][i] == w[2][i] && w[0][i] != w[1][i] && !clock(w[0][i], w[1][i])) {
                // The line around it says more than the word.
                auto line = [&](const std::string& s, std::string_view word) {
                    const size_t at = size_t(word.data() - s.data()), nl = at ? s.rfind('\n', at - 1) : std::string::npos, from = nl == std::string::npos ? 0 : nl + 1;
                    return shown(std::string_view(s).substr(from, s.find('\n', at) - from));
                };
                d.differs = true, d.four = line(t[0], w[0][i]), d.six = line(t[1], w[1][i]);
                return d;
            }
        return d;
    }
    if (t[0] == t[3] && t[1] == t[2]) {
        auto a = lines(t[0]), b = lines(t[1]);
        size_t i = 0;
        while (i < a.size() && i < b.size() && a[i] == b[i]) ++i;
        d.differs = true;
        d.four = i < a.size() ? shown(a[i]) : "nothing", d.six = i < b.size() ? shown(b[i]) : "nothing";
        return d;
    }
    // Something of another length each time. A line that all answers over one
    // protocol have, and none over the other, still counts, if that is so both ways.
    std::array<std::set<std::string_view>, 4> l;
    for (size_t i = 0; i < 4; ++i)
        for (auto s : lines(t[i])) l[i].insert(s);
    auto only = [&](size_t a, size_t b, size_t c, size_t e) -> std::string {
        for (auto s : l[a])
            if (l[b].contains(s) && !l[c].contains(s) && !l[e].contains(s)) return shown(s);
        return "";
    };
    d.four = only(0, 3, 1, 2), d.six = only(1, 2, 0, 3);
    d.differs = !d.four.empty() && !d.six.empty();
    d.loose = !d.differs;
    return d;
}

const char* told(Outcome o) {
    switch (o) {
        case Outcome::Refused: return "the connection was refused";
        case Outcome::Silent: return "no answer came";
        case Outcome::Closed: return "the server closed the connection without an answer";
        case Outcome::Data: return "the server answered";
    }
    return "";
}

// How many rounds showed a difference.
int differences(const std::vector<Round>& rounds) {
    return int(std::ranges::count_if(rounds, [](auto& r) { return compareAnswers(r).same == Same::No; }));
}

}  // namespace

std::string request(const Question& q) {
    return "GET " + q.path + " HTTP/1.1\r\nHost: " + q.host + (q.port == 80 ? "" : ":" + std::to_string(q.port)) +
           "\r\nUser-Agent: rssixonly\r\nAccept: */*\r\nConnection: close\r\n\r\n";
}

bool complete(const std::string& all) {
    const std::string s = all.substr(afterHints(all));
    size_t end = s.find("\r\n\r\n");
    if (!s.starts_with("HTTP/") || end == std::string::npos) return false;
    const std::string head = lower(s.substr(0, end + 2));
    if (size_t at = head.find("\r\ncontent-length:"); at != std::string::npos)
        return s.size() - end - 4 >= std::strtoull(head.c_str() + at + 17, nullptr, 10);
    if (head.find("\r\ntransfer-encoding:") != std::string::npos) return s.ends_with("\r\n0\r\n\r\n");
    return s.compare(9, 3, "204") == 0 || s.compare(9, 3, "304") == 0;
}

Compared compareAnswers(const Round& r) {
    Compared c;
    if (r[0].outcome != r[3].outcome || r[1].outcome != r[2].outcome) return c.why = "it does not answer in the same way each time", c;
    if (r[0].outcome != r[1].outcome) return c.same = Same::No, c.why = std::string("Over IPv4 ") + told(r[0].outcome) + ", and over IPv6 " + told(r[1].outcome) + ".", c;
    if (r[0].outcome != Outcome::Data) return c.why = told(r[0].outcome), c;
    // An alert, which is all that TLS has to say about a plain request.
    if (std::ranges::all_of(r, [](auto& a) { return a.text.starts_with("\x15\x03"); })) return c.why = "it speaks TLS, and only plain HTTP can be asked", c;
    std::array<Parts, 4> p;
    for (size_t i = 0; i < 4; ++i) {
        p[i] = split(r[i].text);
        p[i].first = withoutAddresses(p[i].first, c.address);
        for (auto& [name, value] : p[i].headers) value = withoutAddresses(value, c.address);
        p[i].content = withoutAddresses(p[i].content, c.address);
    }
    // Four answers that were cut end wherever the reading stopped, and an address of
    // another length moves that place. Only what all of them have is compared. One
    // that ended by itself close to the limit counts as cut.
    constexpr size_t kClose = 4096, kPieceOfAddress = 100;
    if (std::ranges::all_of(r, [](auto& a) { return a.cut || a.text.size() + kClose > kMostText; })) {
        size_t least = kMostText;
        for (size_t i = 0; i < 4; ++i) {
            const size_t n = p[i].content.size();
            least = std::min(least, r[i].text.size() < kMostText ? n : n - std::min(n, kPieceOfAddress));
        }
        for (auto& x : p) x.content.resize(least);
    }
    if (p[0].first != p[3].first || p[1].first != p[2].first) return c.why = "its answers begin with another line each time", c;
    auto differ = [&](const std::string& where, const std::string& four, const std::string& six) {
        c.same = Same::No;
        c.why = where + " " + four + " over IPv4 and " + six + " over IPv6.";
        return c;
    };
    if (p[0].first != p[1].first) return differ("The answer begins with", shown(p[0].first), shown(p[1].first));
    std::set<std::string> names;
    for (auto& x : p)
        for (auto& [name, value] : x.headers) names.insert(name);
    for (auto& name : names) {
        bool has[4];
        for (size_t i = 0; i < 4; ++i) has[i] = p[i].headers.contains(name);
        if (has[0] != has[3] || has[1] != has[2]) continue;
        if (has[0] != has[1]) return c.same = Same::No, c.why = "Only the answer over " + std::string(has[0] ? "IPv4" : "IPv6") + " has the header " + name.substr(0, 60) + ".", c;
        if (!has[0]) continue;
        if (name == "retry-after" || name.find("ratelimit") != std::string::npos || name.find("rate-limit") != std::string::npos) continue;  // counted for each address
        // The value may be a secret, so it is not shown.
        if (compareText({p[0].headers[name], p[1].headers[name], p[2].headers[name], p[3].headers[name]}).differs)
            return c.same = Same::No, c.why = "The header " + name.substr(0, 60) + " has another value over IPv6 than over IPv4.", c;
    }
    // Whether it went on for longer than anybody wants to read.
    bool late[4];
    for (size_t i = 0; i < 4; ++i) late[i] = r[i].cut && r[i].text.size() < kMostText;
    if (late[0] != late[3] || late[1] != late[2]) return c.why = "its answers do not end in time each time", c;
    if (late[0] != late[1])
        return c.same = Same::No, c.why = std::string("The answer over ") + (late[0] ? "IPv4" : "IPv6") + " did not end within 10 seconds, and the one over " + (late[0] ? "IPv6" : "IPv4") + " did.", c;
    auto d = compareText({p[0].content, p[1].content, p[2].content, p[3].content});
    if (d.differs) return differ("The first line of the content that differs is", d.four, d.six);
    c.same = Same::Yes;
    if (auto s = p[0].first.find(' '); s != std::string::npos && s + 1 < p[0].first.size() && (p[0].first[s + 1] == '4' || p[0].first[s + 1] == '5')) c.error = p[0].first;
    c.changing = d.loose;
    return c;
}

bool settled(const std::vector<Round>& rounds) {
    if (rounds.empty()) return false;
    // Nothing comes of asking again, and each silence takes a while.
    if (std::ranges::all_of(rounds.back(), [](auto& a) { return a.outcome == Outcome::Silent; })) return true;
    return compareAnswers(rounds.back()).same == Same::Yes || rounds.size() == kMostRounds || differences(rounds) == kSteady;
}

Verdict judgeSame(const Run& r, const Context& ctx) {
    Verdict v;
    v.same = true;
    if (!r.started) {
        v.unchecked.push_back("The command could not be started.");
        return v;
    }
    int same = 0;
    bool hidden = false;
    std::vector<std::string> unclear;
    for (auto& a : r.asked) {
        const std::string port = ":" + std::to_string(a.question.port), where = "port " + std::to_string(a.question.port) + (a.question.given ? ", " + a.question.path : "");
        if (ctx.ignore.contains(port)) {
            hidden = true;
            continue;
        }
        std::string who = "the command";
        for (auto& [e, n] : r.events)
            if (e.act == Act::Listen && e.addr.port == a.question.port) who = e.who;
        if (!a.settled) {
            const uint16_t p = a.question.port;
            const bool open = r.reachable.contains(p) || std::ranges::any_of(r.events, [&](auto& x) { return x.first.act == Act::Listen && x.first.addr.port == p && x.first.addr.reachable(); });
            const std::string why = !open && r.inside.contains(p) ? "Port " + std::to_string(p) + " is open on 127.0.0.1 or ::1 alone. Other machines cannot reach it, so nobody could ask. Let the server listen on all addresses."
                                    : !open                       ? "The command did not open port " + std::to_string(p) + ", so nobody could ask there."
                                    : r.stopped || !a.begun ? "The command ended before " + where + " was asked." : "The command ended while " + where + " was asked over " + (a.six ? "IPv6." : "IPv4.");
            if (std::ranges::find(v.unchecked, why) == v.unchecked.end()) v.unchecked.push_back(why);
            continue;
        }
        const Compared c = compareAnswers(a.rounds.back());
        double wait[2] = {1e9, 1e9};
        for (auto& round : a.rounds)
            for (size_t i = 0; i < 4; ++i)
                if (round[i].outcome == Outcome::Data) wait[i == 1 || i == 2] = std::min(wait[i == 1 || i == 2], round[i].seconds);
        if (c.same == Same::No && differences(a.rounds) == kSteady)
            v.findings.push_back({Kind::OtherAnswer, where, Proto::Tcp, who, c.why, kSteady});
        else if (c.same == Same::Yes) {
            ++same;
            if (!c.error.empty()) v.notes.push_back(where + ", " + who + ": each answer was " + shown(c.error) + ", so little was compared. --ask names an address that the server knows.");
            if (c.changing) v.notes.push_back(where + ", " + who + ": the content is another one each time, so only lines that never change were compared.");
        } else {
            const std::string why = "Not compared: " + where + ", " + who + ". Asked " + (a.rounds.back()[3].outcome == Outcome::Silent && a.rounds.size() == 1 ? "over both protocols, " : std::to_string(a.rounds.size() * 4) + " times, ") +
                                    (c.same == Same::No ? "and a difference did not come back each time" : c.why) + ".";
            (a.question.given ? v.unchecked : unclear).push_back(why);
        }
        if (c.address) v.notes.push_back(where + ", " + who + ": the answers name the address that asked. That does not count as a difference.");
        if (a.rounds.back()[0].outcome == Outcome::Data && a.rounds.back()[1].outcome == Outcome::Data && wait[1] - wait[0] >= 1) {
            char b[100];
            std::snprintf(b, sizeof b, ": over IPv6 the answer took at least %.1f seconds, over IPv4 %.1f.", wait[1], wait[0]);
            v.notes.push_back(where + ", " + who + b);
        }
    }
    auto& rest = same || !v.findings.empty() ? v.notes : v.unchecked;
    rest.insert(rest.end(), unclear.begin(), unclear.end());
    v.unchecked.insert(v.unchecked.end(), r.blind.begin(), r.blind.end());
    if (v.findings.empty() && v.unchecked.empty() && same == 0) {
        const bool inside = std::ranges::any_of(r.events, [](auto& p) { return p.first.act == Act::Listen && p.first.addr.scope() == Scope::Loopback; });
        const bool early = std::ranges::any_of(r.events, [](auto& p) { return p.first.act == Act::Listen && p.first.addr.reachable(); });
        v.unchecked.push_back(hidden   ? "Nothing is left to ask besides what --ignore hides."
                              : early  ? "The command ended or closed its port before anybody could ask. A server has to stay in the foreground."
                              : inside ? "The command opened TCP ports on 127.0.0.1 or ::1 alone. Other machines cannot reach those, so nobody could ask. Let it listen on all addresses."
                                       : "The command opened no TCP port that other machines can reach, so there was nobody to ask.");
    }
    v.notes.insert(v.notes.end(), r.relayNotes.begin(), r.relayNotes.end());
    return v;
}

}  // namespace six
