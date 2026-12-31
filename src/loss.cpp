// SPDX-License-Identifier: GPL-3.0-or-later
// What a command does when IPv6 is there, but its packets get lost on the way.
#include <algorithm>
#include <cstdio>
#include <tuple>

#include "judge.hpp"

namespace six {
namespace {

std::string seconds(double s) {
    char b[40];
    std::snprintf(b, sizeof b, s < 10 ? "%.1f seconds" : "%.0f seconds", s);
    return b;
}

// The longest time that a program may leave between the two attempts, by RFC 8305.
constexpr double kNextAttempt = 2;

// All attempts of one program to reach one port of one name.
struct Trail {
    std::vector<double> six, four;
    std::set<Addr> to;    // over IPv6
    std::string address;  // the first of them
};

}  // namespace

std::set<std::string> namesWithoutIpv4(const Run& r) {
    std::set<std::string> out;
    for (auto& [name, l] : r.lookups)
        if (l.a.empty() && !l.aaaa.empty()) out.insert(name);
    return out;
}

Verdict judgeLoss(const Run* normal, const Run& r, const Context& ctx) {
    Verdict v;
    v.loss = true;
    if (!r.started) {
        v.unchecked.push_back("The command could not be started.");
        return v;
    }
    std::map<Addr, std::string> nameOf;
    for (auto& [name, l] : r.lookups)
        for (auto* all : {&l.a, &l.aaaa})
            for (auto& a : *all) nameOf.emplace(a, name);
    // Addresses that no name led to share one entry: a program can carry both kinds with it.
    std::map<std::tuple<std::string, uint16_t, std::string>, Trail> trails;
    bool hidden = false;
    for (auto& t : r.attempts) {
        auto s = t.to.scope();
        if (s != Scope::External && s != Scope::TestNet) continue;
        auto it = nameOf.find(t.to.host());
        const std::string name = it != nameOf.end() ? it->second : "", host = name.empty() ? t.to.ipText() : name, port = ":" + std::to_string(t.to.port);
        if (ctx.ignore.contains(host) || ctx.ignore.contains(port) || ctx.ignore.contains(host + port)) {
            hidden = true;
            continue;
        }
        Trail& trail = trails[{name, t.to.port, t.who}];
        if (t.to.v6 && trail.six.empty()) trail.address = t.to.ipText();
        if (t.to.v6) trail.to.insert(t.to);
        (t.to.v6 ? trail.six : trail.four).push_back(t.at);
    }
    const bool fails = normal ? worksLike(*normal, *normal) && !worksLike(*normal, r) : r.exitCode != 0 && !r.stopped;
    int six = 0;
    bool looked = false;  // whether an IPv4 connection had the choice
    for (auto& [key, t] : trails) {
        auto& [name, port, who] = key;
        if (t.six.empty()) {
            auto l = r.lookups.find(name);
            looked |= l == r.lookups.end() || !l->second.askedAaaa || !l->second.aaaa.empty();
            continue;
        }
        ++six;
        const std::string target = (name.empty() ? "[" + t.address + "]" : name) + ":" + std::to_string(port);
        // Each IPv4 attempt ends the wait that began with the first IPv6 one before it.
        std::vector<double> waits;
        double from = -1, last4 = -1, until = 0;
        size_t i = 0, k = 0;
        while (i < t.six.size() || k < t.four.size()) {
            if (k == t.four.size() || (i < t.six.size() && t.six[i] <= t.four[k])) {
                if (from < 0) from = t.six[i];
                ++i;
            } else {
                if (from >= 0) waits.push_back(t.four[k] - from);
                from = -1, last4 = t.four[k++];
            }
        }
        if (from >= 0) {
            until = from;
            for (auto& [to, last] : r.waiting6)
                if (t.to.contains(to)) until = std::max(until, last);
            const double waited = until - from;
            // Shortly after an IPv4 attempt, both race and nobody waits.
            if (last4 >= 0 && from - last4 <= kNextAttempt && waited < kLongWait) from = -1;
        }
        if (from >= 0) {
            const double waited = until - from;
            const bool cutOff = r.stopped && r.stoppedAt - until < kNextAttempt;
            if (cutOff && waited < kLongWait) {
                v.unchecked.push_back("The run was stopped " + seconds(std::max(0.0, r.stoppedAt - from)) + " after the connection to " + target +
                                      " began. Give it more time with --for to see whether the command goes back to IPv4.");
                continue;
            }
            if (waited < kNextAttempt && !fails) {
                v.unchecked.push_back("The connection to " + target + " was given up after " + seconds(waited) + ", too early to see whether " + who + " goes back to IPv4.");
                continue;
            }
            std::string why = "The address is not from a name, so there is no other one.";
            if (!name.empty()) {
                auto known = ctx.known.find(name);
                if (!r.lookups.at(name).a.empty()) why = "The program also got an IPv4 address for the name.";
                else if (known == ctx.known.end() || !known->second.hasA) why = "The program got no IPv4 address for the name.";
                else if (*known->second.hasA) why = "The name has an IPv4 address, and the program did not get it.";
                else {
                    v.unchecked.push_back(name + " has no IPv4 address, so the command cannot go back to one.");
                    continue;
                }
            }
            v.findings.push_back({Kind::NoFallback, target, Proto::Tcp, who,
                                  "It tried " + t.address + (cutOff ? " and was still waiting after " : ", gave up after ") + seconds(waited) +
                                      (cutOff ? ". " : " and did not try IPv4. ") + why, int(waits.size()) + 1});
            continue;
        }
        if (waits.empty()) continue;
        const double most = *std::ranges::max_element(waits);
        double all = 0;
        for (double w : waits) all += w;
        std::string how = "It tried " + t.address + " and turned to IPv4 after " + seconds(most) + (waits.size() > 1 ? " at most, " + seconds(all) + " in all." : ".");
        if (most >= kLongWait) v.findings.push_back({Kind::SlowFallback, target, Proto::Tcp, who, how, int(waits.size())});
        else v.notes.push_back(target + ", " + who + ": " + how);
    }
    v.unchecked.insert(v.unchecked.end(), r.blind.begin(), r.blind.end());
    if (six == 0) {
        if (hidden) v.unchecked.push_back("Nothing is left to check besides what --ignore hides.");
        else if (trails.empty()) v.unchecked.push_back("The command opened no TCP connection beyond this machine, so there was nothing to check.");
        else if (!looked) v.unchecked.push_back("The command got no IPv6 address for any server, so there was nothing to wait for.");
        else v.notes.push_back("The command never tried IPv6, so it does not notice the loss.");
    }
    if (fails && v.findings.empty() && v.unchecked.empty())
        v.unchecked.push_back("The command failed (exit " + std::to_string(r.exitCode) + ") on this network, and no TCP connection shows why. UDP over IPv6 gets lost there as well.");
    if (r.stopped && normal && !normal->stopped && !v.findings.empty()) v.notes.push_back("The command did not end there and was stopped.");
    else if (fails && !v.findings.empty()) v.notes.push_back("The command failed on this network (exit " + std::to_string(r.exitCode) + ").");
    if (!fails && !v.findings.empty() && !r.stopped) v.notes.push_back(normal ? "The command itself ended as in the normal run." : "The command itself ended well.");
    if (normal && !normal->stopped && normal->exitCode == 0 && !r.stopped && r.seconds - normal->seconds >= 1)
        v.notes.push_back("The command took " + seconds(r.seconds) + " instead of " + seconds(normal->seconds) + ".");
    return v;
}

}  // namespace six
