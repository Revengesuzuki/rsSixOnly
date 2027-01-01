// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <array>
#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "addr.hpp"

namespace six {

enum class Act { Connect, Send, Listen, UdpBind, Bind };
enum class Proto { Tcp, Udp, Other };

struct Event {
    Act act;
    Proto proto;
    Addr addr;
    std::string who;
    auto operator<=>(const Event&) const = default;
};

struct Lookup {
    bool askedA = false, askedAaaa = false;
    std::set<Addr> a, aaaa;
};

// How often a port was found open over IPv4, over IPv6 at the same time, and on
// 127.0.0.1 alone.
struct Seen {
    int v4 = 0, both = 0, loopback = 0;
};

// A program that never stops contacting new addresses must not use up the memory.
inline constexpr size_t kMostRemembered = 100000;

// An attempt to connect over TCP, and when it was made, in seconds.
struct Attempt {
    double at;
    std::string who;
    Addr to;
};

// What came back when a server was asked, and after how many seconds it began.
enum class Outcome { Refused, Silent, Closed, Data };
struct Answer {
    Outcome outcome = Outcome::Refused;
    std::string text;
    double seconds = 0;
    bool cut = false;  // there was more, or it did not end
};
using Round = std::array<Answer, 4>;  // over IPv4, IPv6, IPv6 and IPv4

struct Question {
    std::string host;
    uint16_t port;
    std::string path;
    bool given;  // with --ask
};

struct Asked {
    Question question;
    std::vector<Round> rounds;
    bool begun = false, settled = false;
    bool lost = false;     // the last question got no answer
    bool six = false;      // over which protocol it was asked last, or first without an answer
    double firstByte = 0;  // of the answer at hand
};

// Everything one run of the command showed.
struct Run {
    std::map<Event, int> events;
    std::map<std::string, Lookup> lookups;
    std::set<uint16_t> tcpBound;  // ports asked for by number
    std::map<std::pair<Proto, uint16_t>, Seen> open;
    std::map<uint16_t, int> reachable;            // TCP ports that others can reach, and how often each was seen so
    std::map<uint16_t, int> inside;               // and on 127.0.0.1 or ::1 alone
    std::vector<Asked> asked;
    std::set<Addr> udpArrived;    // destinations that really got a datagram
    std::set<Addr> refused6;      // refused the relay over IPv6, answered over IPv4
    std::vector<Attempt> attempts;   // in their order
    std::map<Addr, double> waiting6; // when a connection over IPv6 was last seen without an answer
    double stoppedAt = 0;            // if stopped, on the same clock
    std::set<std::string> askedOwn;  // programs that asked the kernel for this machine's addresses
    std::set<std::string> blind;  // reasons why part of the run was not observed
    std::set<std::string> relayNotes;
    int exitCode = -1;
    bool started = true;          // false: there was no such command
    bool stopped = false;         // ended by --for or Ctrl-C
    double seconds = 0;           // how long the command ran
    std::chrono::steady_clock::time_point began = std::chrono::steady_clock::now();
    double now() const { return std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count(); }
};

// What the resolver says about a name, asked outside the run.
struct Known {
    std::optional<bool> hasA, hasAaaa;
};

enum class Kind { Literal, NoAaaaQuery, AaaaIgnored, Listener, NoIpv6Address, Refused, NameServer, Loopback, NoLoopback, OwnAddress, NoFallback, SlowFallback, OtherAnswer };

struct Finding {
    Kind kind;
    std::string target;
    Proto proto;
    std::string who;
    std::string evidence;
    int count = 0;
    // Only if the command also ran on a network with NAT64: whether it is a
    // dependency there too, and why. Empty if that run did not show it.
    std::optional<bool> nat64 = {};
    std::string nat64Why = {};
};

struct Verdict {
    std::vector<Finding> findings;
    std::vector<std::string> notes;
    std::vector<std::string> unchecked;  // why the answer is "could not check"
    int seen6 = 0;
    bool unexplained = false;            // fails without IPv4, and no finding says why
    bool loss = false;                   // about a network that loses IPv6 packets
    bool same = false;         // about the answers of a server
    bool compared = false;               // the findings know about NAT64
    bool recovers = false;               // the same, but works with an IPv4 address that leads nowhere
    int code() const { return !findings.empty() ? 1 : !unchecked.empty() ? 2 : 0; }
};

struct Context {
    std::map<std::string, Known> known;
    std::map<Addr, std::string> hostsFile;
    std::set<Addr> own;            // addresses of the machine itself
    std::set<std::string> ignore;  // names, addresses or :port
    std::set<uint16_t> hostPorts;  // ports of the machine that the command can reach
    bool nat64 = false;            // the run without IPv4 had DNS64 and a NAT64 gateway
    bool loopback4 = true;         // false: 127.0.0.1 is gone in the run without IPv4
};

// spare is a run without IPv4 on a machine that still has an IPv4 address, which
// leads nowhere. It is only worth making after an unexplained failure.
// kept is a run without IPv4 that has 127.0.0.1, for when sixOnly does not.
// again is one more run without IPv4 after spare has worked, to rule out chance.
Verdict judge(const Run* normal, const Run& sixOnly, const Context& ctx, const Run* spare = nullptr, const Run* kept = nullptr, const Run* again = nullptr);
// Whether a run went well. A command that had to be stopped is fine if the normal
// run did not end by itself either. Some servers say that all is well when they give
// up, so ending far too early counts as well.
bool worksLike(const Run& normal, const Run& run);
// Adds to v, from the run without IPv4, what the same showed on a network with
// NAT64: there is the verdict on that run, and works says how the command ended.
void compare(Verdict& v, const Verdict& there, const Run& nat64, bool works);
// The verdict on a run where IPv6 packets got lost. Waiting this long, in seconds,
// is a finding.
inline constexpr double kLongWait = 10;
// Names that led to IPv6 addresses only.
std::set<std::string> namesWithoutIpv4(const Run& r);
Verdict judgeLoss(const Run* normal, const Run& lossy, const Context& ctx);
std::set<std::string> namesToCheck(const Run* normal, const Run& sixOnly);
const char* title(Kind k);

}  // namespace six
