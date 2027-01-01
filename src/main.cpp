// SPDX-License-Identifier: GPL-3.0-or-later
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>

#include "dns.hpp"
#include "report.hpp"
#include "run.hpp"
#include "same.hpp"

namespace {

using namespace six;

constexpr const char* kUsage = R"(usage: rssixonly [options] -- command [args...]

Runs the command twice, first normally and then with no IPv4 network, and
reports which of its connections depend on IPv4. After a failure that nothing
explains, it runs again to find the reason, for example with an IPv4 address
that leads nowhere.

options:
  --once               skip the normal run
  --for SECONDS        stop the command after this long (for servers)
  --nat64              after a finding, run once more on an IPv6-only network with
                       NAT64 and DNS64, as mobile operators have, and say for
                       each finding whether it counts there
  --nat64-only         check for such a network alone
  --broken-ipv6        ask something else: whether the command goes back to IPv4,
                       and how fast, where IPv6 packets get lost on the way
  --same-answers       ask something else: whether a server gives people with an
                       IPv6 address the same answers. Asks each TCP port that it
                       opens over IPv4 and over IPv6, and then ends it
  --ask URL            ask for this, for example http://localhost:8080/login, and
                       not for / on each port (repeatable, means --same-answers)
  --no-loopback4       remove 127.0.0.1 in the second run too, and report what
                       needed it
  --ignore WHAT        do not report a name, an address or a :port (repeatable)
  --connect-to N=A:P   send connections for name N to address A, port P
  --dns ADDR           ask this resolver instead of the one in /etc/resolv.conf
  --host-port PORT     let the command reach this TCP port of the machine's own
                       127.0.0.1 or ::1, for example a database (repeatable)
  --json FILE          also write the result to FILE
  --version, --help

exit code:
  0  outside connections or server ports were seen, none depends on IPv4
  1  at least one IPv4 dependency, or with --broken-ipv6 a connection that
     goes back to IPv4 never or only after 10 seconds or longer, or with
     --same-answers an answer that differs
  2  could not check
)";

struct Usage : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Names are compared the way DNS does it.
std::string plainName(std::string s) {
    for (char& c : s) c = c >= 'A' && c <= 'Z' ? char(c + 32) : c;
    if (s.ends_with('.')) s.pop_back();
    return s;
}

uint16_t parsePort(const std::string& option, const std::string& s) {
    char* end = nullptr;
    unsigned long port = std::strtoul(s.c_str(), &end, 10);
    if (s.empty() || s[0] < '0' || s[0] > '9' || *end || port == 0 || port > 65535) throw Usage(option + " needs a port number, got \"" + s + "\"");
    return uint16_t(port);
}

Addr parseTarget(const std::string& option, const std::string& form, const std::string& s) {
    auto c = s.rfind(':');
    std::string host = s.substr(0, c);
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    auto a = c == std::string::npos ? std::nullopt : Addr::parse(host);
    if (!a) throw Usage(option + " needs " + form + ", got \"" + s + "\"");
    a->port = parsePort(option, s.substr(c + 1));
    return *a;
}

Question parseUrl(const std::string& s) {
    const std::string scheme = plainName(s.substr(0, 7));
    if (scheme.starts_with("https:")) throw Usage("--ask cannot ask over TLS, only over plain HTTP");
    // What follows a # is for the browser alone.
    const std::string whole = s.substr(0, s.find('#')), rest = scheme == "http://" ? whole.substr(7) : whole;
    const size_t path = std::min(rest.find_first_of("/?"), rest.size());
    Question q{rest.substr(0, path), 80, (path < rest.size() && rest[path] == '/' ? "" : "/") + rest.substr(path), true};
    if (auto c = q.host.rfind(':'); c != std::string::npos && !q.host.ends_with(']') && !q.host.ends_with(':')) {
        q.port = parsePort("--ask", q.host.substr(c + 1));
        q.host.resize(c);
    }
    const bool plain = std::ranges::all_of(s, [](unsigned char c) { return c > 32 && c < 127; });
    if (s.size() > 8000) throw Usage("--ask takes addresses of up to 8000 characters");
    if (!plain || q.host.empty() || q.host.find('@') != std::string::npos || q.host.ends_with(':'))
        throw Usage("--ask needs an address such as http://localhost:8080/login, got \"" + s + "\"");
    return q;
}

std::vector<Addr> systemResolvers() {
    std::vector<Addr> out;
    std::ifstream f("/etc/resolv.conf");
    for (std::string line; std::getline(f, line);) {
        std::istringstream in(line);
        std::string key, value;
        if (in >> key >> value && key == "nameserver")
            if (auto a = Addr::parse(value, 53)) out.push_back(*a);
    }
    if (out.empty()) out.push_back(*Addr::parse("127.0.0.1", 53));
    return out;
}

std::map<Addr, std::string> hostsFile() {
    std::map<Addr, std::string> out;
    std::ifstream f("/etc/hosts");
    for (std::string line; std::getline(f, line);) {
        std::istringstream in(line.substr(0, line.find('#')));
        std::string ip, name;
        if (in >> ip >> name)
            if (auto a = Addr::parse(ip)) out.emplace(*a, name);
    }
    return out;
}

std::set<Addr> ownAddresses() {
    std::set<Addr> out;
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0) return out;
    for (auto* i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        sockaddr_storage ss{};
        std::memcpy(&ss, i->ifa_addr, sizeof(sockaddr_in));
        if (auto a = Addr::from(ss, sizeof(sockaddr_in))) out.insert(a->host());
    }
    freeifaddrs(all);
    return out;
}

// Files that replace the system's own inside the run. Keeps search domains and
// options, points every lookup at the relay and turns off resolvers that
// answer over a local socket, where the relay could not see them.
class Files {
public:
    Files() {
        char t[] = "/tmp/rssixonly.XXXXXX";
        if (!mkdtemp(t)) failErrno("creating a temporary directory");
        dir_ = t;
        chmod(t, 0755);
        std::ofstream r(resolv(true)), six(resolv(false));
        r << "nameserver " << kGate6 << "\nnameserver " << kGate4 << "\n";
        six << "nameserver " << kGate6 << "\n";
        std::ifstream f("/etc/resolv.conf");
        for (std::string line; std::getline(f, line);)
            if (line.starts_with("search") || line.starts_with("domain") || line.starts_with("options")) {
                std::string kept;
                std::istringstream words(line);
                // With no-aaaa the C library never asks for an IPv6 address.
                for (std::string w; words >> w;)
                    if (w != "no-aaaa") kept += (kept.empty() ? "" : " ") + w;
                r << kept << "\n", six << kept << "\n";
            }
        if (!r.flush() || !six.flush()) fail("a list of name servers");
        std::ifstream n("/etc/nsswitch.conf");
        if (n) {
            haveNss_ = true;
            std::ofstream w(dir_ + "/nsswitch.conf");
            for (std::string line; std::getline(n, line);) w << (line.starts_with("hosts:") ? "hosts: files dns" : line) << "\n";
            if (!w.flush()) fail("a list of name services");
        }
    }
    // The machine's own name has to lead to an address that exists inside the
    // run. 127.0.1.1, which Debian and Ubuntu use, does.
    std::string hosts(bool ipv4, bool loopback4) {
        char own[256] = {};
        std::ifstream f("/etc/hosts");
        if (!f || gethostname(own, sizeof own - 1) != 0) return "";
        std::ofstream w(dir_ + "/hosts");
        bool kept = false;
        for (std::string line; std::getline(f, line);) {
            std::istringstream in(line.substr(0, line.find('#')));
            std::string ip, name, rest;
            in >> ip;
            bool stays = loopback4 && ip.starts_with("127.");
            while (in >> name) {
                if (name == own && stays) kept = true;
                if (name != own || stays || name == "localhost") rest += " " + name;
            }
            if (!rest.empty()) w << ip << rest << "\n";
        }
        if (std::string(own) != "localhost") {
            w << kApp6 << " " << own << "\n";
            if (ipv4 && !kept) w << kApp4 << " " << own << "\n";
        }
        if (!w.flush()) failErrno("writing a list of hosts to " + dir_);
        return dir_ + "/hosts";
    }
    ~Files() { clear(); }
    void clear() { removeFolder(dir_); }
    const std::string& folder() const { return dir_; }
    // With both name servers, or with the IPv6 one alone, as an IPv6-only network
    // has it. Some programs give up when one of the servers cannot be reached.
    std::string resolv(bool both) const { return dir_ + (both ? "/resolv.conf" : "/resolv6.conf"); }
    std::string nss() const { return haveNss_ ? dir_ + "/nsswitch.conf" : ""; }

private:
    // No destructor runs for an object that was never finished.
    [[noreturn]] void fail(const char* what) {
        int err = errno;
        clear();
        errno = err;
        failErrno(std::string("writing ") + what + " to " + dir_);
    }
    std::string dir_;
    bool haveNss_ = false;
};

// Whether the machine itself has something behind a --host-port. The program
// sees the port only on the loopback addresses that answer here.
std::vector<Addr> hostListeners(uint16_t port) {
    std::vector<Addr> out;
    for (const char* ip : {"127.0.0.1", "::1"}) {
        Addr a = *Addr::parse(ip, port);
        sockaddr_storage ss;
        socklen_t len = a.to(ss);
        Fd fd(socket(a.v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (fd && connect(fd.get(), reinterpret_cast<sockaddr*>(&ss), len) == 0) out.push_back(a);
    }
    if (out.empty()) throw std::runtime_error("could not check: nothing on this machine listens on 127.0.0.1 or ::1, port " + std::to_string(port));
    return out;
}

// Where the result goes besides the terminal.
class Output {
public:
    // Opened before the command runs: a wrong path is noticed at once, and an
    // old report cannot be mistaken for a new one.
    void open(const std::string& path) {
        file_.reset(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644));
        const bool fresh = bool(file_);
        if (!fresh) file_.reset(::open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644));
        if (!file_) throw std::runtime_error("cannot write " + path + ": " + std::strerror(errno));
        if (!fresh) return empty(path);
        const char *u = std::getenv("SUDO_UID"), *g = std::getenv("SUDO_GID");
        if (geteuid() == 0 && u && g &&
            fchown(file_.get(), uid_t(std::atoi(u)), gid_t(std::atoi(g))) != 0)
            std::cerr << "rssixonly: " << oneLine(path) << " stays owned by root\n";
    }
    void write(const Verdict& v, const Run* normal, const Run* six, const Run* nat64 = nullptr) {
        if (file_) put(file_.get(), json(v, RSSIXONLY_VERSION, normal, six, nat64), "the JSON report");
        if (!std::getenv("GITHUB_ACTIONS")) return;
        std::cout << annotations(v) << std::flush;
        if (const char* page = std::getenv("GITHUB_STEP_SUMMARY"); page && *page)
            if (Fd f(::open(page, O_WRONLY | O_APPEND | O_CLOEXEC)); f) put(f.get(), markdown(v), "the workflow summary");
    }

private:
    // Only an older report is overwritten. If the name of the file is forgotten,
    // the next word is the command itself.
    void empty(const std::string& path) {
        struct stat st{};
        if (fstat(file_.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size == 0) return;
        std::string start(kReportStart.size(), '\0');
        std::ifstream(path).read(start.data(), std::streamsize(start.size()));
        if (start != kReportStart || ftruncate(file_.get(), 0) != 0) {
            file_.reset();
            throw std::runtime_error("cannot write " + path + ": it is not a report of rssixonly, so it stays as it is");
        }
    }
    static void put(int fd, const std::string& text, const char* what) {
        if (::write(fd, text.data(), text.size()) != ssize_t(text.size())) std::cerr << "rssixonly: could not write " << what << "\n";
    }
    Fd file_;
};

int real(int argc, char** argv, Output& out) {
    RunOptions o;
    Context ctx;
    bool once = false, loopback4 = true, both = false, lossy = false;
    std::string jsonFile;
    std::set<uint16_t> hostPorts;
    o.resolvers = systemResolvers();
    int i = 1;
    auto value = [&](const std::string& opt) -> std::string {
        if (i + 1 >= argc) throw Usage(opt + " needs a value");
        return argv[++i];
    };
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--") {
            ++i;
            break;
        }
        if (a == "--help" || a == "-h") return std::cout << kUsage, 0;
        if (a == "--version") return std::cout << "rssixonly " << RSSIXONLY_VERSION << "\n", 0;
        if (a == "--once") once = true;
        else if (a == "--nat64") both = true;
        else if (a == "--broken-ipv6") lossy = true;
        else if (a == "--same-answers") o.same = true;
        else if (a == "--ask") o.same = true, o.ask.push_back(parseUrl(value(a)));
        else if (a == "--nat64-only") ctx.nat64 = true;
        else if (a == "--no-loopback4") loopback4 = false;
        else if (a == "--for") {
            std::string n = value(a);
            if (n.empty() || n.size() > 6 || n.find_first_not_of("0123456789") != std::string::npos || (o.stopAfter = std::stoi(n)) == 0)
                throw Usage("--for needs a whole number of seconds, got \"" + n + "\"");
        } else if (a == "--ignore") ctx.ignore.insert(plainName(value(a)));
        else if (a == "--dns") {
            std::string d = value(a);
            auto plain = Addr::parse(d, 53);
            o.resolvers = {plain ? *plain : parseTarget(a, "an IP address", d)};
        } else if (a == "--connect-to") {
            std::string s = value(a);
            auto eq = s.find('=');
            if (eq == std::string::npos) throw Usage("--connect-to needs NAME=ADDRESS:PORT, got \"" + s + "\"");
            o.connectTo[plainName(s.substr(0, eq))] = parseTarget(a, "NAME=ADDRESS:PORT", s.substr(eq + 1));
        } else if (a == "--host-port") hostPorts.insert(parsePort(a, value(a)));
        else if (a == "--json") jsonFile = value(a);
        else if (a.starts_with("-")) throw Usage("unknown option " + a);
        else break;
    }
    o.sandbox.command.assign(argv + i, argv + argc);
    if (o.sandbox.command.empty()) throw Usage("no command given");
    if (both && ctx.nat64) throw Usage("--nat64 and --nat64-only do not go together");
    if (lossy && (both || ctx.nat64 || !loopback4)) throw Usage("--broken-ipv6 does not go together with " + std::string(both ? "--nat64" : ctx.nat64 ? "--nat64-only" : "--no-loopback4"));
    if (o.same && (lossy || both || ctx.nat64 || !loopback4))
        throw Usage("--same-answers does not go together with " + std::string(lossy ? "--broken-ipv6" : both ? "--nat64" : ctx.nat64 ? "--nat64-only" : "--no-loopback4"));
    if (!jsonFile.empty()) out.open(jsonFile);
    for (uint16_t port : hostPorts)
        for (auto& a : hostListeners(port)) o.sandbox.hostPorts.push_back(a);

    for (int sig : {SIGINT, SIGTERM, SIGHUP, SIGQUIT}) {
        struct sigaction a{};
        a.sa_handler = onSignal;
        a.sa_flags = SA_RESTART;
        struct sigaction was;
        // The command inherits what is ignored, so that has to stay as it was.
        if (sigaction(sig, nullptr, &was) == 0 && was.sa_handler != SIG_IGN) sigaction(sig, &a, nullptr);
    }
    signal(SIGPIPE, SIG_IGN);

    Files files;
    // With --once the IPv4 one is there without IPv4 too, or nothing would show
    // that a program asks nobody else.
    o.sandbox.resolvConf = files.resolv(true);
    o.sandbox.nsswitch = files.nss();
    o.sandbox.folder = files.folder();
    auto run = [&] {
        Run r = runCommand(o);
        if (interrupted()) throw std::runtime_error("could not check: interrupted");
        return r;
    };
    if (o.same) {
        std::cerr << "rssixonly: run in which the command is asked over IPv4 and IPv6\n";
        o.sandbox.ipv4 = true;
        o.sandbox.hosts = files.hosts(true, true);
        const Run r = run();
        const Verdict v = judgeSame(r, ctx);
        std::fflush(stdout);
        print(std::cerr, v);
        out.write(v, &r, nullptr);
        return v.code();
    }
    std::optional<Run> normal, spare;
    if (!once) {
        std::cerr << "rssixonly: normal run\n";
        o.sandbox.ipv4 = true;
        o.sandbox.hosts = files.hosts(true, true);
        normal = run();
        if (normal->exitCode != 0 && !normal->stopped)
            std::cerr << "rssixonly: the command already fails in the normal run (exit " << normal->exitCode << ")\n";
    }
    if (lossy) {
        std::cerr << "rssixonly: run where IPv6 packets get lost, which can take minutes\n";
        o.sandbox.ipv4 = o.sandbox.lossy6 = true;
        o.sandbox.hosts = files.hosts(true, true);
        // The system gives up after about two minutes. What still waits then never ends.
        if (o.stopAfter == 0) o.stopAfter = 180 + (normal ? int(normal->seconds) * 2 : 0);
        Run r = run();
        const Run* n = normal ? &*normal : nullptr;
        for (auto& name : namesWithoutIpv4(r)) {
            if (interrupted() || ctx.known.size() == 20) break;
            if (auto a = dns::ask(o.resolvers, name, dns::kA)) ctx.known[name].hasA = !a->empty();
        }
        Verdict v = judgeLoss(n, r, ctx);
        std::fflush(stdout);
        print(std::cerr, v);
        out.write(v, n, &r);
        return v.code();
    }
    std::cerr << "rssixonly: run without IPv4" << (ctx.nat64 ? ", with NAT64" : "") << "\n";
    o.nat64 = ctx.nat64;
    o.sandbox.ipv4 = false;
    if (!once) o.sandbox.resolvConf = files.resolv(false);
    o.sandbox.hosts = files.hosts(false, loopback4);
    o.sandbox.loopback4 = loopback4;
    Run six = run();

    ctx.hostsFile = hostsFile();
    ctx.own = ownAddresses();
    const Run* n = normal ? &*normal : nullptr;
    // A resolver that stays silent must not hold up the report for minutes.
    auto patience = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    for (auto& name : ctx.nat64 ? std::set<std::string>{} : namesToCheck(n, six)) {
        if (interrupted()) throw std::runtime_error("could not check: interrupted");
        if (std::chrono::steady_clock::now() > patience) break;
        Known k;
        if (auto a = dns::ask(o.resolvers, name, dns::kA)) k.hasA = !a->empty();
        if (auto a = dns::ask(o.resolvers, name, dns::kAaaa)) k.hasAaaa = !a->empty();
        ctx.known[name] = k;
    }
    ctx.loopback4 = loopback4;
    ctx.hostPorts = hostPorts;
    std::optional<Run> kept;
    Verdict v = judge(n, six, ctx);
    if (v.unexplained && !loopback4) {
        std::cerr << "rssixonly: the same with 127.0.0.1\n";
        o.sandbox.loopback4 = true;
        o.sandbox.hosts = files.hosts(false, true);
        kept = run();
        v = judge(n, six, ctx, nullptr, &*kept);
    }
    if (v.unexplained) {
        std::cerr << "rssixonly: the same with an IPv4 address that leads nowhere\n";
        o.sandbox.spare4 = true;
        o.sandbox.hosts = files.hosts(true, o.sandbox.loopback4);
        spare = run();
        const Run* k = kept ? &*kept : nullptr;
        v = judge(n, six, ctx, &*spare, k);
        if (v.recovers) {
            std::cerr << "rssixonly: once more without IPv4\n";
            o.sandbox.spare4 = false;
            o.sandbox.hosts = files.hosts(false, o.sandbox.loopback4);
            Run again = run();
            v = judge(n, six, ctx, &*spare, k, &again);
        }
    }
    std::optional<Run> gateway;
    if (both && v.code() != 0 && six.started) {  // what works without any IPv4 works there as well
        std::cerr << "rssixonly: run without IPv4, with NAT64\n";
        o.nat64 = ctx.nat64 = true;
        o.sandbox.spare4 = false;
        o.sandbox.loopback4 = loopback4;
        o.sandbox.hosts = files.hosts(false, loopback4);
        gateway = run();
        compare(v, judge(n, *gateway, ctx), *gateway, n ? worksLike(*n, *gateway) : gateway->exitCode == 0 || gateway->stopped);
    }
    std::fflush(stdout);
    print(std::cerr, v);
    out.write(v, n, &six, gateway ? &*gateway : nullptr);
    return v.code();
}

}  // namespace

int main(int argc, char** argv) {
    Output out;
    std::string problem;
    try {
        return real(argc, argv, out);
    } catch (const Usage& e) {
        std::cerr << "rssixonly: " << oneLine(e.what()) << "\n  Usage: rssixonly [options] -- command [args...]\n  rssixonly --help lists the options.\n";
        return 2;
    } catch (const SetupError& e) {
        problem = std::string("could not check: ") + e.what();
        std::cerr << "rssixonly: " << oneLine(problem) << "\n";
        // ENOSPC is what a system says that allows no user namespaces at all.
        bool rights = problem.ends_with(std::strerror(EPERM)) || problem.ends_with(std::strerror(EACCES)) || problem.ends_with(std::strerror(ENOSPC));
        if (geteuid() != 0 && rights) {
            // Whole paths, so that sudo looks nothing up in the caller's PATH.
            char self[4096];
            ssize_t n = readlink("/proc/self/exe", self, sizeof self);
            std::cerr << "  Some systems do not let normal users create a network. This works there, and the command still runs as you:\n"
                         "  sudo -E /usr/bin/env \"PATH=$PATH\" " << oneLine(n > 0 ? std::string(self, size_t(n)) : argv[0]) << " ...\n";
        }
    } catch (const std::exception& e) {
        problem = e.what();
        std::cerr << "rssixonly: " << oneLine(problem) << "\n";
    }
    Verdict v;
    v.unchecked.push_back(problem);
    out.write(v, nullptr, nullptr);
    return 2;
}
