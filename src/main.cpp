// SPDX-License-Identifier: GPL-3.0-or-later
#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>

#include "dns.hpp"
#include "run.hpp"

namespace {

using namespace six;

constexpr const char* kUsage = R"(usage: rssixonly [options] -- command [args...]

Runs the command twice, first normally and then with no IPv4 network, and
reports which of its connections depend on IPv4.

options:
  --once               skip the normal run
  --for SECONDS        stop the command after this long (for servers)
  --no-loopback4       remove 127.0.0.1 in the second run too
  --ignore WHAT        do not report a name, an address or a :port (repeatable)
  --connect-to N=A:P   send connections for name N to address A, port P
  --dns ADDR           ask this resolver instead of the one in /etc/resolv.conf
  --version, --help

exit code:
  0  outside connections or server ports were seen, none depends on IPv4
  1  at least one IPv4 dependency
  2  could not check
)";

struct Usage : std::runtime_error {
    using std::runtime_error::runtime_error;
};

Addr parseTarget(const std::string& s) {
    auto c = s.rfind(':');
    if (c == std::string::npos) throw Usage("expected ADDRESS:PORT, got " + s);
    std::string host = s.substr(0, c);
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    char* end = nullptr;
    unsigned long port = std::strtoul(s.c_str() + c + 1, &end, 10);
    auto a = Addr::parse(host, uint16_t(port));
    if (!a || *end || port == 0 || port > 65535) throw Usage("expected ADDRESS:PORT, got " + s);
    return *a;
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
        std::ofstream r(resolv());
        r << "nameserver " << kGate6 << "\n";
        std::ifstream f("/etc/resolv.conf");
        for (std::string line; std::getline(f, line);)
            if (line.starts_with("search") || line.starts_with("domain") || line.starts_with("options")) r << line << "\n";
        std::ifstream n("/etc/nsswitch.conf");
        if (n) {
            haveNss_ = true;
            std::ofstream w(dir_ + "/nsswitch.conf");
            for (std::string line; std::getline(n, line);) w << (line.starts_with("hosts:") ? "hosts: files dns" : line) << "\n";
        }
    }
    // The machine's own name has to lead to an address that exists inside the run.
    std::string hosts(bool ipv4) {
        char own[256] = {};
        std::ifstream f("/etc/hosts");
        if (!f || gethostname(own, sizeof own - 1) != 0) return "";
        std::ofstream w(dir_ + "/hosts");
        for (std::string line; std::getline(f, line);) {
            std::istringstream in(line.substr(0, line.find('#')));
            std::string ip, name, rest;
            in >> ip;
            while (in >> name)
                if (name != own || name == "localhost") rest += " " + name;
            if (!rest.empty()) w << ip << rest << "\n";
        }
        if (std::string(own) != "localhost") {
            w << kApp6 << " " << own << "\n";
            if (ipv4) w << kApp4 << " " << own << "\n";
        }
        return dir_ + "/hosts";
    }
    ~Files() {
        unlink((dir_ + "/hosts").c_str());
        unlink(resolv().c_str());
        unlink((dir_ + "/nsswitch.conf").c_str());
        rmdir(dir_.c_str());
    }
    std::string resolv() const { return dir_ + "/resolv.conf"; }
    std::string nss() const { return haveNss_ ? dir_ + "/nsswitch.conf" : ""; }

private:
    std::string dir_;
    bool haveNss_ = false;
};

const char* protoName(Proto p) { return p == Proto::Udp ? "udp" : "tcp"; }

void report(const Verdict& v) {
    std::fflush(stdout);
    auto& o = std::cerr;
    o << "\n";
    for (auto& f : v.findings) {
        o << title(f.kind) << ": " << f.target << " (" << protoName(f.proto) << ")\n";
        o << "    " << f.who << (f.count > 1 ? ", " + std::to_string(f.count) + " times" : "") << "\n";
        o << "    " << f.evidence << "\n";
    }
    for (auto& n : v.notes) o << "note: " << n << "\n";
    switch (v.code()) {
        case 0: o << "rssixonly: no IPv4 dependency in what this run did\n"; break;
        case 1:
            o << "rssixonly: " << v.findings.size() << (v.findings.size() == 1 ? " IPv4 dependency\n" : " IPv4 dependencies\n");
            for (auto& u : v.unchecked) o << "  also: " << u << "\n";
            break;
        default:
            o << "rssixonly: could not check\n";
            for (auto& u : v.unchecked) o << "  " << u << "\n";
    }
    if (std::getenv("GITHUB_ACTIONS")) {
        for (auto& f : v.findings) std::cout << "::warning title=" << title(f.kind) << "::" << f.target << " - " << f.who << ". " << f.evidence << "\n";
        std::cout.flush();
    }
}

int real(int argc, char** argv) {
    RunOptions o;
    Context ctx;
    bool once = false, loopback4 = true;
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
        else if (a == "--no-loopback4") loopback4 = false;
        else if (a == "--for") {
            o.stopAfter = std::atoi(value(a).c_str());
            if (o.stopAfter <= 0) throw Usage("--for needs a number of seconds");
        } else if (a == "--ignore") ctx.ignore.insert(value(a));
        else if (a == "--dns") {
            std::string d = value(a);
            auto plain = Addr::parse(d, 53);
            o.resolvers = {plain ? *plain : parseTarget(d)};
        } else if (a == "--connect-to") {
            std::string s = value(a);
            auto eq = s.find('=');
            if (eq == std::string::npos) throw Usage("--connect-to needs NAME=ADDRESS:PORT");
            o.connectTo[s.substr(0, eq)] = parseTarget(s.substr(eq + 1));
        } else if (a.starts_with("-")) throw Usage("unknown option " + a);
        else break;
    }
    o.sandbox.command.assign(argv + i, argv + argc);
    if (o.sandbox.command.empty()) throw Usage("no command given");

    signal(SIGINT, SIG_IGN);  // the command gets it, and the report still comes out
    signal(SIGPIPE, SIG_IGN);

    Files files;
    o.sandbox.resolvConf = files.resolv();
    o.sandbox.nsswitch = files.nss();
    std::optional<Run> normal;
    if (!once) {
        std::cerr << "rssixonly: normal run\n";
        o.sandbox.ipv4 = true;
        o.sandbox.hosts = files.hosts(true);
        normal = runCommand(o);
        if (normal->exitCode != 0 && !normal->stopped)
            std::cerr << "rssixonly: the command already fails in the normal run (exit " << normal->exitCode << ")\n";
    }
    std::cerr << "rssixonly: run without IPv4\n";
    o.sandbox.ipv4 = false;
    o.sandbox.hosts = files.hosts(false);
    o.sandbox.loopback4 = loopback4;
    Run six = runCommand(o);

    ctx.hostsFile = hostsFile();
    const Run* n = normal ? &*normal : nullptr;
    for (auto& name : namesToCheck(n, six)) {
        Known k;
        if (auto a = dns::ask(o.resolvers[0], name, dns::kA)) k.hasA = !a->empty();
        if (auto a = dns::ask(o.resolvers[0], name, dns::kAaaa)) k.hasAaaa = !a->empty();
        ctx.known[name] = k;
    }
    Verdict v = judge(n, six, ctx);
    if (six.exitCode == 126 || six.exitCode == 127)
        v.unchecked.insert(v.unchecked.begin(), "The command could not be started.");
    report(v);
    return v.code();
}

}  // namespace

int main(int argc, char** argv) {
    try {
        return real(argc, argv);
    } catch (const Usage& e) {
        std::cerr << "rssixonly: " << e.what() << "\n\n" << kUsage;
    } catch (const SetupError& e) {
        std::cerr << "rssixonly: could not check: " << e.what() << "\n";
        if (geteuid() != 0) std::cerr << "  If this system blocks unprivileged user namespaces, run it with sudo.\n";
    } catch (const std::exception& e) {
        std::cerr << "rssixonly: " << e.what() << "\n";
    }
    return 2;
}
