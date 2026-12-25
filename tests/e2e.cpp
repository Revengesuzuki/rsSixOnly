// SPDX-License-Identifier: GPL-3.0-or-later
// Runs the real program against a DNS server and an echo server of its own.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "dns.hpp"
#include "netlink.hpp"

using six::Addr;

static int bound(int type, uint16_t& port, const char* ip = "127.0.0.1") {
    auto a = *Addr::parse(ip, port);
    int fd = socket(a.v6 ? AF_INET6 : AF_INET, type | SOCK_CLOEXEC, 0);
    sockaddr_storage ss;
    socklen_t n = a.to(ss);
    if (bind(fd, reinterpret_cast<sockaddr*>(&ss), n)) return -1;
    n = sizeof ss;
    getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &n);
    port = Addr::from(ss, n)->port;
    if (type == SOCK_STREAM) listen(fd, 16);
    return fd;
}

static void dnsServer(int fd) {
    const std::map<std::pair<std::string, int>, std::string> zone{
        {{"dual.test", 1}, "198.51.100.7"}, {{"dual.test", 28}, "2001:db8:5::7"},
        {{"four.test", 1}, "198.51.100.8"}, {{"six.test", 28}, "2001:db8:5::9"},
        {{"real.test", 1}, "198.51.100.17"}, {{"real.test", 28}, "2001:db8:5::17"},
        {{"closed.test", 1}, "198.51.100.17"}, {{"closed.test", 28}, "2001:db8:5::18"},
        {{"silent.test", 1}, "198.51.100.17"}, {{"silent.test", 28}, "2001:db8:5::19"}};
    for (;;) {
        uint8_t b[1500];
        sockaddr_storage p;
        socklen_t pl = sizeof p;
        ssize_t n = recvfrom(fd, b, sizeof b, 0, reinterpret_cast<sockaddr*>(&p), &pl);
        if (n < 12) continue;
        auto q = six::dns::parse({b, size_t(n)});
        if (!q) continue;
        auto r = six::dns::question(q->id, q->name, q->type);
        r[2] = 0x81;
        r[3] = 0x80;
        if (auto it = zone.find({q->name, q->type}); it != zone.end()) {
            auto a = *Addr::parse(it->second);
            uint8_t len = a.v6 ? 16 : 4;
            r[7] = 1;
            for (int x : {0xc0, 12, 0, int(q->type), 0, 1, 0, 0, 0, 60, 0, int(len)}) r.push_back(uint8_t(x));
            r.insert(r.end(), a.ip.begin(), a.ip.begin() + len);
        } else if (!q->name.ends_with(".test")) {
            r[3] |= 3;
        }
        sendto(fd, r.data(), r.size(), 0, reinterpret_cast<sockaddr*>(&p), pl);
    }
}

static void echoServer(int fd) {
    for (;;) {
        int c = accept(fd, nullptr, nullptr);
        std::thread([c] {
            char b[4096];
            for (ssize_t n; (n = recv(c, b, sizeof b, 0)) > 0;)
                if (send(c, b, size_t(n), MSG_NOSIGNAL) != n) break;
            close(c);
        }).detach();
    }
}

struct Result {
    int code;
    std::string out;
};

static Result run(std::vector<std::string> args) {
    int p[2];
    if (pipe(p)) return {-1, ""};
    pid_t pid = fork();
    if (pid == 0) {
        alarm(60);
        dup2(open("/dev/null", O_RDONLY), 0);
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        unsetenv("GITHUB_ACTIONS");
        std::vector<char*> v;
        for (auto& a : args) v.push_back(a.data());
        v.push_back(nullptr);
        execv(v[0], v.data());
        _exit(99);
    }
    close(p[1]);
    Result r{};
    char b[4096];
    for (ssize_t n; (n = read(p[0], b, sizeof b)) > 0;) r.out.append(b, size_t(n));
    close(p[0]);
    int st;
    waitpid(pid, &st, 0);
    r.code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return r;
}

int main(int argc, char** argv) {
    if (argc < 3) return 64;
    const std::string tool = argv[1], probe = argv[2];
    if (int fd = socket(AF_INET6, SOCK_STREAM, 0); fd < 0) return std::puts("no IPv6 in this kernel, skipped"), 77;
    else close(fd);
    // As root, a network of our own holds real servers on both kinds of address.
    bool real = geteuid() == 0 && unshare(CLONE_NEWNET | CLONE_NEWNS) == 0;
    uint16_t dnsPort = 0, echoPort = 0, port = 7007;
    if (real) {
        six::nl::up("lo");
        for (auto ip : {"198.51.100.17", "2001:db8:5::17", "2001:db8:5::18", "2001:db8:5::19"}) six::nl::address("lo", *Addr::parse(ip), ip[0] == '2' ? 128 : 32);
        for (auto ip : {"198.51.100.17", "2001:db8:5::17"}) std::thread(echoServer, bound(SOCK_STREAM, port, ip)).detach();
    }
    std::string hosts;
    if (real) {
        char dir[] = "/tmp/e2e.XXXXXX", own[256] = {};
        gethostname(own, sizeof own - 1);
        hosts = std::string(mkdtemp(dir)) + "/hosts";
        std::ofstream(hosts) << "127.0.0.1 localhost\n::1 localhost\n127.0.1.1 " << own << "\n";
        chmod(dir, 0755);
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);
        if (mount(hosts.c_str(), "/etc/hosts", nullptr, MS_BIND, nullptr)) std::perror("mounting /etc/hosts");
    }
    if (real) {
        // A full queue that nobody empties: new connections get no answer at all.
        int full = bound(SOCK_STREAM, port, "2001:db8:5::19");
        listen(full, 0);
        sockaddr_storage ss;
        socklen_t n = Addr::parse("2001:db8:5::19", port)->to(ss);
        for (int i = 0; i < 3; ++i) (void)!connect(socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), reinterpret_cast<sockaddr*>(&ss), n);
    }
    std::thread(dnsServer, bound(SOCK_DGRAM, dnsPort)).detach();
    std::thread(echoServer, bound(SOCK_STREAM, echoPort)).detach();
    std::string dns = "127.0.0.1:" + std::to_string(dnsPort), echoOnly = std::to_string(echoPort), echo = "127.0.0.1:" + echoOnly;

    struct Case {
        std::vector<std::string> options, command;
        int code;
        std::string has, hasNot;
    };
    const std::string none = "IPv4 dependenc", kFine = "no IPv4 dependency";
    std::vector<Case> cases{
        {{}, {"any", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"once", "dual.test", "/tmp/rssixonly.probe"}, 2, "Only the normal run used the network", "IPv4 dependency"},
        {{"--once"}, {"any", "six.test"}, 0, kFine, ""},
        {{}, {"ask4", "dual.test"}, 1, "never looked up: dual.test:7007", "fails in the normal run"},
        {{}, {"use4", "dual.test"}, 1, "known but not tried: dual.test:7007", "fails in the normal run"},
        {{}, {"any", "four.test"}, 1, "no IPv6 address: four.test:7007", ""},
        {{"--ignore", "four.test"}, {"any", "four.test"}, 2, "could not check", "Destination has"},
        {{"--ignore", ":7007"}, {"ask4", "dual.test"}, 2, "could not check", "never looked up"},
        {{}, {"udp4", "dual.test"}, 1, "never looked up: dual.test:7007 (udp)", ""},
        {{}, {"udp-any", "dual.test"}, 0, kFine, ""},
        {{"--once"}, {"direct", "8.8.8.8"}, 1, "used directly: 8.8.8.8:7007", ""},
        {{"--once"}, {"mapped", "8.8.8.8"}, 1, "used directly: 8.8.8.8:7007", ""},
        {{"--once"}, {"direct", "192.0.2.1"}, 2, "no real network uses", "used directly"},
        {{}, {"udp-connect", "8.8.8.8"}, 2, "but sent nothing", "used directly"},
        {{}, {"udp-connect", "8.8.8.8", "send"}, 1, "used directly: 8.8.8.8:7007 (udp)", "sent nothing"},
        {{}, {"udp-connect", "2001:db8::1"}, 2, "nothing to check", ""},
        {{}, {"udp-connect", "2001:db8::1", "send"}, 0, kFine, ""},
        {{}, {"listen4"}, 1, "Listens on IPv4 only: port 7008", ""},
        {{}, {"listen4-config"}, 1, "the program opened no port", ""},
        {{}, {"listen-any-port"}, 2, "different in each run", "Listens on IPv4 only"},
        {{}, {"listen4-check6"}, 1, "Listens on IPv4 only: port 7008", ""},
        {{}, {"dns4"}, 1, "Name server asked over IPv4 only", "fails in the normal run"},
        {{}, {"listen6"}, 0, kFine, ""},
        {{}, {"listen46"}, 0, kFine, ""},
        {{"--for", "1"}, {"serve"}, 0, kFine, "failed"},
        {{}, {"loopback"}, 2, "only talked to this machine itself", ""},
        {{}, {"names"}, 2, "nothing to check", "only without IPv4"},
        {{}, {"nothing"}, 2, "neither TCP nor UDP", ""},
        {{}, {"fail6"}, 2, "only without IPv4", ""},
        {{}, {"exit", "3"}, 2, "already fails in the normal run (exit 3)", ""},
        {{}, {"exit", "127"}, 2, "nothing to check", "could not be started"},
        {{"--", "/no/such/command"}, {}, 2, "could not be started", ""},
        {{}, {"kill-group"}, 2, "already fails in the normal run (exit 143)", ""},
        {{}, {"leave"}, 2, "nothing to check", ""},
        {{}, {"local", echoOnly}, 2, "already fails in the normal run", "service answered"},
        {{"--host-port", echoOnly}, {"local", echoOnly}, 2, "service answered", "fails in the normal run"},
        {{"--host-port", echoOnly, "--no-loopback4"}, {"local", echoOnly}, 2, "only without IPv4", ""},
        {{"--host-port", "1"}, {"nothing"}, 2, "nothing on this machine listens", "normal run"},
        {{"--json", "/proc/self/fd/2"}, {"ask4", "dual.test"}, 1, "\"kind\": \"ipv6-never-looked-up\", \"target\": \"dual.test:7007\"", ""},
        {{"--json", "/proc/self/fd/2", "--host-port", "1"}, {"nothing"}, 2, "\"result\": \"could-not-check\"", ""},
        {{"--json", "/no/such/place"}, {"nothing"}, 2, "cannot write", "normal run"},
    };
    if (real) {
        // The relay reaches these over the machine's own network.
        cases.push_back({{}, {"any", "real.test"}, 0, kFine, "note:"});
        cases.push_back({{}, {"ask4", "real.test"}, 1, "never looked up: real.test:7007", "fails in the normal run"});
        cases.push_back({{}, {"any", "closed.test"}, 1, "refuses IPv6: closed.test:7007", "note:"});
        if (!getenv("SUDO_UID"))  // under sudo the command is not root and may not do this
            cases.push_back({{}, {"raw"}, 2, "probe sent packets without TCP or UDP", "used directly"}),
            cases.push_back({{}, {"raw", "must"}, 1, "used directly: 8.8.8.8", "TCP or UDP"});
        cases.push_back({{}, {"own-name"}, 2, "nothing to check", "only without IPv4"});
        cases.push_back({{}, {"any", "silent.test"}, 0, "used the IPv4 address", "fails in the normal run"});
    }
    int bad = 0;
    for (auto& c : cases) {
        std::vector<std::string> a{tool, "--dns", dns};
        for (auto n : {"dual.test", "four.test", "six.test"}) a.insert(a.end(), {"--connect-to", std::string(n) + "=" + echo});
        a.insert(a.end(), c.options.begin(), c.options.end());
        a.insert(a.end(), {"--", probe});
        a.insert(a.end(), c.command.begin(), c.command.end());
        auto r = run(a);
        bool ok = r.code == c.code && r.out.find(c.has) != std::string::npos && (c.hasNot.empty() || r.out.find(c.hasNot) == std::string::npos);
        std::string label;
        for (auto& s : c.options) label += s + " ";
        for (auto& s : c.command) label += s + " ";
        std::printf("%s %s\n", ok ? "ok  " : "FAIL", label.c_str());
        if (!ok) std::printf("  expected %d \"%s\", got %d:\n%s\n", c.code, c.has.c_str(), r.code, r.out.c_str()), ++bad;
        std::fflush(stdout);
    }
    if (real) unlink(hosts.c_str()), rmdir(hosts.substr(0, hosts.rfind('/')).c_str());
    std::printf("%zu cases, %d failed\n", cases.size(), bad);
    std::fflush(stdout);
    _exit(bad ? 1 : 0);  // the server threads never end
}
