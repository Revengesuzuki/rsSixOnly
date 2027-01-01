// SPDX-License-Identifier: GPL-3.0-or-later
// Runs the real program against a DNS server and an echo server of its own.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pty.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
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

static std::vector<uint8_t> dnsAnswer(std::span<const uint8_t> packet) {
    static const std::map<std::pair<std::string, int>, std::string> zone{
        {{"dual.test", 1}, "198.51.100.7"}, {{"dual.test", 28}, "2001:db8:5::7"},
        {{"four.test", 1}, "198.51.100.8"}, {{"six.test", 28}, "2001:db8:5::9"},
        {{"real.test", 1}, "198.51.100.17"}, {{"real.test", 28}, "2001:db8:5::17"},
        {{"closed.test", 1}, "198.51.100.17"}, {{"closed.test", 28}, "2001:db8:5::18"},
        {{"silent.test", 1}, "198.51.100.17"}, {{"silent.test", 28}, "2001:db8:5::19"},
        {{"inside.lab.test", 1}, "198.51.100.17"}, {{"inside.lab.test", 28}, "2001:db8:5::17"},
        {{"broken.test", 1}, "198.51.100.9"}, {{"long.test", 1}, "198.51.100.10"},
        {{"gate.test", 1}, "198.51.100.17"}, {{"private.test", 1}, "10.1.2.3"}};
    auto q = six::dns::parse(packet);
    if (!q) return {};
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
    } else if (q->name == "broken.test") {
        r[3] |= 2;  // SERVFAIL
    } else if (q->name == "long.test") {
        r[2] |= 2;  // does not fit
    }
    return r;
}

static void dnsServer(int fd, int delay = 0) {
    for (;;) {
        uint8_t b[1500];
        sockaddr_storage p;
        socklen_t pl = sizeof p;
        ssize_t n = recvfrom(fd, b, sizeof b, 0, reinterpret_cast<sockaddr*>(&p), &pl);
        if (n <= 0) continue;
        auto r = dnsAnswer({b, size_t(n)});
        sleep(unsigned(delay));
        if (!r.empty()) sendto(fd, r.data(), r.size(), 0, reinterpret_cast<sockaddr*>(&p), pl);
    }
}

// Refuses every question.
static void refusesOverTcp(int fd) {
    for (;;) {
        int c = accept(fd, nullptr, nullptr);
        uint8_t l[2], b[1500];
        while (recv(c, l, 2, MSG_WAITALL) == 2) {
            size_t n = std::min<size_t>(sizeof b, size_t(l[0] << 8 | l[1]));
            if (recv(c, b, n, MSG_WAITALL) != ssize_t(n) || n < 12) break;
            b[2] |= 0x80, b[3] = 0x85;
            (void)!send(c, l, 2, MSG_NOSIGNAL);
            (void)!send(c, b, n, MSG_NOSIGNAL);
        }
        close(c);
    }
}

// Waits for two questions and sends both answers in one piece.
static void dnsOverTcp(int fd) {
    for (;;) {
        int c = accept(fd, nullptr, nullptr);
        std::vector<uint8_t> out;
        for (int i = 0; i < 2; ++i) {
            uint8_t l[2], b[1500];
            if (recv(c, l, 2, MSG_WAITALL) != 2) break;
            size_t n = std::min<size_t>(sizeof b, size_t(l[0] << 8 | l[1]));
            if (recv(c, b, n, MSG_WAITALL) != ssize_t(n)) break;
            auto r = dnsAnswer({b, n});
            out.push_back(uint8_t(r.size() >> 8));
            out.push_back(uint8_t(r.size()));
            out.insert(out.end(), r.begin(), r.end());
        }
        (void)!send(c, out.data(), out.size(), MSG_NOSIGNAL);
        close(c);
    }
}

static void echoServer(int fd) {
    for (;;) {
        int c = accept(fd, nullptr, nullptr);
        std::thread([c] {
            char b[4096];
            for (ssize_t n; (n = recv(c, b, sizeof b, 0)) > 0;) {
                if (std::string_view(b, size_t(n)) == "reset") {
                    linger l{1, 0};
                    setsockopt(c, SOL_SOCKET, SO_LINGER, &l, sizeof l);
                    break;
                }
                if (std::string_view(b, size_t(n)).starts_with("close")) break;
                if (send(c, b, size_t(n), MSG_NOSIGNAL) != n) break;
            }
            close(c);
        }).detach();
    }
}

// What rsSixOnly leaves in /tmp.
static std::set<std::string> leftBehind() {
    std::set<std::string> out;
    for (auto& e : std::filesystem::directory_iterator("/tmp"))
        if (auto name = e.path().filename().string(); name.starts_with("rssixonly.") && name != "rssixonly.probe") out.insert(name);
    return out;
}

struct Result {
    int code;
    std::string out;
    double cpu;  // seconds, with everything that was started
};

struct How {
    int sig = 0;                // sent to the program each time cue appears in the output
    const char* cue = "ready";
    bool terminal = false;      // Ctrl-C is pressed on a terminal instead
    const char* summary = nullptr;
    rlim_t files = 256;         // see "many"
    bool confined = false;      // where a normal user may not create a network
};

static void confine() {
    const auto uid = geteuid(), gid = getegid();
    auto put = [](const char* path, const std::string& text) { std::ofstream(path) << text; };
    if (unshare(CLONE_NEWUSER)) return;
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "1000 " + std::to_string(uid) + " 1");
    put("/proc/self/gid_map", "1000 " + std::to_string(gid) + " 1");
    put("/proc/sys/user/max_user_namespaces", "0");  // counts for this namespace only
}

static Result run(std::vector<std::string> args, How how = {}) {
    int p[2] = {-1, -1};
    if (!how.terminal && pipe(p)) return {-1, "", 0};
    pid_t pid = how.terminal ? forkpty(p, nullptr, nullptr, nullptr) : fork();
    if (pid == 0) {
        alarm(60);
        // Opened first: the confined user may not get into a private home directory.
        int program = open(args[0].c_str(), O_PATH | O_CLOEXEC);
        if (!how.terminal) {
            dup2(open("/dev/null", O_RDONLY), 0);
            dup2(p[1], 1);
            dup2(p[1], 2);
            close(p[0]);
            close(p[1]);
        }
        unsetenv("GITHUB_ACTIONS");
        if (how.summary) setenv("GITHUB_ACTIONS", "true", 1), setenv("GITHUB_STEP_SUMMARY", how.summary, 1);
        signal(SIGINT, SIG_DFL);
        rlimit l;
        getrlimit(RLIMIT_NOFILE, &l);
        l.rlim_cur = how.files;
        setrlimit(RLIMIT_NOFILE, &l);
        if (how.confined) unsetenv("SUDO_UID"), confine();
        std::vector<char*> v;
        for (auto& a : args) v.push_back(a.data());
        v.push_back(nullptr);
        fexecve(program, v.data(), environ);
        _exit(99);
    }
    if (!how.terminal) close(p[1]);
    Result r{};
    char b[4096];
    for (ssize_t n; (n = read(p[0], b, sizeof b)) > 0;) {
        size_t old = r.out.size();
        r.out.append(b, size_t(n));
        if (how.sig && r.out.find(how.cue, old) != std::string::npos) how.terminal ? void(!write(p[0], "\3", 1)) : void(kill(pid, how.sig));
    }
    close(p[0]);
    int st;
    rusage u{};
    wait4(pid, &st, 0, &u);
    r.cpu = double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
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
        std::ofstream("/proc/sys/net/ipv4/ping_group_range") << "0 2147483647";
        std::ofstream("/proc/sys/net/ipv4/ip_unprivileged_port_start") << "80";
        for (auto ip : {"198.51.100.17", "198.51.100.18", "198.51.100.19", "198.51.100.20", "198.51.100.21", "2001:db8:5::17", "2001:db8:5::18", "2001:db8:5::19"}) six::nl::address("lo", *Addr::parse(ip), ip[0] == '2' ? 128 : 32);
        six::nl::address("lo", *Addr::parse("fe80::17"), 64);
        for (auto ip : {"198.51.100.17", "2001:db8:5::17"}) std::thread(echoServer, bound(SOCK_STREAM, port, ip)).detach();
    }
    std::string hosts, resolv;
    const auto before = leftBehind();
    if (real) {
        char dir[] = "/tmp/e2e.XXXXXX", own[256] = {};
        gethostname(own, sizeof own - 1);
        hosts = std::string(mkdtemp(dir)) + "/hosts";
        std::ofstream(hosts) << "127.0.0.1 localhost\n::1 localhost\n8.8.8.8 listed.test # a comment\n127.0.1.1 " << own << "\n";
        chmod(dir, 0755);
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);
        if (mount(hosts.c_str(), "/etc/hosts", nullptr, MS_BIND, nullptr)) std::perror("mounting /etc/hosts");
        std::ofstream(resolv = hosts + ".resolv") << "# nameserver 192.0.2.1\nsearch lab.test\nnameserver 198.51.100.18\nnameserver 198.51.100.19\nnameserver 198.51.100.17\n";
        char target[4096];
        if (!realpath("/etc/resolv.conf", target) || mount(resolv.c_str(), target, nullptr, MS_BIND, nullptr)) std::perror("mounting /etc/resolv.conf");
        uint16_t p53 = 53;
        std::thread(dnsServer, bound(SOCK_DGRAM, p53, "198.51.100.17"), 0).detach();
        std::thread(dnsServer, bound(SOCK_DGRAM, p53, "198.51.100.21"), 2).detach();
        std::thread(dnsServer, bound(SOCK_DGRAM, p53, "fe80::17%lo"), 0).detach();
        std::thread(dnsOverTcp, bound(SOCK_STREAM, p53, "198.51.100.17")).detach();
        std::thread(refusesOverTcp, bound(SOCK_STREAM, p53, "198.51.100.19")).detach();
        bound(SOCK_DGRAM, p53, "198.51.100.18");  // never answers
        for (auto ip : {"198.51.100.19", "198.51.100.20"}) std::thread([fd = bound(SOCK_DGRAM, p53, ip), refuses = ip[12] == '9'] {
            for (;;) {
                uint8_t b[1500];
                sockaddr_storage p;
                socklen_t pl = sizeof p;
                ssize_t n = recvfrom(fd, b, sizeof b, 0, reinterpret_cast<sockaddr*>(&p), &pl);
                if (n < 12) continue;
                b[2] |= 0x80, b[3] = refuses ? 5 : 0, b[11] = 0;  // the other one has nothing to say
                sendto(fd, b, size_t(n), 0, reinterpret_cast<sockaddr*>(&p), pl);
            }
        }).detach();
    }
    if (real) {
        // A full queue that nobody empties: new connections get no answer at all.
        // The kernel can take a moment to add the route to a new address.
        int full = bound(SOCK_STREAM, port, "2001:db8:5::19"), one = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        listen(full, 0);
        sockaddr_storage ss;
        socklen_t n = Addr::parse("2001:db8:5::19", port)->to(ss);
        for (int i = 0; i < 500 && connect(one, reinterpret_cast<sockaddr*>(&ss), n); ++i) usleep(10000);
    }
    std::thread(dnsServer, bound(SOCK_DGRAM, dnsPort), 0).detach();
    std::thread(dnsOverTcp, bound(SOCK_STREAM, dnsPort)).detach();
    std::thread(echoServer, bound(SOCK_STREAM, echoPort)).detach();
    std::string dns = "127.0.0.1:" + std::to_string(dnsPort), echoOnly = std::to_string(echoPort), echo = "127.0.0.1:" + echoOnly;

    struct Case {
        std::vector<std::string> options, command;
        int code;
        std::string has, hasNot;
        How how{};
    };
    const std::string none = "IPv4 dependenc", kFine = "no IPv4 dependency";
    std::vector<Case> cases{
        {{}, {"any", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"once", "dual.test", "/tmp/rssixonly.probe"}, 2, "Only the normal run used the network", "IPv4 dependency"},
        {{"--once"}, {"any", "six.test"}, 0, kFine, ""},
        {{}, {"ask4", "dual.test"}, 1, "never looked up: dual.test:7007", "fails in the normal run"},
        {{"--once"}, {"ask4", "dual.test"}, 1, "The name does have an AAAA record", "normal run\n"},
        {{}, {"use4", "dual.test"}, 1, "known but not tried: dual.test:7007", "fails in the normal run"},
        {{}, {"any", "four.test"}, 1, "no IPv6 address: four.test:7007", ""},
        {{}, {"tcp-dns", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"strict-dns", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"any", "broken.test"}, 1, "no usable answer about an AAAA record", "has no AAAA"},
        {{}, {"ask4", "long.test"}, 1, "never looked up: long.test:7007", "has no AAAA"},
        {{}, {"many", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"bulk", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"own-dns", "8.8.8.8"}, 1, "used directly: 8.8.8.8:53 (udp)", "fails in the normal run"},
        {{}, {"own-dns", "8.8.8.8", "tcp"}, 1, "used directly: 8.8.8.8:53 (tcp)", "fails in the normal run"},
        {{}, {"own-dns", "2001:4860:4860::8888"}, 0, kFine, "fails in the normal run"},
        {{}, {"own-dns", "2001:4860:4860::8888", "tcp"}, 0, kFine, "fails in the normal run"},
        {{}, {"bad-socket"}, 0, kFine, ""},
        {{}, {"killed"}, 0, kFine, ""},
        {{"--ignore", "four.test"}, {"any", "four.test"}, 2, "except perhaps what --ignore hides", "Destination has"},
        {{"--ignore", "Four.Test."}, {"any", "four.test"}, 2, "except perhaps what --ignore hides", "Destination has"},
        {{}, {"reset", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"closed", "dual.test"}, 0, kFine, "fails in the normal run"},
        {{}, {"scan"}, 2, "contacted more than 1024 addresses", "IPv4 dependenc"},
        {{}, {"scan", "53"}, 2, "contacted more than 1024 addresses", "IPv4 dependenc"},
        {{"--dns", "127.0.0.1:1"}, {"any", "dual.test"}, 2, "only asked the name server", ""},
        {{}, {"thread", "dual.test"}, 1, "never looked up: dual.test:7007", "could not be inspected"},
        {{}, {"messages", "::ffff:8.8.8.8"}, 1, "used directly: 8.8.8.8:7007 (udp)", ""},
        {{}, {"messages", "::1", "::ffff:8.8.8.8"}, 1, "used directly: 8.8.8.8:7007 (udp)", ""},
        {{"--dns", "127.0.0.1:1"}, {"own-dns", "8.8.8.8"}, 1, "SERVFAIL", ""},
        {{"--ignore", ":7007"}, {"ask4", "dual.test"}, 2, "could not check", "never looked up"},
        {{}, {"udp4", "dual.test"}, 1, "never looked up: dual.test:7007 (udp)", ""},
        {{}, {"udp-any", "dual.test"}, 0, kFine, ""},
        {{"--once"}, {"direct", "8.8.8.8"}, 1, "used directly: 8.8.8.8:7007", ""},
        {{"--once"}, {"mapped", "8.8.8.8"}, 1, "used directly: 8.8.8.8:7007", ""},
        {{"--once"}, {"direct", "192.0.2.1"}, 2, "no real network uses", "used directly"},
        {{}, {"udp-connect", "8.8.8.8"}, 2, "but sent nothing", "used directly"},
        {{}, {"udp-connect", "8.8.8.8", "send"}, 1, "used directly: 8.8.8.8:7007 (udp)", "sent nothing"},
        {{}, {"udp-connect", "2001:db8::1"}, 2, "nothing to check", ""},
        {{}, {"udp-connect", "2001:db8::1", "send"}, 0, "does not pass UDP on", ""},
        {{}, {"listen4"}, 1, "Listens on IPv4 only: port 7008", ""},
        {{}, {"listen4-udp"}, 1, "Listens on IPv4 only: port 7008 (udp)", ""},
        {{}, {"unix"}, 2, "neither TCP nor UDP", "fails in the normal run"},
        {{}, {"listen4-config"}, 1, "the program opened no port", ""},
        {{}, {"listen4-config", "extra"}, 1, "Listens on IPv4 only: port 7008", ""},
        {{}, {"listen-any-port"}, 2, "different in each run", "Listens on IPv4 only"},
        {{}, {"listen4-check6"}, 1, "Listens on IPv4 only: port 7008", ""},
        {{}, {"listen4-taken"}, 0, kFine, "Listens on"},
        {{}, {"listen-link", "every4"}, 1, "over IPv6 only on a link-local address", "opened no port"},
        {{}, {"listen-link"}, 0, "on a link-local address only", "Listens on"},
        {{}, {"search", "4"}, 2, "with IPv4 broadcast only, port 7008", "dependency"},
        {{}, {"search", "6"}, 2, "only searched the local network", "opened no connection"},
        {{}, {"dns4"}, 1, "Name server asked over IPv4 only", "fails in the normal run"},
        {{"--once"}, {"dns4"}, 1, "Name server asked over IPv4 only", ""},
        {{}, {"listen6"}, 0, kFine, ""},
        {{}, {"listen46"}, 0, kFine, ""},
        {{"--for", "1"}, {"serve"}, 0, kFine, "failed"},
        {{}, {"serve"}, 0, kFine, "still running", {SIGINT}},
        {{"--once", "--for", "1"}, {"polite"}, 0, "cleaned up", ""},
        {{}, {"serve"}, 2, "interrupted", "run without IPv4", {SIGTERM}},
        {{}, {"serve"}, 0, kFine, "failed", {SIGINT, "ready", true}},
        {{"--for", "3"}, {"wait"}, 2, "could not check", "ready", {SIGINT, "run", false}},  // before the command starts
        {{"--for", "3"}, {"wait"}, 2, "could not check", "ready", {SIGINT, "run", true}},  // not during the last message, which the terminal would drop
        {{"--once"}, {"serve"}, 0, kFine, "", {SIGINT, "still running"}},  // after ten seconds
        {{"--for", "1"}, {"stubborn"}, 0, kFine, "failed"},
        {{"--for", "3"}, {"hang6"}, 2, "had to be stopped only without IPv4", ""},
        {{}, {"addrconfig"}, 1, "only with another IPv4 address: 127.0.0.1:7008 (tcp)", "fails in the normal run"},
        {{}, {"own-address"}, 1, "IPv4 address of this machine needed", "Files that"},
        {{}, {"own-address-ioctl"}, 1, "IPv4 address of this machine needed", "Files that"},
        {{}, {"loopback"}, 2, "only talked to this machine itself", ""},
        {{}, {"names"}, 2, "nothing to check", "only without IPv4"},
        {{}, {"nothing"}, 2, "neither TCP nor UDP", ""},
        {{}, {"fail6"}, 2, "only without IPv4", ""},
        {{}, {"fresh"}, 2, "neither TCP nor UDP", "fails in the normal run"},
        {{}, {"exit", "3"}, 2, "already fails in the normal run (exit 3)", ""},
        {{}, {"exit", "127"}, 2, "nothing to check", "could not be started"},
        {{"--", "/no/such/command"}, {}, 2, "could not be started", "(exit 126)"},
        {{"--", "/etc"}, {}, 2, "cannot run /etc: Permission denied\nrssixonly: the command already fails in the normal run (exit 126)", ""},
        {{"--", "sh", "-c", "test ! -e /etc/nsswitch.conf || grep '^hosts: files dns$' /etc/nsswitch.conf"}, {}, 2, "neither TCP nor UDP", "fails in the normal run"},
        {{}, {"nothing"}, 2, "sudo -E /usr/bin/env \"PATH=$PATH\" /", "the sandbox ended early", {.confined = true}},
        {{}, {"kill-group"}, 2, "already fails in the normal run (exit 143)", ""},
        {{}, {"leave"}, 2, "nothing to check", ""},
        {{}, {"local", echoOnly}, 2, "--host-port " + echoOnly + " lets the command reach it", "service answered"},
        {{"--host-port", echoOnly}, {"local", echoOnly, "3"}, 2, "already fails in the normal run (exit 3)", "lets the command reach it"},
        {{"--host-port", echoOnly}, {"local", echoOnly}, 2, "service answered", "fails in the normal run"},
        {{"--host-port", echoOnly, "--no-loopback4"}, {"local", echoOnly}, 1, "127.0.0.1 needed: 127.0.0.1:" + echoOnly, "could not check"},
        {{"--no-loopback4"}, {"loopback"}, 1, "Listens on IPv4 only: port 7008", "fails in the normal run"},
        {{"--no-loopback4"}, {"loopback-any-port"}, 1, "127.0.0.1 needed: 127.0.0.1", "fails in the normal run"},
        {{"--no-loopback4"}, {"loopback-client"}, 1, "127.0.0.1 needed: 127.0.0.1:7007", "fails in the normal run"},
        {{"--no-loopback4"}, {"loopback-both"}, 0, kFine, "fails in the normal run"},
        {{"--no-loopback4"}, {"loopback-missing"}, 0, kFine, ""},
        {{"--no-loopback4", "--for", "4"}, {"serve-all"}, 1, "127.0.0.1 needed: 127.0.0.1:7008", "leads nowhere"},
        {{"--no-loopback4"}, {"fail6"}, 2, "only without IPv4", ""},
        {{}, {"loopback-both"}, 2, "only talked to this machine itself", ""},
        {{"--host-port", "1"}, {"nothing"}, 2, "nothing on this machine listens", "normal run"},
        {{"--json", "/proc/self/fd/2"}, {"ask4", "dual.test"}, 1, "\"kind\": \"ipv6-never-looked-up\", \"target\": \"dual.test:7007\"", ""},
        {{"--json", "/proc/self/fd/2", "--host-port", "1"}, {"nothing"}, 2, "\"result\": \"could-not-check\"", ""},
        {{"--json", "/no/such/place"}, {"nothing"}, 2, "cannot write", "normal run"},
        {{"--for", "5m"}, {"nothing"}, 2, "whole number of seconds, got \"5m\"", "normal run"},
        {{"--for", "0"}, {"nothing"}, 2, "whole number of seconds", "normal run"},
        {{"--host-port", "http"}, {"nothing"}, 2, "needs a port number, got \"http\"", "normal run"},
        {{"--host-port", "65536"}, {"nothing"}, 2, "needs a port number", "normal run"},
        {{"--connect-to", "x"}, {"nothing"}, 2, "needs NAME=ADDRESS:PORT", "normal run"},
        {{"--dns", "resolver"}, {"nothing"}, 2, "needs an IP address", "normal run"},
        {{"--x\n::error::y"}, {"nothing"}, 2, "unknown option --x?::error::y", "\n::error"},
        {{"--nat64"}, {"any", "dual.test"}, 0, kFine, "with NAT64"},
        {{"--nat64"}, {"any", "four.test"}, 1, "With NAT64: no dependency there. The program used 64:ff9b::c633:6408, an address of the gateway.\nrssixonly: 1 IPv4 dependency, 0 with NAT64", "in the normal run"},
        {{"--nat64"}, {"ask4", "dual.test"}, 1, "With NAT64: a dependency there too.\n", "in the normal run"},
        {{"--nat64"}, {"use4", "four.test"}, 1, "no IPv6 address: four.test:7007 (tcp)\n    probe\n    The name resolves to 198.51.100.8 and has no AAAA record.\n    With NAT64: a dependency there too. The name also answered 64:ff9b::c633:6408, and only", "in the normal run"},
        {{"--nat64"}, {"direct", "8.8.8.8"}, 1, "1 with NAT64", ""},
        {{"--nat64"}, {"listen4"}, 1, "1 with NAT64", ""},
        {{"--nat64"}, {"listen46"}, 0, kFine, ""},
        {{"--nat64", "--once"}, {"first-four", "four.test", "8.8.8.8"}, 1, "Seen only on the network with NAT64.", ""},
        {{"--nat64"}, {"own-address"}, 1, "1 with NAT64", ""},
        {{"--nat64"}, {"fail6"}, 2, "The command also fails on a network with NAT64", ""},
        {{"--nat64"}, {"private", "private.test"}, 1, "With NAT64: a dependency there too. The name resolves to 10.1.2.3 only", ""},
        {{"--nat64-only"}, {"any", "four.test"}, 0, kFine, "in the normal run"},
        {{"--nat64-only"}, {"any", "dual.test"}, 0, kFine, "in the normal run"},
        {{"--nat64-only"}, {"use4", "four.test"}, 1, "known but not tried: four.test:7007", "in the normal run"},
        {{"--nat64-only"}, {"ask4", "four.test"}, 1, "never looked up: four.test:7007", "in the normal run"},
        {{"--nat64-only"}, {"tcp-dns", "four.test"}, 0, kFine, "in the normal run"},
        {{"--nat64-only"}, {"any", "broken.test"}, 0, "the relay could not reach it", ""},
        {{"--nat64"}, {"prefix", "8.8.8.8"}, 1, "With NAT64: no dependency there. The program used 64:ff9b::808:808", ""},
        {{"--nat64-only"}, {"private", "private.test"}, 1, "no IPv6 address: private.test:7007", ""},
        {{"--nat64-only", "--nat64"}, {"nothing"}, 2, "do not go together", "normal run"},
        {{"--json", "/proc/self/fd/2", "--nat64"}, {"any", "four.test"}, 1, "\"nat64\": false, \"nat64_evidence\": \"The program used 64", ""},
        {{"--broken-ipv6"}, {"hurry", "dual.test", "300"}, 0, "dual.test:7007, probe: It tried 2001:db8:5::7 and turned to IPv4 after 0.", "fails in the normal run"},
        {{"--broken-ipv6"}, {"hurry", "dual.test", "10500"}, 1, "Goes back to IPv4 late: dual.test:7007 (tcp)", "fails in the normal run"},
        {{"--broken-ipv6", "--for", "12"}, {"any", "dual.test"}, 1, "still waiting after 12 seconds. The program also got an IPv4 address for the name.\nnote: The command did not end there and was stopped.\nrssixonly: 1 connection does not cope with lost IPv6 packets", "in the normal run"},
        {{"--broken-ipv6", "--for", "3"}, {"any", "dual.test"}, 2, "Give it more time with --for", "Never goes back"},
        {{"--broken-ipv6", "--for", "12"}, {"any", "2001:db8:5::7"}, 1, "Never goes back to IPv4: [2001:db8:5::7]:7007", ""},
        {{"--broken-ipv6", "--for", "12"}, {"any", "six.test"}, 2, "six.test has no IPv4 address", "Never goes back"},
        {{"--broken-ipv6"}, {"any", "four.test"}, 2, "got no IPv6 address for any server", "in the normal run"},
        {{"--broken-ipv6"}, {"ask4", "dual.test"}, 0, "never tried IPv6", "in the normal run"},
        {{"--broken-ipv6"}, {"udp-any", "dual.test"}, 2, "no TCP connection", "in the normal run"},
        {{"--broken-ipv6"}, {"loopback-both"}, 2, "no TCP connection beyond this machine", "in the normal run"},
        {{"--broken-ipv6", "--ignore", "dual.test"}, {"hurry", "dual.test", "300"}, 2, "--ignore hides", "turned to"},
        {{"--broken-ipv6", "--once"}, {"hurry", "dual.test", "100", "3"}, 0, "0.1 seconds at most, 0.3 seconds in all", "normal run"},
        {{"--same-answers"}, {"answers", "same"}, 0, "the answers name the address that asked. That does not count as a difference.\nrssixonly: the same answers over IPv4 and IPv6", "normal run"},
        {{"--same-answers"}, {"answers", "greets"}, 0, "the same answers over IPv4 and IPv6", "note: "},
        {{"--same-answers"}, {"answers", "greets-otherwise"}, 1, "member\" over IPv4 and \"220 ready", ""},
        {{"--same-answers"}, {"answers", "denies"}, 1, "Answers differently over IPv6: port 7009 (tcp)\n    probe, 3 times\n    The answer begins with \"HTTP/1.1 200 OK\" over IPv4 and \"HTTP/1.1 403 Forbidden\" over IPv6.\nnote: ", ""},
        {{"--same-answers"}, {"answers", "cuts"}, 1, "The first line of the content that differs is \"name <address>\" over IPv4 and \"name 2001\" over IPv6.", ""},
        {{"--same-answers"}, {"answers", "header"}, 1, "Only the answer over IPv6 has the header x-secret.", ""},
        {{"--same-answers"}, {"answers", "hangs-up"}, 1, "Over IPv4 the server answered, and over IPv6 the server closed the connection without an answer.", ""},
        {{"--same-answers"}, {"answers", "only4"}, 1, "over IPv6 the connection was refused", ""},
        {{"--same-answers"}, {"answers", "only6"}, 1, "Over IPv4 the connection was refused", ""},
        {{"--same-answers"}, {"answers", "dies"}, 2, "The command ended while port 7009 was asked over IPv6.", ""},
        {{"--same-answers"}, {"answers", "inside"}, 2, "Let it listen on all addresses.", ""},
        {{"--same-answers"}, {"daemon"}, 2, "has to stay in the foreground", ""},
        {{"--same-answers"}, {"nothing"}, 2, "opened no TCP port that other machines can reach", ""},
        {{"--same-answers"}, {"answers", "endless"}, 0, "the same answers", ""},
        {{"--same-answers"}, {"answers", "shortens"}, 0, "the answers name the address that asked. That does not count as a difference.\nrssixonly: the same answers", ""},
        {{"--same-answers"}, {"answers", "hesitates"}, 0, "the same answers", ""},
        {{"--same-answers"}, {"answers", "hints"}, 1, "\"HTTP/1.1 200 OK\" over IPv4 and \"HTTP/1.1 403 Forbidden\" over IPv6.", ""},
        {{"--ask", "localhost:7009"}, {"answers", "inside"}, 2, "Port 7009 is open on 127.0.0.1 or ::1 alone.", "was asked"},
        {{"--ask", "HTTP://my.test:7009?b=1#top"}, {"answers", "same"}, 0, "port 7009, /?b=1, probe: the answers", "#"},
        {{"--ask", "ftp://localhost/"}, {"nothing"}, 2, "--ask needs an address such as", "run in which"},
        {{"--same-answers"}, {"answers", "missing"}, 0, "each answer was \"HTTP/1.1 404 Not Found\", so little was compared.", ""},
        {{"--same-answers"}, {"answers", "path"}, 0, "the same answers", ""},
        {{"--ask", "http://my.test:7009/a?b=1"}, {"answers", "path"}, 1, "port 7009, /a?b=1 (tcp)", ""},
        {{"--ask", "my.test:7009/a?b=1", "--ask", "my.test:7009", "--ignore", ":7009"}, {"answers", "path"}, 2, "besides what --ignore hides", ""},
        {{"--ask", "localhost:7010", "--for", "3"}, {"answers", "same"}, 2, "The command did not open port 7010, so nobody could ask there.", ""},
        {{"--ask", "https://localhost/"}, {"nothing"}, 2, "only over plain HTTP", "run in which"},
        {{"--ask", "localhost/" + std::string(8000, 'a')}, {"nothing"}, 2, "up to 8000 characters", "run in which"},
        {{"--ask", "localhost:7009/a b"}, {"nothing"}, 2, "--ask needs an address such as", "run in which"},
        {{"--same-answers", "--broken-ipv6"}, {"nothing"}, 2, "does not go together with --broken-ipv6\n", "run in which"},
        {{"--broken-ipv6", "--nat64"}, {"nothing"}, 2, "does not go together with --nat64\n", "normal run"},
        {{"--broken-ipv6", "--no-loopback4"}, {"nothing"}, 2, "does not go together with --no-loopback4\n", "normal run"},
        {{"--json", "/proc/self/fd/2", "--broken-ipv6"}, {"hurry", "dual.test", "300"}, 0, "\"result\": \"copes\"", "without_ipv4"},
        {{"--loop"}, {"nothing"}, 2, "unknown option --loop", "normal run"},
        {{"--version"}, {"nothing"}, 0, "rssixonly ", "normal run"},
        {{"--help"}, {"nothing"}, 0, "exit code:", "rssixonly: "},
    };
    {
        std::vector<std::string> many(80, "::1");  // in one call
        many.insert(many.begin(), "messages"), many.push_back("::ffff:8.8.8.8");
        cases.push_back({{}, many, 1, "used directly: 8.8.8.8:7007 (udp)", ""});
    }
    if (real) {
        // The relay reaches these over the machine's own network.
        cases.push_back({{}, {"any", "real.test"}, 0, kFine, "note:"});
        cases.push_back({{"--nat64-only"}, {"any", "gate.test"}, 0, kFine, "note:"});  // through the gateway
        cases.push_back({{"--nat64-only"}, {"prefix", "198.51.100.17"}, 0, kFine, "note:"});
        cases.push_back({{}, {"any", "inside"}, 0, kFine, "fails in the normal run"});  // needs the search domain
        cases.push_back({{"--connect-to", "real.test=[2001:db8:5::17]:7007"}, {"any", "real.test"}, 0, kFine, "note:"});
        cases.push_back({{"--connect-to", "real.test=[2001:db8:5::17]:7006"}, {"any", "real.test"}, 0, "the relay could not reach it", ""});
        cases.push_back({{}, {"ask4", "real.test"}, 1, "never looked up: real.test:7007", "fails in the normal run"});
        cases.push_back({{}, {"any", "closed.test"}, 1, "refuses IPv6: closed.test:7007", "note:"});
        if (!getenv("SUDO_UID"))  // under sudo the command is not root and may not do this
            cases.push_back({{}, {"raw"}, 2, "probe sent packets without TCP or UDP", "used directly"}),
            cases.push_back({{}, {"raw", "must"}, 1, "used directly: 8.8.8.8", "TCP or UDP"});
        cases.push_back({{}, {"low-port"}, 0, kFine, "fails in the normal run"});
        cases.push_back({{}, {"bind", "198.51.100.17"}, 1, "used directly: 198.51.100.17 (tcp)", ""});
        cases.push_back({{}, {"bind", "203.0.113.9"}, 2, "This machine has no such address", "used directly"});
        cases.push_back({{}, {"ask4", "listed.test"}, 1, "comes from /etc/hosts (listed.test)", ""});
        cases.push_back({{}, {"own-name"}, 2, "nothing to check", "only without IPv4"});
        cases.push_back({{}, {"any", "silent.test"}, 0, "used the IPv4 address", "fails in the normal run"});
    }
    if (int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP); fd >= 0) {  // where everybody may ping
        close(fd);
        cases.push_back({{}, {"ping"}, 1, "used directly: 8.8.8.8\n", "fails in the normal run"});
    }
    if (geteuid() == 0 && getenv("SUDO_UID") && std::atoi(getenv("SUDO_UID"))) cases.push_back({{}, {"caller"}, 2, "neither TCP nor UDP", "fails in the normal run"});
    const char *sudoUid = getenv("SUDO_UID"), *sudoGid = getenv("SUDO_GID");
    cases.push_back({{}, {"ids", sudoUid ? sudoUid : std::to_string(getuid()), sudoGid ? sudoGid : std::to_string(getgid())}, 2, "neither TCP nor UDP", "fails in the normal run"});
    // From Linux 6.9 on, a thread can be asked for its sockets after the first one has ended.
    int self = int(syscall(SYS_pidfd_open, gettid(), O_EXCL));
    close(self);
    cases.push_back({{}, {"first-thread-gone", "dual.test"}, self < 0 ? 2 : 1, self < 0 ? "could not be inspected" : "never looked up: dual.test:7007 (tcp)\n    probe\n", self < 0 ? "" : "could not be inspected"});
    // Some kernels do not run 32-bit programs.
    int st32 = std::system(("'" + probe + "' call32").c_str());
    if (WIFEXITED(st32) && WEXITSTATUS(st32) == 0) cases.push_back({{}, {"call32"}, 2, "A 32-bit program used the network", "fails in the normal run"});
    int bad = 0;
    for (auto& c : cases) {
        std::vector<std::string> a{tool, "--dns", dns};
        for (auto n : {"dual.test", "four.test", "six.test"}) a.insert(a.end(), {"--connect-to", std::string(n) + "=" + echo});
        a.insert(a.end(), c.options.begin(), c.options.end());
        a.insert(a.end(), {"--", probe});
        a.insert(a.end(), c.command.begin(), c.command.end());
        auto r = run(a, c.how);
        bool ok = r.code == c.code && r.out.find(c.has) != std::string::npos && (c.hasNot.empty() || r.out.find(c.hasNot) == std::string::npos);
        std::string label;
        for (auto& s : c.options) label += s + " ";
        for (auto& s : c.command) label += s + " ";
        if (c.how.sig) label += std::string(c.how.terminal ? "(terminal, " : "(") + c.how.cue + ")";
        std::printf("%s %s\n", ok ? "ok  " : "FAIL", label.c_str());
        if (!ok) std::printf("  expected %d \"%s\", got %d:\n%s\n", c.code, c.has.c_str(), r.code, r.out.c_str()), ++bad;
        std::fflush(stdout);
    }
    size_t more = 0;
    auto check = [&](const char* label, bool ok, const std::string& out) {
        ++more;
        std::printf("%s %s\n", ok ? "ok  " : "FAIL", label);
        if (!ok) std::printf("%s\n", out.c_str()), ++bad;
        std::fflush(stdout);
    };
    {
        char dir[] = "/tmp/e2e.XXXXXX";
        std::string at = mkdtemp(dir), report = at + "/report.json", page = at + "/summary.md";
        chmod(dir, 0777);
        auto text = [](const std::string& path) {
            std::ostringstream s;
            s << std::ifstream(path).rdbuf();
            return s.str();
        };
        std::ofstream(page) << "before\n";
        // The name of a file was forgotten, and --json took the command instead.
        std::ofstream(report) << "#!/bin/sh\necho precious\n";
        auto r = run({tool, "--json", report, "--", probe, "nothing"});
        check("a file that is no report stays as it is", r.code == 2 && r.out.find("it is not a report") != std::string::npos && r.out.find("normal run") == std::string::npos && text(report) == "#!/bin/sh\necho precious\n", r.out + text(report));
        unlink(report.c_str());
        r = run({tool, "--dns", dns, "--connect-to", "dual.test=" + echo, "--json", report, "--", probe, "ask4", "dual.test"}, {.summary = page.c_str()});
        struct stat st{};
        stat(report.c_str(), &st);
        const char* user = getenv("SUDO_UID");
        auto json = text(report);
        check("the report in a file", r.code == 1 && json.starts_with("{\n  \"version\"") && json.ends_with("}\n") && st.st_uid == (user ? uid_t(std::atoi(user)) : geteuid()), json);
        std::ofstream(report, std::ios::app) << std::string(5000, ' ');
        if (real) (void)!chown(report.c_str(), 1234, 1234);
        run({tool, "--json", report, "--", probe, "nothing"});
        stat(report.c_str(), &st);
        check("a report over an older one", text(report).ends_with("}\n") && text(report).find("could-not-check") != std::string::npos && (!real || st.st_uid == 1234), text(report));
        check("the summary of a workflow", text(page).starts_with("before\n### rsSixOnly: 1 IPv4 dependency\n") && r.out.find("::warning title=IPv6 address never looked up::dual.test:7007 - probe") != std::string::npos, r.out + text(page));
        if (real) {
            r = run({tool, "--connect-to", "dual.test=" + echo, "--", probe, "any", "dual.test"});
            check("three name servers: one is silent, one refuses and one answers", r.code == 0 && r.out.find("fails in the normal run") == std::string::npos, r.out);
            r = run({tool, "--connect-to", "dual.test=" + echo, "--", probe, "ask4", "dual.test"});
            check("the same, for the check of a name", r.code == 1 && r.out.find("The name does have an AAAA record") != std::string::npos, r.out);
            for (auto [servers, mode] : {std::pair{"198.51.100.20 198.51.100.17", "any"}, {"fe80::17%lo", "any"}, {"198.51.100.19 198.51.100.17", "tcp-dns"}, {"198.51.100.18 198.51.100.17", "tcp-dns"}, {"no-aaaa 198.51.100.17", "any"}, {"198.51.100.21", "closed"}}) {
                std::ofstream f(resolv);
                std::istringstream all(servers);
                for (std::string ip; all >> ip;) f << (ip == "no-aaaa" ? "options timeout:9 " : "nameserver ") << ip << "\n";
                f.close();
                const bool slow = servers == std::string("198.51.100.21");  // this one leads to the other address of a name
                r = run({tool, "--connect-to", "Dual.Test.=" + echo, "--", probe, mode, slow ? "silent.test" : "dual.test"});
                check((std::string("name servers ") + servers + ", " + mode).c_str(), r.code == 0 && r.out.find("fails in the normal run") == std::string::npos, r.out);
            }
        }
        if (char own[256] = {}; real && gethostname(own, sizeof own - 1) == 0 && std::string(own) != "localhost") {
            // On many systems the machine's own name does not lead to a 127 address.
            std::ofstream(hosts) << "127.0.0.1 localhost\n::1 localhost\n198.51.100.17 " << own << "\n";
            r = run({tool, "--", probe, "own-name"});
            check("the machine's own name, known with IPv4 only", r.code == 1 && r.out.find("IPv4 address of this machine needed") != std::string::npos && r.out.find("fails in the normal run") == std::string::npos, r.out);
        }
        unlink(report.c_str()), unlink(page.c_str()), rmdir(dir);
    }
    {
        auto r = run({tool, "--once", probe, "nothing"});
        check("a command without --", r.code == 2 && r.out.find("neither TCP nor UDP") != std::string::npos, r.out);
        r = run({"/bin/sh", "-c", "trap '' INT; exec \"$0\" -- \"$1\" ignores-int", tool, probe});
        check("a command that is told to ignore Ctrl-C", r.code == 2 && r.out.find("neither TCP nor UDP") != std::string::npos && r.out.find("fails in the normal run") == std::string::npos, r.out);
        r = run({"/bin/sh", "-c", "\"$0\" -- \"$1\" nothing 2>&1 | head -c 1", tool, probe});  // leaves files behind if it ends early
        check("a reader that goes away", r.out == "r", r.out);
        r = run({tool, "--once"});
        check("no command", r.code == 2 && r.out.find("no command given") != std::string::npos, r.out);
        r = run({tool, "--json"});
        check("an option without its value", r.code == 2 && r.out.find("--json needs a value") != std::string::npos, r.out);
        r = run({tool, "--dns", dns, "--connect-to", "dual.test=" + echo, "--", probe, "idle", "dual.test"});
        check("a quiet connection costs nothing", r.code == 0 && r.cpu < 3, r.out + std::to_string(r.cpu) + " seconds");
        r = run({tool, "--", probe, "serve"}, {.files = 6});
        check("too few descriptors for the first process", r.code == 2 && r.out.find("could not check: pipe: Too many open files") != std::string::npos, r.out);
    }
    {
        auto r = run({tool, "--", probe, "serve"}, {.files = 8});
        check("too few descriptors for the second one", r.code == 2 && r.out.find("Too many open files") != std::string::npos && r.out.find("ended early") == std::string::npos, r.out);
    }
    check("nothing left in /tmp", leftBehind() == before, "");
    {
        // The helper notices that rsSixOnly is gone, and ends what the command started.
        run({tool, "--", probe, "serve"}, {SIGKILL});
        auto serving = [&] {
            for (auto& e : std::filesystem::directory_iterator("/proc")) {
                std::ifstream f(e.path() / "cmdline");
                if (std::string line; std::getline(f, line) && line == probe + std::string("\0serve\0", 7)) return true;
            }
            return false;
        };
        for (int i = 0; i < 100 && serving(); ++i) usleep(50000);
        check("nothing goes on running after SIGKILL", !serving(), "");
        for (int i = 0; i < 100 && leftBehind() != before; ++i) usleep(50000);
        check("no files either", leftBehind() == before, "");
    }
    if (real) unlink(resolv.c_str()), unlink(hosts.c_str()), rmdir(hosts.substr(0, hosts.rfind('/')).c_str());
    std::printf("%zu cases, %d failed\n", cases.size() + more, bad);
    std::fflush(stdout);
    _exit(bad ? 1 : 0);  // the server threads never end
}
