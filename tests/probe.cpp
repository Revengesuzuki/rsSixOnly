// SPDX-License-Identifier: GPL-3.0-or-later
// probe MODE [ARG]: uses the network the way MODE says. Exits 0 if that worked.
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <thread>
#include <vector>

static bool talk(int fd) {
    char b[8] = {};
    return send(fd, "ping", 4, MSG_NOSIGNAL) == 4 && recv(fd, b, 4, MSG_WAITALL) == 4 && !std::memcmp(b, "ping", 4);
}

// Resolves with `ask`, then connects to results of family `use` only (0 = any).
static int client(const char* host, int ask, int use, int type, const char* port = "7007") {
    addrinfo h{}, *r = nullptr;
    h.ai_family = ask;
    h.ai_socktype = type;
    if (int e = getaddrinfo(host, port, &h, &r)) return std::printf("lookup: %s\n", gai_strerror(e)), 3;
    for (auto* p = r; p; p = p->ai_next) {
        if (use && p->ai_family != use) continue;
        int fd = socket(p->ai_family, type, 0);
        if (type == SOCK_DGRAM) {
            if (sendto(fd, "ping", 4, 0, p->ai_addr, p->ai_addrlen) == 4) return 0;
        } else if (connect(fd, p->ai_addr, p->ai_addrlen) == 0 && talk(fd)) {
            return 0;
        }
        std::perror("connect");
        close(fd);
    }
    return 4;
}

// Three megabytes there and back, then the end of one direction and of the other.
static int bulk(const char* host) {
    addrinfo h{}, *r = nullptr;
    h.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "7007", &h, &r)) return 3;
    int fd = socket(r->ai_family, SOCK_STREAM, 0);
    if (connect(fd, r->ai_addr, r->ai_addrlen)) return 4;
    constexpr size_t all = 3 << 20;
    auto byte = [](size_t i) { return char(i * 31 >> 8 ^ i); };
    if (fork() == 0) {
        std::string s(all, 0);
        for (size_t i = 0; i < all; ++i) s[i] = byte(i);
        for (size_t i = 0; i < all;) {
            ssize_t n = send(fd, s.data() + i, all - i, MSG_NOSIGNAL);
            if (n <= 0) _exit(1);
            i += size_t(n);
        }
        shutdown(fd, SHUT_WR);
        _exit(0);
    }
    usleep(300000);  // both sides fill up first
    size_t got = 0;
    char b[65536];
    for (ssize_t n; (n = recv(fd, b, sizeof b, 0)) != 0;) {
        if (n < 0) return 5;
        for (ssize_t i = 0; i < n; ++i, ++got)
            if (b[i] != byte(got)) return 6;
    }
    return got == all ? 0 : 7;
}

static int direct(const std::string& ip) {
    return client(ip.c_str(), AF_UNSPEC, 0, SOCK_STREAM);
}

// Finds out the prefix of a NAT64 gateway (RFC 7050) and puts the address behind it.
static int prefix(const char* ip) {
    addrinfo h{}, *r = nullptr;
    h.ai_family = AF_INET6;
    h.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("ipv4only.arpa", nullptr, &h, &r)) return direct(ip);
    auto six = reinterpret_cast<sockaddr_in6*>(r->ai_addr)->sin6_addr;
    if (six.s6_addr[12] != 192 || six.s6_addr[15] < 170) return 5;
    inet_pton(AF_INET, ip, six.s6_addr + 12);
    char text[INET6_ADDRSTRLEN];
    return direct(inet_ntop(AF_INET6, &six, text, sizeof text));
}

// A program with a name server of its own.
static int ownDns(const std::string& ip, bool tcp) {
    sockaddr_in6 s6{};
    sockaddr_in s4{};
    bool v6 = inet_pton(AF_INET6, ip.c_str(), &s6.sin6_addr) == 1;
    inet_pton(AF_INET, ip.c_str(), &s4.sin_addr);
    s6.sin6_family = AF_INET6, s4.sin_family = AF_INET;
    s6.sin6_port = s4.sin_port = htons(53);
    int fd = socket(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (v6 ? connect(fd, reinterpret_cast<sockaddr*>(&s6), sizeof s6) : connect(fd, reinterpret_cast<sockaddr*>(&s4), sizeof s4)) return 4;
    timeval t{5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    const char q[] = "\0\x1b\1\2\1\0\0\1\0\0\0\0\0\0\4dual\4test\0\0\1\0\1";
    const char* from = tcp ? q : q + 2;
    size_t n = sizeof q - 1 - (tcp ? 0 : 2);
    char b[512];
    for (int i = 0; i < (tcp ? 2 : 1); ++i)  // the server of the tests answers two questions at once
        if (send(fd, from, n, 0) != ssize_t(n)) return 5;
    ssize_t got = recv(fd, b, sizeof b, 0);
    if (got > 12 && (b[3] & 15) == 2) std::puts("SERVFAIL");
    return got > 30 ? 0 : 6;
}

static int server(int family, int port, bool loopback = false) {
    int fd = socket(family, SOCK_STREAM, 0), on = 1;
    sockaddr_in6 s6{};
    sockaddr_in s4{};
    s6.sin6_family = AF_INET6;
    s6.sin6_port = s4.sin_port = htons(uint16_t(port));
    s4.sin_family = AF_INET;
    s4.sin_addr.s_addr = htonl(loopback ? INADDR_LOOPBACK : INADDR_ANY);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
    if (family == AF_INET ? bind(fd, reinterpret_cast<sockaddr*>(&s4), sizeof s4) : bind(fd, reinterpret_cast<sockaddr*>(&s6), sizeof s6)) return -1;
    return listen(fd, 4) ? -1 : fd;
}

// A web server on port 7009 that treats people with an IPv6 address in some way of its own.
static int answers(const std::string& kind) {
    const bool greets = kind == "greets" || kind == "greets-otherwise", inside = kind == "inside";
    pollfd p[2] = {{kind == "only4" || inside ? -1 : server(AF_INET6, 7009), POLLIN, 0}, {kind == "only6" ? -1 : server(AF_INET, 7009, inside), POLLIN, 0}};
    int visits = 0;
    for (;;) {
        poll(p, 2, -1);
        for (int i = 0; i < 2; ++i) {
            if (!(p[i].revents & POLLIN)) continue;
            sockaddr_storage who{};
            socklen_t len = sizeof who;
            int c = accept(p[i].fd, reinterpret_cast<sockaddr*>(&who), &len);
            char ip[64] = {}, b[2000];
            getnameinfo(reinterpret_cast<sockaddr*>(&who), len, ip, sizeof ip, nullptr, 0, NI_NUMERICHOST);
            const bool six = i == 0;
            std::string out;
            if (greets) out = "220 ready, visit " + std::to_string(++visits) + (six && kind != "greets" ? " guest" : " member") + "\r\n";
            else {
                ssize_t n = recv(c, b, sizeof b, 0);
                const std::string ask(b, n > 0 ? size_t(n) : 0);
                if (kind == "dies" && six) return 3;
                if (!(kind == "hangs-up" && six)) {
                    std::string text = "visit " + std::to_string(++visits) + " from " + ip + "\n";
                    if (kind == "endless") text = "", out = "HTTP/1.1 200 OK\r\n\r\n";
                    if (kind == "cuts") text = "name " + std::string(ip).substr(0, std::string(ip).find(':')) + "\n";
                    if (kind == "shortens") text = "from " + std::string(six ? "2001:db8:51:100::\\/64" : "198.51.100.0\\/24") + ", number " + (six ? "42540766411380520570659252784450240614" : "3325256770") + "\n";
                    if (kind == "hesitates") text = "", out = "HTTP/1.1 200 OK\r\n\r\npart one\n";
                    if (kind == "hints") out = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
                    const bool missing = kind == "missing";
                    const bool deny = six && (kind == "denies" || kind == "hints" || (kind == "path" && ask.starts_with("GET /a?b=1 HTTP/1.1\r\nHost: my.test:7009\r\n")));
                    if (out.empty() || kind == "hints") out += std::string("HTTP/1.1 ") + (missing ? "404 Not Found" : deny ? "403 Forbidden" : "200 OK") + "\r\nContent-Length: " + std::to_string(text.size()) +
                          (six && kind == "header" ? "\r\nX-Secret: 1" : "") + "\r\n\r\n" + text;
                }
            }
            (void)!send(c, out.data(), out.size(), MSG_NOSIGNAL);
            if (kind == "hesitates") usleep(six ? 2500000 : 1000), (void)!send(c, "part two\n", 9, MSG_NOSIGNAL);
            while (kind == "endless" && send(c, "tick\n", 5, MSG_NOSIGNAL) == 5) usleep(300000);
            close(c);
        }
    }
}

// Serves IPv6 on the link-local addresses only, and IPv4 on every address or on
// those of the machine.
static int linkLocalServer(bool every4) {
    ifaddrs* all = nullptr;
    getifaddrs(&all);
    int links = 0;
    for (auto* i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_flags & IFF_LOOPBACK) continue;
        int family = i->ifa_addr->sa_family;
        bool link = family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&reinterpret_cast<sockaddr_in6*>(i->ifa_addr)->sin6_addr);
        if (!link && (family != AF_INET || every4)) continue;
        // The port is at the same place in both kinds of address.
        reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_port = htons(7008);
        int fd = socket(family, SOCK_STREAM, 0), on = 1;
        if (link) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
        if (bind(fd, i->ifa_addr, link ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)) || listen(fd, 4)) return -1;
        links += link;
    }
    if (every4 && server(AF_INET, 7008) < 0) return -1;
    return links ? 0 : -1;
}

// Searches the local network: over IPv4 at the broadcast address of each
// interface, or over IPv6 with multicast.
static int search(bool v6) {
    ifaddrs* all = nullptr;
    getifaddrs(&all);
    int sent = 0, on = 1;
    for (auto* i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_flags & IFF_LOOPBACK || i->ifa_addr->sa_family != (v6 ? AF_INET6 : AF_INET)) continue;
        int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
        sockaddr_in6 s6{};
        s6.sin6_family = AF_INET6;
        s6.sin6_port = htons(7008);
        s6.sin6_scope_id = if_nametoindex(i->ifa_name);
        inet_pton(AF_INET6, "ff02::fb", &s6.sin6_addr);
        sockaddr_in s4{};
        if (!v6) s4 = *reinterpret_cast<sockaddr_in*>(i->ifa_broadaddr);
        s4.sin_port = htons(7008);
        sent += (v6 ? sendto(fd, "x", 1, 0, reinterpret_cast<sockaddr*>(&s6), sizeof s6) : sendto(fd, "x", 1, 0, reinterpret_cast<sockaddr*>(&s4), sizeof s4)) == 1;
    }
    return v6 && !sent;
}

// One call with a message to each address.
static int sendMessages(std::vector<std::string> ips) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    std::vector<sockaddr_in6> to(ips.size());
    std::vector<mmsghdr> m(ips.size());
    char x = 'x';
    iovec io{&x, 1};
    for (size_t i = 0; i < ips.size(); ++i) {
        to[i].sin6_family = AF_INET6;
        to[i].sin6_port = htons(7007);
        inet_pton(AF_INET6, ips[i].c_str(), &to[i].sin6_addr);
        m[i].msg_hdr = {&to[i], sizeof to[i], &io, 1, nullptr, 0, 0};
    }
    if (m.size() == 1) (void)!sendmsg(fd, &m[0].msg_hdr, 0);
    else (void)!sendmmsg(fd, m.data(), unsigned(m.size()), 0);
    return 0;
}

static int direct(const char* ip, bool mapped) {
    int fd = socket(mapped ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (mapped) {
        sockaddr_in6 s{};
        s.sin6_family = AF_INET6;
        s.sin6_port = htons(7007);
        inet_pton(AF_INET6, (std::string("::ffff:") + ip).c_str(), &s.sin6_addr);
        return connect(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) ? 4 : 0;
    }
    sockaddr_in s{};
    s.sin_family = AF_INET;
    s.sin_port = htons(7007);
    inet_pton(AF_INET, ip, &s.sin_addr);
    return connect(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) ? 4 : 0;
}

// One connection after the other, all open at the same time.
static int many(const char* host, size_t count) {
    rlimit l;
    getrlimit(RLIMIT_NOFILE, &l);
    if (l.rlim_cur != 256) return 5;  // what the test set
    l.rlim_cur = l.rlim_max;
    setrlimit(RLIMIT_NOFILE, &l);
    addrinfo h{}, *r = nullptr;
    h.ai_family = AF_INET6;
    h.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "7007", &h, &r)) return 3;
    std::vector<int> all;
    while (all.size() < count) {
        all.push_back(socket(AF_INET6, SOCK_STREAM, 0));
        if (connect(all.back(), r->ai_addr, r->ai_addrlen)) return 4;
    }
    for (int fd : all)
        if (!talk(fd)) return 6;
    return 0;
}

int main(int argc, char** argv) {
    std::string m = argc > 1 ? argv[1] : "", a = argc > 2 ? argv[2] : "";
    if (m == "any") return client(a.c_str(), AF_UNSPEC, 0, SOCK_STREAM);
    if (m == "private") return client(a.c_str(), AF_UNSPEC, 0, SOCK_STREAM), 0;  // nobody is there
    if (m == "prefix") return prefix(a.c_str());
    if (m == "first-four") {  // HOST IP: the second one only if the first one works
        int e = client(a.c_str(), AF_UNSPEC, 0, SOCK_STREAM);
        return e ? e : direct(argv[3]);
    }
    if (m == "local") {  // a service on this machine, at port a
        int e = client("localhost", AF_UNSPEC, 0, SOCK_STREAM, a.c_str());
        if (argc > 3) return std::atoi(argv[3]);  // fails for another reason
        if (e == 0) std::puts("service answered");
        return e;
    }
    if (m == "once") {  // HOST FILE: uses the first address only, and a file left behind keeps it from working twice
        if (unlink(argv[3]) == 0) return 0;
        close(open(argv[3], O_CREAT | O_WRONLY, 0600));
        addrinfo h{}, *r = nullptr;
        h.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        return connect(socket(r->ai_family, SOCK_STREAM, 0), r->ai_addr, r->ai_addrlen) ? 4 : 0;
    }
    if (m == "tcp-dns") {  // asks for both records over one TCP connection
        setenv("RES_OPTIONS", "use-vc", 1);
        return client(a.c_str(), AF_UNSPEC, 0, SOCK_STREAM);
    }
    if (m == "strict-dns") {  // gives up if one of the name servers cannot be reached
        std::ifstream f("/etc/resolv.conf");
        for (std::string key, ip; f >> key >> ip;) {
            addrinfo h{}, *r = nullptr;
            h.ai_flags = AI_NUMERICHOST;
            h.ai_socktype = SOCK_DGRAM;
            if (key != "nameserver" || getaddrinfo(ip.c_str(), "53", &h, &r)) continue;
            if (connect(socket(r->ai_family, SOCK_DGRAM, 0), r->ai_addr, r->ai_addrlen)) return 5;
        }
        return client(a.c_str(), AF_UNSPEC, 0, SOCK_STREAM);
    }
    if (m == "many") return many(a.c_str(), 200);
    if (m == "bulk") return bulk(a.c_str());
    if (m == "own-dns") return ownDns(a, argc > 3);
    if (m == "ask4") return client(a.c_str(), AF_INET, 0, SOCK_STREAM);
    if (m == "use4") return client(a.c_str(), AF_UNSPEC, AF_INET, SOCK_STREAM);
    if (m == "thread") {  // like programs that leave the network to another thread
        int e = 1;
        std::thread([&] { e = client(a.c_str(), AF_INET, 0, SOCK_STREAM); }).join();
        return e;
    }
    if (m == "first-thread-gone") {
        std::thread([a] {
            usleep(200000);
            std::_Exit(client(a.c_str(), AF_INET, 0, SOCK_STREAM));
        }).detach();
        pthread_exit(nullptr);
    }
    if (m == "messages") return sendMessages({argv + 2, argv + argc});
    if (m == "reset") {  // the server cuts the connection, which must not look like its normal end
        addrinfo h{}, *r = nullptr;
        h.ai_family = AF_INET6;
        h.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        char b;
        if (connect(fd, r->ai_addr, r->ai_addrlen) || send(fd, "reset", 5, 0) != 5) return 4;
        return recv(fd, &b, 1, 0) < 0 && errno == ECONNRESET ? 0 : 5;
    }
    if (m == "closed") {  // the server is gone, and the program goes on sending
        addrinfo h{}, *r = nullptr;
        h.ai_family = AF_INET6;
        h.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (connect(fd, r->ai_addr, r->ai_addrlen) || send(fd, "close", 5, 0) != 5) return 4;
        const std::string much(1 << 20, 'x');
        for (int i = 0; i < 100; ++i)
            if (send(fd, much.data(), much.size(), MSG_NOSIGNAL) < 0) return errno == EPIPE || errno == ECONNRESET ? 0 : 5;
        return 6;
    }
    if (m == "scan") {  // more addresses than anybody needs
        for (int i = 0; i < 1100; ++i) {
            sockaddr_in6 s{};
            s.sin6_family = AF_INET6;
            s.sin6_port = htons(a == "53" ? 53 : 7007);
            inet_pton(AF_INET6, ("2001:db8:6::" + std::to_string(i + 1)).c_str(), &s.sin6_addr);
            int fd = socket(AF_INET6, SOCK_DGRAM, 0);
            (void)!sendto(fd, "x", 1, 0, reinterpret_cast<sockaddr*>(&s), sizeof s);
            close(fd);
        }
        return 0;
    }
    if (m == "hurry") {  // HOST MS [N]: waits that long for IPv6 before it takes IPv4, N times
        addrinfo h{}, *r = nullptr;
        h.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        for (int n = argc > 4 ? std::atoi(argv[4]) : 1; n > 0; --n) {
            bool done = false;
            for (int family : {AF_INET6, AF_INET})
                for (auto* i = r; i && !done; i = i->ai_next) {
                    if (i->ai_family != family) continue;
                    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
                    (void)!connect(fd, i->ai_addr, i->ai_addrlen);
                    pollfd p{fd, POLLOUT, 0};
                    if (poll(&p, 1, std::atoi(argv[3])) == 1) {
                        fcntl(fd, F_SETFL, 0);
                        done = talk(fd);
                    }
                    close(fd);
                }
            if (!done) return 4;
        }
        return 0;
    }
    if (m == "idle") {  // a connection that has nothing to say
        addrinfo h{}, *r = nullptr;
        h.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        // The first one ends before that.
        for (bool last : {false, true}) {
            int fd = socket(r->ai_family, SOCK_STREAM, 0);
            if (connect(fd, r->ai_addr, r->ai_addrlen) || !talk(fd)) return 4;
            last ? sleep(3) : unsigned(close(fd));
        }
        return 0;
    }
    if (m == "udp-any") return client(a.c_str(), AF_UNSPEC, 0, SOCK_DGRAM);
    if (m == "udp4") return client(a.c_str(), AF_INET, 0, SOCK_DGRAM);
    if (m == "direct") return direct(a.c_str(), false);
    if (m == "mapped") return direct(a.c_str(), true);
    if (m == "dns4") {  // knows name servers with an IPv4 address only
        std::ifstream f("/etc/resolv.conf");
        for (std::string key, ip; f >> key >> ip;) {
            sockaddr_in s{};
            s.sin_family = AF_INET;
            s.sin_port = htons(53);
            if (key != "nameserver" || inet_pton(AF_INET, ip.c_str(), &s.sin_addr) != 1) continue;
            const char q[] = "\0\1\1\0\0\1\0\0\0\0\0\0\4dual\4test\0\0\34\0\1";
            char b[512];
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            return sendto(fd, q, sizeof q - 1, 0, reinterpret_cast<sockaddr*>(&s), sizeof s) > 0 && recv(fd, b, sizeof b, 0) > 12 ? 0 : 5;
        }
        return 3;
    }
    if (m == "udp-connect") {  // ADDRESS [send]
        addrinfo h{}, *r = nullptr;
        h.ai_socktype = SOCK_DGRAM;
        h.ai_flags = AI_NUMERICHOST;
        if (getaddrinfo(a.c_str(), "7007", &h, &r)) return 3;
        int fd = socket(r->ai_family, SOCK_DGRAM, 0);
        if (connect(fd, r->ai_addr, r->ai_addrlen) == 0 && argc > 3) return write(fd, "x", 1) == 1 ? 0 : 5;
        return 0;
    }
    if (m == "listen4") return server(AF_INET, 7008) < 0;
    if (m == "answers") return answers(a);
    if (m == "daemon") return server(AF_INET6, 7009) < 0;  // what a server looks like that goes to the background
    if (m == "listen4-udp") {
        sockaddr_in s{};
        s.sin_family = AF_INET;
        s.sin_port = htons(7008);
        return bind(socket(AF_INET, SOCK_DGRAM, 0), reinterpret_cast<sockaddr*>(&s), sizeof s) ? 1 : 0;
    }
    if (m == "unix") {  // a server and a client that need no network
        sockaddr_un s{};
        s.sun_family = AF_UNIX;
        std::strcpy(s.sun_path + 1, "rssixonly.probe");
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        return bind(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) || listen(fd, 1) || connect(socket(AF_UNIX, SOCK_STREAM, 0), reinterpret_cast<sockaddr*>(&s), sizeof s);
    }
    if (m == "listen4-config") {  // like servers that resolve their address with AI_ADDRCONFIG
        addrinfo h{}, *r = nullptr;
        h.ai_flags = AI_ADDRCONFIG;
        if (a == "extra") {  // the port is one of two, and the program goes on without it
            if (getaddrinfo("0.0.0.0", "7008", &h, &r) == 0) server(AF_INET, 7008);
            return server(AF_INET6, 7009) < 0;
        }
        return getaddrinfo("0.0.0.0", "7008", &h, &r) ? 3 : server(AF_INET, 7008) < 0;
    }
    if (m == "listen-any-port") return server(AF_INET, 0) < 0;
    if (m == "listen4-check6") {  // looks for a free port over IPv6, then serves IPv4 only
        close(server(AF_INET6, 7008));
        return server(AF_INET, 7008) < 0 ? 1 : (usleep(1500000), 0);
    }
    if (m == "listen4-taken") {  // UDP on 127.0.0.1, which keeps the same port from being opened on every address
        for (in_addr_t ip : {INADDR_LOOPBACK, INADDR_ANY}) {
            sockaddr_in s{};
            s.sin_family = AF_INET;
            s.sin_port = htons(7008);
            s.sin_addr.s_addr = htonl(ip);
            if ((bind(socket(AF_INET, SOCK_DGRAM, 0), reinterpret_cast<sockaddr*>(&s), sizeof s) == 0) != (ip == INADDR_LOOPBACK)) return 1;
        }
        return server(AF_INET6, 7008) < 0 ? 1 : (usleep(1500000), 0);
    }
    if (m == "listen6") return server(AF_INET6, 7008) < 0;
    if (m == "search") return search(a == "6");
    if (m == "listen-link") return linkLocalServer(a == "every4") < 0;
    if (m == "listen46") return server(AF_INET, 7008) < 0 || server(AF_INET6, 7008) < 0;
    if (m == "bad-socket") {
        sockaddr_in s{};
        s.sin_family = AF_INET;
        return connect(-1, reinterpret_cast<sockaddr*>(&s), sizeof s) == 0 || server(AF_INET6, 7008) < 0;
    }
    if (m == "killed") {  // children that end in the middle of a call
        for (int i = 0; i < 100; ++i) {
            pid_t p = fork();
            if (p == 0)
                for (sockaddr_in6 s{};;) {
                    s.sin6_family = AF_INET6;
                    s.sin6_addr = in6addr_loopback;
                    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
                    (void)!connect(fd, reinterpret_cast<sockaddr*>(&s), sizeof s);
                    close(fd);
                }
            usleep(useconds_t(2000 + i * 97));
            kill(p, SIGKILL);
        }
        return server(AF_INET6, 7008) < 0;
    }
    if (m == "serve") {
        if (server(AF_INET6, 7008) < 0) return 1;
        usleep(300000);
        std::puts("ready");
        std::fflush(stdout);
        return pause(), 0;
    }
    if (m == "wait") return usleep(300000), std::puts("ready"), std::fflush(stdout), pause(), 0;
    if (m == "polite") {  // needs a moment to clean up after SIGTERM, and SIGINT means nothing to it
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, [](int) {
            sleep(1);
            (void)!write(1, "cleaned up\n", 11);
            _exit(0);
        });
        return server(AF_INET6, 7008) < 0 ? 1 : (pause(), 0);
    }
    if (m == "stubborn") {  // SIGTERM is not enough
        signal(SIGTERM, SIG_IGN);
        return server(AF_INET6, 7008) < 0 ? 1 : (pause(), 0);
    }
    if (m == "fresh") {  // signals as a shell would leave them, and no io_uring
        sigset_t blocked;
        sigprocmask(SIG_BLOCK, nullptr, &blocked);
        for (int sig : {SIGINT, SIGPIPE, SIGTERM, SIGCHLD}) {
            struct sigaction was;
            if (sigismember(&blocked, sig) || sigaction(sig, nullptr, &was) || was.sa_handler != SIG_DFL) return 5;
        }
        char params[256] = {};
        return syscall(SYS_io_uring_setup, 1, params) < 0 && errno == ENOSYS ? 0 : 6;
    }
    if (m == "ignores-int") {  // as it was told by nohup or a script
        struct sigaction was;
        return sigaction(SIGINT, nullptr, &was) || was.sa_handler != SIG_IGN;
    }
    if (m == "ids") return getuid() == uid_t(std::atoi(argv[2])) && getgid() == gid_t(std::atoi(argv[3])) ? 0 : 5;
    if (m == "serve-all") {  // wants every address it was told to use, and gives up quietly
        int one = server(AF_INET6, 7008), two = server(AF_INET, 7008, true);
        return one < 0 || two < 0 ? 0 : (pause(), 0);
    }
    if (m == "hang6") {  // waits for an IPv4 network
        while (std::system("grep -q 00000000 /proc/net/route")) sleep(1);
        return server(AF_INET6, 7008) < 0;
    }
    if (m == "loopback") return server(AF_INET, 7008, true) < 0 ? 1 : (direct("127.0.0.1", false), 0);
    if (m == "loopback-both") {  // serves whatever loopback address there is, and connects by name
        int four = server(AF_INET, 7008, true), fd = socket(AF_INET6, SOCK_STREAM, 0);
        sockaddr_in6 s{};
        s.sin6_family = AF_INET6;
        s.sin6_port = htons(7008);
        s.sin6_addr = in6addr_loopback;
        if ((bind(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) || listen(fd, 4)) && four < 0) return 1;
        return connect(socket(AF_INET6, SOCK_STREAM, 0), reinterpret_cast<sockaddr*>(&s), sizeof s) ? 4 : 0;
    }
    if (m == "loopback-client") {  // a server for all addresses, and a client that knows 127.0.0.1 only
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        sockaddr_in6 s{};
        s.sin6_family = AF_INET6;
        s.sin6_port = htons(7007);
        if (bind(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) || listen(fd, 4)) return 1;
        direct("127.0.0.1", false);
        return 0;  // goes on without an answer
    }
    if (m == "loopback-any-port") return server(AF_INET, 0, true) < 0;
    if (m == "loopback-missing") return direct("127.0.0.1", false), server(AF_INET6, 7008) < 0;  // nobody ever answers there
    if (m == "addrconfig") {  // the C library hides 127.0.0.1 when there is no other IPv4 address
        addrinfo h{}, *r = nullptr;
        h.ai_flags = AI_ADDRCONFIG;
        h.ai_socktype = SOCK_STREAM;
        if (server(AF_INET, 7008, true) < 0) return 1;
        if (int e = getaddrinfo("127.0.0.1", "7008", &h, &r)) return std::puts(gai_strerror(e)), 3;
        return connect(socket(AF_INET, SOCK_STREAM, 0), r->ai_addr, r->ai_addrlen) ? 4 : 0;
    }
    if (m == "own-address") {  // refuses to work without an IPv4 address
        ifaddrs* all = nullptr;
        getifaddrs(&all);
        for (auto* i = all; i; i = i->ifa_next)
            if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && !(i->ifa_flags & IFF_LOOPBACK)) return 0;
        return 3;
    }
    if (m == "own-address-ioctl") {  // the same in the old way, which rsSixOnly does not watch
        ifreq all[16] = {};
        ifconf c{};
        c.ifc_len = sizeof all;
        c.ifc_req = all;
        if (ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCGIFCONF, &c)) return 4;
        for (int i = 0; i < c.ifc_len / int(sizeof *all); ++i)
            if (std::strcmp(all[i].ifr_name, "lo")) return 0;
        return 3;
    }
    if (m == "caller") {  // under sudo the command belongs to the person who typed it
        const char *uid = getenv("SUDO_UID"), *gid = getenv("SUDO_GID"), *name = getenv("SUDO_USER");
        gid_t groups[256];
        int n = getgroups(256, groups);
        bool root = n < 0;
        for (int i = 0; i < n; ++i) root |= groups[i] == 0;
        // A static program cannot ask the C library for this everywhere.
        std::set<gid_t> own;
        if (FILE* f = popen(("id -G " + std::string(name ? name : "")).c_str(), "r")) {
            for (gid_t g; std::fscanf(f, "%u", &g) == 1;) own.insert(g);
            pclose(f);
        }
        if (own.empty() || std::set(groups, groups + std::max(n, 0)) != own) return 6;
        uid_t r, e, s;
        getresuid(&r, &e, &s);
        const std::string home = getenv("HOME") ? getenv("HOME") : "", user = getenv("USER") ? getenv("USER") : "", login = getenv("LOGNAME") ? getenv("LOGNAME") : "";
        struct stat st{};
        return uid && gid && name && !root && r == uid_t(std::atoi(uid)) && e == r && s == r && getgid() == gid_t(std::atoi(gid)) &&
               user == name && login == name && stat(home.c_str(), &st) == 0 && st.st_uid == r ? 0 : 5;
    }
#if defined(__x86_64__)
    if (m == "call32") {  // opens a socket the way a 32-bit program does
        long fd = 359;
        asm volatile("int $0x80" : "+a"(fd) : "b"(AF_INET6), "c"(SOCK_STREAM), "d"(0) : "memory", "r8", "r9", "r10", "r11");
        return fd < 0;
    }
#endif
    if (m == "bind") {  // asks for one address, whether the machine has it or not
        sockaddr_in s{};
        s.sin_family = AF_INET;
        s.sin_port = htons(7008);
        inet_pton(AF_INET, a.c_str(), &s.sin_addr);
        (void)!bind(socket(AF_INET, SOCK_STREAM, 0), reinterpret_cast<sockaddr*>(&s), sizeof s);
        return 0;
    }
    if (m == "names") {  // localhost and the machine's own name must lead somewhere usable
        char own[256] = {};
        gethostname(own, sizeof own - 1);
        for (const char* host : {"localhost", static_cast<const char*>(own)}) {
            addrinfo h{}, *r = nullptr;
            h.ai_flags = AI_ADDRCONFIG;
            h.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(host, "0", &h, &r)) return 3;
            int fd = socket(r->ai_family, SOCK_STREAM, 0);
            if (bind(fd, r->ai_addr, r->ai_addrlen)) return 4;
        }
        return 0;
    }
    if (m == "own-name") {  // many systems give it a 127 address in /etc/hosts, and that works without IPv4 too
        char own[256] = {};
        gethostname(own, sizeof own - 1);
        return gethostbyname(own) ? 0 : 3;
    }
    if (m == "nothing") return 0;
    if (m == "exit") return std::atoi(a.c_str());
    if (m == "raw") {
        int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        sockaddr_in s{};
        s.sin_family = AF_INET;
        inet_pton(AF_INET, "8.8.8.8", &s.sin_addr);
        if (fd < 0) return 3;
        return sendto(fd, "12345678", 8, 0, reinterpret_cast<sockaddr*>(&s), sizeof s) == 8 || a != "must" ? 0 : 5;
    }
    if (m == "ping") {  // the way that needs no special right on most systems
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        sockaddr_in s{};
        s.sin_family = AF_INET;
        inet_pton(AF_INET, "8.8.8.8", &s.sin_addr);
        char b[64];
        if (fd < 0) return 3;
        return sendto(fd, "\x08\0\0\0\0\0\0\1", 8, 0, reinterpret_cast<sockaddr*>(&s), sizeof s) == 8 && recv(fd, b, sizeof b, 0) >= 8 ? 0 : 5;
    }
    if (m == "low-port") return server(AF_INET6, 81) < 0;
    if (m == "kill-group") return kill(0, SIGTERM), pause(), 0;
    if (m == "leave") {
        if (fork() == 0) {
            setsid();
            for (;;) pause();
        }
        return 0;
    }
    if (m == "fail6") {  // breaks without IPv4 and never says why
        addrinfo h{}, *r = nullptr;
        h.ai_family = AF_INET;
        h.ai_flags = AI_ADDRCONFIG;
        int e = getaddrinfo("localhost", "1", &h, &r);
        return e || access("/proc/net/route", R_OK) || std::system("grep -q 00000000 /proc/net/route") ? 5 : 0;
    }
    return 64;
}
