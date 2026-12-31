// SPDX-License-Identifier: GPL-3.0-or-later
#include "observer.hpp"

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/rtnetlink.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>

#include <algorithm>
#include <fstream>

#include "util.hpp"

namespace six {
namespace {

bool readFrom(int pid, unsigned long long from, void* to, size_t n) {
    iovec l{to, n}, r{reinterpret_cast<void*>(from), n};
    return process_vm_readv(pid, &l, 1, &r, 1, 0) == ssize_t(n);
}

std::optional<Addr> readAddr(int pid, unsigned long long at, unsigned long long len) {
    sockaddr_storage ss{};
    size_t n = std::min<size_t>(len, sizeof ss);
    if (!at || n < 2 || !readFrom(pid, at, &ss, n)) return std::nullopt;
    return Addr::from(ss, n);
}

// getaddrinfo and getifaddrs ask the kernel for the machine's own addresses.
bool wantsAddresses(int tid, const unsigned long long* sendto) {
    sa_family_t family = 0;
    nlmsghdr h{};
    return sendto[4] && readFrom(tid, sendto[4], &family, sizeof family) && family == AF_NETLINK &&
           readFrom(tid, sendto[1], &h, sizeof h) && h.nlmsg_type == RTM_GETADDR;
}

int threadGroup(int tid) {
    std::ifstream f("/proc/" + std::to_string(tid) + "/status");
    for (std::string k; f >> k;)
        if (k == "Tgid:") {
            int v = tid;
            f >> v;
            return v;
        }
    return tid;
}

std::string base(const std::string& p) { return p.substr(p.find_last_of('/') + 1); }

// Our own copy of the program's socket.
Fd borrow(int tgid, int tid, int sock) {
    Fd p(int(syscall(SYS_pidfd_open, tgid, 0)));
    if (Fd s(p ? int(syscall(SYS_pidfd_getfd, p.get(), sock, 0)) : -1); s) return s;
    // If the first thread has ended, only the others have the sockets. A single
    // thread can be asked since Linux 6.9, where O_EXCL means PIDFD_THREAD.
    Fd t(int(syscall(SYS_pidfd_open, tid, O_EXCL)));
    return Fd(t ? int(syscall(SYS_pidfd_getfd, t.get(), sock, 0)) : -1);
}

Proto protoOf(int fd) {
    int type = 0;
    socklen_t n = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) < 0) return Proto::Other;
    int number = 0;
    n = sizeof number;
    getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &number, &n);
    if (number == IPPROTO_ICMP || number == IPPROTO_ICMPV6) return Proto::Other;  // ping
    return type == SOCK_STREAM ? Proto::Tcp : type == SOCK_DGRAM ? Proto::Udp : Proto::Other;
}

}  // namespace

std::string who(int tgid, int tid) {
    std::string dir = "/proc/" + std::to_string(tgid);
    char exe[4096];
    ssize_t n = readlink((dir + "/exe").c_str(), exe, sizeof exe);
    if (n < 0 && tid) {  // the first thread has ended, and only the others know
        dir = "/proc/" + std::to_string(tid);
        n = readlink((dir + "/exe").c_str(), exe, sizeof exe);
    }
    std::string name = n > 0 ? base(std::string(exe, size_t(n))) : "pid " + std::to_string(tgid);
    std::ifstream f(dir + "/cmdline");
    std::string first, arg;
    std::getline(f, first, '\0');
    static const char* interpreters[] = {"python", "node", "ruby", "perl", "php", "java", "bash", "sh", "dash", "deno", "bun"};
    if (std::ranges::any_of(interpreters, [&](auto s) {
            return name.starts_with(s) && name.find_first_not_of("0123456789.", std::string_view(s).size()) == std::string::npos;
        }) && std::getline(f, arg, '\0')) {
        if (arg == "-m" && std::getline(f, arg, '\0')) name += " -m " + arg.substr(0, 60);
        else if (!arg.empty() && arg[0] != '-') name += " " + base(arg).substr(0, 60);
    }
    std::ranges::replace_if(name, [](unsigned char c) { return c < 32 || c == 127; }, '?');
    return name;
}

// Whether there is nothing to look at: the program was killed during the call, or
// it passed a number that is no socket.
bool Observer::gone(int tid, int sock) const {
    // Old kernels, such as Linux 5.6, know only this number. New ones still take it.
    constexpr auto kIsValid = SECCOMP_IOR(2, __u64);
    struct stat st;
    return ioctl(fd_, kIsValid, &call_) < 0 ||
           lstat(("/proc/" + std::to_string(tid) + "/fd/" + std::to_string(sock)).c_str(), &st) < 0;
}

void Observer::count(Event e) {
    if (run_.events.size() < kMostRemembered) run_.events[std::move(e)]++;
    else if (auto it = run_.events.find(e); it != run_.events.end()) it->second++;
    else run_.blind.insert("The program used more than " + std::to_string(kMostRemembered) + " different addresses and ports, the rest was not checked.");
}

void Observer::attempt(Attempt t) {
    // Some programs call connect again and again until it is done.
    if (!run_.attempts.empty()) {
        auto& last = run_.attempts.back();
        if (last.to == t.to && last.who == t.who && t.at - last.at < 1) return;
    }
    if (run_.attempts.size() < kMostRemembered) run_.attempts.push_back(std::move(t));
    else run_.blind.insert("The program made more than " + std::to_string(kMostRemembered) + " connections, the rest was not checked.");
}

void Observer::record(Act act, int tid, int sock, const Addr& given) {
    int tgid = threadGroup(tid);
    Fd fd = borrow(tgid, tid, sock);
    // The threads of a program do not end all at once.
    for (int tries = 0; !fd && tries < 5 && run_.blind.empty(); ++tries) {
        if (gone(tid, sock)) return;
        usleep(2000);
        fd = borrow(tgid, tid, sock);
    }
    if (!fd) {
        run_.blind.insert("Some sockets could not be inspected, so part of the run was not checked.");
        return;
    }
    Addr a = given;
    Proto proto = protoOf(fd.get());
    if (proto == Proto::Other) {
        if (act == Act::Connect || act == Act::Send) count({act, proto, a.host(), who(tgid, tid)});  // no real port
        return;
    }
    if (act == Act::Listen) {
        sockaddr_storage ss{};
        socklen_t n = sizeof ss;
        if (getsockname(fd.get(), reinterpret_cast<sockaddr*>(&ss), &n) < 0) return;
        auto bound = Addr::from(ss, n);
        if (!bound) return;  // a unix socket
        a = *bound;
    }
    if (act == Act::Bind) {
        auto s = a.scope();
        bool outside = s == Scope::External || s == Scope::TestNet;
        if (proto == Proto::Udp && a.port != 0 && !outside) act = Act::UdpBind;
        else if (proto == Proto::Tcp && a.port != 0) run_.tcpBound.insert(a.port);
        // The Listen that follows says more, but there is none if 127.0.0.1 is gone.
        if (act == Act::Bind && !outside && (s != Scope::Loopback || proto != Proto::Tcp)) return;
    }
    count({act, proto, a, who(tgid, tid)});
    if (proto == Proto::Tcp && (act == Act::Connect || act == Act::Send)) attempt({run_.now(), who(tgid, tid), a});
    if (act == Act::Connect || act == Act::Send) onOutbound_(proto, a);
}

void Observer::look(int tid, int nr, const unsigned long long* arg, unsigned arch) {
#if defined(__x86_64__)
    if (arch != AUDIT_ARCH_X86_64) {
#else
    if (arch != AUDIT_ARCH_AARCH64) {
#endif
        run_.blind.insert("A 32-bit program used the network. Those calls are not checked.");
        return;
    }
    nr &= ~0x40000000;
    auto on = [&](Act act, const std::optional<Addr>& a) {
        if (a) record(act, tid, int(arg[0]), *a);
    };
    switch (nr) {
        case SYS_connect: on(Act::Connect, readAddr(tid, arg[1], arg[2])); break;
        case SYS_bind: on(Act::Bind, readAddr(tid, arg[1], arg[2])); break;
        case SYS_listen: record(Act::Listen, tid, int(arg[0]), {}); break;
        case SYS_sendto:
            if (wantsAddresses(tid, arg)) run_.askedOwn.insert(who(threadGroup(tid), tid));
            on(Act::Send, readAddr(tid, arg[4], arg[5]));
            break;
        case SYS_sendmsg:
        case SYS_sendmmsg: {
            // The kernel takes no more than 1024 at once.
            unsigned long long count = nr == SYS_sendmsg ? 1 : std::min<unsigned long long>(arg[2], 1024);
            size_t step = nr == SYS_sendmsg ? sizeof(msghdr) : sizeof(mmsghdr);
            for (unsigned long long i = 0; i < count; ++i) {
                msghdr m;
                if (!readFrom(tid, arg[1] + i * step, &m, sizeof m)) break;
                on(Act::Send, readAddr(tid, reinterpret_cast<unsigned long long>(m.msg_name), m.msg_namelen));
            }
            break;
        }
    }
}

bool Observer::step() {
    seccomp_notif q{};
    if (ioctl(fd_, SECCOMP_IOCTL_NOTIF_RECV, &q) < 0) return errno == EINTR || errno == ENOENT || errno == EAGAIN;
    call_ = q.id;
    look(int(q.pid), q.data.nr, reinterpret_cast<const unsigned long long*>(q.data.args), q.data.arch);
    seccomp_notif_resp r{};
    r.id = q.id;
    r.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    ioctl(fd_, SECCOMP_IOCTL_NOTIF_SEND, &r);
    return true;
}

}  // namespace six
