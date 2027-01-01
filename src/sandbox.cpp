// SPDX-License-Identifier: GPL-3.0-or-later
#include "sandbox.hpp"

#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "netlink.hpp"
#include "same.hpp"

namespace six {

enum class Tag : int { Socket, Ask, Signal, Notify, HostPort, Table, Reply, NoStart, Exit, Failed, Done };

struct Packet {
    Tag tag{};
    int value = 0;  // socket type, signal, errno or exit code
    Addr addr{};
    char text[200] = {};
};

namespace {

bool sendPacket(int s, const Packet& p, int fd = -1) {
    iovec io{const_cast<Packet*>(&p), sizeof p};
    alignas(cmsghdr) char c[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    if (fd >= 0) {
        m.msg_control = c;
        m.msg_controllen = sizeof c;
        auto* h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof fd);
        std::memcpy(CMSG_DATA(h), &fd, sizeof fd);
    }
    return sendmsg(s, &m, MSG_NOSIGNAL) == ssize_t(sizeof p);
}

bool recvPacket(int s, Packet& p, Fd* fd = nullptr) {
    iovec io{&p, sizeof p};
    alignas(cmsghdr) char c[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = c;
    m.msg_controllen = sizeof c;
    ssize_t n;
    do n = recvmsg(s, &m, MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    if (n != ssize_t(sizeof p)) return false;
    if (auto* h = CMSG_FIRSTHDR(&m); h && h->cmsg_type == SCM_RIGHTS) {
        int got;
        std::memcpy(&got, CMSG_DATA(h), sizeof got);
        Fd f(got);
        if (fd) *fd = std::move(f);
    }
    return true;
}

void put(const std::string& path, const std::string& text) {
    Fd f(open(path.c_str(), O_WRONLY | O_CLOEXEC));
    if (!f || write(f.get(), text.data(), text.size()) != ssize_t(text.size())) failErrno("writing " + path);
}

#if defined(__x86_64__)
constexpr unsigned kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr unsigned kArch = AUDIT_ARCH_AARCH64;
#else
#error "rsSixOnly supports x86-64 and arm64 Linux"
#endif

int installFilter() {
    std::vector<sock_filter> f;
    auto stmt = [&](unsigned code, unsigned k) { f.push_back(BPF_STMT(uint16_t(code), k)); };
    auto when = [&](unsigned nr, unsigned action) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        stmt(BPF_RET | BPF_K, action);
    };
    stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kArch, 0, 0));
    size_t jump = f.size() - 1;
    stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr));
    for (unsigned nr : {SYS_connect, SYS_bind, SYS_listen, SYS_sendto, SYS_sendmsg, SYS_sendmmsg})
        when(nr, SECCOMP_RET_USER_NOTIF);
    // io_uring would hide network calls. Programs fall back when it is missing.
    when(SYS_io_uring_setup, SECCOMP_RET_ERRNO | ENOSYS);
#if defined(__x86_64__)
    // x32 calls carry a flag bit in the number.
    for (unsigned nr : {SYS_connect, SYS_bind, SYS_listen, SYS_sendto}) when(nr | 0x40000000u, SECCOMP_RET_USER_NOTIF);
#endif
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[jump].jf = uint8_t(f.size() - jump - 1);
    // 32-bit programs: only notice that they use the network.
    stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr));
#if defined(__x86_64__)
    for (unsigned nr : {102u, 359u}) when(nr, SECCOMP_RET_USER_NOTIF);  // socketcall, socket
#else
    when(281u, SECCOMP_RET_USER_NOTIF);  // socket
#endif
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    sock_fprog p{uint16_t(f.size()), f.data()};
    return int(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p));
}

// sendmsg is filtered as soon as the filter is in place, so a second process
// that shares our descriptors, but not the filter, sends the listener out.
void installAndSendFilter(int ctl) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) failErrno("pipe");
    pid_t mate = pid_t(syscall(SYS_clone, CLONE_FILES | SIGCHLD, nullptr, nullptr, nullptr, nullptr));
    if (mate < 0) failErrno("clone");
    if (mate == 0) {
        int fd = -1;
        bool ok = read(p[0], &fd, sizeof fd) == sizeof fd && fd >= 0 && sendPacket(ctl, {Tag::Notify, 0, {}, {}}, fd);
        _exit(ok ? 0 : 1);
    }
    int fd = installFilter();
    int err = errno;
    if (write(p[1], &fd, sizeof fd) != sizeof fd) fd = -1;
    int st = 0;
    waitpid(mate, &st, 0);
    close(p[0]);
    close(p[1]);
    if (fd < 0 || st != 0) {
        errno = err;
        failErrno("installing the seccomp filter (Linux 5.6 or newer is needed)");
    }
    close(fd);
}

std::string outputOf(const std::string& command) {
    std::string out;
    if (FILE* f = popen((command + " 2>/dev/null").c_str(), "r")) {
        char b[512];
        for (size_t n; (n = fread(b, 1, sizeof b, f)) > 0;) out.append(b, n);
        pclose(f);
    }
    return out;
}

// Under sudo the command still runs as the person who typed it.
struct Caller {
    uid_t uid = 0;  // 0 means: stay as we are
    gid_t gid = 0;
    std::vector<gid_t> groups;
    std::string name, home;

    // Asks the system's own tools, because a static program cannot load the
    // modules that know about users from a directory server.
    static Caller find() {
        Caller c;
        const char *u = getenv("SUDO_UID"), *g = getenv("SUDO_GID");
        if (geteuid() != 0 || !u || !g) return c;
        c.uid = uid_t(std::strtoul(u, nullptr, 10));
        c.gid = gid_t(std::strtoul(g, nullptr, 10));
        if (c.uid == 0) return c;
        std::string id = std::to_string(c.uid);
        std::istringstream ids(outputOf("/usr/bin/id -G " + id));
        for (gid_t n; ids >> n;) c.groups.push_back(n);
        if (c.groups.empty()) c.groups.push_back(c.gid);
        std::istringstream entry(outputOf("/usr/bin/getent passwd " + id));
        std::string field[6];
        for (auto& f : field) std::getline(entry, f, ':');
        c.name = field[0];
        c.home = field[5];
        return c;
    }
    void become() const {
        if (uid == 0) return;
        if (setgroups(groups.size(), groups.data())) failErrno("setgroups");
        if (setresgid(gid, gid, gid) || setresuid(uid, uid, uid)) failErrno("setresuid");
        if (!home.empty()) setenv("HOME", home.c_str(), 1);
        if (!name.empty()) {
            setenv("USER", name.c_str(), 1);
            setenv("LOGNAME", name.c_str(), 1);
        }
    }
};

void quietLink() {
    // A machine that boots with ipv6.disable_ipv6=1 has it off in every new network.
    put("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0");
    // Without this the link-local address stays unusable for a second.
    put("/proc/sys/net/ipv6/conf/default/accept_dad", "0");
    put("/proc/sys/net/ipv6/conf/default/dad_transmits", "0");
    // The machine's own setting may be to have none.
    put("/proc/sys/net/ipv6/conf/default/addr_gen_mode", "0");
}

// A new network starts with the kernel's own answer to who may ping and who may
// open a low port. Many systems let everybody ping.
struct Permissions {
    static constexpr const char* kPing = "/proc/sys/net/ipv4/ping_group_range";
    static constexpr const char* kLowPorts = "/proc/sys/net/ipv4/ip_unprivileged_port_start";
    unsigned long from = 1, to = 0;
    std::string lowPorts;

    static Permissions ofThisMachine() {
        Permissions p;
        std::ifstream(kPing) >> p.from >> p.to;
        std::ifstream(kLowPorts) >> p.lowPorts;
        return p;
    }
    void apply(gid_t gid) const {
        // A normal user's namespace knows no group but the user's own.
        if (from <= gid && gid <= to) put(kPing, std::to_string(gid) + " " + std::to_string(gid));
        if (!lowPorts.empty()) put(kLowPorts, lowPorts);
    }
};

void overlay(const std::string& from, const char* onto) {
    if (from.empty()) return;
    char real[4096];
    if (!realpath(onto, real)) throw SetupError(std::string(onto) + " does not exist");
    if (mount(from.c_str(), real, nullptr, MS_BIND, nullptr) < 0) failErrno(std::string("mounting over ") + onto);
}

// Bound to a, listening if it is TCP. Empty with errno set if that failed.
Fd boundSocket(int type, const Addr& a) {
    Fd s(socket(a.v6 ? AF_INET6 : AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!s) return s;
    int on = 1;
    if (a.v6) {
        setsockopt(s.get(), IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
        setsockopt(s.get(), IPPROTO_IPV6, 78 /* IPV6_FREEBIND */, &on, sizeof on);
    } else {
        setsockopt(s.get(), IPPROTO_IP, IP_FREEBIND, &on, sizeof on);
    }
    setsockopt(s.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    sockaddr_storage ss;
    socklen_t len = a.to(ss);
    if (bind(s.get(), reinterpret_cast<sockaddr*>(&ss), len) < 0 || (type == SOCK_STREAM && listen(s.get(), 512) < 0)) {
        int err = errno;
        s.reset();
        errno = err;
    }
    return s;
}

[[noreturn]] void commandProcess(const Sandbox::Options& o, const Caller& caller, const Permissions& rights, int ctl, int ready, int go) {
    // Ctrl-C waits until the command itself can get it.
    sigset_t ctrlC, before;
    sigemptyset(&ctrlC);
    sigaddset(&ctrlC, SIGINT);
    sigprocmask(SIG_BLOCK, &ctrlC, &before);
    try {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (unshare(CLONE_NEWNET | CLONE_NEWNS) < 0) failErrno("creating a network namespace");
        if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) < 0) failErrno("making mounts private");
        if (access("/proc/sys/net/ipv6/conf", F_OK) != 0) throw SetupError("this kernel runs without IPv6 (ipv6.disable=1 at boot does that)");
        quietLink();
        rights.apply(caller.uid ? caller.gid : getegid());
        nl::up("lo");
        char b = 1;
        if (write(ready, &b, 1) != 1 || read(go, &b, 1) != 1) _exit(125);  // the helper already reported
        nl::address("eth0", *Addr::parse(kApp6), 64);
        if (o.ipv4) nl::address("eth0", *Addr::parse(kApp4), 24);
        if (o.spare4) nl::address("eth0", *Addr::parse(kApp4), 32);
        nl::up("eth0");
        nl::defaultVia("eth0", *Addr::parse(kGate6));
        if (o.ipv4) nl::defaultVia("eth0", *Addr::parse(kGate4));
        if (!o.loopback4) nl::removeLoopback4();
        nl::waitForLinkLocal("eth0");
        for (auto& a : o.hostPorts) {
            if (!a.v6 && !o.loopback4) continue;
            Fd s = boundSocket(SOCK_STREAM, a);
            if (!s || !sendPacket(ctl, {Tag::HostPort, 0, a, {}}, s.get())) failErrno("listening on " + a.text());
        }
        for (int i = 0; i < 4; ++i) {
            Fd t(open(("/proc/self/net/" + std::string(kTableNames[i])).c_str(), O_RDONLY | O_CLOEXEC));
            if (!t || !sendPacket(ctl, {Tag::Table, i, {}, {}}, t.get())) failErrno("reading the list of sockets");
        }
        overlay(o.resolvConf, "/etc/resolv.conf");
        overlay(o.nsswitch, "/etc/nsswitch.conf");
        overlay(o.hosts, "/etc/hosts");
        installAndSendFilter(ctl);
        caller.become();
    } catch (const SetupError& e) {
        Packet p{Tag::Failed, 0, {}, {}};
        std::snprintf(p.text, sizeof p.text, "%s", e.what());
        sendPacket(ctl, p);
        _exit(125);
    }
    prctl(PR_SET_PDEATHSIG, SIGKILL);  // cleared by the change of user
    // A command that ends its whole process group must not take us with it. On a
    // terminal it stays in ours, because only one group can read from there.
    if (!isatty(0)) setpgid(0, 0);
    std::vector<char*> argv;
    for (auto& a : o.command) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    signal(SIGPIPE, SIG_DFL);
    struct sigaction was;
    if (sigaction(SIGINT, nullptr, &was) == 0 && was.sa_handler != SIG_IGN) signal(SIGINT, SIG_DFL);
    sigprocmask(SIG_SETMASK, &before, nullptr);
    execvp(argv[0], argv.data());
    int err = errno;
    sendPacket(ctl, {Tag::NoStart, err, {}, {}});
    std::fprintf(stderr, "rssixonly: cannot run %s: %s\n", oneLine(argv[0]).c_str(), std::strerror(err));
    _exit(err == ENOENT ? 127 : 126);
}

void serveSocket(int ctl, const Packet& q) {
    Fd s = boundSocket(q.value, q.addr);
    Packet r{Tag::Reply, s ? 0 : errno, {}, {}};
    sendPacket(ctl, r, s.get());
}

// Connects to the command from the address of another machine.
void serveAsk(int ctl, const Packet& q) {
    Fd s(socket(q.addr.v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    int on = 1;
    sockaddr_storage from, to;
    socklen_t fromLen = Addr::parse(q.addr.v6 ? kAsker6 : kAsker4)->to(from), toLen = q.addr.to(to);
    bool ok = s && (q.addr.v6 ? setsockopt(s.get(), IPPROTO_IPV6, 78 /* IPV6_FREEBIND */, &on, sizeof on) : setsockopt(s.get(), IPPROTO_IP, IP_FREEBIND, &on, sizeof on)) == 0 &&
              bind(s.get(), reinterpret_cast<sockaddr*>(&from), fromLen) == 0 &&
              (connect(s.get(), reinterpret_cast<sockaddr*>(&to), toLen) == 0 || errno == EINPROGRESS);
    if (!ok) s.reset();
    sendPacket(ctl, {Tag::Reply, ok ? 0 : errno, {}, {}}, s.get());
}

std::vector<pid_t> children() {
    std::vector<pid_t> out;
    const std::string self = std::to_string(getpid());
    if (std::ifstream f("/proc/self/task/" + self + "/children"); f) {
        for (pid_t p; f >> p;) out.push_back(p);
        return out;
    }
    // A kernel without CONFIG_PROC_CHILDREN has no such list.
    std::error_code none;
    for (auto& entry : std::filesystem::directory_iterator("/proc", none)) {
        std::string pid = entry.path().filename(), stat, state, parent;
        if (pid.find_first_not_of("0123456789") != std::string::npos) continue;
        std::ifstream f(entry.path() / "stat");
        std::getline(f, stat);
        // The name of the program is in brackets and can hold anything.
        std::istringstream rest(stat.substr(stat.rfind(')') + 1));
        if (rest >> state >> parent && parent == self) out.push_back(pid_t(std::stol(pid)));
    }
    return out;
}

// Everything the command left behind is now a child of the helper.
void reapLeftovers() {
    for (int round = 0; round < 100; ++round) {
        for (pid_t p : children()) kill(p, SIGKILL);
        pid_t r;
        while ((r = waitpid(-1, nullptr, WNOHANG)) > 0) {}
        if (r < 0) return;
        usleep(20000);
    }
}

[[noreturn]] void helperProcess(const Sandbox::Options& o, const Caller& caller, const Permissions& rights, int ctl) {
    pid_t cmd = -1;
    bool killed = false;  // rsSixOnly is gone without a word
    try {
        // No death signal here: when rsSixOnly is killed, the end of the control
        // socket says so, and what the command started still gets cleaned up.
        prctl(PR_SET_CHILD_SUBREAPER, 1);
        if (uid_t uid = geteuid(); uid != 0) {
            gid_t gid = getegid();
            if (unshare(CLONE_NEWUSER) < 0) failErrno("creating a user namespace");
            put("/proc/self/setgroups", "deny");
            put("/proc/self/uid_map", std::to_string(uid) + " " + std::to_string(uid) + " 1");
            put("/proc/self/gid_map", std::to_string(gid) + " " + std::to_string(gid) + " 1");
        }
        int ready[2], go[2];
        if (pipe2(ready, O_CLOEXEC) < 0 || pipe2(go, O_CLOEXEC) < 0) failErrno("pipe");
        sigset_t chld, old;
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        cmd = fork();
        if (cmd < 0) failErrno("fork");
        if (cmd == 0) {
            close(ready[0]);
            close(go[1]);
            commandProcess(o, caller, rights, ctl, ready[1], go[0]);
        }
        sigprocmask(SIG_BLOCK, &chld, &old);
        // Ctrl-C belongs to the command. The helper stays to clean up.
        signal(SIGINT, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        close(ready[1]);
        close(go[0]);
        char b;
        if (read(ready[0], &b, 1) != 1) _exit(125);  // the command process already reported
        Fd appNs(open(("/proc/" + std::to_string(cmd) + "/ns/net").c_str(), O_RDONLY | O_CLOEXEC));
        if (!appNs) failErrno("opening the network namespace");
        if (unshare(CLONE_NEWNET) < 0) failErrno("creating the outside namespace");
        // /proc/sys/net follows the reader, so no new mount is needed here.
        quietLink();
        nl::up("lo");
        nl::makeVeth("out0", "eth0", appNs.get());
        nl::address("out0", *Addr::parse(kGate6), 64);
        if (o.ipv4) nl::address("out0", *Addr::parse(kGate4), 24);
        nl::up("out0");
        o.lossy6 ? nl::everythingIsLost6() : nl::everythingIsLocal(true);
        if (o.ipv4) nl::everythingIsLocal(false);
        if (write(go[1], &b, 1) != 1) _exit(125);

        Fd sig(signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK));
        bool running = true;
        for (;;) {
            pollfd pf[2] = {{ctl, POLLIN, 0}, {sig.get(), POLLIN, 0}};
            if (poll(pf, 2, -1) < 0 && errno != EINTR) break;
            if (pf[1].revents) {
                signalfd_siginfo si;
                while (read(sig.get(), &si, sizeof si) > 0) {}
                int st;
                pid_t p;
                while ((p = waitpid(-1, &st, WNOHANG)) > 0)
                    if (p == cmd) {
                        running = false;
                        sendPacket(ctl, {Tag::Exit, WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st), {}, {}});
                    }
            }
            if (pf[0].revents) {
                Packet q;
                if (!recvPacket(ctl, q)) {
                    killed = true;
                    break;
                }
                if (q.tag == Tag::Done) break;
                if (q.tag == Tag::Socket) serveSocket(ctl, q);
                if (q.tag == Tag::Ask) serveAsk(ctl, q);
                // Ctrl-C goes to a whole process group, here the command's own.
                if (q.tag == Tag::Signal && running && (q.value != SIGINT || kill(-cmd, SIGINT) != 0)) kill(cmd, q.value);
            }
        }
    } catch (const SetupError& e) {
        Packet p{Tag::Failed, 0, {}, {}};
        std::snprintf(p.text, sizeof p.text, "%s", e.what());
        sendPacket(ctl, p);
    }
    reapLeftovers();
    if (killed) removeFolder(o.folder);
    _exit(0);
}

}  // namespace

Sandbox::Sandbox(const Options& o) {
    int sp[2];
    const Caller caller = Caller::find();
    const Permissions rights = Permissions::ofThisMachine();
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) < 0) failErrno("socketpair");
    ctl_.reset(sp[0]);
    Fd theirs(sp[1]);
    std::fflush(nullptr);
    helper_ = fork();
    if (helper_ < 0) failErrno("fork");
    if (helper_ == 0) {
        close(sp[0]);
        helperProcess(o, caller, rights, sp[1]);
    }
    theirs.reset();
    // The relay needs two descriptors for each connection. The command keeps the
    // usual limit, because some programs cannot handle a higher one.
    getrlimit(RLIMIT_NOFILE, &files_);
    rlimit most{files_.rlim_max, files_.rlim_max};
    setrlimit(RLIMIT_NOFILE, &most);
    Packet p;
    bool got;
    while ((got = recvPacket(ctl_.get(), p, &notify_)) && (p.tag == Tag::HostPort || p.tag == Tag::Table)) {
        if (p.tag == Tag::Table) tables_[size_t(p.value)] = std::move(notify_);
        else hostSockets_.emplace_back(p.addr, std::move(notify_));
    }
    if (!got || p.tag != Tag::Notify || !notify_) {
        ctl_.reset();
        waitpid(helper_, nullptr, 0);
        throw SetupError(got && p.tag == Tag::Failed ? p.text : "the sandbox ended early");
    }
}

Sandbox::~Sandbox() {
    // Closing the listener first frees calls that still wait for an answer.
    notify_.reset();
    sendPacket(ctl_.get(), {Tag::Done, 0, {}, {}});
    ctl_.reset();
    waitpid(helper_, nullptr, 0);
    setrlimit(RLIMIT_NOFILE, &files_);
}

Fd Sandbox::outsideSocket(int type, const Addr& a) {
    if (!sendPacket(ctl_.get(), {Tag::Socket, type, a, {}})) return {};
    return reply();
}

Fd Sandbox::askingSocket(bool v6, uint16_t port) {
    if (!sendPacket(ctl_.get(), {Tag::Ask, 0, *Addr::parse(v6 ? kApp6 : kApp4, port), {}})) return {};
    return reply();
}

Fd Sandbox::reply() {
    for (;;) {
        Packet p;
        Fd fd;
        if (!recvPacket(ctl_.get(), p, &fd)) return {};
        note(p);  // crossed with our request
        if (p.tag == Tag::Reply) return fd;
    }
}

void Sandbox::note(const Packet& p) {
    if (p.tag == Tag::Exit) exit_ = p.value;
    if (p.tag == Tag::NoStart) started_ = false;
}

bool Sandbox::readExit(int& code) {
    if (exit_ < 0) {
        pollfd pf{ctl_.get(), POLLIN, 0};
        Packet p;
        if (poll(&pf, 1, 0) <= 0) return false;
        if (!recvPacket(ctl_.get(), p)) exit_ = 125;
        else note(p);
        if (exit_ < 0) return false;
    }
    code = exit_;
    return true;
}

void Sandbox::signalCommand(int sig) { sendPacket(ctl_.get(), {Tag::Signal, sig, {}, {}}); }

}  // namespace six
