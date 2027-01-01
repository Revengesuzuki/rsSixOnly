// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

namespace six {

class Fd {
public:
    Fd() = default;
    explicit Fd(int fd) : fd_(fd) {}
    Fd(Fd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    Fd& operator=(Fd&& o) noexcept {
        if (this != &o) reset(std::exchange(o.fd_, -1));
        return *this;
    }
    ~Fd() { reset(); }
    int get() const { return fd_; }
    int release() { return std::exchange(fd_, -1); }
    void reset(int fd = -1) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = fd;
    }
    explicit operator bool() const { return fd_ >= 0; }

private:
    int fd_ = -1;
};

// How many bytes the letter at i has in UTF-8. 0 if it is none.
inline size_t letter(const std::string& s, size_t i) {
    auto c = static_cast<unsigned char>(s[i]);
    const size_t n = c < 0x80 ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
    if (i + n > s.size()) return 0;
    for (size_t k = 1; k < n; ++k)
        if ((static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80) return 0;
    return n;
}

// Without bytes that are no letter, and without characters that control a
// terminal. U+0080 to U+009F do that as well.
inline std::string readable(const std::string& s) {
    std::string out;
    for (size_t i = 0, n; i < s.size(); i += std::max<size_t>(n, 1)) {
        n = letter(s, i);
        auto c = static_cast<unsigned char>(s[i]);
        if (n == 0 || (n == 1 && (c < 32 || c == 127)) || (c == 0xc2 && static_cast<unsigned char>(s[i + 1]) < 0xa0)) out += '?';
        else out.append(s, i, n);
    }
    return out;
}

// Text from elsewhere, for the terminal: one line, and nothing that a workflow of
// GitHub takes for a command. It looks for :: after leading spaces and for ##[
// anywhere in a line.
inline std::string oneLine(std::string s) {
    s = readable(s);
    for (size_t i = 0; (i = s.find("##[", i)) != std::string::npos;) s.insert(i + 2, " ");
    if (size_t i = s.find_first_not_of(' '); i != std::string::npos && s.compare(i, 2, "::") == 0) s.insert(i + 1, " ");
    return s;
}

// The files that replace lists of the system inside a run. Only these are removed.
inline void removeFolder(const std::string& dir) {
    if (dir.empty()) return;
    for (const char* name : {"/hosts", "/resolv.conf", "/resolv6.conf", "/nsswitch.conf"}) unlink((dir + name).c_str());
    rmdir(dir.c_str());
}

// The network could not be set up, so nothing was checked.
struct SetupError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void failErrno(const std::string& what) {
    throw SetupError(what + ": " + std::strerror(errno));
}

}  // namespace six
