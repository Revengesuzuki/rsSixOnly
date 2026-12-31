// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <unistd.h>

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

// Text from elsewhere, for the terminal: one line, and nothing that a workflow of
// GitHub takes for a command. It looks for :: after leading spaces and for ##[
// anywhere in a line.
inline std::string oneLine(std::string s) {
    for (char& c : s)
        if (static_cast<unsigned char>(c) < 32 || c == 127) c = '?';
    for (size_t i = 0; (i = s.find("##[", i)) != std::string::npos;) s.insert(i + 2, " ");
    if (size_t i = s.find_first_not_of(' '); i != std::string::npos && s.compare(i, 2, "::") == 0) s.insert(i + 1, " ");
    return s;
}

// The network could not be set up, so nothing was checked.
struct SetupError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void failErrno(const std::string& what) {
    throw SetupError(what + ": " + std::strerror(errno));
}

}  // namespace six
