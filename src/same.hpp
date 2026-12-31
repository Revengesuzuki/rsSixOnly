// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>
#include <vector>

#include "judge.hpp"

namespace six {

// The machine that asks. Both addresses are reserved for examples.
inline constexpr const char* kAsker6 = "2001:db8:51:100::66";
inline constexpr const char* kAsker4 = "198.51.100.66";

enum class Same { Yes, No, Unclear };

struct Compared {
    Same same = Same::Unclear;
    std::string why;          // the difference, or why there is no answer
    bool address = false;     // the answers name the machine that asked
    bool changing = false;    // the content is another one each time
    std::string error;        // the status line, if it is the same and says that this failed
};

// Answers over IPv4, IPv6, IPv6 and IPv4, in this order.
Compared compareAnswers(const Round& r);
// A difference has to show in this many rounds, with none that shows the same
// answers. A round without a clear result, such as a lost answer, is made again.
inline constexpr int kSteady = 3;
inline constexpr size_t kMostRounds = 6;
bool settled(const std::vector<Round>& rounds);
Verdict judgeSame(const Run& r, const Context& ctx);
// No more than this is read of an answer.
inline constexpr size_t kMostText = 256 * 1024;
// What a server is asked. It gets the name of its machine, not an address.
std::string request(const Question& q);
// Whether nothing can follow what has arrived.
bool complete(const std::string& http);

}  // namespace six
