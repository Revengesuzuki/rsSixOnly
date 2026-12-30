// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "addr.hpp"

namespace six::dns {

inline constexpr uint16_t kA = 1, kAaaa = 28;

struct Message {
    uint16_t id = 0;
    bool response = false;
    bool cut = false;             // too long for UDP, the rest needs TCP
    int rcode = 0;
    std::string name;             // lower case, no trailing dot
    uint16_t type = 0;
    std::vector<Addr> addresses;  // A and AAAA answers, CNAME targets included
};

std::optional<Message> parse(std::span<const uint8_t> packet);
std::vector<uint8_t> question(uint16_t id, const std::string& name, uint16_t type);

// The answer to a question about localhost (RFC 6761), or about the names of
// addresses that exist only on the private link (RFC 6303). Empty for the rest.
std::vector<uint8_t> local(std::span<const uint8_t> packet);

// Asks the machine's resolvers one after the other. nullopt means no usable answer came back.
std::optional<std::vector<Addr>> ask(const std::vector<Addr>& resolvers, const std::string& name, uint16_t type);

// The resolver that answered last is asked first, so a silent one costs time only once.
inline size_t preferred = 0;

// Whether systems ask the next resolver after this answer: SERVFAIL, NOTIMP and
// REFUSED say nothing about the name, and neither does an empty answer from a
// server that does not look names up for others.
bool unhelpful(std::span<const uint8_t> packet);

}  // namespace six::dns
