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

// The answer to a question about localhost (RFC 6761), empty for other names.
std::vector<uint8_t> localhost(std::span<const uint8_t> packet);

// Asks one resolver directly. nullopt means no usable answer came back.
std::optional<std::vector<Addr>> ask(const Addr& resolver, const std::string& name, uint16_t type);

}  // namespace six::dns
