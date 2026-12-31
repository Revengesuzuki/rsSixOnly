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
// addresses that exist only on the private link (RFC 6303). Behind NAT64 also about
// ipv4only.arpa, which programs ask to learn the prefix (RFC 7050), and about the
// names of the gateway's addresses. Empty for the rest.
std::vector<uint8_t> local(std::span<const uint8_t> packet, bool behindNat64 = false);

// DNS64 (RFC 6147). Whether an answer about an AAAA record has none that can be
// used, so that one is made from the A record.
bool lacksAaaa(std::span<const uint8_t> answer);
// The same question about the A record.
std::vector<uint8_t> askForA(std::vector<uint8_t> question);
// The answer about the A record, turned into one about the AAAA record. Empty if
// there is no A record. Longer ones than most are cut, and TCP has the rest.
std::vector<uint8_t> dns64(std::span<const uint8_t> answer, size_t most);
// How long an answer over UDP may be.
size_t roomFor(std::span<const uint8_t> question);

// Asks the machine's resolvers one after the other. nullopt means no usable answer came back.
std::optional<std::vector<uint8_t>> askRaw(const std::vector<Addr>& resolvers, std::span<const uint8_t> question);
std::optional<std::vector<Addr>> ask(const std::vector<Addr>& resolvers, const std::string& name, uint16_t type);

// The resolver that answered last is asked first, so a silent one costs time only once.
inline size_t preferred = 0;

// Whether systems ask the next resolver after this answer: SERVFAIL, NOTIMP and
// REFUSED say nothing about the name, and neither does an empty answer from a
// server that does not look names up for others.
bool unhelpful(std::span<const uint8_t> packet);

}  // namespace six::dns
