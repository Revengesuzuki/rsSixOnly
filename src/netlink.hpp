// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>

#include "addr.hpp"

// The few rtnetlink requests the tool needs, applied to the caller's network namespace.
namespace six::nl {

void makeVeth(const std::string& name, const std::string& peer, int peerNamespace);
void up(const std::string& name);
void address(const std::string& name, const Addr& a, int prefix);
void defaultVia(const std::string& name, const Addr& gateway);
void removeLoopback4();
void waitForLinkLocal(const std::string& name);  // two seconds at most
void everythingIsLost6();         // drops all other IPv6 packets without a word
void everythingIsLocal(bool v6);  // lets this namespace accept connections to any address

}  // namespace six::nl
