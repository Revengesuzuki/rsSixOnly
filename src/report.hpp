// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <ostream>
#include <string>
#include <string_view>

#include "judge.hpp"

namespace six {

void print(std::ostream& o, const Verdict& v);
// Every report begins with this.
inline constexpr std::string_view kReportStart = "{\n  \"version\": ";
std::string json(const Verdict& v, const std::string& version, const Run* normal, const Run* sixOnly, const Run* nat64 = nullptr);
std::string markdown(const Verdict& v);     // for the summary page of a workflow
std::string annotations(const Verdict& v);  // workflow commands, one warning for each finding

}  // namespace six
