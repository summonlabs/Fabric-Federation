// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Shared command-line helpers for the Fabric Federation tools.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "fabric_federation/authority.hpp"
#include "fabric_federation/coordinator.hpp"
#include "fabric_federation/evidence.hpp"
#include "fabric_federation/ids.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/scope.hpp"
#include "fabric_federation/state.hpp"

namespace ffed::app {

struct Arguments {
  std::vector<std::string> raw;

  [[nodiscard]] bool has(std::string_view name) const;
  [[nodiscard]] std::string get(std::string_view name, std::string_view fallback = {}) const;
  [[nodiscard]] std::uint64_t get_u64(std::string_view name, std::uint64_t fallback) const;
  [[nodiscard]] std::vector<std::string> get_all(std::string_view name) const;
};

// What one option of a program takes.
enum class OptionKind : std::uint8_t { Flag, Text, Number };

struct OptionRule {
  std::string_view name;
  OptionKind kind = OptionKind::Text;
  std::uint64_t minimum = 0;
  std::uint64_t maximum = 0xffffffffffffffffull;
};

// Reads a whole word as a decimal number between the two bounds. Signs, other
// letters and numbers that do not fit are refused.
[[nodiscard]] bool parse_number(std::string_view text, std::uint64_t minimum,
                                std::uint64_t maximum, std::uint64_t& out);

// Checks a whole command line against the options of a program, so that it is
// refused before it has any effect: an option the program does not have, one
// that is repeated, one without its value, a number that is not one or is out
// of range, and a word that belongs to no option. The first `words` arguments
// are not options.
[[nodiscard]] fabric_federation::Status check_arguments(const Arguments& arguments,
                                                        const std::vector<OptionRule>& rules,
                                                        std::size_t words = 0);

// Reads the next word of an operator command as a number. False when the word is
// missing or is not a number as a whole; `present` tells the two apart.
[[nodiscard]] bool next_number(std::istringstream& stream, std::uint64_t& out, bool& present);

// True when a command has no words left.
[[nodiscard]] bool command_ends(std::istringstream& stream);

// Serves the newline-delimited operator channel, one connection after the other
// and one command after the other, until `answer` has set `stopping`.
void serve_operator_channel(fabric_federation::Listener& listener, std::atomic<bool>& stopping,
                            const std::function<std::string(const std::string&)>& answer);

// Writes out what is still buffered for standard output. False when any of the
// output of this program could not be written.
[[nodiscard]] bool output_written();

// Parses "--name value" and "--flag" forms. A "--" terminator stops parsing.
[[nodiscard]] Arguments parse_arguments(int argc, char* argv[], int first = 1);

// Parses "scope:verb" or just "scope" (verb defaults to observe).
[[nodiscard]] fabric_federation::Result<std::vector<fabric_federation::ScopeGrant>> parse_grants(
    std::string_view text, fabric_federation::AuthorityVerb default_verb);

// Parses "scope:verb:mode[:weight[:not_after]]".
[[nodiscard]] fabric_federation::Result<std::vector<fabric_federation::DelegationTerms>>
parse_terms(std::string_view text);

// Parses "capability:version[:known|:unknown]".
[[nodiscard]] fabric_federation::Result<std::vector<fabric_federation::CapabilityStatement>>
parse_capabilities(std::string_view text);

// Parses the compact constitution description used by the tools:
//   "gen=1;caps=...;retained=...;delegated=...;desc=free text"
// Member and domain identities are supplied separately.
[[nodiscard]] fabric_federation::Result<fabric_federation::MemberConstitution> parse_constitution(
    std::string_view spec, const fabric_federation::MemberId& member,
    const fabric_federation::FabricDomainId& domain);

// Renders a decision for humans or as JSON.
[[nodiscard]] std::string render_decision(const fabric_federation::AuthorityDecision& decision,
                                          bool json);

}  // namespace ffed::app
