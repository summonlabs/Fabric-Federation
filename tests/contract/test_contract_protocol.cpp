// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What protocol.hpp and random.hpp promise.
#include <atomic>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "fabric_federation/client.hpp"
#include "fabric_federation/protocol.hpp"
#include "fabric_federation/random.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

// Sends one frame over a real connection and reports what read_message makes
// of it.
Status received(std::uint16_t type) {
  auto listener = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(listener.has_value());
  auto client = Socket::connect(Endpoint{"127.0.0.1", listener.value().port()});
  FFED_REQUIRE(client.has_value());
  auto served = listener.value().accept();
  FFED_REQUIRE(served.has_value());
  FFED_REQUIRE(write_message(client.value(), static_cast<MessageType>(type), {}).ok());
  auto message = read_message(served.value());
  return message.has_value() ? Status::success() : message.status();
}

std::filesystem::path scratch_file(const std::string& name) {
  static std::atomic<unsigned> counter{0};
#if defined(_WIN32)
  const auto process = static_cast<unsigned long long>(::GetCurrentProcessId());
#else
  const auto process = static_cast<unsigned long long>(::getpid());
#endif
  return std::filesystem::temp_directory_path() /
         ("ffed-protocol-" + std::to_string(process) + "-" + std::to_string(counter.fetch_add(1)) +
          "-" + name);
}

constexpr std::uint16_t kNoSuchReason = 60000;
constexpr std::uint16_t kNoSuchCode = static_cast<std::uint16_t>(ErrorCode::Internal) + 1;

template <class T>
void check_round_trip(const T& value) {
  Writer first;
  FFED_REQUIRE(value.encode(first).ok());
  auto decoded = decode_payload<T>(first.span());
  FFED_REQUIRE(decoded.has_value());
  Writer second;
  FFED_REQUIRE(decoded.value().encode(second).ok());
  FFED_CHECK(first.data() == second.data());
  // One byte less or more is not the same payload.
  FFED_CHECK(!decode_payload<T>(first.span().first(first.size() - 1)).has_value());
  FFED_REQUIRE(first.u8(0).ok());
  FFED_CHECK(!decode_payload<T>(first.span()).has_value());
}

}  // namespace

FFED_TEST(contract, only_message_types_that_exist_are_received) {
  for (std::uint16_t type = 0; type <= kMaxMessageType + 2; ++type) {
    const bool exists = to_string(static_cast<MessageType>(type)) != "unknown";
    const Status status = received(type);
    FFED_CHECK_MSG(status.code() == (exists ? ErrorCode::Ok : ErrorCode::ProtocolViolation),
                   "message type " + std::to_string(type) + ": " + status.to_string());
  }
}

FFED_TEST(contract, a_message_type_that_does_not_exist_has_no_name) {
  MessageType type = MessageType::Hello;
  FFED_CHECK(!parse_message_type("unknown", type));
  FFED_CHECK(parse_message_type("probe-result", type));
  FFED_CHECK_EQ(type, MessageType::ProbeResult);
}

FFED_TEST(contract, result_codes_and_reasons_out_of_range_are_refused) {
  SimpleResponse simple;
  simple.code = static_cast<ErrorCode>(kNoSuchCode);
  Writer simple_writer;
  FFED_REQUIRE(simple.encode(simple_writer).ok());
  FFED_CHECK(!decode_payload<SimpleResponse>(simple_writer.span()).has_value());

  LeaseResponse lease;
  lease.code = static_cast<ErrorCode>(kNoSuchCode);
  Writer lease_writer;
  FFED_REQUIRE(lease.encode(lease_writer).ok());
  FFED_CHECK(!decode_payload<LeaseResponse>(lease_writer.span()).has_value());

  LeaseRevokeRequest revoke;
  revoke.reason = static_cast<ReasonCode>(kNoSuchReason);
  Writer revoke_writer;
  FFED_REQUIRE(revoke.encode(revoke_writer).ok());
  FFED_CHECK(!decode_payload<LeaseRevokeRequest>(revoke_writer.span()).has_value());

  MemberActionRequest action;
  action.reason = static_cast<ReasonCode>(kNoSuchReason);
  Writer action_writer;
  FFED_REQUIRE(action.encode(action_writer).ok());
  FFED_CHECK(!decode_payload<MemberActionRequest>(action_writer.span()).has_value());
}

FFED_TEST(contract, a_fence_with_a_reason_that_does_not_exist_leaves_a_journal_that_starts) {
  const std::filesystem::path path = scratch_file("reason.fedjournal");
  const FederationFixture fixture;
  CoordinatorConfig config;
  config.federation = fixture.federation;
  config.node = fixture.coordinator_node;
  config.policy = fixture.policy;
  config.journal_path = path;
  config.listen = true;
  config.bootstrap = true;
  config.founder = fixture.founder.declaration;
  {
    auto coordinator = FederationCoordinator::create(config);
    FFED_REQUIRE(coordinator.has_value());
    FFED_REQUIRE(coordinator.value()->start().ok());
    auto client = CoordinatorClient::connect(
        Endpoint{"127.0.0.1", coordinator.value()->listen_port()}, fixture.federation,
        fixture.founder.node, Incarnation(1));
    FFED_REQUIRE(client.has_value());
    auto fenced = client.value().fence_member(fixture.founder.member, Lineage(),
                                              static_cast<ReasonCode>(kNoSuchReason), "wrong");
    FFED_CHECK(!fenced.has_value() || fenced.value().code != ErrorCode::Ok);
    FFED_CHECK(coordinator.value()->stop().ok());
  }
  {
    auto again = FederationCoordinator::create(config);
    FFED_CHECK_MSG(again.has_value(), again.status().to_string());
    if (again.has_value()) {
      auto state = again.value()->state();
      FFED_REQUIRE(state.has_value());
      const MemberState* founder = state.value().find(fixture.founder.member);
      FFED_REQUIRE(founder != nullptr);
      FFED_CHECK(founder->lifecycle != MemberLifecycleState::Fenced);
    }
  }
  std::error_code error;
  std::filesystem::remove(path, error);
}

FFED_TEST(contract, a_welcome_with_a_malformed_policy_name_is_refused) {
  WelcomeResponse welcome;
  Writer good;
  FFED_REQUIRE(welcome.encode(good).ok());
  FFED_CHECK(decode_payload<WelcomeResponse>(good.span()).has_value());
  // The same payload with "Not A Name" where the empty policy name stood.
  const std::size_t offset = 16 + 16 + 8 + 8 + 8 + Digest::kSize;
  Writer bad;
  FFED_REQUIRE(bad.raw(good.span().first(offset)).ok());
  FFED_REQUIRE(bad.identifier("Not A Name").ok());
  FFED_REQUIRE(bad.raw(good.span().subspan(offset + 4)).ok());
  FFED_CHECK(!decode_payload<WelcomeResponse>(bad.span()).has_value());
}

FFED_TEST(contract, every_answer_is_read_back_exactly_as_it_was_written) {
  WelcomeResponse welcome;
  welcome.federation = FederationId::derive("contract-protocol", 1);
  welcome.coordinator = NodeId::derive("contract-protocol", 2);
  welcome.coordinator_incarnation = Incarnation(std::numeric_limits<std::uint64_t>::max());
  welcome.epoch = Epoch(3);
  welcome.logical_time = Tick(4);
  welcome.state_digest = Digest::of("state");
  welcome.policy_id = PolicyId::parse("policy.default").value();
  welcome.policy_generation = Generation(5);
  welcome.detail = "durable";
  check_round_trip(welcome);

  ErrorResponse error;
  error.code = ErrorCode::Internal;
  error.message = "message";
  check_round_trip(error);

  ArtifactResponse artifact;
  artifact.code = ErrorCode::InvalidArgument;
  artifact.detail = "detail";
  artifact.artifact_digest = Digest::of("artefact");
  artifact.outcome = Outcome::Unknown;
  artifact.already_present = true;
  artifact.artifact_count = 9;
  check_round_trip(artifact);

  // A refused lease request carries an empty lease next to the reason.
  LeaseResponse refused;
  refused.code = ErrorCode::Refused;
  refused.detail = "no";
  check_round_trip(refused);

  StatsResponse stats;
  stats.artifacts = 1;
  stats.rejected_artifacts = 2;
  stats.duplicate_artifacts = 3;
  stats.members = 4;
  stats.active_members = 5;
  stats.leases = 6;
  stats.replay_entries = 7;
  stats.connections_accepted = 8;
  stats.protocol_errors = 9;
  stats.journal_records = 10;
  stats.journal_bytes = 11;
  stats.reconciling = true;
  stats.partition_state = "connected";
  stats.transport = transport_description();
  check_round_trip(stats);

  ProbeResponse probe;
  probe.federation = welcome.federation;
  probe.member = MemberId::derive("contract-protocol", 3);
  probe.incarnation = Incarnation(2);
  probe.node = welcome.coordinator;
  probe.epoch = Epoch(1);
  probe.logical_time = Tick(7);
  probe.constitution = Digest::of("constitution");
  check_round_trip(probe);

  MemberActionRequest action;
  action.subject = probe.member;
  action.lineage = Lineage(2);
  action.epoch = Epoch(3);
  action.reason = ReasonCode::MaxReasonCode;
  action.detail = "detail";
  check_round_trip(action);

  DigestResponse digest;
  digest.state_digest = Digest::of("state");
  digest.member_count = 3;
  digest.active_member_count = 2;
  digest.reconciling = true;
  check_round_trip(digest);
}

FFED_TEST(contract, the_widest_ranges_are_uniform_too) {
  constexpr std::uint64_t kTop = std::numeric_limits<std::uint64_t>::max();
  constexpr std::int64_t kLowest = std::numeric_limits<std::int64_t>::min();
  constexpr std::int64_t kHighest = std::numeric_limits<std::int64_t>::max();
  DeterministicRng rng(property_seed());
  int upper = 0;
  int positive = 0;
  int wide = 0;
  for (int i = 0; i < 1000; ++i) {
    upper += rng.range(0, kTop) > kTop / 2 ? 1 : 0;
    positive += rng.range_i64(kLowest, kHighest) >= 0 ? 1 : 0;
    const std::int64_t value = rng.range_i64(-2, kHighest);
    FFED_CHECK(value >= -2);
    wide += value > kHighest / 2 ? 1 : 0;
  }
  FFED_CHECK(upper > 300 && upper < 700);
  FFED_CHECK(positive > 300 && positive < 700);
  FFED_CHECK(wide > 300 && wide < 700);
}
