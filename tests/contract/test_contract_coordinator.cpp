// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// The coordinator: decisions take effect, bounds are enforced where evidence
// comes in, reports do not depend on arrival order, and starting and stopping
// follow docs/concurrency.md.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "fabric_federation/client.hpp"
#include "fabric_federation/journal.hpp"
#include "fabric_federation/net.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

int process_number() {
#if defined(_WIN32)
  return ::_getpid();
#else
  return static_cast<int>(::getpid());
#endif
}

struct Scratch {
  std::filesystem::path directory;

  Scratch() {
    static std::atomic<unsigned long long> counter{0};
    directory = std::filesystem::temp_directory_path() /
                ("ffed-coordinator-" + std::to_string(process_number()) + "-" +
                 std::to_string(counter.fetch_add(1)));
    std::error_code error;
    std::filesystem::create_directories(directory, error);
  }
  ~Scratch() {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;

  [[nodiscard]] std::filesystem::path journal() const { return directory / "case.fedjournal"; }
};

// Writes a history in one step. The coordinator then recovers it as if it had
// accepted the artefacts one by one.
bool write_history(const std::filesystem::path& path, const std::vector<Artifact>& artifacts) {
  std::vector<JournalRecord> records;
  for (const Artifact& artifact : artifacts) {
    Writer writer;
    if (!artifact.encode(writer).ok()) {
      return false;
    }
    JournalRecord record;
    record.type = JournalRecordType::Artifact;
    record.payload.assign(writer.span().begin(), writer.span().end());
    records.push_back(std::move(record));
  }
  auto journal = Journal::open(path, JournalOpenMode::CreateTruncating);
  return journal.has_value() && journal.value().compact(records).ok() &&
         journal.value().close().ok();
}

// The record a coordinator of this fixture writes for `kind` about `subject`.
Artifact decision_of(const FederationCoordinator& coordinator, ArtifactKind kind,
                     const MemberId& subject) {
  const std::vector<Artifact> artifacts = coordinator.artifacts().value();
  for (const Artifact& artifact : artifacts) {
    if (artifact.envelope.kind == kind && artifact.envelope.subject == subject) {
      return artifact;
    }
  }
  FFED_FAIL("the coordinator wrote no such record");
  return Artifact{};
}

MemberLifecycleState lifecycle_of(const FederationCoordinator& coordinator,
                                  const MemberId& member) {
  auto state = coordinator.state();
  FFED_REQUIRE(state.has_value());
  const MemberState* found = state.value().find(member);
  FFED_REQUIRE(found != nullptr);
  return found->lifecycle;
}

MemberObservation report(const FixtureMember& observer, const FixtureMember& peer,
                         ReachabilityState reached, Tick at) {
  MemberObservation observation;
  observation.observer = observer.member;
  observation.observer_incarnation = observer.incarnation;
  observation.epoch = Epoch(1);
  observation.recorded_at = at;
  PeerObservation entry;
  entry.peer = peer.member;
  entry.peer_incarnation = peer.incarnation;
  entry.state = reached;
  entry.observed_at = at;
  observation.peers.push_back(std::move(entry));
  return observation;
}

Result<std::unique_ptr<FederationCoordinator>> make_listening(const FederationFixture& fixture) {
  CoordinatorConfig config;
  config.federation = fixture.federation;
  config.node = fixture.coordinator_node;
  config.policy = fixture.policy;
  config.bootstrap = true;
  config.founder = fixture.founder.declaration;
  config.listen = true;
  config.max_connections = kMaxConnections;
  return FederationCoordinator::create(config);
}

}  // namespace

FFED_TEST(contract, a_fence_and_an_epoch_take_effect_when_their_identifier_was_taken) {
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("taken", 1);
  const FixtureMember bystander = make_member("taken", 2);
  // A twin with the same history shows which identifiers will be used.
  auto twin = make_coordinator(fixture);
  FFED_REQUIRE(twin.has_value());
  join_and_observe(*twin.value(), fixture.federation, candidate, fixture.founder);
  FFED_REQUIRE(twin.value()
                   ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                  "twin")
                   .ok());
  FFED_REQUIRE(twin.value()->advance_epoch(Epoch(2), ReasonCode::EpochMatches, "twin").ok());

  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  Artifact squatter = proposal(fixture.federation, bystander, fixture.founder);
  squatter.envelope.evidence =
      decision_of(*twin.value(), ArtifactKind::MembershipFence, candidate.member)
          .envelope.evidence;
  FFED_REQUIRE(coordinator.value()->submit_artifact(squatter).has_value());
  squatter = acceptance(fixture.federation, bystander);
  squatter.envelope.evidence =
      decision_of(*twin.value(), ArtifactKind::EpochAdvance, MemberId()).envelope.evidence;
  FFED_REQUIRE(coordinator.value()->submit_artifact(squatter).has_value());

  FFED_CHECK(coordinator.value()
                 ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                "fence")
                 .ok());
  FFED_CHECK_EQ(lifecycle_of(*coordinator.value(), candidate.member),
                MemberLifecycleState::Fenced);
  const std::size_t recorded = coordinator.value()->artifacts().value().size();
  FFED_CHECK(coordinator.value()
                 ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                "fence")
                 .ok());
  FFED_CHECK_EQ(coordinator.value()->artifacts().value().size(), recorded);
  FFED_CHECK(
      coordinator.value()->advance_epoch(Epoch(2), ReasonCode::EpochMatches, "advance").ok());
  FFED_CHECK_EQ(coordinator.value()->epoch().value(), std::uint64_t{2});
}

FFED_TEST(contract, a_copy_under_the_identifier_of_a_decision_does_not_lift_it) {
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("lifted", 1);
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  FFED_REQUIRE(coordinator.value()
                   ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                  "fence")
                   .ok());
  FFED_REQUIRE(
      coordinator.value()->advance_epoch(Epoch(2), ReasonCode::EpochMatches, "advance").ok());
  const Digest before = coordinator.value()->state_digest();
  const std::vector<Artifact> evidence = coordinator.value()->artifacts().value();
  for (const Artifact& artifact : evidence) {
    if (!artifact.envelope.issuer.member.is_nil()) {
      continue;
    }
    // What a member can send: its own artefact under the identifier of a record
    // of the coordinator (the genesis, an activation, the fence, the epoch).
    Artifact copy = endorsement(fixture.federation, candidate, candidate);
    copy.envelope.evidence = artifact.envelope.evidence;
    auto outcome = coordinator.value()->submit_artifact(copy);
    FFED_REQUIRE(outcome.has_value());
    FFED_CHECK_EQ(outcome.value().disposition, SubmissionDisposition::Rejected);
    FFED_CHECK_EQ(outcome.value().reason, ReasonCode::EvidenceDuplicateConflicting);
  }
  FFED_CHECK_EQ(lifecycle_of(*coordinator.value(), candidate.member),
                MemberLifecycleState::Fenced);
  FFED_CHECK_EQ(coordinator.value()->epoch().value(), std::uint64_t{2});
  FFED_CHECK_EQ(coordinator.value()->state_digest(), before);
}

FFED_TEST(contract, one_member_beyond_the_bound_is_refused_and_the_federation_goes_on) {
  const Scratch scratch;
  const FederationFixture fixture;
  std::vector<Artifact> history;
  for (std::uint64_t i = 1; i < kMaxMembers; ++i) {
    history.push_back(proposal(fixture.federation, make_member("full", i), fixture.founder));
  }
  FFED_REQUIRE(write_history(scratch.journal(), history));
  auto coordinator = make_coordinator(fixture, scratch.journal());
  FFED_REQUIRE(coordinator.has_value());
  FFED_REQUIRE(coordinator.value()->state().has_value());
  FFED_CHECK_EQ(coordinator.value()->stats().members, std::uint64_t{kMaxMembers});

  const FixtureMember surplus = make_member("full", kMaxMembers);
  auto outcome = coordinator.value()->submit_artifact(
      proposal(fixture.federation, surplus, fixture.founder));
  FFED_REQUIRE(outcome.has_value());
  FFED_CHECK_EQ(outcome.value().disposition, SubmissionDisposition::Rejected);
  FFED_CHECK_EQ(outcome.value().reason, ReasonCode::LimitExceeded);
  FFED_CHECK(coordinator.value()->state().has_value());
  // The members that are already known go on.
  auto known = coordinator.value()->submit_artifact(
      acceptance(fixture.federation, make_member("full", 1)));
  FFED_REQUIRE(known.has_value());
  FFED_CHECK_EQ(known.value().disposition, SubmissionDisposition::Applied);
}

FFED_TEST(contract, the_evidence_about_one_member_is_bounded) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("evidence-bound", 1);
  const auto numbered = [&](std::uint64_t number) {
    return build_artifact(fixture.federation, ArtifactKind::DelegationWithdrawal,
                          candidate.declaration, candidate.identity(), candidate.node, Lineage(0),
                          Epoch(1), Tick(1), ReasonCode::EvidenceUnknown,
                          "withdrawal " + std::to_string(number),
                          {ScopeGrant{ScopeId::parse("federation.route.observe").value(),
                                      AuthorityVerb::Observe}});
  };
  std::vector<Artifact> history;
  for (std::uint64_t i = 0; i < kMaxArtifactsPerMember; ++i) {
    history.push_back(numbered(i));
  }
  FFED_REQUIRE(write_history(scratch.journal(), history));
  auto coordinator = make_coordinator(fixture, scratch.journal());
  FFED_REQUIRE(coordinator.has_value());
  auto surplus = coordinator.value()->submit_artifact(numbered(kMaxArtifactsPerMember));
  FFED_REQUIRE(surplus.has_value());
  FFED_CHECK_EQ(surplus.value().disposition, SubmissionDisposition::Rejected);
  FFED_CHECK_EQ(surplus.value().reason, ReasonCode::LimitExceeded);
  // At the bound, evidence that is already held is still a duplicate.
  auto repeated = coordinator.value()->submit_artifact(numbered(7));
  FFED_REQUIRE(repeated.has_value());
  FFED_CHECK_EQ(repeated.value().disposition, SubmissionDisposition::Duplicate);
  // A fence always succeeds.
  FFED_CHECK(coordinator.value()
                 ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                "fence")
                 .ok());
}

FFED_TEST(contract, one_restated_constitution_does_not_repeat_the_derivation_for_ever) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember candidate = make_member("restated", 1);
  join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  // The same generation with another constitution: the reactivation is recorded
  // once and still looks due afterwards.
  MemberSpec restated;
  restated.description = "restated";
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(reattestation(fixture.federation,
                                                   make_member("restated", 1, restated), Epoch(1),
                                                   Incarnation(1)))
                   .has_value());
  using Clock = std::chrono::steady_clock;
  Clock::duration derivation = Clock::duration::max();
  Clock::duration submission = Clock::duration::max();
  for (std::uint64_t i = 0; i < 5; ++i) {
    const auto start = Clock::now();
    FFED_REQUIRE(coordinator.value()->state().has_value());
    derivation = std::min(derivation, Clock::now() - start);
  }
  for (std::uint64_t i = 0; i < 5; ++i) {
    const Artifact next =
        proposal(fixture.federation, make_member("restated", 10 + i), fixture.founder);
    const auto start = Clock::now();
    FFED_REQUIRE(coordinator.value()->submit_artifact(next).has_value());
    submission = std::min(submission, Clock::now() - start);
  }
  // A submission derives the state a handful of times. It was more than a
  // thousand times, once for every member the bound allows.
  FFED_CHECK(submission < derivation * 200);
}

FFED_TEST(contract, an_older_report_never_replaces_a_newer_one) {
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("reports", 1);
  const MemberObservation reached =
      report(candidate, fixture.founder, ReachabilityState::Reachable, Tick(3));
  const MemberObservation lost =
      report(candidate, fixture.founder, ReachabilityState::Unreachable, Tick(9));
  std::vector<PartitionState> results;
  for (const bool newest_first : {false, true}) {
    auto coordinator = make_coordinator(fixture);
    FFED_REQUIRE(coordinator.has_value());
    join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    FFED_REQUIRE(coordinator.value()->advance_time(Tick(20)).ok());
    FFED_REQUIRE(coordinator.value()
                     ->report_observation(report(fixture.founder, candidate,
                                                 ReachabilityState::Reachable, Tick(9)))
                     .ok());
    FFED_CHECK(coordinator.value()->report_observation(newest_first ? lost : reached).ok());
    const Status second =
        coordinator.value()->report_observation(newest_first ? reached : lost);
    FFED_CHECK_EQ(second.ok(), !newest_first);
    auto state = coordinator.value()->state();
    FFED_REQUIRE(state.has_value());
    FFED_CHECK(state.value().partition.state != PartitionState::Connected);
    results.push_back(state.value().partition.state);
  }
  FFED_CHECK_EQ(results[0], results[1]);

  // A report from the future does not lock out the ones that follow.
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  FFED_REQUIRE(coordinator.value()
                   ->report_observation(report(candidate, fixture.founder,
                                               ReachabilityState::Reachable, Tick(1000000)))
                   .ok());
  FFED_CHECK(coordinator.value()
                 ->report_observation(report(candidate, fixture.founder,
                                             ReachabilityState::Reachable,
                                             coordinator.value()->logical_time()))
                 .ok());
}

FFED_TEST(contract, reports_of_strangers_are_bounded_and_do_not_displace_members) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember candidate = make_member("strangers", 1);
  join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  FFED_REQUIRE(coordinator.value()
                   ->report_observation(report(fixture.founder, candidate,
                                               ReachabilityState::Reachable, Tick(1)))
                   .ok());
  FixtureMember stranger = candidate;
  for (std::uint64_t i = 0; i < kMaxMembers + 50; ++i) {
    stranger.member = MemberId::derive("a-stranger", i);
    const Status status = coordinator.value()->report_observation(
        report(stranger, candidate, ReachabilityState::Reachable, Tick(1)));
    (void)status;
  }
  FFED_CHECK(coordinator.value()
                 ->report_observation(report(candidate, fixture.founder,
                                             ReachabilityState::Reachable, Tick(1)))
                 .ok());
  const std::vector<MemberObservation> held = coordinator.value()->observations().value();
  FFED_CHECK(held.size() <= kMaxMembers);
  std::size_t of_members = 0;
  for (const MemberObservation& observation : held) {
    if (observation.observer == candidate.member ||
        observation.observer == fixture.founder.member) {
      ++of_members;
    }
  }
  FFED_CHECK_EQ(of_members, std::size_t{2});
}

FFED_TEST(contract, the_clock_stays_at_its_largest_value) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const Tick largest(std::numeric_limits<std::uint64_t>::max());
  FFED_REQUIRE(coordinator.value()->advance_time(largest).ok());
  FFED_REQUIRE(coordinator.value()
                   ->report_observation(report(fixture.founder, fixture.founder,
                                               ReachabilityState::Reachable, Tick(1)))
                   .ok());
  FFED_CHECK_EQ(coordinator.value()->logical_time().value(), largest.value());
}

FFED_TEST(contract, a_repeated_question_moves_nothing) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  AuthorityRequest request;
  request.id = RequestId::derive("repeated", 1);
  request.federation = fixture.federation;
  request.epoch_seen = Epoch(1);
  request.actor = fixture.founder.identity();
  request.requested = ScopeGrant{ScopeId::parse("federation.route.observe").value(),
                                 AuthorityVerb::Observe};
  FFED_REQUIRE(coordinator.value()->evaluate(request).has_value());
  const Digest before = coordinator.value()->state_digest();
  auto repeated = coordinator.value()->evaluate(request);
  FFED_REQUIRE(repeated.has_value());
  FFED_CHECK_EQ(repeated.value().outcome, Outcome::Replayed);
  FFED_CHECK_EQ(coordinator.value()->state_digest(), before);
}

FFED_TEST(contract, the_counters_name_every_duplicate_and_every_refusal) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember candidate = make_member("counters", 1);
  const Artifact accepted = proposal(fixture.federation, candidate, fixture.founder);
  for (int i = 0; i < 3; ++i) {
    FFED_REQUIRE(coordinator.value()->submit_artifact(accepted).has_value());
  }
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(proposal(FederationId::derive("elsewhere", 1), candidate,
                                              fixture.founder))
                   .has_value());
  Artifact tampered = acceptance(fixture.federation, candidate);
  tampered.body.reason_text = "tampered";
  FFED_REQUIRE(coordinator.value()->submit_artifact(tampered).has_value());
  const CoordinatorStats stats = coordinator.value()->stats();
  FFED_CHECK_EQ(stats.duplicate_artifacts, std::uint64_t{2});
  FFED_CHECK_EQ(stats.rejected_artifacts, std::uint64_t{2});
}

FFED_TEST(contract, a_coordinator_without_a_listener_runs_again_after_stop) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  for (int cycle = 0; cycle < 3; ++cycle) {
    FFED_REQUIRE(coordinator.value()->start().ok());
    FFED_CHECK(coordinator.value()->running());
    FFED_CHECK_EQ(coordinator.value()->start().code(), ErrorCode::AlreadyExists);
    FFED_REQUIRE(coordinator.value()->stop().ok());
    FFED_CHECK(!coordinator.value()->running());
  }
}

FFED_TEST(contract, only_one_of_several_starts_succeeds) {
  const FederationFixture fixture;
  auto coordinator = make_listening(fixture);
  FFED_REQUIRE(coordinator.has_value());
  constexpr std::size_t kThreads = 8;
  for (int cycle = 0; cycle < 20; ++cycle) {
    std::atomic<std::size_t> ready{0};
    std::atomic<std::size_t> started{0};
    std::atomic<std::size_t> refused{0};
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < kThreads; ++i) {
      threads.emplace_back([&] {
        ready.fetch_add(1);
        while (ready.load() < kThreads) {
          std::this_thread::yield();
        }
        const Status status = coordinator.value()->start();
        if (status.ok()) {
          started.fetch_add(1);
        } else if (status.code() == ErrorCode::AlreadyExists) {
          refused.fetch_add(1);
        }
      });
    }
    for (std::thread& thread : threads) {
      thread.join();
    }
    FFED_CHECK_EQ(started.load(), std::size_t{1});
    FFED_CHECK_EQ(refused.load(), kThreads - 1);
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, stop_does_not_wait_for_connections_that_were_just_accepted) {
  const FederationFixture fixture;
  auto coordinator = make_listening(fixture);
  FFED_REQUIRE(coordinator.has_value());
  for (int cycle = 0; cycle < 40; ++cycle) {
    FFED_REQUIRE(coordinator.value()->start().ok());
    const Endpoint endpoint{"127.0.0.1", coordinator.value()->listen_port()};
    // Peers that connect and say nothing. They stay open until stop() is back.
    std::vector<Socket> silent;
    for (int i = 0; i < 24; ++i) {
      auto socket = Socket::connect(endpoint);
      if (socket.has_value()) {
        silent.push_back(std::move(socket.value()));
      }
    }
    FFED_REQUIRE(coordinator.value()->stop().ok());
    FFED_CHECK(!coordinator.value()->running());
  }
}

FFED_TEST(contract, an_admission_record_names_what_the_member_consented_to_and_who_sponsored_it) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember second = make_member("sponsor", 1);
  join_member(*coordinator.value(), fixture.federation, second, fixture.founder);
  MemberSpec revised;
  revised.generation = Generation(2);
  const auto identifier = [](std::uint8_t first, std::uint8_t last) {
    std::array<std::uint8_t, 16> bytes{};
    bytes.front() = first;
    bytes.back() = last;
    return EvidenceId::from_bytes(bytes);
  };

  // The founder sponsored generation 1. Generation 2 was accepted, but its
  // sponsor is no member: there is nothing to put on record as granted.
  const FixtureMember outsider = make_member("outsider", 1);
  Artifact sponsored =
      proposal(fixture.federation, make_member("consent", 1), fixture.founder);
  sponsored.envelope.evidence = identifier(1, 1);
  Artifact unsponsored =
      proposal(fixture.federation, make_member("consent", 1, revised), outsider);
  unsponsored.envelope.evidence = identifier(254, 1);
  for (const Artifact& artifact :
       {sponsored, unsponsored,
        acceptance(fixture.federation, make_member("consent", 1, revised))}) {
    FFED_REQUIRE(coordinator.value()->submit_artifact(artifact).has_value());
  }

  // Generation 1 was accepted. Another member proposes generation 2, and nobody
  // consented to that.
  Artifact accepted = proposal(fixture.federation, make_member("consent", 2), fixture.founder);
  accepted.envelope.evidence = identifier(1, 2);
  Artifact unaccepted =
      proposal(fixture.federation, make_member("consent", 2, revised), second);
  unaccepted.envelope.evidence = identifier(254, 2);
  for (const Artifact& artifact :
       {accepted, unaccepted, acceptance(fixture.federation, make_member("consent", 2))}) {
    FFED_REQUIRE(coordinator.value()->submit_artifact(artifact).has_value());
  }

  auto recorded = coordinator.value()->artifacts();
  FFED_REQUIRE(recorded.has_value());
  for (const Artifact& artifact : recorded.value()) {
    if (artifact.envelope.kind != ArtifactKind::MembershipAdmission) {
      continue;
    }
    FFED_CHECK(artifact.envelope.subject != make_member("consent", 1).member);
    if (artifact.envelope.subject == make_member("consent", 2).member) {
      const std::vector<MemberId>& parties = artifact.body.parties;
      FFED_CHECK_EQ(artifact.body.declared_identity.constitution,
                    make_member("consent", 2).constitution.digest());
      FFED_CHECK_EQ(parties.size(), std::size_t{2});
      FFED_CHECK(std::find(parties.begin(), parties.end(), fixture.founder.member) !=
                 parties.end());
    }
  }
}
