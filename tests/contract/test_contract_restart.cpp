// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What a restart promises (docs/persistence.md, "What recovery means for
// authority"): nothing that was fenced, expired, revoked or decided comes back,
// the clock never moves backwards, and every start runs a fresh incarnation.
// Every case restarts at least twice.
#include <atomic>
#include <filesystem>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "fabric_federation/journal.hpp"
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
                ("ffed-restart-" + std::to_string(process_number()) + "-" +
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

ScopeGrant grant(const char* scope, AuthorityVerb verb) {
  return ScopeGrant{ScopeId::parse(scope).value(), verb};
}

AuthorityRequest question(const FederationFixture& fixture, const FixtureMember& actor,
                          const ScopeGrant& requested, std::uint64_t number,
                          const LeaseId& lease = LeaseId()) {
  AuthorityRequest request;
  request.id = RequestId::derive("restart-question", number);
  request.federation = fixture.federation;
  request.epoch_seen = Epoch(1);
  request.actor = actor.identity();
  request.requested = requested;
  request.lease = lease;
  return request;
}

LeaseRequest lease_for(const FixtureMember& holder) {
  LeaseRequest request;
  request.holder = holder.member;
  request.scopes = {grant("federation.route.advertise", AuthorityVerb::Mutate)};
  request.lifetime_ticks = Tick(1000);
  return request;
}

const AuthorityLease* find_lease(const std::vector<AuthorityLease>& leases, const LeaseId& id) {
  for (const AuthorityLease& lease : leases) {
    if (lease.id == id) {
      return &lease;
    }
  }
  return nullptr;
}

std::size_t count_kind(const FederationCoordinator& coordinator, ArtifactKind kind,
                       const MemberId& subject) {
  std::size_t count = 0;
  const std::vector<Artifact> artifacts = coordinator.artifacts().value();
  for (const Artifact& artifact : artifacts) {
    if (artifact.envelope.kind == kind && artifact.envelope.subject == subject) {
      ++count;
    }
  }
  return count;
}

}  // namespace

FFED_TEST(contract, the_clock_never_moves_back_over_two_restarts) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("clock", 1);
  std::uint64_t before = 0;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    auto lease = coordinator.value()->issue_lease(lease_for(candidate));
    FFED_REQUIRE(lease.has_value());
    // None of these leaves a record that carries the tick it ended at.
    FFED_REQUIRE(coordinator.value()
                     ->revoke_lease(lease.value().id, ReasonCode::LeaseRevoked, "clock")
                     .ok());
    for (int i = 0; i < 20; ++i) {
      observe_mutual_reachability(*coordinator.value());
    }
    FFED_REQUIRE(coordinator.value()
                     ->fence_member(candidate.member, Lineage(),
                                    ReasonCode::MembershipFencedByOrder, "clock")
                     .ok());
    before = coordinator.value()->logical_time().value();
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  for (int restart = 0; restart < 3; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK_EQ(coordinator.value()->logical_time().value(), before);
    auto state = coordinator.value()->state();
    FFED_REQUIRE(state.has_value());
    FFED_CHECK(state.value().logical_time.value() >= before);
    // The last record is one that advances the clock and does not say so.
    observe_mutual_reachability(*coordinator.value());
    before = coordinator.value()->logical_time().value();
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, an_expired_delegation_stays_expired_over_two_restarts) {
  const Scratch scratch;
  // The founder delegates nothing, so no other claim disputes these terms.
  MemberSpec founder;
  founder.delegated.clear();
  const FederationFixture fixture(founder);
  FixtureMember candidate = make_member("expiry", 1);
  for (DelegationTerms& terms : candidate.constitution.delegated) {
    terms.not_after = Tick(8);
  }
  candidate.constitution.canonicalize();
  candidate.declaration =
      make_declaration(candidate.constitution, candidate.node, candidate.incarnation);
  const ScopeGrant observe = grant("federation.route.observe", AuthorityVerb::Observe);
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    auto live = coordinator.value()->state();
    FFED_REQUIRE(live.has_value());
    const MemberState* holding = live.value().find(candidate.member);
    FFED_REQUIRE(holding != nullptr);
    FFED_CHECK(grants_cover(holding->federation_authority, observe));
    for (int i = 0; i < 8; ++i) {
      observe_mutual_reachability(*coordinator.value());
    }
    auto expired = coordinator.value()->state();
    FFED_REQUIRE(expired.has_value());
    const MemberState* without = expired.value().find(candidate.member);
    FFED_REQUIRE(without != nullptr);
    FFED_CHECK(without->federation_authority.empty());
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  for (int restart = 0; restart < 2; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    auto state = coordinator.value()->state();
    FFED_REQUIRE(state.has_value());
    const MemberState* without = state.value().find(candidate.member);
    FFED_REQUIRE(without != nullptr);
    FFED_CHECK(without->federation_authority.empty());
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, nothing_that_ended_comes_back_over_two_restarts) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("ended", 1);
  const FixtureMember fenced = make_member("ended", 2);
  const ScopeGrant observe = grant("federation.route.observe", AuthorityVerb::Observe);
  const ScopeGrant advertise = grant("federation.route.advertise", AuthorityVerb::Mutate);
  LeaseId revoked;
  LeaseId live;
  Incarnation last;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    join_member(*coordinator.value(), fixture.federation, fenced, fixture.founder);
    observe_mutual_reachability(*coordinator.value());
    auto first = coordinator.value()->issue_lease(lease_for(candidate));
    auto second = coordinator.value()->issue_lease(lease_for(candidate));
    FFED_REQUIRE(first.has_value());
    FFED_REQUIRE(second.has_value());
    revoked = first.value().id;
    live = second.value().id;
    FFED_REQUIRE(
        coordinator.value()->revoke_lease(revoked, ReasonCode::LeaseRevoked, "ended").ok());
    auto decided = coordinator.value()->evaluate(question(fixture, candidate, observe, 1));
    FFED_REQUIRE(decided.has_value());
    FFED_CHECK_EQ(decided.value().outcome, Outcome::Granted);
    FFED_REQUIRE(coordinator.value()
                     ->fence_member(fenced.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                    "ended")
                     .ok());
    last = coordinator.value()->incarnation();
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  for (std::uint64_t restart = 0; restart < 3; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK(last < coordinator.value()->incarnation());
    last = coordinator.value()->incarnation();
    auto leases = coordinator.value()->leases();
    FFED_REQUIRE(leases.has_value());
    const AuthorityLease* ended = find_lease(leases.value(), revoked);
    const AuthorityLease* kept = find_lease(leases.value(), live);
    FFED_REQUIRE(ended != nullptr);
    FFED_REQUIRE(kept != nullptr);
    FFED_CHECK(ended->revoked);
    FFED_CHECK(!kept->revoked);
    auto state = coordinator.value()->state();
    FFED_REQUIRE(state.has_value());
    for (const LeaseView& view : state.value().leases) {
      FFED_CHECK(view.state != LeaseState::Valid);
    }
    const MemberState* outside = state.value().find(fenced.member);
    FFED_REQUIRE(outside != nullptr);
    FFED_CHECK_EQ(outside->lifecycle, MemberLifecycleState::Fenced);
    auto again = coordinator.value()->evaluate(question(fixture, candidate, observe, 1));
    FFED_REQUIRE(again.has_value());
    FFED_CHECK_EQ(again.value().outcome, Outcome::Replayed);
    auto stale = coordinator.value()->evaluate(
        question(fixture, candidate, advertise, 100 + restart, live));
    FFED_REQUIRE(stale.has_value());
    FFED_CHECK(stale.value().outcome != Outcome::Granted);
    // A lease of this run gets an identifier that no earlier run used.
    auto fresh = coordinator.value()->issue_lease(lease_for(candidate));
    FFED_REQUIRE(fresh.has_value());
    FFED_CHECK(find_lease(leases.value(), fresh.value().id) == nullptr);
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, a_coordinator_started_again_after_stop_records_and_fences_old_leases) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("again", 1);
  const ScopeGrant observe = grant("federation.route.observe", AuthorityVerb::Observe);
  std::uint64_t answered = 0;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_REQUIRE(coordinator.value()->start().ok());
    join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    auto lease = coordinator.value()->issue_lease(lease_for(candidate));
    FFED_REQUIRE(lease.has_value());
    for (std::uint64_t cycle = 0; cycle < 3; ++cycle) {
      const Incarnation before = coordinator.value()->incarnation();
      const Tick clock = coordinator.value()->logical_time();
      FFED_REQUIRE(coordinator.value()->stop().ok());
      FFED_REQUIRE(coordinator.value()->stop().ok());
      FFED_REQUIRE(coordinator.value()->start().ok());
      FFED_CHECK(coordinator.value()->running());
      FFED_CHECK(before < coordinator.value()->incarnation());
      FFED_CHECK(!(coordinator.value()->logical_time() < clock));
      auto state = coordinator.value()->state();
      FFED_REQUIRE(state.has_value());
      FFED_REQUIRE(!state.value().leases.empty());
      FFED_CHECK_EQ(state.value().leases.front().state, LeaseState::StaleIssuer);
      auto decision =
          coordinator.value()->evaluate(question(fixture, candidate, observe, 10 + cycle));
      FFED_CHECK_MSG(decision.has_value(), decision.status().to_string());
      if (decision.has_value()) {
        ++answered;
      }
    }
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  FFED_CHECK_EQ(answered, std::uint64_t{3});
  auto coordinator = make_coordinator(fixture, scratch.journal());
  FFED_REQUIRE(coordinator.has_value());
  FFED_CHECK_EQ(coordinator.value()->stats().replay_entries, std::uint64_t{3});
}

FFED_TEST(contract, an_operation_that_cannot_be_recorded_changes_nothing) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("unrecorded", 1);
  const FixtureMember late = make_member("unrecorded", 2);
  auto coordinator = make_coordinator(fixture, scratch.journal());
  FFED_REQUIRE(coordinator.has_value());
  join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
  auto lease = coordinator.value()->issue_lease(lease_for(candidate));
  FFED_REQUIRE(lease.has_value());
  // stop() closes the journal, so nothing can be recorded from here on.
  FFED_REQUIRE(coordinator.value()->stop().ok());
  const Digest digest = coordinator.value()->state_digest();
  const Tick clock = coordinator.value()->logical_time();
  const std::size_t artifacts = coordinator.value()->artifacts().value().size();

  for (int attempt = 0; attempt < 2; ++attempt) {
    // The second attempt must not find the first one done.
    FFED_CHECK(!coordinator.value()
                    ->revoke_lease(lease.value().id, ReasonCode::LeaseRevoked, "unrecorded")
                    .ok());
  }
  FFED_CHECK(!coordinator.value()->leases().value().front().revoked);
  FFED_CHECK(!coordinator.value()->advance_time(Tick(5000)).ok());
  FFED_CHECK_EQ(coordinator.value()->logical_time().value(), clock.value());
  FFED_CHECK(!coordinator.value()
                  ->fence_member(candidate.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                 "unrecorded")
                  .ok());
  FFED_CHECK(!coordinator.value()
                  ->advance_epoch(Epoch(2), ReasonCode::EpochMatches, "unrecorded")
                  .ok());
  FFED_CHECK(!coordinator.value()->issue_lease(lease_for(candidate)).has_value());
  auto refused = coordinator.value()->submit_artifact(
      proposal(fixture.federation, late, fixture.founder));
  FFED_REQUIRE(refused.has_value());
  FFED_CHECK_EQ(refused.value().disposition, SubmissionDisposition::Rejected);
  FFED_CHECK_EQ(coordinator.value()->artifacts().value().size(), artifacts);
  FFED_CHECK_EQ(coordinator.value()->state_digest(), digest);

  for (int restart = 0; restart < 2; ++restart) {
    auto restarted = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(restarted.has_value());
    FFED_CHECK_EQ(restarted.value()->logical_time().value(), clock.value());
    FFED_CHECK(!restarted.value()->leases().value().front().revoked);
    FFED_CHECK_EQ(restarted.value()->artifacts().value().size(), artifacts);
    FFED_REQUIRE(restarted.value()->stop().ok());
  }
}

FFED_TEST(contract, the_journal_of_another_federation_is_refused_and_left_alone) {
  const Scratch scratch;
  const FederationFixture fixture;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  const std::uintmax_t size = std::filesystem::file_size(scratch.journal());
  FederationFixture other;
  other.federation = FederationId::derive("another-fixture", 1);
  for (int attempt = 0; attempt < 2; ++attempt) {
    auto foreign = make_coordinator(other, scratch.journal());
    FFED_CHECK(!foreign.has_value());
  }
  FFED_CHECK_EQ(std::filesystem::file_size(scratch.journal()), size);
  auto owner = make_coordinator(fixture, scratch.journal());
  FFED_REQUIRE(owner.has_value());
  FFED_CHECK_EQ(owner.value()->stats().active_members, std::uint64_t{1});
}

FFED_TEST(contract, a_record_that_cannot_be_read_back_is_never_written) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("unreadable", 1);
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_member(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    // The number a client can put into a fence request; no reason has it.
    const auto undefined = static_cast<ReasonCode>(60000);
    FFED_CHECK(!coordinator.value()
                    ->fence_member(candidate.member, Lineage(), undefined, "undefined reason")
                    .ok());
    FFED_CHECK(
        !coordinator.value()->advance_epoch(Epoch(2), undefined, "undefined reason").ok());
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  for (int restart = 0; restart < 2; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_CHECK_MSG(coordinator.has_value(), coordinator.status().to_string());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK_EQ(coordinator.value()->epoch().value(), std::uint64_t{1});
    FFED_CHECK_EQ(coordinator.value()->stats().members, std::uint64_t{2});
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, the_policy_in_force_survives_a_restart_with_another_configuration) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("policy", 1);
  Digest in_force;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    in_force = coordinator.value()->state().value().policy_digest;
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  // The genesis policy asks for a lease. The configuration of the later runs
  // does not, and the genesis policy is still the one in force.
  FederationFixture relaxed;
  relaxed.policy.id = PolicyId::parse("fed.policy.relaxed").value();
  for (PolicyRule& rule : relaxed.policy.rules) {
    if (rule.kind == PolicyRuleKind::RequireLease) {
      rule.enabled = false;
    }
  }
  relaxed.policy.canonicalize();
  for (std::uint64_t restart = 0; restart < 2; ++restart) {
    auto coordinator = make_coordinator(relaxed, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK_EQ(coordinator.value()->state().value().policy_digest, in_force);
    FFED_CHECK_EQ(coordinator.value()->policy().digest(), in_force);
    auto decision = coordinator.value()->evaluate(
        question(fixture, candidate, grant("federation.route.advertise", AuthorityVerb::Mutate),
                 50 + restart));
    FFED_REQUIRE(decision.has_value());
    FFED_CHECK_EQ(decision.value().outcome, Outcome::Refused);
    FFED_CHECK(decision.value().explanation.has(ReasonCode::LeaseMissing));
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, an_admission_and_an_activation_are_on_record_exactly_once) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("audit", 1);
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_REQUIRE(join_member(*coordinator.value(), fixture.federation, candidate,
                             fixture.founder) == 3);
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  for (int restart = 0; restart < 3; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK_EQ(count_kind(*coordinator.value(), ArtifactKind::MembershipAdmission,
                             candidate.member),
                  std::size_t{1});
    FFED_CHECK_EQ(count_kind(*coordinator.value(), ArtifactKind::MembershipActivation,
                             candidate.member),
                  std::size_t{1});
    // The founder was bootstrapped, not admitted.
    FFED_CHECK_EQ(count_kind(*coordinator.value(), ArtifactKind::MembershipAdmission,
                             fixture.founder.member),
                  std::size_t{0});
    auto recorded = coordinator.value()->artifacts();
    FFED_REQUIRE(recorded.has_value());
    for (const Artifact& artifact : recorded.value()) {
      if (artifact.envelope.kind != ArtifactKind::MembershipAdmission) {
        continue;
      }
      FFED_CHECK_EQ(artifact.body.parties.size(), std::size_t{2});
      FFED_CHECK_EQ(artifact.body.declared_identity.constitution,
                    candidate.constitution.digest());
    }
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}

FFED_TEST(contract, the_state_names_what_recovery_found) {
  const Scratch scratch;
  const FederationFixture fixture;
  for (int restart = 0; restart < 2; ++restart) {
    {
      auto coordinator = make_coordinator(fixture, scratch.journal());
      FFED_REQUIRE(coordinator.has_value());
      FFED_REQUIRE(coordinator.value()->stop().ok());
    }
    // The last record loses its end, as when the machine stops while writing.
    std::filesystem::resize_file(scratch.journal(),
                                 std::filesystem::file_size(scratch.journal()) - 5);
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    auto state = coordinator.value()->state();
    FFED_REQUIRE(state.has_value());
    FFED_REQUIRE(state.value().recovery.size() == 1);
    FFED_CHECK_EQ(state.value().recovery.front().outcome, RecoveryOutcome::TornTailRecovered);
    FFED_CHECK(coordinator.value()->stats().recovery.find("TORN") != std::string::npos);
  }
}

FFED_TEST(contract, compaction_keeps_the_clock_and_everything_that_was_decided) {
  const Scratch scratch;
  const FederationFixture fixture;
  const FixtureMember candidate = make_member("compaction", 1);
  const ScopeGrant observe = grant("federation.route.observe", AuthorityVerb::Observe);
  LeaseId revoked;
  std::uint64_t clock = 0;
  std::size_t artifacts = 0;
  {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    join_and_observe(*coordinator.value(), fixture.federation, candidate, fixture.founder);
    auto lease = coordinator.value()->issue_lease(lease_for(candidate));
    FFED_REQUIRE(lease.has_value());
    revoked = lease.value().id;
    FFED_REQUIRE(
        coordinator.value()->revoke_lease(revoked, ReasonCode::LeaseRevoked, "compaction").ok());
    FFED_REQUIRE(
        coordinator.value()->evaluate(question(fixture, candidate, observe, 1)).has_value());
    for (int i = 0; i < 5; ++i) {
      observe_mutual_reachability(*coordinator.value());
    }
    clock = coordinator.value()->logical_time().value();
    artifacts = coordinator.value()->artifacts().value().size();
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
  const std::size_t bound = JournalOptions{}.max_records;
  {
    // Clock records that say nothing new, up to the count that starts a compaction.
    auto journal = Journal::open(scratch.journal(), JournalOpenMode::OpenOrCreateReadWrite);
    FFED_REQUIRE(journal.has_value());
    auto records = journal.value().load(bound, kMaxJournalRecordBytes);
    FFED_REQUIRE(records.has_value());
    std::vector<JournalRecord> history = records.value();
    Writer writer;
    FFED_REQUIRE(writer.u64(1).ok());
    JournalRecord record;
    record.type = JournalRecordType::TickHighWater;
    record.payload.assign(writer.span().begin(), writer.span().end());
    history.resize(bound / 2, record);
    FFED_REQUIRE(journal.value().compact(history).ok());
    FFED_REQUIRE(journal.value().close().ok());
  }
  for (int restart = 0; restart < 3; ++restart) {
    auto coordinator = make_coordinator(fixture, scratch.journal());
    FFED_REQUIRE(coordinator.has_value());
    FFED_CHECK(coordinator.value()->stats().journal_records < 64);
    FFED_CHECK_EQ(coordinator.value()->logical_time().value(), clock);
    FFED_CHECK_EQ(coordinator.value()->artifacts().value().size(), artifacts);
    FFED_CHECK_EQ(coordinator.value()->observations().value().size(), std::size_t{2});
    auto leases = coordinator.value()->leases();
    FFED_REQUIRE(leases.has_value());
    const AuthorityLease* ended = find_lease(leases.value(), revoked);
    FFED_REQUIRE(ended != nullptr);
    FFED_CHECK(ended->revoked);
    auto again = coordinator.value()->evaluate(question(fixture, candidate, observe, 1));
    FFED_REQUIRE(again.has_value());
    FFED_CHECK_EQ(again.value().outcome, Outcome::Replayed);
    FFED_REQUIRE(coordinator.value()->stop().ok());
  }
}
