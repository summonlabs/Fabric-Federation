// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// The evaluation order of docs/authority-model.md, checked row by row against a
// second, independent reading of the table, and the promises about scopes,
// policy and constitutions that an authority decision rests on.
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <limits>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_harness.hpp"

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

using namespace fabric_federation;
using namespace ffed_test;

namespace {

ScopeGrant grant_of(const char* scope, AuthorityVerb verb) {
  ScopeGrant grant;
  grant.scope = ScopeId::parse(scope).value();
  grant.verb = verb;
  return grant;
}

// ---------------------------------------------------------------------------
// The table, read a second time
// ---------------------------------------------------------------------------

enum class Delegation {
  Live,
  Never,
  OtherVerb,
  Withdrawn,
  WithdrawnByPattern,
  Forbidden,
  Expired,
  LostPrecedence,
  Conflicted,
  Count
};

enum class Presented {
  Nothing,
  Unheard,
  Valid,
  OtherMember,
  OtherGeneration,
  OtherIncarnation,
  Revoked,
  Expired,
  StaleIssuer,
  EpochPassed,
  EpochAhead,
  OtherGrant,
  Count
};

enum class ScopeKind { Local, Unknown, Wildcard, Federation, Global, Count };

struct Facts {
  bool federation_matches = true;
  bool replayed = false;
  int epoch_offset = 0;
  ScopeKind scope = ScopeKind::Global;
  AuthorityVerb verb = AuthorityVerb::Mutate;
  bool known = true;
  MemberLifecycleState lifecycle = MemberLifecycleState::Active;
  IdentityMismatch mismatch = IdentityMismatch::None;
  Delegation delegation = Delegation::Live;
  Presented lease = Presented::Valid;
  bool lease_rule = true;
  bool partition_rule = true;
  bool reconciling_rule = true;
  bool reconciling = false;
  PartitionState partition = PartitionState::Connected;
};

struct Answer {
  Outcome outcome = Outcome::Granted;
  std::set<ReasonCode> codes;
};

bool mutating(const Facts& facts) {
  return facts.verb == AuthorityVerb::Mutate || facts.verb == AuthorityVerb::Administer;
}

ReasonCode reason_of_lifecycle(MemberLifecycleState lifecycle) {
  switch (lifecycle) {
    case MemberLifecycleState::Absent:
      return ReasonCode::MembershipAbsent;
    case MemberLifecycleState::Proposed:
      return ReasonCode::MembershipProposedInsufficientEvidence;
    case MemberLifecycleState::Admitted:
      return ReasonCode::MembershipAdmittedPendingActivation;
    case MemberLifecycleState::Active:
      return ReasonCode::MembershipActive;
    case MemberLifecycleState::Degraded:
      return ReasonCode::MembershipRequiresReattestation;
    case MemberLifecycleState::Fenced:
      return ReasonCode::MembershipFencedByOrder;
    case MemberLifecycleState::Leaving:
      return ReasonCode::MembershipLeaving;
    case MemberLifecycleState::Retired:
      return ReasonCode::MembershipRetired;
  }
  return ReasonCode::MembershipAbsent;
}

bool suspended(const Facts& facts, ReasonCode& code) {
  if (facts.scope != ScopeKind::Global) {
    return false;
  }
  if (facts.reconciling && facts.reconciling_rule) {
    code = ReasonCode::PartitionReconcilingSuspendsGlobalMutation;
    return true;
  }
  if (facts.partition == PartitionState::Split && facts.partition_rule) {
    code = ReasonCode::PartitionSplitSuspendsGlobalMutation;
    return true;
  }
  if (facts.partition == PartitionState::Indeterminate && facts.partition_rule) {
    code = ReasonCode::PartitionIndeterminateSuspendsGlobalMutation;
    return true;
  }
  return false;
}

Answer read_the_table(const Facts& facts) {
  Answer answer;
  const auto fail = [&answer](Outcome outcome, ReasonCode code) {
    answer.outcome = outcome;
    answer.codes.insert(code);
    return answer;
  };
  if (!facts.federation_matches) {
    return fail(Outcome::Refused, ReasonCode::FederationIdentityMismatch);
  }
  if (facts.replayed) {
    return fail(Outcome::Replayed, ReasonCode::RequestReplayed);
  }
  answer.codes.insert(ReasonCode::RequestFresh);
  if (facts.epoch_offset > 0) {
    return fail(Outcome::Refused, ReasonCode::EpochAheadOfCoordinator);
  }
  if (facts.epoch_offset < 0) {
    return fail(Outcome::Stale, ReasonCode::EpochStale);
  }
  answer.codes.insert(ReasonCode::EpochMatches);
  if (facts.scope == ScopeKind::Local) {
    return fail(Outcome::Granted, ReasonCode::ScopeLocalAuthorityAlwaysGranted);
  }
  if (facts.scope == ScopeKind::Unknown || facts.scope == ScopeKind::Wildcard) {
    return fail(Outcome::Unsupported, ReasonCode::ScopeUnknownToCatalogue);
  }
  if (!facts.known) {
    return fail(Outcome::Unknown, ReasonCode::IdentityMemberUnknown);
  }
  answer.codes.insert(reason_of_lifecycle(facts.lifecycle));
  switch (facts.lifecycle) {
    case MemberLifecycleState::Absent:
      answer.outcome = Outcome::Unknown;
      return answer;
    case MemberLifecycleState::Proposed:
    case MemberLifecycleState::Admitted:
      answer.outcome = Outcome::Incomplete;
      return answer;
    case MemberLifecycleState::Retired:
      answer.outcome = Outcome::Refused;
      return answer;
    case MemberLifecycleState::Fenced:
    case MemberLifecycleState::Leaving:
      answer.outcome = Outcome::Fenced;
      return answer;
    case MemberLifecycleState::Active:
    case MemberLifecycleState::Degraded:
      break;
  }
  switch (facts.mismatch) {
    case IdentityMismatch::None:
      break;
    case IdentityMismatch::Member:
    case IdentityMismatch::Domain:
      return fail(Outcome::Refused, ReasonCode::IdentityDomainMismatch);
    case IdentityMismatch::Generation:
      return fail(Outcome::Fenced, ReasonCode::IdentityGenerationStale);
    case IdentityMismatch::Constitution:
      return fail(Outcome::Fenced, ReasonCode::IdentityConstitutionStale);
    case IdentityMismatch::Incarnation:
    case IdentityMismatch::Node:
      return fail(Outcome::Fenced, ReasonCode::IdentityIncarnationStale);
  }
  answer.codes.insert(ReasonCode::IdentityMatches);
  ReasonCode why = ReasonCode::LimitExceeded;
  switch (facts.delegation) {
    case Delegation::Conflicted:
      return fail(Outcome::Conflicting, ReasonCode::DelegationConflictContained);
    case Delegation::Never:
      return fail(Outcome::Refused, ReasonCode::ScopeNotDelegated);
    case Delegation::OtherVerb:
      answer.codes.insert(ReasonCode::ScopeNotDelegated);
      return fail(Outcome::Refused, ReasonCode::ScopeVerbNotDelegated);
    case Delegation::Withdrawn:
    case Delegation::WithdrawnByPattern:
      return fail(Outcome::Refused, ReasonCode::DelegationWithdrawn);
    case Delegation::Forbidden:
      return fail(Outcome::Refused, ReasonCode::ScopeDelegationForbiddenByPolicy);
    case Delegation::Expired:
      return fail(Outcome::Refused, ReasonCode::DelegationExpired);
    case Delegation::LostPrecedence:
      if (facts.lifecycle == MemberLifecycleState::Degraded && mutating(facts)) {
        return fail(Outcome::Degraded, ReasonCode::MembershipDegradedObservationGap);
      }
      return fail(Outcome::Refused, ReasonCode::DelegationPrecedenceConfigured);
    case Delegation::Live:
    case Delegation::Count:
      break;
  }
  if (suspended(facts, why)) {
    return fail(Outcome::Fenced, why);
  }
  if (facts.lifecycle == MemberLifecycleState::Degraded && mutating(facts)) {
    return fail(Outcome::Degraded, ReasonCode::MembershipDegradedObservationGap);
  }
  answer.codes.insert(ReasonCode::ScopeCoveredByDelegation);
  if (facts.lease_rule && mutating(facts)) {
    answer.codes.insert(ReasonCode::LeaseRequiredByPolicy);
    switch (facts.lease) {
      case Presented::Nothing:
      case Presented::Unheard:
        return fail(Outcome::Refused, ReasonCode::LeaseMissing);
      case Presented::OtherMember:
      case Presented::OtherGeneration:
      case Presented::OtherIncarnation:
        return fail(Outcome::Fenced, ReasonCode::LeaseHolderMismatch);
      case Presented::Revoked:
        return fail(Outcome::Fenced, ReasonCode::LeaseRevoked);
      case Presented::Expired:
        return fail(Outcome::Stale, ReasonCode::LeaseExpired);
      case Presented::StaleIssuer:
        return fail(Outcome::Stale, ReasonCode::LeaseStaleIssuer);
      case Presented::EpochPassed:
      case Presented::EpochAhead:
        return fail(Outcome::Stale, ReasonCode::LeaseEpochMismatch);
      case Presented::OtherGrant:
        return fail(Outcome::Refused, ReasonCode::LeaseScopeNotCovered);
      case Presented::Valid:
      case Presented::Count:
        break;
    }
    answer.codes.insert(ReasonCode::LeaseValid);
  }
  if (facts.scope == ScopeKind::Global && facts.partition == PartitionState::Connected) {
    answer.codes.insert(ReasonCode::PartitionConnected);
  }
  answer.outcome = Outcome::Granted;
  return answer;
}

// ---------------------------------------------------------------------------
// The same facts as a request, a state and a policy
// ---------------------------------------------------------------------------

struct World {
  AuthorityRequest request;
  FederationState state;
  FederationPolicy policy;
};

constexpr std::uint64_t kNow = 1000;
constexpr std::uint64_t kEpoch = 7;
constexpr std::uint64_t kCoordinator = 3;

PolicyRule rule_of(const char* id, PolicyRuleKind kind, std::uint64_t value,
                   const char* scope = nullptr) {
  PolicyRule rule;
  rule.id = RuleId::parse(id).value();
  rule.kind = kind;
  rule.value = value;
  if (scope != nullptr) {
    rule.scope = ScopeId::parse(scope).value();
  }
  return rule;
}

LeaseView view_of(const AuthorityLease& lease) {
  LeaseView view;
  view.id = lease.id;
  view.holder = lease.holder.member;
  view.holder_incarnation = lease.holder.incarnation;
  view.holder_generation = lease.holder.generation;
  view.scopes = lease.scopes;
  view.issued_epoch = lease.issued_epoch;
  view.not_after = lease.not_after;
  view.revoked = lease.revoked;
  const LeaseEvaluation evaluation =
      evaluate_lease(lease, Epoch(kEpoch), Incarnation(kCoordinator), Tick(kNow));
  view.state = evaluation.state;
  view.reason = evaluation.reason;
  return view;
}

World build(const Facts& facts) {
  World world;
  const FixtureMember actor = make_member("table", 1);
  const FixtureMember rival = make_member("table", 2);
  MemberIdentity current = actor.identity();
  current.generation = Generation(4);
  current.incarnation = Incarnation(5);

  ScopeGrant requested;
  switch (facts.scope) {
    case ScopeKind::Local:
      requested = grant_of("domain.local.control", facts.verb);
      break;
    case ScopeKind::Unknown:
      requested = grant_of("federation.never.heard-of", facts.verb);
      break;
    case ScopeKind::Wildcard:
      requested = grant_of("federation.route.*", facts.verb);
      break;
    case ScopeKind::Federation:
      requested = grant_of("federation.route.observe", facts.verb);
      break;
    case ScopeKind::Global:
    case ScopeKind::Count:
      requested = grant_of("federation.route.advertise", facts.verb);
      break;
  }

  // ---- policy
  world.policy.id = PolicyId::parse("table.policy").value();
  world.policy.generation = Generation(1);
  if (facts.lease_rule) {
    world.policy.rules.push_back(
        rule_of("a.lease", PolicyRuleKind::RequireLease, 1, "federation.*"));
  }
  world.policy.rules.push_back(rule_of("b.partition",
                                       PolicyRuleKind::SuspendGlobalMutationOnPartition,
                                       facts.partition_rule ? 1 : 0));
  world.policy.rules.push_back(rule_of("c.reconciling",
                                       PolicyRuleKind::SuspendGlobalMutationWhileReconciling,
                                       facts.reconciling_rule ? 1 : 0));
  if (facts.delegation == Delegation::Forbidden) {
    world.policy.rules.push_back(
        rule_of("d.forbid", PolicyRuleKind::ForbidScopeDelegation, 1, "federation.route.*"));
  }

  // ---- member
  MemberState member;
  member.member = actor.member;
  member.domain = actor.domain;
  member.lifecycle = facts.lifecycle;
  member.current_identity = current;
  member.evidence = EvidenceState::Known;
  Reason standing;
  standing.code = reason_of_lifecycle(facts.lifecycle);
  standing.detail = "standing";
  member.reasons.push_back(standing);

  DelegationTerms terms;
  terms.grant = requested;
  const bool holds = lifecycle_holds_federation_authority(facts.lifecycle);
  switch (facts.delegation) {
    case Delegation::Never:
      break;
    case Delegation::OtherVerb:
      terms.grant.verb = facts.verb == AuthorityVerb::Observe ? AuthorityVerb::Write
                                                              : AuthorityVerb::Observe;
      member.delegated_terms.push_back(terms);
      if (holds) {
        member.federation_authority.push_back(terms.grant);
      }
      break;
    case Delegation::Withdrawn:
      member.delegated_terms.push_back(terms);
      member.withdrawn_grants.push_back(requested);
      member.withheld_grants.push_back(requested);
      break;
    case Delegation::WithdrawnByPattern:
      member.delegated_terms.push_back(terms);
      member.withdrawn_grants.push_back(grant_of("federation.*", facts.verb));
      member.withheld_grants.push_back(requested);
      break;
    case Delegation::Expired:
      terms.not_after = Tick(kNow - 1);
      member.delegated_terms.push_back(terms);
      member.withheld_grants.push_back(requested);
      break;
    case Delegation::Forbidden:
    case Delegation::LostPrecedence:
      member.delegated_terms.push_back(terms);
      member.withheld_grants.push_back(requested);
      break;
    case Delegation::Conflicted: {
      member.delegated_terms.push_back(terms);
      member.withheld_grants.push_back(requested);
      ConflictRecord conflict;
      conflict.grant = requested;
      conflict.kind = ConflictKind::OverlappingExclusive;
      conflict.claimants = {actor.member, rival.member};
      member.conflicts.push_back(conflict);
      break;
    }
    case Delegation::Live:
    case Delegation::Count: {
      // A deadline that is exactly now has not passed.
      terms.not_after = Tick(kNow);
      member.delegated_terms.push_back(terms);
      ReasonCode why = ReasonCode::LimitExceeded;
      if (!holds) {
        member.withheld_grants.push_back(requested);
      } else if (suspended(facts, why)) {
        member.withheld_global_mutation.push_back(requested);
      } else if (facts.lifecycle == MemberLifecycleState::Degraded && mutating(facts)) {
        member.withheld_grants.push_back(requested);
      } else {
        member.federation_authority.push_back(requested);
      }
      break;
    }
  }

  // ---- state
  FederationState& state = world.state;
  state.federation = FederationId::derive("table", 1);
  state.coordinator = NodeId::derive("table", 1);
  state.coordinator_incarnation = Incarnation(kCoordinator);
  state.epoch = Epoch(kEpoch);
  state.logical_time = Tick(kNow);
  state.reconciling = facts.reconciling;
  state.partition.state = facts.partition;
  if (facts.known) {
    state.members.push_back(member);
  }

  // ---- lease
  AuthorityLease lease;
  lease.id = LeaseId::derive("table", 1);
  lease.federation = state.federation;
  lease.holder = current;
  lease.scopes = {requested};
  lease.issued_epoch = Epoch(kEpoch - 1);
  lease.not_after_epoch = Epoch(kEpoch);
  lease.issued_at = Tick(1);
  lease.not_after = Tick(kNow);
  lease.issuer_node = state.coordinator;
  lease.issuer_incarnation = state.coordinator_incarnation;
  switch (facts.lease) {
    case Presented::OtherMember:
      lease.holder.member = rival.member;
      break;
    case Presented::OtherGeneration:
      lease.holder.generation = Generation(3);
      break;
    case Presented::OtherIncarnation:
      lease.holder.incarnation = Incarnation(4);
      break;
    case Presented::Revoked:
      lease.revoked = true;
      break;
    case Presented::Expired:
      lease.not_after = Tick(kNow - 1);
      break;
    case Presented::StaleIssuer:
      lease.issuer_incarnation = Incarnation(kCoordinator - 1);
      break;
    case Presented::EpochPassed:
      lease.not_after_epoch = Epoch(kEpoch - 1);
      break;
    case Presented::EpochAhead:
      lease.issued_epoch = Epoch(kEpoch + 1);
      lease.not_after_epoch = Epoch(kEpoch + 1);
      break;
    case Presented::OtherGrant:
      lease.scopes = {grant_of("federation.epoch.advance", facts.verb)};
      break;
    case Presented::Nothing:
    case Presented::Unheard:
    case Presented::Valid:
    case Presented::Count:
      break;
  }
  if (facts.lease != Presented::Nothing && facts.lease != Presented::Unheard) {
    state.leases.push_back(view_of(lease));
  }

  // ---- request
  AuthorityRequest& request = world.request;
  request.id = RequestId::derive("table", 1);
  request.federation = facts.federation_matches ? state.federation : FederationId::derive("x", 9);
  request.epoch_seen = Epoch(facts.epoch_offset > 0   ? kEpoch + 1
                             : facts.epoch_offset < 0 ? kEpoch - 1
                                                      : kEpoch);
  request.actor = current;
  request.requested = requested;
  request.lease = facts.lease == Presented::Nothing ? LeaseId() : lease.id;
  switch (facts.mismatch) {
    case IdentityMismatch::Domain:
      request.actor.domain = rival.domain;
      break;
    case IdentityMismatch::Generation:
      request.actor.generation = Generation(3);
      break;
    case IdentityMismatch::Incarnation:
      request.actor.incarnation = Incarnation(4);
      break;
    case IdentityMismatch::Constitution:
      request.actor.constitution = Digest::of("another constitution");
      break;
    case IdentityMismatch::Node:
      request.actor.node = rival.node;
      break;
    case IdentityMismatch::Member:
    case IdentityMismatch::None:
      break;
  }
  if (facts.replayed) {
    ReplayEntry entry;
    entry.request = request.id;
    entry.decision = Digest::of("the first decision");
    entry.decided_at = Tick(1);
    state.replay_ledger.push_back(entry);
  }
  return world;
}

AuthorityDecision decide(const World& world) {
  return evaluate_authority(world.request, world.state, world.policy, ScopeCatalog::builtin());
}

std::string codes_text(const std::set<ReasonCode>& codes) {
  std::string out;
  for (const ReasonCode code : codes) {
    out.append(out.empty() ? "" : " ");
    out.append(to_string(code));
  }
  return out;
}

std::string describe(const Facts& facts) {
  std::string out = "epoch " + std::to_string(facts.epoch_offset);
  out.append(" scope " + std::to_string(static_cast<int>(facts.scope)));
  out.append(" verb " + std::string(to_string(facts.verb)));
  out.append(" lifecycle " + std::string(to_string(facts.lifecycle)));
  out.append(" mismatch " + std::string(to_string(facts.mismatch)));
  out.append(" delegation " + std::to_string(static_cast<int>(facts.delegation)));
  out.append(" lease " + std::to_string(static_cast<int>(facts.lease)));
  out.append(" partition " + std::string(to_string(facts.partition)));
  out.append(facts.reconciling ? " reconciling" : "");
  out.append(" rules " + std::to_string(facts.lease_rule) + std::to_string(facts.partition_rule) +
             std::to_string(facts.reconciling_rule));
  return out;
}

bool agrees(const Facts& facts) {
  const Answer expected = read_the_table(facts);
  const AuthorityDecision decision = decide(build(facts));
  std::set<ReasonCode> codes;
  for (const Reason& reason : decision.explanation.reasons) {
    codes.insert(reason.code);
  }
  const bool granted = expected.outcome == Outcome::Granted;
  const bool same = decision.outcome == expected.outcome &&
                    decision.explanation.outcome == expected.outcome && codes == expected.codes &&
                    decision.explanation.effective_grants.empty() != granted;
  if (!same) {
    FFED_FAIL(describe(facts) + "\n    actual:   " + std::string(to_string(decision.outcome)) +
              " " + codes_text(codes) + "\n    expected: " +
              std::string(to_string(expected.outcome)) + " " + codes_text(expected.codes));
  }
  return same;
}

// A folder of its own for one run of one case.
struct Scratch {
  std::filesystem::path directory;
  Scratch() {
    static std::atomic<unsigned> counter{0};
#if defined(_WIN32)
    const long process = static_cast<long>(_getpid());
#else
    const long process = static_cast<long>(getpid());
#endif
    directory = std::filesystem::temp_directory_path() /
                ("ffed-contract-authority-" + std::to_string(process) + "-" +
                 std::to_string(counter.fetch_add(1)));
    std::filesystem::create_directories(directory);
  }
  ~Scratch() {
    std::error_code ignored;
    std::filesystem::remove_all(directory, ignored);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;
};

}  // namespace

// ---------------------------------------------------------------------------
// The evaluation order
// ---------------------------------------------------------------------------

FFED_TEST(contract, every_row_of_the_evaluation_table_answers_with_its_outcome_and_reason) {
  std::mt19937_64 random(property_seed());
  announce_seed();
  const auto pick = [&random](std::uint64_t bound) { return random() % bound; };
  int disagreements = 0;
  for (int round = 0; round < 60000 && disagreements < 5; ++round) {
    Facts facts;
    // The early rows are rare, so that the late ones are reached often.
    facts.federation_matches = pick(24) != 0;
    facts.replayed = pick(24) == 0;
    facts.epoch_offset = pick(12) == 0 ? 1 : (pick(12) == 0 ? -1 : 0);
    facts.scope = pick(3) != 0 ? (pick(3) != 0 ? ScopeKind::Global : ScopeKind::Federation)
                               : static_cast<ScopeKind>(
                                     pick(static_cast<std::uint64_t>(ScopeKind::Count)));
    facts.verb = static_cast<AuthorityVerb>(pick(4));
    facts.known = pick(24) != 0;
    facts.lifecycle = pick(6) == 0 ? static_cast<MemberLifecycleState>(pick(8))
                                   : (pick(3) == 0 ? MemberLifecycleState::Degraded
                                                   : MemberLifecycleState::Active);
    // Another member number is another member, not a mismatch of this one.
    facts.mismatch = pick(8) == 0 ? static_cast<IdentityMismatch>(2 + pick(5))
                                  : IdentityMismatch::None;
    facts.delegation =
        pick(2) == 0
            ? Delegation::Live
            : static_cast<Delegation>(pick(static_cast<std::uint64_t>(Delegation::Count)));
    facts.lease = pick(3) == 0 ? Presented::Valid
                               : static_cast<Presented>(
                                     pick(static_cast<std::uint64_t>(Presented::Count)));
    facts.lease_rule = pick(4) != 0;
    facts.partition_rule = pick(3) != 0;
    facts.reconciling_rule = pick(3) != 0;
    facts.reconciling = pick(5) == 0;
    facts.partition = pick(2) == 0 ? PartitionState::Connected
                                   : (pick(2) == 0 ? PartitionState::Split
                                                   : PartitionState::Indeterminate);
    if (!agrees(facts)) {
      ++disagreements;
    }
  }
  FFED_CHECK_EQ(disagreements, 0);
}

FFED_TEST(contract, an_expired_delegation_is_refused_as_expired) {
  Facts facts;
  facts.delegation = Delegation::Expired;
  const AuthorityDecision decision = decide(build(facts));
  FFED_CHECK_EQ(decision.outcome, Outcome::Refused);
  FFED_CHECK(decision.explanation.has(ReasonCode::DelegationExpired));
  // Nothing is degraded: the member is active and fully observed.
  FFED_CHECK(!decision.explanation.has(ReasonCode::MembershipDegradedObservationGap));
}

FFED_TEST(contract, the_claimant_that_lost_precedence_is_told_so) {
  MemberSpec exclusive;
  exclusive.delegated = "federation.capacity.publish:write:exclusive";
  FederationFixture fixture;
  const FixtureMember loser = make_member("precedence", 1, exclusive);
  const FixtureMember winner = make_member("precedence", 2, exclusive);
  PolicyRule rule = rule_of("test.precedence", PolicyRuleKind::PrecedenceForGrant, 1,
                            "federation.capacity.publish");
  rule.members = {winner.member};
  fixture.policy.rules.push_back(rule);
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  join_member(*coordinator.value(), fixture.federation, loser, fixture.founder);
  join_member(*coordinator.value(), fixture.federation, winner, fixture.founder);
  observe_mutual_reachability(*coordinator.value());
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());

  AuthorityRequest request;
  request.id = RequestId::derive("precedence", 1);
  request.federation = fixture.federation;
  request.epoch_seen = state.value().epoch;
  request.actor = loser.identity();
  request.requested = grant_of("federation.capacity.publish", AuthorityVerb::Write);
  auto lost = coordinator.value()->evaluate(request);
  FFED_REQUIRE(lost.has_value());
  FFED_CHECK_EQ(lost.value().lifecycle, MemberLifecycleState::Active);
  FFED_CHECK_EQ(lost.value().outcome, Outcome::Refused);
  FFED_CHECK(lost.value().explanation.has(ReasonCode::DelegationPrecedenceConfigured));
  FFED_CHECK(!lost.value().explanation.has(ReasonCode::MembershipDegradedObservationGap));

  request.id = RequestId::derive("precedence", 2);
  request.actor = winner.identity();
  auto won = coordinator.value()->evaluate(request);
  FFED_REQUIRE(won.has_value());
  FFED_CHECK_EQ(won.value().outcome, Outcome::Granted);
}

FFED_TEST(contract, a_grant_delegated_for_another_verb_names_the_verb) {
  Facts facts;
  facts.delegation = Delegation::OtherVerb;
  const AuthorityDecision decision = decide(build(facts));
  FFED_CHECK_EQ(decision.outcome, Outcome::Refused);
  FFED_CHECK(decision.explanation.has(ReasonCode::ScopeNotDelegated));
  FFED_CHECK(decision.explanation.has(ReasonCode::ScopeVerbNotDelegated));
}

FFED_TEST(contract, a_suspension_names_the_rule_that_is_in_force) {
  Facts facts;
  facts.reconciling = true;
  facts.reconciling_rule = false;
  facts.partition = PartitionState::Split;
  const AuthorityDecision split = decide(build(facts));
  FFED_CHECK_EQ(split.outcome, Outcome::Fenced);
  FFED_CHECK(split.explanation.has(ReasonCode::PartitionSplitSuspendsGlobalMutation));
  FFED_CHECK(!split.explanation.has(ReasonCode::PartitionReconcilingSuspendsGlobalMutation));

  // A policy that does not suspend at all lets the grant pass, but a federation
  // that is split is not reported as connected.
  facts.partition_rule = false;
  const AuthorityDecision passed = decide(build(facts));
  FFED_CHECK_EQ(passed.outcome, Outcome::Granted);
  FFED_CHECK(!passed.explanation.has(ReasonCode::PartitionConnected));
}

FFED_TEST(contract, a_generation_change_is_not_reported_as_a_fence_order) {
  Facts facts;
  facts.lifecycle = MemberLifecycleState::Fenced;
  World world = build(facts);
  world.state.members.front().reasons.front().code = ReasonCode::GenerationChangeRequiresReconsent;
  const AuthorityDecision decision = decide(world);
  FFED_CHECK_EQ(decision.outcome, Outcome::Fenced);
  FFED_CHECK(decision.explanation.has(ReasonCode::GenerationChangeRequiresReconsent));
  FFED_CHECK(!decision.explanation.has(ReasonCode::MembershipFencedByOrder));
}

FFED_TEST(contract, a_replayed_request_is_answered_with_its_first_decision) {
  Facts facts;
  facts.replayed = true;
  const AuthorityDecision decision = decide(build(facts));
  FFED_CHECK_EQ(decision.outcome, Outcome::Replayed);
  const std::string first = Digest::of("the first decision").to_hex();
  bool named = false;
  for (const Reason& reason : decision.explanation.reasons) {
    named = named || (reason.code == ReasonCode::RequestReplayed &&
                      reason.detail.find(first) != std::string::npos);
  }
  FFED_CHECK(named);
}

FFED_TEST(contract, a_decision_marks_exactly_the_current_parties_as_current) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember member = make_member("parties", 1);
  join_member(*coordinator.value(), fixture.federation, member, fixture.founder);
  observe_mutual_reachability(*coordinator.value());
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());
  AuthorityRequest request;
  request.id = RequestId::derive("parties", 1);
  request.federation = fixture.federation;
  request.epoch_seen = state.value().epoch;
  request.actor = member.identity();
  request.requested = grant_of("federation.route.observe", AuthorityVerb::Observe);
  auto granted = coordinator.value()->evaluate(request);
  FFED_REQUIRE(granted.has_value());
  FFED_CHECK_EQ(granted.value().outcome, Outcome::Granted);
  bool sponsor_seen = false;
  for (const Contribution& contribution : granted.value().explanation.contributions) {
    if (contribution.role == ContributionRole::Proposer) {
      sponsor_seen = true;
      FFED_CHECK(contribution.member == fixture.founder.member);
      FFED_CHECK(contribution.identity_current);
    }
  }
  FFED_CHECK(sponsor_seen);

  // The same constitution presented by an earlier run is not current.
  request.id = RequestId::derive("parties", 2);
  request.actor.incarnation = Incarnation(99);
  auto fenced = coordinator.value()->evaluate(request);
  FFED_REQUIRE(fenced.has_value());
  FFED_CHECK_EQ(fenced.value().outcome, Outcome::Fenced);
  bool actor_seen = false;
  for (const Contribution& contribution : fenced.value().explanation.contributions) {
    if (contribution.role == ContributionRole::Actor) {
      actor_seen = true;
      FFED_CHECK(!contribution.identity_current);
    }
  }
  FFED_CHECK(actor_seen);
}

FFED_TEST(contract, a_member_with_many_reasons_still_gets_its_decision) {
  Facts facts;
  facts.delegation = Delegation::Withdrawn;
  World world = build(facts);
  for (int i = 0; i < 300; ++i) {
    Reason reason;
    reason.code = ReasonCode::MultiPartyEndorserNotActive;
    reason.detail = "outsider " + std::to_string(i);
    world.state.members.front().reasons.push_back(reason);
  }
  const AuthorityDecision decision = decide(world);
  FFED_CHECK_EQ(decision.outcome, Outcome::Refused);
  FFED_CHECK(decision.explanation.has(ReasonCode::DelegationWithdrawn));
  FFED_CHECK(decision.explanation.limit_reached);
  Writer writer;
  FFED_CHECK(decision.encode(writer).ok());
  FFED_CHECK(!decision.digest().is_zero());
  Reader reader(writer.span());
  auto decoded = AuthorityDecision::decode(reader);
  FFED_REQUIRE(decoded.has_value());
  FFED_CHECK(decoded.value().digest() == decision.digest());
}

FFED_TEST(contract, a_withdrawal_ends_the_conflict_for_the_other_claimant) {
  MemberSpec quiet;
  quiet.delegated = "federation.route.observe:observe:shared";
  MemberSpec exclusive;
  exclusive.delegated = "federation.capacity.publish:write:exclusive";
  const FederationFixture fixture(quiet);
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember first = make_member("withdraw", 1, exclusive);
  const FixtureMember second = make_member("withdraw", 2, exclusive);
  join_member(*coordinator.value(), fixture.federation, first, fixture.founder);
  join_member(*coordinator.value(), fixture.federation, second, fixture.founder);
  observe_mutual_reachability(*coordinator.value());
  const ScopeGrant disputed = grant_of("federation.capacity.publish", AuthorityVerb::Write);
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());
  FFED_CHECK(!state.value().conflicts.empty());

  AuthorityRequest request;
  request.id = RequestId::derive("withdraw", 1);
  request.federation = fixture.federation;
  request.epoch_seen = state.value().epoch;
  request.actor = second.identity();
  request.requested = disputed;
  auto during = coordinator.value()->evaluate(request);
  FFED_REQUIRE(during.has_value());
  FFED_CHECK_EQ(during.value().outcome, Outcome::Conflicting);

  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(withdrawal(fixture.federation, first, {disputed}))
                   .has_value());
  request.id = RequestId::derive("withdraw", 2);
  auto after = coordinator.value()->evaluate(request);
  FFED_REQUIRE(after.has_value());
  FFED_CHECK_EQ(after.value().outcome, Outcome::Granted);
  request.id = RequestId::derive("withdraw", 3);
  request.actor = first.identity();
  auto withdrawn = coordinator.value()->evaluate(request);
  FFED_REQUIRE(withdrawn.has_value());
  FFED_CHECK_EQ(withdrawn.value().outcome, Outcome::Refused);
  FFED_CHECK(withdrawn.value().explanation.has(ReasonCode::DelegationWithdrawn));
}

// ---------------------------------------------------------------------------
// Scopes, constitutions and policy
// ---------------------------------------------------------------------------

FFED_TEST(contract, no_catalogue_entry_makes_a_domain_scope_federation_authority) {
  ScopeCatalog catalog = ScopeCatalog::builtin();
  ScopeDescriptor claimed;
  claimed.scope = ScopeId::parse("domain.local.control").value();
  claimed.scope_class = ScopeClass::GlobalMutation;
  claimed.description = "a claim on a member's own domain";
  catalog.add(claimed);
  bool known = false;
  FFED_CHECK_EQ(catalog.classify(claimed.scope, known), ScopeClass::Local);
  FFED_CHECK(known);
}

FFED_TEST(contract, the_order_of_insertion_never_reaches_the_encoded_bytes) {
  const ScopeGrant a = grant_of("federation.route.advertise", AuthorityVerb::Mutate);
  const ScopeGrant b = grant_of("federation.route.observe", AuthorityVerb::Observe);
  Writer sorted;
  Writer shuffled;
  FFED_REQUIRE(encode_grants(sorted, {a, b}, kMaxScopesPerMember).ok());
  FFED_REQUIRE(encode_grants(shuffled, {b, a, b}, kMaxScopesPerMember).ok());
  FFED_CHECK(sorted.sha256() == shuffled.sha256());

  MemberSpec spec;
  spec.retained = "domain.local.control:administer,domain.local.view:observe";
  const MemberConstitution ordered = make_member("order", 1, spec).constitution;
  MemberConstitution reversed = ordered;
  std::reverse(reversed.retained.begin(), reversed.retained.end());
  std::reverse(reversed.delegated.begin(), reversed.delegated.end());
  reversed.capabilities.push_back(reversed.capabilities.front());
  Writer first;
  Writer second;
  FFED_REQUIRE(ordered.encode(first).ok());
  FFED_REQUIRE(reversed.encode(second).ok());
  FFED_CHECK(first.sha256() == second.sha256());
}

FFED_TEST(contract, a_policy_answers_the_same_in_every_declaration_order) {
  FederationPolicy policy;
  policy.id = PolicyId::parse("order.policy").value();
  policy.generation = Generation(1);
  PolicyRule early = rule_of("a.precedence", PolicyRuleKind::PrecedenceForGrant, 1, "federation.*");
  early.members = {MemberId::derive("order", 1)};
  PolicyRule late = rule_of("b.precedence", PolicyRuleKind::PrecedenceForGrant, 1,
                            "federation.route.advertise");
  late.members = {MemberId::derive("order", 2)};
  policy.rules = {early,
                  late,
                  rule_of("c.life", PolicyRuleKind::MaxLeaseLifetimeTicks, 50),
                  rule_of("d.life", PolicyRuleKind::MaxLeaseLifetimeTicks, 5000),
                  rule_of("e.endorse", PolicyRuleKind::RequireEndorsements, 1),
                  rule_of("f.endorse", PolicyRuleKind::RequireEndorsements, 3),
                  rule_of("g.suspend", PolicyRuleKind::SuspendGlobalMutationOnPartition, 1),
                  rule_of("h.suspend", PolicyRuleKind::SuspendGlobalMutationOnPartition, 0),
                  rule_of("i.consent", PolicyRuleKind::RequireReconsentOnGenerationChange, 1),
                  rule_of("j.consent", PolicyRuleKind::AllowGenerationChangeWithoutReconsent, 1)};
  FederationPolicy reversed = policy;
  std::reverse(reversed.rules.begin(), reversed.rules.end());
  FFED_CHECK(policy.digest() == reversed.digest());
  FFED_CHECK(validate_policy(reversed).ok());

  const ScopeGrant grant = grant_of("federation.route.advertise", AuthorityVerb::Mutate);
  FFED_REQUIRE(policy.precedence_for(grant) != nullptr);
  FFED_REQUIRE(reversed.precedence_for(grant) != nullptr);
  FFED_CHECK(*policy.precedence_for(grant) == early.members);
  FFED_CHECK(*reversed.precedence_for(grant) == early.members);
  FFED_CHECK_EQ(reversed.max_lease_lifetime_ticks(), policy.max_lease_lifetime_ticks());
  FFED_CHECK_EQ(reversed.required_endorsements(), policy.required_endorsements());
  FFED_CHECK_EQ(reversed.suspend_global_mutation_on_partition(),
                policy.suspend_global_mutation_on_partition());
  FFED_CHECK_EQ(reversed.reconsent_on_generation_change(),
                policy.reconsent_on_generation_change());
}

FFED_TEST(contract, what_is_accepted_into_the_journal_can_be_read_back) {
  const Scratch scratch;
  const FederationFixture fixture;
  const std::filesystem::path journal = scratch.directory / "federation.fedjournal";
  {
    auto coordinator = make_coordinator(fixture, journal);
    FFED_REQUIRE(coordinator.has_value());
    FixtureMember nameless = make_member("unreadable", 1);
    nameless.constitution.capabilities.push_back(CapabilityStatement{});
    nameless.declaration = make_declaration(nameless.constitution, nameless.node, Incarnation(1));
    FixtureMember inverted = make_member("unreadable", 2);
    CapabilityRequirement range;
    range.capability = CapabilityId::parse("federation.protocol.v1").value();
    range.min_version = 3;
    range.max_version = 2;
    inverted.constitution.requirements.push_back(range);
    inverted.declaration = make_declaration(inverted.constitution, inverted.node, Incarnation(1));
    const auto first = coordinator.value()->submit_artifact(
        proposal(fixture.federation, nameless, fixture.founder));
    const auto second = coordinator.value()->submit_artifact(
        proposal(fixture.federation, inverted, fixture.founder));
    FFED_REQUIRE(first.has_value());
    FFED_REQUIRE(second.has_value());
    FFED_CHECK(first.value().disposition == SubmissionDisposition::Invalid);
    FFED_CHECK(second.value().disposition == SubmissionDisposition::Invalid);
  }
  auto restarted = make_coordinator(fixture, journal);
  FFED_CHECK_MSG(restarted.has_value(), restarted.status().to_string());
}

FFED_TEST(contract, a_policy_that_cannot_be_read_back_is_refused_at_the_start) {
  FederationPolicy inverted = default_policy();
  for (PolicyRule& rule : inverted.rules) {
    if (rule.kind == PolicyRuleKind::RequireCapability) {
      rule.capability.min_version = 2;
      rule.capability.max_version = 1;
    }
  }
  FFED_CHECK(!validate_policy(inverted).ok());
  FederationPolicy endless = default_policy();
  endless.description = std::string(kMaxTextLength + 1, 'x');
  FFED_CHECK(!validate_policy(endless).ok());
  FederationPolicy garbled = default_policy();
  garbled.rules.front().description = "\xff\xfe";
  FFED_CHECK(!validate_policy(garbled).ok());

  const Scratch scratch;
  FederationFixture fixture;
  fixture.policy = inverted;
  const std::filesystem::path journal = scratch.directory / "federation.fedjournal";
  FFED_CHECK(!make_coordinator(fixture, journal).has_value());
  // The operator corrects the policy and starts again.
  fixture.policy = default_policy();
  auto corrected = make_coordinator(fixture, journal);
  FFED_CHECK_MSG(corrected.has_value(), corrected.status().to_string());
}

FFED_TEST(contract, local_authority_never_depends_on_the_federation) {
  const FixtureMember member = make_member("local", 1);
  const ScopeGrant own = grant_of("domain.local.control", AuthorityVerb::Administer);
  const AuthorityDecision alone = evaluate_local_authority(member.constitution, own, Tick(1));
  FFED_CHECK_EQ(alone.outcome, Outcome::Granted);
  FFED_CHECK(alone.explanation.has(ReasonCode::ScopeLocalAuthorityAlwaysGranted));
  FFED_CHECK_EQ(evaluate_local_authority(member.constitution,
                                         grant_of("domain.local.control", AuthorityVerb::Observe),
                                         Tick(1))
                    .outcome,
                Outcome::Refused);
  // Whatever the federation thinks of the member, its own domain is its own.
  for (std::uint8_t lifecycle = 0; lifecycle <= 7; ++lifecycle) {
    Facts facts;
    facts.scope = ScopeKind::Local;
    facts.lifecycle = static_cast<MemberLifecycleState>(lifecycle);
    facts.mismatch = IdentityMismatch::Generation;
    facts.partition = PartitionState::Split;
    facts.reconciling = true;
    FFED_CHECK_EQ(decide(build(facts)).outcome, Outcome::Granted);
  }
}
