// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What evidence can and cannot do to a member: who may speak for whom, which of
// several declarations counts, and what the partition assessment accepts.
#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include "fabric_federation/membership.hpp"
#include "fabric_federation/partition.hpp"
#include "fabric_federation/state.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

Artifact genesis_record(const FederationFixture& fixture) {
  ArtifactBody body;
  body.genesis.federation = fixture.federation;
  body.genesis.coordinator = fixture.coordinator_node;
  body.genesis.founder = fixture.founder.declaration;
  body.genesis.policy = fixture.policy;
  body.genesis.description = "contract";
  body.epoch = Epoch(1);
  ArtifactEnvelope envelope;
  envelope.evidence = EvidenceId::derive("contract-genesis", 1);
  envelope.kind = ArtifactKind::FederationGenesis;
  envelope.federation = fixture.federation;
  envelope.subject = fixture.founder.member;
  envelope.issuer.node = fixture.coordinator_node;
  envelope.issuer.epoch = Epoch(1);
  return Artifact::make(std::move(envelope), std::move(body));
}

Artifact epoch_advance(const FederationFixture& fixture, Epoch epoch,
                       ReasonCode reason = ReasonCode::EpochMatches) {
  ArtifactBody body;
  body.epoch = epoch;
  body.reason_code = reason;
  ArtifactEnvelope envelope;
  envelope.evidence = EvidenceId::derive("contract-epoch", epoch.value());
  envelope.kind = ArtifactKind::EpochAdvance;
  envelope.federation = fixture.federation;
  envelope.issuer.node = fixture.coordinator_node;
  envelope.issuer.epoch = epoch;
  return Artifact::make(std::move(envelope), std::move(body));
}

FederationState derive(const FederationFixture& fixture, std::vector<Artifact> artifacts,
                       std::vector<MemberObservation> observations = {}) {
  DerivationInputs inputs;
  inputs.federation = fixture.federation;
  inputs.coordinator = fixture.coordinator_node;
  inputs.coordinator_incarnation = Incarnation(1);
  inputs.logical_time = Tick(10);
  inputs.policy = &fixture.policy;
  inputs.catalog = &ScopeCatalog::builtin();
  inputs.artifacts = std::move(artifacts);
  inputs.observations = std::move(observations);
  auto derived = derive_state(inputs);
  FFED_REQUIRE(derived.has_value());
  return derived.value().state;
}

// The released derivation calls a member ACTIVE only once the coordinator wrote
// an activation record, so the cases ask a coordinator where that matters.
FederationState through_coordinator(const FederationFixture& fixture,
                                    const std::vector<Artifact>& artifacts) {
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  for (const Artifact& artifact : artifacts) {
    FFED_REQUIRE(coordinator.value()->submit_artifact(artifact).has_value());
  }
  observe_mutual_reachability(*coordinator.value());
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());
  return state.value();
}

MemberLifecycleState lifecycle_of(const FederationState& state, const FixtureMember& member) {
  const MemberState* found = state.find(member.member);
  return found == nullptr ? MemberLifecycleState::Absent : found->lifecycle;
}

std::vector<Artifact> joined(const FederationFixture& fixture, const FixtureMember& member) {
  return {proposal(fixture.federation, member, fixture.founder),
          acceptance(fixture.federation, member)};
}

FixtureMember regenerated(const std::string& seed, std::uint64_t index, std::uint64_t generation,
                          std::uint64_t incarnation, const std::string& description = "test member") {
  MemberSpec spec;
  spec.generation = Generation(generation);
  spec.incarnation = Incarnation(incarnation);
  spec.description = description;
  return make_member(seed, index, spec);
}

Artifact delegation(const FederationFixture& fixture, const FixtureMember& member,
                    const std::string& terms, Tick tick, Epoch epoch = Epoch(1)) {
  MemberSpec spec;
  spec.delegated = terms;
  spec.generation = member.constitution.generation;
  MemberDeclaration declaration = member.declaration;
  declaration.constitution.delegated =
      make_constitution(member.member, member.domain, spec).delegated;
  Artifact artifact =
      build_artifact(fixture.federation, ArtifactKind::DelegationDeclaration, declaration,
                     member.identity(), member.node, Lineage(0), epoch, tick,
                     ReasonCode::EvidenceUnknown, std::string(), {},
                     declaration.constitution.delegated);
  artifact.envelope.evidence = EvidenceId::derive(
      artifact.envelope.evidence.to_string() + std::to_string(tick.value()), 0);
  return artifact;
}

PeerObservation sees(const MemberId& peer, std::uint64_t incarnation,
                     ReachabilityState state = ReachabilityState::Reachable,
                     std::uint64_t tick = 10) {
  PeerObservation observation;
  observation.peer = peer;
  observation.peer_incarnation = Incarnation(incarnation);
  observation.state = state;
  observation.observed_at = Tick(tick);
  return observation;
}

MemberObservation report(const MemberId& observer, std::uint64_t incarnation,
                         std::vector<PeerObservation> peers) {
  MemberObservation observation;
  observation.observer = observer;
  observation.observer_incarnation = Incarnation(incarnation);
  observation.epoch = Epoch(1);
  observation.recorded_at = Tick(10);
  observation.peers = std::move(peers);
  return observation;
}

PartitionAssessment assess(const std::vector<MemberId>& members,
                           const std::vector<Incarnation>& incarnations,
                           const std::vector<MemberObservation>& observations) {
  return assess_partition(members, incarnations, observations, Epoch(1), Tick(10), 100);
}

}  // namespace

// ---- who may speak for whom ------------------------------------------------

FFED_TEST(contract, a_proposal_by_an_outsider_does_not_unseat_the_founder) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("unseat", 1);
  const FixtureMember outsider = make_member("unseat-outsider", 1);
  std::vector<Artifact> evidence = joined(fixture, member);
  evidence.push_back(proposal(fixture.federation, fixture.founder, outsider));
  const FederationState state = through_coordinator(fixture, evidence);
  FFED_CHECK_EQ(to_string(lifecycle_of(state, fixture.founder)),
                to_string(MemberLifecycleState::Active));
  FFED_CHECK_EQ(to_string(lifecycle_of(state, member)), to_string(MemberLifecycleState::Active));
  FFED_CHECK(state.find(fixture.founder.member)->bootstrap);
}

FFED_TEST(contract, a_proposal_without_consent_does_not_unseat_a_member) {
  const FederationFixture fixture;
  const FixtureMember member = regenerated("conscript", 1, 1, 1);
  const FixtureMember changed = regenerated("conscript", 1, 9, 1);
  const FixtureMember outsider = make_member("conscript-outsider", 1);
  std::vector<Artifact> evidence = joined(fixture, member);
  evidence.push_back(proposal(fixture.federation, changed, outsider));
  evidence.push_back(proposal(fixture.federation, changed, fixture.founder));
  const FederationState state = through_coordinator(fixture, evidence);
  FFED_CHECK_EQ(to_string(lifecycle_of(state, member)), to_string(MemberLifecycleState::Active));
  FFED_CHECK_EQ(state.find(member.member)->admitted_identity.generation, Generation(1));
}

FFED_TEST(contract, one_good_sponsor_is_enough_whatever_others_propose) {
  const FederationFixture fixture;
  for (std::uint64_t i = 1; i <= 12; ++i) {
    const FixtureMember member = make_member("two-sponsors", i);
    const FixtureMember outsider = make_member("two-sponsors-outsider", i);
    std::vector<Artifact> evidence = joined(fixture, member);
    evidence.push_back(proposal(fixture.federation, member, outsider));
    evidence.push_back(genesis_record(fixture));
    const FederationState state = derive(fixture, evidence);
    FFED_CHECK(lifecycle_of(state, member) != MemberLifecycleState::Proposed);
  }
}

FFED_TEST(contract, consent_to_two_constitutions_of_one_generation_admits_neither) {
  const FederationFixture fixture;
  const FixtureMember one = regenerated("contradiction", 1, 1, 1, "one");
  const FixtureMember two = regenerated("contradiction", 1, 1, 1, "two");
  std::vector<Artifact> evidence = joined(fixture, one);
  for (const Artifact& artifact : joined(fixture, two)) {
    evidence.push_back(artifact);
  }
  evidence.push_back(genesis_record(fixture));
  const FederationState state = derive(fixture, evidence);
  FFED_CHECK_EQ(to_string(lifecycle_of(state, one)), to_string(MemberLifecycleState::Proposed));
  FFED_CHECK_EQ(state.find(one.member)->evidence, EvidenceState::Conflicting);
}

FFED_TEST(contract, only_the_member_itself_can_leave) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("leave-by-other", 1);
  const FixtureMember outsider = make_member("leave-by-other", 2);
  std::vector<Artifact> evidence = joined(fixture, member);
  evidence.push_back(build_artifact(fixture.federation, ArtifactKind::MembershipLeave,
                                    member.declaration, outsider.identity(), outsider.node,
                                    Lineage(0), Epoch(1), Tick(1)));
  FFED_CHECK_EQ(to_string(lifecycle_of(through_coordinator(fixture, evidence), member)),
                to_string(MemberLifecycleState::Active));
  evidence.push_back(leave_notice(fixture.federation, member));
  FFED_CHECK_EQ(to_string(lifecycle_of(through_coordinator(fixture, evidence), member)),
                to_string(MemberLifecycleState::Leaving));
}

FFED_TEST(contract, a_member_cannot_issue_the_records_of_the_coordinator) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("forger", 1);
  for (const ArtifactKind kind :
       {ArtifactKind::PolicyUpdate, ArtifactKind::MembershipAdmission,
        ArtifactKind::MembershipActivation, ArtifactKind::MembershipRetirement,
        ArtifactKind::EpochAdvance, ArtifactKind::ReconciliationComplete,
        ArtifactKind::TimeAdvance}) {
    ArtifactBody body;
    body.declared_identity = member.identity();
    body.parties = kind == ArtifactKind::MembershipAdmission
                       ? std::vector<MemberId>{member.member}
                       : std::vector<MemberId>{};
    body.epoch = Epoch(7);
    body.logical_time = Tick(7);
    body.policy = fixture.policy;
    body.policy_generation = fixture.policy.generation;
    ArtifactEnvelope envelope;
    envelope.evidence = EvidenceId::derive("forged", static_cast<std::uint64_t>(kind));
    envelope.kind = kind;
    envelope.federation = fixture.federation;
    envelope.subject = member.member;
    envelope.issuer.node = member.node;
    const Artifact own = Artifact::make(envelope, body);
    FFED_CHECK_MSG(own.validate(ScopeCatalog::builtin()).ok(), std::string(to_string(kind)));
    envelope.issuer.member = member.member;
    const Artifact forged = Artifact::make(envelope, body);
    FFED_CHECK_MSG(!forged.validate(ScopeCatalog::builtin()).ok(), std::string(to_string(kind)));
  }
}

FFED_TEST(contract, declared_terms_obey_the_rules_of_a_constitution) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("terms", 1);
  Artifact good = delegation(fixture, member, "federation.route.observe:observe:shared", Tick(1));
  FFED_CHECK(good.validate(ScopeCatalog::builtin()).ok());
  DelegationTerms own_domain;
  own_domain.grant = ScopeGrant{ScopeId::parse("domain.local.control").value(),
                                AuthorityVerb::Administer};
  ArtifactBody body = good.body;
  body.delegated_terms.push_back(own_domain);
  const Artifact bad = Artifact::make(good.envelope, std::move(body));
  FFED_CHECK(!bad.validate(ScopeCatalog::builtin()).ok());
}

// ---- which of several declarations counts ----------------------------------

FFED_TEST(contract, a_fence_is_cleared_by_reattesting_at_a_later_epoch) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("fence-later", 1);
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  for (const Artifact& artifact : joined(fixture, member)) {
    FFED_REQUIRE(coordinator.value()->submit_artifact(artifact).has_value());
  }
  FFED_REQUIRE(coordinator.value()
                   ->fence_member(member.member, Lineage(), ReasonCode::MembershipFencedByOrder,
                                  "fenced")
                   .ok());
  const auto lifecycle = [&] {
    observe_mutual_reachability(*coordinator.value());
    return std::string(to_string(lifecycle_of(coordinator.value()->state().value(), member)));
  };
  const std::string fenced(to_string(MemberLifecycleState::Fenced));
  // Neither the epoch of the fence nor one the federation has not reached.
  for (const std::uint64_t epoch : {1u, 9u}) {
    FFED_REQUIRE(coordinator.value()
                     ->submit_artifact(reattestation(fixture.federation, member, Epoch(epoch),
                                                     Incarnation(1)))
                     .has_value());
    FFED_CHECK_EQ(lifecycle(), fenced);
  }
  FFED_REQUIRE(coordinator.value()->advance_epoch(Epoch(2), ReasonCode::EpochMatches, "next").ok());
  FFED_CHECK_EQ(lifecycle(), fenced);
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(reattestation(fixture.federation, fixture.founder, Epoch(2),
                                                   Incarnation(1)))
                   .has_value());
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(reattestation(fixture.federation, member, Epoch(2),
                                                   Incarnation(1)))
                   .has_value());
  FFED_CHECK_EQ(lifecycle(), std::string(to_string(MemberLifecycleState::Active)));
}

FFED_TEST(contract, a_superseded_run_cannot_take_the_identity_back) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("zombie", 1);
  std::vector<Artifact> evidence = joined(fixture, member);
  evidence.push_back(reattestation(fixture.federation, member, Epoch(1), Incarnation(2)));
  evidence.push_back(epoch_advance(fixture, Epoch(2)));
  evidence.push_back(reattestation(fixture.federation, member, Epoch(2), Incarnation(1)));
  const FederationState state = through_coordinator(fixture, evidence);
  const MemberState* found = state.find(member.member);
  FFED_REQUIRE(found != nullptr);
  FFED_CHECK_EQ(found->current_identity.incarnation, Incarnation(2));
  FFED_CHECK(!found->activation_current);
  FFED_CHECK(std::find(found->fenced_incarnations.begin(), found->fenced_incarnations.end(),
                       Incarnation(1)) != found->fenced_incarnations.end());
}

FFED_TEST(contract, a_later_reattestation_is_never_outweighed_by_an_earlier_one) {
  const FederationFixture fixture;
  for (std::uint64_t i = 1; i <= 12; ++i) {
    const FixtureMember member = make_member("reattest-twice", i);
    std::vector<Artifact> evidence = joined(fixture, member);
    evidence.push_back(genesis_record(fixture));
    evidence.push_back(reattestation(fixture.federation, member, Epoch(1), Incarnation(1)));
    evidence.push_back(epoch_advance(fixture, Epoch(2)));
    evidence.push_back(reattestation(fixture.federation, member, Epoch(2), Incarnation(1)));
    const FederationState state = derive(fixture, evidence);
    FFED_CHECK_EQ(state.find(member.member)->activated_epoch, Epoch(2));
  }
}

FFED_TEST(contract, fresh_consent_supersedes_an_earlier_reattestation) {
  const FederationFixture fixture;
  const FixtureMember first = regenerated("reconsent", 1, 1, 1);
  const FixtureMember second = regenerated("reconsent", 1, 2, 3);
  std::vector<Artifact> evidence = joined(fixture, first);
  evidence.push_back(reattestation(fixture.federation, first, Epoch(1), Incarnation(2)));
  for (const Artifact& artifact : joined(fixture, second)) {
    evidence.push_back(artifact);
  }
  const FederationState state = through_coordinator(fixture, evidence);
  const MemberState* found = state.find(first.member);
  FFED_REQUIRE(found != nullptr);
  FFED_CHECK_EQ(to_string(found->lifecycle), to_string(MemberLifecycleState::Active));
  FFED_CHECK_EQ(found->current_identity.generation, Generation(2));
  FFED_CHECK_EQ(found->current_identity.incarnation, Incarnation(3));
  // Two generations are a history, not a disagreement.
  FFED_CHECK(found->conflicts.empty());
  FFED_CHECK_EQ(found->evidence, EvidenceState::Known);
  FFED_CHECK_EQ(found->fenced_incarnations.size(), std::size_t{2});
}

FFED_TEST(contract, the_latest_declaration_of_terms_counts) {
  const FederationFixture fixture;
  const std::string both =
      "federation.route.advertise:mutate:shared,federation.route.observe:observe:shared";
  const std::string one = "federation.route.observe:observe:shared";
  for (std::uint64_t i = 1; i <= 12; ++i) {
    const FixtureMember member = make_member("terms-latest", i);
    std::vector<Artifact> evidence = joined(fixture, member);
    evidence.push_back(genesis_record(fixture));
    evidence.push_back(delegation(fixture, member, both, Tick(5)));
    evidence.push_back(delegation(fixture, member, one, Tick(6)));
    FFED_CHECK_EQ(derive(fixture, evidence).find(member.member)->delegated_terms.size(),
                  std::size_t{1});
    evidence.push_back(delegation(fixture, member, both, Tick(7)));
    FFED_CHECK_EQ(derive(fixture, evidence).find(member.member)->delegated_terms.size(),
                  std::size_t{2});
    // Declared in the same instant: only what both of them offer.
    evidence.push_back(delegation(fixture, member, one, Tick(7)));
    FFED_CHECK_EQ(derive(fixture, evidence).find(member.member)->delegated_terms.size(),
                  std::size_t{1});
  }
}

FFED_TEST(contract, terms_declared_for_an_old_generation_do_not_outlive_it) {
  const FederationFixture fixture;
  const FixtureMember first = regenerated("terms-generation", 1, 1, 1);
  const FixtureMember second = regenerated("terms-generation", 1, 2, 2);
  std::vector<Artifact> evidence = joined(fixture, first);
  evidence.push_back(genesis_record(fixture));
  evidence.push_back(delegation(fixture, first, "federation.epoch.advance:mutate:shared", Tick(5)));
  FFED_CHECK_EQ(derive(fixture, evidence).find(first.member)->delegated_terms.size(),
                std::size_t{1});
  for (const Artifact& artifact : joined(fixture, second)) {
    evidence.push_back(artifact);
  }
  FFED_CHECK(derive(fixture, evidence).find(first.member)->delegated_terms ==
             second.constitution.delegated);
}

// ---- partition assessment --------------------------------------------------

FFED_TEST(contract, the_order_of_the_active_members_does_not_matter) {
  MemberId a = MemberId::derive("order", 1);
  MemberId b = MemberId::derive("order", 2);
  const std::vector<MemberObservation> observations = {report(a, 5, {sees(b, 7)}),
                                                       report(b, 7, {sees(a, 5)})};
  FFED_CHECK_EQ(to_string(assess({a, b}, {Incarnation(5), Incarnation(7)}, observations).state),
                to_string(PartitionState::Connected));
  FFED_CHECK_EQ(to_string(assess({b, a}, {Incarnation(7), Incarnation(5)}, observations).state),
                to_string(PartitionState::Connected));
}

FFED_TEST(contract, a_report_of_a_superseded_run_confirms_nothing) {
  const MemberId a = MemberId::derive("old-run", 1);
  const MemberId b = MemberId::derive("old-run", 2);
  const std::vector<Incarnation> running = {Incarnation(1), Incarnation(1)};
  FFED_CHECK_EQ(to_string(assess({a, b}, running, {report(a, 1, {sees(b, 1)}),
                                                   report(b, 1, {sees(a, 1)})})
                              .state),
                to_string(PartitionState::Connected));
  // B restarted. A sees the new run, but only the old one ever reached A.
  std::vector<std::pair<MemberId, Incarnation>> active = {{a, Incarnation(1)},
                                                          {b, Incarnation(2)}};
  std::sort(active.begin(), active.end());
  const PartitionAssessment restarted =
      assess({active[0].first, active[1].first}, {active[0].second, active[1].second},
             {report(a, 1, {sees(b, 2)}), report(b, 1, {sees(a, 1)})});
  FFED_CHECK(!restarted.allows_global_mutation());
}

FFED_TEST(contract, two_answers_of_one_tick_give_one_result_in_any_order) {
  const MemberId a = MemberId::derive("tie", 1);
  const MemberId b = MemberId::derive("tie", 2);
  const std::vector<Incarnation> running = {Incarnation(1), Incarnation(1)};
  const PeerObservation up = sees(b, 1);
  const PeerObservation down = sees(b, 0, ReachabilityState::Unreachable);
  const MemberObservation back = report(b, 1, {sees(a, 1)});
  const PartitionAssessment first = assess({a, b}, running, {report(a, 1, {up, down}), back});
  const PartitionAssessment second = assess({a, b}, running, {report(a, 1, {down, up}), back});
  FFED_CHECK_EQ(to_string(first.state), to_string(second.state));
  FFED_CHECK(!first.allows_global_mutation());
}

FFED_TEST(contract, an_attempt_without_an_answer_is_not_an_observation) {
  const MemberId a = MemberId::derive("no-answer", 1);
  const MemberId b = MemberId::derive("no-answer", 2);
  const std::vector<Incarnation> running = {Incarnation(1), Incarnation(1)};
  const PartitionAssessment unknown =
      assess({a, b}, running, {report(a, 1, {sees(b, 0, ReachabilityState::Unknown)}),
                               report(b, 1, {sees(a, 0, ReachabilityState::Unknown)})});
  FFED_CHECK_EQ(to_string(unknown.state), to_string(PartitionState::Indeterminate));
  FFED_CHECK_EQ(unknown.unobserved.size(), std::size_t{2});
  const PartitionAssessment down =
      assess({a, b}, running, {report(a, 1, {sees(b, 0, ReachabilityState::Unreachable)}),
                               report(b, 1, {sees(a, 0, ReachabilityState::Unreachable)})});
  FFED_CHECK_EQ(to_string(down.state), to_string(PartitionState::Split));
}

// ---- encoding --------------------------------------------------------------

FFED_TEST(contract, the_order_of_contributions_does_not_reach_an_explanation) {
  Contribution one;
  one.member = MemberId::derive("contribution", 1);
  one.note = "first";
  one.epoch = Epoch(1);
  Contribution two = one;
  two.note = "second";
  two.epoch = Epoch(2);
  Explanation forward;
  forward.contributions = {one, two, one};
  Explanation backward;
  backward.contributions = {two, one};
  FFED_CHECK(!forward.digest().is_zero());
  FFED_CHECK_EQ(forward.digest(), backward.digest());
}

FFED_TEST(contract, decoders_refuse_values_out_of_range) {
  const auto refuses = [](auto value, std::size_t offset, unsigned char byte, auto decode) {
    Writer writer;
    FFED_REQUIRE(value.encode(writer).ok());
    std::vector<std::byte> bytes(writer.span().begin(), writer.span().end());
    {
      Reader reader(std::span<const std::byte>(bytes.data(), bytes.size()));
      FFED_CHECK(decode(reader).has_value());
    }
    bytes[offset] = static_cast<std::byte>(byte);
    Reader reader(std::span<const std::byte>(bytes.data(), bytes.size()));
    FFED_CHECK(!decode(reader).has_value());
  };
  const PeerObservation peer = sees(MemberId::derive("decode", 1), 1);
  refuses(peer, 24, 3, [](Reader& reader) { return PeerObservation::decode(reader); });
  const FederationFixture fixture;
  const Artifact artifact = genesis_record(fixture);
  refuses(artifact.envelope, 16, 19,
          [](Reader& reader) { return ArtifactEnvelope::decode(reader); });
  Explanation explanation;
  refuses(explanation, 0, 13, [](Reader& reader) { return Explanation::decode(reader); });
  refuses(explanation, 1, 7, [](Reader& reader) { return Explanation::decode(reader); });
}
