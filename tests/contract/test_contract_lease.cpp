// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What a lease is bound to, checked on use, and what survives its encoding.
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

const std::uint64_t kLargest = std::numeric_limits<std::uint64_t>::max();

ScopeGrant advertise() {
  return ScopeGrant{ScopeId::parse("federation.route.advertise").value(), AuthorityVerb::Mutate};
}

AuthorityLease sample_lease() {
  const FixtureMember member = make_member("lease", 1);
  AuthorityLease lease;
  lease.id = LeaseId::derive("lease", 1);
  lease.federation = FederationId::derive("lease", 1);
  lease.holder = member.identity();
  lease.scopes = {advertise()};
  lease.issued_epoch = Epoch(5);
  lease.not_after_epoch = Epoch(7);
  lease.issued_at = Tick(10);
  lease.not_after = Tick(20);
  lease.issuer_node = NodeId::derive("lease", 1);
  lease.issuer_incarnation = Incarnation(2);
  return lease;
}

AuthorityRequest request_of(const FederationFixture& fixture, Epoch epoch,
                            const FixtureMember& actor, const LeaseId& lease, std::uint64_t index) {
  AuthorityRequest request;
  request.id = RequestId::derive("lease-contract", index);
  request.federation = fixture.federation;
  request.epoch_seen = epoch;
  request.actor = actor.identity();
  request.requested = advertise();
  request.lease = lease;
  return request;
}

}  // namespace

FFED_TEST(contract, epochs_and_ticks_of_a_lease_are_inclusive_up_to_the_largest_value) {
  AuthorityLease lease = sample_lease();
  const auto state_at = [&lease](std::uint64_t epoch, std::uint64_t incarnation,
                                 std::uint64_t tick) {
    return evaluate_lease(lease, Epoch(epoch), Incarnation(incarnation), Tick(tick)).state;
  };
  FFED_CHECK_EQ(state_at(4, 2, 15), LeaseState::EpochMismatch);
  FFED_CHECK_EQ(state_at(5, 2, 15), LeaseState::Valid);
  FFED_CHECK_EQ(state_at(7, 2, 20), LeaseState::Valid);
  FFED_CHECK_EQ(state_at(8, 2, 15), LeaseState::EpochMismatch);
  FFED_CHECK_EQ(state_at(7, 2, 21), LeaseState::Expired);
  FFED_CHECK_EQ(state_at(6, 1, 15), LeaseState::StaleIssuer);
  FFED_CHECK_EQ(state_at(6, 3, 15), LeaseState::StaleIssuer);
  // Zero means "the epoch it was issued in only".
  lease.not_after_epoch = Epoch(0);
  FFED_CHECK_EQ(state_at(5, 2, 15), LeaseState::Valid);
  FFED_CHECK_EQ(state_at(6, 2, 15), LeaseState::EpochMismatch);
  lease.not_after_epoch = Epoch(kLargest);
  lease.not_after = Tick(kLargest);
  FFED_CHECK_EQ(state_at(kLargest, 2, kLargest), LeaseState::Valid);
  lease.issued_epoch = Epoch(kLargest);
  FFED_CHECK_EQ(state_at(kLargest - 1, 2, 1), LeaseState::EpochMismatch);
  FFED_CHECK_EQ(evaluate_lease(lease,
                               ScopeGrant{ScopeId::parse("federation.route.advertise").value(),
                                          AuthorityVerb::Administer},
                               Epoch(kLargest), Incarnation(2), Tick(1))
                    .state,
                LeaseState::ScopeNotCovered);
}

FFED_TEST(contract, a_lease_does_not_follow_its_holder_to_another_constitution) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember before = make_member("rebind", 1);
  join_member(*coordinator.value(), fixture.federation, before, fixture.founder);
  observe_mutual_reachability(*coordinator.value());
  LeaseRequest lease_request;
  lease_request.holder = before.member;
  lease_request.scopes = {advertise()};
  auto lease = coordinator.value()->issue_lease(lease_request);
  FFED_REQUIRE(lease.has_value());
  const Epoch epoch = coordinator.value()->state().value().epoch;
  auto granted = coordinator.value()->evaluate(
      request_of(fixture, epoch, before, lease.value().id, 1));
  FFED_REQUIRE(granted.has_value());
  FFED_CHECK_EQ(granted.value().outcome, Outcome::Granted);

  // The same member leaves and joins again. Generation and incarnation are the
  // ones the lease names, the constitution is another one.
  FixtureMember after = before;
  after.constitution.description = "another revision";
  after.declaration = make_declaration(after.constitution, after.node, after.incarnation);
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(leave_notice(fixture.federation, before))
                   .has_value());
  join_member(*coordinator.value(), fixture.federation, after, fixture.founder, Lineage(1));
  observe_mutual_reachability(*coordinator.value());
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());
  const MemberState* member = state.value().find(after.member);
  FFED_REQUIRE(member != nullptr);
  FFED_REQUIRE(member->current_identity.constitution == after.constitution.digest());
  FFED_CHECK_EQ(member->lifecycle, MemberLifecycleState::Active);

  auto carried = coordinator.value()->evaluate(
      request_of(fixture, state.value().epoch, after, lease.value().id, 2));
  FFED_REQUIRE(carried.has_value());
  FFED_CHECK_EQ(carried.value().outcome, Outcome::Fenced);
  FFED_CHECK(carried.value().explanation.has(ReasonCode::LeaseHolderMismatch));
}

FFED_TEST(contract, a_lease_with_a_long_revocation_detail_can_still_be_listed) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  observe_mutual_reachability(*coordinator.value());
  LeaseRequest lease_request;
  lease_request.holder = fixture.founder.member;
  lease_request.scopes = {advertise()};
  auto lease = coordinator.value()->issue_lease(lease_request);
  FFED_REQUIRE(lease.has_value());
  const std::string detail(kMaxTextLength, 'd');
  FFED_REQUIRE(coordinator.value()
                   ->revoke_lease(lease.value().id, ReasonCode::LeaseRevoked, detail)
                   .ok());
  auto leases = coordinator.value()->leases();
  FFED_REQUIRE(leases.has_value());
  FFED_REQUIRE(leases.value().size() == 1);
  Writer writer;
  FFED_CHECK(leases.value().front().encode(writer).ok());
  FFED_CHECK(!leases.value().front().digest().is_zero());
  Reader reader(writer.span());
  auto decoded = AuthorityLease::decode(reader);
  FFED_REQUIRE(decoded.has_value());
  FFED_CHECK(reader.expect_end().ok());
  FFED_CHECK(decoded.value() == leases.value().front());
}

FFED_TEST(contract, a_lease_decoder_refuses_a_reason_that_does_not_exist) {
  AuthorityLease lease = sample_lease();
  lease.revoked = true;
  lease.revoke_reason = ReasonCode::MaxReasonCode;
  Writer valid;
  FFED_REQUIRE(lease.encode(valid).ok());
  Reader valid_reader(valid.span());
  FFED_CHECK(AuthorityLease::decode(valid_reader).has_value());
  lease.revoke_reason = static_cast<ReasonCode>(
      static_cast<std::uint16_t>(ReasonCode::MaxReasonCode) + 1u);
  Writer invalid;
  FFED_REQUIRE(lease.encode(invalid).ok());
  Reader invalid_reader(invalid.span());
  FFED_CHECK(!AuthorityLease::decode(invalid_reader).has_value());
}

FFED_TEST(contract, the_digest_of_a_lease_ignores_the_order_of_its_grants) {
  AuthorityLease lease = sample_lease();
  const ScopeGrant observe{ScopeId::parse("federation.route.observe").value(),
                           AuthorityVerb::Observe};
  lease.scopes = {advertise(), observe};
  AuthorityLease reversed = lease;
  reversed.scopes = {observe, advertise(), observe};
  FFED_CHECK(lease.digest() == reversed.digest());
}

FFED_TEST(contract, the_policy_in_force_decides_about_leases) {
  // The federation starts without a rule that asks for a lease. A later policy
  // record adds the rule and shortens the lifetime.
  FederationFixture fixture;
  std::vector<PolicyRule> without;
  for (const PolicyRule& rule : fixture.policy.rules) {
    if (rule.kind != PolicyRuleKind::RequireLease) {
      without.push_back(rule);
    }
  }
  fixture.policy.rules = without;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const FixtureMember member = make_member("in-force", 1);
  join_member(*coordinator.value(), fixture.federation, member, fixture.founder);
  observe_mutual_reachability(*coordinator.value());
  const Epoch epoch = coordinator.value()->state().value().epoch;
  auto before =
      coordinator.value()->evaluate(request_of(fixture, epoch, member, LeaseId(), 1));
  FFED_REQUIRE(before.has_value());
  FFED_CHECK_EQ(before.value().outcome, Outcome::Granted);

  FederationPolicy stricter = default_policy();
  stricter.generation = Generation(2);
  for (PolicyRule& rule : stricter.rules) {
    if (rule.kind == PolicyRuleKind::MaxLeaseLifetimeTicks) {
      rule.value = 5;
    }
  }
  ArtifactBody body;
  body.policy = stricter;
  body.policy_generation = stricter.generation;
  body.policy_digest = stricter.digest();
  body.epoch = epoch;
  ArtifactEnvelope envelope;
  envelope.evidence = EvidenceId::derive("in-force", 1);
  envelope.kind = ArtifactKind::PolicyUpdate;
  envelope.federation = fixture.federation;
  envelope.issuer.node = fixture.coordinator_node;
  envelope.issuer.epoch = epoch;
  auto adopted = coordinator.value()->submit_artifact(
      Artifact::make(std::move(envelope), std::move(body)));
  FFED_REQUIRE(adopted.has_value());
  auto state = coordinator.value()->state();
  FFED_REQUIRE(state.has_value());
  FFED_REQUIRE(state.value().policy_digest == stricter.digest());

  auto without_lease =
      coordinator.value()->evaluate(request_of(fixture, epoch, member, LeaseId(), 2));
  FFED_REQUIRE(without_lease.has_value());
  FFED_CHECK_EQ(without_lease.value().outcome, Outcome::Refused);
  FFED_CHECK(without_lease.value().explanation.has(ReasonCode::LeaseMissing));

  LeaseRequest lease_request;
  lease_request.holder = member.member;
  lease_request.scopes = {advertise()};
  lease_request.lifetime_ticks = Tick(6);
  FFED_CHECK_EQ(coordinator.value()->issue_lease(lease_request).status().code(),
                ErrorCode::OutOfRange);
  lease_request.lifetime_ticks = Tick(5);
  auto lease = coordinator.value()->issue_lease(lease_request);
  FFED_REQUIRE(lease.has_value());
  auto with_lease =
      coordinator.value()->evaluate(request_of(fixture, epoch, member, lease.value().id, 3));
  FFED_REQUIRE(with_lease.has_value());
  FFED_CHECK_EQ(with_lease.value().outcome, Outcome::Granted);
}

FFED_TEST(contract, the_leases_of_one_member_are_bounded_and_keep_the_digest) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  observe_mutual_reachability(*coordinator.value());
  LeaseRequest lease_request;
  lease_request.holder = fixture.founder.member;
  lease_request.scopes = {advertise()};
  LeaseId first;
  for (std::size_t i = 0; i < kMaxLeasesPerMember; ++i) {
    auto lease = coordinator.value()->issue_lease(lease_request);
    FFED_REQUIRE(lease.has_value());
    if (i == 0) {
      first = lease.value().id;
    }
  }
  FFED_CHECK(!coordinator.value()->state().value().digest().is_zero());
  FFED_CHECK_EQ(coordinator.value()->issue_lease(lease_request).status().code(),
                ErrorCode::CapacityExceeded);
  FFED_CHECK(!coordinator.value()->state().value().digest().is_zero());
  FFED_CHECK_EQ(coordinator.value()->leases().value().size(), kMaxLeasesPerMember);

  // A lease that has ended makes room, so that a member can always renew.
  FFED_REQUIRE(
      coordinator.value()->revoke_lease(first, ReasonCode::LeaseRevoked, "renewed").ok());
  const Digest before = coordinator.value()->state().value().digest();
  FFED_CHECK(coordinator.value()->issue_lease(lease_request).has_value());
  const Digest after = coordinator.value()->state().value().digest();
  FFED_CHECK(!after.is_zero());
  FFED_CHECK(after != before);
}

FFED_TEST(contract, a_refused_revocation_leaves_the_lease_as_it_was) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  observe_mutual_reachability(*coordinator.value());
  LeaseRequest lease_request;
  lease_request.holder = fixture.founder.member;
  lease_request.scopes = {advertise()};
  auto lease = coordinator.value()->issue_lease(lease_request);
  FFED_REQUIRE(lease.has_value());
  const LeaseId id = lease.value().id;
  const auto revoked = [&coordinator] {
    return coordinator.value()->leases().value().front().revoked;
  };
  FFED_CHECK(!coordinator.value()->revoke_lease(id, ReasonCode::LeaseRevoked, "\xff\xfe").ok());
  FFED_CHECK(!revoked());
  const ReasonCode invented = static_cast<ReasonCode>(
      static_cast<std::uint16_t>(ReasonCode::MaxReasonCode) + 1u);
  FFED_CHECK(!coordinator.value()->revoke_lease(id, invented, "no such reason").ok());
  FFED_CHECK(!revoked());
  const Epoch epoch = coordinator.value()->state().value().epoch;
  auto still = coordinator.value()->evaluate(request_of(fixture, epoch, fixture.founder, id, 1));
  FFED_REQUIRE(still.has_value());
  FFED_CHECK_EQ(still.value().outcome, Outcome::Granted);

  FFED_CHECK(coordinator.value()->revoke_lease(id, ReasonCode::LeaseRevoked, "ended").ok());
  FFED_CHECK(revoked());
  auto ended = coordinator.value()->evaluate(request_of(fixture, epoch, fixture.founder, id, 2));
  FFED_REQUIRE(ended.has_value());
  FFED_CHECK_EQ(ended.value().outcome, Outcome::Fenced);
}
