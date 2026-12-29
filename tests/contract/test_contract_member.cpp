// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What the member runtime promises: the evidence it issues, what a refused or
// failed operation leaves behind, what it reports about itself and its peers.
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "fabric_federation/client.hpp"
#include "fabric_federation/member_runtime.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/protocol.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

const ScopeGrant& advertise() {
  static const ScopeGrant grant{ScopeId::parse("federation.route.advertise").value(),
                                AuthorityVerb::Mutate};
  return grant;
}

std::unique_ptr<FederationCoordinator> serving(const FederationFixture& fixture,
                                               std::uint16_t port = 0) {
  CoordinatorConfig config;
  config.federation = fixture.federation;
  config.node = fixture.coordinator_node;
  config.policy = fixture.policy;
  config.description = "contract";
  config.listen = true;
  config.listen_port = port;
  config.bootstrap = true;
  config.founder = fixture.founder.declaration;
  auto created = FederationCoordinator::create(config);
  FFED_REQUIRE(created.has_value());
  const Status started = created.value()->start();
  FFED_REQUIRE(started.ok());
  return std::move(created.value());
}

std::unique_ptr<MemberFabricRuntime> runtime_of(const FederationFixture& fixture,
                                                const FixtureMember& member, std::uint16_t port,
                                                bool listen = false) {
  MemberConfig config;
  config.federation = fixture.federation;
  config.constitution = member.constitution;
  config.node = member.node;
  config.incarnation = member.incarnation;
  config.coordinator = Endpoint{"127.0.0.1", port};
  config.listen_for_probes = listen;
  auto created = MemberFabricRuntime::create(config);
  FFED_REQUIRE(created.has_value());
  return std::move(created.value());
}

// A federation of the founder and one candidate that joined through runtimes.
struct Joined {
  FederationFixture fixture;
  FixtureMember candidate = make_member("contract-member", 1);
  std::unique_ptr<FederationCoordinator> coordinator;
  std::unique_ptr<MemberFabricRuntime> sponsor_runtime;
  std::unique_ptr<MemberFabricRuntime> candidate_runtime;

  explicit Joined(bool listen = false) {
    coordinator = serving(fixture);
    sponsor_runtime = runtime_of(fixture, fixture.founder, coordinator->listen_port(), listen);
    candidate_runtime = runtime_of(fixture, candidate, coordinator->listen_port(), listen);
    FFED_REQUIRE(sponsor_runtime->attach().ok());
    FFED_REQUIRE(candidate_runtime->attach().ok());
    accepted(sponsor_runtime->propose(candidate.declaration, Lineage(0)));
    accepted(candidate_runtime->accept(Lineage(0)));
    accepted(sponsor_runtime->endorse(candidate.declaration, Lineage(0)));
  }

  static void accepted(const Result<ArtifactResponse>& response) {
    FFED_REQUIRE(response.has_value());
    FFED_REQUIRE(!response.value().rejected);
  }

  [[nodiscard]] MemberLifecycleState lifecycle() const {
    auto state = coordinator->state();
    FFED_REQUIRE(state.has_value());
    const MemberState* found = state.value().find(candidate.member);
    return found == nullptr ? MemberLifecycleState::Absent : found->lifecycle;
  }
};

// Listens like a peer or a coordinator and answers what a case tells it to.
class Impostor {
 public:
  // `answer` gets each message; false ends the connection.
  explicit Impostor(std::function<bool(Socket&, const Message&)> answer)
      : answer_(std::move(answer)) {
    auto bound = Listener::bind_loopback(0, 8);
    FFED_REQUIRE(bound.has_value());
    listener_ = std::move(bound.value());
    port_ = listener_.port();
    thread_ = std::thread([this] {
      for (;;) {
        auto accepted = listener_.accept();
        if (!accepted.has_value() || stopping_.load()) {
          return;
        }
        for (;;) {
          auto message = read_message(accepted.value());
          if (!message.has_value() || !answer_(accepted.value(), message.value())) {
            break;
          }
        }
      }
    });
  }
  ~Impostor() {
    stopping_.store(true);
    {
      // Wakes the accept.
      auto last = Socket::connect(Endpoint{"127.0.0.1", port_});
      (void)last;
    }
    thread_.join();
  }
  Impostor(const Impostor&) = delete;
  Impostor& operator=(const Impostor&) = delete;

  [[nodiscard]] std::uint16_t port() const { return port_; }

 private:
  std::function<bool(Socket&, const Message&)> answer_;
  Listener listener_;
  std::uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread thread_;
};

template <class T>
bool reply(Socket& socket, MessageType type, const T& payload) {
  Writer writer;
  return payload.encode(writer).ok() && write_message(socket, type, writer.span()).ok();
}

}  // namespace

FFED_TEST(contract, a_repeated_proposal_and_endorsement_keep_the_membership) {
  Joined federation;
  const MemberLifecycleState before = federation.lifecycle();
  FFED_REQUIRE(lifecycle_holds_federation_authority(before));
  // A question moves the logical clock, so the repeated evidence is issued at
  // another tick than the first one.
  FFED_REQUIRE(federation.sponsor_runtime->request_authority(advertise(), LeaseId()).has_value());
  for (int round = 0; round < 2; ++round) {
    auto proposal =
        federation.sponsor_runtime->propose(federation.candidate.declaration, Lineage(0));
    FFED_REQUIRE(proposal.has_value());
    FFED_CHECK_MSG(!proposal.value().rejected, proposal.value().detail);
    auto endorsement =
        federation.sponsor_runtime->endorse(federation.candidate.declaration, Lineage(0));
    FFED_REQUIRE(endorsement.has_value());
    FFED_CHECK_MSG(!endorsement.value().rejected, endorsement.value().detail);
  }
  FFED_CHECK(federation.lifecycle() == before);
}

FFED_TEST(contract, the_same_evidence_built_twice_has_one_identifier) {
  Joined federation;
  auto first = federation.sponsor_runtime->build_proposal(federation.candidate.declaration,
                                                          Lineage(0));
  auto second = federation.sponsor_runtime->build_proposal(federation.candidate.declaration,
                                                           Lineage(0));
  FFED_REQUIRE(first.has_value() && second.has_value());
  FFED_CHECK(first.value().envelope.evidence == second.value().envelope.evidence);
  FFED_CHECK(first.value().digest() == second.value().digest());
  auto repeated = federation.sponsor_runtime->submit(second.value());
  FFED_REQUIRE(repeated.has_value());
  FFED_CHECK(repeated.value().already_present);
}

FFED_TEST(contract, a_restart_that_was_not_accepted_keeps_the_incarnation) {
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  auto runtime = runtime_of(fixture, fixture.founder, coordinator->listen_port());
  // Not attached: nobody has heard of the new incarnation.
  FFED_CHECK(!runtime->restart_with_new_incarnation(Incarnation(5)).has_value());
  FFED_CHECK_EQ(runtime->incarnation().value(), 1u);
  FFED_REQUIRE(runtime->attach().ok());
  auto accepted = runtime->restart_with_new_incarnation(Incarnation(5));
  FFED_REQUIRE(accepted.has_value());
  FFED_CHECK(!accepted.value().rejected);
  FFED_CHECK_EQ(runtime->incarnation().value(), 5u);
  // An older or equal incarnation never comes back.
  FFED_CHECK(!runtime->restart_with_new_incarnation(Incarnation(5)).has_value());
  FFED_CHECK(!runtime->restart_with_new_incarnation(Incarnation(4)).has_value());
  FFED_CHECK_EQ(runtime->incarnation().value(), 5u);
}

FFED_TEST(contract, a_restart_is_presented_at_the_epoch_of_the_federation) {
  Joined federation;
  FFED_REQUIRE(federation.coordinator
                   ->advance_epoch(Epoch(2), ReasonCode::PartitionSplitSuspendsGlobalMutation,
                                   "contract")
                   .ok());
  auto restarted = federation.candidate_runtime->restart_with_new_incarnation(Incarnation(2));
  FFED_REQUIRE(restarted.has_value());
  FFED_REQUIRE(!restarted.value().rejected);
  auto artifacts = federation.coordinator->artifacts();
  FFED_REQUIRE(artifacts.has_value());
  int found = 0;
  for (const Artifact& artifact : artifacts.value()) {
    if (artifact.envelope.kind == ArtifactKind::MemberReattestation) {
      ++found;
      FFED_CHECK_EQ(artifact.body.epoch.value(), 2u);
      FFED_CHECK_EQ(artifact.envelope.issuer.epoch.value(), 2u);
    }
  }
  FFED_CHECK_EQ(found, 1);
}

FFED_TEST(contract, a_member_that_joined_again_attests_in_its_new_lineage) {
  Joined federation;
  MemberFabricRuntime& candidate = *federation.candidate_runtime;
  Joined::accepted(candidate.leave(Lineage(0)));
  FFED_REQUIRE(federation.lifecycle() == MemberLifecycleState::Leaving);
  Joined::accepted(
      federation.sponsor_runtime->propose(federation.candidate.declaration, Lineage(1)));
  Joined::accepted(candidate.accept(Lineage(1)));
  FFED_REQUIRE(lifecycle_holds_federation_authority(federation.lifecycle()));

  FFED_REQUIRE(federation.coordinator
                   ->advance_epoch(Epoch(2), ReasonCode::PartitionSplitSuspendsGlobalMutation,
                                   "contract")
                   .ok());
  Joined::accepted(federation.sponsor_runtime->reattest());
  // The member runs as a new process that has never heard of a lineage.
  FFED_REQUIRE(candidate.detach().ok());
  FixtureMember again = federation.candidate;
  again.incarnation = Incarnation(2);
  auto restarted =
      runtime_of(federation.fixture, again, federation.coordinator->listen_port());
  FFED_REQUIRE(restarted->attach().ok());
  Joined::accepted(restarted->reattest());
  FFED_REQUIRE(federation.coordinator->complete_reconciliation(Epoch(2)).ok());
  observe_mutual_reachability(*federation.coordinator);
  FFED_CHECK(federation.lifecycle() == MemberLifecycleState::Active);
}

FFED_TEST(contract, evidence_carries_the_epoch_the_coordinator_reported_last) {
  Joined federation;
  FFED_REQUIRE(federation.coordinator
                   ->advance_epoch(Epoch(2), ReasonCode::PartitionSplitSuspendsGlobalMutation,
                                   "contract")
                   .ok());
  FFED_REQUIRE(federation.candidate_runtime->coordinator_digest().has_value());
  auto built = federation.candidate_runtime->build_reattestation();
  FFED_REQUIRE(built.has_value());
  FFED_CHECK_EQ(built.value().body.epoch.value(), 2u);
}

FFED_TEST(contract, an_attach_that_failed_leaves_the_member_detached) {
  const FederationFixture fixture;
  // Welcomes a member and goes away before the first question.
  Impostor coordinator([&](Socket& socket, const Message& message) {
    if (message.type != MessageType::Hello) {
      return false;
    }
    WelcomeResponse welcome;
    welcome.federation = fixture.federation;
    welcome.coordinator = fixture.coordinator_node;
    welcome.coordinator_incarnation = Incarnation(1);
    welcome.epoch = Epoch(1);
    welcome.logical_time = Tick(1);
    welcome.policy_id = fixture.policy.id;
    welcome.policy_generation = fixture.policy.generation;
    return reply(socket, MessageType::Welcome, welcome);
  });
  auto runtime = runtime_of(fixture, fixture.founder, coordinator.port());
  FFED_CHECK(!runtime->attach().ok());
  FFED_CHECK(!runtime->attached());
  FFED_CHECK(!runtime->attach().ok());
}

FFED_TEST(contract, attach_connects_again_after_the_coordinator_came_back) {
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  const std::uint16_t port = coordinator->listen_port();
  auto runtime = runtime_of(fixture, fixture.founder, port);
  FFED_REQUIRE(runtime->attach().ok());
  FFED_REQUIRE(runtime->coordinator_digest().has_value());
  FFED_REQUIRE(coordinator->stop().ok());
  // Local authority never depends on the federation.
  const ScopeGrant local{ScopeId::parse("domain.local.control").value(),
                         AuthorityVerb::Administer};
  FFED_CHECK(runtime->evaluate_local(local).outcome == Outcome::Granted);
  coordinator = serving(fixture, port);
  FFED_REQUIRE(runtime->attach().ok());
  FFED_CHECK(runtime->coordinator_digest().has_value());
  FFED_CHECK(runtime->evaluate_local(local).outcome == Outcome::Granted);
}

FFED_TEST(contract, status_reports_the_lifecycle_and_the_authority_of_the_member) {
  Joined federation;
  const auto held = [](const std::vector<ScopeGrant>& grants) {
    for (const ScopeGrant& grant : grants) {
      if (grant == advertise()) {
        return true;
      }
    }
    return false;
  };
  auto unobserved = federation.candidate_runtime->status();
  FFED_REQUIRE(unobserved.has_value());
  FFED_CHECK(unobserved.value().lifecycle == federation.lifecycle());
  FFED_CHECK(unobserved.value().lifecycle == MemberLifecycleState::Degraded);
  FFED_CHECK(!held(unobserved.value().federation_authority));
  FFED_CHECK(held(unobserved.value().withheld));

  observe_mutual_reachability(*federation.coordinator);
  auto active = federation.candidate_runtime->status();
  FFED_REQUIRE(active.has_value());
  FFED_CHECK(active.value().lifecycle == MemberLifecycleState::Active);
  FFED_CHECK(held(active.value().federation_authority));
  FFED_CHECK(!held(active.value().withheld));
  FFED_CHECK(active.value().contributing_parties >= 2);
  FFED_CHECK(active.value().local_authority == federation.candidate.constitution.retained);
  FFED_CHECK_EQ(active.value().epoch.value(), 1u);

  // A member nobody proposed is absent.
  auto stranger = runtime_of(federation.fixture, make_member("contract-stranger", 1),
                             federation.coordinator->listen_port());
  FFED_REQUIRE(stranger->attach().ok());
  auto absent = stranger->status();
  FFED_REQUIRE(absent.has_value());
  FFED_CHECK(absent.value().lifecycle == MemberLifecycleState::Absent);
}

FFED_TEST(contract, a_peer_of_another_federation_or_member_is_not_reached) {
  const FederationFixture fixture;
  const FixtureMember peer = make_member("contract-peer", 1);
  std::mutex guard;
  ProbeResponse answer;
  Impostor listener([&](Socket& socket, const Message& message) {
    if (message.type != MessageType::ProbeRequest) {
      return false;
    }
    std::lock_guard<std::mutex> lock(guard);
    const bool sent = reply(socket, MessageType::ProbeResult, answer);
    (void)sent;
    return false;
  });
  auto runtime = runtime_of(fixture, fixture.founder, 1);
  const auto probe = [&](const FederationId& federation, const MemberId& member) {
    {
      std::lock_guard<std::mutex> lock(guard);
      answer.federation = federation;
      answer.member = member;
      answer.incarnation = Incarnation(7);
      answer.node = peer.node;
      answer.epoch = Epoch(1);
      answer.logical_time = Tick(1);
      answer.constitution = peer.constitution.digest();
    }
    const MemberObservation observation = runtime->probe_peers(
        {MemberFabricRuntime::PeerTarget{peer.member, Endpoint{"127.0.0.1", listener.port()}}});
    FFED_REQUIRE(observation.peers.size() == 1u);
    return observation.peers.front();
  };
  FFED_CHECK(probe(FederationId::derive("contract-other", 1), peer.member).state ==
             ReachabilityState::Unknown);
  FFED_CHECK(probe(fixture.federation, fixture.founder.member).state ==
             ReachabilityState::Unknown);
  const PeerObservation reached = probe(fixture.federation, peer.member);
  FFED_CHECK(reached.state == ReachabilityState::Reachable);
  FFED_CHECK_EQ(reached.peer_incarnation.value(), 7u);
}

FFED_TEST(contract, the_probe_listener_keeps_its_port_and_answers_as_the_accepted_incarnation) {
  Joined federation(true);
  const std::uint16_t port = federation.candidate_runtime->probe_port();
  FFED_REQUIRE(port != 0);
  const auto probe = [&] {
    const MemberObservation observation =
        federation.sponsor_runtime->probe_peers({MemberFabricRuntime::PeerTarget{
            federation.candidate.member, Endpoint{"127.0.0.1", port}}});
    FFED_REQUIRE(observation.peers.size() == 1u);
    return observation.peers.front();
  };
  FFED_CHECK_EQ(probe().peer_incarnation.value(), 1u);
  FFED_REQUIRE(federation.candidate_runtime->stop_probe_listener().ok());
  FFED_CHECK(probe().state == ReachabilityState::Unreachable);
  FFED_REQUIRE(federation.candidate_runtime->start_probe_listener().ok());
  FFED_CHECK_EQ(federation.candidate_runtime->probe_port(), port);
  FFED_REQUIRE(federation.candidate_runtime->restart_with_new_incarnation(Incarnation(2))
                   .has_value());
  const PeerObservation reached = probe();
  FFED_CHECK(reached.state == ReachabilityState::Reachable);
  FFED_CHECK_EQ(reached.peer_incarnation.value(), 2u);
}

FFED_TEST(contract, records_of_the_coordinator_are_refused_from_a_connection) {
  Joined federation;
  const FixtureMember& founder = federation.fixture.founder;
  auto client = CoordinatorClient::connect(
      Endpoint{"127.0.0.1", federation.coordinator->listen_port()}, federation.fixture.federation,
      federation.candidate.node, Incarnation(1));
  FFED_REQUIRE(client.has_value());
  const Digest before = federation.coordinator->state_digest();
  const std::size_t held = federation.coordinator->artifacts().value().size();
  const auto refused = [&](ArtifactKind kind, const MemberIdentity& issuer) {
    ArtifactBody body;
    body.declaration = federation.candidate.declaration;
    body.declared_identity = federation.candidate.identity();
    body.epoch = Epoch(4);
    body.logical_time = Tick(900);
    body.policy = federation.fixture.policy;
    body.policy_generation = federation.fixture.policy.generation;
    if (kind != ArtifactKind::ReconciliationComplete) {
      body.parties = {founder.member, federation.candidate.member};
    }
    body.outcome = Outcome::Granted;
    ArtifactEnvelope envelope;
    envelope.kind = kind;
    envelope.federation = federation.fixture.federation;
    envelope.subject = federation.candidate.member;
    envelope.issuer.node = federation.candidate.node;
    envelope.issuer.member = issuer.member;
    envelope.issuer.epoch = Epoch(4);
    Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
    artifact.envelope.evidence =
        EvidenceId::derive("contract-record", static_cast<std::uint64_t>(kind));
    auto response = client.value().submit(artifact);
    FFED_REQUIRE(response.has_value());
    FFED_CHECK_MSG(response.value().rejected, std::string(to_string(kind)));
    FFED_CHECK(client.value().query_digest().has_value());
  };
  for (int i = 0; i <= static_cast<int>(ArtifactKind::TimeAdvance); ++i) {
    const auto kind = static_cast<ArtifactKind>(i);
    if (artifact_kind_requires_coordinator(kind)) {
      refused(kind, MemberIdentity());
    }
  }
  refused(ArtifactKind::MembershipFence, MemberIdentity());
  FFED_CHECK(federation.coordinator->state_digest() == before);
  FFED_CHECK_EQ(federation.coordinator->artifacts().value().size(), held);
}

FFED_TEST(contract, an_artefact_list_and_its_state_digest_belong_together) {
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  std::set<std::pair<std::size_t, std::string>> together;
  const auto note = [&] {
    together.emplace(coordinator->artifacts().value().size(),
                     coordinator->state_digest().to_hex());
  };
  note();
  std::atomic<bool> submitting{true};
  std::thread writer([&] {
    for (std::uint64_t i = 1; i <= 40; ++i) {
      const FixtureMember candidate = make_member("contract-list", i);
      for (const Artifact& artifact : {proposal(fixture.federation, candidate, fixture.founder),
                                       acceptance(fixture.federation, candidate)}) {
        const auto submitted = coordinator->submit_artifact(artifact);
        (void)submitted;
        note();
      }
    }
    submitting.store(false);
  });
  // Each reader asks over a connection of its own until the last submission.
  struct Reader {
    std::vector<std::pair<std::size_t, std::string>> seen;
    bool answered = false;
    std::thread thread;
  };
  std::vector<Reader> readers(4);
  for (Reader& reader : readers) {
    reader.thread = std::thread([&, mine = &reader] {
      auto client = CoordinatorClient::connect(Endpoint{"127.0.0.1", coordinator->listen_port()},
                                               fixture.federation, fixture.founder.node,
                                               Incarnation(1));
      mine->answered = client.has_value();
      while (mine->answered && submitting.load()) {
        auto list = client.value().query_artifacts();
        mine->answered = list.has_value();
        if (mine->answered) {
          mine->seen.emplace_back(list.value().artifacts.size(),
                                  list.value().state_digest.to_hex());
        }
      }
    });
  }
  writer.join();
  std::vector<std::pair<std::size_t, std::string>> seen;
  for (Reader& reader : readers) {
    reader.thread.join();
    FFED_CHECK(reader.answered);
    seen.insert(seen.end(), reader.seen.begin(), reader.seen.end());
  }
  std::size_t apart = 0;
  for (const auto& pair : seen) {
    apart += together.count(pair) == 0 ? 1u : 0u;
  }
  FFED_CHECK_EQ(apart, 0u);
}
