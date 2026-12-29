// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// The derived state as a function of the evidence set: no order, no copy and no
// decision record may show in it, its digest covers what canonical-form.md
// names, and an independent model of the admission and partition rules agrees
// with it.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "fabric_federation/random.hpp"
#include "fabric_federation/state.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

const char* const kAdvertise = "federation.route.advertise";

Artifact coordinator_record(const FederationFixture& fixture, ArtifactKind kind,
                            const MemberId& subject, ArtifactBody body, std::uint64_t key) {
  ArtifactEnvelope envelope;
  envelope.evidence = EvidenceId::derive("contract-record-" + std::string(to_string(kind)), key);
  envelope.kind = kind;
  envelope.federation = fixture.federation;
  envelope.subject = subject;
  envelope.issuer.node = fixture.coordinator_node;
  envelope.issuer.epoch = body.epoch;
  return Artifact::make(std::move(envelope), std::move(body));
}

Artifact genesis_record(const FederationFixture& fixture, std::uint64_t key = 1) {
  ArtifactBody body;
  body.genesis.federation = fixture.federation;
  body.genesis.coordinator = fixture.coordinator_node;
  body.genesis.founder = fixture.founder.declaration;
  body.genesis.policy = fixture.policy;
  body.genesis.description = "contract";
  body.epoch = Epoch(1);
  return coordinator_record(fixture, ArtifactKind::FederationGenesis, fixture.founder.member,
                            std::move(body), key);
}

Artifact epoch_advance(const FederationFixture& fixture, std::uint64_t epoch,
                       ReasonCode reason = ReasonCode::EpochMatches) {
  ArtifactBody body;
  body.epoch = Epoch(epoch);
  body.reason_code = reason;
  return coordinator_record(fixture, ArtifactKind::EpochAdvance, MemberId(), std::move(body),
                            epoch);
}

Artifact reconciliation(const FederationFixture& fixture, std::uint64_t epoch) {
  ArtifactBody body;
  body.epoch = Epoch(epoch);
  return coordinator_record(fixture, ArtifactKind::ReconciliationComplete, MemberId(),
                            std::move(body), epoch);
}

struct Evidence {
  std::vector<Artifact> artifacts;
  std::vector<MemberObservation> observations;
  std::vector<AuthorityLease> leases;
  std::vector<ReplayEntry> replay;
  Tick now = Tick(10);
};

DerivationResult derive_all(const FederationFixture& fixture, const Evidence& evidence) {
  DerivationInputs inputs;
  inputs.federation = fixture.federation;
  inputs.coordinator = fixture.coordinator_node;
  inputs.coordinator_incarnation = Incarnation(1);
  inputs.logical_time = evidence.now;
  inputs.policy = &fixture.policy;
  inputs.catalog = &ScopeCatalog::builtin();
  inputs.artifacts = evidence.artifacts;
  inputs.observations = evidence.observations;
  inputs.leases = evidence.leases;
  inputs.replay_ledger = evidence.replay;
  auto derived = derive_state(inputs);
  FFED_REQUIRE(derived.has_value());
  return derived.value();
}

FederationState derive(const FederationFixture& fixture, const Evidence& evidence) {
  return derive_all(fixture, evidence).state;
}

void join(const FederationFixture& fixture, Evidence& evidence, const FixtureMember& member,
          std::uint64_t epoch = 1) {
  evidence.artifacts.push_back(
      proposal(fixture.federation, member, fixture.founder, Lineage(0), Epoch(epoch)));
  evidence.artifacts.push_back(
      acceptance(fixture.federation, member, Lineage(0), Epoch(epoch)));
}

AuthorityLease lease_for(const FederationFixture& fixture, const FixtureMember& member,
                         std::uint64_t key) {
  AuthorityLease lease;
  lease.id = LeaseId::derive("contract-lease", key);
  lease.federation = fixture.federation;
  lease.holder = member.identity();
  lease.scopes = {ScopeGrant{ScopeId::parse(kAdvertise).value(), AuthorityVerb::Mutate}};
  lease.issued_epoch = Epoch(1);
  lease.issued_at = Tick(1);
  lease.not_after = Tick(1000);
  lease.issuer_node = fixture.coordinator_node;
  lease.issuer_incarnation = Incarnation(1);
  return lease;
}

ReplayEntry replay_entry(std::uint64_t request, const std::string& decision) {
  ReplayEntry entry;
  entry.request = RequestId::derive("contract-replay", request);
  entry.decision = Digest::of(decision);
  entry.decided_at = Tick(1);
  return entry;
}

FixtureMember revision(const std::string& seed, std::uint64_t index, std::uint64_t generation,
                       std::uint64_t incarnation) {
  MemberSpec spec;
  spec.generation = Generation(generation);
  spec.incarnation = Incarnation(incarnation);
  return make_member(seed, index, spec);
}

// ---- random evidence, kept in plain numbers next to the artefacts ----------

struct Fact {
  ArtifactKind kind = ArtifactKind::MembershipProposal;
  std::size_t issuer = 0;  // kCoordinator for the coordinator
  std::size_t subject = 0;
  std::uint64_t generation = 1;
  std::uint64_t incarnation = 1;
  std::uint64_t epoch = 1;
};

constexpr std::size_t kCoordinator = 99;

struct Entry {
  std::size_t peer = 0;
  std::uint64_t incarnation = 0;
  ReachabilityState state = ReachabilityState::Unknown;
  std::uint64_t tick = 0;
};

struct Report {
  std::size_t observer = 0;
  std::uint64_t incarnation = 0;
  std::uint64_t epoch = 1;
  std::uint64_t tick = 0;
  std::vector<Entry> entries;
};

struct World {
  std::size_t members = 0;
  std::uint64_t epoch = 1;
  std::uint64_t now = 1000;
  std::uint64_t freshness = 0;
  std::size_t endorsements = 0;
  std::vector<Fact> facts;
  std::vector<Report> reports;
};

struct Expected {
  std::vector<MemberLifecycleState> lifecycle;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> identity;
  std::vector<bool> established;
  PartitionState partition = PartitionState::Empty;
  std::set<std::set<std::size_t>> components;
};

World random_world(DeterministicRng& rng) {
  World world;
  world.members = static_cast<std::size_t>(rng.range(2, 6));
  world.epoch = rng.range(1, 3);
  world.endorsements = static_cast<std::size_t>(rng.below(2));
  const auto any = [&] { return static_cast<std::size_t>(rng.below(world.members)); };
  const auto add = [&](ArtifactKind kind, std::size_t issuer, std::size_t subject,
                       std::uint64_t generation, std::uint64_t incarnation) {
    Fact fact;
    fact.kind = kind;
    fact.issuer = issuer;
    fact.subject = subject;
    fact.generation = generation;
    fact.incarnation = incarnation;
    fact.epoch = rng.below(3) == 0 ? rng.range(1, 4) : world.epoch;
    world.facts.push_back(fact);
  };
  for (std::size_t member = 1; member < world.members; ++member) {
    if (rng.below(6) != 0) {
      add(ArtifactKind::MembershipProposal, rng.below(3) == 0 ? any() : 0, member, 1, 1);
      add(ArtifactKind::MembershipAcceptance, member, member, 1, rng.range(1, 2));
      add(ArtifactKind::MembershipEndorsement, any(), member, 1, 1);
    }
  }
  for (std::uint64_t extra = rng.below(12); extra > 0; --extra) {
    const std::size_t subject = any();
    const std::uint64_t generation = rng.below(4) == 0 ? 2 : 1;
    switch (rng.below(8)) {
      case 0:
        add(ArtifactKind::MembershipProposal, any(), subject, generation, 1);
        break;
      case 1:
        add(ArtifactKind::MembershipAcceptance, subject, subject, generation, rng.range(1, 3));
        break;
      case 2:
      case 3:
        add(ArtifactKind::MembershipEndorsement, any(), subject, generation, 1);
        break;
      case 4:
      case 5:
        add(ArtifactKind::MemberReattestation, subject, subject, generation, rng.range(1, 3));
        break;
      case 6:
        add(ArtifactKind::MembershipFence, rng.below(2) == 0 ? kCoordinator : any(), subject, 1, 1);
        break;
      default:
        add(ArtifactKind::MembershipLeave, rng.below(2) == 0 ? subject : any(), subject, 1, 1);
        break;
    }
  }
  return world;
}

// Who is a member, at which revision, and what its standing is, from the rules
// of authority-model.md and architecture.md alone.
Expected model(const World& world) {
  Expected expected;
  const std::size_t count = world.members;
  expected.lifecycle.assign(count, MemberLifecycleState::Absent);
  expected.identity.assign(count, {1, 1});
  expected.established.assign(count, false);
  const auto of = [&](ArtifactKind kind, std::size_t subject) {
    std::vector<Fact> found;
    for (const Fact& fact : world.facts) {
      if (fact.kind == kind && fact.subject == subject) {
        found.push_back(fact);
      }
    }
    return found;
  };

  for (std::size_t round = 0; round < count + 2; ++round) {
    const std::vector<bool> standing = expected.established;
    for (std::size_t member = 0; member < count; ++member) {
      const std::vector<Fact> proposals = of(ArtifactKind::MembershipProposal, member);
      const std::vector<Fact> consents = of(ArtifactKind::MembershipAcceptance, member);
      const std::vector<Fact> endorsed = of(ArtifactKind::MembershipEndorsement, member);
      // The newest revision that somebody else proposed and the member accepted.
      std::uint64_t revision_agreed = 0;
      for (const Fact& offer : proposals) {
        for (const Fact& consent : consents) {
          if (offer.issuer != member && offer.generation == consent.generation) {
            revision_agreed = std::max(revision_agreed, offer.generation);
          }
        }
      }
      std::uint64_t complete = 0;  // epoch in which the evidence was complete
      for (const Fact& offer : proposals) {
        if (offer.issuer == member || offer.generation != revision_agreed ||
            !standing[offer.issuer]) {
          continue;
        }
        std::map<std::size_t, std::uint64_t> supporters;
        for (const Fact& endorsement : endorsed) {
          if (endorsement.issuer == member || endorsement.issuer == offer.issuer ||
              endorsement.generation != revision_agreed || !standing[endorsement.issuer]) {
            continue;
          }
          const auto at = supporters.find(endorsement.issuer);
          if (at == supporters.end() || endorsement.epoch < at->second) {
            supporters[endorsement.issuer] = endorsement.epoch;
          }
        }
        if (supporters.size() < world.endorsements) {
          continue;
        }
        std::uint64_t consent_epoch = UINT64_MAX;
        for (const Fact& consent : consents) {
          if (consent.generation == revision_agreed) {
            consent_epoch = std::min(consent_epoch, consent.epoch);
          }
        }
        std::uint64_t epoch = std::max(offer.epoch, consent_epoch);
        if (world.endorsements == 1) {
          std::uint64_t earliest = UINT64_MAX;
          for (const auto& supporter : supporters) {
            earliest = std::min(earliest, supporter.second);
          }
          epoch = std::max(epoch, earliest);
        }
        complete = complete == 0 ? epoch : std::min(complete, epoch);
      }
      const bool agreed = complete != 0;
      const bool admitted = agreed || member == 0;
      const std::uint64_t admitted_revision = agreed ? revision_agreed : 1;
      if (member == 0 && !agreed) {
        complete = 1;
      }

      // The newest run the member declared itself.
      std::pair<std::uint64_t, std::uint64_t> current{1, member == 0 && !agreed ? 1u : 0u};
      if (agreed) {
        for (const Fact& consent : consents) {
          if (consent.generation == revision_agreed) {
            current = std::max(current, std::make_pair(consent.generation, consent.incarnation));
          }
        }
      }
      const std::vector<Fact> restated = of(ArtifactKind::MemberReattestation, member);
      for (const Fact& fact : restated) {
        current = std::max(current, std::make_pair(fact.generation, fact.incarnation));
      }
      std::uint64_t live = admitted && complete <= world.epoch ? complete : 0;
      for (const Fact& fact : restated) {
        if (std::make_pair(fact.generation, fact.incarnation) == current &&
            fact.epoch <= world.epoch) {
          live = std::max(live, fact.epoch);
        }
      }
      bool fenced = false;
      for (const Fact& fence : of(ArtifactKind::MembershipFence, member)) {
        if ((fence.issuer == member || fence.issuer == kCoordinator) &&
            !(admitted && fence.epoch < live)) {
          fenced = true;
        }
      }
      bool left = false;
      for (const Fact& leave : of(ArtifactKind::MembershipLeave, member)) {
        left = left || leave.issuer == member;
      }

      MemberLifecycleState lifecycle = MemberLifecycleState::Active;
      if (left) {
        lifecycle = MemberLifecycleState::Leaving;
      } else if (proposals.empty() && member != 0) {
        lifecycle = MemberLifecycleState::Absent;
      } else if (fenced) {
        lifecycle = MemberLifecycleState::Fenced;
      } else if (!admitted) {
        lifecycle = MemberLifecycleState::Proposed;
      } else if (current.first != admitted_revision) {
        lifecycle = MemberLifecycleState::Fenced;
      } else if (live != world.epoch) {
        lifecycle = MemberLifecycleState::Degraded;
      }
      expected.lifecycle[member] = lifecycle;
      expected.identity[member] = current;
      expected.established[member] = lifecycle == MemberLifecycleState::Active ||
                                     lifecycle == MemberLifecycleState::Degraded;
    }
  }

  std::set<std::size_t> graph;
  for (std::size_t member = 0; member < count; ++member) {
    if (expected.established[member]) {
      graph.insert(member);
    }
  }
  const auto last_word = [&](std::size_t observer, std::size_t peer, Entry& out) {
    bool found = false;
    for (const Report& report : world.reports) {
      if (report.observer != observer || report.epoch != world.epoch || report.tick > world.now ||
          report.incarnation != expected.identity[observer].second) {
        continue;
      }
      for (const Entry& entry : report.entries) {
        if (entry.peer != peer || entry.tick > world.now || world.now - entry.tick > world.freshness) {
          continue;
        }
        const auto rank = [](const Entry& value) {
          return std::make_tuple(value.tick, static_cast<int>(value.state), value.incarnation);
        };
        if (!found || rank(out) < rank(entry)) {
          out = entry;
          found = true;
        }
      }
    }
    return found;
  };
  const auto confirms = [&](std::size_t observer, std::size_t peer) {
    Entry entry;
    return last_word(observer, peer, entry) && entry.state == ReachabilityState::Reachable &&
           entry.incarnation == expected.identity[peer].second;
  };
  std::set<std::size_t> covered;
  for (const std::size_t observer : graph) {
    for (const std::size_t peer : graph) {
      Entry entry;
      if (observer != peer && last_word(observer, peer, entry) &&
          (entry.state == ReachabilityState::Unreachable || confirms(observer, peer))) {
        covered.insert(observer);
        covered.insert(peer);
      }
    }
  }
  std::set<std::size_t> open = graph;
  while (!open.empty()) {
    std::set<std::size_t> component{*open.begin()};
    for (bool grew = true; grew;) {
      grew = false;
      for (const std::size_t next : open) {
        for (const std::size_t inside : component) {
          if (component.count(next) == 0 && confirms(inside, next) && confirms(next, inside)) {
            component.insert(next);
            grew = true;
            break;
          }
        }
      }
    }
    for (const std::size_t member : component) {
      open.erase(member);
    }
    expected.components.insert(component);
  }
  if (graph.empty()) {
    expected.partition = PartitionState::Empty;
  } else if (graph.size() == 1) {
    expected.partition = PartitionState::Connected;
  } else if (covered != graph) {
    expected.partition = PartitionState::Indeterminate;
  } else {
    expected.partition = expected.components.size() == 1 ? PartitionState::Connected
                                                         : PartitionState::Split;
  }
  if (expected.partition == PartitionState::Split ||
      expected.partition == PartitionState::Indeterminate) {
    for (MemberLifecycleState& lifecycle : expected.lifecycle) {
      if (lifecycle == MemberLifecycleState::Active) {
        lifecycle = MemberLifecycleState::Degraded;
      }
    }
  }
  return expected;
}

FixtureMember person(const FederationFixture& fixture, std::size_t index, std::uint64_t generation,
                     std::uint64_t incarnation) {
  if (index != 0) {
    return revision("model", index, generation, incarnation);
  }
  MemberSpec spec;
  spec.generation = Generation(generation);
  spec.incarnation = Incarnation(incarnation);
  FixtureMember founder = make_member("fixture-founder", 0, spec);
  FFED_REQUIRE(founder.member == fixture.founder.member);
  return founder;
}

Evidence build(const FederationFixture& fixture, const World& world) {
  Evidence evidence;
  evidence.now = Tick(world.now);
  evidence.artifacts.push_back(genesis_record(fixture));
  if (world.epoch > 1) {
    evidence.artifacts.push_back(epoch_advance(fixture, world.epoch));
  }
  std::set<EvidenceId> known;
  for (const Fact& fact : world.facts) {
    const FixtureMember subject =
        person(fixture, fact.subject, fact.generation, fact.incarnation);
    const bool by_coordinator = fact.issuer == kCoordinator;
    const FixtureMember issuer =
        by_coordinator ? subject
                       : (fact.issuer == fact.subject ? subject : person(fixture, fact.issuer, 1, 1));
    Artifact artifact = build_artifact(
        fixture.federation, fact.kind, subject.declaration,
        by_coordinator ? MemberIdentity() : issuer.identity(),
        by_coordinator ? fixture.coordinator_node : issuer.node, Lineage(0), Epoch(fact.epoch),
        Tick(1), ReasonCode::MembershipFencedByOrder);
    if (known.insert(artifact.envelope.evidence).second) {
      evidence.artifacts.push_back(std::move(artifact));
    }
  }
  for (const Report& report : world.reports) {
    MemberObservation observation;
    observation.observer = person(fixture, report.observer, 1, 1).member;
    observation.observer_incarnation = Incarnation(report.incarnation);
    observation.epoch = Epoch(report.epoch);
    observation.recorded_at = Tick(report.tick);
    for (const Entry& entry : report.entries) {
      PeerObservation peer;
      peer.peer = person(fixture, entry.peer, 1, 1).member;
      peer.peer_incarnation = Incarnation(entry.incarnation);
      peer.state = entry.state;
      peer.observed_at = Tick(entry.tick);
      observation.peers.push_back(std::move(peer));
    }
    evidence.observations.push_back(std::move(observation));
  }
  return evidence;
}

// Reports about the runs the model expects, with some that are late, early,
// contradictory or from another run.
void add_reports(DeterministicRng& rng, World& world, const Expected& expected) {
  const bool healthy = rng.below(3) == 0;
  for (std::size_t observer = 0; observer < world.members; ++observer) {
    for (std::uint64_t copy = healthy ? 1 : rng.below(3); copy > 0; --copy) {
      Report report;
      report.observer = observer;
      report.incarnation = expected.identity[observer].second;
      report.epoch = world.epoch;
      report.tick = world.now;
      if (!healthy && rng.below(8) == 0) {
        report.incarnation = rng.range(1, 3);
      }
      if (!healthy && rng.below(8) == 0) {
        report.epoch = rng.range(1, 4);
      }
      if (!healthy && rng.below(12) == 0) {
        report.tick = world.now + 1;
      }
      for (std::size_t peer = 0; peer < world.members; ++peer) {
        for (std::uint64_t answers = healthy ? 1 : rng.range(0, 2); answers > 0; --answers) {
          Entry entry;
          entry.peer = peer;
          entry.incarnation = expected.identity[peer].second;
          entry.state = ReachabilityState::Reachable;
          entry.tick = world.now;
          if (!healthy && rng.below(5) == 0) {
            entry.state = rng.below(3) == 0 ? ReachabilityState::Unknown
                                            : ReachabilityState::Unreachable;
          }
          if (!healthy && rng.below(8) == 0) {
            entry.incarnation = rng.below(4);
          }
          if (!healthy && rng.below(5) == 0) {
            entry.tick = world.now - rng.below(3) * (world.freshness * 3 / 4) + rng.below(2);
          }
          report.entries.push_back(entry);
        }
      }
      world.reports.push_back(std::move(report));
    }
  }
}

FederationFixture fixture_requiring(std::size_t endorsements) {
  FederationFixture fixture;
  for (PolicyRule& rule : fixture.policy.rules) {
    if (rule.kind == PolicyRuleKind::RequireEndorsements) {
      rule.value = endorsements;
    }
  }
  fixture.policy.canonicalize();
  FFED_REQUIRE(fixture.policy.required_endorsements() == endorsements);
  return fixture;
}

}  // namespace

// ---- the independent model -------------------------------------------------

FFED_TEST(contract, an_independent_model_of_admission_and_partition_agrees) {
  DeterministicRng rng(ffed_test::property_seed() ^ 0x214eu);
  std::map<std::string, int> seen;
  for (int round = 0; round < 3000; ++round) {
    World world = random_world(rng);
    const FederationFixture fixture = fixture_requiring(world.endorsements);
    world.freshness = fixture.policy.observation_freshness_ticks();
    world.now = world.freshness * 4;
    add_reports(rng, world, model(world));
    const Expected expected = model(world);
    const FederationState state = derive(fixture, build(fixture, world));
    const std::string where = "round " + std::to_string(round);
    ++seen["partition " + std::string(to_string(expected.partition))];
    FFED_CHECK_MSG(state.partition.state == expected.partition,
                   where + ": partition " + std::string(to_string(state.partition.state)) +
                       ", expected " + std::string(to_string(expected.partition)));
    std::map<MemberId, std::size_t> index;
    for (std::size_t member = 0; member < world.members; ++member) {
      const FixtureMember who = person(fixture, member, 1, 1);
      index[who.member] = member;
      ++seen[std::string(to_string(expected.lifecycle[member]))];
      const MemberState* found = state.find(who.member);
      const MemberLifecycleState actual =
          found == nullptr ? MemberLifecycleState::Absent : found->lifecycle;
      FFED_CHECK_MSG(actual == expected.lifecycle[member],
                     where + ": member " + std::to_string(member) + " is " +
                         std::string(to_string(actual)) + ", expected " +
                         std::string(to_string(expected.lifecycle[member])));
      if (!expected.established[member]) {
        FFED_CHECK_MSG(found == nullptr || found->federation_authority.empty(), where);
        continue;
      }
      FFED_CHECK_MSG(found != nullptr &&
                         found->current_identity.generation.value() ==
                             expected.identity[member].first &&
                         found->current_identity.incarnation.value() ==
                             expected.identity[member].second,
                     where + ": identity of member " + std::to_string(member));
      const bool may_mutate = found != nullptr &&
                              grants_cover(found->federation_authority,
                                           ScopeGrant{ScopeId::parse(kAdvertise).value(),
                                                      AuthorityVerb::Mutate});
      FFED_CHECK_MSG(may_mutate == (expected.lifecycle[member] == MemberLifecycleState::Active),
                     where + ": global mutation of member " + std::to_string(member));
    }
    std::set<std::set<std::size_t>> components;
    for (const PartitionComponent& component : state.partition.components) {
      std::set<std::size_t> group;
      for (const MemberId& member : component.members) {
        group.insert(index.at(member));
      }
      components.insert(std::move(group));
    }
    FFED_CHECK_MSG(components == expected.components, where + ": components");
    if (ffed_test::current_test_failed()) {
      return;
    }
  }
  // The random evidence reaches every answer the rules can give.
  for (const char* const answer :
       {"ACTIVE", "DEGRADED", "FENCED", "LEAVING", "PROPOSED", "ABSENT", "partition CONNECTED",
        "partition SPLIT", "partition INDETERMINATE", "partition EMPTY"}) {
    FFED_CHECK_MSG(seen[answer] > 20, std::string(answer) + " " + std::to_string(seen[answer]));
  }
}

// ---- order, copies and records ---------------------------------------------

FFED_TEST(contract, no_collection_shows_the_order_it_was_held_in) {
  DeterministicRng rng(ffed_test::property_seed() ^ 0x5eedu);
  const ScopeGrant advertise{ScopeId::parse(kAdvertise).value(), AuthorityVerb::Mutate};
  const ScopeGrant observe{ScopeId::parse("federation.route.observe").value(),
                           AuthorityVerb::Observe};
  for (int round = 0; round < 60; ++round) {
    World world = random_world(rng);
    const FederationFixture fixture = fixture_requiring(world.endorsements);
    world.freshness = fixture.policy.observation_freshness_ticks();
    world.now = world.freshness * 4;
    add_reports(rng, world, model(world));
    Evidence evidence = build(fixture, world);
    if (rng.below(4) == 0) {
      evidence.artifacts.push_back(genesis_record(fixture, 2));
    }
    // One identifier, three contents by three issuers.
    const FixtureMember victim = person(fixture, 1, 1, 1);
    for (std::size_t issuer = 0; issuer < 3; ++issuer) {
      Artifact copy = endorsement(fixture.federation, victim,
                                  issuer == 0 ? fixture.founder
                                              : revision("equivocation", issuer, 1, 1));
      copy.envelope.evidence = EvidenceId::derive("three-contents", 1);
      evidence.artifacts.push_back(copy);
      if (issuer == 1) {
        evidence.artifacts.push_back(copy);
      }
    }
    for (std::uint64_t i = 0; i < 2; ++i) {
      ArtifactBody body;
      body.policy = fixture.policy;
      body.policy.generation = Generation(5);
      body.policy.description = "policy " + std::to_string(i);
      body.policy_generation = Generation(5);
      evidence.artifacts.push_back(coordinator_record(fixture, ArtifactKind::PolicyUpdate,
                                                      MemberId(), std::move(body), i));
      evidence.artifacts.push_back(withdrawal(fixture.federation, person(fixture, 1, 1, 1),
                                              {i == 0 ? advertise : observe}));
      evidence.artifacts.push_back(fence_order(fixture.federation, person(fixture, 1, 1, 1),
                                               Epoch(i + 1)));
      evidence.replay.push_back(replay_entry(1, i == 0 ? "granted" : "refused"));
      evidence.replay.push_back(replay_entry(2 + i, "granted"));
      AuthorityLease lease = lease_for(fixture, person(fixture, i, 1, 1), 1);
      lease.scopes = {advertise, observe};
      evidence.leases.push_back(lease);
      evidence.leases.push_back(lease_for(fixture, person(fixture, i, 1, 1), 2 + i));
    }
    const FederationState first = derive(fixture, evidence);
    FFED_CHECK(!first.digest().is_zero());
    JsonWriter first_json;
    render_state_json(first, first_json);
    for (int shuffle = 0; shuffle < 5; ++shuffle) {
      rng.shuffle(evidence.artifacts);
      rng.shuffle(evidence.observations);
      rng.shuffle(evidence.leases);
      rng.shuffle(evidence.replay);
      for (MemberObservation& observation : evidence.observations) {
        rng.shuffle(observation.peers);
      }
      for (AuthorityLease& lease : evidence.leases) {
        rng.shuffle(lease.scopes);
      }
      for (Artifact& artifact : evidence.artifacts) {
        rng.shuffle(artifact.body.declaration.constitution.delegated);
      }
      const FederationState again = derive(fixture, evidence);
      const std::string where = "round " + std::to_string(round);
      FFED_CHECK_MSG(again.digest() == first.digest(), where);
      FFED_CHECK_MSG(render_state_text(again) == render_state_text(first), where);
      JsonWriter json;
      render_state_json(again, json);
      FFED_CHECK_MSG(json.str() == first_json.str(), where);
    }
  }
}

FFED_TEST(contract, coordinators_agree_whatever_the_order_of_arrival) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("arrival", 1);
  const FixtureMember left = make_member("arrival", 2);
  const FixtureMember sponsored = make_member("arrival", 3);
  std::vector<Artifact> artifacts = {
      proposal(fixture.federation, member, fixture.founder),
      acceptance(fixture.federation, member),
      reattestation(fixture.federation, member, Epoch(2), Incarnation(2)),
      proposal(fixture.federation, left, fixture.founder),
      acceptance(fixture.federation, left),
      leave_notice(fixture.federation, left),
      proposal(fixture.federation, left, fixture.founder, Lineage(1)),
      acceptance(fixture.federation, left, Lineage(1)),
      proposal(fixture.federation, sponsored, member),
      acceptance(fixture.federation, sponsored),
      epoch_advance(fixture, 2),
      reattestation(fixture.federation, fixture.founder, Epoch(2), Incarnation(1)),
      fence_order(fixture.federation, sponsored, Epoch(1)),
      reattestation(fixture.federation, sponsored, Epoch(2), Incarnation(1))};
  DeterministicRng rng(ffed_test::property_seed() ^ 0xa11u);
  Digest reference;
  for (int round = 0; round < 30; ++round) {
    auto coordinator = make_coordinator(fixture);
    FFED_REQUIRE(coordinator.has_value());
    for (const Artifact& artifact : artifacts) {
      FFED_REQUIRE(coordinator.value()->submit_artifact(artifact).has_value());
    }
    const Digest digest = coordinator.value()->state_digest();
    FFED_CHECK(!digest.is_zero());
    if (round == 0) {
      reference = digest;
    }
    FFED_CHECK_MSG(digest == reference, "round " + std::to_string(round));
    if (digest != reference) {
      return;
    }
    rng.shuffle(artifacts);
  }
}

FFED_TEST(contract, the_state_does_not_depend_on_the_decision_records) {
  const FederationFixture fixture;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  for (std::uint64_t i = 1; i <= 3; ++i) {
    join_member(*coordinator.value(), fixture.federation, make_member("records", i),
                fixture.founder);
  }
  const std::vector<Artifact> all = coordinator.value()->artifacts().value();
  Evidence with;
  with.artifacts = all;
  Evidence without;
  for (const Artifact& artifact : all) {
    if (artifact.envelope.kind != ArtifactKind::MembershipActivation &&
        artifact.envelope.kind != ArtifactKind::MembershipAdmission) {
      without.artifacts.push_back(artifact);
    }
  }
  FFED_CHECK(without.artifacts.size() < with.artifacts.size());
  FFED_CHECK_EQ(derive(fixture, with).digest(), derive(fixture, without).digest());
}

FFED_TEST(contract, an_identical_copy_changes_nothing) {
  const FederationFixture fixture;
  Evidence once;
  once.artifacts.push_back(genesis_record(fixture));
  join(fixture, once, make_member("copy", 1));
  Evidence twice = once;
  twice.artifacts.push_back(once.artifacts.back());
  const DerivationResult result = derive_all(fixture, twice);
  FFED_CHECK_EQ(result.state.digest(), derive(fixture, once).digest());
  FFED_CHECK_EQ(result.state.duplicate_artifact_count, std::size_t{1});
  FFED_CHECK_EQ(result.rejected.size(), std::size_t{1});
}

FFED_TEST(contract, a_refusal_names_the_evidence_it_refused) {
  const FederationFixture fixture;
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  Artifact one = proposal(fixture.federation, make_member("named", 1), fixture.founder);
  Artifact two = proposal(fixture.federation, make_member("named", 2), fixture.founder);
  two.envelope.evidence = one.envelope.evidence;
  evidence.artifacts.push_back(one);
  evidence.artifacts.push_back(two);
  bool named = false;
  for (const Reason& reason : derive(fixture, evidence).global_reasons) {
    if (reason.code == ReasonCode::EvidenceDuplicateConflicting) {
      named = reason.detail.find(one.envelope.evidence.to_string()) != std::string::npos;
    }
  }
  FFED_CHECK(named);
}

// ---- the digest ------------------------------------------------------------

FFED_TEST(contract, a_state_never_goes_without_a_digest) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("bounds", 1);
  Evidence base;
  base.artifacts.push_back(genesis_record(fixture));
  join(fixture, base, member);
  const auto check = [&](const Evidence& evidence, const char* what) {
    const FederationState state = derive(fixture, evidence);
    FFED_CHECK_MSG(!state.digest().is_zero(), std::string(what));
    FFED_CHECK_MSG(state.digest() != derive(fixture, base).digest(), std::string(what));
    FFED_CHECK_MSG(state.global_reasons.size() <= kMaxReasonsPerDecision, std::string(what));
    FFED_CHECK_MSG(state.find(member.member)->reasons.size() <= kMaxReasonsPerDecision,
                   std::string(what));
  };
  Evidence leases = base;
  for (std::uint64_t i = 0; i < 257; ++i) {
    leases.leases.push_back(lease_for(fixture, member, i));
  }
  check(leases, "257 leases of one member");
  Evidence outsiders = base;
  Evidence refused = base;
  for (std::uint64_t i = 0; i < 70; ++i) {
    outsiders.artifacts.push_back(
        endorsement(fixture.federation, member, make_member("bounds-outsider", i)));
    Artifact foreign = proposal(fixture.federation, make_member("bounds-foreign", i), member);
    foreign.envelope.federation = FederationId::derive("elsewhere", 1);
    refused.artifacts.push_back(foreign);
  }
  check(outsiders, "70 endorsements by outsiders");
  check(refused, "70 refused artefacts");
  Evidence withdrawn = base;
  for (std::uint64_t part = 0; part < 2; ++part) {
    std::vector<ScopeGrant> grants;
    for (std::uint64_t i = 0; i < 300; ++i) {
      grants.push_back(ScopeGrant{
          ScopeId::parse("federation.s" + std::to_string(part * 300 + i)).value(),
          AuthorityVerb::Observe});
    }
    withdrawn.artifacts.push_back(withdrawal(fixture.federation, member, std::move(grants)));
  }
  check(withdrawn, "600 withdrawn grants");
  Evidence restarts = base;
  for (std::uint64_t i = 2; i < 1100; ++i) {
    restarts.artifacts.push_back(
        reattestation(fixture.federation, member, Epoch(1), Incarnation(i)));
  }
  check(restarts, "1098 restarts");
}

FFED_TEST(contract, the_digest_covers_every_field_the_document_names) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("covers", 1);
  const FixtureMember other = make_member("covers", 2);
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  join(fixture, evidence, member);
  join(fixture, evidence, other);
  evidence.leases.push_back(lease_for(fixture, member, 1));
  evidence.replay.push_back(replay_entry(1, "granted"));
  const FederationState base = derive(fixture, evidence);
  FFED_REQUIRE(!base.digest().is_zero());
  const ScopeGrant extra{ScopeId::parse("federation.lease.observe").value(),
                         AuthorityVerb::Observe};
  const auto first = [](FederationState& state) -> MemberState& { return state.members.front(); };
  const std::vector<std::pair<const char*, std::function<void(FederationState&)>>> covered = {
      {"federation", [](FederationState& s) { s.federation = FederationId::derive("x", 1); }},
      {"coordinator", [](FederationState& s) { s.coordinator = NodeId::derive("x", 1); }},
      {"coordinator incarnation",
       [](FederationState& s) { s.coordinator_incarnation = Incarnation(9); }},
      {"epoch", [](FederationState& s) { s.epoch = Epoch(9); }},
      {"reconciling", [](FederationState& s) { s.reconciling = true; }},
      {"policy generation", [](FederationState& s) { s.policy_generation = Generation(9); }},
      {"clock", [](FederationState& s) { s.logical_time = Tick(99); }},
      {"genesis", [](FederationState& s) { s.genesis_digest = Digest::of("x"); }},
      {"description", [](FederationState& s) { s.description = "x"; }},
      {"lifecycle", [&](FederationState& s) { first(s).lifecycle = MemberLifecycleState::Fenced; }},
      {"lineage", [&](FederationState& s) { first(s).lineage = Lineage(9); }},
      {"identity",
       [&](FederationState& s) { first(s).current_identity.incarnation = Incarnation(9); }},
      {"admitted identity",
       [&](FederationState& s) { first(s).admitted_identity.incarnation = Incarnation(9); }},
      {"retained", [&](FederationState& s) { first(s).retained_local_authority.clear(); }},
      {"effective", [&](FederationState& s) { first(s).federation_authority.push_back(extra); }},
      {"withheld", [&](FederationState& s) { first(s).withheld_grants.push_back(extra); }},
      {"withheld mutation",
       [&](FederationState& s) { first(s).withheld_global_mutation.push_back(extra); }},
      {"fenced", [&](FederationState& s) { first(s).fenced_incarnations = {Incarnation(4)}; }},
      {"admission digest",
       [&](FederationState& s) { first(s).admission_digest = Digest::of("x"); }},
      {"evidence", [&](FederationState& s) { first(s).evidence = EvidenceState::Stale; }},
      {"reasons", [&](FederationState& s) { first(s).reasons.pop_back(); }},
      {"lease state", [](FederationState& s) { s.leases[0].state = LeaseState::Expired; }},
      {"lease revoked", [](FederationState& s) { s.leases[0].revoked = true; }},
      {"lease end", [](FederationState& s) { s.leases[0].not_after = Tick(5); }},
      {"conflict",
       [](FederationState& s) {
         ConflictRecord conflict;
         conflict.detail = "x";
         s.conflicts.push_back(conflict);
       }},
      {"partition", [](FederationState& s) { s.partition.state = PartitionState::Split; }},
      {"components", [](FederationState& s) { s.partition.components.pop_back(); }},
      {"unobserved", [](FederationState& s) { s.partition.unobserved.pop_back(); }},
      {"unreachable",
       [](FederationState& s) { s.partition.unreachable = s.partition.unobserved; }},
      {"replay", [](FederationState& s) { s.replay_ledger[0].decision = Digest::of("x"); }},
      {"global reasons", [](FederationState& s) { s.global_reasons.clear(); }},
  };
  for (const auto& change : covered) {
    FederationState changed = base;
    change.second(changed);
    FFED_CHECK_MSG(changed.digest() != base.digest(), std::string(change.first));
  }
  FederationState counters = base;
  counters.artifact_count += 5;
  counters.rejected_artifact_count += 5;
  counters.duplicate_artifact_count += 5;
  FFED_CHECK_EQ(counters.digest(), base.digest());
}

FFED_TEST(contract, a_disagreement_between_proposals_is_a_conflict_of_the_federation) {
  const FederationFixture fixture;
  MemberSpec spec;
  spec.description = "another constitution";
  const FixtureMember member = make_member("disagree", 1);
  const FixtureMember changed = make_member("disagree", 1, spec);
  const FixtureMember sponsor = make_member("disagree-sponsor", 1);
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  join(fixture, evidence, member);
  join(fixture, evidence, sponsor);
  evidence.artifacts.push_back(proposal(fixture.federation, changed, sponsor));
  const FederationState state = derive(fixture, evidence);
  FFED_REQUIRE(state.conflicts.size() == 1);
  FFED_CHECK(state.conflicts.front().kind == ConflictKind::ConflictingIdentity);
  FFED_CHECK_EQ(state.find(member.member)->evidence, EvidenceState::Conflicting);
}

// ---- clock, epoch and reconciliation ---------------------------------------

FFED_TEST(contract, a_member_never_moves_federation_time) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("clock", 1);
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  evidence.artifacts.push_back(build_artifact(
      fixture.federation, ArtifactKind::MembershipProposal, member.declaration,
      fixture.founder.identity(), fixture.founder.node, Lineage(0), Epoch(1),
      Tick(UINT64_MAX / 2)));
  evidence.leases.push_back(lease_for(fixture, fixture.founder, 1));
  const FederationState state = derive(fixture, evidence);
  FFED_CHECK_EQ(state.logical_time, Tick(10));
  FFED_CHECK(state.leases.front().state == LeaseState::Valid);
  ArtifactBody body;
  body.logical_time = Tick(77);
  evidence.artifacts.push_back(
      coordinator_record(fixture, ArtifactKind::TimeAdvance, MemberId(), std::move(body), 1));
  FFED_CHECK_EQ(derive(fixture, evidence).logical_time, Tick(77));
}

FFED_TEST(contract, a_recovery_waits_for_the_word_of_every_member) {
  const FederationFixture fixture;
  const FixtureMember member = make_member("recovery", 1);
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  join(fixture, evidence, member);
  // Both re-attested before the partition; that says nothing about after it.
  evidence.artifacts.push_back(
      reattestation(fixture.federation, fixture.founder, Epoch(1), Incarnation(1)));
  evidence.artifacts.push_back(
      reattestation(fixture.federation, member, Epoch(1), Incarnation(1)));
  evidence.artifacts.push_back(
      epoch_advance(fixture, 2, ReasonCode::PartitionSplitSuspendsGlobalMutation));
  evidence.artifacts.push_back(reconciliation(fixture, 2));
  FFED_CHECK(derive(fixture, evidence).reconciling);
  evidence.artifacts.push_back(
      reattestation(fixture.federation, fixture.founder, Epoch(2), Incarnation(1)));
  // Somebody else speaking for the member does not count.
  evidence.artifacts.push_back(
      build_artifact(fixture.federation, ArtifactKind::MemberReattestation, member.declaration,
                     fixture.founder.identity(), fixture.founder.node, Lineage(0), Epoch(2),
                     Tick(1)));
  FFED_CHECK(derive(fixture, evidence).reconciling);
  evidence.artifacts.push_back(
      reattestation(fixture.federation, member, Epoch(2), Incarnation(1)));
  const FederationState healed = derive(fixture, evidence);
  FFED_CHECK(!healed.reconciling);
  for (const Reason& reason : healed.global_reasons) {
    FFED_CHECK(reason.code != ReasonCode::PartitionReconcilingSuspendsGlobalMutation);
  }
}

FFED_TEST(contract, a_member_that_joins_after_a_recovery_does_not_reopen_it) {
  const FederationFixture fixture;
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  evidence.artifacts.push_back(
      epoch_advance(fixture, 2, ReasonCode::PartitionSplitSuspendsGlobalMutation));
  evidence.artifacts.push_back(reconciliation(fixture, 2));
  evidence.artifacts.push_back(
      reattestation(fixture.federation, fixture.founder, Epoch(2), Incarnation(1)));
  FFED_CHECK(!derive(fixture, evidence).reconciling);
  join(fixture, evidence, make_member("late", 1), 2);
  FFED_CHECK(!derive(fixture, evidence).reconciling);
}

// ---- conflicts and leases --------------------------------------------------

FFED_TEST(contract, only_live_delegations_conflict) {
  MemberSpec exclusive;
  exclusive.delegated = "federation.route.advertise:mutate:exclusive";
  const FederationFixture fixture(exclusive);
  const ScopeGrant advertise{ScopeId::parse(kAdvertise).value(), AuthorityVerb::Mutate};
  FixtureMember limited = make_member("live", 1, exclusive);
  limited.constitution.delegated.front().not_after = Tick(500);
  limited.declaration.constitution = limited.constitution;
  auto coordinator = make_coordinator(fixture);
  FFED_REQUIRE(coordinator.has_value());
  const auto conflicts = [&] { return coordinator.value()->state().value().conflicts.size(); };
  join_member(*coordinator.value(), fixture.federation, limited, fixture.founder);
  FFED_CHECK_EQ(conflicts(), std::size_t{1});
  FFED_REQUIRE(coordinator.value()->advance_time(Tick(501)).ok());
  FFED_CHECK_EQ(conflicts(), std::size_t{0});

  const FixtureMember open = make_member("live", 2, exclusive);
  join_member(*coordinator.value(), fixture.federation, open, fixture.founder);
  FFED_CHECK_EQ(conflicts(), std::size_t{1});
  FFED_REQUIRE(coordinator.value()
                   ->submit_artifact(withdrawal(fixture.federation, open, {advertise}))
                   .has_value());
  FFED_CHECK_EQ(conflicts(), std::size_t{0});
}

FFED_TEST(contract, a_lease_view_is_bound_to_the_constitution_digest) {
  const FederationFixture fixture;
  Evidence evidence;
  evidence.artifacts.push_back(genesis_record(fixture));
  evidence.leases.push_back(lease_for(fixture, fixture.founder, 1));
  FFED_CHECK(derive(fixture, evidence).leases.front().state == LeaseState::Valid);
  evidence.leases.front().holder.constitution = Digest::of("another constitution");
  FFED_CHECK(derive(fixture, evidence).leases.front().state == LeaseState::HolderMismatch);
}
