// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
#include "fabric_federation/membership.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace fabric_federation {
namespace {

template <class T>
void sort_unique(std::vector<T>& items) {
  std::sort(items.begin(), items.end());
  items.erase(std::unique(items.begin(), items.end()), items.end());
}

bool contains(const std::vector<MemberId>& members, const MemberId& member) {
  return std::find(members.begin(), members.end(), member) != members.end();
}

// The contribution records the issuer's own revision, taken from the artefact
// envelope, not the subject's. A decision therefore names the exact revision of
// every party that contributed to it.
Contribution make_contribution(const Artifact& artifact, ContributionRole role,
                               const MemberIdentity& identity, bool current) {
  Contribution contribution;
  contribution.member = artifact.envelope.issuer.member;
  contribution.role = role;
  contribution.generation = artifact.envelope.issuer.generation;
  contribution.incarnation = artifact.envelope.issuer.incarnation;
  contribution.constitution = artifact.envelope.issuer.constitution.is_zero()
                                  ? identity.constitution
                                  : artifact.envelope.issuer.constitution;
  contribution.evidence = artifact.digest();
  contribution.epoch = artifact.envelope.issuer.epoch;
  contribution.identity_current = current;
  return contribution;
}

// A proposal somebody else filed for the member, with what the evidence says
// about it.
struct SponsoredProposal {
  const Artifact* artifact = nullptr;
  Digest constitution;
  // The member consented to exactly this constitution.
  bool accepted = false;
  std::vector<MemberId> endorsers;
  MultiPartyAssessment assessment;
};

// An epoch that was left out means the first one.
Epoch stated_epoch(Epoch epoch) { return epoch.is_zero() ? Epoch(1) : epoch; }

}  // namespace

MultiPartyAssessment assess_multi_party(const MemberId& candidate, const MemberId& proposer,
                                        bool proposer_active,
                                        const std::vector<MemberId>& endorsers,
                                        const FederationPolicy& policy, bool bootstrap) {
  MultiPartyAssessment assessment;
  assessment.bootstrap = bootstrap;
  assessment.proposer_is_candidate = proposer == candidate;

  std::vector<MemberId> parties;
  if (!proposer.is_nil()) {
    parties.push_back(proposer);
  }
  if (!candidate.is_nil()) {
    parties.push_back(candidate);
  }
  for (const MemberId& endorser : endorsers) {
    if (!endorser.is_nil()) {
      parties.push_back(endorser);
    }
  }
  sort_unique(parties);
  assessment.parties = parties;
  assessment.distinct_parties = parties.size();

  std::vector<MemberId> counted;
  for (const MemberId& endorser : endorsers) {
    if (endorser.is_nil() || endorser == candidate || endorser == proposer) {
      continue;
    }
    counted.push_back(endorser);
  }
  sort_unique(counted);
  assessment.endorsements = counted.size();
  assessment.proposer_active = proposer_active;

  if (bootstrap) {
    assessment.satisfied = true;
    Reason reason;
    reason.code = ReasonCode::MultiPartyBootstrapGenesis;
    reason.detail = "membership established by the federation genesis record; this is an "
                    "operator-provisioned single-party bootstrap, not multi-party authority";
    assessment.reasons.push_back(std::move(reason));
    return assessment;
  }

  bool satisfied = true;
  if (assessment.proposer_is_candidate) {
    satisfied = false;
    Reason reason;
    reason.code = ReasonCode::MultiPartySelfProposalRejected;
    reason.detail = "a member cannot sponsor its own admission";
    assessment.reasons.push_back(std::move(reason));
  }
  if (!proposer_active) {
    satisfied = false;
    Reason reason;
    reason.code = ReasonCode::MultiPartyProposerNotActive;
    reason.detail = "the sponsor is not an active member of this federation";
    assessment.reasons.push_back(std::move(reason));
  }
  const std::size_t required_parties = policy.required_distinct_parties();
  if (assessment.distinct_parties < required_parties) {
    satisfied = false;
    Reason reason;
    reason.code = ReasonCode::MultiPartyInsufficientDistinctParties;
    reason.detail = std::to_string(assessment.distinct_parties) +
                    " distinct part(ies) contributed, policy requires " +
                    std::to_string(required_parties);
    assessment.reasons.push_back(std::move(reason));
  }
  const std::size_t required_endorsements = policy.required_endorsements();
  if (assessment.endorsements < required_endorsements) {
    satisfied = false;
    Reason reason;
    reason.code = ReasonCode::MultiPartyInsufficientEndorsements;
    reason.detail = std::to_string(assessment.endorsements) + " endorsement(s) from third "
                    "parties, policy requires " + std::to_string(required_endorsements);
    assessment.reasons.push_back(std::move(reason));
  }
  assessment.satisfied = satisfied;
  if (satisfied) {
    Reason reason;
    reason.code = ReasonCode::MultiPartySatisfied;
    reason.detail = std::to_string(assessment.distinct_parties) + " distinct parties, " +
                    std::to_string(assessment.endorsements) + " third-party endorsement(s)";
    assessment.reasons.push_back(std::move(reason));
  }
  return assessment;
}

MembershipDerivation derive_membership(const MemberId& member,
                                       const std::vector<Artifact>& member_artifacts,
                                       const MembershipContext& context) {
  MembershipDerivation derivation;
  MembershipFacts& facts = derivation.facts;
  const FederationPolicy& policy = *context.policy;

  const bool bootstrap_member = contains(context.bootstrap_members, member);
  facts.bootstrap = bootstrap_member;
  if (bootstrap_member) {
    for (const MemberDeclaration& declaration : context.bootstrap_declarations) {
      if (declaration.constitution.member == member) {
        facts.declaration = declaration;
        facts.current_identity = declaration.identity();
        facts.admitted_identity = facts.current_identity;
        break;
      }
    }
  }

  // Walked in the order of the evidence identifiers, so that nothing below can
  // depend on the order in which the caller holds the artefacts.
  std::vector<const Artifact*> ordered;
  ordered.reserve(member_artifacts.size());
  for (const Artifact& artifact : member_artifacts) {
    ordered.push_back(&artifact);
  }
  std::sort(ordered.begin(), ordered.end(), [](const Artifact* a, const Artifact* b) {
    return a->envelope.evidence < b->envelope.evidence;
  });

  // ---- 1. determine the current lineage -----------------------------------
  // A lineage only advances past a slot that the member itself closed with a
  // leave notice. A third party cannot bump another member's lineage.
  std::set<std::uint64_t> leave_lineages;
  std::set<std::uint64_t> present_lineages;
  for (const Artifact* artifact : ordered) {
    present_lineages.insert(artifact->body.lineage.value());
    if (artifact->envelope.kind == ArtifactKind::MembershipLeave &&
        artifact->envelope.issuer.member == member) {
      leave_lineages.insert(artifact->body.lineage.value());
    }
  }
  std::uint64_t lineage = 0;
  for (std::size_t guard = 0; guard < member_artifacts.size() + 1; ++guard) {
    if (leave_lineages.count(lineage) == 0 || present_lineages.count(lineage + 1) == 0) {
      break;
    }
    ++lineage;
  }
  facts.lineage = Lineage(lineage);

  // ---- 2. collect current-lineage artefacts -------------------------------
  std::vector<const Artifact*> proposals;
  std::vector<const Artifact*> acceptances;
  std::vector<const Artifact*> endorsements;
  std::vector<const Artifact*> admissions;
  std::vector<const Artifact*> activations;
  std::vector<const Artifact*> reattestations;
  std::vector<const Artifact*> leaves;
  std::vector<const Artifact*> fences;
  std::vector<const Artifact*> retirements;
  std::vector<const Artifact*> delegations;
  std::vector<const Artifact*> withdrawals;
  std::size_t superseded = 0;

  for (const Artifact* artifact : ordered) {
    if (artifact->body.lineage.value() != lineage) {
      // How many decision records a coordinator wrote for an earlier lineage
      // depends on the order the evidence arrived, so they are not counted.
      if (artifact->envelope.kind != ArtifactKind::MembershipAdmission &&
          artifact->envelope.kind != ArtifactKind::MembershipActivation) {
        ++superseded;
      }
      continue;
    }
    switch (artifact->envelope.kind) {
      case ArtifactKind::MembershipProposal:
        proposals.push_back(artifact);
        break;
      case ArtifactKind::MembershipAcceptance:
        acceptances.push_back(artifact);
        break;
      case ArtifactKind::MembershipEndorsement:
        endorsements.push_back(artifact);
        break;
      case ArtifactKind::MembershipAdmission:
        admissions.push_back(artifact);
        break;
      case ArtifactKind::MembershipActivation:
        activations.push_back(artifact);
        break;
      case ArtifactKind::MemberReattestation:
        // Only the member itself can declare its identity.
        if (artifact->envelope.issuer.member == member) {
          reattestations.push_back(artifact);
        }
        break;
      case ArtifactKind::MembershipLeave:
        // Only the member itself can leave.
        if (artifact->envelope.issuer.member == member) {
          leaves.push_back(artifact);
        }
        break;
      case ArtifactKind::MembershipFence:
        fences.push_back(artifact);
        break;
      case ArtifactKind::MembershipRetirement:
        retirements.push_back(artifact);
        break;
      case ArtifactKind::DelegationDeclaration:
        delegations.push_back(artifact);
        break;
      case ArtifactKind::DelegationWithdrawal:
        withdrawals.push_back(artifact);
        break;
      default:
        break;
    }
  }

  if (superseded != 0) {
    Reason reason;
    reason.code = ReasonCode::ArtifactSupersededLineage;
    reason.detail = std::to_string(superseded) + " artefact(s) belong to an earlier lineage";
    facts.reasons.push_back(std::move(reason));
  }

  // has_proposal reflects the presence of any proposal for the record; the
  // operative set below excludes self-proposals.
  facts.has_proposal = !proposals.empty();
  facts.has_acceptance = !acceptances.empty();
  facts.has_admission = !admissions.empty();
  facts.has_activation = !activations.empty();
  facts.has_leave = !leaves.empty();
  facts.has_fence = !fences.empty();
  facts.has_retirement = !retirements.empty();

  // ---- 3. the operative proposal ------------------------------------------
  // A member cannot sponsor its own admission, so a self-proposal can never be
  // the operative one. It is recorded as evidence and set aside, which keeps a
  // member from denying itself admission by filing one alongside a legitimate
  // sponsor's proposal.
  std::vector<SponsoredProposal> sponsored;
  for (const Artifact* candidate : proposals) {
    if (candidate->envelope.issuer.member == member) {
      Reason reason;
      reason.code = ReasonCode::MultiPartySelfProposalRejected;
      reason.detail = "a self-proposal was recorded but cannot admit anyone";
      facts.reasons.push_back(std::move(reason));
      continue;
    }
    SponsoredProposal entry;
    entry.artifact = candidate;
    entry.constitution = candidate->body.declaration.constitution.digest();
    for (const Artifact* consent : acceptances) {
      if (consent->envelope.issuer.member == member &&
          consent->body.declared_identity.constitution == entry.constitution) {
        entry.accepted = true;
        break;
      }
    }
    sponsored.push_back(std::move(entry));
  }

  // A member is never conscripted: once it consented to a constitution, a
  // proposal it did not consent to cannot displace that one. Among the
  // proposals left the highest generation wins, so a member that re-consents at
  // a new generation supersedes its earlier declaration in the same lineage.
  std::vector<SponsoredProposal> operative;
  const bool any_accepted =
      std::any_of(sponsored.begin(), sponsored.end(),
                  [](const SponsoredProposal& entry) { return entry.accepted; });
  for (const SponsoredProposal& entry : sponsored) {
    if (any_accepted && !entry.accepted) {
      continue;
    }
    const Generation generation = entry.artifact->body.declaration.constitution.generation;
    if (!operative.empty()) {
      const Generation held =
          operative.front().artifact->body.declaration.constitution.generation;
      if (generation < held) {
        continue;
      }
      if (held < generation) {
        operative.clear();
      }
    }
    operative.push_back(entry);
  }
  // A member that consented to two constitutions of one generation contradicts
  // itself. Nothing is admitted; the runtime does not pick a winner.
  bool consent_contradicts = false;
  for (const SponsoredProposal& entry : operative) {
    if (entry.accepted && entry.constitution != operative.front().constitution) {
      consent_contradicts = true;
    }
  }

  const SponsoredProposal* chosen = nullptr;
  bool admission_valid = false;
  Epoch admission_epoch;
  for (SponsoredProposal& entry : operative) {
    const MemberId& proposer = entry.artifact->envelope.issuer.member;
    // Endorsements count only from other established members, and only when they
    // attest the same constitution.
    std::map<MemberId, Epoch> endorsed_at;
    for (const Artifact* candidate : endorsements) {
      const MemberId& endorser = candidate->envelope.issuer.member;
      if (endorser == member || endorser == proposer ||
          candidate->body.declared_identity.constitution != entry.constitution ||
          !contains(context.established_members, endorser)) {
        continue;
      }
      const Epoch epoch = stated_epoch(candidate->body.epoch);
      const auto known = endorsed_at.find(endorser);
      if (known == endorsed_at.end()) {
        endorsed_at[endorser] = epoch;
        entry.endorsers.push_back(endorser);
      } else if (epoch < known->second) {
        known->second = epoch;
      }
    }
    sort_unique(entry.endorsers);
    entry.assessment =
        assess_multi_party(member, proposer, contains(context.established_members, proposer),
                           entry.endorsers, policy, false);
    if (!entry.assessment.satisfied || !entry.accepted || consent_contradicts) {
      continue;
    }
    // The epoch in which the evidence for this admission was first complete.
    Epoch complete = stated_epoch(entry.artifact->body.epoch);
    Epoch consent;
    for (const Artifact* candidate : acceptances) {
      if (candidate->envelope.issuer.member == member &&
          candidate->body.declared_identity.constitution == entry.constitution) {
        const Epoch epoch = stated_epoch(candidate->body.epoch);
        if (consent.is_zero() || epoch < consent) {
          consent = epoch;
        }
      }
    }
    complete = std::max(complete, consent);
    std::vector<Epoch> endorsement_epochs;
    for (const auto& endorsement : endorsed_at) {
      endorsement_epochs.push_back(endorsement.second);
    }
    std::sort(endorsement_epochs.begin(), endorsement_epochs.end());
    // The sponsor and the candidate are two of the distinct parties.
    const std::size_t required =
        std::max(policy.required_endorsements(), policy.required_distinct_parties() - 2);
    if (required != 0 && required <= endorsement_epochs.size()) {
      complete = std::max(complete, endorsement_epochs[required - 1]);
    }
    if (chosen == nullptr) {
      chosen = &entry;
      admission_valid = true;
      admission_epoch = complete;
    } else if (complete < admission_epoch) {
      admission_epoch = complete;
    }
  }
  if (chosen == nullptr && !bootstrap_member && !operative.empty()) {
    chosen = &operative.front();
  }
  // The genesis record keeps the founder established: a proposal that does not
  // satisfy the rules above admits nobody and takes nothing away either.
  const bool by_genesis = chosen == nullptr && bootstrap_member;

  // Proposals of one generation that declare different constitutions disagree.
  // The disagreement is preserved, whichever of them the member consented to.
  if (!operative.empty()) {
    const SponsoredProposal& reference = chosen == nullptr ? operative.front() : *chosen;
    for (const SponsoredProposal& other : sponsored) {
      if (other.constitution == reference.constitution ||
          other.artifact->body.declaration.constitution.generation !=
              reference.artifact->body.declaration.constitution.generation) {
        continue;
      }
      ConflictRecord conflict;
      conflict.grant = ScopeGrant{};
      conflict.kind = ConflictKind::ConflictingIdentity;
      conflict.claimants.push_back(reference.artifact->envelope.issuer.member);
      conflict.claimants.push_back(other.artifact->envelope.issuer.member);
      conflict.detail = "two proposals declare different constitutions for the same member and "
                        "generation";
      facts.conflicts.push_back(std::move(conflict));
    }
  }

  // ---- 4. consent, endorsement, identity ----------------------------------
  // Set once the member itself declared an identity: by consent, by a
  // re-attestation or, for the founder, in the genesis record.
  bool self_declared = by_genesis;
  if (chosen != nullptr) {
    const Artifact* proposal = chosen->artifact;
    facts.declaration = proposal->body.declaration;
    facts.admitted_identity = facts.declaration.identity();
    facts.current_identity = facts.admitted_identity;

    // Of several acceptances the one of the latest run counts.
    const Artifact* acceptance = nullptr;
    for (const Artifact* candidate : acceptances) {
      if (candidate->envelope.issuer.member != member) {
        continue;
      }
      if (candidate->body.declared_identity.constitution != chosen->constitution) {
        Reason reason;
        reason.code = ReasonCode::IdentityConstitutionStale;
        reason.detail = "an acceptance echoes a different constitution than the proposal";
        facts.reasons.push_back(std::move(reason));
        continue;
      }
      if (acceptance == nullptr ||
          acceptance->body.declaration.incarnation < candidate->body.declaration.incarnation) {
        acceptance = candidate;
      }
    }
    if (acceptance != nullptr) {
      self_declared = true;
      facts.has_acceptance = true;
      facts.acceptance_matches_declaration = true;
      facts.current_identity = acceptance->body.declaration.identity();
      facts.contributions.push_back(
          make_contribution(*acceptance, ContributionRole::Candidate, facts.current_identity,
                            true));
    } else if (!acceptances.empty()) {
      facts.has_acceptance = false;
      Reason reason;
      reason.code = ReasonCode::EvidenceIncomplete;
      reason.detail = "no acceptance matches the proposed constitution";
      facts.reasons.push_back(std::move(reason));
    }

    facts.endorsers = chosen->endorsers;
    facts.endorsement_count = facts.endorsers.size();
    for (const Artifact* candidate : endorsements) {
      if (candidate->envelope.issuer.member == member ||
          candidate->envelope.issuer.member == proposal->envelope.issuer.member) {
        continue;
      }
      if (candidate->body.declared_identity.constitution != chosen->constitution) {
        continue;
      }
      // An endorsement only counts when the endorsing member is itself
      // established in this federation. An outsider's endorsement attests
      // nothing the federation can act on.
      const bool established =
          contains(context.established_members, candidate->envelope.issuer.member);
      if (!established) {
        Reason reason;
        reason.code = ReasonCode::MultiPartyEndorserNotActive;
        reason.detail = "an endorsement from " +
                        candidate->envelope.issuer.member.to_string() +
                        " was ignored because that member is not established in this federation";
        facts.reasons.push_back(std::move(reason));
      }
      facts.contributions.push_back(make_contribution(*candidate, ContributionRole::Endorser,
                                                     candidate->body.declared_identity,
                                                     established));
    }
    facts.contributions.push_back(make_contribution(
        *proposal, ContributionRole::Proposer, proposal->body.declaration.identity(),
        contains(context.established_members, proposal->envelope.issuer.member)));
  }

  // Re-attestation: the member's latest declaration of its own identity. The
  // generation and then the incarnation decide, because both only ever grow: a
  // superseded run that is still alive cannot take the identity back.
  const Artifact* latest_reattestation = nullptr;
  for (const Artifact* candidate : reattestations) {
    if (latest_reattestation == nullptr) {
      latest_reattestation = candidate;
      continue;
    }
    const MemberDeclaration& held = latest_reattestation->body.declaration;
    const MemberDeclaration& next = candidate->body.declaration;
    if (held.constitution.generation != next.constitution.generation) {
      if (held.constitution.generation < next.constitution.generation) {
        latest_reattestation = candidate;
      }
    } else if (held.incarnation != next.incarnation) {
      if (held.incarnation < next.incarnation) {
        latest_reattestation = candidate;
      }
    } else if (!(candidate->envelope.issuer.epoch < latest_reattestation->envelope.issuer.epoch)) {
      latest_reattestation = candidate;
    }
  }
  if (latest_reattestation != nullptr) {
    const MemberIdentity declared = latest_reattestation->body.declaration.identity();
    const bool superseded_by_consent =
        self_declared &&
        (declared.generation < facts.current_identity.generation ||
         (declared.generation == facts.current_identity.generation &&
          declared.incarnation < facts.current_identity.incarnation));
    if (!superseded_by_consent) {
      facts.current_identity = declared;
      facts.declaration = latest_reattestation->body.declaration;
      facts.contributions.push_back(make_contribution(*latest_reattestation,
                                                     ContributionRole::Candidate,
                                                     facts.current_identity, true));
    }
  }

  // ---- 5. admission -------------------------------------------------------
  if (chosen != nullptr) {
    const MultiPartyAssessment& multi = chosen->assessment;
    facts.distinct_parties = multi.distinct_parties;
    for (const Reason& reason : multi.reasons) {
      facts.reasons.push_back(reason);
    }
    if (!facts.acceptance_matches_declaration) {
      Reason reason;
      reason.code = ReasonCode::EvidenceIncomplete;
      reason.detail = "the candidate has not consented to the proposed constitution";
      facts.reasons.push_back(std::move(reason));
    }
    if (consent_contradicts) {
      Reason reason;
      reason.code = ReasonCode::EvidenceConflicting;
      reason.detail = "the candidate consented to different constitutions of one generation; none "
                      "of them is admitted";
      facts.reasons.push_back(std::move(reason));
    }

    // The admission digest is derived from the evidence that warrants the
    // admission, not from whichever coordinator record happens to exist, so it
    // is the same no matter when the record was issued.
    {
      Writer writer;
      Status encoded = writer.u64(facts.lineage.value());
      if (encoded.ok()) {
        encoded = writer.digest(chosen->artifact->digest());
      }
      if (encoded.ok()) {
        encoded = writer.digest(facts.current_identity.constitution);
      }
      if (encoded.ok()) {
        encoded = writer.count(facts.endorsers.size(), kMaxMembers);
      }
      if (encoded.ok()) {
        for (const MemberId& endorser : facts.endorsers) {
          encoded = writer.id16(endorser.bytes());
          if (!encoded.ok()) {
            break;
          }
        }
      }
      facts.admission_digest = encoded.ok() ? writer.sha256() : Digest();
    }
    if (!admission_valid) {
      Reason reason;
      reason.code = ReasonCode::MembershipProposedInsufficientEvidence;
      reason.detail = "the evidence does not yet satisfy the multi-party rules for admission";
      facts.reasons.push_back(std::move(reason));
    }
  } else if (by_genesis) {
    // Bootstrap membership is established by the genesis record.
    admission_valid = true;
    admission_epoch = Epoch(1);
    facts.distinct_parties = 1;
    Reason reason;
    reason.code = ReasonCode::MultiPartyBootstrapGenesis;
    reason.detail = "membership established by the genesis record (single-party bootstrap)";
    facts.reasons.push_back(std::move(reason));
    facts.contributions.push_back(Contribution{member, ContributionRole::Candidate,
                                               facts.declaration.constitution.generation,
                                               facts.declaration.incarnation,
                                               facts.declaration.constitution.digest(), Digest(),
                                               Epoch(1), true, "genesis founder"});
  }
  if (admission_valid) {
    facts.admitted_epoch = admission_epoch;
  }
  // Admission is derived from the evidence itself. A coordinator admission
  // record is an audit entry, not a source of authority, so the derived state
  // does not depend on whether (or when) the record was written. That is what
  // makes the canonical state permutation independent: the record set a
  // coordinator accumulates depends on arrival order, the evidence set does
  // not. A record the evidence does not support is reported as rejected.
  if (!admissions.empty() && !admission_valid) {
    facts.rejected_kinds.push_back(ArtifactKind::MembershipAdmission);
    Reason reason;
    reason.code = ReasonCode::ArtifactRejected;
    reason.detail = "the admission record of " + member.to_string() +
                    " is rejected: the evidence does not satisfy the multi-party rules";
    facts.rejected_records.push_back(std::move(reason));
  }

  // ---- 6. fence order -----------------------------------------------------
  // Fencing is permitted from the coordinator and from the member itself. A
  // fence is sticky: it is cleared only by fresh evidence of a strictly greater
  // epoch.
  Epoch fence_epoch;
  bool fenced = false;
  for (const Artifact* candidate : fences) {
    const bool self_fence = candidate->envelope.issuer.member == member;
    if (!self_fence && candidate->envelope.issuer.member != MemberId()) {
      // A fence issued by another member is not accepted.
      continue;
    }
    const Epoch epoch = stated_epoch(candidate->body.epoch);
    if (!fenced || fence_epoch < epoch) {
      fenced = true;
      fence_epoch = epoch;
      facts.fence_reason = candidate->body.fence_reason;
    }
  }
  facts.fence_epoch = fence_epoch;

  // ---- 7. lifecycle -------------------------------------------------------
  // Whether the member is currently activated is derived from its own evidence:
  // admission is established, and the identity it presents belongs to the
  // current epoch. A member that has re-attested at the current epoch presents
  // a current declaration; a member that has not is still presenting the
  // identity it consented with, which is current as long as the federation's
  // epoch has not moved past it. Evidence stamped with an epoch the federation
  // has not reached does not count before that epoch.
  if (admission_valid && !(context.current_epoch < admission_epoch)) {
    facts.activation_epoch = admission_epoch;
  }
  bool reattested_now = false;
  for (const Artifact* candidate : reattestations) {
    if (candidate->body.declaration.incarnation != facts.current_identity.incarnation ||
        candidate->body.declared_identity.constitution != facts.current_identity.constitution) {
      continue;
    }
    const Epoch epoch = stated_epoch(candidate->body.epoch);
    if (context.current_epoch < epoch) {
      continue;
    }
    if (epoch == context.current_epoch) {
      reattested_now = true;
    }
    if (!(epoch < facts.activation_epoch)) {
      facts.activation_epoch = epoch;
      facts.activation_tick = candidate->envelope.issuer.issued_at;
    }
  }
  facts.has_reattestation = reattested_now;
  // The activation matches when the member is admitted and the identity it
  // currently presents is the one it was admitted with.
  facts.activation_matches_identity =
      admission_valid &&
      facts.current_identity.constitution == facts.admitted_identity.constitution;
  facts.activation_at_current_epoch = facts.activation_epoch == context.current_epoch;
  if (!admission_valid && reattestations.empty()) {
    // Nothing was activated, so nothing is out of date.
    facts.activation_at_current_epoch = true;
  }
  facts.generation_changed_since_admission =
      !facts.admitted_identity.generation.is_zero() &&
      facts.current_identity.generation != facts.admitted_identity.generation;

  // Every run the member itself declared before the current one is fenced.
  if (admission_valid) {
    const auto supersede = [&facts](const MemberDeclaration& declared) {
      if (declared.incarnation == facts.current_identity.incarnation) {
        return;
      }
      if (declared.constitution.generation < facts.current_identity.generation ||
          (declared.constitution.generation == facts.current_identity.generation &&
           declared.incarnation < facts.current_identity.incarnation)) {
        facts.superseded_incarnations.push_back(declared.incarnation);
      }
    };
    if (bootstrap_member) {
      for (const MemberDeclaration& declaration : context.bootstrap_declarations) {
        if (declaration.constitution.member == member) {
          supersede(declaration);
        }
      }
    }
    for (const Artifact* candidate : acceptances) {
      if (candidate->envelope.issuer.member == member) {
        supersede(candidate->body.declaration);
      }
    }
    for (const Artifact* candidate : reattestations) {
      supersede(candidate->body.declaration);
    }
  }
  std::sort(facts.superseded_incarnations.begin(), facts.superseded_incarnations.end());
  facts.superseded_incarnations.erase(
      std::unique(facts.superseded_incarnations.begin(), facts.superseded_incarnations.end()),
      facts.superseded_incarnations.end());

  // The coordinator asks which activation record is still missing.
  bool activation_recorded = !context.activation_record_required;
  for (const Artifact* candidate : activations) {
    if (candidate->body.epoch == context.current_epoch &&
        candidate->body.declared_identity.constitution == facts.current_identity.constitution) {
      activation_recorded = true;
    }
  }

  if (facts.has_retirement) {
    derivation.lifecycle = MemberLifecycleState::Retired;
    Reason reason;
    reason.code = ReasonCode::MembershipRetired;
    reason.detail = "a retirement record closed this membership lineage";
    facts.reasons.push_back(std::move(reason));
  } else if (facts.has_leave) {
    derivation.lifecycle = MemberLifecycleState::Leaving;
    Reason reason;
    reason.code = ReasonCode::MembershipLeaving;
    reason.detail = "the member has left; federation authority has ended and no local authority "
                    "was affected";
    facts.reasons.push_back(std::move(reason));
  } else if (!facts.has_proposal && !bootstrap_member) {
    derivation.lifecycle = MemberLifecycleState::Absent;
    Reason reason;
    reason.code = ReasonCode::MembershipAbsent;
    reason.detail = "no proposal exists for this member in the current lineage";
    facts.reasons.push_back(std::move(reason));
  } else if (fenced && !(admission_valid && fence_epoch < facts.activation_epoch)) {
    derivation.lifecycle = MemberLifecycleState::Fenced;
    Reason reason;
    reason.code = ReasonCode::MembershipFencedByOrder;
    reason.detail = "a fence is in force and no activation at a later epoch has cleared it";
    facts.reasons.push_back(std::move(reason));
  } else if (!admission_valid) {
    derivation.lifecycle = MemberLifecycleState::Proposed;
    Reason reason;
    reason.code = ReasonCode::MembershipProposedInsufficientEvidence;
    reason.detail = "the proposal has not been admitted; no federation authority is held";
    facts.reasons.push_back(std::move(reason));
  } else if (!facts.activation_matches_identity) {
    if (facts.generation_changed_since_admission && policy.reconsent_on_generation_change()) {
      derivation.lifecycle = MemberLifecycleState::Fenced;
      Reason reason;
      reason.code = ReasonCode::GenerationChangeRequiresReconsent;
      reason.detail = "the member declared generation " +
                      std::to_string(facts.current_identity.generation.value()) +
                      " but consented at generation " +
                      std::to_string(facts.admitted_identity.generation.value()) +
                      "; fresh consent is required";
      facts.reasons.push_back(std::move(reason));
    } else {
      if (facts.generation_changed_since_admission) {
        Reason reason;
        reason.code = ReasonCode::GenerationChangeAcceptedByPolicy;
        reason.detail = "policy allows a generation change without fresh consent";
        facts.reasons.push_back(std::move(reason));
      }
      derivation.lifecycle = MemberLifecycleState::Admitted;
      Reason reason;
      reason.code = ReasonCode::MembershipRequiresReattestation;
      reason.detail = "the active activation is bound to a different identity; reactivation at the "
                      "current epoch is required";
      facts.reasons.push_back(std::move(reason));
    }
  } else if (!facts.activation_at_current_epoch) {
    derivation.lifecycle = MemberLifecycleState::Degraded;
    Reason reason;
    reason.code = ReasonCode::MembershipRequiresReattestation;
    reason.detail = "the activation belongs to epoch " +
                    std::to_string(facts.activation_epoch.value()) + ", the federation is at epoch " +
                    std::to_string(context.current_epoch.value());
    facts.reasons.push_back(std::move(reason));
  } else if (!activation_recorded) {
    derivation.lifecycle = MemberLifecycleState::Admitted;
    Reason reason;
    reason.code = ReasonCode::MembershipAdmittedPendingActivation;
    reason.detail = "admitted but not yet activated at the current epoch";
    facts.reasons.push_back(std::move(reason));
  } else {
    bool degraded = false;
    if (context.reconciling && policy.suspend_global_mutation_while_reconciling()) {
      degraded = true;
      Reason reason;
      reason.code = ReasonCode::PartitionReconcilingSuspendsGlobalMutation;
      reason.detail = "the federation is reconciling after a partition";
      facts.reasons.push_back(std::move(reason));
    }
    if (context.partition.state == PartitionState::Split &&
        policy.suspend_global_mutation_on_partition()) {
      degraded = true;
      Reason reason;
      reason.code = ReasonCode::PartitionSplitSuspendsGlobalMutation;
      reason.detail = "the active set is partitioned; global-mutation authority is suspended for "
                      "every component";
      facts.reasons.push_back(std::move(reason));
    } else if (context.partition.state == PartitionState::Indeterminate &&
               policy.suspend_global_mutation_on_partition()) {
      degraded = true;
      Reason reason;
      reason.code = ReasonCode::PartitionIndeterminateSuspendsGlobalMutation;
      reason.detail = "reachability evidence is incomplete; global-mutation authority is suspended "
                      "rather than assumed";
      facts.reasons.push_back(std::move(reason));
    }
    const std::vector<CapabilityRequirement> required = policy.mandatory_capabilities();
    if (!required.empty()) {
      const CompatibilityReport report =
          evaluate_compatibility(required, facts.declaration.constitution.capabilities);
      if (report.state != CompatibilityState::Satisfied) {
        degraded = true;
        Reason reason;
        reason.code = ReasonCode::MembershipDegradedObservationGap;
        reason.detail = "mandatory capability evidence is " +
                        std::string(fabric_federation::to_string(report.state)) + ": " +
                        report.summary;
        facts.reasons.push_back(std::move(reason));
      }
    }
    if (degraded) {
      derivation.lifecycle = MemberLifecycleState::Degraded;
    } else {
      derivation.lifecycle = MemberLifecycleState::Active;
      Reason reason;
      reason.code = ReasonCode::MembershipActive;
      reason.detail = "active at epoch " + std::to_string(context.current_epoch.value());
      facts.reasons.push_back(std::move(reason));
    }
  }

  // ---- 8. evidence quality ------------------------------------------------
  if (!facts.conflicts.empty()) {
    facts.evidence = EvidenceState::Conflicting;
  } else if (derivation.lifecycle == MemberLifecycleState::Absent) {
    facts.evidence = EvidenceState::Unknown;
  } else if (derivation.lifecycle == MemberLifecycleState::Proposed) {
    facts.evidence = EvidenceState::Incomplete;
  } else if (context.partition.state == PartitionState::Indeterminate) {
    facts.evidence = EvidenceState::Indeterminate;
  } else {
    facts.evidence = EvidenceState::Known;
  }

  // ---- 9. delegation terms and withdrawals --------------------------------
  // The terms come from the constitution unless the member declared others for
  // the generation it presents. The latest declaration counts; two declarations
  // of the same instant grant only what both of them offer.
  facts.delegated_terms = facts.declaration.constitution.delegated;
  const Artifact* latest = nullptr;
  for (const Artifact* candidate : delegations) {
    if (candidate->envelope.issuer.member != member ||
        candidate->body.declaration.constitution.generation !=
            facts.current_identity.generation) {
      continue;
    }
    const Provenance& next = candidate->envelope.issuer;
    if (latest != nullptr) {
      const Provenance& held = latest->envelope.issuer;
      const bool same = held.epoch == next.epoch && held.incarnation == next.incarnation &&
                        held.issued_at == next.issued_at;
      if (same) {
        std::vector<DelegationTerms> both;
        for (const DelegationTerms& terms : facts.delegated_terms) {
          if (std::find(candidate->body.delegated_terms.begin(),
                        candidate->body.delegated_terms.end(),
                        terms) != candidate->body.delegated_terms.end()) {
            both.push_back(terms);
          }
        }
        facts.delegated_terms = std::move(both);
        continue;
      }
      const bool newer =
          held.epoch != next.epoch
              ? held.epoch < next.epoch
              : (held.incarnation != next.incarnation ? held.incarnation < next.incarnation
                                                      : held.issued_at < next.issued_at);
      if (!newer) {
        continue;
      }
    }
    latest = candidate;
    facts.delegated_terms = candidate->body.delegated_terms;
  }
  for (const Artifact* candidate : withdrawals) {
    if (candidate->envelope.issuer.member != member) {
      continue;
    }
    for (const ScopeGrant& grant : candidate->body.withdrawn_grants) {
      facts.withdrawn_grants.push_back(grant);
    }
  }
  canonicalize_grants(facts.withdrawn_grants);

  derivation.retained_local_authority = facts.declaration.constitution.retained;
  canonicalize_grants(derivation.retained_local_authority);
  return derivation;
}

}  // namespace fabric_federation
