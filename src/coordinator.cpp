// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
#include "fabric_federation/coordinator.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <system_error>
#include <thread>

#include "fabric_federation/json.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/protocol.hpp"
#include "fabric_federation/version.hpp"

namespace fabric_federation {

std::string_view to_string(SubmissionDisposition disposition) noexcept {
  switch (disposition) {
    case SubmissionDisposition::Applied:
      return "APPLIED";
    case SubmissionDisposition::Duplicate:
      return "DUPLICATE";
    case SubmissionDisposition::Rejected:
      return "REJECTED";
    case SubmissionDisposition::Invalid:
      return "INVALID";
  }
  return "INVALID";
}

namespace {

// Every coordinator-issued decision record gets an identifier derived from its
// content so that re-issuing the same decision is idempotent instead of
// creating a second record that disagrees with the first.
Digest decision_key(const FederationId& federation, ArtifactKind kind, const MemberId& subject,
                    Epoch epoch, Lineage lineage, const Digest& identity, const Digest& extra) {
  Writer writer;
  if (!writer.id16(federation.bytes()).ok() ||
      !writer.u16(static_cast<std::uint16_t>(kind)).ok() ||
      !writer.id16(subject.bytes()).ok() || !writer.u64(epoch.value()).ok() ||
      !writer.u64(lineage.value()).ok() || !writer.digest(identity).ok() ||
      !writer.digest(extra).ok()) {
    return Digest();
  }
  return writer.sha256();
}

// Runs a bounded encoder and returns the digest of what it wrote. Encoding
// failures are reported by returning the zero digest, which the callers reject.
template <class Fill>
Digest digest_of(Fill&& fill) {
  Writer writer;
  const Status status = fill(writer);
  if (!status.ok()) {
    return Digest();
  }
  return writer.sha256();
}

// Every coordinator-issued record gets an identifier derived from its content,
// so issuing the same decision twice produces the same identifier instead of a
// second record that disagrees with the first.
EvidenceId evidence_id_from(const FederationId& federation, const Digest& key) {
  const Digest digest = digest_of([&](Writer& writer) {
    Status status = writer.id16(federation.bytes());
    if (!status.ok()) {
      return status;
    }
    return writer.digest(key);
  });
  std::array<std::uint8_t, 16> bytes{};
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = digest.bytes()[i];
  }
  return EvidenceId::from_bytes(bytes);
}

Digest digest_of_parties(const std::vector<MemberId>& parties) {
  Writer writer;
  std::vector<MemberId> sorted = parties;
  std::sort(sorted.begin(), sorted.end());
  sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
  if (!writer.count(sorted.size(), kMaxMembers).ok()) {
    return Digest();
  }
  for (const MemberId& member : sorted) {
    if (!writer.id16(member.bytes()).ok()) {
      return Digest();
    }
  }
  return writer.sha256();
}

// The clock only moves forward, so it stays at its largest value instead of
// starting again at zero.
Tick tick_after(Tick tick) {
  return tick.value() == std::numeric_limits<std::uint64_t>::max() ? tick
                                                                   : Tick(tick.value() + 1u);
}

// A record that recovery cannot decode keeps the coordinator from ever starting
// again, so a value is read back once before it is written.
template <class T>
Status check_readable(const Writer& writer, std::string_view what) {
  auto decoded = decode_payload<T>(writer.span());
  if (!decoded.has_value()) {
    return Status::make(ErrorCode::InvalidArgument,
                        std::string(what) + " could not be read back from the journal: " +
                            decoded.status().to_string());
  }
  return Status::success();
}

// True when both records are the same decision of the coordinator. The content
// may differ in the tick and the text.
bool same_decision(const Artifact& a, const Artifact& b) {
  return a.envelope.issuer.member.is_nil() && b.envelope.issuer.member.is_nil() &&
         a.envelope.kind == b.envelope.kind && a.envelope.federation == b.envelope.federation &&
         a.envelope.subject == b.envelope.subject && a.body.epoch == b.body.epoch &&
         a.body.lineage == b.body.lineage && a.body.reason_code == b.body.reason_code &&
         a.body.declared_identity.constitution == b.body.declared_identity.constitution;
}

}  // namespace

struct FederationCoordinator::Impl {
  CoordinatorConfig config;
  ScopeCatalog catalog;
  FederationPolicy policy;
  // The policies that have been in force, the current one last. policy() hands
  // out references, so an entry is never changed or removed.
  std::list<FederationPolicy> policies;

  // Serialises start() and stop(). Taken before any other lock and never by a
  // worker or by the accept thread.
  std::mutex lifecycle_mutex;
  mutable std::mutex mutex;
  std::vector<Artifact> artifacts;
  std::map<LeaseId, AuthorityLease> leases;
  std::map<MemberId, MemberObservation> observations;
  std::vector<ReplayEntry> replay;
  Tick tick;
  Incarnation incarnation;
  std::uint64_t lease_sequence = 1;
  // Submissions that left no artefact behind. The derivation counts the others.
  std::uint64_t duplicate_artifacts = 0;
  std::uint64_t rejected_artifacts = 0;
  Journal journal;
  bool durable = false;
  std::string recovery_detail;
  std::vector<RecoveryDiagnostic> recovery_diagnostics;
  bool bootstrapped = false;

  // ---- server side --------------------------------------------------------
  Listener listener;
  std::thread accept_thread;
  std::vector<std::thread> workers;
  std::deque<std::shared_ptr<Socket>> queue;
  std::mutex queue_mutex;
  std::condition_variable queue_cv;
  // Connections a worker is serving right now. Guarded by queue_mutex.
  std::size_t active_connections = 0;
  std::mutex sockets_mutex;
  std::vector<std::weak_ptr<Socket>> active_sockets;
  std::atomic<bool> stopping{false};
  std::atomic<bool> started{false};
  std::atomic<std::uint64_t> connections_accepted{0};
  std::atomic<std::uint64_t> protocol_errors{0};

  // ---- helpers (all require mutex to be held unless stated otherwise) -----
  // Advances the logical clock and returns the tick the caller should stamp on
  // the record it is about to write. Callers that only need the advance may
  // ignore the result.
  Tick next_tick_locked() {
    const Tick issued = tick;
    tick = tick_after(tick);
    return issued;
  }
  // Record count at which the journal is compacted next.
  std::size_t journal_compact_at = JournalOptions{}.max_records / 2;
  // Record count at which a full journal was last found impossible to compact.
  std::size_t journal_full_at = 0;
  [[nodiscard]] Status journal_append(JournalRecordType type, const Writer& writer);
  [[nodiscard]] Status compact_journal_locked();
  [[nodiscard]] Result<FederationState> derive_locked() const;
  [[nodiscard]] Result<SubmissionOutcome> admit_locked(const Artifact& artifact);
  [[nodiscard]] Status record_decision_locked(Artifact artifact, std::vector<Artifact>& issued);
  void decide_locked(std::vector<Artifact>& issued);
  const FederationPolicy& policy_in_force_locked(const FederationState& state);
  [[nodiscard]] LeaseId ended_lease_locked(const MemberIdentity* holder, Epoch epoch,
                                           Tick now) const;
  [[nodiscard]] Status load_journal();
  [[nodiscard]] Status ensure_genesis();
};

Status FederationCoordinator::Impl::journal_append(JournalRecordType type, const Writer& writer) {
  if (!durable) {
    return Status::success();
  }
  if (journal.recovery().record_count >= journal_compact_at) {
    // A failed compaction leaves the journal as it was; the append below
    // reports whether the record itself could be written.
    const Status compacted = compact_journal_locked();
    (void)compacted;
  }
  Status appended = journal.append(type, writer.span());
  if (appended.code() == ErrorCode::CapacityExceeded &&
      journal_full_at != journal.recovery().record_count) {
    // The size bound can be reached long before the record count that starts a
    // compaction. The attempt is not repeated while the journal stays the same.
    journal_full_at = journal.recovery().record_count;
    if (compact_journal_locked().ok()) {
      appended = journal.append(type, writer.span());
      if (appended.ok()) {
        journal_full_at = 0;
      }
    }
  }
  return appended;
}

// Every advance of the logical clock, every start of the coordinator and every
// reachability report appends a record, and recovery only uses the latest of
// each. Left alone they fill the journal to its record bound, after which
// nothing can be recorded and the journal is refused on the next start.
// Compaction rewrites the journal with those records collapsed to their current
// value. Every other record is kept as it is, in its original order.
Status FederationCoordinator::Impl::compact_journal_locked() {
  const std::size_t bound = JournalOptions{}.max_records;
  const std::size_t before = journal.recovery().record_count;
  // Whatever happens below, the next attempt waits for the journal to grow.
  journal_compact_at = before + bound / 8;
  auto loaded = journal.load(bound, kMaxJournalRecordBytes);
  if (!loaded.has_value()) {
    return loaded.status();
  }
  std::vector<JournalRecord> kept;
  kept.reserve(loaded.value().size());
  // The observations come first: recovery advances the clock by one for each of
  // them, and in front of the other records that never passes the current tick.
  for (const auto& entry : observations) {
    Writer writer;
    const Status encoded = entry.second.encode(writer);
    if (!encoded.ok()) {
      return encoded;
    }
    JournalRecord record;
    record.type = JournalRecordType::PartitionObservation;
    record.payload.assign(writer.span().begin(), writer.span().end());
    kept.push_back(std::move(record));
  }
  for (JournalRecord& record : loaded.value()) {
    if (record.type == JournalRecordType::TickHighWater ||
        record.type == JournalRecordType::CoordinatorIncarnation ||
        record.type == JournalRecordType::PartitionObservation) {
      continue;
    }
    if (record.type == JournalRecordType::Lease ||
        record.type == JournalRecordType::LeaseRevocation) {
      // Both start with the lease identifier. A lease that made room for a newer
      // one is not part of the state any more.
      Reader reader(std::span<const std::byte>(record.payload.data(), record.payload.size()));
      auto id = reader.id16();
      if (id.has_value() && leases.find(LeaseId::from_bytes(id.value())) == leases.end()) {
        continue;
      }
    }
    kept.push_back(std::move(record));
  }
  {
    Writer writer;
    const Status encoded = writer.u64(tick.value());
    if (!encoded.ok()) {
      return encoded;
    }
    JournalRecord record;
    record.type = JournalRecordType::TickHighWater;
    record.payload.assign(writer.span().begin(), writer.span().end());
    kept.push_back(std::move(record));
  }
  {
    Writer writer;
    const Status encoded = writer.u64(incarnation.value());
    if (!encoded.ok()) {
      return encoded;
    }
    JournalRecord record;
    record.type = JournalRecordType::CoordinatorIncarnation;
    record.payload.assign(writer.span().begin(), writer.span().end());
    kept.push_back(std::move(record));
  }
  if (kept.size() >= before) {
    return Status::success();  // nothing to gain
  }
  const Status compacted = journal.compact(kept);
  if (compacted.ok()) {
    journal_compact_at = std::max(bound / 2, journal.recovery().record_count + bound / 8);
  }
  return compacted;
}

Result<FederationState> FederationCoordinator::Impl::derive_locked() const {
  DerivationInputs inputs;
  inputs.federation = config.federation;
  inputs.coordinator = config.node;
  inputs.coordinator_incarnation = incarnation;
  inputs.logical_time = tick;
  inputs.policy = &policy;
  inputs.catalog = &catalog;
  inputs.artifacts = artifacts;
  inputs.replay_ledger = replay;
  inputs.recovery = recovery_diagnostics;
  inputs.observations.reserve(observations.size());
  for (const auto& entry : observations) {
    inputs.observations.push_back(entry.second);
  }
  inputs.leases.reserve(leases.size());
  for (const auto& entry : leases) {
    inputs.leases.push_back(entry.second);
  }
  auto derived = derive_state(inputs);
  if (!derived.has_value()) {
    return derived.status();
  }
  return derived.value().state;
}

// The policy the state was derived with: the newest policy record, otherwise the
// genesis policy, otherwise the configured one. Decisions have to apply the
// same one, or they contradict the policy digest the state reports.
const FederationPolicy& FederationCoordinator::Impl::policy_in_force_locked(
    const FederationState& state) {
  if (policies.back().digest() == state.policy_digest) {
    return policies.back();
  }
  for (auto known = policies.begin(); known != policies.end(); ++known) {
    if (known->digest() == state.policy_digest) {
      policies.splice(policies.end(), policies, known);
      return policies.back();
    }
  }
  for (const Artifact& artifact : artifacts) {
    const FederationPolicy* candidate = nullptr;
    if (artifact.envelope.kind == ArtifactKind::PolicyUpdate) {
      candidate = &artifact.body.policy;
    } else if (artifact.envelope.kind == ArtifactKind::FederationGenesis) {
      candidate = &artifact.body.genesis.policy;
    }
    if (candidate != nullptr && candidate->digest() == state.policy_digest) {
      policies.push_back(*candidate);
      return policies.back();
    }
  }
  return policies.back();
}

// The oldest lease that can no longer be spent, or a nil identifier when every
// lease is live. With a holder, only leases of that member are considered.
LeaseId FederationCoordinator::Impl::ended_lease_locked(const MemberIdentity* holder, Epoch epoch,
                                                        Tick now) const {
  const AuthorityLease* oldest = nullptr;
  for (const auto& entry : leases) {
    const AuthorityLease& lease = entry.second;
    if (holder != nullptr && lease.holder.member != holder->member) {
      continue;
    }
    if (evaluate_lease(lease, epoch, incarnation, now).state == LeaseState::Valid &&
        (holder == nullptr || lease.holder == *holder)) {
      continue;
    }
    if (oldest == nullptr || lease.issued_at < oldest->issued_at) {
      oldest = &lease;
    }
  }
  return oldest == nullptr ? LeaseId() : oldest->id;
}

Status FederationCoordinator::Impl::load_journal() {
  if (config.journal_path.empty()) {
    durable = false;
    recovery_detail = "no journal configured: state does not survive a restart";
    return Status::success();
  }
  std::error_code unknown;
  const bool fresh = !std::filesystem::exists(config.journal_path, unknown);
  auto opened = Journal::open(config.journal_path, JournalOpenMode::OpenOrCreateReadWrite);
  if (!opened.has_value()) {
    return opened.status();
  }
  journal = std::move(opened.value());
  durable = true;
  recovery_detail =
      std::string(to_string(journal.recovery().outcome)) + ": " + journal.recovery().detail;
  recovery_diagnostics = journal.recovery().diagnostics;
  if (!journal.recovery().writable) {
    return Status::make(ErrorCode::Refused,
                        "recovered journal is not writable: " + journal.recovery().detail);
  }
  auto records = journal.load(kMaxArtifacts * 4u, kMaxJournalRecordBytes);
  if (!records.has_value()) {
    return records.status();
  }
  struct Revocation {
    ReasonCode reason = ReasonCode::EvidenceUnknown;
    std::string detail;
    Tick at;
  };
  std::map<LeaseId, Revocation> revocations;
  std::uint64_t highest_incarnation = 0;
  std::uint64_t highest_lease_sequence = 0;
  // The clock moves with the history: every operation that advanced it left the
  // record that is read here, some of them without a tick of their own.
  Tick clock = config.initial_tick;
  bool federation_known = false;
  // The first record that names a federation tells whose history this is.
  const auto belongs_here = [&](const FederationId& named) {
    const bool mine = federation_known || named == config.federation;
    federation_known = true;
    return mine;
  };
  const auto foreign = [](const FederationId& named) {
    return Status::make(ErrorCode::Refused,
                        "the journal holds the history of federation " + named.to_string());
  };
  for (const JournalRecord& record : records.value()) {
    Reader reader(std::span<const std::byte>(record.payload.data(), record.payload.size()));
    switch (record.type) {
      case JournalRecordType::Artifact:
      case JournalRecordType::FederationGenesis: {
        auto artifact = Artifact::decode(reader);
        if (!artifact.has_value()) {
          return Status::make(ErrorCode::Corrupt,
                              "journal holds an artefact that cannot be decoded: " +
                                  artifact.status().to_string());
        }
        if (!belongs_here(artifact.value().envelope.federation)) {
          return foreign(artifact.value().envelope.federation);
        }
        if (artifact.value().envelope.issuer.member.is_nil()) {
          const ArtifactKind kind = artifact.value().envelope.kind;
          const bool advanced = kind == ArtifactKind::MembershipFence ||
                                kind == ArtifactKind::MembershipRetirement ||
                                kind == ArtifactKind::EpochAdvance ||
                                kind == ArtifactKind::ReconciliationComplete;
          const Tick stamped = artifact.value().body.logical_time;
          clock = std::max(clock, advanced ? tick_after(stamped) : stamped);
        }
        artifacts.push_back(std::move(artifact.value()));
        break;
      }
      case JournalRecordType::Lease: {
        auto lease = AuthorityLease::decode(reader);
        if (!lease.has_value()) {
          return Status::make(ErrorCode::Corrupt, "journal holds a lease that cannot be decoded: " +
                                                      lease.status().to_string());
        }
        if (!belongs_here(lease.value().federation)) {
          return foreign(lease.value().federation);
        }
        highest_lease_sequence = std::max(highest_lease_sequence, record.sequence);
        clock = std::max(clock, tick_after(lease.value().issued_at));
        leases[lease.value().id] = std::move(lease.value());
        break;
      }
      case JournalRecordType::LeaseRevocation: {
        auto id = reader.id16();
        if (!id.has_value()) {
          return id.status();
        }
        auto reason = reader.u16();
        if (!reason.has_value()) {
          return reason.status();
        }
        auto detail = reader.text(kMaxTextLength);
        if (!detail.has_value()) {
          return detail.status();
        }
        Revocation& revocation = revocations[LeaseId::from_bytes(id.value())];
        // Earlier versions took any number for a reason.
        revocation.reason = reason.value() > static_cast<std::uint16_t>(ReasonCode::MaxReasonCode)
                                ? ReasonCode::EvidenceUnknown
                                : static_cast<ReasonCode>(reason.value());
        revocation.detail = std::move(detail.value());
        revocation.at = clock;
        clock = tick_after(clock);
        break;
      }
      case JournalRecordType::RequestDecision: {
        auto decision = AuthorityDecision::decode(reader);
        if (!decision.has_value()) {
          return Status::make(ErrorCode::Corrupt,
                              "journal holds a decision that cannot be decoded: " +
                                  decision.status().to_string());
        }
        ReplayEntry entry;
        entry.request = decision.value().request;
        entry.decision = decision.value().digest();
        entry.decided_at = decision.value().decided_at;
        if (replay.size() >= kMaxReplayEntries) {
          return Status::make(ErrorCode::BoundsExceeded,
                              "journal holds more decided requests than the replay ledger");
        }
        replay.push_back(entry);
        clock = std::max(clock, tick_after(decision.value().decided_at));
        break;
      }
      case JournalRecordType::CoordinatorIncarnation: {
        auto value = reader.u64();
        if (!value.has_value()) {
          return value.status();
        }
        highest_incarnation = std::max(highest_incarnation, value.value());
        break;
      }
      case JournalRecordType::TickHighWater: {
        auto value = reader.u64();
        if (!value.has_value()) {
          return value.status();
        }
        clock = std::max(clock, Tick(value.value()));
        break;
      }
      case JournalRecordType::PartitionObservation: {
        auto observation = MemberObservation::decode(reader);
        if (!observation.has_value()) {
          return Status::make(ErrorCode::Corrupt,
                              "journal holds an observation that cannot be decoded: " +
                                  observation.status().to_string());
        }
        observations[observation.value().observer] = std::move(observation.value());
        clock = tick_after(clock);
        break;
      }
      case JournalRecordType::Policy: {
        auto restored = FederationPolicy::decode(reader);
        if (!restored.has_value()) {
          return Status::make(ErrorCode::Corrupt, "journal holds a policy that cannot be decoded: " +
                                                      restored.status().to_string());
        }
        if (restored.value().generation > policy.generation) {
          policy = std::move(restored.value());
        }
        break;
      }
      case JournalRecordType::FederationIdentity:
      case JournalRecordType::EpochState:
        continue;
    }
    if (!reader.expect_end().ok()) {
      return Status::make(ErrorCode::Corrupt, "journal holds a record with trailing bytes");
    }
  }
  for (const auto& entry : revocations) {
    auto found = leases.find(entry.first);
    if (found == leases.end()) {
      // A durable revocation whose lease is absent means the recovered history
      // is not self-consistent. It is refused rather than ignored.
      return Status::make(ErrorCode::Corrupt,
                          "journal holds a revocation for a lease that is not in the history");
    }
    found->second.revoked = true;
    found->second.revoked_at = entry.second.at;
    found->second.revoke_reason = entry.second.reason;
    found->second.revoke_detail = entry.second.detail;
  }
  tick = clock;
  // A restart always runs a fresh incarnation, so every lease issued by the
  // previous incarnation becomes historical evidence (LeaseState::StaleIssuer)
  // rather than live authority.
  incarnation = Incarnation(highest_incarnation + 1u);
  lease_sequence = highest_lease_sequence + 1u;
  // Every recovered lease has ended with its issuer. The oldest ones beyond the
  // bounds are the ones that had already made room for newer leases.
  std::map<MemberId, std::vector<const AuthorityLease*>> held;
  for (const auto& entry : leases) {
    held[entry.second.holder.member].push_back(&entry.second);
  }
  std::vector<LeaseId> replaced;
  for (auto& entry : held) {
    if (entry.second.size() <= kMaxLeasesPerMember) {
      continue;
    }
    std::stable_sort(entry.second.begin(), entry.second.end(),
                     [](const AuthorityLease* a, const AuthorityLease* b) {
                       return a->issued_at < b->issued_at;
                     });
    for (std::size_t i = 0; i + kMaxLeasesPerMember < entry.second.size(); ++i) {
      replaced.push_back(entry.second[i]->id);
    }
  }
  for (const LeaseId& id : replaced) {
    leases.erase(id);
  }
  while (leases.size() > kMaxLeases) {
    leases.erase(ended_lease_locked(nullptr, Epoch(), tick));
  }
  if (fresh) {
    recovery_detail = "fresh journal created";
  }
  if (journal.recovery().record_count >= journal_compact_at) {
    const Status compacted = compact_journal_locked();
    (void)compacted;
  }
  Writer writer;
  if (!writer.u64(incarnation.value()).ok()) {
    return Status::make(ErrorCode::Internal, "incarnation cannot be encoded");
  }
  return journal_append(JournalRecordType::CoordinatorIncarnation, writer);
}

Status FederationCoordinator::Impl::ensure_genesis() {
  for (const Artifact& artifact : artifacts) {
    if (artifact.envelope.kind == ArtifactKind::FederationGenesis) {
      bootstrapped = true;
      return Status::success();
    }
  }
  if (!config.bootstrap) {
    return Status::success();
  }
  if (config.founder.constitution.member.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument,
                        "bootstrap requires a founder with a member identity");
  }
  ArtifactBody body;
  body.genesis.federation = config.federation;
  body.genesis.coordinator = config.node;
  body.genesis.founder = config.founder;
  body.genesis.founder_grants = config.founder_grants;
  canonicalize_grants(body.genesis.founder_grants);
  body.genesis.policy = policy;
  body.genesis.description = config.description;
  body.genesis.created_at = tick;
  body.lineage = Lineage(0);
  body.epoch = Epoch(1);
  body.policy_generation = policy.generation;
  body.policy_digest = policy.digest();
  body.logical_time = tick;

  ArtifactEnvelope envelope;
  envelope.kind = ArtifactKind::FederationGenesis;
  envelope.federation = config.federation;
  envelope.subject = config.founder.constitution.member;
  envelope.issuer.node = config.node;
  envelope.issuer.epoch = Epoch(1);
  envelope.issuer.issued_at = tick;
  const Digest key = decision_key(config.federation, ArtifactKind::FederationGenesis,
                                  envelope.subject, Epoch(1), Lineage(0),
                                  body.genesis.founder.constitution.digest(), Digest());
  envelope.evidence = evidence_id_from(config.federation, key);

  Artifact genesis = Artifact::make(std::move(envelope), std::move(body));
  const Status status = genesis.validate(catalog);
  if (!status.ok()) {
    return status;
  }
  artifacts.push_back(genesis);
  bootstrapped = true;
  Writer writer;
  Status encoded = genesis.encode(writer);
  if (!encoded.ok()) {
    return encoded;
  }
  return journal_append(JournalRecordType::Artifact, writer);
}

Status FederationCoordinator::Impl::record_decision_locked(Artifact artifact,
                                                           std::vector<Artifact>& issued) {
  const Status status = artifact.validate(catalog);
  if (!status.ok()) {
    return status;
  }
  for (;;) {
    const Artifact* present = nullptr;
    std::size_t copies = 0;
    for (const Artifact& existing : artifacts) {
      if (existing.envelope.evidence == artifact.envelope.evidence) {
        present = &existing;
        ++copies;
      }
    }
    if (copies == 0) {
      break;
    }
    if (copies == 1 && same_decision(*present, artifact)) {
      return Status::success();
    }
    // The identifier can be predicted, and something else was submitted under
    // it. The decision still has to take effect, so it takes the next one.
    const Digest next = digest_of(
        [&](Writer& writer) { return writer.id16(artifact.envelope.evidence.bytes()); });
    artifact.envelope.evidence = evidence_id_from(config.federation, next);
  }
  // Fencing always succeeds, so a fence is recorded beyond the bound as well.
  if (artifacts.size() >= kMaxArtifacts &&
      artifact.envelope.kind != ArtifactKind::MembershipFence) {
    return Status::make(ErrorCode::CapacityExceeded,
                        "the evidence set has reached its configured bound");
  }
  Writer writer;
  Status encoded = artifact.encode(writer);
  if (encoded.ok()) {
    encoded = check_readable<Artifact>(writer, "the decision record");
  }
  if (!encoded.ok()) {
    return encoded;
  }
  const Status appended = journal_append(JournalRecordType::Artifact, writer);
  if (!appended.ok()) {
    return appended;
  }
  artifacts.push_back(artifact);
  issued.push_back(artifact);
  return Status::success();
}

void FederationCoordinator::Impl::decide_locked(std::vector<Artifact>& issued) {
  // Bounded: each pass can only add decision records for members that do not
  // already have one, and the member set is bounded.
  for (std::size_t pass = 0; pass < kMaxMembers + 2; ++pass) {
    auto derived = derive_locked();
    if (!derived.has_value()) {
      return;
    }
    const FederationState state = std::move(derived.value());
    const FederationPolicy& in_force = policy_in_force_locked(state);

    std::vector<MemberId> bootstrap_members;
    for (const Artifact& artifact : artifacts) {
      if (artifact.envelope.kind == ArtifactKind::FederationGenesis) {
        bootstrap_members.push_back(artifact.body.genesis.founder.constitution.member);
      }
    }
    std::vector<MemberId> active_members;
    for (const MemberState& member : state.members) {
      if (lifecycle_holds_federation_authority(member.lifecycle)) {
        active_members.push_back(member.member);
      }
    }

    // One pass over the evidence set builds the per-member view. Scanning the
    // whole set once per member per pass made this quadratic in the size of the
    // federation, which showed up as minutes of runtime under an instrumented
    // build.
    std::map<MemberId, std::vector<Artifact>> by_subject;
    for (const Artifact& artifact : artifacts) {
      if (!artifact.envelope.subject.is_nil()) {
        by_subject[artifact.envelope.subject].push_back(artifact);
      }
    }

    std::vector<Artifact> batch;
    for (const MemberState& member : state.members) {
      const auto bucket = by_subject.find(member.member);
      const std::vector<Artifact> for_member =
          bucket == by_subject.end() ? std::vector<Artifact>{} : bucket->second;
      MembershipContext context;
      context.federation = config.federation;
      context.current_epoch = state.epoch;
      context.now = tick;
      context.policy = &in_force;
      context.catalog = &catalog;
      context.partition = state.partition;
      context.reconciling = state.reconciling;
      context.established_members = active_members;
      context.bootstrap_members = bootstrap_members;
      for (const Artifact& artifact : artifacts) {
        if (artifact.envelope.kind == ArtifactKind::FederationGenesis) {
          context.bootstrap_declarations.push_back(artifact.body.genesis.founder);
        }
      }
      const MembershipDerivation derivation =
          derive_membership(member.member, for_member, context);

      ArtifactEnvelope envelope;
      envelope.federation = config.federation;
      envelope.subject = member.member;
      envelope.issuer.node = config.node;
      envelope.issuer.epoch = state.epoch;
      envelope.issuer.issued_at = tick;

      // The admission is derived from the evidence. The record is the audit entry
      // of the constitution that was admitted, one for each of them.
      const bool admitted = derivation.lifecycle == MemberLifecycleState::Admitted ||
                            derivation.lifecycle == MemberLifecycleState::Active ||
                            derivation.lifecycle == MemberLifecycleState::Degraded;
      const Artifact* proposal = nullptr;
      bool admission_recorded = false;
      for (const Artifact& artifact : for_member) {
        if (artifact.body.lineage != derivation.facts.lineage) {
          continue;
        }
        if (artifact.envelope.kind == ArtifactKind::MembershipAdmission &&
            artifact.envelope.issuer.member.is_nil() &&
            artifact.body.declared_identity.constitution ==
                derivation.facts.admitted_identity.constitution) {
          admission_recorded = true;
        }
        // The proposal the member was admitted on: the one that names the admitted
        // constitution, by lowest evidence identifier, and never a self-proposal.
        // A later one that nobody consented to has other parties.
        if (artifact.envelope.kind != ArtifactKind::MembershipProposal ||
            artifact.envelope.issuer.member == member.member ||
            artifact.body.declaration.constitution.digest() !=
                derivation.facts.admitted_identity.constitution) {
          continue;
        }
        if (proposal == nullptr || artifact.envelope.evidence < proposal->envelope.evidence) {
          proposal = &artifact;
        }
      }
      if (admitted && !admission_recorded && proposal != nullptr) {
        const MultiPartyAssessment multi =
            assess_multi_party(member.member, proposal->envelope.issuer.member, true,
                               derivation.facts.endorsers, in_force, false);
        ArtifactBody body;
        body.declared_identity = derivation.facts.admitted_identity;
        body.epoch = state.epoch;
        body.lineage = derivation.facts.lineage;
        body.parties = multi.parties;
        body.required_endorsements = in_force.required_endorsements();
        body.required_distinct_parties = in_force.required_distinct_parties();
        body.outcome = Outcome::Granted;
        body.reason_code = ReasonCode::MultiPartySatisfied;
        body.reason_text = "admitted by policy: " + std::to_string(multi.distinct_parties) +
                           " distinct parties, " + std::to_string(multi.endorsements) +
                           " third-party endorsement(s)";
        body.policy_generation = state.policy_generation;
        body.policy_digest = state.policy_digest;
        body.logical_time = tick;
        ArtifactEnvelope admission = envelope;
        admission.kind = ArtifactKind::MembershipAdmission;
        // The lineage is part of the key: a member that left and rejoined has a
        // fresh lineage and must receive a fresh decision record rather than
        // inheriting the one from the previous lineage.
        const Digest key =
            decision_key(config.federation, ArtifactKind::MembershipAdmission, member.member,
                         state.epoch, body.lineage, body.declared_identity.constitution,
                         digest_of_parties(body.parties));
        admission.evidence = evidence_id_from(config.federation, key);
        batch.push_back(Artifact::make(std::move(admission), std::move(body)));
      }

      // A member whose activation belongs to an earlier epoch is re-activated
      // once it has re-attested at the current epoch. Re-attestation is the
      // member declaring its identity; the consent on record already covers
      // that constitution digest, so no new acceptance is required.
      const bool needs_reactivation =
          derivation.lifecycle == MemberLifecycleState::Admitted ||
          (derivation.lifecycle == MemberLifecycleState::Degraded &&
           derivation.facts.has_reattestation && !derivation.facts.activation_at_current_epoch);
      if (needs_reactivation) {
        ArtifactBody body;
        body.declared_identity = derivation.facts.current_identity;
        body.epoch = state.epoch;
        body.lineage = derivation.facts.lineage;
        body.outcome = Outcome::Granted;
        body.reason_code = ReasonCode::MembershipActive;
        body.reason_text = "activated at epoch " + std::to_string(state.epoch.value());
        body.policy_generation = state.policy_generation;
        body.policy_digest = state.policy_digest;
        body.logical_time = tick;
        ArtifactEnvelope activation = envelope;
        activation.kind = ArtifactKind::MembershipActivation;
        const Digest key = decision_key(config.federation, ArtifactKind::MembershipActivation,
                                        member.member, state.epoch, body.lineage,
                                        body.declared_identity.constitution, state.policy_digest);
        activation.evidence = evidence_id_from(config.federation, key);
        batch.push_back(Artifact::make(std::move(activation), std::move(body)));
        continue;
      }
    }

    if (batch.empty()) {
      return;
    }
    // Only a record that was written is progress. A decision that is already on
    // record can still look due when the evidence does not allow more.
    const std::size_t recorded = issued.size();
    for (Artifact& artifact : batch) {
      const Status status = record_decision_locked(std::move(artifact), issued);
      (void)status;
    }
    if (issued.size() == recorded) {
      return;
    }
  }
}

Result<SubmissionOutcome> FederationCoordinator::Impl::admit_locked(const Artifact& artifact) {
  SubmissionOutcome outcome;
  outcome.artifact_digest = artifact.digest();

  const Status validation = artifact.validate(catalog);
  if (!validation.ok()) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Invalid;
    outcome.reason = ReasonCode::ArtifactMalformed;
    outcome.detail = validation.to_string();
    return outcome;
  }
  if (artifact.envelope.federation != config.federation) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Rejected;
    outcome.reason = ReasonCode::FederationIdentityMismatch;
    outcome.detail = "artefact belongs to federation " + artifact.envelope.federation.to_string();
    return outcome;
  }

  bool same_present = false;
  bool conflicting_present = false;
  bool decision_present = false;
  std::size_t of_subject = 0;
  for (const Artifact& existing : artifacts) {
    if (existing.envelope.subject == artifact.envelope.subject) {
      ++of_subject;
    }
    if (existing.envelope.evidence != artifact.envelope.evidence) {
      continue;
    }
    if (existing.digest() == outcome.artifact_digest) {
      same_present = true;
    } else {
      conflicting_present = true;
      decision_present = decision_present || existing.envelope.issuer.member.is_nil();
    }
  }
  if (same_present) {
    ++duplicate_artifacts;
    outcome.disposition = SubmissionDisposition::Duplicate;
    outcome.reason = ReasonCode::EvidenceDuplicateIdentical;
    outcome.detail = "identical evidence was already accepted; applying it again changes nothing";
    auto derived = derive_locked();
    if (derived.has_value()) {
      outcome.state_digest = derived.value().digest();
      outcome.artifact_count = derived.value().artifact_count;
    }
    return outcome;
  }

  // A decision of the coordinator is not a claim that a second copy can put in
  // doubt. Quarantining it would lift a fence or take the epoch back.
  if (decision_present) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Rejected;
    outcome.reason = ReasonCode::EvidenceDuplicateConflicting;
    outcome.detail = "evidence " + artifact.envelope.evidence.to_string() +
                     " identifies a record of the coordinator, which stays in force";
    return outcome;
  }
  std::string_view limit;
  if (artifacts.size() >= kMaxArtifacts) {
    limit = "the evidence set has reached its configured bound";
  } else if (!artifact.envelope.subject.is_nil() && of_subject >= kMaxArtifactsPerMember) {
    limit = "the evidence about this member has reached its configured bound";
  } else if (!artifact.envelope.subject.is_nil() && of_subject == 0) {
    // One member more than the bound and no state can be derived any more.
    std::set<MemberId> subjects;
    for (const Artifact& existing : artifacts) {
      if (!existing.envelope.subject.is_nil()) {
        subjects.insert(existing.envelope.subject);
      }
    }
    if (subjects.size() >= kMaxMembers) {
      limit = "the federation has reached its configured bound of members";
    }
  }
  if (!limit.empty()) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Rejected;
    outcome.reason = ReasonCode::LimitExceeded;
    outcome.detail = std::string(limit);
    return outcome;
  }

  // The artefact is recorded either way: when its identifier was already used
  // with different content, the derivation quarantines both copies and records
  // the disagreement rather than picking a winner.
  Writer writer;
  Status encoded = artifact.encode(writer);
  if (encoded.ok()) {
    encoded = check_readable<Artifact>(writer, "the artefact");
  }
  if (!encoded.ok()) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Invalid;
    outcome.reason = ReasonCode::ArtifactMalformed;
    outcome.detail = encoded.to_string();
    return outcome;
  }
  const Status appended = journal_append(JournalRecordType::Artifact, writer);
  if (!appended.ok()) {
    ++rejected_artifacts;
    outcome.disposition = SubmissionDisposition::Rejected;
    outcome.reason = ReasonCode::LimitExceeded;
    outcome.detail = "the artefact could not be persisted: " + appended.to_string();
    return outcome;
  }
  artifacts.push_back(artifact);
  if (artifact.envelope.issuer.member.is_nil()) {
    // Records of a coordinator drive the derived clock, so this one follows.
    tick = std::max(tick, artifact.body.logical_time);
  }

  if (conflicting_present) {
    outcome.disposition = SubmissionDisposition::Rejected;
    outcome.reason = ReasonCode::EvidenceDuplicateConflicting;
    outcome.detail = "evidence " + artifact.envelope.evidence.to_string() +
                     " was already used with different content; both copies are quarantined";
  } else {
    outcome.disposition = SubmissionDisposition::Applied;
    outcome.reason = ReasonCode::ArtifactAccepted;
    outcome.detail = "evidence accepted";
  }

  decide_locked(outcome.issued);
  auto derived = derive_locked();
  if (derived.has_value()) {
    outcome.state_digest = derived.value().digest();
    outcome.artifact_count = derived.value().artifact_count;
  }
  return outcome;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

FederationCoordinator::FederationCoordinator() : impl_(new Impl()) {}

FederationCoordinator::~FederationCoordinator() {
  const Status status = stop();
  (void)status;
}

Result<std::unique_ptr<FederationCoordinator>> FederationCoordinator::create(
    const CoordinatorConfig& config) {
  if (config.federation.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "a coordinator requires a federation identity");
  }
  if (config.node.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "a coordinator requires a node identity");
  }
  const Status validation = validate_policy(config.policy);
  if (!validation.ok()) {
    return Status::make(ErrorCode::InvalidArgument,
                        "the configured policy is not valid: " + validation.to_string());
  }
  if (config.worker_threads == 0 || config.worker_threads > 64) {
    return Status::make(ErrorCode::OutOfRange, "worker thread count is out of range");
  }
  if (config.max_connections == 0 || config.max_connections > kMaxConnections) {
    return Status::make(ErrorCode::OutOfRange, "connection bound is out of range");
  }

  std::unique_ptr<FederationCoordinator> coordinator(new FederationCoordinator());
  Impl& impl = *coordinator->impl_;
  impl.config = config;
  impl.policy = config.policy;
  impl.policies.push_back(config.policy);
  impl.catalog = ScopeCatalog::builtin();
  impl.tick = config.initial_tick;
  impl.incarnation = Incarnation(1);

  Status status = impl.load_journal();
  if (!status.ok()) {
    return status;
  }
  status = impl.ensure_genesis();
  if (!status.ok()) {
    return status;
  }
  // Bootstrap produces the founder's activation record, so a freshly created
  // federation already has an active founder.
  std::vector<Artifact> issued;
  impl.decide_locked(issued);
  return coordinator;
}

Status FederationCoordinator::start() {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lifecycle(impl.lifecycle_mutex);
  if (impl.started.load(std::memory_order_acquire)) {
    return Status::make(ErrorCode::AlreadyExists, "the coordinator is already running");
  }
  bool closed = false;
  {
    std::lock_guard<std::mutex> lock(impl.mutex);
    closed = impl.durable && !impl.journal.is_open();
  }
  if (closed) {
    // stop() closed the journal. Starting again is a restart: the history is
    // recovered from the file, under a fresh incarnation.
    auto recovered = create(impl.config);
    if (!recovered.has_value()) {
      return recovered.status();
    }
    Impl& fresh = *recovered.value()->impl_;
    std::lock_guard<std::mutex> lock(impl.mutex);
    impl.artifacts = std::move(fresh.artifacts);
    impl.leases = std::move(fresh.leases);
    impl.observations = std::move(fresh.observations);
    impl.replay = std::move(fresh.replay);
    impl.tick = std::max(impl.tick, fresh.tick);
    impl.incarnation = fresh.incarnation;
    impl.lease_sequence = fresh.lease_sequence;
    impl.policies.push_back(fresh.policies.back());
    impl.journal = std::move(fresh.journal);
    impl.journal_compact_at = fresh.journal_compact_at;
    impl.journal_full_at = fresh.journal_full_at;
    impl.recovery_detail = std::move(fresh.recovery_detail);
    impl.recovery_diagnostics = std::move(fresh.recovery_diagnostics);
  }
  if (impl.config.listen) {
    auto listener = Listener::bind_loopback(impl.config.listen_port, impl.config.max_connections);
    if (!listener.has_value()) {
      return listener.status();
    }
    impl.listener = std::move(listener.value());
  }
  impl.stopping.store(false, std::memory_order_release);
  if (impl.config.listen) {
    // The accept thread adds workers as connections arrive, so the initial ones
    // are in place before it starts.
    impl.workers.reserve(impl.config.max_connections);
    for (std::size_t i = 0; i < impl.config.worker_threads; ++i) {
      impl.workers.emplace_back([this] { worker_loop(); });
    }
    impl.accept_thread = std::thread([this] { accept_loop(); });
  }
  impl.started.store(true, std::memory_order_release);
  return Status::success();
}

Status FederationCoordinator::stop() {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lifecycle(impl.lifecycle_mutex);
  if (!impl.started.exchange(false, std::memory_order_acq_rel)) {
    // Even when never started, a journal may be open and must be closed.
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (impl.journal.is_open()) {
      return impl.journal.close();
    }
    return Status::success();
  }
  impl.stopping.store(true, std::memory_order_release);
  const Status closed = impl.listener.close();
  (void)closed;
  if (impl.accept_thread.joinable()) {
    impl.accept_thread.join();
  }
  // Wake the workers, then shut down the sockets they own so that a worker
  // blocked in a read returns instead of waiting forever. No lock is held
  // while the sockets are shut down and no thread is joined while holding the
  // state mutex.
  // A worker tests the stop flag under queue_mutex before it waits. Passing
  // through that mutex after the flag is set keeps the notification from
  // falling between a worker's test and its wait, where it was lost and the
  // worker was joined forever.
  { std::lock_guard<std::mutex> queue_lock(impl.queue_mutex); }
  impl.queue_cv.notify_all();
  shutdown_connections();
  impl.queue_cv.notify_all();
  for (std::thread& worker : impl.workers) {
    if (worker.joinable()) {
      worker.join();
    }
  }
  impl.workers.clear();
  {
    std::lock_guard<std::mutex> lock(impl.queue_mutex);
    impl.queue.clear();
  }
  std::lock_guard<std::mutex> lock(impl.mutex);
  if (impl.journal.is_open()) {
    return impl.journal.close();
  }
  return Status::success();
}

bool FederationCoordinator::running() const noexcept {
  return impl_->started.load(std::memory_order_acquire) &&
         !impl_->stopping.load(std::memory_order_acquire);
}

Result<SubmissionOutcome> FederationCoordinator::submit_artifact(const Artifact& artifact) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.admit_locked(artifact);
}

Result<AuthorityDecision> FederationCoordinator::evaluate(const AuthorityRequest& request) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  if (request.federation.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "the request names no federation");
  }
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState& state = derived.value();
  AuthorityDecision decision =
      evaluate_authority(request, state, impl.policy_in_force_locked(state), impl.catalog);
  // Every decision that is not a malformed request is committed to the replay
  // ledger, including refusals: a repeated identifier must never be answered
  // differently.
  if (decision.outcome != Outcome::Invalid) {
    ReplayEntry entry;
    entry.request = request.id;
    entry.decision = decision.digest();
    entry.decided_at = decision.decided_at;
    bool present = false;
    for (const ReplayEntry& existing : impl.replay) {
      if (existing.request == entry.request) {
        present = true;
        break;
      }
    }
    if (!present) {
      if (impl.replay.size() >= kMaxReplayEntries) {
        return Status::make(ErrorCode::CapacityExceeded,
                            "the replay ledger has reached its configured bound");
      }
      Writer writer;
      Status encoded = decision.encode(writer);
      if (encoded.ok()) {
        encoded = check_readable<AuthorityDecision>(writer, "the decision");
      }
      if (!encoded.ok()) {
        return encoded;
      }
      const Status appended =
          impl.journal_append(JournalRecordType::RequestDecision, writer);
      if (!appended.ok()) {
        return appended;
      }
      impl.replay.push_back(entry);
      // A repeated identifier leaves no record and moves nothing: a tick that is
      // not on record would be lost at the next restart.
      impl.next_tick_locked();
    }
  }
  return decision;
}

Result<AuthorityLease> FederationCoordinator::issue_lease(const LeaseRequest& request) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState state = std::move(derived.value());
  const MemberState* member = state.find(request.holder);
  if (member == nullptr) {
    return Status::make(ErrorCode::NotFound, "the lease holder is not a member of this federation");
  }
  if (!lifecycle_holds_federation_authority(member->lifecycle)) {
    return Status::make(ErrorCode::Refused,
                        "the lease holder is " +
                            std::string(to_string(member->lifecycle)) +
                            " and holds no federation authority to lease");
  }
  if (request.scopes.empty()) {
    return Status::make(ErrorCode::InvalidArgument, "a lease must cover at least one grant");
  }
  if (request.scopes.size() > kMaxScopesPerLease) {
    return Status::make(ErrorCode::BoundsExceeded, "the lease covers too many grants");
  }
  for (const ScopeGrant& grant : request.scopes) {
    if (!grants_cover(member->federation_authority, grant)) {
      return Status::make(ErrorCode::Refused,
                          "the member does not hold " + grant.to_string() +
                              "; a lease cannot grant authority that was never delegated");
    }
  }
  const std::uint64_t maximum = impl.policy_in_force_locked(state).max_lease_lifetime_ticks();
  const std::uint64_t lifetime =
      request.lifetime_ticks.is_zero() ? maximum : request.lifetime_ticks.value();
  if (lifetime == 0 || lifetime > maximum) {
    return Status::make(ErrorCode::OutOfRange,
                        "the requested lease lifetime exceeds the policy bound of " +
                            std::to_string(maximum) + " ticks");
  }
  std::uint64_t deadline = 0;
  if (!checked_add_u64(impl.tick.value(), lifetime, deadline)) {
    return Status::make(ErrorCode::Overflow, "the lease deadline would overflow the logical clock");
  }
  // At a bound, a lease that can no longer be spent makes room for the new one.
  // Otherwise a member that renews its lease could one day never renew it again.
  std::size_t held = 0;
  for (const auto& entry : impl.leases) {
    if (entry.second.holder.member == request.holder) {
      ++held;
    }
  }
  LeaseId replaced;
  if (held >= kMaxLeasesPerMember) {
    replaced = impl.ended_lease_locked(&member->current_identity, state.epoch, state.logical_time);
    if (replaced.is_nil()) {
      return Status::make(ErrorCode::CapacityExceeded,
                          "the holder has reached its bound of live leases");
    }
  } else if (impl.leases.size() >= kMaxLeases) {
    replaced = impl.ended_lease_locked(nullptr, state.epoch, state.logical_time);
    if (replaced.is_nil()) {
      return Status::make(ErrorCode::CapacityExceeded, "the lease table has reached its bound");
    }
  }

  AuthorityLease lease;
  // The identifier is derived from the incarnation and a counter. No later
  // incarnation repeats it, not even when the lease was replaced and its record
  // was compacted away: whoever still presents it finds nothing.
  for (;;) {
    const Digest id_digest = digest_of([&](Writer& writer) {
      Status status = writer.id16(impl.config.federation.bytes());
      if (!status.ok()) {
        return status;
      }
      status = writer.u64(impl.incarnation.value());
      if (!status.ok()) {
        return status;
      }
      return writer.u64(impl.lease_sequence);
    });
    if (id_digest.is_zero()) {
      return Status::make(ErrorCode::Internal, "the lease identifier cannot be derived");
    }
    std::array<std::uint8_t, 16> id_bytes{};
    for (std::size_t i = 0; i < id_bytes.size(); ++i) {
      id_bytes[i] = id_digest.bytes()[i];
    }
    lease.id = LeaseId::from_bytes(id_bytes);
    if (impl.leases.find(lease.id) == impl.leases.end()) {
      break;
    }
    ++impl.lease_sequence;
  }
  lease.federation = impl.config.federation;
  lease.holder = member->current_identity;
  lease.scopes = request.scopes;
  canonicalize_grants(lease.scopes);
  lease.issued_epoch = state.epoch;
  lease.not_after_epoch = request.not_after_epoch.is_zero() ? state.epoch
                                                            : request.not_after_epoch;
  if (lease.not_after_epoch < state.epoch) {
    return Status::make(ErrorCode::InvalidArgument,
                        "a lease cannot expire in an epoch that has already passed");
  }
  lease.issued_at = impl.tick;
  lease.not_after = Tick(deadline);
  lease.issuer_node = impl.config.node;
  lease.issuer_incarnation = impl.incarnation;

  Writer writer;
  Status encoded = lease.encode(writer);
  if (encoded.ok()) {
    encoded = check_readable<AuthorityLease>(writer, "the lease");
  }
  if (!encoded.ok()) {
    return encoded;
  }
  const Status appended = impl.journal_append(JournalRecordType::Lease, writer);
  if (!appended.ok()) {
    return appended;
  }
  if (!replaced.is_nil()) {
    impl.leases.erase(replaced);
  }
  impl.leases[lease.id] = lease;
  ++impl.lease_sequence;
  impl.next_tick_locked();
  return lease;
}

Status FederationCoordinator::revoke_lease(const LeaseId& lease, ReasonCode reason,
                                           std::string_view detail) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto found = impl.leases.find(lease);
  if (found == impl.leases.end()) {
    return Status::make(ErrorCode::NotFound, "no such lease");
  }
  if (found->second.revoked) {
    // Revocation is idempotent and is never undone.
    return Status::success();
  }
  if (static_cast<std::uint16_t>(reason) > static_cast<std::uint16_t>(ReasonCode::MaxReasonCode)) {
    return Status::make(ErrorCode::InvalidArgument, "the revocation reason is out of range");
  }
  Writer writer;
  Status encoded = writer.id16(lease.bytes());
  if (encoded.ok()) {
    encoded = writer.u16(static_cast<std::uint16_t>(reason));
  }
  if (encoded.ok()) {
    encoded = writer.text(detail, kMaxTextLength);
  }
  if (!encoded.ok()) {
    return encoded;
  }
  const Status appended = impl.journal_append(JournalRecordType::LeaseRevocation, writer);
  if (!appended.ok()) {
    return appended;
  }
  found->second.revoked = true;
  found->second.revoked_at = impl.tick;
  found->second.revoke_reason = reason;
  found->second.revoke_detail = std::string(detail);
  impl.next_tick_locked();
  return Status::success();
}

Status FederationCoordinator::report_observation(const MemberObservation& observation) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  if (observation.observer.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "an observation must name its observer");
  }
  if (observation.peers.size() > kMaxMembersPerObservation) {
    return Status::make(ErrorCode::BoundsExceeded, "the observation covers too many peers");
  }
  const auto held = impl.observations.find(observation.observer);
  const auto older = [](const MemberObservation& a, const MemberObservation& b) {
    if (a.epoch != b.epoch) {
      return a.epoch < b.epoch;
    }
    if (a.observer_incarnation != b.observer_incarnation) {
      return a.observer_incarnation < b.observer_incarnation;
    }
    return a.recorded_at < b.recorded_at;
  };
  if (held != impl.observations.end() && older(observation, held->second)) {
    // Which report counts must not depend on which one arrives last. A report
    // from the future, or of a run that is not the current one, proves nothing
    // and does not stand in the way.
    auto derived = impl.derive_locked();
    if (!derived.has_value()) {
      return derived.status();
    }
    const MemberState* observer = derived.value().find(observation.observer);
    const bool superseded =
        observer != nullptr &&
        held->second.observer_incarnation != observer->current_identity.incarnation &&
        observation.observer_incarnation == observer->current_identity.incarnation;
    if (!superseded && held->second.epoch <= derived.value().epoch &&
        held->second.recorded_at <= derived.value().logical_time) {
      return Status::make(ErrorCode::OutOfRange,
                          "a newer observation of this member is already held");
    }
  }
  std::vector<MemberId> strangers;
  if (held == impl.observations.end() && impl.observations.size() >= kMaxMembers) {
    // The members fit into the bound. Reports of anybody else make room.
    auto derived = impl.derive_locked();
    if (!derived.has_value()) {
      return derived.status();
    }
    for (const auto& entry : impl.observations) {
      if (derived.value().find(entry.first) == nullptr) {
        strangers.push_back(entry.first);
      }
    }
    if (strangers.empty()) {
      return Status::make(ErrorCode::CapacityExceeded,
                          "the observation table has reached its configured bound");
    }
  }
  Writer writer;
  Status encoded = observation.encode(writer);
  if (encoded.ok()) {
    encoded = check_readable<MemberObservation>(writer, "the observation");
  }
  if (!encoded.ok()) {
    return encoded;
  }
  const Status appended = impl.journal_append(JournalRecordType::PartitionObservation, writer);
  if (!appended.ok()) {
    return appended;
  }
  for (const MemberId& stranger : strangers) {
    impl.observations.erase(stranger);
  }
  impl.observations[observation.observer] = observation;
  impl.next_tick_locked();
  return Status::success();
}

Status FederationCoordinator::advance_time(Tick to) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  if (to <= impl.tick) {
    return Status::make(ErrorCode::OutOfRange,
                        "the logical clock only moves forward: current tick is " +
                            std::to_string(impl.tick.value()));
  }
  Writer writer;
  Status encoded = writer.u64(to.value());
  if (!encoded.ok()) {
    return encoded;
  }
  const Status appended = impl.journal_append(JournalRecordType::TickHighWater, writer);
  if (appended.ok()) {
    impl.tick = to;
  }
  return appended;
}

namespace {

Artifact make_lifecycle_record(const CoordinatorConfig& config, const FederationState& state,
                               Tick tick, ArtifactKind kind, const MemberId& member,
                               Lineage lineage, Epoch epoch, ReasonCode reason,
                               std::string_view detail) {
  ArtifactBody body;
  body.lineage = lineage;
  body.epoch = epoch;
  body.reason_code = reason;
  body.fence_reason = reason;
  body.reason_text = std::string(detail);
  body.logical_time = tick;
  body.outcome = Outcome::Fenced;
  body.policy_generation = state.policy_generation;
  body.policy_digest = state.policy_digest;

  ArtifactEnvelope envelope;
  envelope.kind = kind;
  envelope.federation = config.federation;
  envelope.subject = member;
  envelope.issuer.node = config.node;
  envelope.issuer.epoch = epoch;
  envelope.issuer.issued_at = tick;

  const Digest key = digest_of([&](Writer& writer) {
    Status status = writer.id16(config.federation.bytes());
    if (!status.ok()) {
      return status;
    }
    status = writer.u16(static_cast<std::uint16_t>(kind));
    if (!status.ok()) {
      return status;
    }
    status = writer.id16(member.bytes());
    if (!status.ok()) {
      return status;
    }
    status = writer.u64(epoch.value());
    if (!status.ok()) {
      return status;
    }
    status = writer.u16(static_cast<std::uint16_t>(reason));
    if (!status.ok()) {
      return status;
    }
    return writer.u64(lineage.value());
  });
  envelope.evidence = evidence_id_from(config.federation, key);
  return Artifact::make(std::move(envelope), std::move(body));
}

}  // namespace

Status FederationCoordinator::fence_member(const MemberId& member, Lineage lineage,
                                           ReasonCode reason, std::string_view detail) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState state = std::move(derived.value());
  const MemberState* found = state.find(member);
  if (found == nullptr) {
    return Status::make(ErrorCode::NotFound, "no such member in this federation");
  }
  const Lineage effective = lineage.is_zero() ? found->lineage : lineage;
  Artifact artifact = make_lifecycle_record(impl.config, state, impl.tick,
                                           ArtifactKind::MembershipFence, member, effective,
                                           state.epoch, reason, detail);
  std::vector<Artifact> issued;
  const Status status = impl.record_decision_locked(artifact, issued);
  if (!status.ok()) {
    return status;
  }
  impl.next_tick_locked();
  return Status::success();
}

Status FederationCoordinator::retire_member(const MemberId& member, Lineage lineage,
                                            ReasonCode reason, std::string_view detail) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState state = std::move(derived.value());
  const MemberState* found = state.find(member);
  if (found == nullptr) {
    return Status::make(ErrorCode::NotFound, "no such member in this federation");
  }
  if (found->lifecycle != MemberLifecycleState::Leaving &&
      found->lifecycle != MemberLifecycleState::Fenced) {
    return Status::make(ErrorCode::Refused,
                        "a membership lineage is retired only after the member has left or been "
                        "fenced; the member is currently " +
                            std::string(to_string(found->lifecycle)));
  }
  const Lineage effective = lineage.is_zero() ? found->lineage : lineage;
  Artifact artifact = make_lifecycle_record(impl.config, state, impl.tick,
                                           ArtifactKind::MembershipRetirement, member, effective,
                                           state.epoch, reason, detail);
  std::vector<Artifact> issued;
  const Status status = impl.record_decision_locked(artifact, issued);
  if (!status.ok()) {
    return status;
  }
  impl.next_tick_locked();
  return Status::success();
}

Status FederationCoordinator::advance_epoch(Epoch epoch, ReasonCode reason,
                                            std::string_view detail) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState state = std::move(derived.value());
  if (epoch <= state.epoch) {
    return Status::make(ErrorCode::OutOfRange,
                        "the federation epoch only moves forward: current epoch is " +
                            std::to_string(state.epoch.value()));
  }
  ArtifactBody body;
  body.epoch = epoch;
  body.reason_code = reason;
  body.reason_text = std::string(detail);
  body.logical_time = impl.tick;
  body.policy_generation = state.policy_generation;
  body.policy_digest = state.policy_digest;
  body.outcome = Outcome::Granted;

  ArtifactEnvelope envelope;
  envelope.kind = ArtifactKind::EpochAdvance;
  envelope.federation = impl.config.federation;
  envelope.issuer.node = impl.config.node;
  envelope.issuer.epoch = epoch;
  envelope.issuer.issued_at = impl.tick;
  const Digest derived_key = digest_of([&](Writer& writer) {
    Status status = writer.id16(impl.config.federation.bytes());
    if (!status.ok()) {
      return status;
    }
    status = writer.u64(epoch.value());
    if (!status.ok()) {
      return status;
    }
    return writer.u16(static_cast<std::uint16_t>(reason));
  });
  envelope.evidence = evidence_id_from(impl.config.federation, derived_key);

  std::vector<Artifact> issued;
  const Status status = impl.record_decision_locked(Artifact::make(std::move(envelope),
                                                                  std::move(body)),
                                                    issued);
  if (!status.ok()) {
    return status;
  }
  impl.next_tick_locked();
  return Status::success();
}

Status FederationCoordinator::complete_reconciliation(Epoch epoch) {
  Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (!derived.has_value()) {
    return derived.status();
  }
  const FederationState state = std::move(derived.value());
  if (epoch > state.epoch) {
    return Status::make(ErrorCode::OutOfRange,
                        "reconciliation cannot complete for an epoch the federation has not "
                        "reached");
  }
  // The record is only meaningful if every member the federation currently
  // considers active has re-attested. The derivation re-checks this and keeps
  // the federation reconciling when it does not hold, so recording the attempt
  // is safe and honest.
  ArtifactBody body;
  body.epoch = epoch;
  body.reason_code = ReasonCode::PartitionReattestationComplete;
  body.reason_text = "reconciliation recorded for epoch " + std::to_string(epoch.value());
  body.logical_time = impl.tick;
  body.policy_generation = state.policy_generation;
  body.policy_digest = state.policy_digest;
  body.outcome = Outcome::Granted;

  ArtifactEnvelope envelope;
  envelope.kind = ArtifactKind::ReconciliationComplete;
  envelope.federation = impl.config.federation;
  envelope.issuer.node = impl.config.node;
  envelope.issuer.epoch = epoch;
  envelope.issuer.issued_at = impl.tick;
  const Digest derived_key = digest_of([&](Writer& writer) {
    Status status = writer.id16(impl.config.federation.bytes());
    if (!status.ok()) {
      return status;
    }
    return writer.u64(epoch.value());
  });
  envelope.evidence = evidence_id_from(impl.config.federation, derived_key);

  std::vector<Artifact> issued;
  const Status status = impl.record_decision_locked(Artifact::make(std::move(envelope),
                                                                  std::move(body)),
                                                    issued);
  if (!status.ok()) {
    return status;
  }
  impl.next_tick_locked();
  return Status::success();
}

Result<FederationState> FederationCoordinator::state() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.derive_locked();
}

Result<std::vector<Artifact>> FederationCoordinator::artifacts() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.artifacts;
}

Result<std::vector<AuthorityLease>> FederationCoordinator::leases() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  std::vector<AuthorityLease> out;
  out.reserve(impl.leases.size());
  for (const auto& entry : impl.leases) {
    out.push_back(entry.second);
  }
  return out;
}

Result<std::vector<MemberObservation>> FederationCoordinator::observations() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  std::vector<MemberObservation> out;
  out.reserve(impl.observations.size());
  for (const auto& entry : impl.observations) {
    out.push_back(entry.second);
  }
  return out;
}

Digest FederationCoordinator::state_digest() const {
  auto current = state();
  if (!current.has_value()) {
    return Digest();
  }
  return current.value().digest();
}

CoordinatorStats FederationCoordinator::stats() const {
  const Impl& impl = *impl_;
  CoordinatorStats stats;
  std::lock_guard<std::mutex> lock(impl.mutex);
  auto derived = impl.derive_locked();
  if (derived.has_value()) {
    stats.state_digest = derived.value().digest();
    stats.epoch = derived.value().epoch;
    stats.logical_time = derived.value().logical_time;
    stats.artifacts = derived.value().artifact_count;
    stats.rejected_artifacts = derived.value().rejected_artifact_count + impl.rejected_artifacts;
    stats.duplicate_artifacts = derived.value().duplicate_artifact_count + impl.duplicate_artifacts;
    stats.members = derived.value().member_count();
    stats.active_members = derived.value().active_member_count();
    stats.reconciling = derived.value().reconciling;
    stats.partition_state = std::string(to_string(derived.value().partition.state));
  }
  stats.coordinator_incarnation = impl.incarnation;
  stats.leases = impl.leases.size();
  stats.replay_entries = impl.replay.size();
  stats.durable = impl.durable;
  stats.connections_accepted = impl.connections_accepted.load(std::memory_order_relaxed);
  stats.protocol_errors = impl.protocol_errors.load(std::memory_order_relaxed);
  stats.journal_records = impl.journal.next_sequence() - 1u;
  stats.journal_bytes = impl.journal.size_bytes();
  stats.transport = transport_description();
  stats.recovery = impl.recovery_detail;
  return stats;
}

const FederationPolicy& FederationCoordinator::policy() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.policies.back();
}

const ScopeCatalog& FederationCoordinator::catalog() const { return impl_->catalog; }

Epoch FederationCoordinator::epoch() const {
  auto current = state();
  if (!current.has_value()) {
    return Epoch();
  }
  return current.value().epoch;
}

Tick FederationCoordinator::logical_time() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.tick;
}

Incarnation FederationCoordinator::incarnation() const {
  const Impl& impl = *impl_;
  std::lock_guard<std::mutex> lock(impl.mutex);
  return impl.incarnation;
}

std::uint16_t FederationCoordinator::listen_port() const { return impl_->listener.port(); }

std::string FederationCoordinator::describe() const {
  const Impl& impl = *impl_;
  std::string out = "coordinator ";
  out.append(impl.config.node.to_string());
  out.append(" for federation ");
  out.append(impl.config.federation.to_string());
  if (impl.config.listen) {
    out.append(" listening on 127.0.0.1:");
    out.append(std::to_string(impl.listener.port()));
  } else {
    out.append(" (not listening)");
  }
  if (impl.durable) {
    out.append(" durable at ");
    out.append(impl.config.journal_path.string());
  } else {
    out.append(" (in-memory only)");
  }
  return out;
}

// ---------------------------------------------------------------------------
// Server threads
// ---------------------------------------------------------------------------

void FederationCoordinator::accept_loop() {
  Impl& impl = *impl_;
  std::size_t consecutive_failures = 0;
  while (!impl.stopping.load(std::memory_order_acquire) && impl.listener.valid()) {
    auto accepted = impl.listener.accept();
    if (!accepted.has_value()) {
      if (impl.stopping.load(std::memory_order_acquire) || !impl.listener.valid()) {
        break;
      }
      ++consecutive_failures;
      if (consecutive_failures > 64) {
        // A listener that keeps failing without being closed is not going to
        // recover; the thread stops rather than spinning.
        impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      continue;
    }
    consecutive_failures = 0;
    impl.connections_accepted.fetch_add(1, std::memory_order_relaxed);
    auto socket = std::make_shared<Socket>(std::move(accepted.value()));
    {
      std::lock_guard<std::mutex> lock(impl.queue_mutex);
      if (impl.queue.size() >= impl.config.max_pending_connections ||
          impl.active_connections + impl.queue.size() >= impl.config.max_connections) {
        // The connection bound is reached: the connection is closed immediately
        // rather than letting the backlog grow without bound.
        continue;
      }
      impl.queue.push_back(std::move(socket));
      // A worker serves one connection for as long as it stays open, and a
      // member keeps its connection for as long as it runs. With a fixed number
      // of workers, that many connected members kept every later connection
      // waiting for a welcome that never came. A worker is added whenever every
      // existing one is taken, up to the connection bound.
      if (impl.active_connections + impl.queue.size() > impl.workers.size()) {
        impl.workers.emplace_back([this] { worker_loop(); });
      }
    }
    impl.queue_cv.notify_one();
  }
}

void FederationCoordinator::worker_loop() {
  Impl& impl = *impl_;
  for (;;) {
    std::shared_ptr<Socket> socket;
    {
      std::unique_lock<std::mutex> lock(impl.queue_mutex);
      impl.queue_cv.wait(lock, [&impl] {
        return impl.stopping.load(std::memory_order_acquire) || !impl.queue.empty();
      });
      if (impl.stopping.load(std::memory_order_acquire)) {
        // What is still queued is closed by stop().
        return;
      }
      if (impl.queue.empty()) {
        continue;
      }
      socket = impl.queue.front();
      impl.queue.pop_front();
      ++impl.active_connections;
    }
    if (socket) {
      serve(socket);
    }
    {
      std::lock_guard<std::mutex> lock(impl.queue_mutex);
      --impl.active_connections;
    }
  }
}

void FederationCoordinator::shutdown_connections() {
  Impl& impl = *impl_;
  std::vector<std::shared_ptr<Socket>> sockets;
  {
    std::lock_guard<std::mutex> lock(impl.sockets_mutex);
    for (auto& weak : impl.active_sockets) {
      if (auto socket = weak.lock()) {
        sockets.push_back(std::move(socket));
      }
    }
    impl.active_sockets.clear();
  }
  for (const auto& socket : sockets) {
    // shutdown (not close): the owning worker still releases the handle.
    const Status status = socket->shutdown_both();
    (void)status;
  }
}

void FederationCoordinator::serve(const std::shared_ptr<Socket>& socket) {
  Impl& impl = *impl_;
  {
    std::lock_guard<std::mutex> lock(impl.sockets_mutex);
    // stop() sets the flag before it takes this mutex to shut the registered
    // sockets down. A socket registered after that would be read for as long as
    // its peer stays silent, and the worker would never be joined.
    if (impl.stopping.load(std::memory_order_acquire)) {
      return;
    }
    impl.active_sockets.push_back(socket);
  }
  const auto unregister = [&impl, &socket]() {
    std::lock_guard<std::mutex> lock(impl.sockets_mutex);
    impl.active_sockets.erase(
        std::remove_if(impl.active_sockets.begin(), impl.active_sockets.end(),
                       [&socket](const std::weak_ptr<Socket>& weak) {
                         auto locked = weak.lock();
                         return !locked || locked == socket;
                       }),
        impl.active_sockets.end());
  };
  const auto fail = [&socket](ErrorCode code, const std::string& message) {
    ErrorResponse response;
    response.code = code;
    response.message = message;
    Writer writer;
    if (response.encode(writer).ok()) {
      const Status status = write_message(*socket, MessageType::ErrorMessage, writer.span());
      (void)status;
    }
  };

  auto hello_message = read_message(*socket);
  if (!hello_message.has_value()) {
    impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
    fail(hello_message.status().code(), hello_message.status().message());
    unregister();
    return;
  }
  if (hello_message.value().type != MessageType::Hello) {
    impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
    fail(ErrorCode::ProtocolViolation, "the first message on a connection must be a hello");
    unregister();
    return;
  }
  auto hello = decode_payload<HelloRequest>(hello_message.value().span());
  if (!hello.has_value()) {
    impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
    fail(hello.status().code(), hello.status().message());
    unregister();
    return;
  }
  if (hello.value().federation != impl.config.federation) {
    impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
    fail(ErrorCode::Refused, "the connection names a different federation");
    unregister();
    return;
  }
  if (hello.value().protocol_version != kWireProtocolVersion) {
    impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
    fail(ErrorCode::UnsupportedVersion, "the connection declares an unsupported protocol version");
    unregister();
    return;
  }

  WelcomeResponse welcome;
  {
    // The payload is assembled under the lock; the socket write happens after
    // the lock is released, so a slow peer can never block other callers.
    std::lock_guard<std::mutex> lock(impl.mutex);
    welcome.federation = impl.config.federation;
    welcome.coordinator = impl.config.node;
    welcome.coordinator_incarnation = impl.incarnation;
    welcome.logical_time = impl.tick;
    welcome.policy_id = impl.policies.back().id;
    welcome.policy_generation = impl.policies.back().generation;
    welcome.protocol_version = kWireProtocolVersion;
    auto derived = impl.derive_locked();
    if (derived.has_value()) {
      welcome.state_digest = derived.value().digest();
      welcome.epoch = derived.value().epoch;
    }
    welcome.detail = impl.durable ? "durable" : "in-memory";
  }
  {
    Writer writer;
    if (!welcome.encode(writer).ok() ||
        !write_message(*socket, MessageType::Welcome, writer.span()).ok()) {
      unregister();
      return;
    }
  }

  for (;;) {
    if (impl.stopping.load(std::memory_order_acquire)) {
      break;
    }
    auto message = read_message(*socket);
    if (!message.has_value()) {
      break;
    }
    if (message.value().type == MessageType::Goodbye) {
      break;
    }
    const Status status = handle_message(message.value(), *socket);
    if (!status.ok()) {
      impl.protocol_errors.fetch_add(1, std::memory_order_relaxed);
      fail(status.code(), status.message());
      break;
    }
  }
  const Status shutdown = socket->shutdown_send();
  (void)shutdown;
  unregister();
}

Status FederationCoordinator::handle_message(const Message& message, Socket& socket) {
  switch (message.type) {
    case MessageType::Ping: {
      Writer writer;
      return write_message(socket, MessageType::Pong, writer.span());
    }
    case MessageType::SubmitArtifact: {
      auto artifact = decode_payload<Artifact>(message.span());
      if (!artifact.has_value()) {
        return artifact.status();
      }
      if (artifact_kind_requires_coordinator(artifact.value().envelope.kind) ||
          artifact.value().envelope.issuer.member.is_nil()) {
        // A connection speaks for members. A record of the coordinator is made
        // here and never taken from one.
        ArtifactResponse refused;
        refused.code = ErrorCode::Refused;
        refused.detail = "REJECTED: a " +
                         std::string(to_string(artifact.value().envelope.kind)) +
                         " record without a member that issued it, or of a kind that only the "
                         "coordinator issues, is not accepted from a connection";
        refused.artifact_digest = artifact.value().digest();
        refused.outcome = Outcome::Refused;
        refused.rejected = true;
        {
          std::lock_guard<std::mutex> lock(impl_->mutex);
          ++impl_->rejected_artifacts;
          auto derived = impl_->derive_locked();
          if (derived.has_value()) {
            refused.state_digest = derived.value().digest();
            refused.artifact_count = derived.value().artifact_count;
          }
        }
        Writer writer;
        Status status = refused.encode(writer);
        if (!status.ok()) {
          return status;
        }
        return write_message(socket, MessageType::SubmitArtifactResult, writer.span());
      }
      auto outcome = submit_artifact(artifact.value());
      if (!outcome.has_value()) {
        return outcome.status();
      }
      ArtifactResponse response;
      response.code = outcome.value().disposition == SubmissionDisposition::Invalid
                          ? ErrorCode::InvalidArgument
                          : ErrorCode::Ok;
      response.detail = std::string(to_string(outcome.value().disposition)) + ": " +
                        outcome.value().detail;
      response.artifact_digest = outcome.value().artifact_digest;
      response.state_digest = outcome.value().state_digest;
      response.outcome = outcome.value().disposition == SubmissionDisposition::Applied
                             ? Outcome::Granted
                             : Outcome::Refused;
      response.already_present = outcome.value().disposition == SubmissionDisposition::Duplicate;
      response.rejected = outcome.value().disposition == SubmissionDisposition::Rejected ||
                          outcome.value().disposition == SubmissionDisposition::Invalid;
      response.artifact_count = outcome.value().artifact_count;
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::SubmitArtifactResult, writer.span());
    }
    case MessageType::QueryDigest: {
      const CoordinatorStats current = stats();
      DigestResponse response;
      response.state_digest = current.state_digest;
      response.epoch = current.epoch;
      response.logical_time = current.logical_time;
      response.artifact_count = current.artifacts;
      response.member_count = current.members;
      response.active_member_count = current.active_members;
      response.reconciling = current.reconciling;
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::DigestValue, writer.span());
    }
    case MessageType::QueryState: {
      auto current = state();
      if (!current.has_value()) {
        return current.status();
      }
      JsonWriter json;
      render_state_json(current.value(), json);
      StateResponse response;
      response.state_digest = current.value().digest();
      response.json = json.str();
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::StateValue, writer.span());
    }
    case MessageType::AuthorityQuery: {
      auto request = decode_payload<AuthorityRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      auto decision = evaluate(request.value());
      if (!decision.has_value()) {
        return decision.status();
      }
      AuthorityResponse response;
      response.decision = decision.value();
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::AuthorityResult, writer.span());
    }
    case MessageType::IssueLease: {
      auto request = decode_payload<LeaseIssueRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      LeaseRequest lease_request;
      lease_request.holder = request.value().holder;
      lease_request.scopes = request.value().scopes;
      lease_request.not_after_epoch = request.value().not_after_epoch;
      lease_request.lifetime_ticks = request.value().lifetime_ticks;
      auto lease = issue_lease(lease_request);
      LeaseResponse response;
      if (lease.has_value()) {
        response.code = ErrorCode::Ok;
        response.detail = "lease issued";
        response.lease = lease.value();
      } else {
        response.code = lease.status().code();
        response.detail = lease.status().message();
      }
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::LeaseResult, writer.span());
    }
    case MessageType::RevokeLease: {
      auto request = decode_payload<LeaseRevokeRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      const Status result =
          revoke_lease(request.value().lease, request.value().reason, request.value().detail);
      SimpleResponse response;
      response.code = result.code();
      response.detail = result.ok() ? "lease revoked" : result.message();
      Writer writer;
      Status encoded = response.encode(writer);
      if (!encoded.ok()) {
        return encoded;
      }
      return write_message(socket, MessageType::SimpleResult, writer.span());
    }
    case MessageType::ReportObservation: {
      auto request = decode_payload<ObservationRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      const Status result = report_observation(request.value().observation);
      SimpleResponse response;
      response.code = result.code();
      response.detail = result.ok() ? "observation recorded" : result.message();
      Writer writer;
      Status encoded = response.encode(writer);
      if (!encoded.ok()) {
        return encoded;
      }
      return write_message(socket, MessageType::SimpleResult, writer.span());
    }
    case MessageType::AdvanceTime: {
      auto request = decode_payload<TimeAdvanceRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      const Status result = advance_time(request.value().to);
      SimpleResponse response;
      response.code = result.code();
      response.detail = result.ok() ? "logical clock advanced" : result.message();
      Writer writer;
      Status encoded = response.encode(writer);
      if (!encoded.ok()) {
        return encoded;
      }
      return write_message(socket, MessageType::SimpleResult, writer.span());
    }
    case MessageType::FenceMember:
    case MessageType::AdvanceEpoch:
    case MessageType::CompleteReconciliation: {
      auto request = decode_payload<MemberActionRequest>(message.span());
      if (!request.has_value()) {
        return request.status();
      }
      Status result = Status::success();
      if (message.type == MessageType::FenceMember) {
        result = fence_member(request.value().subject, request.value().lineage,
                              request.value().reason, request.value().detail);
      } else if (message.type == MessageType::AdvanceEpoch) {
        result = advance_epoch(request.value().epoch, request.value().reason,
                               request.value().detail);
      } else {
        result = complete_reconciliation(request.value().epoch);
      }
      SimpleResponse response;
      response.code = result.code();
      response.detail = result.ok() ? "accepted" : result.message();
      Writer writer;
      Status encoded = response.encode(writer);
      if (!encoded.ok()) {
        return encoded;
      }
      return write_message(socket, MessageType::SimpleResult, writer.span());
    }
    case MessageType::QueryArtifacts: {
      ArtifactListResponse response;
      {
        // One lock for both, so that the digest belongs to this list.
        std::lock_guard<std::mutex> lock(impl_->mutex);
        response.artifacts = impl_->artifacts;
        auto derived = impl_->derive_locked();
        if (derived.has_value()) {
          response.state_digest = derived.value().digest();
        }
      }
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::ArtifactListValue, writer.span());
    }
    case MessageType::QueryLeases: {
      auto list = leases();
      if (!list.has_value()) {
        return list.status();
      }
      LeaseListResponse response;
      response.leases = list.value();
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::LeaseListValue, writer.span());
    }
    case MessageType::StatsQuery: {
      const CoordinatorStats current = stats();
      StatsResponse response;
      response.state_digest = current.state_digest;
      response.epoch = current.epoch;
      response.logical_time = current.logical_time;
      response.artifacts = current.artifacts;
      response.rejected_artifacts = current.rejected_artifacts;
      response.duplicate_artifacts = current.duplicate_artifacts;
      response.members = current.members;
      response.active_members = current.active_members;
      response.leases = current.leases;
      response.replay_entries = current.replay_entries;
      response.connections_accepted = current.connections_accepted;
      response.protocol_errors = current.protocol_errors;
      response.journal_records = current.journal_records;
      response.journal_bytes = current.journal_bytes;
      response.reconciling = current.reconciling;
      response.partition_state = current.partition_state;
      response.transport = current.transport;
      Writer writer;
      Status status = response.encode(writer);
      if (!status.ok()) {
        return status;
      }
      return write_message(socket, MessageType::StatsValue, writer.span());
    }
    default:
      return Status::make(ErrorCode::ProtocolViolation,
                          "message type " + std::string(to_string(message.type)) +
                              " is not accepted by this coordinator");
  }
}

}  // namespace fabric_federation

