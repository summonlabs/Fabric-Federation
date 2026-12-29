// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
#include "fabric_federation/member_runtime.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <functional>
#include <mutex>
#include <string_view>
#include <thread>

#include "fabric_federation/protocol.hpp"
#include "fabric_federation/version.hpp"

namespace fabric_federation {
namespace {

Digest digest_of(const std::function<Status(Writer&)>& fill) {
  Writer writer;
  if (!fill(writer).ok()) {
    return Digest();
  }
  return writer.sha256();
}

// Everything the artefact says is part of its identifier. The body alone is not
// enough: a proposal repeated at a later tick has the same body and another
// envelope, and one identifier for both would quarantine the two of them.
EvidenceId evidence_id_of(const ArtifactEnvelope& envelope) {
  const Digest digest = digest_of([&](Writer& writer) { return envelope.encode(writer); });
  std::array<std::uint8_t, 16> bytes{};
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = digest.bytes()[i];
  }
  return EvidenceId::from_bytes(bytes);
}

// The object the coordinator's state document holds for one member, or nothing.
std::string_view member_object(std::string_view json, const MemberId& member) {
  const std::string start = "{\"member\":\"" + member.to_string() + "\",\"domain\":";
  const std::size_t begin = json.find(start);
  if (begin == std::string_view::npos) {
    return {};
  }
  std::size_t depth = 0;
  bool quoted = false;
  for (std::size_t i = begin; i < json.size(); ++i) {
    const char c = json[i];
    if (quoted) {
      if (c == '\\') {
        ++i;
      } else if (c == '"') {
        quoted = false;
      }
    } else if (c == '"') {
      quoted = true;
    } else if (c == '{') {
      ++depth;
    } else if (c == '}' && --depth == 0) {
      return json.substr(begin, i - begin + 1);
    }
  }
  return {};
}

// What stands between `opening` and the next `closing`. The values read here are
// names, scopes and identifiers, which hold neither quotes nor brackets.
std::string_view between(std::string_view text, std::string_view opening, char closing) {
  const std::size_t begin = text.find(opening);
  if (begin == std::string_view::npos) {
    return {};
  }
  const std::size_t end = text.find(closing, begin + opening.size());
  if (end == std::string_view::npos) {
    return {};
  }
  return text.substr(begin + opening.size(), end - begin - opening.size());
}

// Takes the next quoted value off the front of `list`.
bool next_quoted(std::string_view& list, std::string_view& value) {
  const std::size_t begin = list.find('"');
  if (begin == std::string_view::npos) {
    return false;
  }
  const std::size_t end = list.find('"', begin + 1);
  if (end == std::string_view::npos) {
    return false;
  }
  value = list.substr(begin + 1, end - begin - 1);
  list.remove_prefix(end + 1);
  return true;
}

bool append_grants(std::string_view list, std::vector<ScopeGrant>& out) {
  std::string_view value;
  while (next_quoted(list, value)) {
    const std::size_t colon = value.rfind(':');
    if (colon == std::string_view::npos) {
      return false;
    }
    auto scope = ScopeId::parse(value.substr(0, colon));
    ScopeGrant grant;
    if (!scope.has_value() || !parse_verb(value.substr(colon + 1), grant.verb)) {
      return false;
    }
    grant.scope = std::move(scope.value());
    out.push_back(std::move(grant));
  }
  return true;
}

}  // namespace

struct MemberFabricRuntime::Impl {
  MemberConfig config;
  ScopeCatalog catalog;
  CoordinatorClient client;
  bool attached = false;
  Tick tick;
  // The epoch the coordinator last reported. Every artefact this member issues
  // is stamped with it, so a stale cache would attach stale epochs to fresh
  // evidence. mark_stale() invalidates it; refresh() renews it.
  Epoch epoch{1};
  bool clock_current = false;
  // The lineage of this membership, as far as it is known. A member that left
  // and joined again is in a later one, and evidence for an earlier one is
  // superseded.
  Lineage lineage;

  Listener probe_listener;
  std::thread probe_thread;
  std::atomic<bool> probe_stopping{false};
  bool probe_open = false;
  // Guards what the probe thread shares with the thread that owns the runtime:
  // the connection it is answering, so that a stop can end a read that waits
  // on a prober which sent nothing, and what it reports: the clock, the epoch
  // and the incarnation of this member.
  std::mutex probe_mutex;
  Socket* probe_peer = nullptr;

  // Takes over the clock and the epoch the coordinator just reported.
  void note_clock(const DigestResponse& reported) {
    std::lock_guard<std::mutex> lock(probe_mutex);
    tick = reported.logical_time;
    epoch = reported.epoch;
  }

  // Called before every artefact is built so that evidence never carries a
  // stale epoch.
  Status refresh_clock() {
    auto digest = client.query_digest();
    if (!digest.has_value()) {
      clock_current = false;
      return digest.status();
    }
    note_clock(digest.value());
    clock_current = true;
    return Status::success();
  }

  // Connects to the coordinator and takes over its clock. A failure leaves the
  // member detached.
  Status connect() {
    auto connected = CoordinatorClient::connect(config.coordinator, config.federation, config.node,
                                                config.incarnation);
    {
      std::lock_guard<std::mutex> lock(probe_mutex);
      attached = connected.has_value();
      if (!attached) {
        return connected.status();
      }
      client = std::move(connected.value());
      tick = client.welcome().logical_time;
    }
    const Status refreshed = refresh_clock();
    if (!refreshed.ok()) {
      std::lock_guard<std::mutex> lock(probe_mutex);
      attached = false;
    }
    return refreshed;
  }

  // Asks the coordinator for the lineage it holds for this member. A member
  // process that was started again does not know it otherwise.
  void learn_lineage() {
    if (!attached) {
      return;
    }
    auto response = client.query_state();
    if (!response.has_value()) {
      // The state of a large federation does not fit into an answer, and the
      // coordinator ends the connection then. What is known stays.
      const Status again = connect();
      (void)again;
      return;
    }
    const std::string_view digits =
        between(member_object(response.value().json, config.constitution.member),
                "\"lineage\":", ',');
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), value);
    if (!digits.empty() && parsed.ec == std::errc()) {
      lineage = Lineage(value);
    }
  }
  // The port the probe listener actually bound. When the configuration asks for
  // an ephemeral port, the first bind chooses one and later binds reuse it, so
  // closing and reopening the listener does not silently move the endpoint that
  // peers are configured to reach.
  std::uint16_t bound_probe_port = 0;
};

MemberFabricRuntime::MemberFabricRuntime() : impl_(new Impl()) {}

MemberFabricRuntime::~MemberFabricRuntime() {
  stop_probe_thread();
  const Status status = detach();
  (void)status;
}

Result<std::unique_ptr<MemberFabricRuntime>> MemberFabricRuntime::create(
    const MemberConfig& config) {
  if (config.federation.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "a member requires a federation identity");
  }
  if (config.node.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "a member requires a node identity");
  }
  if (config.constitution.member.is_nil()) {
    return Status::make(ErrorCode::InvalidArgument, "a member requires a member identity");
  }
  const Status validation =
      validate_constitution(config.constitution, ScopeCatalog::builtin());
  if (!validation.ok()) {
    return Status::make(ErrorCode::InvalidArgument,
                        "the member constitution is not valid: " + validation.to_string());
  }
  std::unique_ptr<MemberFabricRuntime> runtime(new MemberFabricRuntime());
  runtime->impl_->config = config;
  runtime->impl_->catalog = ScopeCatalog::builtin();
  runtime->impl_->tick = config.initial_tick;
  return runtime;
}

Status MemberFabricRuntime::attach() {
  Impl& impl = *impl_;
  if (impl.attached) {
    // A coordinator that went away took the connection with it. Only a
    // connection that still answers counts as attached.
    if (impl.client.ping().ok()) {
      return Status::success();
    }
    const Status dropped = detach();
    (void)dropped;
  }
  // An attach that fails leaves the member detached, so that the next one does
  // the missing part instead of reporting success.
  Status status = impl.connect();
  if (status.ok() && impl.config.listen_for_probes && !impl.probe_open) {
    status = start_probe_listener();
  }
  if (!status.ok()) {
    const Status dropped = detach();
    (void)dropped;
  }
  return status;
}

Status MemberFabricRuntime::detach() {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::success();
  }
  std::lock_guard<std::mutex> lock(impl.probe_mutex);
  impl.attached = false;
  return impl.client.close();
}

bool MemberFabricRuntime::attached() const noexcept { return impl_->attached; }

const MemberConstitution& MemberFabricRuntime::constitution() const noexcept {
  return impl_->config.constitution;
}

MemberIdentity MemberFabricRuntime::identity() const {
  const Impl& impl = *impl_;
  MemberDeclaration declaration;
  declaration.constitution = impl.config.constitution;
  declaration.incarnation = impl.config.incarnation;
  declaration.node = impl.config.node;
  declaration.declared_at = impl.tick;
  return declaration.identity();
}

const Endpoint& MemberFabricRuntime::coordinator_endpoint() const noexcept {
  return impl_->config.coordinator;
}

std::uint16_t MemberFabricRuntime::probe_port() const noexcept { return impl_->probe_listener.port(); }

Incarnation MemberFabricRuntime::incarnation() const noexcept { return impl_->config.incarnation; }

namespace {

ArtifactEnvelope make_envelope(const MemberConfig& config, Tick tick, ArtifactKind kind,
                               const MemberId& subject) {
  ArtifactEnvelope envelope;
  envelope.kind = kind;
  envelope.federation = config.federation;
  envelope.subject = subject;
  envelope.issuer.node = config.node;
  envelope.issuer.member = config.constitution.member;
  envelope.issuer.generation = config.constitution.generation;
  envelope.issuer.incarnation = config.incarnation;
  envelope.issuer.constitution = config.constitution.digest();
  envelope.issuer.issued_at = tick;
  return envelope;
}

MemberDeclaration make_declaration(const MemberConfig& config, Tick tick) {
  MemberDeclaration declaration;
  declaration.constitution = config.constitution;
  declaration.incarnation = config.incarnation;
  declaration.node = config.node;
  declaration.declared_at = tick;
  return declaration;
}

}  // namespace

Result<Artifact> MemberFabricRuntime::build_proposal(const MemberDeclaration& candidate,
                                                     Lineage lineage) const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declaration = candidate;
  body.declared_identity = candidate.identity();
  body.lineage = lineage;
  body.epoch = impl.epoch;
  body.logical_time = Tick();
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick, ArtifactKind::MembershipProposal,
                                            candidate.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_acceptance(Lineage lineage) const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declaration = make_declaration(impl.config, impl.tick);
  body.declared_identity = body.declaration.identity();
  body.lineage = lineage;
  body.epoch = impl.epoch;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick,
                                            ArtifactKind::MembershipAcceptance,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_endorsement(const MemberDeclaration& candidate,
                                                        Lineage lineage) const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declaration = candidate;
  body.declared_identity = candidate.identity();
  body.lineage = lineage;
  body.epoch = impl.epoch;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick,
                                            ArtifactKind::MembershipEndorsement,
                                            candidate.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_reattestation() const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declaration = make_declaration(impl.config, impl.tick);
  body.declared_identity = body.declaration.identity();
  body.lineage = impl.lineage;
  body.epoch = impl.epoch;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick,
                                            ArtifactKind::MemberReattestation,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_delegation_declaration(
    const std::vector<DelegationTerms>& terms) const {
  const Impl& impl = *impl_;
  MemberConstitution updated = impl.config.constitution;
  updated.delegated = terms;
  const Status validation = validate_constitution(updated, ScopeCatalog::builtin());
  if (!validation.ok()) {
    return Status::make(ErrorCode::InvalidArgument,
                        "the delegation declaration is not valid: " + validation.to_string());
  }
  ArtifactBody body;
  body.declaration = make_declaration(impl.config, impl.tick);
  body.declaration.constitution = updated;
  body.declared_identity = body.declaration.identity();
  body.delegated_terms = terms;
  body.lineage = impl.lineage;
  body.epoch = impl.epoch;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick,
                                            ArtifactKind::DelegationDeclaration,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_withdrawal(const std::vector<ScopeGrant>& grants,
                                                       Lineage lineage) const {
  const Impl& impl = *impl_;
  if (grants.empty()) {
    return Status::make(ErrorCode::InvalidArgument, "a withdrawal must name at least one grant");
  }
  ArtifactBody body;
  body.declared_identity = identity();
  body.withdrawn_grants = grants;
  canonicalize_grants(body.withdrawn_grants);
  body.lineage = lineage;
  body.epoch = impl.epoch;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick,
                                            ArtifactKind::DelegationWithdrawal,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_leave(Lineage lineage, ReasonCode reason,
                                                  std::string_view detail) const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declared_identity = identity();
  body.lineage = lineage;
  body.epoch = impl.epoch;
  body.reason_code = reason;
  body.reason_text = std::string(detail);
  body.outcome = Outcome::Refused;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick, ArtifactKind::MembershipLeave,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<Artifact> MemberFabricRuntime::build_self_fence(Lineage lineage, ReasonCode reason,
                                                       std::string_view detail) const {
  const Impl& impl = *impl_;
  ArtifactBody body;
  body.declared_identity = identity();
  body.lineage = lineage;
  body.epoch = impl.epoch;
  body.fence_reason = reason;
  body.reason_code = reason;
  body.reason_text = std::string(detail);
  body.outcome = Outcome::Fenced;
  ArtifactEnvelope envelope = make_envelope(impl.config, impl.tick, ArtifactKind::MembershipFence,
                                            impl.config.constitution.member);
  envelope.issuer.epoch = impl.epoch;
  Artifact artifact = Artifact::make(std::move(envelope), std::move(body));
  artifact.envelope.evidence = evidence_id_of(artifact.envelope);
  return artifact;
}

Result<ArtifactResponse> MemberFabricRuntime::submit(const Artifact& artifact) {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  if (!impl.clock_current) {
    return Status::make(ErrorCode::Stale,
                        "the member's cached epoch is not current; refresh before issuing "
                        "evidence");
  }
  auto response = impl.client.submit(artifact);
  if (response.has_value()) {
    const Status after = impl.refresh_clock();
    (void)after;
  }
  return response;
}

Result<ArtifactResponse> MemberFabricRuntime::propose(const MemberDeclaration& candidate,
                                                      Lineage lineage) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_proposal(candidate, lineage);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::accept(Lineage lineage) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_acceptance(lineage);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  auto response = submit(artifact.value());
  if (response.has_value() && !response.value().rejected) {
    impl.lineage = lineage;
  }
  return response;
}

Result<ArtifactResponse> MemberFabricRuntime::endorse(const MemberDeclaration& candidate,
                                                      Lineage lineage) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_endorsement(candidate, lineage);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::reattest() {
  Impl& impl = *impl_;
  impl.learn_lineage();
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_reattestation();
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::declare_delegation(
    const std::vector<DelegationTerms>& terms) {
  Impl& impl = *impl_;
  impl.learn_lineage();
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_delegation_declaration(terms);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::withdraw(const std::vector<ScopeGrant>& grants,
                                                       Lineage lineage) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_withdrawal(grants, lineage);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::leave(Lineage lineage) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_leave(lineage, ReasonCode::MembershipLeaving,
                              "the member left the federation; its local authority is untouched");
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::self_fence(Lineage lineage, ReasonCode reason,
                                                         std::string_view detail) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  auto artifact = build_self_fence(lineage, reason, detail);
  if (!artifact.has_value()) {
    return artifact.status();
  }
  return submit(artifact.value());
}

Result<ArtifactResponse> MemberFabricRuntime::restart_with_new_incarnation(
    Incarnation new_incarnation) {
  Impl& impl = *impl_;
  if (!(impl.config.incarnation < new_incarnation)) {
    return Status::make(ErrorCode::InvalidArgument,
                        "a restart must use a strictly greater incarnation");
  }
  impl.learn_lineage();
  if (impl.attached) {
    const Status refreshed = impl.refresh_clock();
    if (!refreshed.ok()) {
      return refreshed;
    }
  }
  // The member runs as the new incarnation once the coordinator has accepted
  // it. A refused restart changes nothing and can be repeated.
  const Incarnation previous = impl.config.incarnation;
  const auto artifact = [&] {
    std::lock_guard<std::mutex> lock(impl.probe_mutex);
    impl.config.incarnation = new_incarnation;
    auto built = build_reattestation();
    impl.config.incarnation = previous;
    return built;
  }();
  if (!artifact.has_value()) {
    return artifact.status();
  }
  auto response = submit(artifact.value());
  if (response.has_value() && !response.value().rejected) {
    std::lock_guard<std::mutex> lock(impl.probe_mutex);
    impl.config.incarnation = new_incarnation;
  }
  return response;
}

AuthorityDecision MemberFabricRuntime::evaluate_local(const ScopeGrant& grant) const {
  const Impl& impl = *impl_;
  return evaluate_local_authority(impl.config.constitution, grant, impl.tick);
}

Result<AuthorityDecision> MemberFabricRuntime::request_authority(const ScopeGrant& grant,
                                                                LeaseId lease) {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  auto digest = impl.client.query_digest();
  if (!digest.has_value()) {
    return digest.status();
  }
  impl.note_clock(digest.value());
  AuthorityRequest request;
  request.id = RequestId::random();
  request.federation = impl.config.federation;
  request.epoch_seen = digest.value().epoch;
  request.actor = identity();
  request.requested = grant;
  request.lease = lease;
  request.issued_at = impl.tick;
  auto decision = impl.client.query_authority(request);
  if (decision.has_value()) {
    auto after = impl.client.query_digest();
    if (after.has_value()) {
      impl.note_clock(after.value());
    }
  }
  return decision;
}

Result<DigestResponse> MemberFabricRuntime::coordinator_digest() {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  auto digest = impl.client.query_digest();
  if (digest.has_value()) {
    impl.note_clock(digest.value());
  }
  return digest;
}

Result<MemberStatus> MemberFabricRuntime::status() {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  auto response = impl.client.query_state();
  if (!response.has_value()) {
    return response.status();
  }
  MemberStatus status;
  status.federation_state_digest = response.value().state_digest;
  const std::string_view found =
      member_object(response.value().json, impl.config.constitution.member);
  if (!found.empty()) {
    const std::string_view lifecycle = between(found, "\"lifecycle\":\"", '"');
    bool known = false;
    for (int i = 0; i <= static_cast<int>(MemberLifecycleState::Retired) && !known; ++i) {
      const auto candidate = static_cast<MemberLifecycleState>(i);
      if (to_string(candidate) == lifecycle) {
        status.lifecycle = candidate;
        known = true;
      }
    }
    if (!known ||
        !append_grants(between(found, "\"federation_authority\":[", ']'),
                       status.federation_authority) ||
        !append_grants(between(found, "\"withheld\":[", ']'), status.withheld) ||
        !append_grants(between(found, "\"withheld_global_mutation\":[", ']'), status.withheld)) {
      return Status::make(ErrorCode::ProtocolViolation,
                          "the coordinator's state document cannot be read");
    }
    canonicalize_grants(status.withheld);
    // Distinct members that contributed; the coordinator's own records name none.
    std::vector<std::string_view> parties;
    std::string_view contributors = between(found, "\"contributors\":[", ']');
    constexpr std::string_view kMemberKey = "\"member\":\"";
    for (std::size_t at = contributors.find(kMemberKey); at != std::string_view::npos;
         at = contributors.find(kMemberKey)) {
      contributors.remove_prefix(at + kMemberKey.size());
      const std::string_view party = contributors.substr(0, contributors.find('"'));
      if (party != MemberId().to_string() &&
          std::find(parties.begin(), parties.end(), party) == parties.end()) {
        parties.push_back(party);
      }
    }
    status.contributing_parties = parties.size();
  }
  status.identity = identity();
  status.local_authority = impl.config.constitution.retained;
  auto digest = impl.client.query_digest();
  if (!digest.has_value()) {
    return digest.status();
  }
  status.epoch = digest.value().epoch;
  status.logical_time = digest.value().logical_time;
  impl.note_clock(digest.value());
  return status;
}

Result<AuthorityLease> MemberFabricRuntime::request_lease(const std::vector<ScopeGrant>& scopes,
                                                          Epoch not_after_epoch,
                                                          Tick lifetime_ticks) {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  LeaseIssueRequest request;
  request.holder = impl.config.constitution.member;
  request.scopes = scopes;
  request.not_after_epoch = not_after_epoch;
  request.lifetime_ticks = lifetime_ticks;
  return impl.client.issue_lease(request);
}

MemberObservation MemberFabricRuntime::probe_peers(const std::vector<PeerTarget>& peers) {
  Impl& impl = *impl_;
  if (impl.attached) {
    const Status refreshed =
        impl.refresh_clock();
    if (!refreshed.ok()) {
      impl.clock_current = false;
    }
  }
  MemberObservation observation;
  observation.observer = impl.config.constitution.member;
  observation.observer_incarnation = impl.config.incarnation;
  observation.recorded_at = impl.tick;
  if (impl.attached) {
    observation.epoch = impl.epoch;
  }
  for (const PeerTarget& target : peers) {
    PeerObservation entry;
    entry.peer = target.member;
    entry.observed_at = impl.tick;
    auto socket = Socket::connect(target.endpoint);
    if (!socket.has_value()) {
      entry.state = ReachabilityState::Unreachable;
      entry.detail = socket.status().message();
      observation.peers.push_back(std::move(entry));
      continue;
    }
    HelloRequest hello;
    hello.federation = impl.config.federation;
    hello.node = impl.config.node;
    hello.incarnation = impl.config.incarnation;
    hello.protocol_version = kWireProtocolVersion;
    hello.product = "ffed-probe";
    Writer writer;
    Status status = hello.encode(writer);
    if (status.ok()) {
      status = write_message(socket.value(), MessageType::ProbeRequest, writer.span());
    }
    if (!status.ok()) {
      entry.state = ReachabilityState::Unreachable;
      entry.detail = status.message();
      observation.peers.push_back(std::move(entry));
      continue;
    }
    auto response = read_message(socket.value());
    if (!response.has_value()) {
      entry.state = ReachabilityState::Unreachable;
      entry.detail = response.status().message();
      observation.peers.push_back(std::move(entry));
      continue;
    }
    auto probe = decode_payload<ProbeResponse>(response.value().span());
    if (!probe.has_value() || response.value().type != MessageType::ProbeResult) {
      entry.state = ReachabilityState::Unknown;
      entry.detail = "the peer answered something this runtime does not understand";
      observation.peers.push_back(std::move(entry));
      continue;
    }
    if (probe.value().federation != impl.config.federation) {
      entry.state = ReachabilityState::Unknown;
      entry.detail = "the peer at this endpoint belongs to a different federation";
      observation.peers.push_back(std::move(entry));
      continue;
    }
    if (probe.value().member != target.member) {
      entry.state = ReachabilityState::Unknown;
      entry.detail = "the peer at this endpoint reports a different member identity";
      observation.peers.push_back(std::move(entry));
      continue;
    }
    entry.state = ReachabilityState::Reachable;
    entry.peer_incarnation = probe.value().incarnation;
    entry.detail = "reached " + probe.value().node.to_string();
    observation.peers.push_back(std::move(entry));
    const Status shutdown = socket.value().shutdown_send();
    (void)shutdown;
  }
  return observation;
}

Result<SimpleResponse> MemberFabricRuntime::report_observation(
    const MemberObservation& observation) {
  Impl& impl = *impl_;
  if (!impl.attached) {
    return Status::make(ErrorCode::NotInitialized, "the member is not attached to a coordinator");
  }
  return impl.client.report_observation(observation);
}

Status MemberFabricRuntime::start_probe_listener() {
  Impl& impl = *impl_;
  if (impl.probe_open) {
    return Status::success();
  }
  const std::uint16_t requested =
      impl.config.probe_port != 0 ? impl.config.probe_port : impl.bound_probe_port;
  auto listener = Listener::bind_loopback(requested, 32);
  if (!listener.has_value()) {
    return listener.status();
  }
  impl.probe_listener = std::move(listener.value());
  impl.bound_probe_port = impl.probe_listener.port();
  impl.probe_open = true;
  impl.probe_stopping.store(false, std::memory_order_release);
  impl.probe_thread = std::thread([this] {
    Impl& state = *impl_;
    std::size_t consecutive_failures = 0;
    while (!state.probe_stopping.load(std::memory_order_acquire) && state.probe_listener.valid()) {
      auto accepted = state.probe_listener.accept();
      if (!accepted.has_value()) {
        // One prober that went away before it was accepted does not end the
        // service for the others. A listener that only fails does.
        if (++consecutive_failures > 64) {
          break;
        }
        continue;
      }
      consecutive_failures = 0;
      Socket& peer = accepted.value();
      {
        std::lock_guard<std::mutex> lock(state.probe_mutex);
        if (state.probe_stopping.load(std::memory_order_acquire)) {
          break;
        }
        state.probe_peer = &peer;
      }
      // The prober's request is read with no bound; stop_probe_listener() ends
      // the read through probe_peer.
      const auto answer = [&state, &peer] {
        auto request = read_message(peer);
        if (!request.has_value() || request.value().type != MessageType::ProbeRequest) {
          return;
        }
        auto hello = decode_payload<HelloRequest>(request.value().span());
        if (!hello.has_value() || hello.value().federation != state.config.federation) {
          return;
        }
        ProbeResponse response;
        response.federation = state.config.federation;
        response.member = state.config.constitution.member;
        response.node = state.config.node;
        response.constitution = state.config.constitution.digest();
        {
          std::lock_guard<std::mutex> lock(state.probe_mutex);
          response.incarnation = state.config.incarnation;
          response.logical_time = state.tick;
          if (state.attached) {
            response.epoch = state.epoch;
          }
        }
        Writer writer;
        if (response.encode(writer).ok()) {
          const Status status = write_message(peer, MessageType::ProbeResult, writer.span());
          (void)status;
        }
        const Status shutdown = peer.shutdown_send();
        (void)shutdown;
      };
      answer();
      std::lock_guard<std::mutex> lock(state.probe_mutex);
      state.probe_peer = nullptr;
    }
  });
  return Status::success();
}

Status MemberFabricRuntime::stop_probe_listener() {
  Impl& impl = *impl_;
  if (!impl.probe_open) {
    return Status::success();
  }
  impl.probe_open = false;
  impl.probe_stopping.store(true, std::memory_order_release);
  const Status closed = impl.probe_listener.close();
  (void)closed;
  {
    // The probe thread may be reading from a prober that connected and sent
    // nothing. End that read, or the join below would wait on the prober.
    std::lock_guard<std::mutex> lock(impl.probe_mutex);
    if (impl.probe_peer != nullptr) {
      const Status ended = impl.probe_peer->shutdown_both();
      (void)ended;
    }
  }
  if (impl.probe_thread.joinable()) {
    impl.probe_thread.join();
  }
  return Status::success();
}

Status MemberFabricRuntime::serve_probes_once() { return Status::success(); }

void MemberFabricRuntime::stop_probe_thread() { (void)stop_probe_listener(); }

std::string MemberFabricRuntime::describe() const {
  const Impl& impl = *impl_;
  std::string out = "member ";
  out.append(impl.config.constitution.member.to_string());
  out.append(" node=");
  out.append(impl.config.node.to_string());
  out.append(" generation=");
  out.append(std::to_string(impl.config.constitution.generation.value()));
  out.append(" incarnation=");
  out.append(std::to_string(impl.config.incarnation.value()));
  out.append(impl.attached ? " attached to " : " detached from ");
  out.append(impl.config.coordinator.to_string());
  if (impl.probe_open) {
    out.append(" probe-listener=127.0.0.1:");
    out.append(std::to_string(impl.probe_listener.port()));
  }
  return out;
}

}  // namespace fabric_federation
