// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What a member promises when it runs as a process of its own: its readiness,
// its operator channel, and what it says about evidence the coordinator refused.
#if defined(FFED_MEMBER_BIN)

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "fabric_federation/control.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/process.hpp"
#include "fabric_federation/protocol.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

long process_number() {
#if defined(_WIN32)
  return static_cast<long>(::_getpid());
#else
  return static_cast<long>(::getpid());
#endif
}

struct Scratch {
  std::filesystem::path directory;

  Scratch() {
    static std::atomic<unsigned> counter{0};
    directory = std::filesystem::temp_directory_path() /
                ("ffed-contract-process-" + std::to_string(process_number()) + "-" +
                 std::to_string(counter.fetch_add(1)));
    std::filesystem::remove_all(directory);
    std::filesystem::create_directories(directory);
  }
  ~Scratch() {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;

  [[nodiscard]] std::string file(const std::string& name) const {
    return (directory / name).string();
  }
};

std::string content_of(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream text;
  text << stream.rdbuf();
  return text.str();
}

// The complete line of `text` that starts with `start`, or nothing.
std::string line_of(const std::string& text, const std::string& start) {
  std::size_t begin = 0;
  while (begin < text.size()) {
    const std::size_t end = text.find('\n', begin);
    if (end == std::string::npos) {
      break;
    }
    const std::string line = text.substr(begin, end - begin);
    if (line.rfind(start, 0) == 0) {
      return line;
    }
    begin = end + 1;
  }
  return std::string();
}

std::unique_ptr<FederationCoordinator> serving(const FederationFixture& fixture) {
  CoordinatorConfig config;
  config.federation = fixture.federation;
  config.node = fixture.coordinator_node;
  config.policy = fixture.policy;
  config.listen = true;
  config.bootstrap = true;
  config.founder = fixture.founder.declaration;
  auto created = FederationCoordinator::create(config);
  FFED_REQUIRE(created.has_value());
  FFED_REQUIRE(created.value()->start().ok());
  return std::move(created.value());
}

// The founder of the fixture as a process of its own.
struct MemberProcess {
  ChildProcess process;
  std::string out;
  std::uint16_t control = 0;

  MemberProcess(const Scratch& scratch, const FederationFixture& fixture, std::uint16_t port,
                const std::vector<std::string>& more = {}) {
    ProcessSpec spec;
    spec.executable = FFED_MEMBER_BIN;
    spec.arguments = {"--federation",       fixture.federation.to_string(),
                      "--member",           fixture.founder.member.to_string(),
                      "--domain",           fixture.founder.domain.to_string(),
                      "--spec",
                      "gen=1;delegated=federation.route.advertise:mutate:shared,"
                      "federation.route.observe:observe:shared;"
                      "retained=domain.local.control:administer;"
                      "caps=federation.protocol.v1:1:known;desc=test member",
                      "--coordinator-port", std::to_string(port),
                      "--control-port",     "0"};
    spec.arguments.insert(spec.arguments.end(), more.begin(), more.end());
    spec.stdout_path = scratch.file("member.out");
    spec.stderr_path = scratch.file("member.err");
    out = spec.stdout_path;
    auto spawned = ChildProcess::spawn(spec);
    FFED_REQUIRE(spawned.has_value());
    process = std::move(spawned.value());
  }
  ~MemberProcess() {
    const Status ended = process.terminate_now();
    (void)ended;
  }
  MemberProcess(const MemberProcess&) = delete;
  MemberProcess& operator=(const MemberProcess&) = delete;

  void wait_until_it_serves() {
    for (;;) {
      const bool running = process.running();
      const std::string line = line_of(content_of(out), "CONTROL ");
      if (!line.empty()) {
        control = static_cast<std::uint16_t>(std::stoi(line.substr(8)));
        return;
      }
      FFED_REQUIRE(running);
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }
  [[nodiscard]] std::string ask(const std::string& command) const {
    auto reply = send_control_command(control, command);
    FFED_REQUIRE(reply.has_value());
    return reply.value();
  }
};

template <class T>
bool reply(Socket& socket, MessageType type, const T& payload) {
  Writer writer;
  return payload.encode(writer).ok() && write_message(socket, type, writer.span()).ok();
}

// A coordinator that welcomes everybody and refuses all evidence.
class Refuser {
 public:
  explicit Refuser(const FederationFixture& fixture) : fixture_(fixture) {
    auto bound = Listener::bind_loopback(0, 8);
    FFED_REQUIRE(bound.has_value());
    listener_ = std::move(bound.value());
    port_ = listener_.port();
    thread_ = std::thread([this] { serve(); });
  }
  ~Refuser() {
    stopping_.store(true);
    {
      auto last = Socket::connect(Endpoint{"127.0.0.1", port_});
      (void)last;
    }
    thread_.join();
  }
  Refuser(const Refuser&) = delete;
  Refuser& operator=(const Refuser&) = delete;

  [[nodiscard]] std::uint16_t port() const { return port_; }

 private:
  void serve() {
    for (;;) {
      auto accepted = listener_.accept();
      if (!accepted.has_value() || stopping_.load()) {
        return;
      }
      for (;;) {
        auto message = read_message(accepted.value());
        if (!message.has_value() || !answer(accepted.value(), message.value().type)) {
          break;
        }
      }
    }
  }
  bool answer(Socket& socket, MessageType type) const {
    if (type == MessageType::Hello) {
      WelcomeResponse welcome;
      welcome.federation = fixture_.federation;
      welcome.coordinator = fixture_.coordinator_node;
      welcome.coordinator_incarnation = Incarnation(1);
      welcome.epoch = Epoch(1);
      welcome.logical_time = Tick(1);
      welcome.policy_id = fixture_.policy.id;
      welcome.policy_generation = fixture_.policy.generation;
      return reply(socket, MessageType::Welcome, welcome);
    }
    if (type == MessageType::QueryDigest) {
      DigestResponse digest;
      digest.epoch = Epoch(1);
      digest.logical_time = Tick(1);
      return reply(socket, MessageType::DigestValue, digest);
    }
    if (type == MessageType::SubmitArtifact) {
      ArtifactResponse refused;
      refused.code = ErrorCode::Refused;
      refused.detail = "REJECTED: contract";
      refused.outcome = Outcome::Refused;
      refused.rejected = true;
      return reply(socket, MessageType::SubmitArtifactResult, refused);
    }
    if (type == MessageType::ReportObservation) {
      SimpleResponse refused;
      refused.code = ErrorCode::Refused;
      refused.detail = "contract";
      return reply(socket, MessageType::SimpleResult, refused);
    }
    return false;
  }

  const FederationFixture& fixture_;
  Listener listener_;
  std::uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread thread_;
};

}  // namespace

FFED_TEST(contract, the_ready_line_of_a_member_names_the_ports_it_serves) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  MemberProcess member(scratch, fixture, coordinator->listen_port(), {"--listen-for-probes"});
  member.wait_until_it_serves();
  const std::string ready = line_of(content_of(member.out), "READY ");
  FFED_CHECK_MSG(ready.find(" control-port=" + std::to_string(member.control)) !=
                     std::string::npos,
                 ready);
  const std::string probe = member.ask("probe-port");
  FFED_REQUIRE(probe.rfind("OK ", 0) == 0);
  FFED_CHECK_MSG(ready.find(" probe-port=" + probe.substr(3) + " ") != std::string::npos, ready);
}

FFED_TEST(contract, refused_evidence_is_not_reported_as_done) {
  const Scratch scratch;
  const FederationFixture fixture;
  const Refuser coordinator(fixture);
  // A peer that hangs up on a prober.
  const Refuser peer(fixture);
  MemberProcess member(scratch, fixture, coordinator.port());
  member.wait_until_it_serves();
  for (const std::string& command :
       {std::string("reattest"), std::string("accept 0"), std::string("leave"),
        std::string("fence-self"), std::string("withdraw federation.route.advertise:mutate"),
        std::string("restart 2"),
        "probe " + fixture.founder.member.to_string() + " 127.0.0.1 " +
            std::to_string(peer.port())}) {
    const std::string answer = member.ask(command);
    FFED_CHECK_MSG(answer.rfind("ERR", 0) == 0, command + " -> " + answer);
  }
  FFED_CHECK(member.ask("identity").find(" incarnation=1 ") != std::string::npos);
}

FFED_TEST(contract, a_member_whose_reattestation_was_refused_does_not_say_ready) {
  const Scratch scratch;
  const FederationFixture fixture;
  const Refuser coordinator(fixture);
  MemberProcess member(scratch, fixture, coordinator.port(), {"--reattest"});
  auto code = member.process.wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 1);
  FFED_CHECK(line_of(content_of(member.out), "READY").empty());
}

FFED_TEST(contract, a_restart_nobody_heard_of_keeps_the_incarnation_of_the_process) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  MemberProcess member(scratch, fixture, coordinator->listen_port());
  member.wait_until_it_serves();
  FFED_REQUIRE(coordinator->stop().ok());
  FFED_CHECK(member.ask("restart 5").rfind("ERR", 0) == 0);
  FFED_CHECK(member.ask("identity").find(" incarnation=1 ") != std::string::npos);
  // Local authority needs no coordinator.
  FFED_CHECK(member.ask("local domain.local.control administer").rfind("OK outcome=GRANTED", 0) ==
             0);
  FFED_CHECK_EQ(member.ask("stop"), std::string("OK stopping"));
  auto code = member.process.wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 0);
}

FFED_TEST(contract, a_misspelt_member_command_has_no_effect) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  MemberProcess member(scratch, fixture, coordinator->listen_port());
  member.wait_until_it_serves();
  const std::size_t artifacts = coordinator->artifacts().value().size();
  const std::string self = fixture.founder.member.to_string();
  const std::string peer = MemberId::derive("contract-peer", 1).to_string();
  const std::string domain = FabricDomainId::derive("contract-peer", 1).to_string();
  for (const std::string& command :
       {std::string("accept 1x"), std::string("accept 0 0"), std::string("leave -1"),
        std::string("fence-self now"), std::string("restart 2x"), std::string("restart 2 3"),
        std::string("reattest again"), std::string("declare"),
        std::string("declare federation.route.advertise:mutate:shared x"),
        std::string("withdraw federation.route.advertise:mutate 0x"),
        "propose " + peer + " " + domain + " 1x 0 gen=1",
        "endorse " + peer + " " + domain + " 1 -2 gen=1",
        "propose " + peer + " " + domain + " 1 0 gen=1;gen=2",
        std::string("lease federation.route.advertise 0 5oo"),
        std::string("lease federation.route.advertise 0 5 5"), "probe " + self,
        "probe " + self + " 127.0.0.1", "probe " + self + " 127.0.0.1 70000",
        "probe " + self + " 127.0.0.1 1x", "remote-probe " + self + " 127.0.0.1 0",
        std::string("authority federation.route.advertise mutate - x"),
        std::string("local domain.local.control administer x"), std::string("stop it")}) {
    const std::string answer = member.ask(command);
    FFED_CHECK_MSG(answer.rfind("ERR", 0) == 0, command + " -> " + answer);
  }
  FFED_CHECK_EQ(coordinator->artifacts().value().size(), artifacts);
  FFED_CHECK(coordinator->leases().value().empty());
  FFED_CHECK(coordinator->observations().value().empty());
  FFED_CHECK(member.ask("identity").find(" incarnation=1 ") != std::string::npos);
  FFED_CHECK(member.ask("reattest").rfind("OK", 0) == 0);
}

FFED_TEST(contract, nothing_runs_after_a_stop_the_member_confirmed) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  MemberProcess member(scratch, fixture, coordinator->listen_port());
  member.wait_until_it_serves();
  const std::size_t artifacts = coordinator->artifacts().value().size();
  auto socket = Socket::connect(Endpoint{"127.0.0.1", member.control});
  FFED_REQUIRE(socket.has_value());
  const std::string commands = "stop \nreattest\n";
  FFED_REQUIRE(socket.value()
                   .send_all(std::span<const std::byte>(
                       reinterpret_cast<const std::byte*>(commands.data()), commands.size()))
                   .ok());
  auto code = member.process.wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 0);
  FFED_CHECK_EQ(coordinator->artifacts().value().size(), artifacts);
}

#endif
