// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What the three programs promise on their command lines, on the operator
// channel of the coordinator, and with their exit codes. Each case starts the
// real programs.
#if defined(FFED_COORDINATOR_BIN)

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
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "fabric_federation/control.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/process.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;
using namespace ffed_test;

namespace {

unsigned long process_number() {
#if defined(_WIN32)
  return static_cast<unsigned long>(::GetCurrentProcessId());
#else
  return static_cast<unsigned long>(::getpid());
#endif
}

struct Scratch {
  std::filesystem::path directory;

  Scratch() {
    static std::atomic<unsigned> counter{0};
    directory = std::filesystem::temp_directory_path() /
                ("ffed-contract-tools-" + std::to_string(process_number()) + "-" +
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

struct Ended {
  int code = -1;
  std::string out;
  std::string err;
};

Ended run(const Scratch& scratch, const std::string& program,
          const std::vector<std::string>& arguments) {
  ProcessSpec spec;
  spec.executable = program;
  spec.arguments = arguments;
  spec.stdout_path = scratch.file("run.out");
  spec.stderr_path = scratch.file("run.err");
  auto child = ChildProcess::spawn(spec);
  FFED_REQUIRE(child.has_value());
  auto code = child.value().wait();
  FFED_REQUIRE(code.has_value());
  return Ended{code.value(), content_of(spec.stdout_path), content_of(spec.stderr_path)};
}

std::string federation_name() { return FederationId::derive("contract-tools", 1).to_string(); }

// The value behind `key` on the line of `text` that starts with `line`, once
// that line is complete.
std::string word_after(const std::string& text, const std::string& line, const std::string& key) {
  const std::size_t start = text.rfind(line, 0) == 0 ? 0 : text.find("\n" + line);
  if (start == std::string::npos) {
    return std::string();
  }
  const std::size_t end = text.find('\n', start + 1);
  const std::size_t at = text.find(key, start);
  if (end == std::string::npos || at == std::string::npos || at > end) {
    return std::string();
  }
  const std::string rest = text.substr(at + key.size(), end - at - key.size());
  return rest.substr(0, rest.find_first_of(" \r"));
}

// A coordinator in its own process with an operator channel.
struct Daemon {
  ChildProcess process;
  std::string out;
  std::uint16_t control = 0;

  Daemon(const Scratch& scratch, const std::vector<std::string>& more) {
    ProcessSpec spec;
    spec.executable = FFED_COORDINATOR_BIN;
    spec.arguments = {"--federation", federation_name(), "--listen", "--control-port", "0"};
    spec.arguments.insert(spec.arguments.end(), more.begin(), more.end());
    spec.stdout_path = scratch.file("daemon.out");
    spec.stderr_path = scratch.file("daemon.err");
    out = spec.stdout_path;
    auto spawned = ChildProcess::spawn(spec);
    FFED_REQUIRE(spawned.has_value());
    process = std::move(spawned.value());
    for (;;) {
      const bool running = process.running();
      const std::string port = word_after(content_of(out), "CONTROL ", "CONTROL ");
      if (!port.empty()) {
        control = static_cast<std::uint16_t>(std::stoi(port));
        return;
      }
      FFED_REQUIRE(running);
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }
  ~Daemon() {
    const Status ended = process.terminate_now();
    (void)ended;
  }
  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  [[nodiscard]] std::string ask(const std::string& command) const {
    auto reply = send_control_command(control, command);
    FFED_REQUIRE(reply.has_value());
    return reply.value();
  }
};

// Sends bytes as they are and returns all that comes back.
std::string raw_exchange(std::uint16_t port, const std::string& bytes, bool end_after = true) {
  auto socket = Socket::connect(Endpoint{"127.0.0.1", port});
  FFED_REQUIRE(socket.has_value());
  FFED_REQUIRE(socket.value()
                   .send_all(std::span<const std::byte>(
                       reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()))
                   .ok());
  if (end_after) {
    FFED_REQUIRE(socket.value().shutdown_send().ok());
  }
  std::string answer;
  std::byte chunk[512];
  for (;;) {
    auto read = socket.value().recv_some(std::span<std::byte>(chunk, sizeof(chunk)));
    if (!read.has_value() || read.value() == 0) {
      return answer;
    }
    answer.append(reinterpret_cast<const char*>(chunk), read.value());
  }
}

std::unique_ptr<FederationCoordinator> serving(const FederationFixture& fixture,
                                               const std::filesystem::path& journal = {}) {
  CoordinatorConfig config;
  config.federation = fixture.federation;
  config.node = fixture.coordinator_node;
  config.policy = fixture.policy;
  config.listen = true;
  config.bootstrap = true;
  config.founder = fixture.founder.declaration;
  config.journal_path = journal;
  auto created = FederationCoordinator::create(config);
  FFED_REQUIRE(created.has_value());
  FFED_REQUIRE(created.value()->start().ok());
  return std::move(created.value());
}

}  // namespace

FFED_TEST(contract, the_coordinator_refuses_a_wrong_command_line_before_it_has_an_effect) {
  const Scratch scratch;
  const std::string journal = scratch.file("never.fedjournal");
  const std::vector<std::vector<std::string>> wrong = {
      {"--workerz", "3"},
      {"--workers", "4x"},
      {"--workers", "0"},
      {"--workers", "65"},
      {"--port", "70000"},
      {"--port", "1x"},
      {"--port", "-1"},
      {"--port", ""},
      {"--control-port", "65536"},
      {"--workers", "4", "--workers", "5"},
      {"--description", "--bootstrap"},
      {"surplus"},
      {"--description"},
  };
  for (const std::vector<std::string>& words : wrong) {
    // --stats ends a coordinator that accepts the words.
    std::vector<std::string> arguments = {"--stats", "--federation", federation_name(), "--state",
                                          journal};
    arguments.insert(arguments.end(), words.begin(), words.end());
    const Ended ended = run(scratch, FFED_COORDINATOR_BIN, arguments);
    FFED_CHECK_MSG(ended.code == 2, words.front() + " -> " + std::to_string(ended.code));
    FFED_CHECK(!ended.err.empty());
    FFED_CHECK_MSG(!std::filesystem::exists(journal), words.front());
    std::filesystem::remove(journal);
  }
  const Ended good = run(scratch, FFED_COORDINATOR_BIN,
                         {"--stats", "--federation", federation_name(), "--state", journal,
                          "--workers", "64", "--port", "0", "--description", "two words"});
  FFED_CHECK_EQ(good.code, 0);
  FFED_CHECK(std::filesystem::exists(journal));
}

FFED_TEST(contract, a_constitution_is_read_as_written_or_refused) {
  const Scratch scratch;
  const auto with = [&](const std::string& spec) {
    return run(scratch, FFED_COORDINATOR_BIN,
               {"--stats", "--federation", federation_name(), "--bootstrap", "--founder-spec",
                spec})
        .code;
  };
  FFED_CHECK_EQ(with("gen=18446744073709551617"), 2);
  FFED_CHECK_EQ(with("gen="), 2);
  FFED_CHECK_EQ(with("gen=1;gen=2"), 2);
  FFED_CHECK_EQ(with("caps=federation.protocol.v1:1:knwon"), 2);
  FFED_CHECK_EQ(with("caps=federation.protocol.v1::known"), 2);
  FFED_CHECK_EQ(with("caps=federation.protocol.v1:1:known:2"), 2);
  FFED_CHECK_EQ(with("delegated=federation.route.advertise:mutate:shared:1:2:3"), 2);
  FFED_CHECK_EQ(with("delegated=federation.route.advertise:mutate:shared:1:18446744073709551617"),
                2);
  FFED_CHECK_EQ(with("gen=1;caps=federation.protocol.v1:1:known;"
                     "delegated=federation.route.advertise:mutate:shared:1:500;"
                     "retained=domain.x.control:administer"),
                0);
  FFED_CHECK_EQ(with("gen=1"), 0);
}

FFED_TEST(contract, the_member_refuses_a_wrong_command_line_before_it_connects) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  const std::vector<std::vector<std::string>> wrong = {
      {"--node", ""},          {"--node", "nod-1"},      {"--incarnation", "2x"},
      {"--incarnation", "0"},  {"--generation", "0x2"},  {"--probe-port", "65536"},
      {"--control-port", "a"}, {"--reatest"},            {"--spec", "gen=1", "--spec", "gen=2"},
  };
  for (const std::vector<std::string>& words : wrong) {
    // A re-attestation nobody can miss, if the words were accepted.
    std::vector<std::string> arguments = {
        "--federation",       fixture.federation.to_string(),
        "--member",           fixture.founder.member.to_string(),
        "--domain",           fixture.founder.domain.to_string(),
        "--coordinator-port", std::to_string(coordinator->listen_port()),
        "--ready-file",       scratch.file("no/such/folder")};
    arguments.insert(arguments.end(), words.begin(), words.end());
    const Ended ended = run(scratch, FFED_MEMBER_BIN, arguments);
    FFED_CHECK_MSG(ended.code == 2, words.front() + " -> " + std::to_string(ended.code));
  }
  FFED_CHECK_EQ(coordinator->stats().connections_accepted, 0u);
}

FFED_TEST(contract, the_cli_refuses_a_wrong_command_line_before_it_connects) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture);
  const std::string member = fixture.founder.member.to_string();
  const std::string domain = fixture.founder.domain.to_string();
  const std::vector<std::vector<std::string>> wrong = {
      {"stat"},
      {"retire", "--member", member},
      {"stats", "--jsno"},
      {"stats", "extra"},
      {"fence", "--member", "mbr-12"},
      {"reconcile"},
      {"reconcile", "--epoch", "1x"},
      {"advance-epoch", "--epoch", "99999999999999999999"},
      {"advance-time"},
      {"advance-time", "--tick", "-1"},
      {"explain", "--member", member, "--domain", domain, "--scope", "federation.route.advertise",
       "--lease", "lse-zz"},
      {"explain", "--member", member, "--domain", domain, "--scope", "federation.route.advertise",
       "--generation", "one"},
  };
  for (const std::vector<std::string>& words : wrong) {
    std::vector<std::string> arguments = words;
    arguments.insert(arguments.end(), {"--federation", fixture.federation.to_string(), "--port",
                                       std::to_string(coordinator->listen_port())});
    const Ended ended = run(scratch, FFED_CLI_BIN, arguments);
    FFED_CHECK_MSG(ended.code == 2, words.front() + " -> " + std::to_string(ended.code));
    FFED_CHECK(!ended.err.empty());
  }
  FFED_CHECK_EQ(coordinator->stats().connections_accepted, 0u);
  FFED_CHECK_EQ(run(scratch, FFED_CLI_BIN, {"permutation", "--rounds", "2", "--count", "3x"}).code,
                2);
  FFED_CHECK_EQ(run(scratch, FFED_CLI_BIN, {"demo", "--seed", "x"}).code, 2);
}

FFED_TEST(contract, two_dashes_end_the_options) {
  const Scratch scratch;
  FFED_CHECK_EQ(run(scratch, FFED_CLI_BIN,
                    {"permutation", "--rounds", "2", "--", "--count", "99"})
                    .code,
                0);
}

FFED_TEST(contract, the_cli_tells_the_incarnation_and_the_durability_of_the_coordinator) {
  const Scratch scratch;
  const FederationFixture fixture;
  auto coordinator = serving(fixture, scratch.file("durable.fedjournal"));
  const Ended ended =
      run(scratch, FFED_CLI_BIN,
          {"stats", "--federation", fixture.federation.to_string(), "--port",
           std::to_string(coordinator->listen_port())});
  FFED_CHECK_EQ(ended.code, 0);
  FFED_CHECK_EQ(word_after(ended.out, "durable=", "durable="), std::string("true"));
  FFED_CHECK_EQ(word_after(ended.out, "coordinator_incarnation=", "coordinator_incarnation="),
                std::to_string(coordinator->incarnation().value()));
}

FFED_TEST(contract, an_answer_that_cannot_be_written_is_a_failure) {
#if defined(_WIN32)
  // Standard output is a file that is open for reading only.
  const Scratch scratch;
  const std::string path = scratch.file("read-only.out");
  { std::ofstream(path) << "kept"; }
  SECURITY_ATTRIBUTES inherit{};
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  const HANDLE file = ::CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, &inherit,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  FFED_REQUIRE(file != INVALID_HANDLE_VALUE);
  for (const std::string& words :
       {std::string(FFED_CLI_BIN) + "\" transport",
        std::string(FFED_CLI_BIN) + "\" permutation --count 2 --rounds 2",
        std::string(FFED_COORDINATOR_BIN) + "\" --describe"}) {
    std::string command = "\"" + words;
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = file;
    PROCESS_INFORMATION started{};
    FFED_REQUIRE(::CreateProcessA(nullptr, command.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &startup, &started));
    ::CloseHandle(started.hThread);
    ::WaitForSingleObject(started.hProcess, INFINITE);
    DWORD code = 0;
    ::GetExitCodeProcess(started.hProcess, &code);
    ::CloseHandle(started.hProcess);
    FFED_CHECK_MSG(code == 1, words + " -> " + std::to_string(code));
  }
  ::CloseHandle(file);
  FFED_CHECK_EQ(content_of(path), std::string("kept"));
#elif defined(__linux__)
  ProcessSpec spec;
  spec.executable = FFED_CLI_BIN;
  spec.arguments = {"transport"};
  spec.stdout_path = "/dev/full";
  auto child = ChildProcess::spawn(spec);
  FFED_REQUIRE(child.has_value());
  auto code = child.value().wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 1);
#endif
}

FFED_TEST(contract, a_ready_file_that_cannot_be_written_ends_the_coordinator) {
  const Scratch scratch;
  const Ended ended = run(scratch, FFED_COORDINATOR_BIN,
                          {"--federation", federation_name(), "--listen", "--control-port", "0",
                           "--ready-file", scratch.file("no/such/folder")});
  FFED_CHECK_EQ(ended.code, 1);
  FFED_CHECK(!ended.err.empty());
}

FFED_TEST(contract, a_taken_control_port_ends_the_coordinator_before_it_says_ready) {
  const Scratch scratch;
  auto taken = Listener::bind_loopback(0, 1);
  FFED_REQUIRE(taken.has_value());
  const std::string journal = scratch.file("never.fedjournal");
  const Ended ended = run(scratch, FFED_COORDINATOR_BIN,
                          {"--federation", federation_name(), "--listen", "--state", journal,
                           "--control-port", std::to_string(taken.value().port())});
  FFED_CHECK_EQ(ended.code, 1);
  FFED_CHECK(ended.out.find("READY") == std::string::npos);
  FFED_CHECK(!std::filesystem::exists(journal));
}

FFED_TEST(contract, a_stop_the_coordinator_confirms_stops_it) {
  for (const char* command : {"stop", "stop ", " stop", "stop\r"}) {
    const Scratch scratch;
    Daemon daemon(scratch, {});
    FFED_CHECK_EQ(raw_exchange(daemon.control, std::string(command) + "\n"),
                  std::string("OK stopping\n"));
    auto code = daemon.process.wait();
    FFED_REQUIRE(code.has_value());
    FFED_CHECK_EQ(code.value(), 0);
    FFED_CHECK(content_of(daemon.out).find("STOPPED") != std::string::npos);
  }
}

FFED_TEST(contract, an_operator_command_is_understood_as_a_whole_or_refused) {
  const Scratch scratch;
  const std::string founder = MemberId::derive("contract-tools-founder", 1).to_string();
  Daemon daemon(scratch, {"--bootstrap", "--founder-member", founder});
  const std::string before = daemon.ask("digest");
  FFED_REQUIRE(before.rfind("OK digest=", 0) == 0);
  for (const std::string& command :
       {std::string("advance-epoch -1"), std::string("advance-epoch 2x"),
        std::string("advance-epoch"), std::string("advance-epoch 99999999999999999999"),
        std::string("advance-time -1"), std::string("advance-time 50 60"),
        std::string("advance-time 5o"), std::string("reconcile 1x"), std::string("reconcile 1 2"),
        "fence " + founder + " now", "fence " + founder.substr(0, 12), "retire " + founder + " x",
        std::string("stats now"), std::string("stop it"), std::string("STOP"), std::string("")}) {
    const std::string reply = daemon.ask(command);
    FFED_CHECK_MSG(reply.rfind("ERR", 0) == 0, "'" + command + "' -> " + reply);
  }
  FFED_CHECK_EQ(daemon.ask("digest"), before);
  FFED_CHECK_EQ(daemon.ask("advance-epoch 2 a reason of several words"),
                std::string("OK advanced"));
  FFED_CHECK(daemon.ask("stats").find(" epoch=2 ") != std::string::npos);
}

FFED_TEST(contract, several_commands_at_once_are_answered_in_order_up_to_the_stop) {
  const Scratch scratch;
  Daemon daemon(scratch, {});
  const std::string answers = raw_exchange(daemon.control, "stats\nnothing\ntransport\nstop\nstats\n");
  std::istringstream lines(answers);
  std::string line;
  std::vector<std::string> starts;
  while (std::getline(lines, line)) {
    starts.push_back(line.substr(0, 6));
  }
  FFED_REQUIRE(starts.size() == 4u);
  FFED_CHECK_EQ(starts[0], std::string("OK dig"));
  FFED_CHECK_EQ(starts[1], std::string("ERR un"));
  FFED_CHECK_EQ(starts[2], std::string("OK REA"));
  FFED_CHECK_EQ(starts[3], std::string("OK sto"));
  auto code = daemon.process.wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 0);
}

FFED_TEST(contract, a_command_without_an_end_is_refused_and_the_channel_lives) {
  const Scratch scratch;
  Daemon daemon(scratch, {});
  // One byte more than the longest command, and no end of line.
  const std::string answer =
      raw_exchange(daemon.control, std::string(kMaxFramePayloadBytes + 1u, 'x'), false);
  FFED_CHECK(answer.rfind("ERR", 0) == 0);
  FFED_CHECK(daemon.ask("stats").rfind("OK", 0) == 0);
}

FFED_TEST(contract, the_multi_process_example_fails_when_a_step_fails) {
  // Built next to the tools, when the examples are built.
  std::filesystem::path example = std::filesystem::path(FFED_CLI_BIN).parent_path().parent_path() /
                                  "examples" / "ffed_example_multi_process";
  example += std::filesystem::path(FFED_CLI_BIN).extension();
  if (!std::filesystem::exists(example)) {
    return;
  }
  const Scratch scratch;
  // The control port of its first member belongs to somebody else.
  auto taken = Listener::bind_loopback(7411, 8);
  FFED_REQUIRE(taken.has_value());
  const Ended ended = run(scratch, example.string(), {});
  FFED_CHECK(ended.code != 0);
}

#endif
