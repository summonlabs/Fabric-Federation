// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What net.hpp, client.hpp, process.hpp and control.hpp promise.
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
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

#include "fabric_federation/client.hpp"
#include "fabric_federation/control.hpp"
#include "fabric_federation/net.hpp"
#include "fabric_federation/process.hpp"
#include "fabric_federation/protocol.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;

namespace {

// ---- this program as its own child ----------------------------------------

std::string own_path() {
#if defined(_WIN32)
  char buffer[1024] = {0};
  const DWORD length = ::GetModuleFileNameA(nullptr, buffer, sizeof(buffer));
  return std::string(buffer, length);
#else
  return std::filesystem::read_symlink("/proc/self/exe").string();
#endif
}

std::vector<std::string> own_arguments() {
  std::vector<std::string> out;
#if defined(_WIN32)
  for (int i = 0; i < __argc; ++i) {
    out.emplace_back(__argv[i]);
  }
#else
  std::ifstream stream("/proc/self/cmdline", std::ios::binary);
  std::string item;
  while (std::getline(stream, item, '\0')) {
    out.push_back(item);
  }
#endif
  return out;
}

void write_file(const std::string& path, const std::string& text) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream << text;
}

std::string read_file(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream text;
  text << stream.rdbuf();
  return text.str();
}

std::string joined(const std::vector<std::string>& items) {
  std::string out;
  for (const std::string& item : items) {
    out.append("[" + item + "]\n");
  }
  return out;
}

// Started with "--child <what> ...", the program does that and ends before the
// test harness sees the command line.
struct Child {
  Child() {
    const std::vector<std::string> arguments = own_arguments();
    if (arguments.size() < 3 || arguments[1] != "--child") {
      return;
    }
    int code = 0;
    const std::string& what = arguments[2];
    if (what == "arguments") {
      write_file(arguments[3],
                 joined(std::vector<std::string>(arguments.begin() + 4, arguments.end())));
    } else if (what == "exit") {
      code = std::atoi(arguments[3].c_str());
    } else if (what == "say") {
      std::fputs("said to the output", stdout);
      std::fputs("said to the error output", stderr);
      std::fflush(stdout);
      std::fflush(stderr);
    } else if (what == "discard") {
      ProcessSpec spec;
      spec.executable = own_path();
      spec.arguments = {"--child", "say"};
      auto inner = ChildProcess::spawn(spec);
      code = inner.has_value() && inner.value().wait().has_value() ? 0 : 9;
    } else if (what == "stay") {
      write_file(arguments[3], "here\n");
      // Until the case takes the file away or ends this process.
      std::error_code error;
      while (std::filesystem::exists(arguments[3], error)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
    std::_Exit(code);
  }
};

const Child child;

struct Scratch {
  std::filesystem::path directory;

  Scratch() {
    static std::atomic<unsigned> counter{0};
#if defined(_WIN32)
    const auto process = static_cast<unsigned long long>(::GetCurrentProcessId());
#else
    const auto process = static_cast<unsigned long long>(::getpid());
#endif
    directory = std::filesystem::temp_directory_path() /
                ("ffed-transport-" + std::to_string(process) + "-" +
                 std::to_string(counter.fetch_add(1)));
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directories(directory, error);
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

ProcessSpec own_child(std::vector<std::string> arguments) {
  ProcessSpec spec;
  spec.executable = own_path();
  spec.arguments = std::move(arguments);
  spec.arguments.insert(spec.arguments.begin(), "--child");
  return spec;
}

// ---- a peer on the other end of a real connection -------------------------

std::vector<std::byte> bytes_of(const std::string& text) {
  std::vector<std::byte> out(text.size());
  if (!text.empty()) {
    std::memcpy(out.data(), text.data(), text.size());
  }
  return out;
}

// The bytes of one correct frame.
std::vector<std::byte> frame_of(MessageType type, std::span<const std::byte> payload) {
  std::vector<std::byte> frame(16 + payload.size() + Digest::kSize);
  store_u32_le(frame.data(), static_cast<std::uint32_t>(12 + payload.size() + Digest::kSize));
  store_u32_le(frame.data() + 4, kFrameMagic);
  const std::uint16_t version = kWireProtocolVersion;
  std::memcpy(frame.data() + 8, &version, 2);
  const auto number = static_cast<std::uint16_t>(type);
  std::memcpy(frame.data() + 10, &number, 2);
  store_u32_le(frame.data() + 12, static_cast<std::uint32_t>(payload.size()));
  if (!payload.empty()) {
    std::memcpy(frame.data() + 16, payload.data(), payload.size());
  }
  const Digest digest =
      Sha256::hash(std::span<const std::byte>(frame.data() + 4, 12 + payload.size()));
  std::memcpy(frame.data() + 16 + payload.size(), digest.data(), Digest::kSize);
  return frame;
}

// Welcomes one client, answers its first request with the given bytes and then
// only reads until the client has gone.
class OneAnswer {
 public:
  OneAnswer(const FederationId& federation, std::vector<std::byte> answer)
      : federation_(federation), answer_(std::move(answer)) {
    auto listener = Listener::bind_loopback(0, 4);
    FFED_REQUIRE(listener.has_value());
    listener_ = std::move(listener.value());
    thread_ = std::thread([this] { serve(); });
  }
  ~OneAnswer() {
    const Status closed = listener_.close();
    (void)closed;
    thread_.join();
  }
  OneAnswer(const OneAnswer&) = delete;
  OneAnswer& operator=(const OneAnswer&) = delete;
  [[nodiscard]] Endpoint endpoint() const { return Endpoint{"127.0.0.1", listener_.port()}; }

 private:
  void serve() {
    auto accepted = listener_.accept();
    if (!accepted.has_value()) {
      return;
    }
    Socket& socket = accepted.value();
    if (!read_message(socket).has_value()) {
      return;
    }
    WelcomeResponse welcome;
    welcome.federation = federation_;
    Writer writer;
    if (!welcome.encode(writer).ok() ||
        !write_message(socket, MessageType::Welcome, writer.span()).ok() ||
        !read_message(socket).has_value() || !socket.send_all(answer_).ok()) {
      return;
    }
    while (read_message(socket).has_value()) {
    }
  }

  FederationId federation_;
  std::vector<std::byte> answer_;
  Listener listener_;
  std::thread thread_;
};

// A control channel that answers whatever it is sent with the given text.
class ControlReply {
 public:
  explicit ControlReply(std::string reply) : reply_(std::move(reply)) {
    auto listener = Listener::bind_loopback(0, 4);
    FFED_REQUIRE(listener.has_value());
    listener_ = std::move(listener.value());
    thread_ = std::thread([this] { serve(); });
  }
  ~ControlReply() {
    const Status closed = listener_.close();
    (void)closed;
    thread_.join();
  }
  ControlReply(const ControlReply&) = delete;
  ControlReply& operator=(const ControlReply&) = delete;
  [[nodiscard]] std::uint16_t port() const { return listener_.port(); }

 private:
  void serve() {
    auto accepted = listener_.accept();
    if (!accepted.has_value()) {
      return;
    }
    Socket& socket = accepted.value();
    std::byte buffer[256];
    auto read = socket.recv_some(buffer);
    if (!read.has_value() || !socket.send_all(bytes_of(reply_)).ok()) {
      return;
    }
    const Status ended = socket.shutdown_send();
    (void)ended;
    while (read.has_value() && read.value() != 0) {
      read = socket.recv_some(buffer);
    }
  }

  std::string reply_;
  Listener listener_;
  std::thread thread_;
};

}  // namespace

// ---- listeners and sockets -------------------------------------------------

FFED_TEST(contract, a_second_listener_on_a_taken_port_is_refused) {
  auto first = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(first.has_value());
  auto second = Listener::bind_loopback(first.value().port(), 4);
  FFED_CHECK(!second.has_value());
}

FFED_TEST(contract, a_port_can_be_taken_again_as_soon_as_its_listener_is_closed) {
  auto first = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(first.has_value());
  const std::uint16_t port = first.value().port();
  auto client = Socket::connect(Endpoint{"127.0.0.1", port});
  FFED_REQUIRE(client.has_value());
  auto served = first.value().accept();
  FFED_REQUIRE(served.has_value());
  FFED_CHECK(first.value().close().ok());
  // Once with the connection still open, once after the serving side closed it.
  {
    auto again = Listener::bind_loopback(port, 4);
    FFED_CHECK(again.has_value());
  }
  FFED_CHECK(served.value().close().ok());
  auto again = Listener::bind_loopback(port, 4);
  FFED_CHECK(again.has_value());
}

FFED_TEST(contract, closing_a_listener_ends_an_accept_in_another_thread) {
  for (int round = 0; round < 20; ++round) {
    auto listener = Listener::bind_loopback(0, 4);
    FFED_REQUIRE(listener.has_value());
    std::atomic<bool> entered{false};
    std::atomic<bool> refused{false};
    std::thread waiting([&] {
      entered.store(true);
      refused.store(!listener.value().accept().has_value());
    });
    while (!entered.load()) {
      std::this_thread::yield();
    }
    if (round % 2 == 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    FFED_CHECK(listener.value().close().ok());
    waiting.join();
    FFED_CHECK(refused.load());
  }
}

FFED_TEST(contract, sending_to_a_peer_that_has_gone_is_an_error_and_nothing_else) {
  auto listener = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(listener.has_value());
  auto client = Socket::connect(Endpoint{"127.0.0.1", listener.value().port()});
  FFED_REQUIRE(client.has_value());
  {
    auto served = listener.value().accept();
    FFED_REQUIRE(served.has_value());
  }
  const std::vector<std::byte> block(1u << 16);
  Status status = Status::success();
  while (status.ok()) {
    status = client.value().send_all(block);
  }
  FFED_CHECK_EQ(status.code(), ErrorCode::NetworkError);
}

// ---- the client -------------------------------------------------------------

FFED_TEST(contract, the_rest_of_a_failed_answer_is_not_the_answer_to_the_next_request) {
  const FederationId federation = FederationId::derive("contract-transport", 1);
  // An answer above the frame bound; what follows its length looks like the
  // answer to another question.
  DigestResponse other;
  other.artifact_count = 4711;
  Writer writer;
  FFED_REQUIRE(other.encode(writer).ok());
  std::vector<std::byte> answer(4);
  store_u32_le(answer.data(), kMaxFramePayloadBytes + 1000u);
  const std::vector<std::byte> inner = frame_of(MessageType::DigestValue, writer.span());
  answer.insert(answer.end(), inner.begin(), inner.end());

  OneAnswer peer(federation, answer);
  auto client = CoordinatorClient::connect(peer.endpoint(), federation,
                                           NodeId::derive("contract-transport", 1), Incarnation(1));
  FFED_REQUIRE(client.has_value());
  auto first = client.value().query_digest();
  FFED_CHECK(!first.has_value());
  FFED_CHECK_EQ(first.status().code(), ErrorCode::BoundsExceeded);
  auto second = client.value().query_digest();
  FFED_CHECK_MSG(!second.has_value(), "the second request was answered from the first answer");
  FFED_CHECK(!client.value().connected());
}

FFED_TEST(contract, an_error_answer_never_reaches_the_caller_as_a_success) {
  const FederationId federation = FederationId::derive("contract-transport", 2);
  Writer writer;
  FFED_REQUIRE(writer.u16(static_cast<std::uint16_t>(ErrorCode::Ok)).ok());
  FFED_REQUIRE(writer.text("", kMaxTextLength).ok());
  OneAnswer peer(federation, frame_of(MessageType::ErrorMessage, writer.span()));
  auto client = CoordinatorClient::connect(peer.endpoint(), federation,
                                           NodeId::derive("contract-transport", 1), Incarnation(1));
  FFED_REQUIRE(client.has_value());
  auto digest = client.value().query_digest();
  FFED_CHECK(!digest.has_value());
  FFED_CHECK(!digest.status().ok());
}

// ---- child processes ---------------------------------------------------------

FFED_TEST(contract, every_argument_reaches_the_child_unchanged) {
  const Scratch scratch;
  const std::vector<std::string> sent = {
      "plain", "", "two words", "C:\\a folder\\", "after", "\\\\", "say \"yes\"", "end\\\"quote",
      "a\\b", "\\\\share\\x y\\\\", "tab\there"};
  std::vector<std::string> arguments = {"arguments", scratch.file("seen")};
  arguments.insert(arguments.end(), sent.begin(), sent.end());
  auto process = ChildProcess::spawn(own_child(arguments));
  FFED_REQUIRE(process.has_value());
  auto code = process.value().wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 0);
  FFED_CHECK_EQ(read_file(scratch.file("seen")), joined(sent));
}

FFED_TEST(contract, an_empty_output_path_discards_the_stream) {
  const Scratch scratch;
  ProcessSpec spec = own_child({"discard"});
  spec.stdout_path = scratch.file("out");
  spec.stderr_path = scratch.file("err");
  auto process = ChildProcess::spawn(spec);
  FFED_REQUIRE(process.has_value());
  auto code = process.value().wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 0);
  FFED_CHECK_EQ(read_file(scratch.file("out")), std::string());
  FFED_CHECK_EQ(read_file(scratch.file("err")), std::string());
}

FFED_TEST(contract, output_goes_to_the_files_that_were_named) {
  const Scratch scratch;
  ProcessSpec spec = own_child({"say"});
  spec.stdout_path = scratch.file("out");
  spec.stderr_path = scratch.file("err");
  auto process = ChildProcess::spawn(spec);
  FFED_REQUIRE(process.has_value());
  FFED_REQUIRE(process.value().wait().has_value());
  FFED_CHECK_EQ(read_file(scratch.file("out")), std::string("said to the output"));
  FFED_CHECK_EQ(read_file(scratch.file("err")), std::string("said to the error output"));
}

FFED_TEST(contract, a_process_that_has_ended_can_be_terminated_and_keeps_its_exit_code) {
  auto process = ChildProcess::spawn(own_child({"exit", "7"}));
  FFED_REQUIRE(process.has_value());
  const std::uint64_t pid = process.value().pid();
  FFED_CHECK(pid != 0);
#if defined(_WIN32)
  // running() is asked until the process has ended by itself.
  while (process.value().running()) {
    std::this_thread::yield();
  }
#else
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
#endif
  const Status status = process.value().terminate_now();
  FFED_CHECK_MSG(status.ok(), status.to_string());
  auto code = process.value().wait();
  FFED_REQUIRE(code.has_value());
  FFED_CHECK_EQ(code.value(), 7);
}

FFED_TEST(contract, a_child_does_not_keep_the_port_of_a_listener_its_parent_closed) {
  const Scratch scratch;
  auto listener = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(listener.has_value());
  const std::uint16_t port = listener.value().port();
  auto process = ChildProcess::spawn(own_child({"stay", scratch.file("here")}));
  FFED_REQUIRE(process.has_value());
  FFED_REQUIRE(wait_for_ready_file(scratch.file("here")).has_value());
  FFED_CHECK(listener.value().close().ok());
  auto connection = Socket::connect(Endpoint{"127.0.0.1", port});
  FFED_CHECK(!connection.has_value());
  FFED_CHECK(process.value().terminate_now().ok());
}

FFED_TEST(contract, a_child_does_not_keep_a_connection_its_parent_closed) {
  const Scratch scratch;
  auto listener = Listener::bind_loopback(0, 4);
  FFED_REQUIRE(listener.has_value());
  auto client = Socket::connect(Endpoint{"127.0.0.1", listener.value().port()});
  FFED_REQUIRE(client.has_value());
  auto served = listener.value().accept();
  FFED_REQUIRE(served.has_value());
  auto process = ChildProcess::spawn(own_child({"stay", scratch.file("here")}));
  FFED_REQUIRE(process.has_value());
  FFED_REQUIRE(wait_for_ready_file(scratch.file("here")).has_value());
  FFED_CHECK(served.value().close().ok());
  std::byte buffer[8];
  auto end = client.value().recv_some(buffer);
  FFED_REQUIRE(end.has_value());
  FFED_CHECK_EQ(end.value(), std::size_t{0});
  FFED_CHECK(process.value().terminate_now().ok());
}

// ---- the control channel -----------------------------------------------------

FFED_TEST(contract, a_control_command_is_exactly_one_line) {
  ControlReply channel("OK one\n");
  auto reply = send_control_command(channel.port(), "stats\nstop");
  FFED_CHECK(!reply.has_value());
  FFED_CHECK_EQ(reply.status().code(), ErrorCode::InvalidArgument);
}

FFED_TEST(contract, a_control_reply_is_exactly_one_line) {
  ControlReply channel("OK first\nOK second\n");
  auto reply = send_control_command(channel.port(), "stats");
  FFED_REQUIRE(reply.has_value());
  FFED_CHECK_EQ(reply.value(), std::string("OK first"));
}

FFED_TEST(contract, a_control_reply_that_was_cut_off_is_a_failure) {
  ControlReply channel("OK digest=00112233");
  auto reply = wait_for_control(channel.port(), "stats", 1, 0);
  FFED_CHECK(!reply.has_value());
  FFED_CHECK_EQ(reply.status().code(), ErrorCode::Truncated);
}

FFED_TEST(contract, a_missing_readiness_file_is_reported_whatever_its_name_is) {
  const Scratch scratch;
  const std::filesystem::path path = scratch.directory / std::filesystem::path(u"\u4e2d\u6587");
  auto missing = wait_for_ready_file(path, 2, 0);
  FFED_CHECK(!missing.has_value());
  FFED_CHECK_EQ(missing.status().code(), ErrorCode::NotFound);
}
