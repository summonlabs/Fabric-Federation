// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract of the journal, as docs/persistence.md and journal.hpp state it.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "fabric_federation/codec.hpp"
#include "fabric_federation/journal.hpp"
#include "test_harness.hpp"

using namespace fabric_federation;

namespace {

constexpr std::size_t kRecordOverhead = kJournalRecordHeaderBytes + Digest::kSize + 4;

struct Scratch {
  std::filesystem::path directory;
  Scratch() {
    static int counter = 0;
    std::ostringstream name;
    name << "ffed-contract-journal-" << static_cast<const void*>(this) << '-' << ++counter << '-'
#if defined(_WIN32)
         << ::GetCurrentProcessId();
#else
         << counter;
#endif
    directory = std::filesystem::temp_directory_path() / name.str();
    std::filesystem::remove_all(directory);
    std::filesystem::create_directories(directory);
  }
  ~Scratch() {
    std::error_code ignored;
    std::filesystem::remove_all(directory, ignored);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;
};

using Bytes = std::vector<std::byte>;

Bytes read_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream content;
  content << in.rdbuf();
  const std::string text = content.str();
  Bytes out(text.size());
  std::transform(text.begin(), text.end(), out.begin(),
                 [](char c) { return static_cast<std::byte>(static_cast<unsigned char>(c)); });
  return out;
}

void write_file(const std::filesystem::path& path, const Bytes& bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  out.close();
  FFED_REQUIRE(!out.fail());
}

Bytes payload_of(std::size_t index, std::size_t size) {
  return Bytes(size, static_cast<std::byte>((index + 1) & 0xffU));
}

/// `count` records with payloads of 40, 41, 42 ... bytes, closed again.
Bytes journal_with(const std::filesystem::path& path, std::size_t count) {
  auto journal = Journal::open(path, JournalOpenMode::CreateTruncating);
  FFED_REQUIRE(journal.has_value());
  for (std::size_t i = 0; i < count; ++i) {
    FFED_REQUIRE(journal.value().append(JournalRecordType::Artifact, payload_of(i, 40 + i)).ok());
  }
  FFED_REQUIRE(journal.value().close().ok());
  return read_file(path);
}

std::size_t offset_of_record(std::size_t index) {
  std::size_t offset = kJournalHeaderBytes;
  for (std::size_t i = 0; i < index; ++i) {
    offset += kRecordOverhead + 40 + i;
  }
  return offset;
}

/// Writes the digest a record has to carry for its present header and payload.
void seal(Bytes& bytes, std::size_t offset) {
  const std::size_t payload = load_u32_le(bytes.data() + offset);
  const std::size_t covered = kJournalRecordHeaderBytes + payload;
  const Digest digest =
      Sha256::hash(std::span<const std::byte>(bytes.data() + offset, covered));
  std::memcpy(bytes.data() + offset + covered, digest.data(), Digest::kSize);
}

std::size_t records_in(Journal& journal) {
  auto records = journal.load(1024, kMaxJournalRecordBytes);
  FFED_REQUIRE(records.has_value());
  return records.value().size();
}

JournalRecord record_of(std::size_t index, std::size_t size) {
  JournalRecord record;
  record.payload = payload_of(index, size);
  return record;
}

}  // namespace

FFED_TEST(contract, every_cut_through_the_last_record_is_a_torn_tail) {
  Scratch scratch;
  const auto path = scratch.directory / "torn.fedjournal";
  const Bytes complete = journal_with(path, 4);
  for (std::size_t size = offset_of_record(3) + 1; size < complete.size(); ++size) {
    write_file(path, Bytes(complete.begin(), complete.begin() + static_cast<std::ptrdiff_t>(size)));
    auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
    FFED_REQUIRE(journal.has_value());
    FFED_REQUIRE(journal.value().recovery().outcome == RecoveryOutcome::TornTailRecovered);
    FFED_REQUIRE(journal.value().writable());
    FFED_REQUIRE(records_in(journal.value()) == 3);
    FFED_REQUIRE(journal.value().append(JournalRecordType::Artifact, payload_of(3, 9)).ok());
    FFED_REQUIRE(journal.value().close().ok());
    auto again = Journal::open(path, JournalOpenMode::ReadOnlyExisting);
    FFED_REQUIRE(again.has_value());
    FFED_REQUIRE(again.value().recovery().outcome == RecoveryOutcome::Clean);
    FFED_REQUIRE(again.value().recovery().record_count == 4);
  }
}

FFED_TEST(contract, a_damaged_length_never_cuts_off_the_records_behind_it) {
  Scratch scratch;
  const auto path = scratch.directory / "length.fedjournal";
  const Bytes complete = journal_with(path, 6);
  for (std::size_t index = 0; index < 6; ++index) {
    // Longer than what is left of the file, and inside of the payload bound.
    for (const std::uint32_t length : {4096U, 100000U, 1U << 20}) {
      Bytes damaged = complete;
      store_u32_le(damaged.data() + offset_of_record(index), length);
      write_file(path, damaged);
      auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
      FFED_REQUIRE(journal.has_value());
      FFED_CHECK_EQ(journal.value().recovery().outcome, RecoveryOutcome::CorruptRecord);
      FFED_CHECK(!journal.value().writable());
      FFED_CHECK_EQ(journal.value().recovery().record_count, index);
      (void)journal.value().close();
      FFED_REQUIRE(read_file(path) == damaged);
    }
  }
}

FFED_TEST(contract, a_journal_above_its_size_bound_is_not_writable) {
  Scratch scratch;
  const auto path = scratch.directory / "large.fedjournal";
  const Bytes complete = journal_with(path, 6);
  JournalOptions options;
  options.max_bytes = offset_of_record(4) + 10;
  auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite, options);
  FFED_REQUIRE(journal.has_value());
  FFED_CHECK_EQ(journal.value().recovery().outcome, RecoveryOutcome::BoundsExceeded);
  FFED_CHECK(!journal.value().recovery().diagnostics.empty());
  FFED_CHECK(!journal.value().writable());
  (void)journal.value().close();
  FFED_CHECK(read_file(path) == complete);

  options.max_bytes = complete.size();
  auto exact = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite, options);
  FFED_REQUIRE(exact.has_value());
  FFED_CHECK_EQ(exact.value().recovery().outcome, RecoveryOutcome::Clean);
  FFED_CHECK_EQ(exact.value().append(JournalRecordType::Artifact, payload_of(0, 1)).code(),
                ErrorCode::CapacityExceeded);
}

FFED_TEST(contract, a_journal_that_is_only_read_closes_without_an_error) {
  Scratch scratch;
  const auto path = scratch.directory / "read.fedjournal";
  (void)journal_with(path, 3);
  auto journal = Journal::open(path, JournalOpenMode::ReadOnlyExisting);
  FFED_REQUIRE(journal.has_value());
  FFED_REQUIRE(records_in(journal.value()) == 3);
  FFED_CHECK(journal.value().flush().ok());
  FFED_CHECK(journal.value().close().ok());
}

FFED_TEST(contract, an_empty_file_that_is_only_read_has_no_header) {
  Scratch scratch;
  const auto path = scratch.directory / "empty.fedjournal";
  write_file(path, Bytes());
  auto journal = Journal::open(path, JournalOpenMode::ReadOnlyExisting);
  FFED_REQUIRE(journal.has_value());
  FFED_CHECK_EQ(journal.value().recovery().outcome, RecoveryOutcome::InvalidHeader);
  FFED_CHECK(!journal.value().writable());
  (void)journal.value().close();
  FFED_CHECK(read_file(path).empty());
}

FFED_TEST(contract, a_compaction_never_replaces_a_history_that_is_not_writable) {
  Scratch scratch;
  const auto path = scratch.directory / "damaged.fedjournal";
  Bytes damaged = journal_with(path, 5);
  damaged[offset_of_record(2) + kJournalRecordHeaderBytes] ^= std::byte{0xff};
  write_file(path, damaged);
  {
    auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
    FFED_REQUIRE(journal.has_value());
    FFED_REQUIRE(journal.value().recovery().outcome == RecoveryOutcome::CorruptRecord);
    FFED_CHECK_EQ(journal.value().compact({record_of(0, 8)}).code(), ErrorCode::Refused);
    (void)journal.value().close();
  }
  FFED_CHECK(read_file(path) == damaged);

  const Bytes good = journal_with(path, 5);
  {
    auto journal = Journal::open(path, JournalOpenMode::ReadOnlyExisting);
    FFED_REQUIRE(journal.has_value());
    FFED_CHECK_EQ(journal.value().compact({record_of(0, 8)}).code(), ErrorCode::Refused);
    (void)journal.value().close();
  }
  FFED_CHECK(read_file(path) == good);
}

FFED_TEST(contract, a_compaction_writes_nothing_that_would_not_open_again) {
  Scratch scratch;
  const auto path = scratch.directory / "compacted.fedjournal";
  (void)journal_with(path, 5);
  JournalOptions options;
  options.max_payload_bytes = 256;
  options.max_bytes = 2048;
  auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite, options);
  FFED_REQUIRE(journal.has_value());

  FFED_CHECK_EQ(journal.value().compact({record_of(0, 8), record_of(1, 257)}).code(),
                ErrorCode::BoundsExceeded);
  JournalRecord unknown = record_of(0, 8);
  unknown.type = static_cast<JournalRecordType>(77);
  FFED_CHECK(!journal.value().compact({unknown}).ok());
  // docs/persistence.md: a write that would cross the size is CAPACITY_EXCEEDED.
  FFED_CHECK_EQ(journal.value().compact(std::vector<JournalRecord>(9, record_of(0, 256))).code(),
                ErrorCode::CapacityExceeded);

  FFED_REQUIRE(journal.value().is_open());
  FFED_CHECK(journal.value().writable());
  FFED_CHECK_EQ(records_in(journal.value()), std::size_t{5});
  FFED_REQUIRE(journal.value().close().ok());
  auto again = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite, options);
  FFED_REQUIRE(again.has_value());
  FFED_CHECK_EQ(again.value().recovery().outcome, RecoveryOutcome::Clean);
  FFED_CHECK_EQ(again.value().recovery().record_count, std::size_t{5});
}

FFED_TEST(contract, a_record_of_an_unknown_type_is_never_appended) {
  Scratch scratch;
  const auto path = scratch.directory / "type.fedjournal";
  {
    auto journal = Journal::open(path, JournalOpenMode::CreateTruncating);
    FFED_REQUIRE(journal.has_value());
    FFED_REQUIRE(journal.value().append(JournalRecordType::Artifact, payload_of(0, 8)).ok());
    for (const std::uint16_t type : {std::uint16_t{0}, std::uint16_t{12}, std::uint16_t{65535}}) {
      FFED_CHECK(
          !journal.value().append(static_cast<JournalRecordType>(type), payload_of(1, 8)).ok());
    }
    FFED_REQUIRE(journal.value().append(JournalRecordType::EpochState, payload_of(2, 8)).ok());
    FFED_REQUIRE(journal.value().close().ok());
  }
  auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
  FFED_REQUIRE(journal.has_value());
  FFED_CHECK_EQ(journal.value().recovery().outcome, RecoveryOutcome::Clean);
  FFED_CHECK_EQ(journal.value().recovery().record_count, std::size_t{2});
}

FFED_TEST(contract, an_exhausted_sequence_adds_nothing_to_the_history) {
  constexpr std::uint64_t kLast = std::numeric_limits<std::uint64_t>::max();
  Scratch scratch;
  const auto path = scratch.directory / "sequence.fedjournal";
  for (const std::uint64_t sequence : {kLast, kLast - 1}) {
    Bytes bytes = journal_with(path, 1);
    store_u64_le(bytes.data() + kJournalHeaderBytes + 8, sequence);
    seal(bytes, kJournalHeaderBytes);
    write_file(path, bytes);
    std::size_t accepted = 1;
    {
      auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
      FFED_REQUIRE(journal.has_value());
      FFED_REQUIRE(journal.value().recovery().outcome == RecoveryOutcome::Clean);
      for (std::size_t i = 0; i < 3; ++i) {
        if (journal.value().append(JournalRecordType::Artifact, payload_of(i, 8)).ok()) {
          ++accepted;
        }
      }
      FFED_REQUIRE(journal.value().close().ok());
    }
    auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
    FFED_REQUIRE(journal.has_value());
    FFED_CHECK_EQ(journal.value().recovery().outcome, RecoveryOutcome::Clean);
    FFED_CHECK_EQ(journal.value().recovery().record_count, accepted);
  }
}

#if defined(_WIN32)

namespace {

/// Another program that reads the file and does not let go of it.
class ForeignReader {
 public:
  explicit ForeignReader(const std::filesystem::path& path)
      : handle_(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) {
    FFED_REQUIRE(handle_ != INVALID_HANDLE_VALUE);
  }
  ~ForeignReader() { ::CloseHandle(handle_); }
  ForeignReader(const ForeignReader&) = delete;
  ForeignReader& operator=(const ForeignReader&) = delete;
  void lock(std::uint64_t offset, std::uint32_t size) {
    OVERLAPPED at{};
    at.Offset = static_cast<DWORD>(offset);
    FFED_REQUIRE(::LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, size, 0, &at) != 0);
  }
  void unlock(std::uint64_t offset, std::uint32_t size) {
    OVERLAPPED at{};
    at.Offset = static_cast<DWORD>(offset);
    FFED_REQUIRE(::UnlockFileEx(handle_, 0, size, 0, &at) != 0);
  }

 private:
  HANDLE handle_;
};

}  // namespace

FFED_TEST(contract, a_compaction_that_cannot_take_the_place_keeps_the_journal_in_use) {
  Scratch scratch;
  const auto path = scratch.directory / "held.fedjournal";
  const Bytes before = journal_with(path, 5);
  auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
  FFED_REQUIRE(journal.has_value());
  {
    const ForeignReader reader(path);
    FFED_CHECK_EQ(journal.value().compact({record_of(0, 8)}).code(), ErrorCode::IoError);
  }
  FFED_CHECK(read_file(path) == before || !journal.value().is_open());
  FFED_CHECK(!std::filesystem::exists(scratch.directory / "held.fedjournal.tmp"));
  FFED_REQUIRE(journal.value().is_open());
  FFED_CHECK(journal.value().append(JournalRecordType::Artifact, payload_of(5, 8)).ok());
  FFED_CHECK_EQ(records_in(journal.value()), std::size_t{6});
  FFED_CHECK(journal.value().compact({record_of(0, 8)}).ok());
}

FFED_TEST(contract, a_refused_append_leaves_the_history_as_it_was) {
  Scratch scratch;
  const auto path = scratch.directory / "locked.fedjournal";
  (void)journal_with(path, 2);
  auto journal = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
  FFED_REQUIRE(journal.has_value());
  const std::uint64_t end = journal.value().size_bytes();
  {
    ForeignReader reader(path);
    reader.lock(end + 100, 16);
    FFED_CHECK_EQ(journal.value().append(JournalRecordType::Artifact, payload_of(2, 400)).code(),
                  ErrorCode::IoError);
    reader.unlock(end + 100, 16);
  }
  FFED_CHECK_EQ(std::filesystem::file_size(path), end);
  FFED_REQUIRE(journal.value().append(JournalRecordType::Artifact, payload_of(2, 5)).ok());
  FFED_REQUIRE(journal.value().close().ok());
  auto again = Journal::open(path, JournalOpenMode::ReadOnlyExisting);
  FFED_REQUIRE(again.has_value());
  FFED_CHECK_EQ(again.value().recovery().outcome, RecoveryOutcome::Clean);
  FFED_CHECK_EQ(again.value().recovery().record_count, std::size_t{3});
}

FFED_TEST(contract, a_journal_another_program_holds_is_not_reported_as_missing) {
  Scratch scratch;
  const auto path = scratch.directory / "used.fedjournal";
  (void)journal_with(path, 2);
  auto owner = Journal::open(path, JournalOpenMode::OpenOrCreateReadWrite);
  FFED_REQUIRE(owner.has_value());
  FFED_CHECK_EQ(Journal::open(path, JournalOpenMode::ReadOnlyExisting).status().code(),
                ErrorCode::IoError);
  FFED_CHECK_EQ(Journal::open(scratch.directory / "none", JournalOpenMode::ReadOnlyExisting)
                    .status()
                    .code(),
                ErrorCode::NotFound);
}

#endif
