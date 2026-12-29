// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
#pragma once

#if defined(_WIN32)
// The shared library exports every symbol (WINDOWS_EXPORT_ALL_SYMBOLS). Marking
// whole classes with dllexport would also claim to export their standard library
// members.
#define FFED_API
#elif defined(__GNUC__) && defined(FFED_USE_SHARED)
#define FFED_API __attribute__((visibility("default")))
#else
#define FFED_API
#endif
