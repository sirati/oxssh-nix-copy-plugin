#pragma once

#include "oxssh_nix_ffi.h"

#include "nix/util/error.hh"
#include "nix/util/serialise.hh"
#include "nix/util/signals.hh"
#include "nix/util/strings.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <string_view>

namespace oxssh_nix {

inline constexpr std::string_view kFeatureBulkSideband = "bulk-sideband-v1";
inline constexpr std::string_view kFeatureBulkZstdBatch = "bulk-zstd-batch-v1";
inline constexpr uint64_t kOpAddMultipleNarObjects = 0x4f580001ULL;
inline constexpr uint64_t kOpGetNarObjects = 0x4f580002ULL;
inline constexpr uint64_t kOpAddMultipleNarZstd = 0x4f580003ULL;
inline constexpr uint64_t kOpGetNarZstd = 0x4f580004ULL;

enum class RichMode : uint8_t {
    Auto = 0,
    True = 1,
    False = 2,
};

enum class OxTransportMode : uint8_t {
    Unset = 0,
    Auto = 1,
    Quic = 2,
    UdpMux = 3,
};

inline RichMode parseRichMode(std::string_view raw)
{
    std::string lower;
    auto trimmed = nix::trim(raw);
    lower.reserve(trimmed.size());
    for (unsigned char c : trimmed)
        lower.push_back(static_cast<char>(std::tolower(c)));

    if (lower.empty() || lower == "auto")
        return RichMode::Auto;
    if (lower == "true" || lower == "1" || lower == "yes")
        return RichMode::True;
    if (lower == "false" || lower == "0" || lower == "no")
        return RichMode::False;
    throw nix::UsageError(
        "invalid 'rich-transport' setting '%s' (expected 'auto', 'true', or 'false')", raw);
}

inline OxTransportMode parseOxTransportMode(std::string_view raw)
{
    std::string lower;
    auto trimmed = nix::trim(raw);
    lower.reserve(trimmed.size());
    for (unsigned char c : trimmed)
        lower.push_back(static_cast<char>(std::tolower(c)));

    if (lower.empty())
        return OxTransportMode::Unset;
    if (lower == "auto")
        return OxTransportMode::Auto;
    if (lower == "quic")
        return OxTransportMode::Quic;
    if (lower == "udpmux" || lower == "quicoverudpmux")
        return OxTransportMode::UdpMux;
    throw nix::UsageError(
        "invalid 'transport' setting '%s' (expected 'auto', 'quic', or 'udpmux')", raw);
}

inline std::optional<std::string_view> resolveOxTransportFlag(
    RichMode richMode, OxTransportMode transportMode) noexcept
{
    switch (transportMode) {
    case OxTransportMode::Quic:
        return "-oTransportMode=quic";
    case OxTransportMode::UdpMux:
        return "-oTransportMode=udpmux";
    case OxTransportMode::Auto:
        return std::nullopt;
    case OxTransportMode::Unset:
        if (richMode == RichMode::True)
            return "-oTransportMode=quic";
        return std::nullopt;
    }
    return std::nullopt;
}

inline bool nixInterruptCb(void *) noexcept
{
    return nix::isInterrupted();
}

[[noreturn]] inline void throwFfiStatus(OxsshFfiStatus st, const char * err, std::string_view ctx)
{
    std::string msg = (err && err[0] != '\0') ? std::string(err) : std::string("unknown error");
    switch (st) {
    case OXSSH_FFI_INTERRUPTED:
        throw nix::Interrupted("interrupted by the user");
    case OXSSH_FFI_EOF:
        throw nix::EndOfFile("%s: %s", ctx, msg);
    default:
        throw nix::Error("%s: %s", ctx, msg);
    }
}

inline void checkFfi(OxsshFfiStatus st, const char * err, std::string_view ctx)
{
    if (st != OXSSH_FFI_OK)
        throwFfiStatus(st, err, ctx);
}

struct ProbeGuard
{
    OxsshProbeResult raw{};

    ProbeGuard() = default;
    ~ProbeGuard()
    {
        oxssh_ffi_probe_free(&raw);
    }

    ProbeGuard(const ProbeGuard &) = delete;
    ProbeGuard & operator=(const ProbeGuard &) = delete;

    std::string programPath() const
    {
        return raw.program_path ? std::string(raw.program_path) : std::string("ssh");
    }
};

struct EventGuard
{
    OxsshEvent raw{};

    EventGuard() = default;
    ~EventGuard()
    {
        oxssh_ffi_event_free(&raw);
    }

    EventGuard(const EventGuard &) = delete;
    EventGuard & operator=(const EventGuard &) = delete;

    std::string_view dataView() const noexcept
    {
        if (!raw.data || raw.data_len == 0)
            return {};
        return {reinterpret_cast<const char *>(raw.data), raw.data_len};
    }
};

struct ClientBridgeGuard
{
    OxsshClientBridge * ptr = nullptr;

    ClientBridgeGuard() = default;
    explicit ClientBridgeGuard(OxsshClientBridge * p) noexcept
        : ptr(p)
    {
    }
    ClientBridgeGuard(ClientBridgeGuard && other) noexcept
        : ptr(other.ptr)
    {
        other.ptr = nullptr;
    }
    ClientBridgeGuard & operator=(ClientBridgeGuard && other) noexcept
    {
        if (this != &other) {
            reset();
            ptr = other.ptr;
            other.ptr = nullptr;
        }
        return *this;
    }
    ~ClientBridgeGuard()
    {
        reset();
    }

    ClientBridgeGuard(const ClientBridgeGuard &) = delete;
    ClientBridgeGuard & operator=(const ClientBridgeGuard &) = delete;

    void reset() noexcept
    {
        if (ptr) {
            oxssh_ffi_client_destroy(ptr);
            ptr = nullptr;
        }
    }

    explicit operator bool() const noexcept
    {
        return ptr != nullptr;
    }
};

struct DaemonChannelGuard
{
    OxsshChannel * ptr = nullptr;

    DaemonChannelGuard() = default;
    explicit DaemonChannelGuard(OxsshChannel * p) noexcept
        : ptr(p)
    {
    }
    DaemonChannelGuard(DaemonChannelGuard && other) noexcept
        : ptr(other.ptr)
    {
        other.ptr = nullptr;
    }
    DaemonChannelGuard & operator=(DaemonChannelGuard && other) noexcept
    {
        if (this != &other) {
            reset();
            ptr = other.ptr;
            other.ptr = nullptr;
        }
        return *this;
    }
    ~DaemonChannelGuard()
    {
        reset();
    }

    DaemonChannelGuard(const DaemonChannelGuard &) = delete;
    DaemonChannelGuard & operator=(const DaemonChannelGuard &) = delete;

    void reset() noexcept
    {
        if (ptr) {
            oxssh_ffi_daemon_destroy(ptr);
            ptr = nullptr;
        }
    }

    explicit operator bool() const noexcept
    {
        return ptr != nullptr;
    }
};

/// RAII exclusive lease of the `OxsshChannel` owned by a `OxsshClientBridge`.
/// Flushes `FdSink` before pausing the stream bridge, and marks the bridge bad
/// if exiting via an exception so a half-written RPC never desyncs the stream.
struct BridgeLease
{
    OxsshClientBridge * bridge = nullptr;
    OxsshChannel * chan = nullptr;
    int uncaughtOnEnter = 0;
    bool released = false;

    BridgeLease(OxsshClientBridge * b, nix::BufferedSink & sink)
        : bridge(b)
        , uncaughtOnEnter(std::uncaught_exceptions())
    {
        sink.flush();
        std::array<char, 512> err{};
        auto st = oxssh_ffi_client_acquire(bridge, &chan, err.data(), err.size());
        checkFfi(st, err.data(), "acquiring OxSSH rich bridge");
    }

    void releaseNow()
    {
        if (released || !bridge)
            return;
        released = true;
        std::array<char, 512> err{};
        auto st = oxssh_ffi_client_release(bridge, err.data(), err.size());
        checkFfi(st, err.data(), "releasing OxSSH rich bridge");
    }

    ~BridgeLease()
    {
        if (released || !bridge)
            return;
        if (std::uncaught_exceptions() > uncaughtOnEnter) {
            oxssh_ffi_client_mark_bad(bridge);
            released = true;
            return;
        }
        std::array<char, 512> err{};
        (void) oxssh_ffi_client_release(bridge, err.data(), err.size());
        released = true;
    }

    BridgeLease(const BridgeLease &) = delete;
    BridgeLease & operator=(const BridgeLease &) = delete;
};

} // namespace oxssh_nix
