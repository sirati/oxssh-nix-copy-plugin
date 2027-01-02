#pragma once

#include "nix/util/logging.hh"

#include <chrono>
#include <cstdint>
#include <unordered_map>

namespace oxssh_nix {

/// Returns true when a `resProgress` result represents completion (`done >= expected`
/// with nonzero `expected`, or `running == 0` after nonzero `done`) and must never be
/// dropped by progress throttling.
inline bool isFinalProgressResult(const nix::Logger::Fields & fields) noexcept
{
    using Field = nix::Logger::Field;
    if (fields.size() >= 2 && fields[0].type == Field::tInt && fields[1].type == Field::tInt
        && fields[1].i > 0 && fields[0].i >= fields[1].i)
    {
        return true;
    }
    if (fields.size() >= 3 && fields[0].type == Field::tInt && fields[2].type == Field::tInt
        && fields[0].i > 0 && fields[2].i == 0)
    {
        return true;
    }
    return false;
}

/// Per-activity rate limiter for ephemeral `resProgress` worker-protocol messages.
///
/// During high-speed remote substitution (e.g. 100-200 MB/s local/CDN copies),
/// libnixstore emits thousands of `resProgress` updates per second. Forwarding every
/// update synchronously over a high-RTT WAN tunnel saturates the helper stdout pipe
/// and stalls all substitution threads on `TunnelLogger::state_`.
class ProgressThrottle
{
public:
    using Clock = std::chrono::steady_clock;

    explicit ProgressThrottle(std::chrono::milliseconds minInterval = std::chrono::milliseconds{250})
        : minInterval_(minInterval)
    {
    }

    bool shouldEmit(uint64_t act, bool isFinal, Clock::time_point now)
    {
        if (isFinal || minInterval_.count() <= 0) {
            lastSent_[act] = now;
            return true;
        }
        auto it = lastSent_.find(act);
        if (it != lastSent_.end() && (now - it->second) < minInterval_) {
            return false;
        }
        lastSent_[act] = now;
        return true;
    }

    void clearActivity(uint64_t act)
    {
        lastSent_.erase(act);
    }

    size_t trackedCount() const noexcept
    {
        return lastSent_.size();
    }

private:
    std::chrono::milliseconds minInterval_;
    std::unordered_map<uint64_t, Clock::time_point> lastSent_;
};

} // namespace oxssh_nix
