#pragma once

#include "oxssh_ffi_wrap.hh"

#include "nix/util/file-descriptor.hh"
#include "nix/util/file-system.hh"
#include "nix/util/os-string.hh"
#include "nix/util/processes.hh"
#include "nix/util/ref.hh"
#include "nix/util/sync.hh"
#include "nix/util/url.hh"

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace oxssh_nix {

class OxSSHMaster
{
private:
    nix::ParsedURL::Authority authority;
    std::string hostnameAndUser;
    bool fakeSSH;
    const std::optional<std::filesystem::path> keyFile;
    const std::string sshPublicHostKey;
    const bool useMaster;
    const bool compress;
    const nix::Descriptor logFD;
    const RichMode richMode;
    const OxTransportMode transportMode;
    const std::string explicitSshProgram;

    const nix::ref<const nix::AutoDelete> tmpDir;
    std::optional<std::filesystem::path> hostKeyFile;

    struct State
    {
        nix::Pid sshMaster;
        std::filesystem::path socketPath;
    };

    nix::Sync<State> state_;

    void addCommonSSHOpts(nix::OsStrings & args, bool isOxssh);
    bool isMasterRunning(const std::string & sshProgram, bool isOxssh);
    std::filesystem::path startMaster(const std::string & sshProgram, bool isOxssh);

public:
    OxSSHMaster(
        const nix::ParsedURL::Authority & authority,
        std::optional<std::filesystem::path> keyFile,
        std::string_view sshPublicHostKey,
        bool useMaster,
        bool compress,
        RichMode richMode,
        OxTransportMode transportMode = OxTransportMode::Unset,
        std::string explicitSshProgram = "",
        nix::Descriptor logFD = nix::INVALID_DESCRIPTOR);

    struct Connection
    {
        nix::Pid sshPid;
        nix::AutoCloseFD out;
        nix::AutoCloseFD in;
        ClientBridgeGuard richBridge;

        Connection() = default;
        ~Connection() noexcept;
        Connection(const Connection &) = delete;
        Connection & operator=(const Connection &) = delete;
    };

    bool isFakeSSH() const noexcept
    {
        return fakeSSH;
    }

    bool requiresRich() const noexcept
    {
        return richMode == RichMode::True && !fakeSSH;
    }

    /// Build remote daemon argv and spawn `ssh` / `oxssh` (or local `nix-daemon` for `localhost`).
    /// When `explicitRemoteProgram` is empty and rich transport is offered, runs a POSIX `sh -c`
    /// dispatcher that execs `oxssh-nix-helper` when `OXSSH_APP_TRANSPORT_SOCK`/`OXSSH_RICH_FD`
    /// is present and `oxssh-nix-helper` is available, falling back seamlessly to `nix-daemon`.
    std::unique_ptr<Connection> startDaemon(
        const nix::Strings & explicitRemoteProgram,
        const std::string & remoteStore);
};

} // namespace oxssh_nix
