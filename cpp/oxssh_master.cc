#include "oxssh_master.hh"
#include "oxssh_known_hosts.hh"

#include "nix/store/ssh.hh"
#include "nix/util/current-process.hh"
#include "nix/util/environment-variables.hh"
#include "nix/util/exec.hh"
#include "nix/util/logging.hh"
#include "nix/util/util.hh"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace oxssh_nix {

using namespace nix;

namespace {

void checkValidAuthority(const nix::ParsedURL::Authority & authority)
{
    if (const auto & user = authority.user) {
        if (user->empty())
            throw nix::Error("invalid SSH authority '%s': user name must not be empty", authority.to_string());
        if (user->starts_with("-"))
            throw nix::Error(
                "invalid SSH authority '%s': user name '%s' must not start with '-'",
                authority.to_string(),
                *user);
    }
    if (authority.host.empty())
        throw nix::Error("invalid SSH authority '%s': host name must not be empty", authority.to_string());
    if (authority.host.starts_with("-"))
        throw nix::Error(
            "invalid SSH authority '%s': host name '%s' must not start with '-'",
            authority.to_string(),
            authority.host);
}

nix::Strings createSSHEnv()
{
    nix::StringMap env = nix::getEnv();
    env.insert_or_assign("SHELL", "/bin/sh");
    nix::Strings r;
    for (auto & [k, v] : env)
        r.push_back(k + "=" + v);
    return r;
}

std::string shellSingleQuote(std::string_view s)
{
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('\'');
    for (char c : s) {
        if (c == '\'')
            out.append("'\\''");
        else
            out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

/// Build the remote shell command string passed as one token after `--` to `ssh`/`oxssh`.
/// Uses single-quoted `sh -c '...' _ --stdio ...` which is portable across sh/bash/zsh/fish/csh.
std::string buildAutoRemoteDispatchCommand(const std::string & remoteStore)
{
    std::string cmd =
        "sh -c 'if [ -n \"${OXSSH_APP_TRANSPORT_SOCK:-}${OXSSH_RICH_FD:-}\" ] "
        "&& command -v oxssh-nix-helper >/dev/null 2>&1; "
        "then exec oxssh-nix-helper \"$@\"; fi; exec nix-daemon \"$@\"' _ --stdio";
    if (!remoteStore.empty()) {
        cmd += " --store ";
        cmd += shellSingleQuote(remoteStore);
    }
    return cmd;
}

} // namespace

OxSSHMaster::OxSSHMaster(
    const nix::ParsedURL::Authority & authority,
    std::optional<std::filesystem::path> keyFile,
    std::string_view sshPublicHostKey,
    bool useMaster,
    bool compress,
    RichMode richMode,
    OxTransportMode transportMode,
    std::string explicitSshProgram,
    nix::Descriptor logFD)
    : authority(authority)
    , hostnameAndUser([&]() {
        std::ostringstream oss;
        if (authority.user)
            oss << *authority.user << "@";
        oss << authority.host;
        return std::move(oss).str();
    }())
    , fakeSSH(authority.to_string() == "localhost")
    , keyFile(std::move(keyFile))
    , sshPublicHostKey(parsePublicHostKey(authority.host, sshPublicHostKey))
    , useMaster(useMaster && !fakeSSH)
    , compress(compress)
    , logFD(logFD)
    , richMode(richMode)
    , transportMode(transportMode)
    , explicitSshProgram(std::move(explicitSshProgram))
    , tmpDir(nix::make_ref<nix::AutoDelete>(nix::createTempDir("", "oxssh-nix", 0700)))
{
    checkValidAuthority(authority);
    if (!fakeSSH && !this->sshPublicHostKey.empty()) {
        hostKeyFile = tmpDir->path() / "host-key";
        nix::writeFile(*hostKeyFile, formatKnownHostsEntry(this->authority, this->sshPublicHostKey));
    }
}

void OxSSHMaster::addCommonSSHOpts(nix::OsStrings & args, bool isOxssh)
{
    auto sshArgs = nix::getNixSshOpts();
    args.insert(args.end(), sshArgs.begin(), sshArgs.end());

    if (isOxssh) {
        if (auto transportFlag = resolveOxTransportFlag(richMode, transportMode))
            args.push_back(nix::string_to_os_string(*transportFlag));
    }

    if (keyFile)
        args.insert(args.end(), {OS_STR("-i"), keyFile->native()});
    if (hostKeyFile)
        args.push_back(
            OS_STR("-oUserKnownHostsFile=")
            + nix::string_to_os_string(formatSshQuotedPathOptionValue(hostKeyFile->string())));
    if (compress)
        args.push_back(OS_STR("-C"));
    if (authority.port)
        args.push_back(nix::string_to_os_string(nix::fmt("-p%d", *authority.port)));

    args.push_back(OS_STR("-oPermitLocalCommand=yes"));
    args.push_back(OS_STR("-oLocalCommand=echo started"));
}

bool OxSSHMaster::isMasterRunning(const std::string & sshProgram, bool isOxssh)
{
    nix::OsStrings args = {OS_STR("-O"), OS_STR("check"), nix::string_to_os_string(hostnameAndUser)};
    addCommonSSHOpts(args, isOxssh);

    nix::RunOptions opts;
    opts.program = sshProgram;
    opts.lookupPath = (sshProgram.find('/') == std::string::npos);
    opts.args = std::move(args);
    opts.mergeStderrToStdout = true;
    auto res = nix::runProgram(std::move(opts));
    return res.first == 0;
}

std::filesystem::path OxSSHMaster::startMaster(const std::string & sshProgram, bool isOxssh)
{
    if (!useMaster)
        return {};

    auto state(state_.lock());

    if (state->sshMaster != nix::INVALID_DESCRIPTOR)
        return state->socketPath;

    auto suspension = nix::logger->suspend();

    if (isMasterRunning(sshProgram, isOxssh))
        return {};

    state->socketPath = tmpDir->path() / "ssh.sock";

    nix::Pipe out;
    out.create();

    nix::ProcessOptions options;
    options.dieWithParent = false;

    state->sshMaster = nix::startProcess(
        [&]() {
            nix::restoreProcessContext();

            ::close(out.readSide.get());
            if (::dup2(out.writeSide.get(), STDOUT_FILENO) == -1)
                throw nix::SysError("duping over stdout");

            nix::OsStrings args = {
                nix::string_to_os_string(sshProgram),
                nix::string_to_os_string(hostnameAndUser),
                OS_STR("-M"),
                OS_STR("-N"),
                OS_STR("-S"),
                nix::string_to_os_string(escapeSshPercentTokens(state->socketPath.string())),
            };
            if (nix::verbosity >= nix::lvlChatty)
                args.push_back(OS_STR("-v"));
            addCommonSSHOpts(args, isOxssh);
            auto env = createSSHEnv();
            nix::execvpe(
                args.begin()->c_str(),
                nix::stringsToCharPtrs(args).data(),
                nix::stringsToCharPtrs(env).data());
            throw nix::SysError("unable to execute '%s'", args.front());
        },
        options);

    out.writeSide = nix::INVALID_DESCRIPTOR;

    std::string reply;
    try {
        reply = nix::readLine(out.readSide.get());
    } catch (nix::EndOfFile &) {
    }

    if (reply != "started") {
        printTalkative("SSH master stdout first line: %s", reply);
        throw nix::Error("failed to start SSH master connection to '%s'", authority.host);
    }

    return state->socketPath;
}

std::unique_ptr<OxSSHMaster::Connection> OxSSHMaster::startDaemon(
    const nix::Strings & explicitRemoteProgram, const std::string & remoteStore)
{
    ProbeGuard probe;
    std::string sshProgram = explicitSshProgram.empty() ? "ssh" : explicitSshProgram;
    bool isOxssh = false;
    bool offerRichTransport = false;

    if (!fakeSSH) {
        std::array<char, 512> err{};
        auto st = oxssh_ffi_resolve_ssh_program(
            explicitSshProgram.empty() ? nullptr : explicitSshProgram.c_str(),
            &probe.raw,
            err.data(),
            err.size());
        checkFfi(st, err.data(), "resolving SSH program for oxssh://");
        sshProgram = probe.programPath();
        isOxssh = probe.raw.supported;

        const bool envDisabled = oxssh_ffi_env_disabled();
        if (richMode == RichMode::True && envDisabled) {
            throw nix::Error(
                "rich-transport=true requested, but disabled by OXSSH_RICH environment variable");
        }

        if ((transportMode == OxTransportMode::Quic || transportMode == OxTransportMode::UdpMux)
            && !isOxssh)
        {
            throw nix::Error(
                "OxSSH transport requested, but '%s -Q oxssh-rich' is not supported",
                sshProgram);
        }

        if (richMode != RichMode::False && !envDisabled) {
            if (isOxssh) {
                offerRichTransport = true;
            } else if (richMode == RichMode::True) {
                throw nix::Error(
                    "rich-transport=true requested, but '%s -Q oxssh-rich' is not supported",
                    sshProgram);
            } else {
                debug(
                    "SSH program '%s' does not advertise oxssh-rich; falling back to plain ssh-ng",
                    sshProgram);
            }
        }
    }

    std::filesystem::path socketPath =
        fakeSSH ? std::filesystem::path{} : startMaster(sshProgram, isOxssh);

    nix::Pipe in, out;
    in.create();
    out.create();

    nix::AutoCloseFD richParentFd, richChildFd;
    if (offerRichTransport) {
        int sv[2] = {-1, -1};
#ifdef SOCK_CLOEXEC
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == -1)
#else
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1)
#endif
            throw nix::SysError("creating OxSSH rich transport socketpair");
        richParentFd = nix::AutoCloseFD{sv[0]};
        richChildFd = nix::AutoCloseFD{sv[1]};
#ifndef SOCK_CLOEXEC
        for (int fd : sv) {
            if (::fcntl(fd, F_SETFD, FD_CLOEXEC) == -1)
                throw nix::SysError("setting FD_CLOEXEC on OxSSH rich socketpair");
        }
#endif
    }

    nix::OsStrings command;
    if (fakeSSH || !explicitRemoteProgram.empty() || !offerRichTransport) {
        nix::Strings rawCmd = explicitRemoteProgram.empty() ? nix::Strings{"nix-daemon"} : explicitRemoteProgram;
        rawCmd.push_back("--stdio");
        if (!remoteStore.empty()) {
            rawCmd.push_back("--store");
            rawCmd.push_back(remoteStore);
        }
        command = nix::toOsStrings(std::move(rawCmd));
    } else {
        command.push_back(nix::string_to_os_string(buildAutoRemoteDispatchCommand(remoteStore)));
    }

    auto conn = std::make_unique<Connection>();
    nix::ProcessOptions options;
    options.dieWithParent = false;

    std::unique_ptr<nix::Logger::Suspension> loggerSuspension;
    if (!fakeSSH && !useMaster)
        loggerSuspension = std::make_unique<nix::Logger::Suspension>(nix::logger->suspend());

    conn->sshPid = nix::startProcess(
        [&]() {
            nix::restoreProcessContext();

            ::close(in.writeSide.get());
            ::close(out.readSide.get());
            if (richParentFd.get() != nix::INVALID_DESCRIPTOR)
                ::close(richParentFd.get());

            int childRich = richChildFd.get();
            if (childRich != nix::INVALID_DESCRIPTOR && childRich <= STDERR_FILENO) {
                int moved = ::fcntl(childRich, F_DUPFD, 4);
                if (moved == -1)
                    throw nix::SysError("relocating OxSSH rich transport fd");
                ::close(childRich);
                childRich = moved;
            }

            if (::dup2(in.readSide.get(), STDIN_FILENO) == -1)
                throw nix::SysError("duping over stdin");
            if (::dup2(out.writeSide.get(), STDOUT_FILENO) == -1)
                throw nix::SysError("duping over stdout");
            if (logFD != nix::INVALID_DESCRIPTOR && ::dup2(logFD, STDERR_FILENO) == -1)
                throw nix::SysError("duping over stderr");

            if (offerRichTransport && childRich != nix::INVALID_DESCRIPTOR) {
                if (childRich != 3) {
                    if (::dup2(childRich, 3) == -1)
                        throw nix::SysError("duping OxSSH rich transport socket to fd 3");
                    ::close(childRich);
                }
                int fdFlags = ::fcntl(3, F_GETFD);
                if (fdFlags == -1 || ::fcntl(3, F_SETFD, fdFlags & ~FD_CLOEXEC) == -1)
                    throw nix::SysError("clearing FD_CLOEXEC on OxSSH rich transport fd");
            }

            nix::OsStrings args;
            if (!fakeSSH) {
                args = {
                    nix::string_to_os_string(sshProgram),
                    nix::string_to_os_string(hostnameAndUser),
                    OS_STR("-x"),
                };
                addCommonSSHOpts(args, isOxssh);
                if (!socketPath.empty())
                    args.insert(
                        args.end(),
                        {OS_STR("-S"),
                         nix::string_to_os_string(escapeSshPercentTokens(socketPath.string()))});
                if (offerRichTransport)
                    args.push_back(OS_STR("-oRichTransportFd=3"));
                if (nix::verbosity >= nix::lvlChatty)
                    args.push_back(OS_STR("-v"));
                args.push_back(OS_STR("--"));
            }

            args.splice(args.end(), std::move(command));
            auto env = createSSHEnv();
            nix::execvpe(
                args.begin()->c_str(),
                nix::stringsToCharPtrs(args).data(),
                nix::stringsToCharPtrs(env).data());

            throw nix::SysError("unable to execute '%s'", args.front());
        },
        options);

    in.readSide = nix::INVALID_DESCRIPTOR;
    out.writeSide = nix::INVALID_DESCRIPTOR;
    richChildFd = nix::AutoCloseFD{};

    if (!fakeSSH && !useMaster && !isMasterRunning(sshProgram, isOxssh)) {
        std::string reply;
        try {
            reply = nix::readLine(out.readSide.get());
        } catch (nix::EndOfFile &) {
        }

        if (reply != "started") {
            printTalkative("SSH stdout first line: %s", reply);
            throw nix::Error("failed to start SSH connection to '%s'", authority.host);
        }
    }

    conn->out = std::move(out.readSide);
    conn->in = std::move(in.writeSide);

    if (offerRichTransport) {
        std::array<char, 512> err{};
        OxsshClientBridge * rawBridge = nullptr;
        int transferredFd = richParentFd.release();
        auto st = oxssh_ffi_client_handshake(
            transferredFd,
            conn->out.get(),
            richMode == RichMode::True,
            &nixInterruptCb,
            nullptr,
            &rawBridge,
            err.data(),
            err.size());
        if (st == OXSSH_FFI_OK && rawBridge) {
            conn->richBridge = ClientBridgeGuard{rawBridge};
            OxsshAcceptInfo info{};
            oxssh_ffi_client_accept_info(rawBridge, &info);
            debug(
                "OxSSH rich transport accepted (v%d, max_tx_ram=%d, max_rx_ram=%d, paths=%d, initial_credit=%d)",
                static_cast<int>(info.version),
                info.max_tx_ram,
                info.max_rx_ram,
                info.path_count,
                info.initial_credit);
        } else if (richMode == RichMode::True || st == OXSSH_FFI_INTERRUPTED) {
            throwFfiStatus(st, err.data(), "OxSSH rich transport handshake failed");
        } else {
            debug(
                "OxSSH declined or unavailable (%s); falling back to plain ssh-ng",
                err[0] != '\0' ? err.data() : "declined");
        }
    }

    if (requiresRich() && !conn->richBridge) {
        throw nix::Error(
            "rich-transport=true requested, but OxSSH rich transport bridge was not established");
    }

    return conn;
}

OxSSHMaster::Connection::~Connection() noexcept
{
    const bool hadRich = static_cast<bool>(richBridge);

    // Close the rich transport IPC socket and stdio pipes first so `oxssh`
    // observes EOF and closes the QUIC connection cleanly (avoiding server-side
    // idle-timeout warnings and orphaned remote helpers holding Nix store locks).
    richBridge = ClientBridgeGuard{};
    in.close();
    out.close();

#ifndef _WIN32
    pid_t pid = sshPid.release();
    if (pid <= 0)
        return;

    auto reap = [&](std::chrono::milliseconds budget) noexcept -> bool {
        auto deadline = std::chrono::steady_clock::now() + budget;
        while (true) {
            int status = 0;
            pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid || (r < 0 && errno == ECHILD))
                return true;
            if (r < 0 && errno == EINTR)
                continue;
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                return false;
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            std::this_thread::sleep_for(std::min(std::chrono::milliseconds{5}, rem));
        }
    };

    if (reap(hadRich ? std::chrono::milliseconds{600} : std::chrono::milliseconds{150}))
        return;

    ::kill(pid, SIGTERM);
    if (reap(std::chrono::milliseconds{150}))
        return;

    ::kill(pid, SIGKILL);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
#endif
}

} // namespace oxssh_nix
