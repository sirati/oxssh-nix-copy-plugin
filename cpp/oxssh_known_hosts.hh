#pragma once

#include "nix/util/base-n.hh"
#include "nix/util/error.hh"
#include "nix/util/url.hh"

#include <string>
#include <string_view>

namespace oxssh_nix {

/// Decode and validate a `base64-ssh-public-host-key` store URI parameter.
///
/// - Empty input returns an empty string (no pinned host key).
/// - Strips trailing `\r`/`\n` line terminators.
/// - Rejects empty/whitespace-only keys, multi-line keys, and embedded NUL or
///   other ASCII control characters (except `\t`).
inline std::string parsePublicHostKey(std::string_view host, std::string_view sshPublicHostKey)
{
    if (sshPublicHostKey.empty())
        return {};
    std::string decoded;
    try {
        decoded = nix::base64::decode(sshPublicHostKey);
    } catch (nix::Error & e) {
        e.addTrace({}, "while decoding ssh public host key for host '%s'", host);
        throw;
    }
    while (!decoded.empty() && (decoded.back() == '\n' || decoded.back() == '\r'))
        decoded.pop_back();
    if (decoded.find_first_not_of(" \t") == std::string::npos)
        throw nix::Error("invalid ssh public host key for host '%s': decoded key is empty", host);
    if (decoded.find_first_of("\r\n") != std::string::npos)
        throw nix::Error(
            "invalid ssh public host key for host '%s': decoded key must be a single line",
            host);
    for (char c : decoded) {
        auto uc = static_cast<unsigned char>(c);
        if ((uc < 0x20 && c != '\t') || uc == 0x7f)
            throw nix::Error(
                "invalid ssh public host key for host '%s': decoded key contains disallowed control character (0x%02x)",
                host,
                static_cast<unsigned int>(uc));
    }
    return decoded;
}

/// Escape `%` as `%%` so OpenSSH and OxSSH treat a filesystem path literally
/// in options that expand `%`-tokens without quote stripping (such as `-S` /
/// `ControlPath`).
inline std::string escapeSshPercentTokens(std::string_view path)
{
    std::string out;
    out.reserve(path.size());
    for (char c : path) {
        if (c == '%')
            out.append("%%");
        else
            out.push_back(c);
    }
    return out;
}

/// Format a filesystem path as a single double-quoted value for an OpenSSH /
/// OxSSH `-o<Option>=<value>` directive whose parser tokenizes on whitespace
/// and expands `%`-tokens (such as `UserKnownHostsFile`).
///
/// Escapes `\` -> `\\`, `"` -> `\"`, and `%` -> `%%`, then wraps in `"..."`.
inline std::string formatSshQuotedPathOptionValue(std::string_view path)
{
    std::string out;
    out.reserve(path.size() + 2);
    out.push_back('"');
    for (char c : path) {
        switch (c) {
        case '\\':
            out.append("\\\\");
            break;
        case '"':
            out.append("\\\"");
            break;
        case '%':
            out.append("%%");
            break;
        default:
            out.push_back(c);
            break;
        }
    }
    out.push_back('"');
    return out;
}

/// Format the host field for an OpenSSH/OxSSH `known_hosts` entry.
///
/// - Strips outer `[` `]` if `authority.host` is bracketed (e.g. IPv6 literals) so we never
///   double-bracket as `[[::1]]:2323`.
/// - Returns `[<host>]:<port>` when an explicit non-22 port is set.
/// - Returns `<host>` when port is unset or 22.
inline std::string formatKnownHostsHost(const nix::ParsedURL::Authority & authority)
{
    std::string_view bareHost = authority.host;
    if (bareHost.size() >= 2 && bareHost.front() == '[' && bareHost.back() == ']')
        bareHost = bareHost.substr(1, bareHost.size() - 2);

    if (authority.port && *authority.port != 22)
        return "[" + std::string(bareHost) + "]:" + std::to_string(*authority.port);
    return std::string(bareHost);
}

/// Format a single `known_hosts` line (`<host-pattern> <public-key>\n`),
/// trimming any trailing CR/LF from `decodedHostKey` so exactly one `\n` is written.
inline std::string formatKnownHostsEntry(
    const nix::ParsedURL::Authority & authority, std::string_view decodedHostKey)
{
    while (!decodedHostKey.empty()
           && (decodedHostKey.back() == '\n' || decodedHostKey.back() == '\r'))
        decodedHostKey.remove_suffix(1);
    return formatKnownHostsHost(authority) + " " + std::string(decodedHostKey) + "\n";
}

} // namespace oxssh_nix
