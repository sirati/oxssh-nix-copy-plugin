#include "oxssh_ffi_wrap.hh"
#include "oxssh_known_hosts.hh"
#include "oxssh_progress_throttle.hh"

#include <chrono>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace {

using namespace std::string_view_literals;

int failures = 0;

std::string b64(std::string_view s)
{
    return nix::base64::encode(std::as_bytes(std::span{s.data(), s.size()}));
}

void expectEq(std::string_view label, std::string_view actual, std::string_view expected)
{
    if (actual != expected) {
        std::cerr << "FAIL [" << label << "]: got '" << actual << "', expected '" << expected
                  << "'\n";
        ++failures;
    }
}

void expectParsePublicHostKeyThrows(
    std::string_view label, std::string_view b64Input, std::string_view expectedMsgSubstr)
{
    try {
        auto got = oxssh_nix::parsePublicHostKey("example.com", b64Input);
        std::cerr << "FAIL [" << label << "]: expected nix::Error, but succeeded with '" << got
                  << "'\n";
        ++failures;
    } catch (const nix::Error & e) {
        std::string_view msg = e.what();
        if (!expectedMsgSubstr.empty() && msg.find(expectedMsgSubstr) == std::string_view::npos) {
            std::cerr << "FAIL [" << label << "]: error '" << msg << "' missing expected substring '"
                      << expectedMsgSubstr << "'\n";
            ++failures;
        }
    }
}

} // namespace

int main()
{
    using nix::ParsedURL;

    // 1. Hostnames via ParsedURL::Authority::parse
    expectEq(
        "hostname default port",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("example.com")),
        "example.com");
    expectEq(
        "hostname explicit port 22",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("example.com:22")),
        "example.com");
    expectEq(
        "hostname non-22 port",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("example.com:2323")),
        "[example.com]:2323");
    expectEq(
        "user@hostname non-22 port",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("alice@example.com:2323")),
        "[example.com]:2323");

    // 2. IPv4 literals via ParsedURL::Authority::parse
    expectEq(
        "ipv4 default port",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("127.0.0.1")),
        "127.0.0.1");
    expectEq(
        "ipv4 explicit port 22",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("127.0.0.1:22")),
        "127.0.0.1");
    expectEq(
        "ipv4 non-22 port",
        oxssh_nix::formatKnownHostsHost(ParsedURL::Authority::parse("user@127.0.0.1:2323")),
        "[127.0.0.1]:2323");

    // 3. IPv6 literals via ParsedURL::Authority::parse (Nix strips enclosing brackets)
    auto v6Default = ParsedURL::Authority::parse("[::1]");
    expectEq("nix strips ipv6 brackets", v6Default.host, "::1");
    expectEq("ipv6 default port", oxssh_nix::formatKnownHostsHost(v6Default), "::1");

    auto v6Port22 = ParsedURL::Authority::parse("[::1]:22");
    expectEq("ipv6 explicit port 22", oxssh_nix::formatKnownHostsHost(v6Port22), "::1");

    auto v6Non22 = ParsedURL::Authority::parse("user@[::1]:2323");
    expectEq("ipv6 non-22 port", oxssh_nix::formatKnownHostsHost(v6Non22), "[::1]:2323");

    auto v6AddrNon22 = ParsedURL::Authority::parse("[2001:db8::1]:2222");
    expectEq(
        "ipv6 full addr non-22 port",
        oxssh_nix::formatKnownHostsHost(v6AddrNon22),
        "[2001:db8::1]:2222");

    // 4. Pre-bracketed Authority.host constructed manually (must never double-bracket)
    ParsedURL::Authority bracketedDefault;
    bracketedDefault.host = "[::1]";
    expectEq(
        "pre-bracketed ipv6 default port",
        oxssh_nix::formatKnownHostsHost(bracketedDefault),
        "::1");

    ParsedURL::Authority bracketedPort22;
    bracketedPort22.host = "[::1]";
    bracketedPort22.port = 22;
    expectEq(
        "pre-bracketed ipv6 port 22",
        oxssh_nix::formatKnownHostsHost(bracketedPort22),
        "::1");

    ParsedURL::Authority bracketedNon22;
    bracketedNon22.host = "[::1]";
    bracketedNon22.port = 2323;
    expectEq(
        "pre-bracketed ipv6 non-22 port",
        oxssh_nix::formatKnownHostsHost(bracketedNon22),
        "[::1]:2323");

    // 5. Known-hosts line formatting and trailing newline normalization
    const std::string_view key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey";
    auto authNon22 = ParsedURL::Authority::parse("127.0.0.1:2323");
    expectEq(
        "entry without trailing newline",
        oxssh_nix::formatKnownHostsEntry(authNon22, key),
        "[127.0.0.1]:2323 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n");
    expectEq(
        "entry with trailing LF",
        oxssh_nix::formatKnownHostsEntry(authNon22, std::string(key) + "\n"),
        "[127.0.0.1]:2323 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n");
    expectEq(
        "entry with trailing CRLF",
        oxssh_nix::formatKnownHostsEntry(authNon22, std::string(key) + "\r\n"),
        "[127.0.0.1]:2323 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n");
    expectEq(
        "entry with multiple trailing newlines",
        oxssh_nix::formatKnownHostsEntry(authNon22, std::string(key) + "\r\n\n"),
        "[127.0.0.1]:2323 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n");
    expectEq(
        "entry port 22 ipv6",
        oxssh_nix::formatKnownHostsEntry(v6Port22, std::string(key) + "\n"),
        "::1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n");

    // 6. formatSshQuotedPathOptionValue
    expectEq(
        "quoted path normal",
        oxssh_nix::formatSshQuotedPathOptionValue("/tmp/oxssh-nix-1234/host-key"),
        "\"/tmp/oxssh-nix-1234/host-key\"");
    expectEq(
        "quoted path with spaces",
        oxssh_nix::formatSshQuotedPathOptionValue("/tmp/dir with space/host-key"),
        "\"/tmp/dir with space/host-key\"");
    expectEq(
        "quoted path with quotes",
        oxssh_nix::formatSshQuotedPathOptionValue(R"(/tmp/dir"qt/host-key)"),
        R"("/tmp/dir\"qt/host-key")");
    expectEq(
        "quoted path with backslashes",
        oxssh_nix::formatSshQuotedPathOptionValue(R"(/tmp/dir\bs/host-key)"),
        R"("/tmp/dir\\bs/host-key")");
    expectEq(
        "quoted path with percent tokens",
        oxssh_nix::formatSshQuotedPathOptionValue("/tmp/dir %h %%p/host-key"),
        "\"/tmp/dir %%h %%%%p/host-key\"");
    expectEq(
        "quoted path combined specials",
        oxssh_nix::formatSshQuotedPathOptionValue(R"(/tmp/a "b"\c %h %%z/host-key)"),
        R"("/tmp/a \"b\"\\c %%h %%%%z/host-key")");

    // 7. escapeSshPercentTokens (used for -S / ControlPath)
    expectEq(
        "percent escape normal",
        oxssh_nix::escapeSshPercentTokens("/tmp/oxssh-nix-1234/ssh.sock"),
        "/tmp/oxssh-nix-1234/ssh.sock");
    expectEq(
        "percent escape spaces quotes backslashes untouched",
        oxssh_nix::escapeSshPercentTokens(R"(/tmp/dir with "space"\bs/ssh.sock)"),
        R"(/tmp/dir with "space"\bs/ssh.sock)");
    expectEq(
        "percent escape %h and %%",
        oxssh_nix::escapeSshPercentTokens("/tmp/dir with space %h %%/ssh.sock"),
        "/tmp/dir with space %%h %%%%/ssh.sock");

    // 8. parsePublicHostKey
    expectEq("parse empty host key", oxssh_nix::parsePublicHostKey("example.com", ""), "");

    const std::string validNoComment = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey";
    const std::string validWithComment =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey root@example.com";
    const std::string validWithTabs =
        "ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAITestKey\thost-comment";

    expectEq(
        "parse valid key without comment",
        oxssh_nix::parsePublicHostKey("example.com", b64(validNoComment)),
        validNoComment);
    expectEq(
        "parse valid key with comment and trailing CRLF",
        oxssh_nix::parsePublicHostKey("example.com", b64(validWithComment + "\r\n")),
        validWithComment);
    expectEq(
        "parse valid key with tabs and trailing LF",
        oxssh_nix::parsePublicHostKey("example.com", b64(validWithTabs + "\n")),
        validWithTabs);

    expectParsePublicHostKeyThrows("reject literal AA== NUL", "AA==", "control character");
    expectParsePublicHostKeyThrows("reject NUL byte", b64("\0"sv), "control character");
    expectParsePublicHostKeyThrows(
        "reject embedded NUL after key",
        b64("ssh-ed25519 AAAA\0extra"sv),
        "control character");
    expectParsePublicHostKeyThrows(
        "reject BEL control char",
        b64("ssh-ed25519 AAAA\x07" "comment"sv),
        "control character");
    expectParsePublicHostKeyThrows(
        "reject ESC control char",
        b64("ssh-ed25519 AAAA\x1b[31m"sv),
        "control character");
    expectParsePublicHostKeyThrows(
        "reject DEL control char",
        b64("ssh-ed25519 AAAA\x7f"sv),
        "control character");
    expectParsePublicHostKeyThrows(
        "reject multi-line LF",
        b64("ssh-ed25519 AAAA\nssh-ed25519 BBBB"),
        "single line");
    expectParsePublicHostKeyThrows(
        "reject multi-line CR",
        b64("ssh-ed25519 AAAA\rssh-ed25519 BBBB"),
        "single line");
    expectParsePublicHostKeyThrows("reject whitespace-only spaces", b64("   "), "empty");
    expectParsePublicHostKeyThrows(
        "reject whitespace-only tabs and CRLF", b64(" \t \r\n"), "empty");
    expectParsePublicHostKeyThrows(
        "reject invalid base64",
        "!!!not-base64!!!",
        "while decoding ssh public host key");

    // 9. parseRichMode / parseOxTransportMode / resolveOxTransportFlag
    auto expectFlag = [](std::string_view label,
                         oxssh_nix::RichMode rich,
                         oxssh_nix::OxTransportMode tr,
                         std::optional<std::string_view> expected) {
        auto actual = oxssh_nix::resolveOxTransportFlag(rich, tr);
        if (actual != expected) {
            std::cerr << "FAIL [" << label << "]: got '" << (actual ? *actual : "<none>")
                      << "', expected '" << (expected ? *expected : "<none>") << "'\n";
            ++failures;
        }
    };

    if (oxssh_nix::parseRichMode("") != oxssh_nix::RichMode::Auto
        || oxssh_nix::parseRichMode("auto") != oxssh_nix::RichMode::Auto
        || oxssh_nix::parseRichMode("true") != oxssh_nix::RichMode::True
        || oxssh_nix::parseRichMode("1") != oxssh_nix::RichMode::True
        || oxssh_nix::parseRichMode("false") != oxssh_nix::RichMode::False)
    {
        std::cerr << "FAIL [parseRichMode]: unexpected result\n";
        ++failures;
    }

    if (oxssh_nix::parseOxTransportMode("") != oxssh_nix::OxTransportMode::Unset
        || oxssh_nix::parseOxTransportMode("auto") != oxssh_nix::OxTransportMode::Auto
        || oxssh_nix::parseOxTransportMode("quic") != oxssh_nix::OxTransportMode::Quic
        || oxssh_nix::parseOxTransportMode("QUIC") != oxssh_nix::OxTransportMode::Quic
        || oxssh_nix::parseOxTransportMode("udpmux") != oxssh_nix::OxTransportMode::UdpMux
        || oxssh_nix::parseOxTransportMode("quicoverudpmux") != oxssh_nix::OxTransportMode::UdpMux)
    {
        std::cerr << "FAIL [parseOxTransportMode]: unexpected result\n";
        ++failures;
    }

    try {
        (void) oxssh_nix::parseOxTransportMode("ssh2");
        std::cerr << "FAIL [parseOxTransportMode rejects ssh2]: expected nix::UsageError\n";
        ++failures;
    } catch (const nix::UsageError &) {
    }

    expectFlag(
        "rich=auto transport=unset -> none",
        oxssh_nix::RichMode::Auto,
        oxssh_nix::OxTransportMode::Unset,
        std::nullopt);
    expectFlag(
        "rich=true transport=unset -> -oTransportMode=quic",
        oxssh_nix::RichMode::True,
        oxssh_nix::OxTransportMode::Unset,
        "-oTransportMode=quic");
    expectFlag(
        "rich=true transport=auto -> none",
        oxssh_nix::RichMode::True,
        oxssh_nix::OxTransportMode::Auto,
        std::nullopt);
    expectFlag(
        "rich=true transport=udpmux -> -oTransportMode=udpmux",
        oxssh_nix::RichMode::True,
        oxssh_nix::OxTransportMode::UdpMux,
        "-oTransportMode=udpmux");
    expectFlag(
        "rich=auto transport=quic -> -oTransportMode=quic",
        oxssh_nix::RichMode::Auto,
        oxssh_nix::OxTransportMode::Quic,
        "-oTransportMode=quic");
    expectFlag(
        "rich=false transport=unset -> none",
        oxssh_nix::RichMode::False,
        oxssh_nix::OxTransportMode::Unset,
        std::nullopt);

    // 10. ProgressThrottle and isFinalProgressResult
    {
        using Clock = oxssh_nix::ProgressThrottle::Clock;
        oxssh_nix::ProgressThrottle throttle(std::chrono::milliseconds{250});
        auto t0 = Clock::now();

        if (!throttle.shouldEmit(42, false, t0)) {
            std::cerr << "FAIL [ProgressThrottle]: first event must emit\n";
            ++failures;
        }
        if (throttle.shouldEmit(42, false, t0 + std::chrono::milliseconds{10})) {
            std::cerr << "FAIL [ProgressThrottle]: event within interval must be throttled\n";
            ++failures;
        }
        if (!throttle.shouldEmit(99, false, t0 + std::chrono::milliseconds{10})) {
            std::cerr << "FAIL [ProgressThrottle]: distinct activity must emit immediately\n";
            ++failures;
        }
        if (!throttle.shouldEmit(42, true, t0 + std::chrono::milliseconds{20})) {
            std::cerr << "FAIL [ProgressThrottle]: final progress must bypass throttle\n";
            ++failures;
        }
        if (throttle.shouldEmit(42, false, t0 + std::chrono::milliseconds{100})) {
            std::cerr << "FAIL [ProgressThrottle]: post-final event within interval must throttle\n";
            ++failures;
        }
        if (!throttle.shouldEmit(42, false, t0 + std::chrono::milliseconds{270})) {
            std::cerr << "FAIL [ProgressThrottle]: event after interval must emit\n";
            ++failures;
        }
        throttle.clearActivity(42);
        if (throttle.trackedCount() != 1) {
            std::cerr << "FAIL [ProgressThrottle]: clearActivity should remove activity\n";
            ++failures;
        }
        if (!throttle.shouldEmit(42, false, t0 + std::chrono::milliseconds{280})) {
            std::cerr << "FAIL [ProgressThrottle]: cleared activity must emit immediately\n";
            ++failures;
        }

        nix::Logger::Fields mid{uint64_t{50}, uint64_t{100}, uint64_t{1}, uint64_t{0}};
        nix::Logger::Fields complete{uint64_t{100}, uint64_t{100}, uint64_t{1}, uint64_t{0}};
        nix::Logger::Fields idleDone{uint64_t{50}, uint64_t{0}, uint64_t{0}, uint64_t{0}};
        nix::Logger::Fields zeroStart{uint64_t{0}, uint64_t{0}, uint64_t{0}, uint64_t{0}};
        if (oxssh_nix::isFinalProgressResult(mid)) {
            std::cerr << "FAIL [isFinalProgressResult]: mid-progress must not be final\n";
            ++failures;
        }
        if (!oxssh_nix::isFinalProgressResult(complete)) {
            std::cerr << "FAIL [isFinalProgressResult]: done==expected must be final\n";
            ++failures;
        }
        if (!oxssh_nix::isFinalProgressResult(idleDone)) {
            std::cerr << "FAIL [isFinalProgressResult]: done>0 running==0 must be final\n";
            ++failures;
        }
        if (oxssh_nix::isFinalProgressResult(zeroStart)) {
            std::cerr << "FAIL [isFinalProgressResult]: 0/0/0 must not be final\n";
            ++failures;
        }
    }

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return 1;
    }
    std::cout << "All oxssh_known_hosts unit tests passed.\n";
    return 0;
}
