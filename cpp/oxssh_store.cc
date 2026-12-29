#include "oxssh_ffi_wrap.hh"
#include "oxssh_master.hh"

#include "nix/store/common-ssh-store-config.hh"
#include "nix/store/globals.hh"
#include "nix/store/remote-store-connection.hh"
#include "nix/store/remote-store.hh"
#include "nix/store/store-registration.hh"
#include "nix/store/worker-protocol-connection.hh"
#include "nix/store/worker-protocol-impl.hh"
#include "nix/store/worker-protocol.hh"
#include "nix/util/archive.hh"
#include "nix/util/compression.hh"
#include "nix/util/finally.hh"
#include "nix/util/logging.hh"
#include "nix/util/pool.hh"
#include "nix/util/serialise.hh"
#include "nix/util/signals.hh"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <poll.h>
#include <string>
#include <thread>
#include <vector>

namespace oxssh_nix {

using namespace nix;

namespace {

constexpr size_t kChunkBytes = 240 * 1024;
constexpr size_t kZstdChunkBytes = 240 * 1024;
constexpr size_t kZstdWindowTargetBytes = 16 * kZstdChunkBytes;
constexpr size_t kZstdMaxQueuedBytes = 8 * 1024 * 1024;
constexpr int kZstdCompressionLevel = 3;
constexpr size_t kMaxQueuedChunks = 32;
constexpr size_t kOpenWindow = 256;
constexpr uint64_t kInitialPullCredit = 8ULL * 1024 * 1024;
constexpr uint64_t kCreditFlushThreshold = 1024 * 1024;

Logger::Fields readLoggerFields(Source & from)
{
    Logger::Fields fields;
    size_t size = readInt(from);
    fields.reserve(size);
    for (size_t n = 0; n < size; ++n) {
        auto type = static_cast<decltype(Logger::Field::type)>(readInt(from));
        if (type == Logger::Field::tInt)
            fields.push_back(readNum<uint64_t>(from));
        else if (type == Logger::Field::tString)
            fields.push_back(readString(from));
        else
            throw Error("got unsupported field type %x from Nix daemon", static_cast<int>(type));
    }
    return fields;
}

/// Process WorkerProto daemon stderr frames on `conn->from` while concurrently
/// polling `sidebandFd` so `CREDIT`/`STATS`/`OBJ_COMMITTED` frames are serviced.
template<class ConnHandle>
void processStderrWithSideband(
    ConnHandle & conn,
    Descriptor sidebandFd,
    const std::function<void()> & onSideband,
    bool block,
    bool * gotLast = nullptr)
{
    std::exception_ptr ex;

    while (true) {
        if (!block && !conn->from.hasData())
            break;

        if (block && sidebandFd != INVALID_DESCRIPTOR && onSideband) {
            while (!conn->from.hasData()) {
                checkInterrupt();
                struct pollfd pfds[2]{};
                pfds[0].fd = conn->from.fd;
                pfds[0].events = POLLIN;
                pfds[1].fd = sidebandFd;
                pfds[1].events = POLLIN;
                int rc = ::poll(pfds, 2, 50);
                if (rc < 0) {
                    if (errno == EINTR)
                        continue;
                    throw SysError("polling Nix daemon and OxSSH rich sideband");
                }
                if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))
                    onSideband();
                if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))
                    break;
            }
        }

        auto msg = readNum<uint64_t>(conn->from);

        if (msg == STDERR_ERROR) {
            if (conn->protoVersion >= WorkerProto::Version{.number = {1, 26}}) {
                ex = std::make_exception_ptr(readError(conn->from));
            } else {
                auto error = readString(conn->from);
                unsigned int status = readInt(conn->from);
                ex = std::make_exception_ptr(Error(status, error));
            }
            break;
        } else if (msg == STDERR_NEXT) {
            printError(chomp(readString(conn->from)));
        } else if (msg == STDERR_START_ACTIVITY) {
            auto act = readNum<ActivityId>(conn->from);
            auto lvl = static_cast<Verbosity>(readInt(conn->from));
            auto type = static_cast<ActivityType>(readInt(conn->from));
            auto s = readString(conn->from);
            auto fields = readLoggerFields(conn->from);
            auto parent = readNum<ActivityId>(conn->from);
            logger->startActivity(act, lvl, type, s, fields, parent);
        } else if (msg == STDERR_STOP_ACTIVITY) {
            auto act = readNum<ActivityId>(conn->from);
            logger->stopActivity(act);
        } else if (msg == STDERR_RESULT) {
            auto act = readNum<ActivityId>(conn->from);
            auto type = static_cast<ResultType>(readInt(conn->from));
            auto fields = readLoggerFields(conn->from);
            logger->result(act, type, fields);
        } else if (msg == STDERR_LAST) {
            if (gotLast)
                *gotLast = true;
            break;
        } else {
            throw Error("got unknown message type %x from Nix daemon", msg);
        }
    }

    if (ex) {
        conn.daemonException = true;
        std::rethrow_exception(ex);
    }
}

void sendStreamBuf(OxsshChannel * chan, std::string_view data)
{
    if (data.empty())
        return;
    std::array<char, 512> err{};
    auto st = oxssh_ffi_chan_send_stream_data(
        chan,
        reinterpret_cast<const uint8_t *>(data.data()),
        data.size(),
        &nixInterruptCb,
        nullptr,
        err.data(),
        err.size());
    checkFfi(st, err.data(), "sending OxSSH StreamData");
}

void sendFramedStreamBytes(OxsshChannel * chan, std::string_view bytes)
{
    while (!bytes.empty()) {
        uint64_t frameLen = std::min<uint64_t>(OXSSH_MAX_NIX_FRAME_SIZE, bytes.size());
        StringSink hdr;
        hdr << frameLen;
        sendStreamBuf(chan, hdr.s);
        sendStreamBuf(chan, bytes.substr(0, frameLen));
        bytes.remove_prefix(frameLen);
    }
}

void drainChannelControls(OxsshChannel * chan)
{
    std::array<char, 512> err{};
    auto st = oxssh_ffi_chan_drain_controls(chan, &nixInterruptCb, nullptr, err.data(), err.size());
    checkFfi(st, err.data(), "draining OxSSH rich control frames");
}

template<class ConnHandle>
struct PeerStderrCtx
{
    ConnHandle * conn;
    std::exception_ptr ex;
};

template<class ConnHandle>
int peerStderrCallback(void * rawCtx, char * errBuf, size_t errCap)
{
    auto * ctx = static_cast<PeerStderrCtx<ConnHandle> *>(rawCtx);
    try {
        processStderrWithSideband(*ctx->conn, INVALID_DESCRIPTOR, {}, false);
        return 0;
    } catch (...) {
        ctx->ex = std::current_exception();
        if (errBuf && errCap > 0) {
            const char * msg = "daemon stderr error";
            std::snprintf(errBuf, errCap, "%s", msg);
        }
        return -1;
    }
}

template<class ConnHandle>
void waitForCreditWithStderr(OxsshChannel * chan, uint64_t neededBytes, ConnHandle & conn)
{
    PeerStderrCtx<ConnHandle> peerCtx{.conn = &conn, .ex = nullptr};
    std::array<char, 512> err{};
    auto st = oxssh_ffi_chan_wait_for_credit(
        chan,
        neededBytes,
        conn->from.fd,
        &peerStderrCallback<ConnHandle>,
        &peerCtx,
        &nixInterruptCb,
        nullptr,
        err.data(),
        err.size());
    if (peerCtx.ex)
        std::rethrow_exception(peerCtx.ex);
    checkFfi(st, err.data(), "waiting for OxSSH rich TX credit");
}

} // namespace

struct OxSSHStoreConfig
    : std::enable_shared_from_this<OxSSHStoreConfig>
    , virtual RemoteStoreConfig
    , virtual CommonSSHStoreConfig
{
private:
    void anchor() override {}

public:
    OxSSHStoreConfig(const Params & params)
        : StoreConfig(params, FilePathType::Unix)
        , RemoteStoreConfig(params, FilePathType::Unix)
        , CommonSSHStoreConfig(params)
    {
    }

    OxSSHStoreConfig(const ParsedURL::Authority & authority, const Params & params)
        : StoreConfig(params, FilePathType::Unix)
        , RemoteStoreConfig(params, FilePathType::Unix)
        , CommonSSHStoreConfig(authority, params)
    {
    }

    Setting<Strings> remoteProgram{
        this,
        {},
        "remote-program",
        "Remote daemon executable. When unset, automatically runs `oxssh-nix-helper --stdio` if present on a rich OxSSH session and falls back to `nix-daemon --stdio`."};

    Setting<std::string> richTransport{
        this,
        "auto",
        "rich-transport",
        "Whether to use OxSSH rich bulk transport (`auto`, `true`, or `false`; `OXSSH_RICH=0` disables `auto` and fails closed under `true`)."};

    Setting<std::string> transport{
        this,
        "",
        "transport",
        "OxSSH transport mode (`auto`, `quic`, or `udpmux`). Defaults to `quic` when `rich-transport=true` so OxSSH never races plain TCP SSHv2 fallback."};

    Setting<std::string> sshProgram{
        this,
        "",
        "ssh-program",
        "Local SSH executable to invoke. When empty, probes `ssh` then `oxssh` for `oxssh-rich` and falls back to `ssh`."};

    static const std::string name()
    {
        return "OxSSH Store";
    }

    static StringSet uriSchemes()
    {
        return {"oxssh"};
    }

    static std::optional<ExperimentalFeature> experimentalFeature()
    {
        return std::nullopt;
    }

    static std::string doc()
    {
        return R"(
A remote Nix store accessed over OxSSH (`oxssh://[user@]host[:port]`).

When both endpoints support OxSSH rich transport (`OxAppTransport v1`), bulk NAR
uploads use pipelined `quinn-bulk` transfers via Mode 1 `SPLICE` against stock
`nix-daemon --stdio`, or bidirectional Mode 2 (`bulk-sideband-v1`) uploads and
downloads when the remote runs `oxssh-nix-helper` or a patched `nix-daemon`.

When either side does not support OxSSH rich transport (including standard OpenSSH
targets), `oxssh://` falls back gracefully to the ordinary `ssh-ng://` worker
protocol over `nix-daemon --stdio`.
)";
    }

    ref<Store> openStore() const override;

    StoreReference getReference() const override
    {
        return {
            .variant =
                StoreReference::Specified{
                    .scheme = "oxssh",
                    .authority = authority.to_string(),
                },
            .params = getQueryParams(),
        };
    }
};

struct alignas(8) OxSSHStore : virtual RemoteStore
{
private:
    void anchor() override {}

    std::atomic_bool openFailed{false};

public:
    using Config = OxSSHStoreConfig;

    ref<const Config> config;
    OxSSHMaster master;

    struct Connection : RemoteStore::Connection
    {
    private:
        void anchor() override {}

    public:
        std::unique_ptr<OxSSHMaster::Connection> sshConn;

        bool hasRich() const noexcept
        {
            return sshConn && static_cast<bool>(sshConn->richBridge);
        }

        OxsshClientBridge * richBridge() const noexcept
        {
            return sshConn ? sshConn->richBridge.ptr : nullptr;
        }

        bool richHealthy() const noexcept
        {
            return !hasRich() || oxssh_ffi_client_is_healthy(sshConn->richBridge.ptr);
        }

        void closeWrite() override
        {
            if (hasRich()) {
                try {
                    to.flush();
                } catch (...) {
                    ignoreExceptionInDestructor();
                }
                oxssh_ffi_client_close_write(sshConn->richBridge.ptr);
            }
            if (sshConn)
                sshConn->in.close();
        }
    };

    OxSSHStore(ref<const Config> cfg)
        : Store{*cfg}
        , RemoteStore{*cfg}
        , config{cfg}
        , master(
              cfg->authority,
              cfg->sshKey.get(),
              cfg->sshPublicHostKey.get(),
              std::max(1, cfg->maxConnections.get()) > 1,
              cfg->compress.get(),
              parseRichMode(cfg->richTransport.get()),
              parseOxTransportMode(cfg->transport.get()),
              cfg->sshProgram.get())
    {
        this->connections = make_ref<Pool<RemoteStore::Connection>>(
            std::max(1, cfg->maxConnections.get()),
            [this]() {
                if (openFailed) {
                    checkInterrupt();
                    throw Error(
                        "opening a connection to remote store '%s' previously failed",
                        config->getHumanReadableURI());
                }
                ref<RemoteStore::Connection> conn = [&]() {
                    try {
                        return openConnection();
                    } catch (...) {
                        openFailed = true;
                        throw;
                    }
                }();
                try {
                    initOxConnection(*conn);
                } catch (...) {
                    openFailed = true;
                    throw;
                }
                return conn;
            },
            [this](const ref<RemoteStore::Connection> & r) {
                auto * ox = dynamic_cast<Connection *>(&*r);
                bool richOk = !ox || ox->richHealthy();
                return r->to.good() && r->from.good() && richOk
                       && std::chrono::duration_cast<std::chrono::seconds>(
                              std::chrono::steady_clock::now() - r->startTime)
                                  .count()
                              < this->config->maxConnectionAge;
            });
    }

    std::optional<std::string> getBuildLogExact(const StorePath &) override
    {
        unsupported("getBuildLogExact");
    }

    void setOptions(RemoteStore::Connection &) override {}

    ref<RemoteStore::Connection> openConnection() override
    {
        auto conn = make_ref<Connection>();
        conn->sshConn = master.startDaemon(config->remoteProgram.get(), config->remoteStore.get());
        if (master.requiresRich() && !conn->hasRich()) {
            throw Error(
                "rich-transport=true requested, but OxSSH rich transport bridge is not active; "
                "refusing fallback to plain ssh-ng");
        }
        if (conn->hasRich()) {
            conn->to = FdSink(oxssh_ffi_client_pipe_write_fd(conn->richBridge()));
        } else {
            conn->to = FdSink(conn->sshConn->in.get());
        }
        conn->from = FdSource(conn->sshConn->out.get());
        conn->startTime = std::chrono::steady_clock::now();
        return conn;
    }

    void initOxConnection(RemoteStore::Connection & conn)
    {
        auto * ox = dynamic_cast<Connection *>(&conn);
        try {
            conn.from.endOfFileError = "Nix daemon disconnected unexpectedly (maybe it crashed?)";

            StringSink saved;
            TeeSource tee(conn.from, saved);
            try {
                auto localVersion = WorkerProto::latest;
                localVersion.features.insert(std::string{WorkerProto::featureDisableSetOptions});
                if (ox && ox->hasRich()) {
                    OxsshAcceptInfo info{};
                    oxssh_ffi_client_accept_info(ox->richBridge(), &info);
                    if (info.has_objects) {
                        localVersion.features.insert(std::string{kFeatureBulkSideband});
                        localVersion.features.insert(std::string{kFeatureBulkZstdBatch});
                    }
                }

                conn.protoVersion = WorkerProto::BasicClientConnection::handshake(conn.to, tee, localVersion);
                if (conn.protoVersion.number < WorkerProto::minimum.number)
                    throw Error("the Nix daemon version is too old");
            } catch (SerialisationError &) {
                conn.closeWrite();
                {
                    NullSink nullSink;
                    tee.drainInto(nullSink);
                }
                throw Error("protocol mismatch, got '%s'", chomp(saved.s));
            }

            static_cast<WorkerProto::ClientHandshakeInfo &>(conn) = conn.postHandshake(*this);

            for (auto & feature : conn.protoVersion.features)
                debug("negotiated feature '%s'", feature);

            auto ex = conn.processStderrReturn();
            if (ex)
                std::rethrow_exception(ex);
        } catch (Error & e) {
            throw Error("cannot open connection to remote store '%s': %s", config->getHumanReadableURI(), e.what());
        }
    }

    void addToStore(
        const ValidPathInfo & info, Source & source, RepairFlag repair, CheckSigsFlag checkSigs) override
    {
        auto conn(getConnection());
        auto * ox = dynamic_cast<Connection *>(&*conn);

        if (ox && ox->hasRich() && conn->protoVersion >= WorkerProto::Version{.number = {1, 23}}) {
            auto * bridge = ox->richBridge();
            uint64_t objId = oxssh_ffi_client_next_object_id(bridge);

            BridgeLease lease(bridge, conn->to);
            auto * chan = lease.chan;

            StringSink hdr;
            hdr << WorkerProto::Op::AddToStoreNar;
            WorkerProto::WriteConn wconn{.to = hdr, .version = conn->protoVersion};
            WorkerProto::write(*this, wconn, info.path);
            WorkerProto::write(*this, wconn, info.deriver);
            hdr << info.narHash.to_string(HashFormat::Base16, false);
            WorkerProto::write(*this, wconn, info.references);
            hdr << info.registrationTime << info.narSize << info.ultimate;
            WorkerProto::write(*this, wconn, info.sigs);
            hdr << renderContentAddress(info.ca) << repair << !checkSigs;
            sendStreamBuf(chan, hdr.s);

            std::array<char, 512> err{};
            checkFfi(
                oxssh_ffi_chan_send_batch_hint(
                    chan, 1, info.narSize, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending BatchHint");
            checkFfi(
                oxssh_ffi_chan_send_obj_open(
                    chan,
                    objId,
                    true,
                    info.narSize,
                    OXSSH_DELIVERY_SPLICE,
                    OXSSH_CODEC_ZSTD_FRAMES,
                    OXSSH_DEFAULT_ZSTD_FRAME_SIZE,
                    0,
                    nullptr,
                    0,
                    false,
                    &nixInterruptCb,
                    nullptr,
                    err.data(),
                    err.size()),
                err.data(),
                "opening splice object");

            uint64_t off = 0;
            while (off < info.narSize) {
                uint64_t chunkLen = std::min<uint64_t>(OXSSH_MAX_NIX_FRAME_SIZE, info.narSize - off);
                StringSink lenBuf;
                lenBuf << chunkLen;
                sendStreamBuf(chan, lenBuf.s);
                checkFfi(
                    oxssh_ffi_chan_send_splice(
                        chan, objId, off, chunkLen, &nixInterruptCb, nullptr, err.data(), err.size()),
                    err.data(),
                    "sending Splice");
                off += chunkLen;
                if (oxssh_ffi_chan_has_readable(chan))
                    drainChannelControls(chan);
            }

            uint64_t sentOffset = 0;
            std::string pending;
            pending.reserve(kChunkBytes);

            auto flushPending = [&]() {
                if (pending.empty())
                    return;
                waitForCreditWithStderr(chan, pending.size(), conn);
                oxssh_ffi_chan_consume_credit(chan, pending.size());
                checkFfi(
                    oxssh_ffi_chan_send_obj_data(
                        chan,
                        objId,
                        sentOffset,
                        reinterpret_cast<const uint8_t *>(pending.data()),
                        pending.size(),
                        &nixInterruptCb,
                        nullptr,
                        err.data(),
                        err.size()),
                    err.data(),
                    "sending ObjData");
                sentOffset += pending.size();
                pending.clear();
                drainChannelControls(chan);
                processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false);
            };

            LambdaSink narChunkSink([&](std::string_view data) {
                while (!data.empty()) {
                    size_t take = std::min(data.size(), kChunkBytes - pending.size());
                    pending.append(data.substr(0, take));
                    data.remove_prefix(take);
                    if (pending.size() >= kChunkBytes)
                        flushPending();
                }
            });

            copyNAR(source, narChunkSink);
            flushPending();

            if (sentOffset != info.narSize)
                throw Error(
                    "NAR size mismatch for '%s': expected %d bytes, sent %d",
                    printStorePath(info.path),
                    info.narSize,
                    sentOffset);

            checkFfi(
                oxssh_ffi_chan_send_obj_end(
                    chan, objId, false, nullptr, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending ObjEnd");

            StringSink zeroTerm;
            zeroTerm << uint64_t{0};
            sendStreamBuf(chan, zeroTerm.s);

            processStderrWithSideband(
                conn, oxssh_ffi_chan_fd(chan), [&]() { drainChannelControls(chan); }, true);
            lease.releaseNow();
            return;
        }

        // Plain ssh-ng fallback (without re-acquiring from the connection pool).
        if (master.requiresRich()) {
            throw Error(
                "rich-transport=true requested, but OxSSH rich transport is not active "
                "(or remote daemon protocol is too old); refusing fallback to plain ssh-ng");
        }
        conn->to << WorkerProto::Op::AddToStoreNar;
        WorkerProto::write(*this, *conn, info.path);
        WorkerProto::write(*this, *conn, info.deriver);
        conn->to << info.narHash.to_string(HashFormat::Base16, false);
        WorkerProto::write(*this, *conn, info.references);
        conn->to << info.registrationTime << info.narSize << info.ultimate;
        WorkerProto::write(*this, *conn, info.sigs);
        conn->to << renderContentAddress(info.ca) << repair << !checkSigs;

        if (conn->protoVersion >= WorkerProto::Version{.number = {1, 23}}) {
            conn.withFramedSink([&](Sink & sink) { copyNAR(source, sink); });
        } else if (conn->protoVersion >= WorkerProto::Version{.number = {1, 21}}) {
            conn.processStderr(nullptr, &source);
        } else {
            copyNAR(source, conn->to);
            conn.processStderr(nullptr, nullptr);
        }
    }

    void addMultipleToStore(
        PathsSource && pathsToCopy, Activity & act, RepairFlag repair, CheckSigsFlag checkSigs) override
    {
        {
            auto probeConn(getConnection());
            if (probeConn->protoVersion.number < WorkerProto::Version::Number{1, 32}) {
                // Release pool handle BEFORE delegating to Store::addMultipleToStore,
                // which calls addToStore() and acquires a handle itself.
                goto legacy_single_path;
            }
        }
        goto modern_batch;

    legacy_single_path:
        Store::addMultipleToStore(std::move(pathsToCopy), act, repair, checkSigs);
        return;

    modern_batch:
        auto conn(getConnection());
        auto * ox = dynamic_cast<Connection *>(&*conn);

        size_t bytesExpected = 0;
        for (auto & [pathInfo, _] : pathsToCopy)
            bytesExpected += pathInfo.narSize;
        act.setExpected(actCopyPath, bytesExpected);

        if (!ox || !ox->hasRich()) {
            if (master.requiresRich()) {
                throw Error(
                    "rich-transport=true requested, but OxSSH rich transport is not active; "
                    "refusing fallback to plain ssh-ng");
            }
            auto source = sinkToSource([&](Sink & sink) {
                size_t nrTotal = pathsToCopy.size();
                sink << nrTotal;
                std::reverse(pathsToCopy.begin(), pathsToCopy.end());
                while (!pathsToCopy.empty()) {
                    act.progress(nrTotal - pathsToCopy.size(), nrTotal, size_t(1), size_t(0));
                    auto & [pathInfo, pathSource] = pathsToCopy.back();
                    WorkerProto::Serialise<ValidPathInfo>::write(
                        *this,
                        WorkerProto::WriteConn{
                            .to = sink,
                            .version = {.number = {.major = 1, .minor = 16}},
                        },
                        pathInfo);
                    pathSource->drainInto(sink);
                    pathsToCopy.pop_back();
                }
            });
            conn->to << WorkerProto::Op::AddMultipleToStore << repair << !checkSigs;
            conn.withFramedSink([&](Sink & sink) { source->drainInto(sink); });
            return;
        }

        auto * bridge = ox->richBridge();
        const size_t nrTotal = pathsToCopy.size();

        if (conn->protoVersion.features.contains(kFeatureBulkZstdBatch)) {
            BridgeLease lease(bridge, conn->to);
            auto * chan = lease.chan;
            std::array<char, 512> err{};

            StringSink hdr;
            hdr << kOpAddMultipleNarZstd << repair << !checkSigs << uint64_t{nrTotal};
            sendStreamBuf(chan, hdr.s);

            if (nrTotal > 0) {
                uint64_t objId = oxssh_ffi_client_next_object_id(bridge);
                OxsshAcceptInfo acceptInfo{};
                oxssh_ffi_client_accept_info(bridge, &acceptInfo);
                uint64_t ramCap = std::min(acceptInfo.max_tx_ram, acceptInfo.max_rx_ram);
                size_t windowTarget = kZstdWindowTargetBytes;
                if (ramCap > 0) {
                    size_t halfRam =
                        static_cast<size_t>(std::min<uint64_t>(ramCap / 2, kZstdWindowTargetBytes));
                    windowTarget = std::max<size_t>(kZstdChunkBytes, halfRam);
                }

                checkFfi(
                    oxssh_ffi_chan_send_batch_hint(
                        chan, 1, bytesExpected, &nixInterruptCb, nullptr, err.data(), err.size()),
                    err.data(),
                    "sending zstd batch BatchHint");
                checkFfi(
                    oxssh_ffi_chan_send_obj_open(
                        chan,
                        objId,
                        false,
                        0,
                        OXSSH_DELIVERY_SEQ,
                        OXSSH_CODEC_RAW,
                        0,
                        0,
                        nullptr,
                        0,
                        false,
                        &nixInterruptCb,
                        nullptr,
                        err.data(),
                        err.size()),
                    err.data(),
                    "opening zstd batch object");

                struct ProducerStop
                {
                };

                struct CompressedQueue
                {
                    std::mutex mtx;
                    std::condition_variable cvNotEmpty;
                    std::condition_variable cvNotFull;
                    std::deque<std::string> chunks;
                    size_t queuedBytes = 0;
                    bool producerDone = false;
                    bool stop = false;
                    std::exception_ptr ex;
                };

                CompressedQueue q;
                std::atomic<bool> stopRequested{false};
                std::atomic<size_t> pathsFed{0};
                std::thread producer;

                Finally joinProducer([&]() {
                    stopRequested.store(true, std::memory_order_release);
                    {
                        std::lock_guard<std::mutex> lk(q.mtx);
                        q.stop = true;
                    }
                    q.cvNotFull.notify_all();
                    if (producer.joinable())
                        producer.join();
                });

                producer = std::thread([&]() {
                    try {
                        std::string pending;
                        pending.reserve(kZstdChunkBytes);
                        std::string readBuf(128 * 1024, '\0');

                        auto pushChunk = [&](std::string && chunk) {
                            if (chunk.empty())
                                return;
                            std::unique_lock<std::mutex> lk(q.mtx);
                            q.cvNotFull.wait(lk, [&]() {
                                return q.stop || q.queuedBytes < kZstdMaxQueuedBytes;
                            });
                            if (q.stop)
                                throw ProducerStop{};
                            q.queuedBytes += chunk.size();
                            q.chunks.push_back(std::move(chunk));
                            lk.unlock();
                            q.cvNotEmpty.notify_one();
                        };

                        LambdaSink chunkSink([&](std::string_view data) {
                            while (!data.empty()) {
                                if (stopRequested.load(std::memory_order_acquire))
                                    throw ProducerStop{};
                                size_t take = std::min(data.size(), kZstdChunkBytes - pending.size());
                                pending.append(data.substr(0, take));
                                data.remove_prefix(take);
                                if (pending.size() >= kZstdChunkBytes) {
                                    pushChunk(std::move(pending));
                                    pending.clear();
                                    pending.reserve(kZstdChunkBytes);
                                }
                            }
                        });

                        auto compressor = makeCompressionSink(
                            CompressionAlgo::zstd,
                            chunkSink,
                            /*parallel=*/false,
                            kZstdCompressionLevel);

                        for (size_t i = 0; i < nrTotal; ++i) {
                            if (isInterrupted())
                                throw Interrupted("interrupted by the user");
                            if (stopRequested.load(std::memory_order_acquire))
                                throw ProducerStop{};

                            const auto & pathInfo = pathsToCopy[i].first;
                            WorkerProto::Serialise<ValidPathInfo>::write(
                                *this,
                                WorkerProto::WriteConn{
                                    .to = *compressor,
                                    .version = {.number = {.major = 1, .minor = 16}},
                                },
                                pathInfo);

                            auto src = std::move(pathsToCopy[i].second);
                            uint64_t expectedSize = pathInfo.narSize;
                            uint64_t offset = 0;

                            while (true) {
                                if (isInterrupted())
                                    throw Interrupted("interrupted by the user");
                                if (stopRequested.load(std::memory_order_acquire))
                                    throw ProducerStop{};

                                size_t n = 0;
                                try {
                                    n = src->read(readBuf.data(), readBuf.size());
                                } catch (EndOfFile &) {
                                    break;
                                }
                                if (n == 0)
                                    break;

                                (*compressor)({readBuf.data(), n});
                                offset += n;
                            }

                            src.reset();

                            if (offset != expectedSize)
                                throw Error(
                                    "NAR size mismatch for '%s': expected %d bytes, read %d",
                                    printStorePath(pathInfo.path),
                                    expectedSize,
                                    offset);

                            pathsFed.store(i + 1, std::memory_order_release);
                        }

                        compressor->finish();
                        if (!pending.empty()) {
                            pushChunk(std::move(pending));
                            pending.clear();
                        }

                        {
                            std::lock_guard<std::mutex> lk(q.mtx);
                            q.producerDone = true;
                        }
                        q.cvNotEmpty.notify_one();
                    } catch (const ProducerStop &) {
                        std::lock_guard<std::mutex> lk(q.mtx);
                        q.producerDone = true;
                        q.cvNotEmpty.notify_one();
                    } catch (...) {
                        std::lock_guard<std::mutex> lk(q.mtx);
                        if (!q.ex)
                            q.ex = std::current_exception();
                        q.producerDone = true;
                        q.cvNotEmpty.notify_one();
                    }
                });

                uint64_t sentOffset = 0;
                size_t lastReportedPaths = 0;

                auto abortOnError = [&](const char * msg) noexcept {
                    if (oxssh_ffi_chan_is_good(chan)) {
                        std::array<char, 256> abortErr{};
                        size_t msgLen = msg ? std::min<size_t>(std::strlen(msg), 1024) : 0;
                        (void) oxssh_ffi_chan_send_obj_abort(
                            chan,
                            objId,
                            msg ? msg : "",
                            msgLen,
                            &nixInterruptCb,
                            nullptr,
                            abortErr.data(),
                            abortErr.size());
                    }
                };

                try {
                    while (true) {
                        checkInterrupt();
                        drainChannelControls(chan);
                        processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false);

                        std::deque<std::string> burst;
                        bool doneNow = false;
                        {
                            std::unique_lock<std::mutex> lk(q.mtx);
                            if (q.ex)
                                std::rethrow_exception(q.ex);

                            auto readyToSend = [&]() {
                                return q.ex != nullptr || q.producerDone || q.queuedBytes >= windowTarget;
                            };

                            if (!readyToSend()) {
                                q.cvNotEmpty.wait_for(lk, std::chrono::milliseconds(10), readyToSend);
                                if (q.ex)
                                    std::rethrow_exception(q.ex);
                                if (!readyToSend())
                                    continue;
                            }

                            size_t takenBytes = 0;
                            while (!q.chunks.empty() && (q.producerDone || takenBytes < windowTarget)) {
                                takenBytes += q.chunks.front().size();
                                q.queuedBytes -= q.chunks.front().size();
                                burst.push_back(std::move(q.chunks.front()));
                                q.chunks.pop_front();
                            }
                            doneNow = q.producerDone && q.chunks.empty();
                        }
                        q.cvNotFull.notify_one();

                        for (auto & chunk : burst) {
                            waitForCreditWithStderr(chan, chunk.size(), conn);
                            oxssh_ffi_chan_consume_credit(chan, chunk.size());
                            checkFfi(
                                oxssh_ffi_chan_send_obj_data(
                                    chan,
                                    objId,
                                    sentOffset,
                                    reinterpret_cast<const uint8_t *>(chunk.data()),
                                    chunk.size(),
                                    &nixInterruptCb,
                                    nullptr,
                                    err.data(),
                                    err.size()),
                                err.data(),
                                "sending zstd batch ObjData");
                            sentOffset += chunk.size();
                            if (oxssh_ffi_chan_has_readable(chan))
                                drainChannelControls(chan);
                            processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false);
                        }

                        size_t fed = pathsFed.load(std::memory_order_acquire);
                        if (fed != lastReportedPaths) {
                            lastReportedPaths = fed;
                            act.progress(fed, nrTotal, fed < nrTotal ? size_t(1) : size_t(0), size_t(0));
                        }

                        if (doneNow)
                            break;
                    }

                    if (producer.joinable())
                        producer.join();
                    if (q.ex)
                        std::rethrow_exception(q.ex);

                    if (lastReportedPaths < nrTotal)
                        act.progress(nrTotal, nrTotal, size_t(0), size_t(0));

                    checkFfi(
                        oxssh_ffi_chan_send_obj_end(
                            chan, objId, false, nullptr, &nixInterruptCb, nullptr, err.data(), err.size()),
                        err.data(),
                        "sending zstd batch ObjEnd");
                } catch (const std::exception & e) {
                    abortOnError(e.what());
                    throw;
                } catch (...) {
                    abortOnError("zstd batch upload aborted");
                    throw;
                }
            }

            processStderrWithSideband(
                conn, oxssh_ffi_chan_fd(chan), [&]() { drainChannelControls(chan); }, true);
            lease.releaseNow();
            return;
        }

        const bool useSidebandMode2 =
            nrTotal <= OXSSH_MAX_BATCH_OBJECTS && conn->protoVersion.features.contains(kFeatureBulkSideband);

        std::vector<uint64_t> objIds;
        objIds.reserve(nrTotal);
        std::map<StorePath, uint64_t> pathToObjId;
        for (size_t i = 0; i < nrTotal; ++i) {
            uint64_t id = oxssh_ffi_client_next_object_id(bridge);
            objIds.push_back(id);
            pathToObjId.emplace(pathsToCopy[i].first.path, id);
        }

        std::vector<std::vector<uint64_t>> depsPerObj(nrTotal);
        for (size_t i = 0; i < nrTotal; ++i) {
            auto & deps = depsPerObj[i];
            for (const auto & ref : pathsToCopy[i].first.references) {
                if (auto it = pathToObjId.find(ref); it != pathToObjId.end() && it->second < objIds[i]) {
                    deps.push_back(it->second);
                    if (deps.size() >= OXSSH_MAX_OBJECT_DEPS)
                        break;
                }
            }
            std::sort(deps.begin(), deps.end());
            deps.erase(std::unique(deps.begin(), deps.end()), deps.end());
        }

        BridgeLease lease(bridge, conn->to);
        auto * chan = lease.chan;
        std::array<char, 512> err{};

        if (nrTotal > 0) {
            checkFfi(
                oxssh_ffi_chan_send_batch_hint(
                    chan, nrTotal, bytesExpected, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending BatchHint");
        }

        if (useSidebandMode2) {
            StringSink hdr;
            hdr << kOpAddMultipleNarObjects << repair << !checkSigs << uint64_t{nrTotal};
            for (size_t i = 0; i < nrTotal; ++i) {
                hdr << objIds[i];
                WorkerProto::Serialise<ValidPathInfo>::write(
                    *this,
                    WorkerProto::WriteConn{
                        .to = hdr,
                        .version = {.number = {.major = 1, .minor = 16}},
                    },
                    pathsToCopy[i].first);
            }
            sendStreamBuf(chan, hdr.s);
        } else {
            StringSink hdr;
            hdr << WorkerProto::Op::AddMultipleToStore << repair << !checkSigs;
            hdr << uint64_t{8} << uint64_t{nrTotal};
            sendStreamBuf(chan, hdr.s);
        }

        if (nrTotal > 0) {
            struct ChunkItem
            {
                size_t idx = 0;
                uint64_t objId = 0;
                uint64_t offset = 0;
                std::string data;
                bool isEof = false;
            };

            std::mutex mtx;
            std::condition_variable cvWork;
            std::condition_variable cvSpace;
            std::condition_variable cvReady;
            std::deque<size_t> workQueue;
            std::deque<ChunkItem> readyQueue;
            bool stopWorkers = false;
            bool noMoreWork = false;
            std::exception_ptr workerException;

            const size_t numWorkers = std::min<size_t>(nrTotal, 4);
            std::vector<std::thread> workers;
            workers.reserve(numWorkers);

            Finally joinWorkers([&]() {
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    stopWorkers = true;
                    noMoreWork = true;
                }
                cvWork.notify_all();
                cvSpace.notify_all();
                for (auto & t : workers) {
                    if (t.joinable())
                        t.join();
                }
            });

            for (size_t w = 0; w < numWorkers; ++w) {
                workers.emplace_back([&]() {
                    std::string buf(kChunkBytes, '\0');
                    while (true) {
                        size_t idx = 0;
                        {
                            std::unique_lock<std::mutex> lk(mtx);
                            cvWork.wait(lk, [&]() { return stopWorkers || !workQueue.empty() || noMoreWork; });
                            if (stopWorkers || (workQueue.empty() && noMoreWork))
                                return;
                            idx = workQueue.front();
                            workQueue.pop_front();
                        }

                        try {
                            auto src = std::move(pathsToCopy[idx].second);
                            uint64_t expectedSize = pathsToCopy[idx].first.narSize;
                            uint64_t objId = objIds[idx];
                            uint64_t offset = 0;

                            while (true) {
                                if (isInterrupted())
                                    throw Interrupted("interrupted by the user");

                                size_t n = 0;
                                try {
                                    n = src->read(buf.data(), buf.size());
                                } catch (EndOfFile &) {
                                    break;
                                }
                                if (n == 0)
                                    break;

                                ChunkItem item{
                                    .idx = idx,
                                    .objId = objId,
                                    .offset = offset,
                                    .data = std::string(buf.data(), n),
                                    .isEof = false,
                                };
                                offset += n;

                                {
                                    std::unique_lock<std::mutex> lk(mtx);
                                    cvSpace.wait(lk, [&]() { return stopWorkers || readyQueue.size() < kMaxQueuedChunks; });
                                    if (stopWorkers)
                                        return;
                                    readyQueue.push_back(std::move(item));
                                }
                                cvReady.notify_one();
                            }

                            src.reset();

                            if (offset != expectedSize)
                                throw Error(
                                    "NAR size mismatch for '%s': expected %d bytes, read %d",
                                    printStorePath(pathsToCopy[idx].first.path),
                                    expectedSize,
                                    offset);

                            {
                                std::lock_guard<std::mutex> lk(mtx);
                                if (stopWorkers)
                                    return;
                                readyQueue.push_back(ChunkItem{
                                    .idx = idx,
                                    .objId = objId,
                                    .offset = offset,
                                    .data = {},
                                    .isEof = true,
                                });
                            }
                            cvReady.notify_one();
                        } catch (...) {
                            {
                                std::lock_guard<std::mutex> lk(mtx);
                                if (!workerException)
                                    workerException = std::current_exception();
                                stopWorkers = true;
                            }
                            cvWork.notify_all();
                            cvSpace.notify_all();
                            cvReady.notify_one();
                            return;
                        }
                    }
                });
            }

            size_t nextToOpen = 0;
            size_t objectsCompleted = 0;
            std::vector<uint64_t> pendingEnds;
            pendingEnds.reserve(kOpenWindow);

            auto openNextObject = [&]() {
                size_t i = nextToOpen++;
                const auto & pathInfo = pathsToCopy[i].first;
                uint64_t objId = objIds[i];

                checkFfi(
                    oxssh_ffi_chan_send_obj_open(
                        chan,
                        objId,
                        true,
                        pathInfo.narSize,
                        useSidebandMode2 ? OXSSH_DELIVERY_SEQ : OXSSH_DELIVERY_SPLICE,
                        OXSSH_CODEC_ZSTD_FRAMES,
                        OXSSH_DEFAULT_ZSTD_FRAME_SIZE,
                        static_cast<uint32_t>(i),
                        depsPerObj[i].empty() ? nullptr : depsPerObj[i].data(),
                        depsPerObj[i].size(),
                        false,
                        &nixInterruptCb,
                        nullptr,
                        err.data(),
                        err.size()),
                    err.data(),
                    "opening bulk NAR object");

                if (!useSidebandMode2) {
                    StringSink metaBuf;
                    WorkerProto::Serialise<ValidPathInfo>::write(
                        *this,
                        WorkerProto::WriteConn{
                            .to = metaBuf,
                            .version = {.number = {.major = 1, .minor = 16}},
                        },
                        pathInfo);
                    sendFramedStreamBytes(chan, metaBuf.s);

                    uint64_t off = 0;
                    while (off < pathInfo.narSize) {
                        uint64_t frameLen = std::min<uint64_t>(OXSSH_MAX_NIX_FRAME_SIZE, pathInfo.narSize - off);
                        StringSink lenBuf;
                        lenBuf << frameLen;
                        sendStreamBuf(chan, lenBuf.s);
                        checkFfi(
                            oxssh_ffi_chan_send_splice(
                                chan, objId, off, frameLen, &nixInterruptCb, nullptr, err.data(), err.size()),
                            err.data(),
                            "sending batch Splice");
                        off += frameLen;
                        if (oxssh_ffi_chan_has_readable(chan))
                            drainChannelControls(chan);
                    }
                }

                {
                    std::lock_guard<std::mutex> lk(mtx);
                    workQueue.push_back(i);
                    if (nextToOpen == nrTotal)
                        noMoreWork = true;
                }
                cvWork.notify_one();
            };

            auto flushPendingEnds = [&]() {
                if (pendingEnds.empty())
                    return;
                for (uint64_t endedId : pendingEnds) {
                    checkFfi(
                        oxssh_ffi_chan_send_obj_end(
                            chan, endedId, false, nullptr, &nixInterruptCb, nullptr, err.data(), err.size()),
                        err.data(),
                        "sending batch ObjEnd");
                }
                objectsCompleted += pendingEnds.size();
                pendingEnds.clear();
                act.progress(
                    objectsCompleted,
                    nrTotal,
                    std::min(numWorkers, nrTotal - objectsCompleted),
                    size_t(0));
            };

            while (nextToOpen < nrTotal && (nextToOpen - objectsCompleted) < kOpenWindow)
                openNextObject();

            while (objectsCompleted < nrTotal) {
                checkInterrupt();
                drainChannelControls(chan);
                processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false);

                if (nextToOpen == objectsCompleted + pendingEnds.size()) {
                    flushPendingEnds();
                    if (objectsCompleted >= nrTotal)
                        break;
                    while (nextToOpen < nrTotal && (nextToOpen - objectsCompleted) < kOpenWindow)
                        openNextObject();
                }

                ChunkItem item;
                bool haveItem = false;
                {
                    std::unique_lock<std::mutex> lk(mtx);
                    if (workerException)
                        std::rethrow_exception(workerException);
                    if (readyQueue.empty()) {
                        cvReady.wait_for(lk, std::chrono::milliseconds(10), [&]() {
                            return !readyQueue.empty() || workerException != nullptr;
                        });
                        if (workerException)
                            std::rethrow_exception(workerException);
                    }
                    if (!readyQueue.empty()) {
                        item = std::move(readyQueue.front());
                        readyQueue.pop_front();
                        haveItem = true;
                    }
                }

                if (!haveItem)
                    continue;

                cvSpace.notify_one();

                if (item.isEof) {
                    pendingEnds.push_back(item.objId);
                } else {
                    waitForCreditWithStderr(chan, item.data.size(), conn);
                    oxssh_ffi_chan_consume_credit(chan, item.data.size());
                    checkFfi(
                        oxssh_ffi_chan_send_obj_data(
                            chan,
                            item.objId,
                            item.offset,
                            reinterpret_cast<const uint8_t *>(item.data.data()),
                            item.data.size(),
                            &nixInterruptCb,
                            nullptr,
                            err.data(),
                            err.size()),
                        err.data(),
                        "sending batch ObjData");
                }
            }
        }

        if (!useSidebandMode2) {
            StringSink zeroTerm;
            zeroTerm << uint64_t{0};
            sendStreamBuf(chan, zeroTerm.s);
        }

        processStderrWithSideband(
            conn, oxssh_ffi_chan_fd(chan), [&]() { drainChannelControls(chan); }, true);
        lease.releaseNow();
    }

    void narFromPath(const StorePath & path, Sink & sink) override
    {
        auto conn(getConnection());
        auto * ox = dynamic_cast<Connection *>(&*conn);

        if (ox && ox->hasRich() && conn->protoVersion.features.contains(kFeatureBulkZstdBatch)) {
            auto * bridge = ox->richBridge();
            uint64_t objId = oxssh_ffi_client_next_object_id(bridge);

            BridgeLease lease(bridge, conn->to);
            auto * chan = lease.chan;
            std::array<char, 512> err{};

            StringSink hdr;
            hdr << kOpGetNarZstd << objId;
            WorkerProto::WriteConn wconn{.to = hdr, .version = conn->protoVersion};
            WorkerProto::write(*this, wconn, path);
            sendStreamBuf(chan, hdr.s);

            checkFfi(
                oxssh_ffi_chan_send_credit(
                    chan, kInitialPullCredit, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending initial zstd pull Credit");

            auto decompressor = makeDecompressionSink(CompressionAlgo::zstd, sink);

            bool stderrDone = false;
            bool gotComplete = false;
            uint64_t receivedBytes = 0;
            uint64_t creditBatch = 0;

            while (!gotComplete) {
                checkInterrupt();
                if (!stderrDone && conn->from.hasData()) {
                    processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false, &stderrDone);
                }

                if (oxssh_ffi_chan_has_readable(chan)) {
                    EventGuard ev;
                    auto st = oxssh_ffi_chan_recv_event(
                        chan, true, &ev.raw, &nixInterruptCb, nullptr, err.data(), err.size());
                    if (st == OXSSH_FFI_WOULD_BLOCK)
                        continue;
                    checkFfi(st, err.data(), "receiving GetNarZstd event");

                    if (ev.raw.kind == OXSSH_EVENT_OBJ_INCOMING) {
                        if (ev.raw.obj_id != objId || ev.raw.delivery_mode != OXSSH_DELIVERY_SEQ)
                            throw Error(
                                "unexpected OxAppTransport ObjIncoming for object %d (expected %d)",
                                ev.raw.obj_id,
                                objId);
                    } else if (ev.raw.kind == OXSSH_EVENT_OBJ_DATA) {
                        if (ev.raw.obj_id != objId)
                            throw Error(
                                "unexpected OxAppTransport ObjData for object %d (expected %d)",
                                ev.raw.obj_id,
                                objId);
                        if (ev.raw.offset != receivedBytes)
                            throw Error(
                                "out-of-order DeliverSeq ObjData for object %d: got offset %d, expected %d",
                                objId,
                                ev.raw.offset,
                                receivedBytes);
                        auto view = ev.dataView();
                        if (!view.empty())
                            (*decompressor)(view);
                        receivedBytes += view.size();
                        creditBatch += view.size();
                        if (creditBatch >= kCreditFlushThreshold) {
                            checkFfi(
                                oxssh_ffi_chan_send_credit(
                                    chan, creditBatch, &nixInterruptCb, nullptr, err.data(), err.size()),
                                err.data(),
                                "sending zstd pull Credit");
                            creditBatch = 0;
                        }
                    } else if (ev.raw.kind == OXSSH_EVENT_OBJ_COMPLETE) {
                        if (ev.raw.obj_id != objId)
                            throw Error(
                                "unexpected OxAppTransport ObjComplete for object %d (expected %d)",
                                ev.raw.obj_id,
                                objId);
                        if (ev.raw.total_len != receivedBytes)
                            throw Error(
                                "OxAppTransport ObjComplete length mismatch for object %d: expected %d, got %d",
                                objId,
                                ev.raw.total_len,
                                receivedBytes);
                        try {
                            decompressor->finish();
                        } catch (const std::exception & e) {
                            size_t msgLen = std::min<size_t>(std::strlen(e.what()), 1024);
                            (void) oxssh_ffi_chan_send_commit(
                                chan,
                                objId,
                                false,
                                e.what(),
                                msgLen,
                                &nixInterruptCb,
                                nullptr,
                                err.data(),
                                err.size());
                            throw;
                        }
                        // Do NOT send trailing Credit after ObjComplete: the server already
                        // yielded the sidecar lane back to the client on ObjComplete.
                        checkFfi(
                            oxssh_ffi_chan_send_commit(
                                chan, objId, true, "", 0, &nixInterruptCb, nullptr, err.data(), err.size()),
                            err.data(),
                            "sending zstd pull Commit");
                        gotComplete = true;
                    } else if (ev.raw.kind == OXSSH_EVENT_OBJ_ABORT) {
                        throw Error(
                            "remote aborted zstd NAR object %d: %s", ev.raw.obj_id, ev.dataView());
                    } else if (ev.raw.kind == OXSSH_EVENT_DECLINE) {
                        throw Error("OxSSH rich transport declined during GetNarZstd: %s", ev.dataView());
                    }
                    continue;
                }

                struct pollfd pfds[2]{};
                pfds[0].fd = oxssh_ffi_chan_fd(chan);
                pfds[0].events = POLLIN;
                nfds_t nfds = 1;
                if (!stderrDone) {
                    pfds[1].fd = conn->from.fd;
                    pfds[1].events = POLLIN;
                    nfds = 2;
                }
                int rc = ::poll(pfds, nfds, 50);
                if (rc < 0 && errno != EINTR)
                    throw SysError("polling OxSSH rich transport during GetNarZstd");
            }

            if (!stderrDone)
                processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, true, &stderrDone);
            lease.releaseNow();
            return;
        }

        if (ox && ox->hasRich() && conn->protoVersion.features.contains(kFeatureBulkSideband)) {
            auto * bridge = ox->richBridge();
            uint64_t objId = oxssh_ffi_client_next_object_id(bridge);

            BridgeLease lease(bridge, conn->to);
            auto * chan = lease.chan;
            std::array<char, 512> err{};

            StringSink hdr;
            hdr << kOpGetNarObjects << uint64_t{1} << objId;
            WorkerProto::WriteConn wconn{.to = hdr, .version = conn->protoVersion};
            WorkerProto::write(*this, wconn, path);
            sendStreamBuf(chan, hdr.s);

            // Grant initial receive credit so oxssh hands the bulk sidecar lane to the server.
            checkFfi(
                oxssh_ffi_chan_send_credit(
                    chan, kInitialPullCredit, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending initial pull Credit");

            bool stderrDone = false;
            bool gotComplete = false;
            uint64_t receivedBytes = 0;
            uint64_t creditBatch = 0;

            while (!gotComplete) {
                checkInterrupt();
                if (!stderrDone && conn->from.hasData()) {
                    processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, false, &stderrDone);
                }

                if (oxssh_ffi_chan_has_readable(chan)) {
                    EventGuard ev;
                    auto st = oxssh_ffi_chan_recv_event(
                        chan, true, &ev.raw, &nixInterruptCb, nullptr, err.data(), err.size());
                    if (st == OXSSH_FFI_WOULD_BLOCK)
                        continue;
                    checkFfi(st, err.data(), "receiving GetNarObjects event");

                    if (ev.raw.kind == OXSSH_EVENT_OBJ_DATA) {
                        if (ev.raw.obj_id != objId)
                            throw Error(
                                "unexpected OxAppTransport ObjData for object %d (expected %d)",
                                ev.raw.obj_id,
                                objId);
                        if (ev.raw.offset != receivedBytes)
                            throw Error(
                                "out-of-order DeliverSeq ObjData for object %d: got offset %d, expected %d",
                                objId,
                                ev.raw.offset,
                                receivedBytes);
                        auto view = ev.dataView();
                        sink(view);
                        receivedBytes += view.size();
                        creditBatch += view.size();
                        if (creditBatch >= kCreditFlushThreshold) {
                            checkFfi(
                                oxssh_ffi_chan_send_credit(
                                    chan, creditBatch, &nixInterruptCb, nullptr, err.data(), err.size()),
                                err.data(),
                                "sending pull Credit");
                            creditBatch = 0;
                        }
                    } else if (ev.raw.kind == OXSSH_EVENT_OBJ_COMPLETE) {
                        if (ev.raw.obj_id != objId)
                            throw Error(
                                "unexpected OxAppTransport ObjComplete for object %d (expected %d)",
                                ev.raw.obj_id,
                                objId);
                        if (ev.raw.total_len != receivedBytes)
                            throw Error(
                                "OxAppTransport ObjComplete length mismatch for object %d: expected %d, got %d",
                                objId,
                                ev.raw.total_len,
                                receivedBytes);
                        // Do NOT send trailing Credit after ObjComplete: the server already
                        // yielded the sidecar lane back to the client on ObjComplete.
                        checkFfi(
                            oxssh_ffi_chan_send_commit(
                                chan, objId, true, "", 0, &nixInterruptCb, nullptr, err.data(), err.size()),
                            err.data(),
                            "sending pull Commit");
                        gotComplete = true;
                    } else if (ev.raw.kind == OXSSH_EVENT_OBJ_ABORT) {
                        throw Error(
                            "remote aborted bulk NAR object %d: %s", ev.raw.obj_id, ev.dataView());
                    } else if (ev.raw.kind == OXSSH_EVENT_DECLINE) {
                        throw Error("OxSSH rich transport declined during GetNarObjects: %s", ev.dataView());
                    }
                    continue;
                }

                struct pollfd pfds[2]{};
                pfds[0].fd = oxssh_ffi_chan_fd(chan);
                pfds[0].events = POLLIN;
                nfds_t nfds = 1;
                if (!stderrDone) {
                    pfds[1].fd = conn->from.fd;
                    pfds[1].events = POLLIN;
                    nfds = 2;
                }
                int rc = ::poll(pfds, nfds, 50);
                if (rc < 0 && errno != EINTR)
                    throw SysError("polling OxSSH rich transport during GetNarObjects");
            }

            if (!stderrDone)
                processStderrWithSideband(conn, INVALID_DESCRIPTOR, {}, true, &stderrDone);
            lease.releaseNow();
            return;
        }

        if (master.requiresRich() && (!ox || !ox->hasRich())) {
            throw Error(
                "rich-transport=true requested, but OxSSH rich transport is not active; "
                "refusing fallback to plain ssh-ng");
        }

        conn->narFromPath(*this, &conn.daemonException, path, [&](Source &) { copyNAR(conn->from, sink); });
    }
};

ref<Store> OxSSHStoreConfig::openStore() const
{
    return make_ref<OxSSHStore>(ref{shared_from_this()});
}

} // namespace oxssh_nix

extern "C" __attribute__((visibility("default"))) void nix_plugin_entry()
{
    static std::once_flag registered;
    std::call_once(registered, []() {
#ifdef OXSSH_BUILT_NIX_VERSION
        const char * skip = std::getenv("OXSSH_SKIP_NIX_VERSION_CHECK");
        bool skipCheck = (skip && std::string_view{skip} == "1");
        if (!skipCheck && nix::nixVersion != OXSSH_BUILT_NIX_VERSION) {
            std::fprintf(
                stderr,
                "warning: oxssh-nix-copy-plugin was compiled against Nix %s, "
                "but loaded into Nix %s; skipping oxssh:// registration "
                "(rebuild the plugin against the running Nix package)\n",
                OXSSH_BUILT_NIX_VERSION,
                nix::nixVersion.c_str());
            return;
        }
#endif
        nix::Implementations::add<oxssh_nix::OxSSHStoreConfig>();
    });
}
