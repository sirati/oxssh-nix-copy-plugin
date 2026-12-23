#include "oxssh_ffi_wrap.hh"

#include "nix/store/build-result.hh"
#include "nix/store/daemon.hh"
#include "nix/store/derivations.hh"
#include "nix/store/filetransfer.hh"
#include "nix/store/gc-store.hh"
#include "nix/store/globals.hh"
#include "nix/store/indirect-root-store.hh"
#include "nix/store/local-fs-store.hh"
#include "nix/store/log-store.hh"
#include "nix/store/path-with-outputs.hh"
#include "nix/store/remote-store.hh"
#include "nix/store/store-api.hh"
#include "nix/store/store-cast.hh"
#include "nix/store/store-open.hh"
#include "nix/store/worker-protocol-connection.hh"
#include "nix/store/worker-protocol-impl.hh"
#include "nix/store/worker-protocol.hh"
#include "nix/util/archive.hh"
#include "nix/util/file-system.hh"
#include "nix/util/finally.hh"
#include "nix/util/logging.hh"
#include "nix/util/monitor-fd.hh"
#include "nix/util/signals.hh"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

#include <unistd.h>

namespace oxssh_nix {

using namespace nix;

namespace {

constexpr size_t kChunkBytes = 128 * 1024;
constexpr uint64_t kCreditFlushThreshold = 256 * 1024;
constexpr uint64_t kInitialStageCredit = 4ULL * 1024 * 1024;

Sink & writeLoggerFields(Sink & sink, const Logger::Fields & fields)
{
    sink << fields.size();
    for (auto & f : fields) {
        sink << f.type;
        if (f.type == Logger::Field::tInt)
            sink << f.i;
        else if (f.type == Logger::Field::tString)
            sink << f.s;
        else
            unreachable();
    }
    return sink;
}

struct TunnelLogger : public Logger
{
    FdSink & to;

    struct State
    {
        bool canSendStderr = false;
        std::vector<std::string> pendingMsgs;
    };

    Sync<State> state_;
    WorkerProto::Version clientVersion;

    TunnelLogger(FdSink & to, WorkerProto::Version clientVersion)
        : to(to)
        , clientVersion(clientVersion)
    {
    }

    void enqueueMsg(const std::string & s)
    {
        auto state(state_.lock());
        if (state->canSendStderr) {
            try {
                to(s);
                to.flush();
            } catch (...) {
                state->canSendStderr = false;
                throw;
            }
        } else {
            state->pendingMsgs.push_back(s);
        }
    }

    void log(Verbosity lvl, std::string_view s) override
    {
        if (lvl > verbosity)
            return;
        StringSink buf;
        buf << STDERR_NEXT << (std::string(s) + "\n");
        enqueueMsg(buf.s);
    }

    void logEI(const ErrorInfo & ei) override
    {
        if (ei.level > verbosity)
            return;
        std::ostringstream oss;
        showErrorInfo(oss, ei, false);
        StringSink buf;
        buf << STDERR_NEXT << oss.view();
        enqueueMsg(buf.s);
    }

    void startWork()
    {
        auto state(state_.lock());
        state->canSendStderr = true;
        for (auto & msg : state->pendingMsgs)
            to(msg);
        state->pendingMsgs.clear();
        to.flush();
    }

    void stopWork(const Error * ex = nullptr)
    {
        auto state(state_.lock());
        state->canSendStderr = false;
        if (!ex) {
            to << STDERR_LAST;
        } else if (clientVersion >= WorkerProto::Version{.number = {1, 26}}) {
            to << STDERR_ERROR << *ex;
        } else {
            to << STDERR_ERROR << ex->what() << ex->info().status;
        }
    }

    void startActivity(
        ActivityId act,
        Verbosity lvl,
        ActivityType type,
        const std::string & s,
        const Fields & fields,
        ActivityId parent) override
    {
        if (clientVersion.number < WorkerProto::Version::Number{1, 20}) {
            if (!s.empty())
                log(lvl, s + "...");
            return;
        }
        StringSink buf;
        buf << STDERR_START_ACTIVITY << act << lvl << type << s;
        writeLoggerFields(buf, fields);
        buf << parent;
        enqueueMsg(buf.s);
    }

    void stopActivity(ActivityId act) override
    {
        if (clientVersion.number < WorkerProto::Version::Number{1, 20})
            return;
        StringSink buf;
        buf << STDERR_STOP_ACTIVITY << act;
        enqueueMsg(buf.s);
    }

    void result(ActivityId act, ResultType type, const Fields & fields) override
    {
        if (clientVersion.number < WorkerProto::Version::Number{1, 20})
            return;
        StringSink buf;
        buf << STDERR_RESULT << act << type;
        writeLoggerFields(buf, fields);
        enqueueMsg(buf.s);
    }
};

struct TunnelSource : BufferedSource
{
    Source & from;
    BufferedSink & to;

    TunnelSource(Source & from, BufferedSink & to)
        : from(from)
        , to(to)
    {
    }

    size_t readUnbuffered(char * data, size_t len) override
    {
        to << STDERR_READ << len;
        to.flush();
        size_t n = readString(data, len, from);
        if (n == 0)
            throw EndOfFile("unexpected end-of-file");
        return n;
    }
};

void handleAddMultipleNarObjects(
    TunnelLogger * tunnelLogger,
    ref<Store> store,
    TrustedFlag trusted,
    WorkerProto::BasicServerConnection & conn,
    OxsshChannel * rich)
{
    if (!conn.protoVersion.features.contains(kFeatureBulkSideband) || !rich
        || !oxssh_ffi_chan_is_good(rich))
        throw Error("bulk-sideband-v1 feature is not active on this connection");

    bool repair, dontCheckSigs;
    conn.from >> repair >> dontCheckSigs;
    if (repair && !trusted)
        throw Error("you are not privileged to repair store paths");
    if (!trusted && dontCheckSigs)
        dontCheckSigs = false;

    auto count = readNum<uint64_t>(conn.from);
    if (count > OXSSH_MAX_BATCH_OBJECTS)
        throw Error("too many bulk NAR objects");

    struct ExpectedObj
    {
        uint64_t objId;
        ValidPathInfo info;
        AutoCloseFD fd;
        uint64_t bytesWritten = 0;
        bool complete = false;
        bool registered = false;
    };

    std::vector<ExpectedObj> objects;
    objects.reserve(count);
    std::unordered_map<uint64_t, size_t> idToIndex;

    for (uint64_t i = 0; i < count; ++i) {
        auto objId = readNum<uint64_t>(conn.from);
        auto info = WorkerProto::Serialise<ValidPathInfo>::read(
            *store,
            WorkerProto::ReadConn{
                .from = conn.from,
                .version = {.number = {.major = 1, .minor = 16}},
            });
        info.ultimate = false;
        if (!idToIndex.emplace(objId, objects.size()).second)
            throw Error("duplicate bulk NAR object id %d", objId);
        objects.push_back(ExpectedObj{
            .objId = objId,
            .info = std::move(info),
            .fd = AutoCloseFD{},
            .bytesWritten = 0,
            .complete = false,
            .registered = false,
        });
    }

    tunnelLogger->startWork();

    std::array<char, 512> err{};
    size_t stagedObjects = 0;
    size_t nextRegisterIdx = 0;
    uint64_t pendingCredit = 0;

    if (!objects.empty()) {
        checkFfi(
            oxssh_ffi_chan_send_credit(
                rich, kInitialStageCredit, &nixInterruptCb, nullptr, err.data(), err.size()),
            err.data(),
            "sending initial staging Credit");
    }

    auto flushPendingCredit = [&]() {
        if (pendingCredit > 0) {
            checkFfi(
                oxssh_ffi_chan_send_credit(
                    rich, pendingCredit, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "sending staging Credit");
            pendingCredit = 0;
        }
    };

    auto registerReadyPrefix = [&]() {
        while (nextRegisterIdx < objects.size() && objects[nextRegisterIdx].complete) {
            auto & obj = objects[nextRegisterIdx];
            if (!obj.registered) {
                if (::lseek(obj.fd.get(), 0, SEEK_SET) == -1)
                    throw SysError("seeking staged bulk NAR object %d", obj.objId);
                FdSource fdSource(obj.fd.get());
                EnsureRead wrapper{fdSource, obj.info.narSize};
                store->addToStore(
                    obj.info, wrapper, RepairFlag{repair}, dontCheckSigs ? NoCheckSigs : CheckSigs);
                wrapper.finish();
                obj.fd.close();
                --stagedObjects;
                obj.registered = true;
                checkFfi(
                    oxssh_ffi_chan_send_commit(
                        rich, obj.objId, true, "", 0, &nixInterruptCb, nullptr, err.data(), err.size()),
                    err.data(),
                    "sending Commit");
            }
            nextRegisterIdx++;
        }
    };

    while (nextRegisterIdx < objects.size()) {
        checkInterrupt();
        EventGuard ev;
        auto st = oxssh_ffi_chan_recv_event(
            rich, true, &ev.raw, &nixInterruptCb, nullptr, err.data(), err.size());
        checkFfi(st, err.data(), "receiving bulk NAR event");

        if (ev.raw.kind == OXSSH_EVENT_OBJ_INCOMING) {
            auto it = idToIndex.find(ev.raw.obj_id);
            if (it == idToIndex.end())
                throw Error("unexpected OxAppTransport ObjIncoming for unknown object %d", ev.raw.obj_id);
            auto & obj = objects[it->second];
            if (obj.complete || obj.fd || ev.raw.delivery_mode != OXSSH_DELIVERY_SEQ
                || (ev.raw.has_total_len && ev.raw.total_len != obj.info.narSize))
                throw Error("invalid bulk NAR announcement for object %d", ev.raw.obj_id);
            if (stagedObjects >= 1024)
                throw Error("too many staged bulk NAR objects");
            obj.fd = createAnonymousTempFile();
            ++stagedObjects;
        } else if (ev.raw.kind == OXSSH_EVENT_OBJ_DATA) {
            auto it = idToIndex.find(ev.raw.obj_id);
            if (it == idToIndex.end())
                throw Error("received OxAppTransport ObjData for unknown object %d", ev.raw.obj_id);
            auto & obj = objects[it->second];
            if (obj.complete)
                throw Error("received ObjData after ObjComplete for object %d", ev.raw.obj_id);
            auto view = ev.dataView();
            if (ev.raw.offset != obj.bytesWritten || view.size() > obj.info.narSize - obj.bytesWritten)
                throw Error(
                    "ObjData range [%d..+%d] exceeds declared narSize %d for object %d",
                    ev.raw.offset,
                    view.size(),
                    obj.info.narSize,
                    ev.raw.obj_id);
            if (!obj.fd)
                throw Error("missing ObjIncoming announcement for object %d", obj.objId);

            const char * ptr = view.data();
            size_t rem = view.size();
            off_t off = static_cast<off_t>(ev.raw.offset);
            while (rem > 0) {
                ssize_t n = ::pwrite(obj.fd.get(), ptr, rem, off);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    throw SysError("pwrite staged bulk NAR object %d", obj.objId);
                }
                if (n == 0)
                    throw Error("short write staging bulk NAR object %d", obj.objId);
                ptr += static_cast<size_t>(n);
                rem -= static_cast<size_t>(n);
                off += static_cast<off_t>(n);
            }
            obj.bytesWritten += view.size();
            pendingCredit += view.size();
            if (pendingCredit >= kCreditFlushThreshold)
                flushPendingCredit();
        } else if (ev.raw.kind == OXSSH_EVENT_OBJ_COMPLETE) {
            auto it = idToIndex.find(ev.raw.obj_id);
            if (it == idToIndex.end())
                throw Error("received ObjComplete for unknown object %d", ev.raw.obj_id);
            auto & obj = objects[it->second];
            if (!obj.fd || obj.complete || ev.raw.total_len != obj.info.narSize
                || obj.bytesWritten != obj.info.narSize) {
                const char * reason = "NAR length mismatch";
                (void) oxssh_ffi_chan_send_commit(
                    rich, obj.objId, false, reason, std::strlen(reason), &nixInterruptCb, nullptr, err.data(), err.size());
                throw Error(
                    "bulk NAR object %d length mismatch: declared %d, received %d",
                    obj.objId,
                    obj.info.narSize,
                    ev.raw.total_len);
            }
            flushPendingCredit();
            obj.complete = true;
            registerReadyPrefix();
        } else if (ev.raw.kind == OXSSH_EVENT_OBJ_ABORT) {
            throw Error("client aborted bulk NAR object %d: %s", ev.raw.obj_id, ev.dataView());
        } else if (ev.raw.kind == OXSSH_EVENT_DECLINE) {
            throw Error("OxSSH rich transport terminated during AddMultipleNarObjects: %s", ev.dataView());
        }
    }

    flushPendingCredit();
    tunnelLogger->stopWork();
}

void handleGetNarObjects(
    TunnelLogger * tunnelLogger,
    ref<Store> store,
    WorkerProto::BasicServerConnection & conn,
    OxsshChannel * rich)
{
    if (!conn.protoVersion.features.contains(kFeatureBulkSideband) || !rich
        || !oxssh_ffi_chan_is_good(rich))
        throw Error("bulk-sideband-v1 feature is not active on this connection");

    WorkerProto::ReadConn rconn(conn);
    auto count = readNum<uint64_t>(conn.from);
    if (count > OXSSH_MAX_BATCH_OBJECTS)
        throw Error("too many bulk NAR requests");

    std::vector<std::pair<uint64_t, StorePath>> reqs;
    reqs.reserve(count);
    for (uint64_t i = 0; i < count; ++i) {
        auto objId = readNum<uint64_t>(conn.from);
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        reqs.emplace_back(objId, std::move(path));
    }

    tunnelLogger->startWork();

    std::array<char, 512> err{};
    uint64_t totalBytes = 0;
    std::vector<ref<const ValidPathInfo>> infos;
    infos.reserve(reqs.size());
    for (const auto & [objId, path] : reqs) {
        auto info = store->queryPathInfo(path);
        totalBytes += info->narSize;
        infos.push_back(info);
    }

    if (!reqs.empty()) {
        checkFfi(
            oxssh_ffi_chan_send_batch_hint(
                rich, reqs.size(), totalBytes, &nixInterruptCb, nullptr, err.data(), err.size()),
            err.data(),
            "sending pull BatchHint");
    }

    for (size_t i = 0; i < reqs.size(); ++i) {
        const auto & [objId, path] = reqs[i];
        const auto & info = *infos[i];

        checkFfi(
            oxssh_ffi_chan_send_obj_open(
                rich,
                objId,
                true,
                info.narSize,
                OXSSH_DELIVERY_SEQ,
                OXSSH_CODEC_ZSTD_FRAMES,
                OXSSH_DEFAULT_ZSTD_FRAME_SIZE,
                static_cast<uint32_t>(i),
                nullptr,
                0,
                false,
                &nixInterruptCb,
                nullptr,
                err.data(),
                err.size()),
            err.data(),
            "opening GetNarObjects object");

        uint64_t sentOffset = 0;
        std::string pending;
        pending.reserve(kChunkBytes);

        auto flushPending = [&]() {
            if (pending.empty())
                return;
            checkFfi(
                oxssh_ffi_chan_wait_for_credit(
                    rich,
                    pending.size(),
                    INVALID_DESCRIPTOR,
                    nullptr,
                    nullptr,
                    &nixInterruptCb,
                    nullptr,
                    err.data(),
                    err.size()),
                err.data(),
                "waiting for pull Credit");
            oxssh_ffi_chan_consume_credit(rich, pending.size());
            checkFfi(
                oxssh_ffi_chan_send_obj_data(
                    rich,
                    objId,
                    sentOffset,
                    reinterpret_cast<const uint8_t *>(pending.data()),
                    pending.size(),
                    &nixInterruptCb,
                    nullptr,
                    err.data(),
                    err.size()),
                err.data(),
                "sending pull ObjData");
            sentOffset += pending.size();
            pending.clear();
            checkFfi(
                oxssh_ffi_chan_drain_controls(rich, &nixInterruptCb, nullptr, err.data(), err.size()),
                err.data(),
                "draining pull controls");
        };

        LambdaSink chunkSink([&](std::string_view data) {
            while (!data.empty()) {
                size_t take = std::min(data.size(), kChunkBytes - pending.size());
                pending.append(data.substr(0, take));
                data.remove_prefix(take);
                if (pending.size() >= kChunkBytes)
                    flushPending();
            }
        });

        store->narFromPath(path, chunkSink);
        flushPending();
        checkFfi(
            oxssh_ffi_chan_send_obj_end(
                rich, objId, false, nullptr, &nixInterruptCb, nullptr, err.data(), err.size()),
            err.data(),
            "ending GetNarObjects object");
    }

    tunnelLogger->stopWork();
}

void performOp(
    TunnelLogger * tunnelLogger,
    ref<Store> store,
    TrustedFlag trusted,
    WorkerProto::BasicServerConnection & conn,
    uint64_t rawOp,
    OxsshChannel * rich)
{
    if (rawOp == kOpAddMultipleNarObjects) {
        handleAddMultipleNarObjects(tunnelLogger, store, trusted, conn, rich);
        return;
    }
    if (rawOp == kOpGetNarObjects) {
        handleGetNarObjects(tunnelLogger, store, conn, rich);
        return;
    }

    WorkerProto::ReadConn rconn(conn);
    WorkerProto::WriteConn wconn(conn);
    auto op = static_cast<WorkerProto::Op>(rawOp);

    switch (op) {
    case WorkerProto::Op::IsValidPath: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        bool result = store->isValidPath(path);
        tunnelLogger->stopWork();
        conn.to << result;
        break;
    }
    case WorkerProto::Op::QueryValidPaths: {
        auto paths = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
        SubstituteFlag substitute = NoSubstitute;
        if (conn.protoVersion >= WorkerProto::Version{.number = {1, 27}})
            substitute = readInt(conn.from) ? Substitute : NoSubstitute;
        tunnelLogger->startWork();
        if (substitute)
            store->substitutePaths(paths);
        auto res = store->queryValidPaths(paths, substitute);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, res);
        break;
    }
    case WorkerProto::Op::QuerySubstitutablePaths: {
        auto paths = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
        tunnelLogger->startWork();
        auto res = store->querySubstitutablePaths(paths);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, res);
        break;
    }
    case WorkerProto::Op::QueryReferrers:
    case WorkerProto::Op::QueryValidDerivers:
    case WorkerProto::Op::QueryDerivationOutputs: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        StorePathSet paths;
        if (op == WorkerProto::Op::QueryReferrers)
            store->queryReferrers(path, paths);
        else if (op == WorkerProto::Op::QueryValidDerivers)
            paths = store->queryValidDerivers(path);
        else
            paths = store->queryDerivationOutputs(path);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, paths);
        break;
    }
    case WorkerProto::Op::QueryDerivationOutputNames: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        auto names = store->readDerivation(path).outputNames();
        tunnelLogger->stopWork();
        conn.to << names;
        break;
    }
    case WorkerProto::Op::QueryDerivationOutputMap: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        auto outputs = store->queryPartialDerivationOutputMap(path);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, outputs);
        break;
    }
    case WorkerProto::Op::QueryDeriver: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        auto info = store->queryPathInfo(path);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, info->deriver);
        break;
    }
    case WorkerProto::Op::QueryPathFromHashPart: {
        auto hashPart = readString(conn.from);
        tunnelLogger->startWork();
        auto path = store->queryPathFromHashPart(hashPart);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, path);
        break;
    }
    case WorkerProto::Op::AddToStore: {
        if (conn.protoVersion >= WorkerProto::Version{.number = {1, 25}}) {
            auto name = readString(conn.from);
            auto camStr = readString(conn.from);
            auto refs = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
            bool repairBool;
            conn.from >> repairBool;
            auto repair = RepairFlag{repairBool};
            if (repair && !trusted)
                throw Error("you are not privileged to repair paths");
            tunnelLogger->startWork();
            auto pathInfo = [&]() {
                auto [cam, hashAlgo] = ContentAddressMethod::parseWithAlgo(camStr);
                FramedSource source(conn.from);
                FileSerialisationMethod dumpMethod =
                    cam.getFileIngestionMethod() == FileIngestionMethod::Flat
                        ? FileSerialisationMethod::Flat
                        : FileSerialisationMethod::NixArchive;
                auto path = store->addToStoreFromDump(source, name, dumpMethod, cam, hashAlgo, refs, repair);
                return store->queryPathInfo(path);
            }();
            tunnelLogger->stopWork();
            WorkerProto::Serialise<ValidPathInfo>::write(*store, wconn, *pathInfo);
        } else {
            throw Error("AddToStore requires worker protocol >= 1.25");
        }
        break;
    }
    case WorkerProto::Op::AddMultipleToStore: {
        bool repair, dontCheckSigs;
        conn.from >> repair >> dontCheckSigs;
        if (repair && !trusted)
            throw Error("you are not privileged to repair store paths");
        if (!trusted && dontCheckSigs)
            dontCheckSigs = false;
        tunnelLogger->startWork();
        {
            FramedSource source(conn.from);
            auto expected = readNum<uint64_t>(source);
            for (uint64_t i = 0; i < expected; ++i) {
                auto info = WorkerProto::Serialise<ValidPathInfo>::read(
                    *store,
                    WorkerProto::ReadConn{
                        .from = source,
                        .version = {.number = {.major = 1, .minor = 16}},
                    });
                info.ultimate = false;
                EnsureRead wrapper{source, info.narSize};
                store->addToStore(info, wrapper, RepairFlag{repair}, dontCheckSigs ? NoCheckSigs : CheckSigs);
                wrapper.finish();
            }
        }
        tunnelLogger->stopWork();
        break;
    }
    case WorkerProto::Op::AddTextToStore: {
        std::string suffix = readString(conn.from);
        std::string s = readString(conn.from);
        auto refs = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
        tunnelLogger->startWork();
        StringSource source{s};
        auto path = store->addToStoreFromDump(
            source,
            suffix,
            FileSerialisationMethod::Flat,
            ContentAddressMethod::Raw::Text,
            HashAlgorithm::SHA256,
            refs,
            NoRepair);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, path);
        break;
    }
    case WorkerProto::Op::BuildPaths: {
        auto drvs = WorkerProto::Serialise<DerivedPaths>::read(*store, rconn);
        auto mode = WorkerProto::Serialise<BuildMode>::read(*store, rconn);
        if (mode == bmRepair && !trusted)
            throw Error("repairing is not allowed because you are not in 'trusted-users'");
        tunnelLogger->startWork();
        store->buildPaths(drvs, mode);
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::BuildPathsWithResults: {
        auto drvs = WorkerProto::Serialise<DerivedPaths>::read(*store, rconn);
        auto mode = WorkerProto::Serialise<BuildMode>::read(*store, rconn);
        if (mode == bmRepair && !trusted)
            throw Error("repairing is not allowed because you are not in 'trusted-users'");
        tunnelLogger->startWork();
        auto results = store->buildPathsWithResults(drvs, mode);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, results);
        break;
    }
    case WorkerProto::Op::BuildDerivation: {
        auto drvPath = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        BasicDerivation drv;
        readDerivation(conn.from, *store, drv, Derivation::nameFromPath(drvPath));
        auto buildMode = WorkerProto::Serialise<BuildMode>::read(*store, rconn);
        tunnelLogger->startWork();
        auto drvType = drv.type();
        if (!(drvType.isCA() || trusted))
            throw Error("you are not privileged to build input-addressed derivations");
        if (!trusted) {
            Derivation drv2;
            static_cast<BasicDerivation &>(drv2) = drv;
            drvPath = store->writeDerivation(Derivation{drv2});
        }
        auto res = store->buildDerivation(drvPath, drv, buildMode);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, res);
        break;
    }
    case WorkerProto::Op::EnsurePath: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        store->ensurePath(path);
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::AddTempRoot: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        store->addTempRoot(path);
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::AddPermRoot: {
        if (!trusted)
            throw Error("you are not privileged to create perm roots");
        auto storePath = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        std::filesystem::path gcRoot = absPath(readString(conn.from));
        tunnelLogger->startWork();
        auto & localFSStore = require<LocalFSStore>(*store);
        localFSStore.addPermRoot(storePath, gcRoot);
        tunnelLogger->stopWork();
        conn.to << gcRoot.string();
        break;
    }
    case WorkerProto::Op::AddIndirectRoot: {
        std::filesystem::path path = absPath(readString(conn.from));
        tunnelLogger->startWork();
        auto & indirectRootStore = require<IndirectRootStore>(*store);
        indirectRootStore.addIndirectRoot(path);
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::SyncWithGC: {
        tunnelLogger->startWork();
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::FindRoots: {
        tunnelLogger->startWork();
        auto & gcStore = require<GcStore>(*store);
        Roots roots = gcStore.findRoots(!trusted);
        tunnelLogger->stopWork();
        size_t size = 0;
        for (auto & i : roots)
            size += i.second.size();
        conn.to << size;
        for (auto & [target, links] : roots)
            for (auto & link : links) {
                conn.to << link;
                WorkerProto::write(*store, wconn, target);
            }
        break;
    }
    case WorkerProto::Op::CollectGarbage: {
        GCOptions options;
        options.action = WorkerProto::Serialise<GCOptions::GCAction>::read(*store, rconn);
        if (rconn.version.features.contains(WorkerProto::featureDeleteDeadSpecificReferrers)) {
            options.pathsToDelete = WorkerProto::Serialise<GCOptions::GCPaths>::read(*store, rconn);
        } else {
            auto paths = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
            if (options.action != GCAction::gcDeleteSpecific && paths.empty())
                options.pathsToDelete = GCOptions::WholeStore{};
            else
                options.pathsToDelete = GCOptions::SpecificPaths{.paths = paths, .deleteReferrers = false};
        }
        conn.from >> options.ignoreLiveness >> options.maxFreed;
        readInt(conn.from);
        readInt(conn.from);
        readInt(conn.from);
        GCResults results;
        tunnelLogger->startWork();
        if (options.ignoreLiveness)
            throw Error("you are not allowed to ignore liveness");
        auto & gcStore = require<GcStore>(*store);
        gcStore.collectGarbage(options, results);
        tunnelLogger->stopWork();
        conn.to << results.paths << results.bytesFreed << 0;
        break;
    }
    case WorkerProto::Op::SetOptions: {
        bool keepFailed = readInt(conn.from);
        bool keepGoing = readInt(conn.from);
        bool tryFallback = readInt(conn.from);
        auto clientVerbosity = static_cast<Verbosity>(readInt(conn.from));
        unsigned int maxBuildJobs = readInt(conn.from);
        time_t maxSilentTime = readInt(conn.from);
        readInt(conn.from);
        bool verboseBuild = (lvlError == static_cast<Verbosity>(readInt(conn.from)));
        readInt(conn.from);
        readInt(conn.from);
        unsigned int buildCores = readInt(conn.from);
        bool useSubstitutes = readInt(conn.from);
        unsigned int n = readInt(conn.from);
        StringMap overrides;
        for (unsigned int i = 0; i < n; ++i) {
            auto name = readString(conn.from);
            auto value = readString(conn.from);
            overrides.emplace(std::move(name), std::move(value));
        }
        tunnelLogger->startWork();
        settings.keepFailed = keepFailed;
        settings.getWorkerSettings().keepGoing = keepGoing;
        settings.getWorkerSettings().tryFallback = tryFallback;
        nix::verbosity = clientVerbosity;
        settings.getWorkerSettings().maxBuildJobs.assign(maxBuildJobs);
        settings.getWorkerSettings().maxSilentTime = maxSilentTime;
        settings.verboseBuild = verboseBuild;
        settings.getLocalSettings().buildCores = buildCores;
        settings.getWorkerSettings().useSubstitutes = useSubstitutes;
        for (auto & [name, value] : overrides) {
            try {
                if (name == "ssh-auth-sock" || name == "plugin-files"
                    || name == experimentalFeatureSettings.experimentalFeatures.name)
                    continue;
                if (trusted || name == settings.getWorkerSettings().buildTimeout.name
                    || name == settings.getWorkerSettings().maxSilentTime.name
                    || name == settings.getWorkerSettings().pollInterval.name || name == "connect-timeout"
                    || (name == "builders" && value.empty())) {
                    settings.set(name, value);
                    fileTransferSettings.set(name, value);
                }
            } catch (UsageError & e) {
                logWarning(e.info());
            }
        }
        tunnelLogger->stopWork();
        break;
    }
    case WorkerProto::Op::QuerySubstitutablePathInfo: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        SubstitutablePathInfos infos;
        store->querySubstitutablePathInfos({{path, std::nullopt}}, infos);
        tunnelLogger->stopWork();
        auto i = infos.find(path);
        if (i == infos.end()) {
            conn.to << 0;
        } else {
            conn.to << 1;
            WorkerProto::write(*store, wconn, i->second.deriver);
            WorkerProto::write(*store, wconn, i->second.references);
            conn.to << i->second.downloadSize << i->second.narSize;
        }
        break;
    }
    case WorkerProto::Op::QuerySubstitutablePathInfos: {
        SubstitutablePathInfos infos;
        StorePathCAMap pathsMap;
        if (conn.protoVersion.number < WorkerProto::Version::Number{1, 22}) {
            auto paths = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
            for (auto & path : paths)
                pathsMap.emplace(path, std::nullopt);
        } else {
            pathsMap = WorkerProto::Serialise<StorePathCAMap>::read(*store, rconn);
        }
        tunnelLogger->startWork();
        store->querySubstitutablePathInfos(pathsMap, infos);
        tunnelLogger->stopWork();
        conn.to << infos.size();
        for (auto & i : infos) {
            WorkerProto::write(*store, wconn, i.first);
            WorkerProto::write(*store, wconn, i.second.deriver);
            WorkerProto::write(*store, wconn, i.second.references);
            conn.to << i.second.downloadSize << i.second.narSize;
        }
        break;
    }
    case WorkerProto::Op::QueryAllValidPaths: {
        tunnelLogger->startWork();
        auto paths = store->queryAllValidPaths();
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, paths);
        break;
    }
    case WorkerProto::Op::QueryPathInfo: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        std::shared_ptr<const ValidPathInfo> info;
        tunnelLogger->startWork();
        try {
            info = store->queryPathInfo(path);
        } catch (InvalidPath &) {
        }
        tunnelLogger->stopWork();
        if (info) {
            conn.to << 1;
            WorkerProto::write(*store, wconn, static_cast<const UnkeyedValidPathInfo &>(*info));
        } else {
            conn.to << 0;
        }
        break;
    }
    case WorkerProto::Op::OptimiseStore:
        tunnelLogger->startWork();
        store->optimiseStore();
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    case WorkerProto::Op::VerifyStore: {
        bool checkContents, repair;
        conn.from >> checkContents >> repair;
        tunnelLogger->startWork();
        if (repair && !trusted)
            throw Error("you are not privileged to repair paths");
        bool errors = store->verifyStore(checkContents, RepairFlag{repair});
        tunnelLogger->stopWork();
        conn.to << errors;
        break;
    }
    case WorkerProto::Op::AddSignatures: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        auto sigs = WorkerProto::Serialise<std::set<Signature>>::read(*store, rconn);
        tunnelLogger->startWork();
        store->addSignatures(path, sigs);
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    case WorkerProto::Op::NarFromPath: {
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        tunnelLogger->startWork();
        tunnelLogger->stopWork();
        store->narFromPath(path, conn.to);
        break;
    }
    case WorkerProto::Op::AddToStoreNar: {
        bool repair, dontCheckSigs;
        auto path = WorkerProto::Serialise<StorePath>::read(*store, rconn);
        auto deriver = WorkerProto::Serialise<std::optional<StorePath>>::read(*store, rconn);
        auto narHash = Hash::parseAny(readString(conn.from), HashAlgorithm::SHA256);
        ValidPathInfo info{path, {*store, narHash}};
        info.deriver = std::move(deriver);
        info.references = WorkerProto::Serialise<StorePathSet>::read(*store, rconn);
        conn.from >> info.registrationTime >> info.narSize >> info.ultimate;
        info.sigs = WorkerProto::Serialise<std::set<Signature>>::read(*store, rconn);
        info.ca = ContentAddress::parseOpt(readString(conn.from));
        conn.from >> repair >> dontCheckSigs;
        if (repair && !trusted)
            throw Error("you are not privileged to repair store paths");
        if (!trusted && dontCheckSigs)
            dontCheckSigs = false;
        if (!trusted)
            info.ultimate = false;
        if (conn.protoVersion >= WorkerProto::Version{.number = {1, 23}}) {
            tunnelLogger->startWork();
            {
                FramedSource source(conn.from);
                store->addToStore(info, source, RepairFlag{repair}, dontCheckSigs ? NoCheckSigs : CheckSigs);
            }
            tunnelLogger->stopWork();
        } else {
            TunnelSource source(conn.from, conn.to);
            tunnelLogger->startWork();
            EnsureRead wrapper{source, info.narSize};
            store->addToStore(info, wrapper, RepairFlag{repair}, dontCheckSigs ? NoCheckSigs : CheckSigs);
            wrapper.finish();
            tunnelLogger->stopWork();
        }
        break;
    }
    case WorkerProto::Op::QueryMissing: {
        auto targets = WorkerProto::Serialise<DerivedPaths>::read(*store, rconn);
        tunnelLogger->startWork();
        auto missing = store->queryMissing(targets);
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, missing.willBuild);
        WorkerProto::write(*store, wconn, missing.willSubstitute);
        WorkerProto::write(*store, wconn, missing.unknown);
        conn.to << missing.downloadSize << missing.narSize;
        break;
    }
    case WorkerProto::Op::RegisterDrvOutput: {
        tunnelLogger->startWork();
        auto realisation = WorkerProto::Serialise<Realisation>::read(*store, rconn);
        store->registerDrvOutput(realisation);
        tunnelLogger->stopWork();
        break;
    }
    case WorkerProto::Op::QueryRealisation: {
        tunnelLogger->startWork();
        auto outputId = WorkerProto::Serialise<DrvOutput>::read(*store, rconn);
        auto ptr = store->queryRealisation(outputId);
        std::optional<UnkeyedRealisation> info;
        if (ptr)
            info = *ptr;
        tunnelLogger->stopWork();
        WorkerProto::write(*store, wconn, info);
        break;
    }
    case WorkerProto::Op::AddBuildLog: {
        StorePath path{readString(conn.from)};
        tunnelLogger->startWork();
        if (!trusted)
            throw Error("you are not privileged to add logs");
        auto & logStore = require<LogStore>(*store);
        {
            FramedSource source(conn.from);
            StringSink sink;
            source.drainInto(sink);
            logStore.addBuildLog(path, sink.s);
        }
        tunnelLogger->stopWork();
        conn.to << 1;
        break;
    }
    default:
        throw Error("invalid operation %d", rawOp);
    }
}

void processRichDaemonConnection(
    ref<Store> store, FdSource && from, FdSink && to, TrustedFlag trusted, OxsshChannel * rich)
{
    auto monitor = std::make_unique<MonitorFdHup>(from.fd);
    (void) monitor;
    ReceiveInterrupts receiveInterrupts;

    auto shutdownStoreOnInterrupt = createInterruptCallback([&store]() {
        if (auto * remoteStore = dynamic_cast<RemoteStore *>(&*store))
            remoteStore->shutdownConnections();
    });

    auto localVersion = WorkerProto::latest;
    if (rich && oxssh_ffi_chan_is_good(rich))
        localVersion.features.insert(std::string{kFeatureBulkSideband});

    WorkerProto::BasicServerConnection conn;
    conn.protoVersion = WorkerProto::BasicServerConnection::handshake(to, from, localVersion);
    if (conn.protoVersion.number < WorkerProto::minimum.number)
        throw Error("the Nix client version is too old");

    conn.to = std::move(to);
    conn.from = std::move(from);

    auto * tunnelLogger = new TunnelLogger(conn.to, conn.protoVersion);
    auto * prevLogger = logger;
    logger = tunnelLogger;

    Finally restore([&]() {
        setInterrupted(false);
        logger = prevLogger;
        delete tunnelLogger;
    });

    conn.postHandshake(
        *store,
        {
            .daemonNixVersion = nixVersion,
            .remoteTrustsUs = trusted ? store->isTrustedClient() : std::optional{NotTrusted},
        });

    tunnelLogger->startWork();
    try {
        tunnelLogger->stopWork();
        conn.to.flush();

        while (true) {
            uint64_t rawOp = 0;
            try {
                rawOp = readNum<uint64_t>(conn.from);
            } catch (Interrupted &) {
                break;
            } catch (EndOfFile &) {
                break;
            }

            try {
                performOp(tunnelLogger, store, trusted, conn, rawOp, rich);
            } catch (Error & e) {
                bool errorAllowed = tunnelLogger->state_.lock()->canSendStderr;
                tunnelLogger->stopWork(&e);
                if (!errorAllowed)
                    throw;
            } catch (std::bad_alloc &) {
                auto ex = Error("Nix daemon out of memory");
                tunnelLogger->stopWork(&ex);
                throw;
            }

            conn.to.flush();
        }
    } catch (Error & e) {
        tunnelLogger->stopWork(&e);
        conn.to.flush();
    } catch (std::exception & e) {
        auto ex = Error(e.what());
        tunnelLogger->stopWork(&ex);
        conn.to.flush();
    }
}

} // namespace

} // namespace oxssh_nix

int main(int argc, char ** argv)
{
    using namespace nix;

    bool stdio = false;
    std::string storeUri;
    std::optional<TrustedFlag> forceTrust;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--stdio") {
            stdio = true;
        } else if (arg == "--store" && i + 1 < argc) {
            storeUri = argv[++i];
        } else if (arg.starts_with("--store=")) {
            storeUri = std::string(arg.substr(8));
        } else if (arg == "--force-trusted") {
            forceTrust = Trusted;
        } else if (arg == "--force-untrusted") {
            forceTrust = NotTrusted;
        } else if (arg == "--version") {
            std::cout << "oxssh-nix-helper 0.1.0 (Nix " << nixVersion << ")\n";
            return 0;
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: oxssh-nix-helper --stdio [--store <uri>] [--force-trusted|--force-untrusted]\n";
            return 0;
        } else {
            std::cerr << "oxssh-nix-helper: unknown argument: " << arg << "\n";
            return 2;
        }
    }

    if (!stdio) {
        std::cerr << "oxssh-nix-helper: --stdio is required\n";
        return 2;
    }

    try {
        initLibStore(true);

        auto storeConfig = storeUri.empty()
                               ? resolveStoreConfig(StoreReference::parse("auto"))
                               : resolveStoreConfig(StoreReference::parse(storeUri));
        storeConfig->pathInfoCacheSize = 0;
        auto store = storeConfig->openStore();
        store->init();

        TrustedFlag trustClient = forceTrust.value_or(Trusted);

        OxsshChannel * rawChan = nullptr;
        std::array<char, 512> err{};
        auto st = oxssh_ffi_daemon_attach(&rawChan, err.data(), err.size());
        if (st == OXSSH_FFI_OK && rawChan) {
            oxssh_nix::DaemonChannelGuard richGuard{rawChan};
            oxssh_nix::processRichDaemonConnection(
                store, FdSource(STDIN_FILENO), FdSink(STDOUT_FILENO), trustClient, richGuard.ptr);
        } else {
            nix::daemon::processConnection(
                store, FdSource(STDIN_FILENO), FdSink(STDOUT_FILENO), trustClient, nix::daemon::NotRecursive);
        }
        return 0;
    } catch (std::exception & e) {
        std::cerr << "oxssh-nix-helper: " << e.what() << "\n";
        return 1;
    }
}
