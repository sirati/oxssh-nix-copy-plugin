#ifndef OXSSH_NIX_FFI_H
#define OXSSH_NIX_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OXSSH_APP_TRANSPORT_VERSION 1u
#define OXSSH_MAX_RECORD_BYTES (256u * 1024u)
#define OXSSH_MAX_BATCH_OBJECTS 65536u
#define OXSSH_MAX_OBJECT_DEPS 1024u
#define OXSSH_DEFAULT_ZSTD_FRAME_SIZE (1024u * 1024u)
#define OXSSH_MAX_NIX_FRAME_SIZE (1024u * 1024u)

typedef enum OxsshFfiStatus {
    OXSSH_FFI_OK = 0,
    OXSSH_FFI_WOULD_BLOCK = 1,
    OXSSH_FFI_EOF = 2,
    OXSSH_FFI_DECLINED = 3,
    OXSSH_FFI_INTERRUPTED = 4,
    OXSSH_FFI_PROTOCOL = 5,
    OXSSH_FFI_IO = 6,
    OXSSH_FFI_INVALID_ARG = 7,
    OXSSH_FFI_TIMEOUT = 8,
} OxsshFfiStatus;

typedef enum OxsshDeliveryMode {
    OXSSH_DELIVERY_SPLICE = 0,
    OXSSH_DELIVERY_SEQ = 1,
    OXSSH_DELIVERY_ANY = 2,
    OXSSH_DELIVERY_SEEKABLE = 3,
} OxsshDeliveryMode;

typedef enum OxsshCodecKind {
    OXSSH_CODEC_RAW = 0,
    OXSSH_CODEC_ZSTD_FRAMES = 1,
    OXSSH_CODEC_PRECOMPRESSED = 2,
} OxsshCodecKind;

typedef enum OxsshEventKind {
    OXSSH_EVENT_NONE = 0,
    OXSSH_EVENT_OBJ_INCOMING = 1,
    OXSSH_EVENT_OBJ_DATA = 2,
    OXSSH_EVENT_OBJ_COMPLETE = 3,
    OXSSH_EVENT_OBJ_ABORT = 4,
    OXSSH_EVENT_OBJ_COMMITTED = 5,
    OXSSH_EVENT_DECLINE = 6,
    OXSSH_EVENT_COMMIT = 7,
} OxsshEventKind;

typedef bool (*OxsshInterruptFn)(void *ctx);
typedef int (*OxsshPeerReadyFn)(void *ctx, char *err_buf, size_t err_cap);

typedef struct OxsshProbeResult {
    bool supported;
    uint8_t version;
    bool has_splice;
    bool has_objects;
    bool has_fdpass;
    char *program_path;
} OxsshProbeResult;

typedef struct OxsshAcceptInfo {
    uint8_t version;
    bool has_splice;
    bool has_objects;
    bool has_fdpass;
    uint64_t max_tx_ram;
    uint64_t max_rx_ram;
    uint16_t path_count;
    uint64_t initial_credit;
} OxsshAcceptInfo;

typedef struct OxsshEvent {
    OxsshEventKind kind;
    uint64_t obj_id;
    uint64_t offset;
    bool has_total_len;
    uint64_t total_len;
    uint8_t delivery_mode;
    uint32_t prio;
    bool ok;
    uint8_t blake3[32];
    uint8_t *data;
    size_t data_len;
} OxsshEvent;

typedef struct OxsshChannel OxsshChannel;
typedef struct OxsshClientBridge OxsshClientBridge;

/* Environment & capability discovery */
bool oxssh_ffi_env_disabled(void);

/* Resolve SSH program + probe `-Q oxssh-rich`.
 * If `explicit_program` is NULL or empty, probes `ssh` first, then `oxssh`,
 * falling back to `ssh` if neither supports `oxssh-rich`. */
OxsshFfiStatus oxssh_ffi_resolve_ssh_program(
    const char *explicit_program,
    OxsshProbeResult *out_result,
    char *err_buf,
    size_t err_cap);

void oxssh_ffi_probe_free(OxsshProbeResult *result);

/* Client bridge: takes ownership of `rich_fd` (closes it on error or destroy).
 * On OXSSH_FFI_OK, spawns the per-connection StreamData pipe bridge thread and
 * exposes its write fd via `oxssh_ffi_client_pipe_write_fd`. */
OxsshFfiStatus oxssh_ffi_client_handshake(
    int rich_fd,
    int stdout_fd,
    bool require_rich,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    OxsshClientBridge **out_bridge,
    char *err_buf,
    size_t err_cap);

int oxssh_ffi_client_pipe_write_fd(const OxsshClientBridge *bridge);
/* Returns the underlying rich transport fd only while the bridge is acquired
 * (via `oxssh_ffi_client_acquire`) and healthy; returns -1 while unacquired,
 * closed, or unhealthy so callers cannot race with the background bridge thread. */
int oxssh_ffi_client_rich_fd(const OxsshClientBridge *bridge);
bool oxssh_ffi_client_is_healthy(const OxsshClientBridge *bridge);
void oxssh_ffi_client_accept_info(const OxsshClientBridge *bridge, OxsshAcceptInfo *out_info);
uint64_t oxssh_ffi_client_next_object_id(OxsshClientBridge *bridge);

/* Pause the StreamData bridge thread and drain all buffered pipe bytes into
 * StreamData frames on `rich_fd`, returning exclusive access to the underlying
 * OxsshChannel until `oxssh_ffi_client_release` is called. */
OxsshFfiStatus oxssh_ffi_client_acquire(
    OxsshClientBridge *bridge,
    OxsshChannel **out_channel,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_client_release(
    OxsshClientBridge *bridge,
    char *err_buf,
    size_t err_cap);

void oxssh_ffi_client_close_write(OxsshClientBridge *bridge);
void oxssh_ffi_client_mark_bad(OxsshClientBridge *bridge);
void oxssh_ffi_client_destroy(OxsshClientBridge *bridge);

/* Remote daemon/helper attachment (OXSSH_RICH_FD or OXSSH_APP_TRANSPORT_SOCK).
 * Returns OXSSH_FFI_DECLINED if no rich transport is attached or disabled. */
OxsshFfiStatus oxssh_ffi_daemon_attach(
    OxsshChannel **out_channel,
    char *err_buf,
    size_t err_cap);

void oxssh_ffi_daemon_destroy(OxsshChannel *channel);

/* Channel operations (valid on an acquired client bridge channel or a daemon channel). */
int oxssh_ffi_chan_fd(const OxsshChannel *channel);
bool oxssh_ffi_chan_is_good(const OxsshChannel *channel);
void oxssh_ffi_chan_mark_bad(OxsshChannel *channel);
uint64_t oxssh_ffi_chan_tx_credit(const OxsshChannel *channel);
void oxssh_ffi_chan_consume_credit(OxsshChannel *channel, uint64_t bytes);
bool oxssh_ffi_chan_has_readable(const OxsshChannel *channel);

OxsshFfiStatus oxssh_ffi_chan_send_stream_data(
    OxsshChannel *channel,
    const uint8_t *data,
    size_t len,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_batch_hint(
    OxsshChannel *channel,
    uint64_t remaining_objects,
    uint64_t remaining_bytes,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_obj_open(
    OxsshChannel *channel,
    uint64_t obj_id,
    bool has_total_len,
    uint64_t total_len,
    uint8_t delivery_mode,
    uint8_t codec_kind,
    uint32_t zstd_frame_size,
    uint32_t prio,
    const uint64_t *deps,
    size_t deps_len,
    bool regen,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_obj_data(
    OxsshChannel *channel,
    uint64_t obj_id,
    uint64_t offset,
    const uint8_t *data,
    size_t len,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_splice(
    OxsshChannel *channel,
    uint64_t obj_id,
    uint64_t offset,
    uint64_t len,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_obj_end(
    OxsshChannel *channel,
    uint64_t obj_id,
    bool has_blake3,
    const uint8_t *blake3_32,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_obj_abort(
    OxsshChannel *channel,
    uint64_t obj_id,
    const char *reason,
    size_t reason_len,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_credit(
    OxsshChannel *channel,
    uint64_t add_bytes,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_send_commit(
    OxsshChannel *channel,
    uint64_t obj_id,
    bool ok,
    const char *msg,
    size_t msg_len,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_drain_controls(
    OxsshChannel *channel,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_wait_for_credit(
    OxsshChannel *channel,
    uint64_t needed_bytes,
    int peer_stdout_fd,
    OxsshPeerReadyFn peer_cb,
    void *peer_ctx,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

OxsshFfiStatus oxssh_ffi_chan_recv_event(
    OxsshChannel *channel,
    bool block,
    OxsshEvent *out_event,
    OxsshInterruptFn interrupt_fn,
    void *interrupt_ctx,
    char *err_buf,
    size_t err_cap);

void oxssh_ffi_event_free(OxsshEvent *event);

#ifdef __cplusplus
}
#endif

#endif /* OXSSH_NIX_FFI_H */
