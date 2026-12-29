#ifndef PORTGATE_CLIENT_FFI_H
#define PORTGATE_CLIENT_FFI_H

/*
 * PortGate Cross-Language C-ABI Client Bridge (`portgate-client-ffi`)
 *
 * Contract reference:
 *   - docs/api-and-protocol.md §5.2 & §6
 *   - docs/detailed-design.md  §6.2.2
 *
 * Memory & Threading Rules:
 *   1. Every `char *` returned by a `pg_core_*` function is a heap-allocated,
 *      NUL-terminated UTF-8 JSON string containing the unified `FfiResponse`
 *      envelope: `{"ok": bool, "code": "...", "message": "...", "data": ...}`.
 *      The caller MUST release every non-NULL returned string with
 *      `pg_string_free()`. Never pass it to libc `free()`.
 *   2. `state_cb` and `log_cb` are invoked on a dedicated background dispatcher
 *      thread (never on Tokio network I/O threads). Their `const char *` JSON
 *      arguments are ONLY valid for the duration of the callback call frame;
 *      host code must copy them immediately and dispatch UI updates to the main
 *      thread without blocking.
 *   3. `PgCoreHandle *` supports concurrent reads and command submissions from
 *      multiple threads while alive. Before calling `pg_core_destroy()`, all
 *      other threads must stop invoking functions on that handle.
 *   4. After `pg_core_destroy()` returns, strictly zero `state_cb` or `log_cb`
 *      invocations will occur for that handle.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque handle owning an isolated Tokio runtime, PortGate client core engine,
 * and dedicated non-blocking callback dispatcher thread.
 */
typedef struct PgCoreHandle PgCoreHandle;

/**
 * Callback invoked when the authoritative `ClientStateSnapshot` changes.
 *
 * @param snapshot_json NUL-terminated UTF-8 JSON (`ClientStateSnapshot`), valid
 *                      only during this callback invocation.
 * @param user_data     Opaque context pointer supplied to `pg_core_create()`.
 */
typedef void (*PgStateCallback)(const char *snapshot_json, void *user_data);

/**
 * Callback invoked when a sanitized `LogEvent` is emitted.
 *
 * @param log_json  NUL-terminated UTF-8 JSON (`LogEvent`), valid only during
 *                  this callback invocation.
 * @param user_data Opaque context pointer supplied to `pg_core_create()`.
 */
typedef void (*PgLogCallback)(const char *log_json, void *user_data);

/**
 * Creates a PortGate client core handle and immediately pushes an initial
 * `ClientStateSnapshot` to `state_cb` (if non-NULL).
 *
 * @param config_dir         Optional UTF-8 path to the writable user config
 *                           directory (`NULL` or empty uses platform default).
 * @param bootstrap_hint_dir Optional UTF-8 path scanned read-only for a sibling
 *                           `portgate-bootstrap.json` (`NULL` or empty uses the
 *                           executable's parent directory).
 * @param state_cb           Optional state snapshot callback (`NULL` allowed).
 * @param log_cb             Optional sanitized log event callback (`NULL` allowed).
 * @param user_data          Optional opaque host context pointer (`NULL` allowed).
 * @return                   Heap-allocated `PgCoreHandle *`, or `NULL` on failure.
 */
PgCoreHandle *pg_core_create(
    const char *config_dir,
    const char *bootstrap_hint_dir,
    PgStateCallback state_cb,
    PgLogCallback log_cb,
    void *user_data
);

/**
 * Gracefully disconnects any active session (bounded to 3 seconds), stops and
 * joins the callback dispatcher thread, shuts down the internal async runtime,
 * and frees `handle`. Passing `NULL` is a safe no-op.
 *
 * @param handle Handle returned by `pg_core_create()`, or `NULL`.
 */
void pg_core_destroy(PgCoreHandle *handle);

/**
 * Synchronously validates and imports a `portgate-bootstrap.json` file into the
 * user configuration directory (gracefully disconnecting any active session
 * first) and updates the authoritative state snapshot.
 *
 * @param handle    Live `PgCoreHandle *`.
 * @param file_path Required UTF-8 path to `portgate-bootstrap.json`.
 * @return          Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_import_bootstrap(
    PgCoreHandle *handle,
    const char *file_path
);

/**
 * Synchronously validates inputs, then asynchronously starts connecting to the
 * tunnel server with the requested session duration and initial Socket mappings.
 *
 * @param handle         Live `PgCoreHandle *`.
 * @param session_remark Optional UTF-8 session remark (0..=128 chars, `NULL` allowed).
 * @param duration_sec   Requested session lifetime in seconds (must be > 0).
 * @param mappings_json  Required UTF-8 JSON array of `MappingRuleInput` items.
 * @return               Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_connect(
    PgCoreHandle *handle,
    const char *session_remark,
    uint64_t duration_sec,
    const char *mappings_json
);

/**
 * Synchronously validates inputs, then asynchronously performs zero-downtime
 * incremental Socket mapping synchronization on the active session.
 *
 * @param handle         Live `PgCoreHandle *`.
 * @param session_remark Optional UTF-8 updated session remark (`NULL` leaves unchanged).
 * @param mappings_json  Required UTF-8 JSON array of `MappingRuleInput` items.
 * @return               Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_sync_mappings(
    PgCoreHandle *handle,
    const char *session_remark,
    const char *mappings_json
);

/**
 * Synchronously validates inputs, then asynchronously submits a unified session
 * renewal request.
 *
 * @param handle     Live `PgCoreHandle *`.
 * @param extend_sec Additional duration in seconds (must be > 0).
 * @param reason     Optional UTF-8 renewal reason (0..=255 chars, `NULL` allowed).
 * @return           Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_renew(
    PgCoreHandle *handle,
    uint64_t extend_sec,
    const char *reason
);

/**
 * Synchronously validates optional `targets_json`, then asynchronously probes
 * private LAN TCP/UDP targets concurrently and writes reachability/RTT back into
 * `ClientStateSnapshot`.
 *
 * @param handle       Live `PgCoreHandle *`.
 * @param targets_json Optional UTF-8 JSON array of `MappingRuleInput` / probe targets.
 *                     When `NULL` or empty, probes currently loaded snapshot/draft mappings.
 * @return             Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_probe_targets(
    PgCoreHandle *handle,
    const char *targets_json
);

/**
 * Asynchronously sends `GracefulCloseReq`, closes the active tunnel session,
 * and stops automatic reconnection.
 *
 * @param handle Live `PgCoreHandle *`.
 * @return       Heap-allocated `FfiResponse` JSON string (free via `pg_string_free`).
 */
char *pg_core_disconnect(PgCoreHandle *handle);

/**
 * Synchronously pulls the latest authoritative `ClientStateSnapshot` JSON.
 *
 * @param handle Live `PgCoreHandle *`.
 * @return       Heap-allocated `FfiResponse<ClientStateSnapshot>` JSON string
 *               (free via `pg_string_free`).
 */
char *pg_core_get_snapshot(PgCoreHandle *handle);

/**
 * Synchronously exports the sanitized ring log buffer and redacted diagnostic
 * summary as a ZIP archive at `output_zip_path`.
 *
 * @param handle          Live `PgCoreHandle *`.
 * @param output_zip_path Required UTF-8 destination path for the ZIP archive.
 * @return                Heap-allocated `FfiResponse<IpcExportLogsData>` JSON string
 *                        (free via `pg_string_free`).
 */
char *pg_core_export_logs(
    PgCoreHandle *handle,
    const char *output_zip_path
);

/**
 * Releases a UTF-8 C string returned by any `pg_core_*` function.
 * Passing `NULL` is a safe no-op.
 *
 * @param ptr Pointer previously returned by `pg_core_*`, or `NULL`.
 */
void pg_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* PORTGATE_CLIENT_FFI_H */
