/**
 * @file abanto_sdk.h
 * @brief ABANTO-KERNEL v8.0 / v8.1 Universal Freestanding C ABI Header
 *
 * Allows C, C++, Rust, and embedded runtimes (Wasm / Python) to build
 * 100% zero-heap, freestanding `.aep` (`AEP8` v2) user applications running
 * inside isolated Ring-3 CR3 sandboxes (no MMIO/DMA/IRQ access).
 *
 * Compile example (x86_64 freestanding):
 *   clang --target=x86_64-unknown-none-elf -ffreestanding -fno-stack-protector \
 *         -mno-red-zone -O2 -Icrates/abanto-sdk/include -c app.c -o app.o
 *   ld.lld -T crates/app-setup/app-aep.ld app.o libabanto_sdk.a -o app.elf
 *   cargo xtask pack-aep-pqc app.elf app.aep 0 1
 */

#ifndef ABANTO_SDK_H
#define ABANTO_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * ABI Constants & Binary Format Flags
 * ========================================================================= */

/** Little-endian "ABNT80\0\0" ABI magic identifier. */
#define ABANTO_ABI_MAGIC            UINT64_C(0x00003038544E4241)

/** Sentinel ID requesting dynamic Auto-ID assignment (`>= 1000`) from abanto-os.aos. */
#define ABANTO_AUTO_ID              ((uint16_t)0)

/** `AEP8` header `window_flags` bit indicating PQC-encrypted & SLH-DSA-sealed payload. */
#define AEP8_FLAG_PQC_ENCRYPTED     ((uint16_t)0x0100)

/** `AEP8` PQC envelope version (`b"PQC8"`, version 2). */
#define AEP_PQC_VERSION             ((uint16_t)2)

/** Maximum ASCII length of a service name passed to `abanto_service_resolve`. */
#define ABANTO_SERVICE_NAME_MAX     ((size_t)32)

/** Open flags for `abanto_fs_open`. */
#define VAULT_ACCESS_READ            ((uint32_t)(1u << 0))
#define VAULT_ACCESS_WRITE           ((uint32_t)(1u << 1))
#define VAULT_ACCESS_FORGE          ((uint32_t)(1u << 2))
#define VAULT_ACCESS_TRUNC           ((uint32_t)(1u << 3))

/** Standard SDK return codes. */
#define ABANTO_SDK_OK               (0)
#define ABANTO_ERR_INVALID_NAME     (-1)
#define ABANTO_ERR_REGISTRY_FULL    (-2)
#define ABANTO_ERR_NOT_FOUND        (-3)
#define ABANTO_ERR_INVALID_HEADER   (-4)
#define ABANTO_ERR_BUFFER_TOO_SMALL (-5)
#define ABANTO_ERR_MISSING_CAP      (-6)
#define ABANTO_ERR_IO               (-7)

/* =========================================================================
 * Sandboxed App Entry Structures (Exact ABI match with `abanto-abi`)
 * ========================================================================= */

typedef struct AbantoCapabilityToken {
    uint64_t handle;
    uint32_t kind;
    uint32_t _pad;
    uint64_t rights;
    uint64_t base_vaddr;
    uint64_t byte_len;
    uint64_t kernel_seal;
} AbantoCapabilityToken;

typedef struct AbantoAppContext {
    uint64_t              abi_magic;
    uint16_t              app_id;
    uint16_t              app_rev;
    uint16_t              window_flags;
    uint16_t              _pad;
    int32_t               window_x;
    int32_t               window_y;
    uint32_t              window_w;
    uint32_t              window_h;
    uint32_t              status_flags;
    uint32_t              frame_counter;
    uint64_t              user_heap_vaddr;
    uint64_t              user_heap_bytes;
    AbantoCapabilityToken gpu_ring_cap;
    AbantoCapabilityToken afs_file_cap;
    AbantoCapabilityToken console_cap;
    uint8_t               app_name[32];
    uint8_t               window_title[48];
} AbantoAppContext;

/* =========================================================================
 * Capability Binding Helpers (Optional — call once in `app_main`)
 * ========================================================================= */

/**
 * @brief Binds raw GDI, VFS, and console capability handles for C ABI calls.
 * @return 0 on success.
 */
int32_t abanto_sdk_bind_caps(uint64_t gdi_cap, uint64_t fs_cap, uint64_t console_cap);

/**
 * @brief Binds capabilities directly from the `AbantoAppContext` passed to `app_main`.
 * @return 0 on success, or negative `ABANTO_ERR_*` if `ctx` is NULL or ABI magic mismatches.
 */
int32_t abanto_sdk_bind_app_context(const AbantoAppContext *ctx);

/* =========================================================================
 * Dynamic Name-Based Service Discovery
 * ========================================================================= */

/**
 * @brief Resolves a registered ABANTO-OS service by fixed ASCII name (no NUL required).
 * @param name_ptr Pointer to ASCII service name (e.g. "gfx.gdi.v1", "fs.abantofs").
 * @param name_len Length of the service name in bytes (1..=32).
 * @return Non-zero dynamic/static runtime service ID on success, or 0 if not found.
 */
uint32_t abanto_service_resolve(const uint8_t *name_ptr, size_t name_len);

/* =========================================================================
 * GDI v1.0 Window & Drawing API (Zero-Heap)
 * ========================================================================= */

/**
 * @brief Creates a GDI v1.0 ARGB8888 window backing buffer.
 * @param title_ptr Optional UTF-8/ASCII window title bytes (may be NULL if title_len == 0).
 * @param title_len Length of title bytes (clamped to 48 bytes).
 * @param w         Window width in pixels (1..=8192).
 * @param h         Window height in pixels (1..=4320).
 * @return Positive window ID (`>= 1`) on success, or negative error code.
 */
int32_t abanto_gui_create_window(
    const uint8_t *title_ptr,
    size_t title_len,
    uint32_t w,
    uint32_t h
);

/**
 * @brief Fills a solid ARGB8888 rectangle inside `win_id`.
 * @return 0 on success, or negative error code.
 */
int32_t abanto_gui_draw_rect(
    int32_t win_id,
    int32_t x,
    int32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t argb
);

/**
 * @brief Draws ASCII text into `win_id` using zero-heap batched 5x7 glyph rectangles.
 * @param text_ptr Pointer to ASCII text bytes (max 256 bytes per call).
 * @param text_len Length of text in bytes.
 * @param argb     ARGB8888 foreground color.
 * @return Number of characters drawn on success, or negative error code.
 */
int32_t abanto_gui_draw_text(
    int32_t win_id,
    int32_t x,
    int32_t y,
    const uint8_t *text_ptr,
    size_t text_len,
    uint32_t argb
);

/**
 * @brief Presents accumulated dirty regions of `win_id` to the compositor (vsync).
 * @return 0 on success, or negative error code.
 */
int32_t abanto_gui_present(int32_t win_id);

/* =========================================================================
 * Official AbantoFS VFS API (`abanto://` & `usb0://` only, Zero-Heap)
 * ========================================================================= */

/**
 * @brief Opens a VFS URI (`abanto://...` or `usb0://...`).
 * @param path_ptr Pointer to URI bytes (1..=96).
 * @param path_len Length of URI in bytes.
 * @param flags    Bitmask of `ABANTO_FS_O_*` flags (0 defaults to `VAULT_ACCESS_READ`).
 * @return File descriptor (`>= 3`) on success, or negative error code.
 */
int32_t abanto_fs_open(const uint8_t *path_ptr, size_t path_len, uint32_t flags);

/**
 * @brief Reads up to `len` bytes from descriptor `fd` into `buf`.
 * @note Uses `ptrdiff_t` (freestanding C equivalent of Rust `isize` on x86_64).
 * @return Number of bytes read (`>= 0`), or negative error code.
 */
ptrdiff_t abanto_fs_read(int32_t fd, uint8_t *buf, size_t len);

/**
 * @brief Writes up to `len` bytes from `buf` into descriptor `fd`.
 * @note Uses `ptrdiff_t` (freestanding C equivalent of Rust `isize` on x86_64).
 * @return Number of bytes written (`>= 0`), or negative error code.
 */
ptrdiff_t abanto_fs_write(int32_t fd, const uint8_t *buf, size_t len);

/**
 * @brief Closes descriptor `fd` and releases its static table slot.
 * @return 0 on success, or negative error code.
 */
int32_t abanto_fs_close(int32_t fd);

/* =========================================================================
 * Zero-Copy Capability Grant Table API (`.aep` <-> `.adm`, Zero-Heap)
 * ========================================================================= */

#define ABANTO_SYS_GRANT_CREATE     ((uint64_t)27)
#define ABANTO_SYS_GRANT_MAP        ((uint64_t)28)
#define ABANTO_SYS_GRANT_REVOKE     ((uint64_t)29)

#define ABANTO_GRANT_PERM_READ      ((uint32_t)(1u << 0))
#define ABANTO_GRANT_PERM_WRITE     ((uint32_t)(1u << 1))
#define ABANTO_GRANT_PERM_RW        (ABANTO_GRANT_PERM_READ | ABANTO_GRANT_PERM_WRITE)

#define ABANTO_GRANT_FLAG_NO_CACHE  ((uint32_t)(1u << 0))
#define ABANTO_GRANT_FLAG_2M_HUGE   ((uint32_t)(1u << 1))
#define ABANTO_GRANT_PEER_ANY_ADM   UINT64_C(0)

int32_t abanto_grant_create(
    uint64_t owner_va,
    uint64_t byte_len,
    uint64_t peer_domain,
    uint32_t perms,
    uint32_t flags,
    uint64_t *out_grant_id
);

ptrdiff_t abanto_grant_map(uint64_t grant_id, uint64_t peer_va, uint32_t req_perms);

int32_t abanto_grant_revoke(uint64_t grant_id);

/* =========================================================================
 * Lock-Free Async Doorbell Ring IPC API (`.aep` <-> `.adm`, Zero-Heap)
 * ========================================================================= */

#define ABANTO_SYS_DOORBELL_REGISTER UINT64_C(30)
#define ABANTO_SYS_DOORBELL_RING     UINT64_C(31)
#define ABANTO_DOORBELL_MAGIC        ((uint32_t)0x44425238u)
#define ABANTO_DOORBELL_CAP          ((size_t)64)

#define ABANTO_DB_OP_NOP             ((uint32_t)0)
#define ABANTO_DB_OP_NET_TX          ((uint32_t)1)
#define ABANTO_DB_OP_NET_RX          ((uint32_t)2)
#define ABANTO_DB_OP_NET_POLL        ((uint32_t)3)
#define ABANTO_DB_OP_NET_BATCH       ((uint32_t)4)

#define ABANTO_DB_FLAG_WAIT_COMPLETION ((uint32_t)(1u << 0))
#define ABANTO_DB_FLAG_ZERO_COPY_GRANT ((uint32_t)(1u << 1))
#define ABANTO_DB_FLAG_BATCH_TAIL      ((uint32_t)(1u << 2))
#define ABANTO_DB_FLAG_IRQ_WAKE        ((uint32_t)(1u << 3))

typedef struct __attribute__((aligned(64))) AbantoDoorbellDesc {
    uint32_t op;
    uint32_t flags;
    int32_t  conduit_slot;
    int32_t  status;
    uint64_t data_grant_id;
    uint32_t offset;
    uint32_t len;
    uint32_t bytes_done;
    uint32_t aux32;
    uint64_t tag;
    uint64_t aux0;
    uint64_t aux1;
} AbantoDoorbellDesc;

typedef struct __attribute__((aligned(64))) AbantoDoorbellRingHeader {
    uint32_t          magic;
    uint32_t          capacity;
    uint64_t          doorbell_id;
    uint32_t          owner_domain;
    uint32_t          peer_domain;
    uint32_t          head;
    uint32_t          tail;
    uint32_t          notify_armed;
    uint32_t          irq_seq;
    uint64_t          submitted_batches;
    uint64_t          completed_batches;
    uint64_t          dropped;
    AbantoDoorbellDesc slots[ABANTO_DOORBELL_CAP];
} AbantoDoorbellRingHeader;

int32_t abanto_doorbell_init(
    AbantoDoorbellRingHeader *ring_ptr,
    uint64_t doorbell_id,
    uint32_t owner_domain,
    uint32_t peer_domain
);

int32_t abanto_doorbell_register(
    uint64_t grant_id,
    uint64_t peer_domain,
    uint32_t flags,
    uint64_t *out_doorbell_id
);

int32_t abanto_doorbell_push(
    const AbantoDoorbellRingHeader *ring_ptr,
    const AbantoDoorbellDesc *desc
);

int32_t abanto_doorbell_pop(
    const AbantoDoorbellRingHeader *ring_ptr,
    AbantoDoorbellDesc *out_desc
);

ptrdiff_t abanto_doorbell_ring(uint64_t doorbell_id, uint64_t batch_count);
int32_t abanto_doorbell_push_fastpath(const AbantoDoorbellRingHeader *ring_ptr, const AbantoDoorbellDesc *desc);
ptrdiff_t abanto_domain_pin_core(uint64_t core_id);


#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* ABANTO_SDK_H */
