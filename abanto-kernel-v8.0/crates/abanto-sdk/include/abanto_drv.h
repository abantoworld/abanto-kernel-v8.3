/**
 * @file abanto_drv.h
 * @brief ABANTO-KERNEL v8.0 / v8.1 External Driver SDK C ABI Header (`.adm` / `ADM8` v2)
 *
 * Allows C, C++, and Rust hardware drivers to compile directly into standalone
 * hot-swappable `.adm` (`ADM8` v2) binaries with:
 *   - 100% `#![no_std]` / freestanding zero-libc, zero-heap static `.bss` DMA pools
 *   - Dynamic Auto-ID (`module_id = 0` -> runtime ID `>= 1000`) & name-based service registry
 *   - Post-quantum `Adm8SecureHeader` (`b"ADMS"`, v2) signing & optional sealing
 *     (`ML-KEM-512` + `SHAKE-256` + `ChaCha20-Poly1305` + `SLH-DSA/SHA3-256`)
 *
 * Compile & Sign example (x86_64 freestanding):
 *   clang --target=x86_64-unknown-none-elf -ffreestanding -fno-stack-protector \
 *         -mno-red-zone -O2 -Icrates/abanto-sdk/include \
 *         -c crates/abanto-sdk/examples/hello_c_drv.c -o build/hello_c_drv.o
 *   ld.lld -T crates/abantofs-v24/driver-adm.ld \
 *          build/hello_c_drv.o target/x86_64-unknown-none/release/libabanto_sdk.a \
 *          -o build/hello_c_drv.elf
 *   cargo xtask pack-adm build/hello_c_drv.elf build/hello_c_drv.adm 0 0x8086 0x100E
 *   cargo xtask pack-adm build/hello_c_drv.elf build/hello_c_drv.adm 0 0x8086 0x100E --seal
 */

#ifndef ABANTO_DRV_H
#define ABANTO_DRV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * ABI Constants, ADM8 v2 Security Flags & Log Levels
 * ========================================================================= */

/** Little-endian "ABNT80\0\0" ABI magic identifier. */
#define ABANTO_DRV_ABI_MAGIC        UINT64_C(0x00003038544E4241)

/** Sentinel ID requesting dynamic Auto-ID assignment (`>= 1000`) from abanto-os.aos. */
#define ABANTO_DRV_AUTO_ID          ((uint16_t)0)

/** Canonical Ring-3 driver virtual address windows inside isolated `.adm` CR3. */
#define ABANTO_ADM_MODULE_BASE_VA   UINT64_C(0x0000000002000000)
#define ABANTO_ADM_MMIO_VA          UINT64_C(0x0000005000000000)
#define ABANTO_ADM_DMA_VA           UINT64_C(0x0000006000000000)

/** `Adm8SecureHeader` (`b"ADMS"`, version 2) size and flags. */
#define ADM8_SEC_ENVELOPE_SIZE      ((size_t)864)
#define ADM8_SEC_VERSION            ((uint16_t)2)
#define ADM8_SEC_FLAG_SIGNED        ((uint16_t)(1u << 0))
#define ADM8_SEC_FLAG_SEALED        ((uint16_t)(1u << 1))
#define ADM8_SEC_FLAG_STRIPPED      ((uint16_t)(1u << 2))
#define ADM8_SEC_FLAG_NO_ARCHIVE    ((uint16_t)(1u << 3))

/** Maximum ASCII length of a driver service name. */
#define ABANTO_DRV_NAME_MAX         ((size_t)32)

/** Static zero-heap DMA pool capacity (64 KiB, page-aligned). */
#define ABANTO_DRV_STATIC_DMA_BYTES ((size_t)65536)

/** Maximum bytes per `abanto_drv_log` or `abanto_drv_ipc_reply` call. */
#define ABANTO_DRV_MAX_LOG_BYTES    ((size_t)256)
#define ABANTO_DRV_MAX_IPC_BYTES    ((size_t)1024)

/** Log severity levels passed to `abanto_drv_log`. */
#define ABANTO_DRV_LOG_INFO         ((uint32_t)0)
#define ABANTO_DRV_LOG_WARN         ((uint32_t)1)
#define ABANTO_DRV_LOG_ERROR        ((uint32_t)2)
#define ABANTO_DRV_LOG_DEBUG        ((uint32_t)3)

/** Return & error codes matching `abanto_sdk::SdkError` and `SyscallError`. */
#define ABANTO_DRV_OK               (0)
#define ABANTO_DRV_ERR_INVALID_NAME (-1)
#define ABANTO_DRV_ERR_FULL         (-2)
#define ABANTO_DRV_ERR_NOT_FOUND    (-3)
#define ABANTO_DRV_ERR_INVALID_HDR  (-4)
#define ABANTO_DRV_ERR_TOO_SMALL    (-5)
#define ABANTO_DRV_ERR_MISSING_CAP  (-6)
#define ABANTO_DRV_ERR_IO           (-7)
#define ABANTO_DRV_ERR_PERM_DENIED  (-3)
#define ABANTO_DRV_ERR_INVALID_PTR  (-4)

/* =========================================================================
 * Exact ABI Structures (Match `abanto-abi::module_lifecycle::DriverContext`)
 * ========================================================================= */

typedef struct AbantoDrvCapabilityToken {
    uint64_t handle;
    uint32_t kind;
    uint32_t _pad;
    uint64_t rights;
    uint64_t base_vaddr;
    uint64_t byte_len;
    uint64_t kernel_seal;
} AbantoDrvCapabilityToken;

typedef int32_t (*AbantoDrvReadSectorFn)(uint8_t *ctx_ptr, uint64_t lba, uint8_t *out_buf);
typedef int32_t (*AbantoDrvWriteSectorFn)(uint8_t *ctx_ptr, uint64_t lba, const uint8_t *in_buf);
typedef int32_t (*AbantoDrvFlushEpochFn)(uint8_t *ctx_ptr);

typedef struct AbantoBlockIoOps {
    AbantoDrvReadSectorFn  read_sector;
    AbantoDrvWriteSectorFn write_sector;
    AbantoDrvFlushEpochFn  flush_epoch;
    uint64_t               total_sectors;
    uint64_t               part_base_lba;
    uint8_t               *ctx_ptr;
} AbantoBlockIoOps;

typedef struct AbantoDriverContext {
    uint64_t                  abi_magic;
    uint16_t                  module_id;
    uint16_t                  driver_rev;
    uint16_t                  pci_vendor_id;
    uint16_t                  pci_device_id;
    uint8_t                   pci_bus;
    uint8_t                   pci_device;
    uint8_t                   pci_function;
    uint8_t                   irq_line;
    uint32_t                  status_flags;
    uint64_t                  mmio_phys;
    uint64_t                  dma_phys;
    AbantoDrvCapabilityToken  mmio_cap;
    AbantoDrvCapabilityToken  dma_cap;
    AbantoDrvCapabilityToken  irq_cap;
    AbantoDrvCapabilityToken  console_cap;
    AbantoDrvCapabilityToken  nvme_cap;
    AbantoBlockIoOps          block_ops;
    void                     *vfs_dispatch;
    void                     *register_block_device;
    void                     *block_read_lba;
    void                     *block_write_lba;
    uint64_t                  fs_state_ptr;
    uint8_t                   driver_name[32];
    AbantoDrvCapabilityToken  pm_io_cap;
    uint16_t                  acpi_pm1a_cnt_blk;
    uint16_t                  acpi_pm1b_cnt_blk;
    uint8_t                   acpi_slp_typa_s3;
    uint8_t                   acpi_slp_typa_s5;
    uint16_t                  acpi_reset_port;
    void                     *register_power_driver;
    void                     *power_control_fn;
    AbantoDrvCapabilityToken  net_ring_cap;
    void                     *net_dispatch;
    void                     *register_net_driver;
    uint32_t                  screen_width;
    uint32_t                  screen_height;
    void                     *push_input_event;
    void                     *register_input_driver;
    void                     *input_poll_fn;
    uint64_t                  pci_bar4;
    uint8_t                   pci_revision;
    uint8_t                   gop_bpp;
    uint16_t                  _gpu_pad;
    uint32_t                  gop_fb_pitch;
    uint64_t                  gop_fb_phys;
    uint64_t                  dma_bytes;
    void                     *gdi_dispatch;
    void                     *register_gdi_driver;
} AbantoDriverContext;

/** Exact 864-byte `ADM8` v2 Post-Quantum signature & optional seal envelope. */
typedef struct Adm8SecureHeader {
    uint8_t  sec_magic[4];      /* "ADMS" */
    uint16_t sec_version;       /* 2 */
    uint16_t sec_flags;         /* ADM8_SEC_FLAG_* */
    uint16_t cipher_id;         /* 1 = ML-KEM-512 + SHAKE-256 + ChaCha20-Poly1305 + SLH-DSA */
    uint16_t reserved0;
    uint32_t payload_len;
    uint32_t entry_offset;
    uint32_t unload_offset;
    uint16_t pci_vendor_id;
    uint16_t pci_device_id;
    uint16_t module_id;
    uint16_t reserved1;
    uint8_t  kem_ct[768];
    uint8_t  nonce[12];
    uint8_t  poly1305_tag[16];
    uint32_t reserved2;
    uint8_t  auth_tag[32];
} Adm8SecureHeader;

/* =========================================================================
 * Context Binding Helper (call once inside `module_init(ctx)`)
 * ========================================================================= */

/**
 * @brief Binds capability tokens and PCI/MMIO/DMA/IRQ metadata from `DriverContext`.
 * @return 0 on success, or negative `ABANTO_DRV_ERR_*` if `ctx` is NULL or magic mismatches.
 */
int32_t abanto_drv_bind_context(const AbantoDriverContext *ctx);

/* =========================================================================
 * Required External Driver Host Services (`extern "C"`, Zero-Heap)
 * ========================================================================= */

/**
 * @brief Registers a driver service by fixed ASCII name into the zero-heap Service Registry.
 * @param name_ptr     Pointer to ASCII service name (e.g. "demo.hello_c_drv").
 * @param name_len     Byte length of the service name (1..=32).
 * @param requested_id Static module ID, or `ABANTO_DRV_AUTO_ID` (0) for dynamic ID `>= 1000`.
 * @param version      Driver ABI/revision version word.
 * @param dispatch_fn  Optional `extern "C"` dispatch callback address (may be 0).
 * @return Assigned positive runtime ID on success, or negative error code.
 */
int32_t abanto_drv_register(
    const uint8_t *name_ptr,
    size_t name_len,
    uint16_t requested_id,
    uint16_t version,
    uint64_t dispatch_fn
);

/**
 * @brief Maps a capability-authorized PCI BAR MMIO window into the driver's Ring-3 space.
 * @param bar_index  PCI BAR index (0..=5; BAR0 uses bound `mmio_cap`, BAR4 uses `pci_bar4`).
 * @param size_bytes Required MMIO byte span (must fit inside `mmio_cap.byte_len`).
 * @param out_vaddr  Output pointer receiving the validated Ring-3 virtual address.
 * @return 0 on success, or negative error code if missing/out-of-bounds capability.
 */
int32_t abanto_drv_map_mmio(
    uint32_t bar_index,
    size_t size_bytes,
    uint64_t *out_vaddr
);

/**
 * @brief Allocates a zero-initialized DMA buffer from the fixed static `.bss` DMA pool.
 * @note Strictly zero-heap: never invokes `alloc`. Carves aligned slices from the 64 KiB pool.
 * @param byte_len  Number of bytes to allocate (must be > 0).
 * @param align     Power-of-two byte alignment (1..=4096; 0 defaults to 64).
 * @param out_vaddr Output pointer receiving the driver virtual address.
 * @param out_phys  Output pointer receiving the physical DMA address.
 * @return 0 on success, or negative error code if pool exhausted or bad alignment.
 */
int32_t abanto_drv_alloc_static_dma(
    size_t byte_len,
    size_t align,
    uint64_t *out_vaddr,
    uint64_t *out_phys
);

/**
 * @brief Acknowledges an interrupt on the driver's capability-bound IRQ line.
 * @param irq_line Hardware IRQ line matching the bound `DriverContext.irq_line`.
 * @return 0 on success, or negative error code if IRQ capability is missing or mismatched.
 */
int32_t abanto_drv_ack_irq(uint8_t irq_line);

/**
 * @brief Sends a zero-heap IPC reply buffer to `endpoint_cap` via `sys_ipc_send`.
 * @note Uses `ptrdiff_t` (freestanding C equivalent of Rust `isize` on x86_64).
 * @return Number of bytes transmitted (`>= 0`), or negative error code.
 */
ptrdiff_t abanto_drv_ipc_reply(
    uint64_t endpoint_cap,
    const uint8_t *msg_ptr,
    size_t msg_len
);

/**
 * @brief Emits a prefixed driver log line to the bound console port capability.
 * @param level   One of `ABANTO_DRV_LOG_{INFO,WARN,ERROR,DEBUG}`.
 * @param msg_ptr Pointer to ASCII log message (clamped to 256 bytes).
 * @param msg_len Byte length of log message.
 * @return Number of message bytes logged (`>= 0`), or negative error code.
 */
int32_t abanto_drv_log(
    uint32_t level,
    const uint8_t *msg_ptr,
    size_t msg_len
);

/* =========================================================================
 * Zero-Copy Capability Grant Table API (`.aep` <-> `.adm`, Zero-Heap)
 * ========================================================================= */

#define ABANTO_ADM_NET_GRANT_VA     UINT64_C(0x0000006A00000000)
#define ABANTO_GRANT_PERM_READ      ((uint32_t)(1u << 0))
#define ABANTO_GRANT_PERM_WRITE     ((uint32_t)(1u << 1))
#define ABANTO_GRANT_PERM_RW        (ABANTO_GRANT_PERM_READ | ABANTO_GRANT_PERM_WRITE)
#define ABANTO_GRANT_FLAG_NO_CACHE  ((uint32_t)(1u << 0))
#define ABANTO_GRANT_FLAG_2M_HUGE   ((uint32_t)(1u << 1))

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

#define ABANTO_SYS_DOORBELL_REGISTER   UINT64_C(30)
#define ABANTO_SYS_DOORBELL_RING       UINT64_C(31)
#define ABANTO_ADM_NET_DOORBELL_VA     UINT64_C(0x0000006C00000000)
#define ABANTO_DOORBELL_MAGIC          ((uint32_t)0x44425238u)
#define ABANTO_DOORBELL_CAP            ((size_t)64)

#define ABANTO_DB_OP_NOP               ((uint32_t)0)
#define ABANTO_DB_OP_NET_TX            ((uint32_t)1)
#define ABANTO_DB_OP_NET_RX            ((uint32_t)2)
#define ABANTO_DB_OP_NET_POLL          ((uint32_t)3)
#define ABANTO_DB_OP_NET_BATCH         ((uint32_t)4)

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
    uint32_t           magic;
    uint32_t           capacity;
    uint64_t           doorbell_id;
    uint32_t           owner_domain;
    uint32_t           peer_domain;
    uint32_t           head;
    uint32_t           tail;
    uint32_t           notify_armed;
    uint32_t           irq_seq;
    uint64_t           submitted_batches;
    uint64_t           completed_batches;
    uint64_t           dropped;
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

#endif /* ABANTO_DRV_H */
