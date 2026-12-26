/**
 * @file hello_c_drv.c
 * @brief Minimal Freestanding C External Driver for ABANTO-KERNEL v8.0 / v8.1 (`.adm` / `ADM8` v2)
 *
 * Demonstrates compiling a pure zero-heap, zero-libc C hardware driver against
 * `abanto_drv.h`, stripping ELF symbols, and signing (plus optionally sealing) it
 * with an `Adm8SecureHeader` (`b"ADMS"`, v2) post-quantum envelope.
 *
 * Build, Sign & Load Instructions:
 *   1. Compile freestanding object file (no libc, no red zone, no stack protector):
 *        clang --target=x86_64-unknown-none-elf -ffreestanding \
 *              -fno-stack-protector -mno-red-zone -O2 \
 *              -Icrates/abanto-sdk/include \
 *              -c crates/abanto-sdk/examples/hello_c_drv.c -o build/hello_c_drv.o
 *
 *   2. Link against `abanto-sdk` staticlib at canonical ADM base VA (0x0200_0000):
 *        ld.lld -T crates/abantofs-v24/driver-adm.ld \
 *               build/hello_c_drv.o target/x86_64-unknown-none/release/libabanto_sdk.a \
 *               -o build/hello_c_drv.elf
 *
 *   3. Strip symbols and sign (signed-only OR optionally sealed with `--seal`):
 *        cargo xtask pack-adm build/hello_c_drv.elf build/hello_c_drv.adm 0 0x8086 0x100E
 *        cargo xtask pack-adm build/hello_c_drv.elf build/hello_c_drv.adm 0 0x8086 0x100E --seal
 *
 *   4. Verify & load inside ABANTO-OS (unsigned or tampered `.adm` files are rejected):
 *        abanto-os> amk driver verify abanto://samples/hello_c_drv.adm
 *        abanto-os> amk driver install abanto://samples/hello_c_drv.adm
 *        abanto-os> amk driver load abanto://samples/hello_c_drv.adm
 */

#include "abanto_drv.h"

static const uint8_t DRV_SVC_NAME[] = "demo.hello_c_drv";
static const uint8_t MSG_INIT[]     = "hello_c_drv initialized (ADM8 v2 PQC)";
static const uint8_t MSG_MMIO_OK[]  = "BAR0 MMIO window mapped";
static const uint8_t MSG_DMA_OK[]   = "Static 4KiB zero-heap DMA ring allocated";
static const uint8_t MSG_UNLOAD[]   = "hello_c_drv unloaded cleanly";

static uint64_t g_mmio_va = 0;
static uint64_t g_dma_va  = 0;
static uint64_t g_dma_pa  = 0;
static int32_t  g_drv_id  = 0;

int64_t module_init(AbantoDriverContext *ctx) {
    if (ctx == NULL || ctx->abi_magic != ABANTO_DRV_ABI_MAGIC) {
        return ABANTO_DRV_ERR_INVALID_HDR;
    }

    int32_t rc = abanto_drv_bind_context(ctx);
    if (rc < 0) {
        return rc;
    }

    /* Register with Auto-ID (0 -> assigned runtime ID >= 1000). */
    g_drv_id = abanto_drv_register(
        DRV_SVC_NAME,
        sizeof(DRV_SVC_NAME) - 1,
        ABANTO_DRV_AUTO_ID,
        ctx->driver_rev,
        0
    );
    if (g_drv_id < 0) {
        return g_drv_id;
    }

    abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_INIT, sizeof(MSG_INIT) - 1);

    /* Map BAR0 MMIO window if capability was granted by the microkernel. */
    if (abanto_drv_map_mmio(0, 4096, &g_mmio_va) == ABANTO_DRV_OK) {
        abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_MMIO_OK, sizeof(MSG_MMIO_OK) - 1);
    }

    /* Carve a 4 KiB page-aligned descriptor ring from the static zero-heap DMA pool. */
    if (abanto_drv_alloc_static_dma(4096, 4096, &g_dma_va, &g_dma_pa) == ABANTO_DRV_OK) {
        abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_DMA_OK, sizeof(MSG_DMA_OK) - 1);
    }

    /* Acknowledge IRQ only if a valid line is bound. */
    if (ctx->irq_line != 0xFF) {
        (void)abanto_drv_ack_irq(ctx->irq_line);
    }

    return ABANTO_DRV_OK;
}

int64_t module_unload(AbantoDriverContext *ctx) {
    (void)ctx;
    abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD, sizeof(MSG_UNLOAD) - 1);
    g_mmio_va = 0;
    g_dma_va  = 0;
    g_dma_pa  = 0;
    return ABANTO_DRV_OK;
}
