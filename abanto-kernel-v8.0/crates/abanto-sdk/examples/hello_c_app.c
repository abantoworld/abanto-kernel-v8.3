/**
 * @file hello_c_app.c
 * @brief Minimal Freestanding C Sample Application for ABANTO-KERNEL v8.0 / v8.1
 *
 * Demonstrates compiling a pure zero-heap, zero-libc C program against
 * `abanto_sdk.h` and sealing it into a non-extractable, symbol-stripped,
 * post-quantum encrypted `.aep` (`AEP8` v2) package.
 *
 * Build & Pack Instructions:
 *   1. Compile freestanding object file (no libc, no red zone, no stack protector):
 *        clang --target=x86_64-unknown-none-elf -ffreestanding \
 *              -fno-stack-protector -mno-red-zone -O2 \
 *              -Icrates/abanto-sdk/include \
 *              -c crates/abanto-sdk/examples/hello_c_app.c -o build/hello_c_app.o
 *
 *   2. Link against `abanto-sdk` staticlib at canonical AEP base VA (0x0300_0000):
 *        ld.lld -T crates/sample-videoplayer-app/app-aep.ld \
 *               build/hello_c_app.o target/x86_64-unknown-none/release/libabanto_sdk.a \
 *               -o build/hello_c_app.elf
 *
 *   3. Strip all ELF symbols and seal into non-extractable PQC `AEP8` v2 package:
 *        cargo xtask pack-aep-pqc build/hello_c_app.elf build/hello_c_app.aep 0 1
 *
 *   4. Install & run inside ABANTO-OS:
 *        abanto-os> apm install abanto://samples/hello_c_app.aep
 *        abanto-os> apm run abanto://apps/hello_c_app.aep
 */

#include "abanto_sdk.h"

static const uint8_t SVC_GFX[]   = "gfx.gdi.v1";
static const uint8_t SVC_FS[]    = "fs.abantofs";
static const uint8_t WIN_TITLE[] = "Hello C AEP8";
static const uint8_t HELLO_TXT[] = "ABANTO C ABI OK";
static const uint8_t STATE_URI[] = "abanto://users/appdata/hello_c/state.txt";
static const uint8_t STATE_VAL[] = "hello_c=ok\n";

int64_t app_main(AbantoAppContext *ctx) {
    if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {
        return ABANTO_ERR_INVALID_HEADER;
    }

    int32_t rc = abanto_sdk_bind_app_context(ctx);
    if (rc < 0) {
        return rc;
    }

    /* Resolve core services dynamically by name (no hardcoded module IDs). */
    uint32_t gfx_id = abanto_service_resolve(SVC_GFX, sizeof(SVC_GFX) - 1);
    uint32_t fs_id  = abanto_service_resolve(SVC_FS, sizeof(SVC_FS) - 1);
    (void)gfx_id;

    /* Create a 360x180 ARGB8888 window and draw a sapphire card with text. */
    int32_t win = abanto_gui_create_window(WIN_TITLE, sizeof(WIN_TITLE) - 1, 360, 180);
    if (win > 0) {
        abanto_gui_draw_rect(win, 0, 0, 360, 180, 0xFF091D3Au);
        abanto_gui_draw_rect(win, 16, 16, 328, 36, 0xFF134E8Au);
        abanto_gui_draw_text(win, 28, 30, HELLO_TXT, sizeof(HELLO_TXT) - 1, 0xFFE0F2FEu);
        abanto_gui_present(win);
    }

    /* Persist a small state record inside our isolated appdata sandbox. */
    if (fs_id != 0) {
        int32_t fd = abanto_fs_open(
            STATE_URI,
            sizeof(STATE_URI) - 1,
            VAULT_ACCESS_READ | VAULT_ACCESS_WRITE | VAULT_ACCESS_FORGE
        );
        if (fd >= 3) {
            abanto_fs_write(fd, STATE_VAL, sizeof(STATE_VAL) - 1);
            abanto_fs_close(fd);
        }
    }

    return 0;
}

int64_t app_close(AbantoAppContext *ctx) {
    (void)ctx;
    return 0;
}
