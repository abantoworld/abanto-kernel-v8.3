//! ABANTO-KERNEL v8.0 Native UEFI Bootloader (`BOOTX64.EFI`)
//!
//! Zero-dependency `#![no_std]` UEFI PE32+ application targeting `x86_64-unknown-uefi`.
//! Reads `\boot\abanto-kernel.akb`, `\boot\abanto-os.aos`, and `\boot\asutra-gui.aui`
//! from the GPT FAT32 ESP, captures GOP framebuffer, ACPI RSDP, and UEFI Memory Map,
//! constructs HHDM + Higher-Half AKB8 page tables, populates `ABANTO-BOOT v1 handoff (RDI)`,
//! and hands off directly to `abanto-kernel.akb`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::boot_handoff::{
    AbantoBootHandoff, BootCapsule, BootCoreSlot, BootTopologyMode, CapsuleRole, PhysMemorySpan,
    ScanoutSurface, SpanKind, ABANTO_BOOT_MAGIC, ABANTO_BOOT_VERSION, CAPSULE_NAME_BYTES,
    MAX_BOOT_CAPSULES, MAX_BOOT_CORES, MAX_BOOT_MEMORY_SPANS,
};
use abanto_abi::module_format::{
    fnv1a_64, AbantoModuleHeader, ABANTO_KERNEL_BASE_VA, MODULE_TYPE_KERNEL,
};
use core::mem::size_of;
use core::panic::PanicInfo;

const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
const EFI_PAGE_SIZE: usize = 4096;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq)]
struct EfiGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const LOADED_IMAGE_GUID: EfiGuid = EfiGuid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const SIMPLE_FS_GUID: EfiGuid = EfiGuid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const GOP_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_A9DE,
    data2: 0x23DC,
    data3: 0x4A38,
    data4: [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
};

const ACPI_20_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_E871,
    data2: 0xE4F1,
    data3: 0x11D3,
    data4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
};

const ACPI_10_GUID: EfiGuid = EfiGuid {
    data1: 0xEB9D_2D30,
    data2: 0x2D88,
    data3: 0x11D3,
    data4: [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
};

#[repr(C)]
struct EfiTableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct EfiSimpleTextOutput {
    reset: extern "efiapi" fn(*mut EfiSimpleTextOutput, bool) -> usize,
    output_string: extern "efiapi" fn(*mut EfiSimpleTextOutput, *const u16) -> usize,
}

#[repr(C)]
struct EfiConfigTable {
    vendor_guid: EfiGuid,
    vendor_table: *const u8,
}

#[repr(C)]
struct EfiMemoryDescriptor {
    kind: u32,
    _pad: u32,
    physical_start: u64,
    virtual_start: u64,
    number_of_pages: u64,
    attribute: u64,
}

#[repr(C)]
struct EfiBootServices {
    hdr: EfiTableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize,
    free_pages: usize,
    get_memory_map: extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    allocate_pool: usize,
    free_pool: usize,
    create_event: usize,
    set_timer: usize,
    wait_for_event: usize,
    signal_event: usize,
    close_event: usize,
    check_event: usize,
    install_protocol: usize,
    reinstall_protocol: usize,
    uninstall_protocol: usize,
    handle_protocol: extern "efiapi" fn(usize, *const EfiGuid, *mut *mut u8) -> usize,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle: usize,
    locate_device_path: usize,
    install_config_table: usize,
    load_image: usize,
    start_image: usize,
    exit: usize,
    unload_image: usize,
    exit_boot_services: extern "efiapi" fn(usize, usize) -> usize,
    get_next_monotonic_count: usize,
    stall: usize,
    set_watchdog_timer: usize,
    connect_controller: usize,
    disconnect_controller: usize,
    open_protocol: usize,
    close_protocol: usize,
    open_protocol_info: usize,
    protocols_per_handle: usize,
    locate_handle_buffer: usize,
    locate_protocol: extern "efiapi" fn(*const EfiGuid, *const u8, *mut *mut u8) -> usize,
}

#[repr(C)]
struct EfiSystemTable {
    hdr: EfiTableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: usize,
    con_in: usize,
    console_out_handle: usize,
    con_out: *mut EfiSimpleTextOutput,
    std_err_handle: usize,
    std_err: usize,
    runtime_services: usize,
    boot_services: *mut EfiBootServices,
    number_of_table_entries: usize,
    configuration_table: *const EfiConfigTable,
}

#[repr(C)]
struct EfiLoadedImageProtocol {
    revision: u32,
    parent_handle: usize,
    system_table: *mut EfiSystemTable,
    device_handle: usize,
}

#[repr(C)]
struct EfiSimpleFileSystem {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut EfiSimpleFileSystem, *mut *mut EfiFileProtocol) -> usize,
}

#[repr(C)]
struct EfiFileProtocol {
    revision: u64,
    open: extern "efiapi" fn(*mut EfiFileProtocol, *mut *mut EfiFileProtocol, *const u16, u64, u64) -> usize,
    close: extern "efiapi" fn(*mut EfiFileProtocol) -> usize,
    delete: usize,
    read: extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> usize,
}

#[repr(C)]
struct EfiGopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
struct EfiGopMode {
    max_mode: u32,
    mode: u32,
    info: *const EfiGopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

#[repr(C)]
struct EfiGop {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *const EfiGopMode,
}

struct Pool {
    next: u64,
    end: u64,
}

impl Pool {
    fn alloc_pages(&mut self, pages: usize) -> u64 {
        let addr = (self.next + 4095) & !4095;
        let bytes = (pages * 4096) as u64;
        if addr + bytes > self.end {
            loop {
                unsafe { core::arch::asm!("cli; hlt") };
            }
        }
        self.next = addr + bytes;
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, bytes as usize) };
        addr
    }
}

fn push_capsule(handoff: &mut AbantoBootHandoff, mod_info: Option<(u64, u64)>, role: CapsuleRole, uri: &[u8]) {
    let Some((phys_addr, byte_len)) = mod_info else {
        return;
    };
    let idx = handoff.capsule_count as usize;
    if idx >= MAX_BOOT_CAPSULES || phys_addr == 0 || byte_len == 0 {
        return;
    }
    let payload = unsafe { core::slice::from_raw_parts(phys_addr as *const u8, byte_len as usize) };
    let mut name = [0u8; CAPSULE_NAME_BYTES];
    let nlen = uri.len().min(CAPSULE_NAME_BYTES);
    name[..nlen].copy_from_slice(&uri[..nlen]);
    handoff.capsules[idx] = BootCapsule {
        phys_addr,
        byte_len,
        fnv64_digest: fnv1a_64(payload),
        role,
        name_len: nlen as u8,
        flags: 0,
        reserved: 0,
        name,
    };
    handoff.capsule_count = (idx + 1) as u32;
}

fn discover_madt_lapics(rsdp_phys: u64, out_ids: &mut [u32; MAX_BOOT_CORES], out_uids: &mut [u32; MAX_BOOT_CORES]) -> (u32, usize) {
    let mut lapic_base = 0xFEE0_0000u32;
    let mut count = 0usize;

    let rev = unsafe { *((HHDM_BASE + rsdp_phys + 15) as *const u8) };
    let rsdt_phys = unsafe { core::ptr::read_unaligned((HHDM_BASE + rsdp_phys + 16) as *const u32) } as u64;
    let xsdt_phys = if rev >= 2 {
        unsafe { core::ptr::read_unaligned((HHDM_BASE + rsdp_phys + 24) as *const u64) }
    } else {
        0
    };

    let mut madt_phys = 0u64;
    if xsdt_phys != 0 && xsdt_phys < 0x4_0000_0000 {
        let len = unsafe { core::ptr::read_unaligned((HHDM_BASE + xsdt_phys + 4) as *const u32) } as usize;
        let entries = (len.saturating_sub(36)) / 8;
        for i in 0..entries {
            let tbl = unsafe { core::ptr::read_unaligned((HHDM_BASE + xsdt_phys + 36 + (i * 8) as u64) as *const u64) };
            if tbl != 0 && tbl < 0x4_0000_0000 {
                let sig = unsafe { core::ptr::read_unaligned((HHDM_BASE + tbl) as *const [u8; 4]) };
                if &sig == b"APIC" {
                    madt_phys = tbl;
                    break;
                }
            }
        }
    }
    if madt_phys == 0 && rsdt_phys != 0 && rsdt_phys < 0x4_0000_0000 {
        let len = unsafe { core::ptr::read_unaligned((HHDM_BASE + rsdt_phys + 4) as *const u32) } as usize;
        let entries = (len.saturating_sub(36)) / 4;
        for i in 0..entries {
            let tbl = unsafe { core::ptr::read_unaligned((HHDM_BASE + rsdt_phys + 36 + (i * 4) as u64) as *const u32) } as u64;
            if tbl != 0 && tbl < 0x4_0000_0000 {
                let sig = unsafe { core::ptr::read_unaligned((HHDM_BASE + tbl) as *const [u8; 4]) };
                if &sig == b"APIC" {
                    madt_phys = tbl;
                    break;
                }
            }
        }
    }

    if madt_phys != 0 {
        let total_len = unsafe { core::ptr::read_unaligned((HHDM_BASE + madt_phys + 4) as *const u32) } as usize;
        lapic_base = unsafe { core::ptr::read_unaligned((HHDM_BASE + madt_phys + 36) as *const u32) };
        let mut off = 44usize;
        while off + 2 <= total_len {
            let rec_type = unsafe { *((HHDM_BASE + madt_phys + off as u64) as *const u8) };
            let rec_len = unsafe { *((HHDM_BASE + madt_phys + off as u64 + 1) as *const u8) } as usize;
            if rec_len < 2 || off + rec_len > total_len {
                break;
            }
            if rec_type == 0 && rec_len >= 8 && count < MAX_BOOT_CORES {
                let acpi_uid = unsafe { *((HHDM_BASE + madt_phys + off as u64 + 2) as *const u8) } as u32;
                let apic_id = unsafe { *((HHDM_BASE + madt_phys + off as u64 + 3) as *const u8) } as u32;
                let flags = unsafe { core::ptr::read_unaligned((HHDM_BASE + madt_phys + off as u64 + 4) as *const u32) };
                if (flags & 1) != 0 || (flags & 2) != 0 {
                    out_ids[count] = apic_id;
                    out_uids[count] = acpi_uid;
                    count += 1;
                }
            }
            off += rec_len;
        }
    }

    if count == 0 {
        let bsp = unsafe { (core::ptr::read_volatile((HHDM_BASE + lapic_base as u64 + 0x20) as *const u32) >> 24) & 0xFF };
        out_ids[0] = bsp;
        out_uids[0] = 0;
        count = 1;
    }

    (lapic_base, count)
}

fn uefi_print(st: *mut EfiSystemTable, msg_ascii: &[u8]) {
    let mut buf = [0u16; 128];
    let mut n = 0usize;
    for &b in msg_ascii {
        if n + 2 >= buf.len() {
            break;
        }
        if b == b'\n' {
            buf[n] = b'\r' as u16;
            n += 1;
        }
        buf[n] = b as u16;
        n += 1;
    }
    buf[n] = 0;
    unsafe {
        let out = (*st).con_out;
        if !out.is_null() {
            ((*out).output_string)(out, buf.as_ptr());
        }
    }
}

fn read_esp_file(
    bs: *mut EfiBootServices,
    root: *mut EfiFileProtocol,
    path_u16: &[u16],
) -> Option<(u64, u64)> {
    let mut file: *mut EfiFileProtocol = core::ptr::null_mut();
    let status = unsafe { ((*root).open)(root, &mut file, path_u16.as_ptr(), 1, 0) };
    if status != 0 || file.is_null() {
        return None;
    }

    // Allocate up to 8 MiB per custom ABANTO module (.akb / .aos / .aui)
    const MAX_PAGES: usize = 2048;
    let mut buf_phys = 0u64;
    let alloc_st = unsafe { ((*bs).allocate_pages)(0, 2, MAX_PAGES, &mut buf_phys) };
    if alloc_st != 0 {
        unsafe { ((*file).close)(file) };
        return None;
    }

    let mut total = 0usize;
    loop {
        let rem = (MAX_PAGES * EFI_PAGE_SIZE).saturating_sub(total);
        if rem == 0 {
            break;
        }
        let mut chunk = rem.min(262_144);
        let rd_st = unsafe {
            ((*file).read)(file, &mut chunk, (buf_phys as *mut u8).add(total))
        };
        if rd_st != 0 || chunk == 0 {
            break;
        }
        total += chunk;
    }

    unsafe { ((*file).close)(file) };
    Some((buf_phys, total as u64))
}

fn map_4k(pool: &mut Pool, pml4: *mut u64, virt: u64, phys: u64, flags: u64) {
    let i4 = ((virt >> 39) & 0x1FF) as usize;
    let i3 = ((virt >> 30) & 0x1FF) as usize;
    let i2 = ((virt >> 21) & 0x1FF) as usize;
    let i1 = ((virt >> 12) & 0x1FF) as usize;
    unsafe {
        let pdpt = ensure_tbl(pool, pml4.add(i4));
        let pd = ensure_tbl(pool, pdpt.add(i3));
        let pt = ensure_tbl(pool, pd.add(i2));
        *pt.add(i1) = (phys & 0x000F_FFFF_FFFF_F000) | flags | 1;
    }
}

unsafe fn ensure_tbl(pool: &mut Pool, entry: *mut u64) -> *mut u64 {
    let val = unsafe { *entry };
    if (val & 1) != 0 {
        (val & 0x000F_FFFF_FFFF_F000) as *mut u64
    } else {
        let frame = pool.alloc_pages(1);
        unsafe { *entry = frame | 3 };
        frame as *mut u64
    }
}

fn utf16_lit<'a>(s: &[u8], out: &'a mut [u16; 64]) -> &'a [u16] {
    let mut i = 0;
    while i < s.len() && i + 1 < out.len() {
        out[i] = s[i] as u16;
        i += 1;
    }
    out[i] = 0;
    &out[..=i]
}

#[no_mangle]
pub extern "efiapi" fn efi_main(image_handle: usize, system_table: *mut EfiSystemTable) -> usize {
    uefi_print(system_table, b"[ABANTO-UEFI] BOOTX64.EFI online; loading Tier 0-6 modules...\n");

    let bs = unsafe { (*system_table).boot_services };

    // 1. Open ESP root filesystem
    let mut loaded_img_raw: *mut u8 = core::ptr::null_mut();
    let st1 = unsafe { ((*bs).handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut loaded_img_raw) };
    if st1 != 0 || loaded_img_raw.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] LoadedImageProtocol unavailable.\n");
        return 1;
    }
    let loaded_img = unsafe { &*(loaded_img_raw as *const EfiLoadedImageProtocol) };

    let mut sfs_raw: *mut u8 = core::ptr::null_mut();
    let st2 = unsafe { ((*bs).handle_protocol)(loaded_img.device_handle, &SIMPLE_FS_GUID, &mut sfs_raw) };
    if st2 != 0 || sfs_raw.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] SimpleFileSystemProtocol unavailable.\n");
        return 2;
    }
    let sfs = sfs_raw as *mut EfiSimpleFileSystem;
    let mut root: *mut EfiFileProtocol = core::ptr::null_mut();
    if unsafe { ((*sfs).open_volume)(sfs, &mut root) } != 0 || root.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] OpenVolume failed.\n");
        return 3;
    }

    let mut pbuf = [0u16; 64];
    let Some((k_phys, k_size)) = read_esp_file(bs, root, utf16_lit(b"\\boot\\abanto-kernel.akb", &mut pbuf)) else {
        uefi_print(system_table, b"[ABANTO-UEFI] Missing \\boot\\abanto-kernel.akb\n");
        return 4;
    };
    let raw_kernel = unsafe { core::slice::from_raw_parts(k_phys as *const u8, k_size as usize) };
    let Ok((khdr, kpayload)) = AbantoModuleHeader::parse(raw_kernel) else {
        uefi_print(system_table, b"[ABANTO-UEFI] Invalid AKB8 magic/checksum in abanto-kernel.akb\n");
        return 4;
    };
    if khdr.module_type != MODULE_TYPE_KERNEL {
        uefi_print(system_table, b"[ABANTO-UEFI] Kernel module_type mismatch\n");
        return 4;
    }
    let os_mod = read_esp_file(bs, root, utf16_lit(b"\\boot\\abanto-os.aos", &mut pbuf));
    let gui_mod = read_esp_file(bs, root, utf16_lit(b"\\boot\\asutra-gui.aui", &mut pbuf));
    let adm_v1_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\audio.adm", &mut pbuf));
    let adm_v2_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\audio_v2.adm", &mut pbuf));
    let aep_vid_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\videoplayer.aep", &mut pbuf));
    let aep_ff_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\firefox.aep", &mut pbuf));
    let adm_abantofs_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\abantofs.adm", &mut pbuf));
    let adm_abantofs_v25_mod = read_esp_file(bs, root, utf16_lit(b"\\updates\\abantofs_v25.adm", &mut pbuf));
    let adm_ata_ahci_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\ata_ahci.adm", &mut pbuf));
    let adm_netstack_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\netstack.adm", &mut pbuf));
    let adm_asutra_gpu_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\asutra_gpu.adm", &mut pbuf));
    let adm_acpi_power_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\acpi_power.adm", &mut pbuf));
    let adm_ps2_mouse_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\ps2_mouse.adm", &mut pbuf));
    let adm_usb_hid_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\usb_xhci_hid.adm", &mut pbuf));
    let adm_hybrid_input_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\hybrid_input.adm", &mut pbuf));
    let adm_nvme_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\nvme.adm", &mut pbuf));
    let adm_disk_setup_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\disk_setup.adm", &mut pbuf));
    let aep_chrome_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\chrome.aep", &mut pbuf));
    let aep_keyboard_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\keyboard.aep", &mut pbuf));

    // 2. Capture GOP framebuffer info
    let mut gop_raw: *mut u8 = core::ptr::null_mut();
    let _ = unsafe { ((*bs).locate_protocol)(&GOP_GUID, core::ptr::null(), &mut gop_raw) };
    let (fb_base, fb_w, fb_h, fb_pitch) = if !gop_raw.is_null() {
        let gop = unsafe { &*(gop_raw as *const EfiGop) };
        let mode = unsafe { &*gop.mode };
        let info = unsafe { &*mode.info };
        (
            mode.frame_buffer_base,
            info.horizontal_resolution,
            info.vertical_resolution,
            info.pixels_per_scan_line * 4,
        )
    } else {
        (0, 0, 0, 0)
    };

    // 3. Locate ACPI RSDP
    let mut rsdp_phys = 0u64;
    let tbl_count = unsafe { (*system_table).number_of_table_entries };
    let tbl_ptr = unsafe { (*system_table).configuration_table };
    for i in 0..tbl_count {
        let ent = unsafe { &*tbl_ptr.add(i) };
        if ent.vendor_guid == ACPI_20_GUID {
            rsdp_phys = ent.vendor_table as u64;
            break;
        }
        if ent.vendor_guid == ACPI_10_GUID && rsdp_phys == 0 {
            rsdp_phys = ent.vendor_table as u64;
        }
    }

    // 4. Pre-allocate 8 MiB scratch pool for page tables, kernel segments, and ABANTO-BOOT v1 handoff
    let mut pool_phys = 0u64;
    const POOL_PAGES: usize = 2048;
    if unsafe { ((*bs).allocate_pages)(0, 2, POOL_PAGES, &mut pool_phys) } != 0 {
        uefi_print(system_table, b"[ABANTO-UEFI] AllocatePages failed.\n");
        return 5;
    }

    let mut mmap_buf_phys = 0u64;
    if unsafe { ((*bs).allocate_pages)(0, 2, 16, &mut mmap_buf_phys) } != 0 {
        return 6;
    }

    // 5. GetMemoryMap & ExitBootServices
    let mut map_size = 16 * 4096usize;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;
    loop {
        map_size = 16 * 4096;
        let st = unsafe {
            ((*bs).get_memory_map)(
                &mut map_size,
                mmap_buf_phys as *mut u8,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            )
        };
        if st != 0 {
            return 7;
        }
        if unsafe { ((*bs).exit_boot_services)(image_handle, map_key) } == 0 {
            break;
        }
    }

    // Now own the hardware completely: build 4-level page tables & ABANTO-BOOT v1 handoff
    unsafe { core::arch::asm!("cli") };

    let mut pool = Pool {
        next: pool_phys,
        end: pool_phys + (POOL_PAGES * 4096) as u64,
    };

    let pml4 = pool.alloc_pages(1) as *mut u64;
    let pdpt_hhdm = pool.alloc_pages(1) as *mut u64;
    unsafe {
        *pml4.add(0) = (pdpt_hhdm as u64) | 3;
        *pml4.add(256) = (pdpt_hhdm as u64) | 3;
    }
    // Map 16 GiB HHDM + Identity using 2 MiB pages
    for g in 0..16u64 {
        let pd = pool.alloc_pages(1) as *mut u64;
        unsafe { *pdpt_hhdm.add(g as usize) = (pd as u64) | 3 };
        for i in 0..512u64 {
            let paddr = ((g * 512 + i) << 21) | 0x83;
            unsafe { *pd.add(i as usize) = paddr };
        }
    }

    // Ensure GOP FB is mapped in HHDM if above 16 GiB
    if fb_base >= 16 * 1024 * 1024 * 1024 {
        let fb_pages = ((fb_pitch as u64 * fb_h as u64) + 4095) / 4096;
        for p in 0..fb_pages {
            let pa = fb_base + p * 4096;
            map_4k(&mut pool, pml4, HHDM_BASE + pa, pa, 3);
        }
    }

    let virt_min = ABANTO_KERNEL_BASE_VA;
    let pages = (kpayload.len() + 4095) / 4096;
    let kernel_phys_base = pool.alloc_pages(pages);
    unsafe {
        core::ptr::copy_nonoverlapping(
            kpayload.as_ptr(),
            kernel_phys_base as *mut u8,
            kpayload.len(),
        );
    }
    for p in 0..pages {
        map_4k(
            &mut pool,
            pml4,
            virt_min + (p as u64) * 4096,
            kernel_phys_base + (p as u64) * 4096,
            3,
        );
    }
    let k_entry_off = khdr.entry_offset;
    let entry_rip = virt_min + k_entry_off;

    // Activate CR3 with HHDM + Higher-Half Kernel + Identity
    unsafe {
        let mut efer: u64;
        let low: u32;
        let high: u32;
        core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high);
        efer = ((high as u64) << 32) | (low as u64);
        efer |= 1 << 11; // NXE
        core::arch::asm!("wrmsr", in("ecx") 0xC000_0080u32, in("eax") efer as u32, in("edx") (efer >> 32) as u32);
        core::arch::asm!("mov cr3, {}", in(reg) pml4 as u64, options(nostack));
    }

    // Allocate zeroed, page-aligned ABANTO-BOOT v1 handoff in persistent EfiLoaderData pool.
    let handoff_pages = (size_of::<AbantoBootHandoff>() + 4095) / 4096;
    let handoff_phys = pool.alloc_pages(handoff_pages);
    let handoff_va = HHDM_BASE + handoff_phys;
    let handoff = unsafe { &mut *(handoff_phys as *mut AbantoBootHandoff) };

    handoff.magic = ABANTO_BOOT_MAGIC;
    handoff.version = ABANTO_BOOT_VERSION;
    handoff.topology = BootTopologyMode::PureHybridMultiDomain;
    handoff.hhdm_offset = HHDM_BASE;
    handoff.acpi_rsdp_phys = rsdp_phys;
    handoff.scanout = if fb_base != 0 && fb_w > 0 && fb_h > 0 {
        ScanoutSurface {
            phys_base: fb_base,
            virt_base: HHDM_BASE + fb_base,
            width: fb_w,
            height: fb_h,
            pitch_bytes: fb_pitch,
            bits_per_pixel: 32,
            format_tag: 1, // BGRX8888
        }
    } else {
        ScanoutSurface::EMPTY
    };

    // Populate staged boot capsules (bounded by MAX_BOOT_CAPSULES = 32, CAPSULE_NAME_BYTES = 64).
    push_capsule(handoff, os_mod, CapsuleRole::DomainSupervisor, b"abanto://boot/abanto-os.aos");
    push_capsule(handoff, gui_mod, CapsuleRole::SpatialCompositor, b"abanto://boot/asutra-gui.aui");
    push_capsule(handoff, adm_v1_mod, CapsuleRole::HardwareModule, b"abanto://samples/audio.adm");
    push_capsule(handoff, adm_v2_mod, CapsuleRole::HardwareModule, b"abanto://samples/audio_v2.adm");
    push_capsule(handoff, aep_vid_mod, CapsuleRole::UserSandboxApp, b"abanto://samples/videoplayer.aep");
    push_capsule(handoff, aep_ff_mod, CapsuleRole::UserSandboxApp, b"abanto://samples/firefox.aep");
    push_capsule(handoff, adm_abantofs_mod, CapsuleRole::HardwareModule, b"abanto://samples/abantofs.adm");
    push_capsule(handoff, adm_abantofs_v25_mod, CapsuleRole::HardwareModule, b"abanto://updates/afs_v25.adm");
    push_capsule(handoff, adm_ata_ahci_mod, CapsuleRole::HardwareModule, b"abanto://samples/ata_ahci.adm");
    push_capsule(handoff, adm_netstack_mod, CapsuleRole::HardwareModule, b"abanto://samples/netstack.adm");
    push_capsule(handoff, adm_asutra_gpu_mod, CapsuleRole::HardwareModule, b"abanto://samples/asutra_gpu.adm");
    push_capsule(handoff, adm_acpi_power_mod, CapsuleRole::HardwareModule, b"abanto://samples/acpi_power.adm");
    push_capsule(handoff, adm_ps2_mouse_mod, CapsuleRole::HardwareModule, b"abanto://samples/ps2_mouse.adm");
    push_capsule(handoff, adm_usb_hid_mod, CapsuleRole::HardwareModule, b"abanto://samples/usb_xhci_hid.adm");
    push_capsule(handoff, adm_hybrid_input_mod, CapsuleRole::HardwareModule, b"abanto://samples/hybrid_input.adm");
    push_capsule(handoff, adm_nvme_mod, CapsuleRole::HardwareModule, b"abanto://samples/nvme.adm");
    push_capsule(handoff, adm_disk_setup_mod, CapsuleRole::HardwareModule, b"abanto://samples/disk_setup.adm");
    push_capsule(handoff, aep_chrome_mod, CapsuleRole::UserSandboxApp, b"abanto://samples/chrome.aep");
    push_capsule(handoff, aep_keyboard_mod, CapsuleRole::UserSandboxApp, b"abanto://samples/keyboard.aep");

    // Populate physical memory spans from UEFI memory map (EfiLoaderData stays protected as NucleusImage).
    let mut span_cnt = 0usize;
    let mut off = 0usize;
    while off + desc_size <= map_size && span_cnt < MAX_BOOT_MEMORY_SPANS {
        let d = unsafe { &*((mmap_buf_phys as usize + off) as *const EfiMemoryDescriptor) };
        let byte_len = d.number_of_pages.saturating_mul(4096);
        if byte_len > 0 {
            let kind = match d.kind {
                7 => SpanKind::UsableDram,      // EfiConventionalMemory
                1 | 2 => SpanKind::NucleusImage, // EfiLoaderCode / EfiLoaderData
                3 | 4 => SpanKind::ReclaimableBoot, // EfiBootServicesCode / Data
                9 => SpanKind::FirmwareTables,   // EfiACPIReclaimMemory
                _ => SpanKind::Reserved,
            };
            handoff.spans[span_cnt] = PhysMemorySpan {
                base_phys: d.physical_start,
                byte_len,
                kind,
                numa_domain: 0,
                flags: 0,
            };
            span_cnt += 1;
        }
        off += desc_size;
    }
    handoff.span_count = span_cnt as u32;

    // Populate SMP topology from ACPI MADT.
    let mut lapic_ids = [0u32; MAX_BOOT_CORES];
    let mut acpi_uids = [0u32; MAX_BOOT_CORES];
    let (lapic_base, cpu_count) = if rsdp_phys != 0 {
        discover_madt_lapics(rsdp_phys, &mut lapic_ids, &mut acpi_uids)
    } else {
        let bsp = unsafe { (core::ptr::read_volatile((HHDM_BASE + 0xFEE0_0020) as *const u32) >> 24) & 0xFF };
        lapic_ids[0] = bsp;
        (0xFEE0_0000, 1)
    };
    let bsp_lapic = unsafe { (core::ptr::read_volatile((HHDM_BASE + lapic_base as u64 + 0x20) as *const u32) >> 24) & 0xFF };
    handoff.bsp_lapic_id = bsp_lapic;
    let core_n = cpu_count.min(MAX_BOOT_CORES);
    for i in 0..core_n {
        let is_bsp = lapic_ids[i] == bsp_lapic;
        handoff.cores[i] = BootCoreSlot {
            lapic_id: lapic_ids[i],
            acpi_uid: acpi_uids[i],
            flags: if is_bsp { 0b11 } else { 0b01 },
            reserved: 0,
        };
    }
    handoff.core_count = core_n as u32;

    let kstack = HHDM_BASE + pool.alloc_pages(16) + 16 * 4096;

    // Ensure handoff pages are mapped in both identity and HHDM even on >16 GiB systems.
    let handoff_end = handoff_phys.saturating_add((handoff_pages * 4096) as u64);
    if handoff_end > 16 * 1024 * 1024 * 1024 {
        for p in 0..handoff_pages {
            let pa = handoff_phys + (p * 4096) as u64;
            map_4k(&mut pool, pml4, pa, pa, 3);
            map_4k(&mut pool, pml4, HHDM_BASE + pa, pa, 3);
        }
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) pml4 as u64, options(nostack));
        }
    }

    unsafe {
        core::ptr::write_volatile(&mut handoff.magic, ABANTO_BOOT_MAGIC);
        core::ptr::write_volatile(&mut handoff.version, ABANTO_BOOT_VERSION);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

    // Transfer control to abanto-kernel.akb using System V x86-64 ABI with pinned non-overlapping regs.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov rsp, rsi",
            "and rsp, -16",
            "sub rsp, 8",
            "mov qword ptr [rsp], 0",
            "xor ebp, ebp",
            "jmp rax",
            in("rdi") handoff_va,
            in("rsi") kstack,
            in("rax") entry_rip,
            options(noreturn)
        );
    }
}
