//! ABANTO-KERNEL v8.1 — Sovereign Pure-Hybrid Bare-Metal Nucleus (`abanto-kernel.akb`)
//!
//! 100% `#![no_std]`, strictly zero-heap, zero foreign OS conventions, Limine-free.
//! Manages ONLY hardware primitives: CPU, AP/SMP, Memory Arenas, IRQ, IOMMU,
//! Grant Tables, Doorbells, Conduit IPC, Hardware TRNG PQC Secret, and AIMA/UNK Fabric.

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
#![feature(naked_functions)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod arch;
pub mod boot;
pub mod crypto;
pub mod fabric;
pub mod hw;
pub mod mm;
pub mod nucleus;
pub mod proc;
pub mod sched;

use abanto_abi::boot_handoff::{BootTopologyMode, CapsuleRole};
use abanto_abi::handoff::HardwareInventoryHeader;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[NUCLEUS PANIC] {}", info);
    arch::cpu::halt_forever();
}

#[link_section = ".text._start"]
#[no_mangle]
pub unsafe extern "sysv64" fn _start(handoff_raw: u64) -> ! {
    arch::serial::init_com1();
    kprintln!("============================================================");
    kprintln!("  ABANTO-KERNEL v8.1 (Sovereign Pure-Hybrid Nucleus)");
    kprintln!("  ABANTO-BOOT v1 | #![no_std] | Zero-Heap | Zero-Foreign");
    kprintln!("============================================================");

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    let cr3_raw: u64 = unsafe {
        let v: u64;
        core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags));
        v
    };
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let cr3_raw: u64 = 0;

    let (magic_raw, ver_raw) = boot::peek_handoff_header(handoff_raw);
    kprintln!(
        "[BOOT] RDI={:#x} CR3={:#x} magic={:#x} ver={:#x}",
        handoff_raw,
        cr3_raw,
        magic_raw,
        ver_raw
    );

    let Some(handoff) = boot::register_boot_handoff(handoff_raw) else {
        let reason = boot::diagnose_handoff(handoff_raw);
        kprintln!(
            "[BOOT] Invalid or missing ABANTO-BOOT v1 handoff in RDI (reason={} rdi={:#x} cr3={:#x} magic={:#x} ver={:#x} exp_magic={:#x} exp_ver={:#x}).",
            reason,
            handoff_raw,
            cr3_raw,
            magic_raw,
            ver_raw,
            boot::ABANTO_BOOT_MAGIC,
            boot::ABANTO_BOOT_VERSION
        );
        arch::cpu::halt_forever();
    };

    unsafe {
        arch::cpu::ensure_cpu_control_regs_on_core();
    }

    let hhdm_offset = handoff.hhdm_offset;
    mm::frame::init_from_boot_spans(handoff.memory_spans(), hhdm_offset);
    kprintln!(
        "[MEM] Usable DRAM: {} MiB ({} free 4K frames)",
        mm::frame::usable_ram_bytes() / (1024 * 1024),
        mm::frame::free_frame_count()
    );

    // Phase C: Ingest CXL pooled memory descriptors into static AIMA fabric.
    let cxl_pools = fabric::aima_unk::aima_ingest_boot_handoff(handoff);
    kprintln!(
        "[AIMA] CXL pools registered: {} ({} MiB)",
        cxl_pools,
        fabric::aima_total_cxl_bytes() / (1024 * 1024)
    );

    arch::cpu::init_gdt_tss_idt_and_syscall();
    mm::frame::enable_per_core_arenas();
    nucleus::live_patch::init_live_patch_table();
    kprintln!("[PATCH] Live Kernel Patching table armed");
    nucleus::time_travel::init_flight_recorder();
    kprintln!("[RECORDER] Deterministic TSC flight recorder active");
    let xsave_caps = arch::cpu::init_xsave_hardware();
    kprintln!(
        "[CPU] BSP GDT/TSS/IDT + Sovereign Trap MSRs active | XSAVE={:?} XCR0={:#x}",
        xsave_caps.mode,
        xsave_caps.xcr0_mask
    );

    // Phase B: Dynamic 512-bit hardware TRNG PQC root secret (zero static seeds).
    match crypto::init_boot_entropy() {
        Ok(secret) => kprintln!(
            "[CRYPTO] Dynamic 512-bit PQC TRNG seeded (rdseed_hits={}, rdrand_hits={})",
            secret.rdseed_hits,
            secret.rdrand_hits
        ),
        Err(verdict) => kprintln!("[CRYPTO] Entropy verdict={:?} (boot halted policy skipped)", verdict),
    }

    let mm_caps = mm::paging::init_pcid_and_huge_pages();
    kprintln!(
        "[MM] PCID={} INVPCID={} HugePages2M={} Page1G={}",
        mm_caps.pcid_active,
        mm_caps.invpcid_active,
        mm_caps.huge_pages_2m,
        mm_caps.page_1g_active
    );

    let tee_caps = proc::enclave_init_hardware();
    kprintln!(
        "[TEE] SEV={} SEV-ES={} SEV-SNP={} TDX={}",
        tee_caps.amd_sev_supported,
        tee_caps.amd_sev_es_supported,
        tee_caps.amd_sev_snp_supported,
        tee_caps.intel_tme_tdx_supported
    );

    let acpi_info = if handoff.acpi_rsdp_phys != 0 {
        hw::acpi::discover_acpi((handoff.acpi_rsdp_phys as usize) as *const u8)
    } else {
        None
    };

    let numa_nodes = mm::frame::init_numa_from_acpi(acpi_info.as_ref());
    arch::smp::assign_cpu_numa_nodes(acpi_info.as_ref());

    // Phase B: Real Intel VT-d Root Table (SRTP) + WBF + Translation Enable (GCMD.TE -> GSTS.TES).
    let iommu_st = hw::iommu::init_iommu(acpi_info.as_ref());
    kprintln!(
        "[IOMMU] kind={:?} units={} hw_xlate={} width={}b",
        iommu_st.kind,
        iommu_st.hw_units,
        iommu_st.translation_active,
        iommu_st.host_addr_width
    );

    let pci = hw::pcie::scan_pcie_bus(acpi_info.as_ref());
    nucleus::hardware_inventory::inventory_update(|inv| {
        inv.topology = handoff.topology;
        inv.total_dram_bytes = mm::frame::usable_ram_bytes();
        inv.total_cxl_bytes = fabric::aima_total_cxl_bytes();
        inv.acpi_rsdp_phys = handoff.acpi_rsdp_phys;
        inv.numa_nodes = numa_nodes as u32;
        inv.iommu_units = iommu_st.hw_units as u32;
        inv.scanout = handoff.scanout;
        for i in 0..pci.count {
            let d = &pci.devices[i];
            let _ = inv.push_device(nucleus::DeviceRecord {
                active: true,
                claimed_by_domain: 0,
                bus: d.bus,
                device: d.device,
                function: d.function,
                class_code: d.class_code,
                subclass: d.subclass,
                prog_if: d.prog_if,
                vendor_id: d.vendor_id,
                device_id: d.device_id,
                bar0_phys: d.bar0,
                ecam_phys: d.ecam_base_phys,
            });
        }
    });

    let net_ring = hw::nic::init_net_ring_pages();
    let gpu_ring = if handoff.scanout.is_present() {
        hw::gpu::init_gpu_backend(&handoff.scanout)
    } else {
        None
    };

    let mut hw_header = HardwareInventoryHeader {
        total_usable_ram_bytes: mm::frame::usable_ram_bytes(),
        acpi_rsdp_phys: handoff.acpi_rsdp_phys,
        pci_device_count: pci.count as u32,
        nvme_controller_count: pci.nvme_count as u32,
        gpu_controller_count: pci.gpu_count as u32,
        xhci_controller_count: pci.xhci_count as u32,
        nic_controller_count: pci.nic_count as u32,
        online_cpu_count: 1,
        gop_width: handoff.scanout.width,
        gop_height: handoff.scanout.height,
        gop_pitch: handoff.scanout.pitch_bytes,
        gop_bpp: handoff.scanout.bits_per_pixel as u32,
    };

    let input_ring_phys = hw::xhci::init_input_ring(
        hw_header.gop_width.max(640),
        hw_header.gop_height.max(480),
    );

    // Bind raw hardware controllers only (zero filesystem or OS policies in Ring-0).
    let mut nvme_bound = false;
    let mut xhci_bound = false;
    let mut nic_bound = false;
    for i in 0..pci.count {
        let dev = &pci.devices[i];
        if dev.is_nvme() && !nvme_bound {
            if let Ok(ctrl) = hw::nvme::NvmeController::init_from_pci(dev) {
                hw::nvme::register_primary_nvme(ctrl);
                nvme_bound = true;
            }
        }
        if dev.is_xhci() && !xhci_bound {
            if let Ok(ctrl) = hw::xhci::XhciController::init_from_pci(dev) {
                hw::xhci::register_primary_xhci(ctrl);
                xhci_bound = true;
            }
        }
        if dev.is_nic() && !nic_bound {
            if let Ok(ctrl) = hw::nic::NicController::init_from_pci(dev) {
                hw::nic::register_primary_nic(ctrl);
                nic_bound = true;
            }
        }
    }

    let _lapic_2ms = arch::apic::init_bsp_apic();
    hw_header.online_cpu_count = arch::smp::init_smp_cores(Some(handoff));
    nucleus::hardware_inventory::inventory_update(|inv| {
        inv.online_cores = hw_header.online_cpu_count;
    });
    kprintln!("[SMP] ONLINE_CORES={}", hw_header.online_cpu_count);

    // Phase C: Direct Unikernel (`UNK`) single-address-space boot path.
    if handoff.topology == BootTopologyMode::UnikernelDirectSingle {
        let _ = fabric::aima_dispatch_unikernel(handoff);
    }

    proc::epoch::init_epoch_engine();
    proc::adm_mgr::register_pci_inventory(&pci);
    proc::adm_mgr::register_gpu_ring(gpu_ring);
    proc::adm_mgr::register_net_ring(net_ring);
    if let Some(ref acpi) = acpi_info {
        proc::adm_mgr::register_acpi_pm_info(acpi.pm_info);
    }

    // Stage and launch sovereign boot capsules with zero filesystem coupling.
    for (idx, cap) in handoff.boot_capsules().iter().enumerate() {
        if cap.phys_addr == 0 || cap.byte_len == 0 {
            continue;
        }
        let slice = unsafe {
            core::slice::from_raw_parts(
                (hhdm_offset + cap.phys_addr) as *const u8,
                cap.byte_len as usize,
            )
        };
        if matches!(cap.role, CapsuleRole::HardwareModule | CapsuleRole::UserSandboxApp) {
            let _ = proc::adm_mgr::register_staged_adm_file(cap.name_bytes(), slice, false);
            continue;
        }
        let stack_base = 0x0000_0070_0000_0000u64 + (idx as u64) * 0x0010_0000;
        let handoff_va = 0x0000_0010_0000_0000u64;
        if let Ok(img) = proc::abanto_bin::load_abanto_module_isolated(slice, stack_base) {
            let _ = proc::domain::register_domain(
                img.role,
                img.address_space,
                img.entry_rip,
                img.stack_top,
                handoff_va,
                hw_header,
                gpu_ring,
                input_ring_phys,
                net_ring,
                nvme_bound,
            );
        }
    }

    kprintln!("[NUCLEUS] Handing off to isolated Ring-3 domains...");
    proc::domain::start_first_domain();
}
