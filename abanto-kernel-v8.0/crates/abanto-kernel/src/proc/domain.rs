//! Ring-3 Domain Isolation, Capability Table, Zero-Copy Conduit IPC & Sovereign Trap Dispatcher

use crate::arch::cpu::{
    enter_ring3_trapframe, halt_forever, halt_until_irq, irq_pending_mask, take_irq_pending,
    timer_irq_ticks, xsave_restore, xsave_save, TrapFrame, XSaveArea, IRQ_BIT_DOORBELL,
    IRQ_BIT_INPUT, IRQ_BIT_IO, IRQ_BIT_NET, IRQ_BIT_TIMER, USER_CS, USER_DS,
};
use crate::arch::serial::write_bytes;
use crate::arch::smp::{self, ADM_SANDBOX_CPU_IDX, NO_DOMAIN_IDX};
use crate::hw::{gpu, nic, nvme, xhci};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use crate::mm::frame::hhdm_offset as _hhdm;
use crate::mm::paging::{AddressSpace, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE};
use crate::proc::adm_mgr;
use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::fabric_channel::{
    FabricNetRequest, ADM_FABRIC_DATA_MAX, ADM_FABRIC_REQ_VA,
    FABRIC_REQ_FLAG_DOORBELL_RING, FABRIC_REQ_FLAG_ZERO_COPY_GRANT,
};
use abanto_abi::gdi::{GdiOp, GdiRequest, ADM_GDI_DATA_MAX, ADM_GDI_DATA_VA, ADM_GDI_REQ_VA};
use abanto_abi::grant::{GrantCreateRequest, GRANT_MAGIC};
use abanto_abi::handoff::{BootHandoffBlock, HardwareInventoryHeader, ProcessRole, MAX_HANDOFF_CAPS};
use abanto_abi::input_ring::{AsutraInputEvent, AsutraInputRing, InputEventKind};
use abanto_abi::module_lifecycle::{
    AbantoUri, AdmCatalogResponse, AdmLifecycleRequest, AdmModuleListResponse,
    ADM_CONTEXT_VA, ADM_LIST_CATALOG, ADM_VFS_DATA_MAX, ADM_VFS_REQ_VA, PKG_KIND_ADM,
    PKG_KIND_AEP, URI_SCHEME_ABANTO, URI_SCHEME_USB0, VfsOpRequest,
};
use abanto_abi::sovereign_call::{KernelVerdict, SovereignCall};
use abanto_abi::PAGE_SIZE_4K;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const ADM_SANDBOX_SENTINEL: usize = ADM_SANDBOX_CPU_IDX as usize;
const NO_RUNNING_CPU: u32 = u32::MAX;

pub const MAX_DOMAINS: usize = 64;
const IPC_RING_SLOTS: usize = 16;
const IPC_MSG_MAX: usize = 256;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DomainState {
    Empty,
    Runnable,
    WaitingInput,
    Exited,
    Quarantined,
}

#[derive(Copy, Clone)]
struct IpcMessage {
    len: usize,
    data: [u8; IPC_MSG_MAX],
}

impl IpcMessage {
    const EMPTY: Self = Self {
        len: 0,
        data: [0u8; IPC_MSG_MAX],
    };
}

struct IpcMailbox {
    queue: [IpcMessage; IPC_RING_SLOTS],
    head: usize,
    tail: usize,
    count: usize,
}

impl IpcMailbox {
    const fn new() -> Self {
        Self {
            queue: [IpcMessage::EMPTY; IPC_RING_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if self.count >= IPC_RING_SLOTS || bytes.len() > IPC_MSG_MAX {
            return Err(());
        }
        self.queue[self.tail].len = bytes.len();
        self.queue[self.tail].data[..bytes.len()].copy_from_slice(bytes);
        self.tail = (self.tail + 1) % IPC_RING_SLOTS;
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self, dst: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let msg = &self.queue[self.head];
        let copy_len = msg.len.min(dst.len());
        dst[..copy_len].copy_from_slice(&msg.data[..copy_len]);
        self.head = (self.head + 1) % IPC_RING_SLOTS;
        self.count -= 1;
        Some(copy_len)
    }
}

#[repr(C, align(64))]
pub struct DomainControlBlock {
    pub id: u64,
    pub role: ProcessRole,
    pub state: DomainState,
    pub running_on_cpu: u32,
    pub space: AddressSpace,
    pub frame: TrapFrame,
    pub handoff_vaddr: u64,
    pub caps: [CapabilityToken; MAX_HANDOFF_CAPS],
    pub cap_count: usize,
    pub quantum_ticks: u32,
    pub enclave: crate::proc::hw_enclave::HardwareEnclaveContext,
    pub xsave: XSaveArea,
    pub affinity_core: Option<u32>,
}

impl DomainControlBlock {
    const EMPTY: Self = Self {
        id: 0,
        role: ProcessRole::Unknown,
        state: DomainState::Empty,
        running_on_cpu: NO_RUNNING_CPU,
        space: AddressSpace::EMPTY,
        frame: TrapFrame::ZERO,
        handoff_vaddr: 0,
        caps: [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS],
        cap_count: 0,
        quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
        enclave: crate::proc::hw_enclave::HardwareEnclaveContext::empty(),
        xsave: XSaveArea::ZERO,
        affinity_core: None,
    };
}

#[derive(Copy, Clone)]
enum AdmExecPhase {
    Idle,
    RunningInit {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForRemove {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForUpdate {
        caller_idx: usize,
        slot_idx: usize,
        was_running: bool,
        new_phys: u64,
        new_len: usize,
        new_pages: usize,
        name: [u8; 32],
        name_len: u8,
        path: [u8; 96],
        path_len: u8,
    },
    RunningFabricDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningPowerControl {
        caller_idx: usize,
        mode: u64,
    },
    RunningGdiDispatch {
        caller_idx: usize,
        slot_idx: usize,
        op_raw: u32,
        slot_hint: usize,
        has_slot_hint: bool,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningVfsDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
}

static mut DOMAINS: [DomainControlBlock; MAX_DOMAINS] = [const { DomainControlBlock::EMPTY }; MAX_DOMAINS];
static mut DOMAIN_COUNT: usize = 0;
static mut IPC_MAILBOX: IpcMailbox = IpcMailbox::new();
static mut ADM_EXEC_DCB: DomainControlBlock = DomainControlBlock::EMPTY;
static mut ADM_EXEC_PHASE: AdmExecPhase = AdmExecPhase::Idle;
static mut TRAP_LIST_SCRATCH: AdmModuleListResponse = AdmModuleListResponse::EMPTY;
static mut TRAP_CAT_SCRATCH: AdmCatalogResponse = AdmCatalogResponse::EMPTY;
static mut TRAP_STORAGE_DATA_SCRATCH: [u8; ADM_VFS_DATA_MAX] = [0u8; ADM_VFS_DATA_MAX];
static mut TRAP_GDI_DATA_SCRATCH: [u8; ADM_GDI_DATA_MAX] = [0u8; ADM_GDI_DATA_MAX];
static mut TRAP_FABRIC_DATA_SCRATCH: [u8; ADM_FABRIC_DATA_MAX] = [0u8; ADM_FABRIC_DATA_MAX];
static NEXT_CAP_HANDLE: AtomicU64 = AtomicU64::new(100);
static KERNEL_TICKS: AtomicU64 = AtomicU64::new(1);
static SCHED_LOCK: AtomicBool = AtomicBool::new(false);
static ADM_SANDBOX_BUSY: AtomicBool = AtomicBool::new(false);

struct SchedLockGuard {
    active: bool,
}

impl SchedLockGuard {
    #[inline]
    fn acquire() -> Self {
        while SCHED_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        Self { active: true }
    }

    #[inline]
    fn release_now(&mut self) {
        if self.active {
            SCHED_LOCK.store(false, Ordering::Release);
            self.active = false;
        }
    }

    #[inline]
    fn reacquire(&mut self) {
        if !self.active {
            while SCHED_LOCK
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                crate::arch::apic::process_local_tlb_shootdown();
                core::hint::spin_loop();
            }
            self.active = true;
        }
    }
}

impl Drop for SchedLockGuard {
    #[inline]
    fn drop(&mut self) {
        self.release_now();
    }
}

fn wait_and_claim_adm_sandbox(guard: &mut SchedLockGuard) {
    while ADM_SANDBOX_BUSY
        .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        guard.release_now();
        crate::arch::apic::process_local_tlb_shootdown();
        core::hint::spin_loop();
        guard.reacquire();
    }
}

pub fn register_domain(
    role: ProcessRole,
    space: AddressSpace,
    entry_rip: u64,
    stack_top: u64,
    handoff_vaddr: u64,
    hw_info: HardwareInventoryHeader,
    gpu_ring: Option<(u64, usize)>,
    input_ring_phys: Option<u64>,
    net_ring: Option<(u64, usize)>,
    has_nvme: bool,
) -> Result<usize, &'static str> {
    unsafe {
        let idx = DOMAIN_COUNT;
        if idx >= MAX_DOMAINS {
            return Err("Max domains exceeded");
        }
        let domain_id = (idx + 1) as u64;
        crate::proc::shield_register_domain(domain_id);

        let handoff_phys = alloc_frame().ok_or("OOM handoff page")?;
        space
            .map_4k(
                handoff_vaddr,
                handoff_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE,
            )
            .map_err(|_| "Failed mapping handoff block")?;

        let mut handoff = BootHandoffBlock::new(role, domain_id);
        handoff.hardware = hw_info;

        let mut caps = [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS];
        let mut cap_count = 0usize;

        // 1. Console capability
        let console_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let console_rights = CapabilityRights::CONSOLE_IO;
        caps[cap_count] = CapabilityToken {
            handle: console_handle,
            kind: CapabilityKind::ConsolePort,
            _pad: 0,
            rights: console_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, console_handle, CapabilityKind::ConsolePort, console_rights),
        };
        cap_count += 1;

        // 2. IPC Endpoint capability
        let ipc_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let ipc_rights = CapabilityRights(CapabilityRights::IPC_SEND.0 | CapabilityRights::IPC_RECV.0);
        caps[cap_count] = CapabilityToken {
            handle: ipc_handle,
            kind: CapabilityKind::IpcEndpoint,
            _pad: 0,
            rights: ipc_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, ipc_handle, CapabilityKind::IpcEndpoint, ipc_rights),
        };
        cap_count += 1;

        // 3. Shared AsutraInputRing capability
        if let Some(in_phys) = input_ring_phys {
            let input_vaddr = 0x0000_0030_0000_0000u64;
            space
                .map_4k(
                    input_vaddr,
                    in_phys,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .map_err(|_| "Failed mapping AsutraInputRing")?;
            let input_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let input_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::INPUT_READ.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: input_handle,
                kind: CapabilityKind::InputEventRing,
                _pad: 0,
                rights: input_rights,
                base_vaddr: input_vaddr,
                byte_len: PAGE_SIZE_4K as u64,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, input_handle, CapabilityKind::InputEventRing, input_rights),
            };
            cap_count += 1;
        }

        // 4. Role-exclusive hardware capabilities (`NvmeNamespace` + `NetDeviceRing` for `abanto-os.aos`)
        if matches!(role, ProcessRole::AbantoOs) {
            if has_nvme {
                let nvme_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let nvme_rights = CapabilityRights(
                    CapabilityRights::NVME_BLOCK_IO.0
                        | CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::TIME_TRAVEL_SNAP.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: nvme_handle,
                    kind: CapabilityKind::NvmeNamespace,
                    _pad: 0,
                    rights: nvme_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, nvme_handle, CapabilityKind::NvmeNamespace, nvme_rights),
                };
                cap_count += 1;
            }

            if let Some((net_phys, net_pages)) = net_ring {
                let net_vaddr = 0x0000_0040_0000_0000u64;
                for p in 0..net_pages {
                    space
                        .map_4k(
                            net_vaddr + (p * PAGE_SIZE_4K) as u64,
                            net_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraNetRing")?;
                }
                let net_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let net_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::NET_IO.0
                        | CapabilityRights::MESH_ROUTE.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: net_handle,
                    kind: CapabilityKind::NetDeviceRing,
                    _pad: 0,
                    rights: net_rights,
                    base_vaddr: net_vaddr,
                    byte_len: (net_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, net_handle, CapabilityKind::NetDeviceRing, net_rights),
                };
                cap_count += 1;
            }
        }

        // 5. GPU Command Ring capability exclusive to `asutra-gui.aui`
        if matches!(role, ProcessRole::AsutraGui) {
            if let Some((ring_phys, ring_pages)) = gpu_ring {
                let ring_vaddr = 0x0000_0020_0000_0000u64;
                for p in 0..ring_pages {
                    space
                        .map_4k(
                            ring_vaddr + (p * PAGE_SIZE_4K) as u64,
                            ring_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraCommandRing")?;
                }
                let gpu_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gpu_rights = CapabilityRights(
                    CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::GPU_RING_SUBMIT.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gpu_handle,
                    kind: CapabilityKind::GpuCommandRing,
                    _pad: 0,
                    rights: gpu_rights,
                    base_vaddr: ring_vaddr,
                    byte_len: (ring_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, gpu_handle, CapabilityKind::GpuCommandRing, gpu_rights),
                };
                cap_count += 1;
            }
            if cap_count < MAX_HANDOFF_CAPS {
                let gdi_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gdi_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::GDI_DISPATCH.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gdi_handle,
                    kind: CapabilityKind::GdiDevice,
                    _pad: 0,
                    rights: gdi_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                        domain_id,
                        gdi_handle,
                        CapabilityKind::GdiDevice,
                        gdi_rights,
                    ),
                };
                cap_count += 1;
            }
        }

        // 6. Dynamic `.adm` Hot-Plug Module Manager capability for BOTH `abanto-os` and `asutra-gui`
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let mod_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mod_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::MODULE_ADMIN.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: mod_handle,
                kind: CapabilityKind::ModuleManager,
                _pad: 0,
                rights: mod_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, mod_handle, CapabilityKind::ModuleManager, mod_rights),
            };
            cap_count += 1;
        }

        // 7. Storage Endpoint capability routed to Ring-3 storage service module
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let fs_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let fs_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::STORAGE_OP.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: fs_handle,
                kind: CapabilityKind::StorageEndpoint,
                _pad: 0,
                rights: fs_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, fs_handle, CapabilityKind::StorageEndpoint, fs_rights),
            };
            cap_count += 1;
        }

        // 8. ACPI PowerControl capability routed to active `acpi_power.adm` driver
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let pwr_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let pwr_rights = CapabilityRights::POWER_CONTROL;
            caps[cap_count] = CapabilityToken {
                handle: pwr_handle,
                kind: CapabilityKind::PowerControl,
                _pad: 0,
                rights: pwr_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, pwr_handle, CapabilityKind::PowerControl, pwr_rights),
            };
            cap_count += 1;
        }

        // 9. Fabric Endpoint capability routed to Ring-3 fabric service module
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let sock_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let sock_rights = CapabilityRights(
                CapabilityRights::READ.0
                    | CapabilityRights::WRITE.0
                    | CapabilityRights::FABRIC_DISPATCH.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: sock_handle,
                kind: CapabilityKind::FabricEndpoint,
                _pad: 0,
                rights: sock_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                    domain_id,
                    sock_handle,
                    CapabilityKind::FabricEndpoint,
                    sock_rights,
                ),
            };
            cap_count += 1;
        }

        handoff.capability_count = cap_count as u32;
        handoff.capabilities = caps;

        let handoff_dst = (hhdm_offset() + handoff_phys) as *mut BootHandoffBlock;
        core::ptr::write_volatile(handoff_dst, handoff);

        let mut frame = TrapFrame::ZERO;
        frame.rip = entry_rip;
        frame.rcx = entry_rip;
        frame.rflags = 0x202;
        frame.r11 = 0x202;
        frame.rsp = stack_top;
        frame.rdi = handoff_vaddr;
        frame.cs = USER_CS as u64;
        frame.ss = USER_DS as u64;

        let stack_bytes = (32 * 1024) as u32;
        let stack_base = (stack_top.saturating_add(8)).saturating_sub(stack_bytes as u64);
        let (ring_base, ring_bytes) = if let Some((_, gpu_pages)) = gpu_ring {
            (0x0000_0020_0000_0000u64, (gpu_pages * PAGE_SIZE_4K) as u32)
        } else if let Some((_, net_pages)) = net_ring {
            (0x0000_0040_0000_0000u64, (net_pages * PAGE_SIZE_4K) as u32)
        } else if input_ring_phys.is_some() {
            (0x0000_0030_0000_0000u64, PAGE_SIZE_4K as u32)
        } else {
            (handoff_vaddr, PAGE_SIZE_4K as u32)
        };
        let enclave = crate::proc::enclave_provision_domain(
            domain_id,
            stack_base,
            stack_bytes,
            ring_base,
            ring_bytes,
        );

        DOMAINS[idx] = DomainControlBlock {
            id: domain_id,
            role,
            state: DomainState::Runnable,
            running_on_cpu: NO_RUNNING_CPU,
            space,
            frame,
            handoff_vaddr,
            caps,
            cap_count,
            quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
            enclave,
            xsave: XSaveArea::ZERO,
            affinity_core: None,
        };
        DOMAINS[idx].xsave.init_default();
        DOMAIN_COUNT += 1;
        let _ = smp::enqueue_on_core(idx, domain_id as u32);
        Ok(idx)
    }
}

pub fn active_domain_id() -> u64 {
    smp::current_cpu().current_domain.load(Ordering::Acquire) as u64
}

pub fn start_first_domain() -> ! {
    unsafe {
        if DOMAIN_COUNT == 0 {
            crate::kprintln!("[KERNEL] No runnable Ring-3 domains loaded; halting.");
            halt_forever();
        }

        // Release all AP cores so they can pull/steal ready domains (e.g. asutra-gui.aui) concurrently
        smp::signal_scheduler_ready();

        let bsp_cpu = smp::current_cpu();
        let first_id = smp::pop_or_steal_domain(0).unwrap_or(DOMAINS[0].id as u32);
        let claimed = claim_domain_for_dispatch(first_id, 0);
        let (dom_idx, frame, cr3_val, quantum) = match claimed {
            Some(v) => v,
            None => {
                crate::kprintln!("[AI-SHIELD] Initial domain quarantined or busy; halting.");
                halt_forever();
            }
        };

        bsp_cpu.current_domain.store(DOMAINS[dom_idx].id as u32, Ordering::Release);
        bsp_cpu.current_domain_idx.store(dom_idx as u32, Ordering::Release);
        bsp_cpu.remaining_quantum.store(quantum, Ordering::Release);

        crate::kprintln!(
            "[RING3] Entering {:?} on CPU #0 cr3={:#x} rip={:#x} rsp={:#x} handoff={:#x}",
            DOMAINS[dom_idx].role,
            DOMAINS[dom_idx].space.pml4_phys,
            frame.rip,
            frame.rsp,
            DOMAINS[dom_idx].handoff_vaddr
        );
        xsave_restore(&DOMAINS[dom_idx].xsave);
        enter_ring3_trapframe(cr3_val, smp::current_cpu_ptr(), &frame);
    }
}

fn validate_cap(dom: &DomainControlBlock, handle: u64, kind: CapabilityKind, required: CapabilityRights) -> Result<(), KernelVerdict> {
    for i in 0..dom.cap_count {
        let cap = &dom.caps[i];
        if cap.handle == handle {
            if cap.kind != kind {
                return Err(KernelVerdict::CapSealMismatch);
            }
            if !crate::proc::pqc_seal::pqc_verify_capability_seal(
                dom.id,
                cap.handle,
                cap.kind,
                cap.rights,
                cap.kernel_seal,
            ) {
                crate::proc::shield_record_capability_violation(dom.id);
                return Err(KernelVerdict::CapSealMismatch);
            }
            if !cap.rights.contains(required) {
                return Err(KernelVerdict::CapSealMismatch);
            }
            return Ok(());
        }
    }
    Err(KernelVerdict::CapSealMismatch)
}

fn read_user_slice<'a>(dom: &DomainControlBlock, user_vaddr: u64, len: usize, out_buf: &'a mut [u8]) -> Result<&'a [u8], KernelVerdict> {
    if len == 0 {
        return Ok(&out_buf[..0]);
    }
    if len > out_buf.len() || user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(KernelVerdict::ArenaOutOfBounds);
    }
    let hhdm = hhdm_offset();
    for i in 0..len {
        let va = user_vaddr.checked_add(i as u64).ok_or(KernelVerdict::ArenaOutOfBounds)?;
        let phys = dom.space.translate(va).ok_or(KernelVerdict::ArenaOutOfBounds)?;
        out_buf[i] = unsafe { core::ptr::read_volatile((hhdm + phys) as *const u8) };
    }
    Ok(&out_buf[..len])
}

fn write_user_bytes(dom: &DomainControlBlock, user_vaddr: u64, src: &[u8]) -> Result<(), KernelVerdict> {
    if user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(KernelVerdict::ArenaOutOfBounds);
    }
    let hhdm = hhdm_offset();
    for (i, &b) in src.iter().enumerate() {
        let va = user_vaddr.checked_add(i as u64).ok_or(KernelVerdict::ArenaOutOfBounds)?;
        let phys = dom.space.translate(va).ok_or(KernelVerdict::ArenaOutOfBounds)?;
        unsafe { core::ptr::write_volatile((hhdm + phys) as *mut u8, b) };
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn kernel_syscall_dispatch(frame: &mut TrapFrame) -> u64 {
    KERNEL_TICKS.fetch_add(1, Ordering::Relaxed);
    let mut lock_guard = SchedLockGuard::acquire();

    let polled_inputs = if take_irq_pending(IRQ_BIT_INPUT) {
        let count = xhci::poll_all_input_sources();
        if count > 0 {
            unsafe { wake_waiting_domains() };
        }
        count
    } else {
        0
    };

    let num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;

    unsafe {
        let cpu = smp::current_cpu();
        let cur_idx_raw = cpu.current_domain_idx.load(Ordering::Acquire);
        if cur_idx_raw == NO_DOMAIN_IDX {
            frame.rax = KernelVerdict::CapSealMismatch as i64 as u64;
            return 0;
        }
        let cur_idx = cur_idx_raw as usize;
        let dom = if cur_idx == ADM_SANDBOX_SENTINEL {
            &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB)
        } else {
            &mut DOMAINS[cur_idx]
        };
        crate::proc::shield_record_syscall(dom.id);

        let Some(syscall) = SovereignCall::from_u64(num) else {
            crate::nucleus::time_travel::record_flight_event(
                crate::nucleus::time_travel::FLIGHT_KIND_CALL,
                num as u16,
                arg0,
                KernelVerdict::InvalidVector.code(),
            );
            frame.rax = KernelVerdict::InvalidVector as i64 as u64;
            return 0;
        };

        crate::nucleus::time_travel::record_flight_event(
            crate::nucleus::time_travel::FLIGHT_KIND_CALL,
            num as u16,
            arg0,
            KernelVerdict::AkbOk.code(),
        );

        match syscall {
            SovereignCall::AbDomainYield => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = polled_inputs as u64;
                    return 0;
                }
                let mailbox_empty = (*core::ptr::addr_of!(IPC_MAILBOX)).count == 0;
                if matches!(DOMAINS[cur_idx].role, ProcessRole::AsutraGui)
                    && polled_inputs == 0
                    && mailbox_empty
                    && (irq_pending_mask()
                        & (IRQ_BIT_INPUT | IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL))
                        == 0
                {
                    DOMAINS[cur_idx].state = DomainState::WaitingInput;
                }
                frame.rax = KernelVerdict::AkbOk.code() as u64;
                switch_to_next_domain(&mut lock_guard, frame, false)
            }
            SovereignCall::AbDomainSealExit => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    return handle_adm_sandbox_exit(frame, arg0 as i64);
                }
                crate::kprintln!("[KERNEL] Domain {} sealed exit code {}", DOMAINS[cur_idx].id, arg0);
                switch_to_next_domain(&mut lock_guard, frame, true)
            }
            SovereignCall::AbConduitOpen => {
                let peer_domain = arg0;
                let slot_bytes = arg1 as usize;
                if slot_bytes == 0 || slot_bytes > IPC_MSG_MAX * IPC_RING_SLOTS {
                    frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                    return 0;
                }
                let conduit_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let _ = peer_domain;
                frame.rax = conduit_handle;
                0
            }
            SovereignCall::AbConduitBind => {
                let grant_id = arg1;
                let peer_domain = arg2;
                let flags = arg3 as u32;
                match crate::proc::doorbell_register(dom.id, grant_id, peer_domain, flags) {
                    Ok(db_id) => frame.rax = db_id,
                    Err(v) => frame.rax = v.code() as u64,
                }
                0
            }
            SovereignCall::AbPulseEmit => {
                let conduit_id = arg0;
                let batch_or_va = arg1;
                let flags_or_len = arg2;
                if conduit_id == 0 {
                    let mut kbuf = [0u8; IPC_MSG_MAX];
                    let len = (flags_or_len as usize).min(IPC_MSG_MAX);
                    match read_user_slice(dom, batch_or_va, len, &mut kbuf) {
                        Ok(slice) => {
                            let mb = &mut *core::ptr::addr_of_mut!(IPC_MAILBOX);
                            if mb.push(slice).is_ok() {
                                wake_waiting_domains();
                                frame.rax = slice.len() as u64;
                            } else {
                                frame.rax = KernelVerdict::ConduitExhausted.code() as u64;
                            }
                        }
                        Err(v) => frame.rax = v.code() as u64,
                    }
                } else {
                    match crate::proc::doorbell_ring(
                        dom.id,
                        cur_idx == ADM_SANDBOX_SENTINEL,
                        conduit_id,
                        batch_or_va.max(1),
                    ) {
                        Ok(seq) => {
                            wake_waiting_domains();
                            frame.rax = seq;
                        }
                        Err(v) => frame.rax = v.code() as u64,
                    }
                }
                0
            }
            SovereignCall::AbPulseHarvest => {
                let dst_va = arg1;
                let max_bytes = (arg2 as usize).min(IPC_MSG_MAX);
                let mut kbuf = [0u8; IPC_MSG_MAX];
                let mb = &mut *core::ptr::addr_of_mut!(IPC_MAILBOX);
                match mb.pop(&mut kbuf[..max_bytes]) {
                    Some(copied) => match write_user_bytes(dom, dst_va, &kbuf[..copied]) {
                        Ok(()) => frame.rax = copied as u64,
                        Err(v) => frame.rax = v.code() as u64,
                    },
                    None => frame.rax = 0,
                }
                0
            }
            SovereignCall::AbPulseAwait => {
                let _conduit_id = arg0;
                let _timeout_cycles = arg1;
                let has_pulse = (*core::ptr::addr_of!(IPC_MAILBOX)).count > 0
                    || (irq_pending_mask() & (IRQ_BIT_INPUT | IRQ_BIT_DOORBELL | IRQ_BIT_IO | IRQ_BIT_NET)) != 0;
                if has_pulse || cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = KernelVerdict::AkbOk.code() as u64;
                    0
                } else {
                    DOMAINS[cur_idx].state = DomainState::WaitingInput;
                    frame.rax = KernelVerdict::AkbOk.code() as u64;
                    switch_to_next_domain(&mut lock_guard, frame, false)
                }
            }
            SovereignCall::AbConduitSeal => {
                let _conduit_id = arg0;
                let reclaimed = crate::proc::doorbell_revoke_for_domain(dom.id);
                frame.rax = reclaimed as u64;
                0
            }
            SovereignCall::AbArenaMint => {
                let req_bytes = arg0 as usize;
                if req_bytes == 0 || req_bytes > 4 * 1024 * 1024 {
                    frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                    return 0;
                }
                let pages = req_bytes.div_ceil(PAGE_SIZE_4K);
                match crate::mm::frame::alloc_contiguous_frames(pages) {
                    Some(phys_base) => frame.rax = phys_base,
                    None => frame.rax = KernelVerdict::ResourceUnavailable.code() as u64,
                }
                0
            }
            SovereignCall::AbArenaRevoke => {
                let phys_base = arg0;
                let pages = (arg1 as usize).max(1).min(1024);
                let byte_len = (pages * PAGE_SIZE_4K) as u64;
                if (phys_base & (PAGE_SIZE_4K as u64 - 1)) != 0
                    || !crate::mm::frame::is_valid_ram_range(phys_base, byte_len)
                {
                    frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                    return 0;
                }
                for p in 0..pages {
                    crate::mm::frame::free_frame(phys_base + (p * PAGE_SIZE_4K) as u64);
                }
                crate::arch::apic::broadcast_tlb_shootdown(dom.space.pml4_phys, 0, 0);
                frame.rax = KernelVerdict::AkbOk.code() as u64;
                0
            }
            SovereignCall::AbGrantForge => {
                let req_va = arg0;
                let req_len = arg1 as usize;
                if req_len < size_of::<GrantCreateRequest>() {
                    frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<GrantCreateRequest>()];
                if let Err(v) = read_user_slice(dom, req_va, size_of::<GrantCreateRequest>(), &mut req_buf) {
                    frame.rax = v.code() as u64;
                    return 0;
                }
                let mut req = core::ptr::read_unaligned(req_buf.as_ptr() as *const GrantCreateRequest);
                if req.magic != GRANT_MAGIC {
                    frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                    return 0;
                }
                match crate::proc::grant_create(
                    dom.id,
                    dom.space,
                    req.owner_va,
                    req.byte_len,
                    req.peer_domain,
                    req.perms,
                    req.flags,
                ) {
                    Ok(gid) => {
                        req.out_grant_id = gid;
                        let raw = core::slice::from_raw_parts(
                            &req as *const GrantCreateRequest as *const u8,
                            size_of::<GrantCreateRequest>(),
                        );
                        let _ = write_user_bytes(dom, req_va, raw);
                        frame.rax = gid;
                    }
                    Err(v) => frame.rax = v.code() as u64,
                }
                0
            }
            SovereignCall::AbGrantReclaim => {
                match crate::proc::grant_revoke(dom.id, arg0) {
                    Ok(()) => frame.rax = KernelVerdict::AkbOk.code() as u64,
                    Err(v) => frame.rax = v.code() as u64,
                }
                0
            }
            SovereignCall::AbFabricDispatch => {
                let op_code = arg0;
                let frame_va = arg1;
                let frame_len = arg2 as usize;
                match op_code {
                    0x01 => {
                        frame.rax = crate::fabric::aima_unk::aima_total_cxl_bytes();
                    }
                    0x02 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::GpuCommandRing,
                            CapabilityRights::GPU_RING_SUBMIT,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        frame.rax = gpu::drain_command_ring() as u64;
                    }
                    0x03 => {
                        frame.rax = nic::kick_and_poll_nic() as u64;
                    }
                    0x04 => {
                        let core_idx = smp::current_cpu_id() as usize;
                        let lba = frame_va;
                        let nlb = (frame_len as u16).max(1);
                        let cmd = crate::fabric::nvme_multiqueue::NvmeSqEntry::block_fetch(
                            0,
                            1,
                            lba,
                            nlb.saturating_sub(1),
                            arg3,
                        );
                        match (*core::ptr::addr_of_mut!(crate::fabric::nvme_multiqueue::NVME_MULTIQUEUE))
                            .submit_on_core(core_idx, cmd)
                        {
                            Ok(cid) => frame.rax = cid as u64,
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    0x05 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ConsolePort,
                            CapabilityRights::CONSOLE_IO,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let mut kbuf = [0u8; 512];
                        let len = frame_len.min(kbuf.len());
                        match read_user_slice(dom, frame_va, len, &mut kbuf) {
                            Ok(slice) => {
                                write_bytes(slice);
                                frame.rax = slice.len() as u64;
                            }
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    0x06 => {
                        let core_idx = smp::current_cpu_id() as usize;
                        let lba = frame_va;
                        let nlb = (frame_len as u16).max(1);
                        let cmd = crate::fabric::nvme_multiqueue::NvmeSqEntry::block_commit(
                            0,
                            1,
                            lba,
                            nlb.saturating_sub(1),
                            arg3,
                        );
                        match (*core::ptr::addr_of_mut!(crate::fabric::nvme_multiqueue::NVME_MULTIQUEUE))
                            .submit_on_core(core_idx, cmd)
                        {
                            Ok(cid) => frame.rax = cid as u64,
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    0x10 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::StorageEndpoint,
                            CapabilityRights::STORAGE_OP,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<VfsOpRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = VfsOpRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut VfsOpRequest as *mut u8,
                            size_of::<VfsOpRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<VfsOpRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let data_user_va = req.data_ptr;
                        let data_cap = req.data_cap;
                        let in_len = (req.data_len as usize).min(ADM_VFS_DATA_MAX);
                        let scratch = &mut *core::ptr::addr_of_mut!(TRAP_STORAGE_DATA_SCRATCH);
                        if data_user_va != 0 && in_len > 0 {
                            if let Err(v) = read_user_slice(dom, data_user_va, in_len, &mut scratch[..in_len]) {
                                frame.rax = v.code() as u64;
                                return 0;
                            }
                        }
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_vfs_dispatch(&req, &scratch[..in_len]) {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
                        dcb.frame.rdi = ADM_CONTEXT_VA;
                        dcb.frame.rsi = ADM_VFS_REQ_VA;
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningVfsDispatch {
                                caller_idx: cur_idx,
                                slot_idx: sb.slot_idx,
                                req_user_va: frame_va,
                                data_user_va,
                                data_cap,
                            },
                        );
                    }
                    0x11 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::GdiDevice,
                            CapabilityRights::GDI_DISPATCH,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<GdiRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let dom_id = dom.id;
                        let mut req = GdiRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut GdiRequest as *mut u8,
                            size_of::<GdiRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<GdiRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let scratch = &mut *core::ptr::addr_of_mut!(TRAP_GDI_DATA_SCRATCH);
                        let (op, slot_hint) = match crate::proc::gdi_mgr::pre_prepare_request(
                            dom_id,
                            &mut req,
                            &scratch[..0],
                        ) {
                            Ok(v) => v,
                            Err(st) => {
                                req.status = st as i32;
                                let raw_req = core::slice::from_raw_parts(
                                    &req as *const GdiRequest as *const u8,
                                    size_of::<GdiRequest>(),
                                );
                                let _ = write_user_bytes(&DOMAINS[cur_idx], frame_va, raw_req);
                                frame.rax = (st as i32) as i64 as u64;
                                return 0;
                            }
                        };
                        if adm_mgr::has_active_gdi_driver() {
                            let data_cap = req.data_cap;
                            wait_and_claim_adm_sandbox(&mut lock_guard);
                            let sb = match adm_mgr::prepare_gdi_dispatch(op, slot_hint, &req, &[]) {
                                Ok(s) => s,
                                Err(_) => {
                                    ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                    let out_cap = (req.data_cap as usize).min(ADM_GDI_DATA_MAX);
                                    let ret = crate::proc::gdi_mgr::dispatch_gdi_fallback(
                                        op,
                                        slot_hint,
                                        &mut req,
                                        &mut scratch[..out_cap],
                                    );
                                    let raw_req = core::slice::from_raw_parts(
                                        &req as *const GdiRequest as *const u8,
                                        size_of::<GdiRequest>(),
                                    );
                                    let _ = write_user_bytes(&DOMAINS[cur_idx], frame_va, raw_req);
                                    frame.rax = ret as u64;
                                    return 0;
                                }
                            };
                            if !setup_adm_sandbox_dcb(&sb) {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                                return 0;
                            }
                            let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
                            dcb.frame.rdi = ADM_CONTEXT_VA;
                            dcb.frame.rsi = ADM_GDI_REQ_VA;
                            dcb.frame.rdx = ADM_GDI_DATA_VA;
                            let (hint_val, has_hint) = match slot_hint {
                                Some(h) => (h, true),
                                None => (0, false),
                            };
                            return enter_adm_sandbox(
                                cur_idx,
                                frame,
                                &sb,
                                AdmExecPhase::RunningGdiDispatch {
                                    caller_idx: cur_idx,
                                    slot_idx: sb.slot_idx,
                                    op_raw: op as u32,
                                    slot_hint: hint_val,
                                    has_slot_hint: has_hint,
                                    req_user_va: frame_va,
                                    data_user_va: 0,
                                    data_cap,
                                },
                            );
                        } else {
                            let out_cap = (req.data_cap as usize).min(ADM_GDI_DATA_MAX);
                            let ret = crate::proc::gdi_mgr::dispatch_gdi_fallback(
                                op,
                                slot_hint,
                                &mut req,
                                &mut scratch[..out_cap],
                            );
                            let raw_req = core::slice::from_raw_parts(
                                &req as *const GdiRequest as *const u8,
                                size_of::<GdiRequest>(),
                            );
                            let _ = write_user_bytes(&DOMAINS[cur_idx], frame_va, raw_req);
                            frame.rax = ret as u64;
                        }
                    }
                    0x12 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::PowerControl,
                            CapabilityRights::POWER_CONTROL,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_power_control() {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
                        dcb.frame.rdi = frame_va;
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningPowerControl {
                                caller_idx: cur_idx,
                                mode: frame_va,
                            },
                        );
                    }
                    0x13 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::InputEventRing,
                            CapabilityRights::INPUT_READ,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        frame.rax = xhci::poll_all_input_sources() as u64;
                    }
                    0x14 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::InputEventRing,
                            CapabilityRights::INPUT_READ,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let ring_phys = xhci::input_ring_phys();
                        if ring_phys == 0 {
                            frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                            return 0;
                        }
                        let hid_usage = (frame_va & 0xFF) as u16;
                        let ascii = ((frame_va >> 8) & 0xFF) as u8;
                        let modifiers = ((frame_va >> 16) & 0xFF) as u8;
                        let pressed = ((frame_va >> 24) & 1) != 0;
                        let mut ev = AsutraInputEvent::EMPTY;
                        ev.kind = if pressed {
                            InputEventKind::KeyPress as u16
                        } else {
                            InputEventKind::KeyRelease as u16
                        };
                        ev.hid_usage = hid_usage;
                        ev.ascii = ascii;
                        ev.modifiers = modifiers;
                        let ring = &*((hhdm_offset() + ring_phys) as *const AsutraInputRing);
                        match ring.push_event(ev) {
                            Ok(()) => {
                                wake_waiting_domains();
                                frame.rax = KernelVerdict::AkbOk.code() as u64;
                            }
                            Err(()) => {
                                frame.rax = KernelVerdict::ConduitExhausted.code() as u64;
                            }
                        }
                    }
                    0x15 => {
                        frame.rax = timer_irq_ticks();
                    }
                    0x16 => {
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        let cpu_count = smp::total_cpu_count().max(1);
                        if (frame_va as usize) >= cpu_count {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        DOMAINS[cur_idx].affinity_core = Some(frame_va as u32);
                        frame.rax = KernelVerdict::AkbOk.code() as u64;
                    }
                    0x20 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let need = size_of::<AdmModuleListResponse>();
                        if frame_len < need {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let scratch = &mut *core::ptr::addr_of_mut!(TRAP_LIST_SCRATCH);
                        adm_mgr::fill_active_list_response(scratch);
                        let raw = core::slice::from_raw_parts(
                            scratch as *const AdmModuleListResponse as *const u8,
                            need,
                        );
                        match write_user_bytes(dom, frame_va, raw) {
                            Ok(()) => frame.rax = need as u64,
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    0x21 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let need = size_of::<AdmCatalogResponse>();
                        if frame_len < need {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let scratch = &mut *core::ptr::addr_of_mut!(TRAP_CAT_SCRATCH);
                        adm_mgr::fill_catalog_response(scratch);
                        let raw = core::slice::from_raw_parts(
                            scratch as *const AdmCatalogResponse as *const u8,
                            need,
                        );
                        match write_user_bytes(dom, frame_va, raw) {
                            Ok(()) => frame.rax = need as u64,
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    0x22 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<AdmLifecycleRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = AdmLifecycleRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut AdmLifecycleRequest as *mut u8,
                            size_of::<AdmLifecycleRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<AdmLifecycleRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let caller_space = dom.space;
                        let (phys, len, pages) = match adm_mgr::resolve_and_copy_adm_binary(&caller_space, &req) {
                            Ok(v) => v,
                            Err(_) => {
                                frame.rax = KernelVerdict::ArtifactRejected.code() as u64;
                                return 0;
                            }
                        };
                        let name = &req.name[..(req.name_len as usize).min(32)];
                        let path = &req.path[..(req.path_len as usize).min(96)];
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb_res = adm_mgr::prepare_install_from_phys(phys, len, name, path, None);
                        adm_mgr::free_temp_adm_buffer(phys, pages);
                        let sb = match sb_res {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ArtifactRejected.code() as u64;
                                return 0;
                            }
                        };
                        if !sb.needs_immediate_exec {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = (sb.slot_idx + 1) as u64;
                            return 0;
                        }
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningInit {
                                caller_idx: cur_idx,
                                slot_idx: sb.slot_idx,
                            },
                        );
                    }
                    0x23 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<AdmLifecycleRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = AdmLifecycleRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut AdmLifecycleRequest as *mut u8,
                            size_of::<AdmLifecycleRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<AdmLifecycleRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                            frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                            return 0;
                        };
                        let caller_space = dom.space;
                        let (new_phys, new_len, new_pages) =
                            match adm_mgr::resolve_and_copy_adm_binary(&caller_space, &req) {
                                Ok(v) => v,
                                Err(_) => {
                                    frame.rax = KernelVerdict::ArtifactRejected.code() as u64;
                                    return 0;
                                }
                            };
                        let was_running = adm_mgr::slot_was_running(slot_idx);
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_unload(slot_idx) {
                            Ok(s) => s,
                            Err(_) => {
                                adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningUnloadForUpdate {
                                caller_idx: cur_idx,
                                slot_idx,
                                was_running,
                                new_phys,
                                new_len,
                                new_pages,
                                name: req.name,
                                name_len: req.name_len,
                                path: req.path,
                                path_len: req.path_len,
                            },
                        );
                    }
                    0x24 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<AdmLifecycleRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = AdmLifecycleRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut AdmLifecycleRequest as *mut u8,
                            size_of::<AdmLifecycleRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<AdmLifecycleRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                            frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                            return 0;
                        };
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_unload(slot_idx) {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningUnloadForRemove {
                                caller_idx: cur_idx,
                                slot_idx,
                            },
                        );
                    }
                    0x25 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::ModuleManager,
                            CapabilityRights::MODULE_ADMIN,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<AdmLifecycleRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = AdmLifecycleRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut AdmLifecycleRequest as *mut u8,
                            size_of::<AdmLifecycleRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<AdmLifecycleRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                            frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                            return 0;
                        };
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_run_aep(slot_idx) {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningInit {
                                caller_idx: cur_idx,
                                slot_idx,
                            },
                        );
                    }
                    0x30 => {
                        if let Err(v) = validate_cap(
                            dom,
                            arg3,
                            CapabilityKind::FabricEndpoint,
                            CapabilityRights::FABRIC_DISPATCH,
                        ) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        if cur_idx == ADM_SANDBOX_SENTINEL {
                            frame.rax = KernelVerdict::CapSealMismatch.code() as u64;
                            return 0;
                        }
                        if frame_len < size_of::<FabricNetRequest>() {
                            frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                            return 0;
                        }
                        let mut req = FabricNetRequest::EMPTY;
                        let req_bytes = core::slice::from_raw_parts_mut(
                            &mut req as *mut FabricNetRequest as *mut u8,
                            size_of::<FabricNetRequest>(),
                        );
                        if let Err(v) = read_user_slice(dom, frame_va, size_of::<FabricNetRequest>(), req_bytes) {
                            frame.rax = v.code() as u64;
                            return 0;
                        }
                        let is_zero_copy = (req.flags
                            & (FABRIC_REQ_FLAG_ZERO_COPY_GRANT | FABRIC_REQ_FLAG_DOORBELL_RING))
                            != 0;
                        let data_user_va = if is_zero_copy { 0 } else { req.data_ptr };
                        let data_cap = req.data_cap;
                        let in_len = if is_zero_copy {
                            0
                        } else {
                            (req.data_len as usize).min(ADM_FABRIC_DATA_MAX)
                        };
                        let scratch = &mut *core::ptr::addr_of_mut!(TRAP_FABRIC_DATA_SCRATCH);
                        if !is_zero_copy && data_user_va != 0 && in_len > 0 {
                            if let Err(v) = read_user_slice(dom, data_user_va, in_len, &mut scratch[..in_len]) {
                                frame.rax = v.code() as u64;
                                return 0;
                            }
                        }
                        wait_and_claim_adm_sandbox(&mut lock_guard);
                        let sb = match adm_mgr::prepare_fabric_dispatch(&req, &scratch[..in_len]) {
                            Ok(s) => s,
                            Err(_) => {
                                ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                                frame.rax = KernelVerdict::ResourceUnavailable.code() as u64;
                                return 0;
                            }
                        };
                        if !setup_adm_sandbox_dcb(&sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = KernelVerdict::DomainQuarantined.code() as u64;
                            return 0;
                        }
                        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
                        dcb.frame.rdi = ADM_CONTEXT_VA;
                        dcb.frame.rsi = ADM_FABRIC_REQ_VA;
                        return enter_adm_sandbox(
                            cur_idx,
                            frame,
                            &sb,
                            AdmExecPhase::RunningFabricDispatch {
                                caller_idx: cur_idx,
                                slot_idx: sb.slot_idx,
                                req_user_va: frame_va,
                                data_user_va,
                                data_cap,
                            },
                        );
                    }
                    0x31 => {
                        match crate::proc::grant_map(
                            dom.id,
                            cur_idx == ADM_SANDBOX_SENTINEL,
                            dom.space,
                            frame_va,
                            frame_len as u64,
                            arg3 as u32,
                        ) {
                            Ok(mapped_bytes) => frame.rax = mapped_bytes as u64,
                            Err(v) => frame.rax = v.code() as u64,
                        }
                    }
                    _ => {
                        frame.rax = KernelVerdict::InvalidVector.code() as u64;
                    }
                }
                0
            }
            SovereignCall::AbInventoryQuery => {
                let dst_va = arg0;
                let dst_cap = arg1 as usize;
                let snap = crate::nucleus::hardware_inventory::inventory_snapshot();
                let need = size_of::<crate::nucleus::hardware_inventory::HardwareInventory>();
                if dst_cap < need {
                    frame.rax = KernelVerdict::ArenaOutOfBounds.code() as u64;
                    return 0;
                }
                let raw = core::slice::from_raw_parts(
                    &snap as *const crate::nucleus::hardware_inventory::HardwareInventory as *const u8,
                    need,
                );
                match write_user_bytes(dom, dst_va, raw) {
                    Ok(()) => frame.rax = need as u64,
                    Err(v) => frame.rax = v.code() as u64,
                }
                0
            }
            SovereignCall::AbDeviceClaim => {
                let bdf_packed = arg0 as u32;
                let verdict = crate::nucleus::hardware_inventory::inventory_claim_device(bdf_packed, dom.id);
                frame.rax = verdict.code() as u64;
                0
            }
            SovereignCall::AbIrqBindConduit => {
                let irq_vector = arg0 as u8;
                let conduit_id = arg1;
                let target_core = arg2 as u32;
                if irq_vector < 32 {
                    frame.rax = KernelVerdict::InvalidVector.code() as u64;
                    return 0;
                }
                let _ = (conduit_id, target_core);
                frame.rax = KernelVerdict::AkbOk.code() as u64;
                0
            }
            SovereignCall::AbChronoArm => {
                let delta_cycles = arg0;
                crate::arch::apic::arm_chronopulse_deadline(delta_cycles);
                frame.rax = KernelVerdict::AkbOk.code() as u64;
                0
            }
        }
    }
}

unsafe fn setup_adm_sandbox_dcb(sb: &adm_mgr::PreparedSandbox) -> bool {
    unsafe {
        let dom_id = 1000u64 + (sb.slot_idx as u64);
        let is_interactive_ui = sb.pkg_kind == PKG_KIND_AEP;
        let (verdict, quantum) =
            crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
        *dcb = DomainControlBlock::EMPTY;
        dcb.id = dom_id;
        dcb.role = ProcessRole::UserService;
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dcb.state = DomainState::Quarantined;
            dcb.quantum_ticks = 0;
            return false;
        }
        dcb.state = DomainState::Runnable;
        dcb.quantum_ticks = quantum;
        dcb.enclave = crate::proc::enclave_get_domain(dom_id)
            .unwrap_or(crate::proc::hw_enclave::HardwareEnclaveContext::empty());
        dcb.space = sb.space;
        dcb.handoff_vaddr = sb.context_vaddr;
        let cnt = sb.cap_count.min(dcb.caps.len());
        for i in 0..cnt {
            dcb.caps[i] = sb.caps[i];
        }
        dcb.cap_count = cnt;
        let rflags = if sb.pkg_kind == PKG_KIND_ADM { 0x3202 } else { 0x202 };
        dcb.frame = TrapFrame::ZERO;
        dcb.frame.rip = sb.entry_rip;
        dcb.frame.rcx = sb.entry_rip;
        dcb.frame.rflags = rflags;
        dcb.frame.r11 = rflags;
        dcb.frame.rsp = sb.stack_top;
        dcb.frame.rdi = sb.context_vaddr;
        dcb.frame.cs = USER_CS as u64;
        dcb.frame.ss = USER_DS as u64;
        dcb.xsave.init_default();
        true
    }
}

unsafe fn enter_adm_sandbox(
    caller_idx: usize,
    frame: &mut TrapFrame,
    sb: &adm_mgr::PreparedSandbox,
    phase: AdmExecPhase,
) -> u64 {
    unsafe {
        // Persist caller registers and XSAVE state before swapping CR3 into the ADM sandbox.
        DOMAINS[caller_idx].frame = *frame;
        xsave_save(&mut DOMAINS[caller_idx].xsave);
        DOMAINS[caller_idx].running_on_cpu = NO_RUNNING_CPU;

        ADM_EXEC_PHASE = phase;
        let cpu = smp::current_cpu();
        cpu.current_domain
            .store(ADM_EXEC_DCB.id as u32, Ordering::Release);
        cpu.current_domain_idx
            .store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
        xsave_restore(&ADM_EXEC_DCB.xsave);
        *frame = ADM_EXEC_DCB.frame;
        sb.space.cr3_value(true)
    }
}

unsafe fn restore_caller_from_sandbox(caller_idx: usize, rax_val: u64, frame: &mut TrapFrame) -> u64 {
    unsafe {
        let cpu = smp::current_cpu();
        let idx = caller_idx.min(DOMAIN_COUNT.saturating_sub(1));
        cpu.current_domain
            .store(DOMAINS[idx].id as u32, Ordering::Release);
        cpu.current_domain_idx
            .store(idx as u32, Ordering::Release);
        DOMAINS[idx].running_on_cpu = cpu.cpu_id;
        DOMAINS[idx].frame.rax = rax_val;
        xsave_restore(&DOMAINS[idx].xsave);
        *frame = DOMAINS[idx].frame;
        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
        DOMAINS[idx].space.cr3_value(true)
    }
}

unsafe fn handle_adm_sandbox_exit(frame: &mut TrapFrame, exit_code: i64) -> u64 {
    unsafe {
        let phase = ADM_EXEC_PHASE;
        ADM_EXEC_PHASE = AdmExecPhase::Idle;
        let cpu = smp::current_cpu();
        match phase {
            AdmExecPhase::RunningInit { caller_idx, slot_idx } => {
                let res = match adm_mgr::finish_install(slot_idx, exit_code) {
                    Ok(slot_id) => slot_id as i64 as u64,
                    Err(_) => KernelVerdict::IommuFaultBlocked as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, res, frame)
            }
            AdmExecPhase::RunningUnloadForRemove { caller_idx, slot_idx } => {
                adm_mgr::finish_unload(slot_idx, true);
                restore_caller_from_sandbox(caller_idx, 0, frame)
            }
            AdmExecPhase::RunningUnloadForUpdate {
                caller_idx,
                slot_idx,
                was_running,
                new_phys,
                new_len,
                new_pages,
                name,
                name_len,
                path,
                path_len,
            } => {
                adm_mgr::finish_unload(slot_idx, false);
                let nslice = &name[..(name_len as usize).min(32)];
                let pslice = &path[..(path_len as usize).min(96)];
                let sb_res = adm_mgr::prepare_install_from_phys(
                    new_phys,
                    new_len,
                    nslice,
                    pslice,
                    Some(slot_idx),
                );
                adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                match sb_res {
                    Ok(new_sb) => {
                        if new_sb.pkg_kind == PKG_KIND_AEP && !was_running {
                            restore_caller_from_sandbox(caller_idx, (new_sb.slot_idx + 1) as u64, frame)
                        } else if new_sb.pkg_kind == PKG_KIND_AEP && was_running {
                            match adm_mgr::prepare_run_aep(new_sb.slot_idx) {
                                Ok(run_sb) => {
                                    setup_adm_sandbox_dcb(&run_sb);
                                    ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                        caller_idx,
                                        slot_idx: run_sb.slot_idx,
                                    };
                                    cpu.current_domain
                                        .store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                                    cpu.current_domain_idx
                                        .store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                                    xsave_restore(&ADM_EXEC_DCB.xsave);
                                    *frame = ADM_EXEC_DCB.frame;
                                    run_sb.space.cr3_value(true)
                                }
                                Err(_) => restore_caller_from_sandbox(
                                    caller_idx,
                                    (new_sb.slot_idx + 1) as u64,
                                    frame,
                                ),
                            }
                        } else {
                            setup_adm_sandbox_dcb(&new_sb);
                            ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                caller_idx,
                                slot_idx: new_sb.slot_idx,
                            };
                            cpu.current_domain
                                .store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                            xsave_restore(&ADM_EXEC_DCB.xsave);
                            *frame = ADM_EXEC_DCB.frame;
                            new_sb.space.cr3_value(true)
                        }
                    }
                    Err(msg) => {
                        crate::kprintln!("[ADM] Update install phase failed: {}", msg);
                        restore_caller_from_sandbox(
                            caller_idx,
                            KernelVerdict::ArtifactRejected as i64 as u64,
                            frame,
                        )
                    }
                }
            }
            AdmExecPhase::RunningFabricDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = FabricNetRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(TRAP_FABRIC_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_FABRIC_DATA_MAX);
                let ret_val = match adm_mgr::finish_fabric_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        if data_user_va != 0 {
                            out_req.data_ptr = data_user_va;
                        }
                        out_req.bytes_transferred = avail as u32;
                        out_req.data_cap = data_cap;
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const FabricNetRequest as *const u8,
                            size_of::<FabricNetRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => KernelVerdict::IommuFaultBlocked.code() as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::RunningVfsDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = VfsOpRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(TRAP_STORAGE_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_VFS_DATA_MAX);
                let ret_val = match adm_mgr::finish_vfs_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        if data_user_va != 0 {
                            out_req.data_ptr = data_user_va;
                        }
                        out_req.bytes_transferred = avail as u32;
                        out_req.data_cap = data_cap;
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const VfsOpRequest as *const u8,
                            size_of::<VfsOpRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => KernelVerdict::IommuFaultBlocked.code() as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::RunningPowerControl { caller_idx, mode: _ } => {
                restore_caller_from_sandbox(caller_idx, exit_code as u64, frame)
            }
            AdmExecPhase::RunningGdiDispatch {
                caller_idx,
                slot_idx,
                op_raw,
                slot_hint,
                has_slot_hint,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = GdiRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(TRAP_GDI_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_GDI_DATA_MAX);
                let ret_val = match adm_mgr::finish_gdi_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(_) => {
                        if let Some(op) = GdiOp::from_u32(op_raw) {
                            let hint = if has_slot_hint { Some(slot_hint) } else { None };
                            crate::proc::gdi_mgr::post_commit_driver_result(
                                op,
                                hint,
                                &mut out_req,
                                &mut scratch[..out_limit],
                                exit_code >= 0,
                            );
                        }
                        let avail = (out_req.bytes_transferred as usize)
                            .min(out_limit)
                            .min(ADM_GDI_DATA_MAX);
                        out_req.bytes_transferred = avail as u32;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => KernelVerdict::IommuFaultBlocked as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::Idle => {
                restore_caller_from_sandbox(0, KernelVerdict::IommuFaultBlocked as i64 as u64, frame)
            }
        }
    }
}

unsafe fn wake_waiting_domains() {
    unsafe {
        let cpu_hint = smp::current_cpu_id() as usize;
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].state == DomainState::WaitingInput {
                DOMAINS[idx].state = DomainState::Runnable;
                if DOMAINS[idx].running_on_cpu == NO_RUNNING_CPU {
                    let _ = smp::enqueue_on_core(idx.wrapping_add(cpu_hint), DOMAINS[idx].id as u32);
                }
            }
        }
    }
}

unsafe fn claim_domain_inner(
    dom_idx: usize,
    cpu_id: u32,
) -> Option<(usize, TrapFrame, u64, u32)> {
    unsafe {
        if dom_idx >= DOMAIN_COUNT {
            return None;
        }
        let dom = &mut DOMAINS[dom_idx];
        if dom.state != DomainState::Runnable || dom.running_on_cpu != NO_RUNNING_CPU {
            return None;
        }
        let dom_id = dom.id;
        let is_interactive_ui = matches!(dom.role, ProcessRole::AsutraGui);
        let (verdict, recommended_quantum_ticks) =
            crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dom.quantum_ticks = 0;
            dom.state = DomainState::Quarantined;
            crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
            let _ = crate::proc::doorbell_revoke_for_domain(dom_id);
            let _ = crate::proc::grant_revoke_all_for_domain(dom_id);
            let _ = crate::hw::iommu::iommu_revoke_domain_dma(dom_id);
            crate::kprintln!(
                "[AI-SHIELD] Quarantined & isolated domain {} (quantum=0)",
                dom_id
            );
            return None;
        }
        dom.quantum_ticks = recommended_quantum_ticks;
        dom.running_on_cpu = cpu_id;
        Some((
            dom_idx,
            dom.frame,
            dom.space.cr3_value(true),
            recommended_quantum_ticks,
        ))
    }
}

/// Polls deferred input/timer/MSI-X/doorbell wakeups on an AP core without blocking if `SCHED_LOCK` is busy.
pub fn poll_wakeup_events_for_smp(_cpu_idx: usize) {
    if SCHED_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let _guard = SchedLockGuard { active: true };
    if take_irq_pending(IRQ_BIT_INPUT) {
        let _ = xhci::poll_all_input_sources();
    }
    let _ = take_irq_pending(IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL);
    unsafe {
        wake_waiting_domains();
    }
}

/// Claims a runnable Ring-3 domain exclusively for execution on `cpu_id`.
pub fn claim_domain_for_dispatch(
    domain_id: u32,
    cpu_id: u32,
) -> Option<(usize, TrapFrame, u64, u32)> {
    let _guard = SchedLockGuard::acquire();
    unsafe {
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].id as u32 == domain_id {
                return claim_domain_inner(idx, cpu_id);
            }
        }
        None
    }
}

/// Restores the `XSaveArea` (x87/SSE/AVX vector state) for an already-claimed domain index.
///
/// # Safety
/// Must only be invoked by the CPU holding exclusive ownership of `DOMAINS[dom_idx]` immediately before entering Ring-3.
pub unsafe fn restore_domain_xsave(dom_idx: usize) {
    unsafe {
        if dom_idx < DOMAIN_COUNT {
            xsave_restore(&DOMAINS[dom_idx].xsave);
        }
    }
}

/// Non-blocking LAPIC timer preemption swap: pops/steals another ready domain under
/// `SCHED_LOCK`, saves `cur_frame` + `XSaveArea`, returns the outgoing domain to `cpu_id`'s
/// lock-free run-queue, restores incoming `XSaveArea`, and returns `(idx, id, frame, cr3, quantum)`.
pub fn try_preempt_on_tick(
    cpu_id: u32,
    cur_idx: usize,
    cur_frame: &TrapFrame,
) -> Option<(usize, u32, TrapFrame, u64, u32)> {
    if SCHED_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return None;
    }
    let _guard = SchedLockGuard { active: true };
    unsafe {
        if cur_idx >= DOMAIN_COUNT {
            return None;
        }
        let cur_dom_id = DOMAINS[cur_idx].id as u32;
        let candidate_id = smp::pop_or_steal_domain(cpu_id as usize)?;
        if candidate_id == cur_dom_id {
            let _ = smp::enqueue_on_core(cpu_id as usize, candidate_id);
            return None;
        }
        let mut claimed = None;
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].id as u32 == candidate_id {
                claimed = claim_domain_inner(idx, cpu_id);
                break;
            }
        }
        let (next_idx, next_frame, next_cr3, next_quantum) = claimed?;
        DOMAINS[cur_idx].frame = *cur_frame;
        xsave_save(&mut DOMAINS[cur_idx].xsave);
        DOMAINS[cur_idx].running_on_cpu = NO_RUNNING_CPU;
        if DOMAINS[cur_idx].state == DomainState::Runnable {
            let _ = smp::enqueue_on_core(cpu_id as usize, cur_dom_id);
        }
        xsave_restore(&DOMAINS[next_idx].xsave);
        Some((
            next_idx,
            DOMAINS[next_idx].id as u32,
            next_frame,
            next_cr3,
            next_quantum,
        ))
    }
}

unsafe fn switch_to_next_domain(
    lock_guard: &mut SchedLockGuard,
    frame: &mut TrapFrame,
    mark_exited: bool,
) -> u64 {
    unsafe {
        let cpu = smp::current_cpu();
        let my_cpu = cpu.cpu_id;
        let cur_idx_raw = cpu.current_domain_idx.load(Ordering::Acquire);
        let cur_idx = if (cur_idx_raw as usize) < DOMAIN_COUNT {
            cur_idx_raw as usize
        } else {
            0
        };
        let prev_dom_id = DOMAINS[cur_idx].id as u32;
        DOMAINS[cur_idx].frame = *frame;
        if !mark_exited {
            xsave_save(&mut DOMAINS[cur_idx].xsave);
        }
        DOMAINS[cur_idx].running_on_cpu = NO_RUNNING_CPU;
        if mark_exited {
            DOMAINS[cur_idx].state = DomainState::Exited;
            crate::proc::gdi_mgr::revoke_domain_gdi_resources(DOMAINS[cur_idx].id);
            let _ = crate::proc::doorbell_revoke_for_domain(DOMAINS[cur_idx].id);
            let _ = crate::proc::grant_revoke_all_for_domain(DOMAINS[cur_idx].id);
            let _ = crate::hw::iommu::iommu_revoke_domain_dma(DOMAINS[cur_idx].id);
        } else if DOMAINS[cur_idx].state == DomainState::Runnable {
            let _ = smp::enqueue_on_core(my_cpu as usize, prev_dom_id);
        }

        cpu.current_domain.store(0, Ordering::Release);
        cpu.current_domain_idx.store(NO_DOMAIN_IDX, Ordering::Release);

        if (irq_pending_mask()
            & (IRQ_BIT_INPUT | IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL))
            != 0
        {
            wake_waiting_domains();
        }

        loop {
            if let Some(dom_id) = smp::pop_or_steal_domain(my_cpu as usize) {
                for idx in 0..DOMAIN_COUNT {
                    if DOMAINS[idx].id as u32 == dom_id {
                        if let Some((next_idx, next_frame, next_cr3, next_q)) =
                            claim_domain_inner(idx, my_cpu)
                        {
                            cpu.current_domain
                                .store(DOMAINS[next_idx].id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(next_idx as u32, Ordering::Release);
                            cpu.remaining_quantum.store(next_q, Ordering::Release);
                            xsave_restore(&DOMAINS[next_idx].xsave);
                            *frame = next_frame;
                            return next_cr3;
                        }
                        break;
                    }
                }
                continue;
            }

            let mut has_waiting_or_busy = false;
            for offset in 1..=DOMAIN_COUNT {
                let candidate = (cur_idx + offset) % DOMAIN_COUNT;
                match DOMAINS[candidate].state {
                    DomainState::WaitingInput => {
                        has_waiting_or_busy = true;
                    }
                    DomainState::Runnable => {
                        if DOMAINS[candidate].running_on_cpu != NO_RUNNING_CPU {
                            has_waiting_or_busy = true;
                        } else if let Some((next_idx, next_frame, next_cr3, next_q)) =
                            claim_domain_inner(candidate, my_cpu)
                        {
                            cpu.current_domain
                                .store(DOMAINS[next_idx].id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(next_idx as u32, Ordering::Release);
                            cpu.remaining_quantum.store(next_q, Ordering::Release);
                            xsave_restore(&DOMAINS[next_idx].xsave);
                            *frame = next_frame;
                            return next_cr3;
                        }
                    }
                    _ => {}
                }
            }

            if !has_waiting_or_busy {
                break;
            }

            // Event-driven idle sleep: release SCHED_LOCK so peer SMP cores & IRQs make progress.
            lock_guard.release_now();
            cpu.idle_ticks.fetch_add(1, Ordering::Relaxed);
            if irq_pending_mask() == 0 && !smp::any_queue_nonempty() {
                halt_until_irq();
            }
            crate::arch::apic::process_local_tlb_shootdown();
            lock_guard.reacquire();
            if take_irq_pending(IRQ_BIT_INPUT) {
                let _ = xhci::poll_all_input_sources();
            }
            let _ = take_irq_pending(IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL);
            wake_waiting_domains();
        }

        lock_guard.release_now();
        crate::kprintln!("[KERNEL] All Ring-3 domains exited or quarantined. System idle.");
        halt_forever();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_capability_seal_uniqueness_for_distinct_rights() {
        let dom: u64 = kani::any();
        let handle: u64 = kani::any();
        let r1 = CapabilityRights(kani::any());
        let r2 = CapabilityRights(kani::any());
        kani::assume(r1.0 != r2.0);
        let s1 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r1);
        let s2 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r2);
        assert!(s1 != s2);
    }
}
