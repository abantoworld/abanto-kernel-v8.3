//! Multi-Core Preemptive SMP Scheduler & Lock-Free Work-Stealing Loop (`#![no_std]`, zero-heap)

use crate::arch::cpu::TrapFrame;
use crate::arch::smp::{
    current_cpu, pop_or_steal_domain, ADM_SANDBOX_CPU_IDX, NO_DOMAIN_IDX,
};
use core::sync::atomic::Ordering;

/// Called from the LAPIC timer ISR (`vector 0x20`) when interrupting Ring-3 execution.
/// Decrements the per-core time-slice quantum and preemptively context-switches to the
/// next runnable `.adm`/`.aep` domain (from local queue or stolen from peer cores) on expiry.
///
/// Returns `0` to keep executing the current domain, or non-zero `CR3` when `frame`
/// has been swapped to another domain.
pub fn on_timer_tick_preempt(frame: &mut TrapFrame) -> u64 {
    let cpu = current_cpu();
    let cur_idx = cpu.current_domain_idx.load(Ordering::Acquire);
    if cur_idx == NO_DOMAIN_IDX || cur_idx == ADM_SANDBOX_CPU_IDX {
        return 0;
    }

    let cur_dom_id = cpu.current_domain.load(Ordering::Acquire) as u64;
    if cur_dom_id != 0 {
        let (verdict, ai_quantum) = crate::sched::evaluate_domain_telemetry(cur_dom_id, false);
        if verdict == abanto_abi::sovereign_call::KernelVerdict::DomainQuarantined {
            crate::nucleus::hardware_inventory::watchdog_mark_faulted(cur_dom_id, true);
            let _ = crate::nucleus::akb_watchdog_sweep(0);
            cpu.remaining_quantum.store(0, Ordering::Release);
        } else if ai_quantum > 0 {
            cpu.remaining_quantum
                .store(cpu.remaining_quantum.load(Ordering::Acquire).min(ai_quantum), Ordering::Release);
        }
    }

    let prev = cpu.remaining_quantum.load(Ordering::Acquire);
    if prev > 1 {
        cpu.remaining_quantum.store(prev - 1, Ordering::Release);
        return 0;
    }
    cpu.remaining_quantum.store(0, Ordering::Release);

    let my_id = cpu.cpu_id;
    match crate::proc::domain::try_preempt_on_tick(my_id, cur_idx as usize, frame) {
        Some((next_idx, next_dom_id, next_frame, next_cr3, next_quantum)) => {
            cpu.preempt_count.fetch_add(1, Ordering::Relaxed);
            cpu.current_domain.store(next_dom_id, Ordering::Release);
            cpu.current_domain_idx
                .store(next_idx as u32, Ordering::Release);
            cpu.remaining_quantum.store(next_quantum, Ordering::Release);
            *frame = next_frame;
            next_cr3
        }
        None => {
            cpu.remaining_quantum
                .store(crate::sched::AiSchedulerShield::BASE_QUANTUM, Ordering::Release);
            0
        }
    }
}

/// Real SMP AP scheduler loop executed by every secondary core (`Core #1..#N`):
/// 1. Processes any pending hardware IPI TLB shootdowns.
/// 2. Wakes any `WaitingInput` domains if IRQ/IPC events arrived.
/// 3. Pops from local lock-free ring queue, or steals from busiest peer core via atomic CAS.
/// 4. Enters Ring-3 (`iretq`) with target `CR3` (preserving PCID bit-63) to execute domains in parallel.
/// 5. Executes `sti; hlt` only when all queues are empty until the next LAPIC timer or IPI wake-up.
pub fn ap_scheduler_loop(cpu_idx: usize) -> ! {
    let cpu = current_cpu();
    let my_id = cpu.cpu_id;
    let my_ptr = cpu as *const crate::arch::smp::CpuLocal as u64;

    loop {
        crate::arch::apic::process_local_tlb_shootdown();
        crate::proc::domain::poll_wakeup_events_for_smp(cpu_idx);

        if let Some(dom_id) = pop_or_steal_domain(cpu_idx) {
            if let Some((dom_idx, frame, cr3_val, quantum)) =
                crate::proc::domain::claim_domain_for_dispatch(dom_id, my_id)
            {
                cpu.current_domain.store(dom_id, Ordering::Release);
                cpu.current_domain_idx
                    .store(dom_idx as u32, Ordering::Release);
                cpu.remaining_quantum.store(quantum, Ordering::Release);
                unsafe {
                    crate::proc::domain::restore_domain_xsave(dom_idx);
                    crate::arch::cpu::enter_ring3_trapframe(cr3_val, my_ptr, &frame);
                }
            }
            continue;
        }

        cpu.idle_ticks.fetch_add(1, Ordering::Relaxed);
        unsafe {
            crate::arch::cpu::halt_until_irq();
        }
    }
}
