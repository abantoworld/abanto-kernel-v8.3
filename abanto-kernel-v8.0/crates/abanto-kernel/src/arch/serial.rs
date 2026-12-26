//! 16550 UART (COM1 0x3F8) Hardware Serial Console

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const COM1_PORT: u16 = 0x3F8;
static SERIAL_SPINLOCK: AtomicBool = AtomicBool::new(false);
static SERIAL_IRQ_ARMED: AtomicBool = AtomicBool::new(false);
static SERIAL_TX_EVENTS: AtomicU64 = AtomicU64::new(0);
static SERIAL_RX_EVENTS: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub unsafe fn outb(port: u16, val: u8) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline(always)]
pub unsafe fn inb(port: u16) -> u8 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u8;
        core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

#[inline(always)]
pub unsafe fn outl(port: u16, val: u32) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline(always)]
pub unsafe fn inl(port: u16) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u32;
        core::arch::asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

pub fn init_com1() {
    unsafe {
        outb(COM1_PORT + 1, 0x00); // Disable interrupts during UART divisor setup
        outb(COM1_PORT + 3, 0x80); // Enable DLAB (set baud rate divisor)
        outb(COM1_PORT + 0, 0x01); // 115200 baud (divisor = 1)
        outb(COM1_PORT + 1, 0x00);
        outb(COM1_PORT + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(COM1_PORT + 2, 0xC7); // Enable FIFO, clear, 14-byte threshold
        outb(COM1_PORT + 4, 0x0B); // OUT2 IRQ gate enabled, RTS/DSR set
    }
}

/// Arms interrupt-driven COM1 UART notifications after IDT and IOAPIC/PIC routing are online.
pub fn arm_serial_irq() {
    unsafe {
        // Enable Received Data Available (bit 0) + Transmitter Holding Register Empty (bit 1)
        outb(COM1_PORT + 1, 0x03);
        let mask = inb(0x21);
        outb(0x21, mask & !(1 << 4)); // Unmask COM1 IRQ4 on master PIC
    }
    SERIAL_IRQ_ARMED.store(true, Ordering::Release);
}

/// Called from IRQ4 (`vector 36`) or IOAPIC `IRQ_VEC_SERIAL` (`0x33`) ISR.
#[inline]
pub fn on_serial_irq() {
    let iir = unsafe { inb(COM1_PORT + 2) };
    let reason = (iir >> 1) & 0x7;
    if reason == 1 {
        SERIAL_TX_EVENTS.fetch_add(1, Ordering::Release);
    } else if reason == 2 || reason == 6 {
        SERIAL_RX_EVENTS.fetch_add(1, Ordering::Release);
        crate::arch::cpu::signal_irq_wake(crate::arch::cpu::IRQ_BIT_SERIAL);
    }
}

pub fn serial_irq_counts() -> (u64, u64) {
    (
        SERIAL_TX_EVENTS.load(Ordering::Acquire),
        SERIAL_RX_EVENTS.load(Ordering::Acquire),
    )
}

pub fn write_byte(byte: u8) {
    unsafe {
        let mut spins = 0u32;
        while (inb(COM1_PORT + 5) & 0x20) == 0 {
            spins += 1;
            if spins >= 200_000 {
                break;
            }
            core::hint::spin_loop();
        }
        outb(COM1_PORT, byte);
    }
}

pub fn read_byte_nonblocking() -> Option<u8> {
    unsafe {
        if (inb(COM1_PORT + 5) & 0x01) != 0 {
            Some(inb(COM1_PORT))
        } else {
            None
        }
    }
}

pub fn write_bytes(bytes: &[u8]) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    let saved_rflags: u64 = unsafe {
        let rf: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rf, options(nomem, preserves_flags));
        rf
    };
    while SERIAL_SPINLOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    for &b in bytes {
        if b == b'\n' {
            write_byte(b'\r');
        }
        write_byte(b);
    }
    SERIAL_SPINLOCK.store(false, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    if (saved_rflags & 0x200) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = core::writeln!($crate::arch::serial::SerialWriter, $($arg)*);
    }};
}
