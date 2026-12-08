#![no_std]
#![no_main]

use aya_ebpf::{macros::tracepoint, programs::TracePointContext};
use aya_ebpf::helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid};
use aya_log_ebpf::info;

#[tracepoint]
pub fn dronescroll(ctx: TracePointContext) -> u32 {
    match try_dronescroll(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_dronescroll(ctx: TracePointContext) -> Result<u32, u32> {
    let _filename_ptr = unsafe { ctx.read_at::<*const u8>(16) }.map_err(|e| e as u32)?;
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let comm = bpf_get_current_comm().map_err(|e| e as u32)?;
    let name = unsafe { core::str::from_utf8_unchecked(&comm) };
    info!(&ctx, "execve pid={} comm={}", pid, name);
    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
