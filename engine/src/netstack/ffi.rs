//! C ABI. Flow ids are small integers; the stack owns the sockets.
use super::{datagram::address_bytes, Flow, SocketHandle, Stack};
use std::{collections::HashMap, slice};

pub struct Netstack {
    stack: Stack,
    flows: HashMap<u64, SocketHandle>,
    next: u64,
}

/// Addresses are IPv4 in the first 4 bytes when `version` is 4.
#[repr(C)]
pub struct NetFlow {
    pub id: u64,
    pub version: u8,
    pub source_ip: [u8; 16],
    pub source_port: u16,
    pub destination_ip: [u8; 16],
    pub destination_port: u16,
}

/// # Safety
/// `gateway` must point to 4 readable bytes and `gateway6` to 16, or be null.
#[no_mangle]
pub unsafe extern "C" fn netstack_new(
    gateway: *const u8,
    gateway6: *const u8,
    now_ms: i64,
) -> *mut Netstack {
    let gateway: [u8; 4] = slice::from_raw_parts(gateway, 4)
        .try_into()
        .unwrap_or([0; 4]);
    let gateway6: [u8; 16] = if gateway6.is_null() {
        [0; 16]
    } else {
        slice::from_raw_parts(gateway6, 16)
            .try_into()
            .unwrap_or([0; 16])
    };
    Box::into_raw(Box::new(Netstack {
        stack: Stack::new(gateway, gateway6, now_ms),
        flows: HashMap::new(),
        next: 1,
    }))
}

/// # Safety
/// `stack` must come from `netstack_new` and not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn netstack_free(stack: *mut Netstack) {
    if !stack.is_null() {
        drop(Box::from_raw(stack));
    }
}

/// # Safety
/// `stack` is valid and `packet` has `length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn netstack_push(stack: *mut Netstack, packet: *const u8, length: usize) {
    (*stack)
        .stack
        .push(slice::from_raw_parts(packet, length).to_vec());
}

/// # Safety
/// `stack` is valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_poll(stack: *mut Netstack, now_ms: i64) {
    (*stack).stack.poll(now_ms);
}

/// Copies the next outbound packet; returns its length, 0 if none, -1 if `capacity` is too small.
///
/// # Safety
/// `stack` is valid and `out` has `capacity` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn netstack_outbound(
    stack: *mut Netstack,
    out: *mut u8,
    capacity: usize,
) -> isize {
    let Some(packet) = (*stack).stack.take_outbound() else {
        return 0;
    };
    if packet.len() > capacity {
        return -1;
    }
    slice::from_raw_parts_mut(out, packet.len()).copy_from_slice(&packet);
    packet.len() as isize
}

/// # Safety
/// `stack` and `out` are valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_accept(stack: *mut Netstack, out: *mut NetFlow) -> bool {
    let this = &mut *stack;
    let Some(Flow {
        id,
        source,
        destination,
    }) = this.stack.accept()
    else {
        return false;
    };
    let key = this.next;
    this.next += 1;
    this.flows.insert(key, id);
    *out = NetFlow {
        id: key,
        version: if destination.is_ipv4() { 4 } else { 6 },
        source_ip: address_bytes(source.ip()),
        source_port: source.port(),
        destination_ip: address_bytes(destination.ip()),
        destination_port: destination.port(),
    };
    true
}

/// Returns bytes read, or -1 for an unknown flow.
///
/// # Safety
/// `stack` is valid and `buffer` has `length` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn netstack_recv(
    stack: *mut Netstack,
    flow: u64,
    buffer: *mut u8,
    length: usize,
) -> isize {
    let this = &mut *stack;
    let Some(id) = this.flows.get(&flow).copied() else {
        return -1;
    };
    this.stack
        .recv(id, slice::from_raw_parts_mut(buffer, length)) as isize
}

/// Returns bytes queued, or -1 for an unknown flow.
///
/// # Safety
/// `stack` is valid and `data` has `length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn netstack_send(
    stack: *mut Netstack,
    flow: u64,
    data: *const u8,
    length: usize,
) -> isize {
    let this = &mut *stack;
    let Some(id) = this.flows.get(&flow).copied() else {
        return -1;
    };
    this.stack.send(id, slice::from_raw_parts(data, length)) as isize
}

/// # Safety
/// `stack` is valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_close(stack: *mut Netstack, flow: u64) {
    let this = &mut *stack;
    if let Some(id) = this.flows.get(&flow).copied() {
        this.stack.close(id);
    }
}

/// Sends a reset to the peer and closes the flow.
///
/// # Safety
/// `stack` is valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_abort(stack: *mut Netstack, flow: u64) {
    let this = &mut *stack;
    if let Some(id) = this.flows.get(&flow).copied() {
        this.stack.abort(id);
    }
}

/// Bit 1: peer may still send or data is buffered. Bit 2: we may still send. 0 if unknown.
///
/// # Safety
/// `stack` is valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_status(stack: *mut Netstack, flow: u64) -> u32 {
    let this = &mut *stack;
    this.flows
        .get(&flow)
        .copied()
        .map_or(0, |id| this.stack.status(id))
}

/// Releases a flow once it is finished; returns true if it was released.
///
/// # Safety
/// `stack` is valid.
#[no_mangle]
pub unsafe extern "C" fn netstack_release(stack: *mut Netstack, flow: u64) -> bool {
    let this = &mut *stack;
    let Some(id) = this.flows.get(&flow).copied() else {
        return false;
    };
    if !this.stack.finished(id) {
        return false;
    }
    this.flows.remove(&flow);
    this.stack.release(id);
    true
}
