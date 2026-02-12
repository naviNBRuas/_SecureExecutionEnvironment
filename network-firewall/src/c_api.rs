use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_uchar, c_ulong, c_ushort};
use std::ptr;
use std::net::{IpAddr, Ipv4Addr};

use crate::engine::NetworkFirewall;
use crate::rules::{FirewallAction, FirewallRule, Protocol, TrafficDirection};

// Opaque pointer for C
pub struct CNetworkFirewall(NetworkFirewall);

#[no_mangle]
pub extern "C" fn netfw_new() -> *mut CNetworkFirewall {
    match NetworkFirewall::new() {
        Ok(fw) => Box::into_raw(Box::new(CNetworkFirewall(fw))),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn netfw_free(ptr: *mut CNetworkFirewall) {
    if !ptr.is_null() {
        unsafe { drop(Box::from_raw(ptr)) };
    }
}

#[no_mangle]
pub extern "C" fn netfw_process_packet(
    ptr: *mut CNetworkFirewall,
    data: *const c_uchar,
    len: c_ulong,
) -> c_int {
    if ptr.is_null() || data.is_null() {
        return -1; // Error
    }

    let fw = unsafe { &(*ptr).0 };
    let slice = unsafe { std::slice::from_raw_parts(data, len as usize) };

    match fw.process_packet(slice) {
        Ok(FirewallAction::Allow) => 0,
        Ok(FirewallAction::Deny) => 1,
        Ok(FirewallAction::Log) => 2,
        Ok(FirewallAction::Redirect(_)) => 3, // Simplification for C API
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn netfw_add_rule_simple(
    ptr: *mut CNetworkFirewall,
    id: *const c_char,
    src_ip_octets: *const c_uchar, // 4 bytes for IPv4, NULL if any
    dst_ip_octets: *const c_uchar, // 4 bytes for IPv4, NULL if any
    src_port: c_ushort,           // 0 for any
    dst_port: c_ushort,           // 0 for any
    protocol: c_int,              // 0=Any, 1=TCP, 2=UDP, 3=ICMP
    action: c_int,                // 0=Allow, 1=Deny
) -> c_int {
    if ptr.is_null() || id.is_null() {
        return -1;
    }

    let fw = unsafe { &(*ptr).0 };
    let id_str = unsafe { CStr::from_ptr(id).to_string_lossy().into_owned() };

    let src_ip = if !src_ip_octets.is_null() {
        let octets = unsafe { std::slice::from_raw_parts(src_ip_octets, 4) };
        Some(IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])))
    } else {
        None
    };

    let dst_ip = if !dst_ip_octets.is_null() {
        let octets = unsafe { std::slice::from_raw_parts(dst_ip_octets, 4) };
        Some(IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])))
    } else {
        None
    };

    let p_src_port = if src_port > 0 { Some(src_port) } else { None };
    let p_dst_port = if dst_port > 0 { Some(dst_port) } else { None };

    let p_protocol = match protocol {
        1 => Some(Protocol::Tcp),
        2 => Some(Protocol::Udp),
        3 => Some(Protocol::Icmp),
        _ => None,
    };

    let p_action = match action {
        0 => FirewallAction::Allow,
        _ => FirewallAction::Deny,
    };

    let rule = FirewallRule::new(
        &id_str,
        "C-API Rule",
        src_ip,
        dst_ip,
        p_src_port,
        p_dst_port,
        p_protocol,
        TrafficDirection::Bidirectional,
        p_action,
    );

    match fw.add_rule(rule) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}
