//! Capability-based security management
//! Provides Linux capability management for fine-grained privilege control

use caps::{CapSet, Capability, CapsHashSet};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::sync::LazyLock;
use std::mem;

extern crate libc;
extern crate xattr;

// Re-export CapValue for users
pub use self::CapValue::*;

/// Capability values (Linux capabilities)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapValue {
    Chown = 0,
    DacOverride = 1,
    DacReadSearch = 2,
    Fowner = 3,
    Fsetid = 4,
    Kill = 5,
    Setgid = 6,
    Setuid = 7,
    Setpcap = 8,
    LinuxImmutable = 9,
    NetBindService = 10,
    NetBroadcast = 11,
    NetAdmin = 12,
    NetRaw = 13,
    IpcLock = 14,
    IpcOwner = 15,
    SysModule = 16,
    SysRawio = 17,
    SysChroot = 18,
    SysPtrace = 19,
    SysPacct = 20,
    SysAdmin = 21,
    SysBoot = 22,
    SysNice = 23,
    SysResource = 24,
    SysTime = 25,
    SysTtyConfig = 26,
    Mknod = 27,
    Lease = 28,
    AuditWrite = 29,
    AuditControl = 30,
    Setfcap = 31,
    MacOverride = 32,
    MacAdmin = 33,
    Syslog = 34,
    WakeAlarm = 35,
    BlockSuspend = 36,
    AuditRead = 37,
    Perfmon = 38,
    Bpf = 39,
    CheckpointRestore = 40,
}

impl CapValue {
    /// Convert to the underlying caps::Capability type
    pub fn to_caps_capability(&self) -> Option<Capability> {
        match self {
            CapValue::Chown => Some(Capability::CAP_CHOWN),
            CapValue::DacOverride => Some(Capability::CAP_DAC_OVERRIDE),
            CapValue::DacReadSearch => Some(Capability::CAP_DAC_READ_SEARCH),
            CapValue::Fowner => Some(Capability::CAP_FOWNER),
            CapValue::Fsetid => Some(Capability::CAP_FSETID),
            CapValue::Kill => Some(Capability::CAP_KILL),
            CapValue::Setgid => Some(Capability::CAP_SETGID),
            CapValue::Setuid => Some(Capability::CAP_SETUID),
            CapValue::Setpcap => Some(Capability::CAP_SETPCAP),
            CapValue::LinuxImmutable => Some(Capability::CAP_LINUX_IMMUTABLE),
            CapValue::NetBindService => Some(Capability::CAP_NET_BIND_SERVICE),
            CapValue::NetBroadcast => Some(Capability::CAP_NET_BROADCAST),
            CapValue::NetAdmin => Some(Capability::CAP_NET_ADMIN),
            CapValue::NetRaw => Some(Capability::CAP_NET_RAW),
            CapValue::IpcLock => Some(Capability::CAP_IPC_LOCK),
            CapValue::IpcOwner => Some(Capability::CAP_IPC_OWNER),
            CapValue::SysModule => Some(Capability::CAP_SYS_MODULE),
            CapValue::SysRawio => Some(Capability::CAP_SYS_RAWIO),
            CapValue::SysChroot => Some(Capability::CAP_SYS_CHROOT),
            CapValue::SysPtrace => Some(Capability::CAP_SYS_PTRACE),
            CapValue::SysPacct => Some(Capability::CAP_SYS_PACCT),
            CapValue::SysAdmin => Some(Capability::CAP_SYS_ADMIN),
            CapValue::SysBoot => Some(Capability::CAP_SYS_BOOT),
            CapValue::SysNice => Some(Capability::CAP_SYS_NICE),
            CapValue::SysResource => Some(Capability::CAP_SYS_RESOURCE),
            CapValue::SysTime => Some(Capability::CAP_SYS_TIME),
            CapValue::SysTtyConfig => Some(Capability::CAP_SYS_TTY_CONFIG),
            CapValue::Mknod => Some(Capability::CAP_MKNOD),
            CapValue::Lease => Some(Capability::CAP_LEASE),
            CapValue::AuditWrite => Some(Capability::CAP_AUDIT_WRITE),
            CapValue::AuditControl => Some(Capability::CAP_AUDIT_CONTROL),
            CapValue::Setfcap => Some(Capability::CAP_SETFCAP),
            CapValue::MacOverride => Some(Capability::CAP_MAC_OVERRIDE),
            CapValue::MacAdmin => Some(Capability::CAP_MAC_ADMIN),
            CapValue::Syslog => Some(Capability::CAP_SYSLOG),
            CapValue::WakeAlarm => Some(Capability::CAP_WAKE_ALARM),
            CapValue::BlockSuspend => Some(Capability::CAP_BLOCK_SUSPEND),
            CapValue::AuditRead => Some(Capability::CAP_AUDIT_READ),
            CapValue::Perfmon => Some(Capability::CAP_PERFMON),
            CapValue::Bpf => Some(Capability::CAP_BPF),
            CapValue::CheckpointRestore => Some(Capability::CAP_CHECKPOINT_RESTORE),
        }
    }

    /// Get the name of the capability
    pub fn name(&self) -> &'static str {
        match self {
            CapValue::Chown => "cap_chown",
            CapValue::DacOverride => "cap_dac_override",
            CapValue::DacReadSearch => "cap_dac_read_search",
            CapValue::Fowner => "cap_fowner",
            CapValue::Fsetid => "cap_fsetid",
            CapValue::Kill => "cap_kill",
            CapValue::Setgid => "cap_setgid",
            CapValue::Setuid => "cap_setuid",
            CapValue::Setpcap => "cap_setpcap",
            CapValue::LinuxImmutable => "cap_linux_immutable",
            CapValue::NetBindService => "cap_net_bind_service",
            CapValue::NetBroadcast => "cap_net_broadcast",
            CapValue::NetAdmin => "cap_net_admin",
            CapValue::NetRaw => "cap_net_raw",
            CapValue::IpcLock => "cap_ipc_lock",
            CapValue::IpcOwner => "cap_ipc_owner",
            CapValue::SysModule => "cap_sys_module",
            CapValue::SysRawio => "cap_sys_rawio",
            CapValue::SysChroot => "cap_sys_chroot",
            CapValue::SysPtrace => "cap_sys_ptrace",
            CapValue::SysPacct => "cap_sys_pacct",
            CapValue::SysAdmin => "cap_sys_admin",
            CapValue::SysBoot => "cap_sys_boot",
            CapValue::SysNice => "cap_sys_nice",
            CapValue::SysResource => "cap_sys_resource",
            CapValue::SysTime => "cap_sys_time",
            CapValue::SysTtyConfig => "cap_sys_tty_config",
            CapValue::Mknod => "cap_mknod",
            CapValue::Lease => "cap_lease",
            CapValue::AuditWrite => "cap_audit_write",
            CapValue::AuditControl => "cap_audit_control",
            CapValue::Setfcap => "cap_setfcap",
            CapValue::MacOverride => "cap_mac_override",
            CapValue::MacAdmin => "cap_mac_admin",
            CapValue::Syslog => "cap_syslog",
            CapValue::WakeAlarm => "cap_wake_alarm",
            CapValue::BlockSuspend => "cap_block_suspend",
            CapValue::AuditRead => "cap_audit_read",
            CapValue::Perfmon => "cap_perfmon",
            CapValue::Bpf => "cap_bpf",
            CapValue::CheckpointRestore => "cap_checkpoint_restore",
        }
    }
}

impl From<Capability> for CapValue {
    fn from(cap: Capability) -> Self {
        match cap {
            Capability::CAP_CHOWN => CapValue::Chown,
            Capability::CAP_DAC_OVERRIDE => CapValue::DacOverride,
            Capability::CAP_DAC_READ_SEARCH => CapValue::DacReadSearch,
            Capability::CAP_FOWNER => CapValue::Fowner,
            Capability::CAP_FSETID => CapValue::Fsetid,
            Capability::CAP_KILL => CapValue::Kill,
            Capability::CAP_SETGID => CapValue::Setgid,
            Capability::CAP_SETUID => CapValue::Setuid,
            Capability::CAP_SETPCAP => CapValue::Setpcap,
            Capability::CAP_LINUX_IMMUTABLE => CapValue::LinuxImmutable,
            Capability::CAP_NET_BIND_SERVICE => CapValue::NetBindService,
            Capability::CAP_NET_BROADCAST => CapValue::NetBroadcast,
            Capability::CAP_NET_ADMIN => CapValue::NetAdmin,
            Capability::CAP_NET_RAW => CapValue::NetRaw,
            Capability::CAP_IPC_LOCK => CapValue::IpcLock,
            Capability::CAP_IPC_OWNER => CapValue::IpcOwner,
            Capability::CAP_SYS_MODULE => CapValue::SysModule,
            Capability::CAP_SYS_RAWIO => CapValue::SysRawio,
            Capability::CAP_SYS_CHROOT => CapValue::SysChroot,
            Capability::CAP_SYS_PTRACE => CapValue::SysPtrace,
            Capability::CAP_SYS_PACCT => CapValue::SysPacct,
            Capability::CAP_SYS_ADMIN => CapValue::SysAdmin,
            Capability::CAP_SYS_BOOT => CapValue::SysBoot,
            Capability::CAP_SYS_NICE => CapValue::SysNice,
            Capability::CAP_SYS_RESOURCE => CapValue::SysResource,
            Capability::CAP_SYS_TIME => CapValue::SysTime,
            Capability::CAP_SYS_TTY_CONFIG => CapValue::SysTtyConfig,
            Capability::CAP_MKNOD => CapValue::Mknod,
            Capability::CAP_LEASE => CapValue::Lease,
            Capability::CAP_AUDIT_WRITE => CapValue::AuditWrite,
            Capability::CAP_AUDIT_CONTROL => CapValue::AuditControl,
            Capability::CAP_SETFCAP => CapValue::Setfcap,
            Capability::CAP_MAC_OVERRIDE => CapValue::MacOverride,
            Capability::CAP_MAC_ADMIN => CapValue::MacAdmin,
            Capability::CAP_SYSLOG => CapValue::Syslog,
            Capability::CAP_WAKE_ALARM => CapValue::WakeAlarm,
            Capability::CAP_BLOCK_SUSPEND => CapValue::BlockSuspend,
            Capability::CAP_AUDIT_READ => CapValue::AuditRead,
            Capability::CAP_PERFMON => CapValue::Perfmon,
            Capability::CAP_BPF => CapValue::Bpf,
            Capability::CAP_CHECKPOINT_RESTORE => CapValue::CheckpointRestore,
            _ => CapValue::CheckpointRestore,
        }
    }
}

/// Capability set types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CapSetType {
    Effective = 0,
    Permitted = 1,
    Inheritable = 2,
    Bounding = 3,
    Ambient = 4,
}

/// Capability set structure
pub struct CapSetWrapper {
    caps: Arc<Mutex<CapsHashSet>>,
}

impl CapSetWrapper {
    pub fn new() -> Result<Self, CapError> {
        Ok(Self {
            caps: Arc::new(Mutex::new(CapsHashSet::new())),
        })
    }

    pub fn add(&self, capability: CapValue) -> Result<(), CapError> {
        let mut caps = self.caps.lock().unwrap();
        if let Some(cap) = capability.to_caps_capability() {
            caps.insert(cap);
            Ok(())
        } else {
            Err(CapError::InvalidCap)
        }
    }

    pub fn remove(&self, capability: CapValue) -> Result<(), CapError> {
        let mut caps = self.caps.lock().unwrap();
        if let Some(cap) = capability.to_caps_capability() {
            caps.remove(&cap);
            Ok(())
        } else {
            Err(CapError::InvalidCap)
        }
    }

    pub fn clear(&self) -> Result<(), CapError> {
        let mut caps = self.caps.lock().unwrap();
        caps.clear();
        Ok(())
    }

    pub fn has(&self, capability: CapValue) -> bool {
        let caps = self.caps.lock().unwrap();
        if let Some(cap) = capability.to_caps_capability() {
            caps.contains(&cap)
        } else {
            false
        }
    }

    pub fn count(&self) -> usize {
        let caps = self.caps.lock().unwrap();
        caps.len()
    }

    pub fn apply(&self) -> Result<(), CapError> {
        let caps = self.caps.lock().unwrap();
        if caps::set(None, CapSet::Effective, &*caps).is_err() {
            return Err(CapError::ApplyFailed);
        }
        if caps::set(None, CapSet::Permitted, &*caps).is_err() {
            return Err(CapError::ApplyFailed);
        }
        if caps::set(None, CapSet::Inheritable, &*caps).is_err() {
            return Err(CapError::ApplyFailed);
        }
        Ok(())
    }

    pub fn apply_type(&self, cap_set_type: CapSetType) -> Result<(), CapError> {
        let caps = self.caps.lock().unwrap();
        let cap_set = match cap_set_type {
            CapSetType::Effective => CapSet::Effective,
            CapSetType::Permitted => CapSet::Permitted,
            CapSetType::Inheritable => CapSet::Inheritable,
            CapSetType::Ambient => CapSet::Ambient,
            CapSetType::Bounding => CapSet::Bounding,
        };

        if caps::set(None, cap_set, &*caps).is_err() {
            return Err(CapError::ApplyFailed);
        }
        Ok(())
    }
}

pub fn get_current_permitted() -> Result<CapSetWrapper, CapError> {
    match caps::read(None, CapSet::Permitted) {
        Ok(c) => {
            let wrapper = CapSetWrapper::new()?;
            {
                let mut wrapper_caps = wrapper.caps.lock().unwrap();
                *wrapper_caps = c;
            }
            Ok(wrapper)
        },
        Err(_) => Err(CapError::Internal),
    }
}

pub fn get_pid_permitted(pid: i32) -> Result<CapSetWrapper, CapError> {
    match caps::read(Some(pid), CapSet::Permitted) {
        Ok(c) => {
            let wrapper = CapSetWrapper::new()?;
            {
                let mut wrapper_caps = wrapper.caps.lock().unwrap();
                *wrapper_caps = c;
            }
            Ok(wrapper)
        },
        Err(_) => Err(CapError::Internal),
    }
}

pub fn is_supported(_capability: CapValue) -> bool {
    // In modern Linux, most caps defined in CapValue are supported if the kernel is new enough.
    // Real check would involve checking kernel version or /proc/sys/kernel/cap_last_cap
    // For now, we assume if it's in our enum, we support the concept, 
    // but the kernel might not.
    // caps::all() returns all capabilities supported by the running kernel.
    let all = caps::all();
    if let Some(c) = _capability.to_caps_capability() {
        all.contains(&c)
    } else {
        false
    }
}

pub fn from_name(name: &str) -> Option<CapValue> {
    let name_upper = name.to_uppercase();
    // Helper to try matching CAP_ prefix or not
    let check = |n: &str| -> Option<Capability> {
        use std::str::FromStr;
        if let Ok(c) = Capability::from_str(n) { Some(c) }
        else if let Ok(c) = Capability::from_str(&format!("CAP_{}", n)) { Some(c) }
        else { None }
    };
    
    if let Some(c) = check(&name_upper) {
        Some(CapValue::from(c))
    } else {
        None
    }
}

/// Error codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CapError {
    Ok = 0,
    InvalidSet = -1,
    InvalidCap = -2,
    NotSupported = -3,
    PermissionDenied = -4,
    ApplyFailed = -5,
    FileNotFound = -6,
    ParseFailed = -7,
    Internal = -8,
}

impl CapError {
    pub fn as_str(&self) -> &'static str {
        match self {
            CapError::Ok => "Success",
            CapError::InvalidSet => "Invalid capability set",
            CapError::InvalidCap => "Invalid capability",
            CapError::NotSupported => "Operation not supported",
            CapError::PermissionDenied => "Permission denied",
            CapError::ApplyFailed => "Failed to apply capabilities",
            CapError::FileNotFound => "File not found",
            CapError::ParseFailed => "Parse failed",
            CapError::Internal => "Internal error",
        }
    }
}

// Global functions

pub fn drop_bound_set(capability: CapValue) -> Result<(), CapError> {
    if let Some(cap) = capability.to_caps_capability() {
        let cap_val = cap as u8 as libc::c_ulong;
        let result = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap_val, 0, 0, 0) };
        if result == 0 {
            Ok(())
        } else {
            Err(CapError::PermissionDenied)
        }
    } else {
        Err(CapError::InvalidCap)
    }
}

pub fn set_securebits(bits: u32) -> Result<(), CapError> {
    let result = unsafe { libc::prctl(libc::PR_SET_SECUREBITS, bits as libc::c_ulong, 0, 0, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(CapError::PermissionDenied)
    }
}

pub fn get_securebits() -> Result<u32, CapError> {
    let result = unsafe { libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0) };
    if result >= 0 {
        Ok(result as u32)
    } else {
        Err(CapError::Internal)
    }
}

// File Capabilities Support

const VFS_CAP_REVISION_2: u32 = 0x02000000;
const XATTR_NAME_CAPS: &str = "security.capability";

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct VfsCapDataEntry {
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct VfsCapData {
    magic_etc: u32,
    data: [VfsCapDataEntry; 2],
}

pub fn get_file_caps(path: &Path) -> Result<CapSetWrapper, CapError> {
    match xattr::get(path, XATTR_NAME_CAPS) {
        Ok(Some(data)) => {
            if data.len() < mem::size_of::<VfsCapData>() {
                return Err(CapError::ParseFailed);
            }
            // Check magic
            let magic_etc = u32::from_le_bytes(data[0..4].try_into().unwrap());
            let magic = magic_etc & 0xFF000000;
            
            if magic != VFS_CAP_REVISION_2 {
                return Err(CapError::NotSupported); // Only supporting V2 for now
            }
            
            // Parse data
            // This is a simplification. Real file caps have permitted/inheritable sets.
            // Our CapSetWrapper is designed more for process caps (one set of capabilities at a time, or all).
            // Here we'll just extract the Permitted set as the "capabilities" of the file.
            
            let p1 = u32::from_le_bytes(data[4..8].try_into().unwrap());
            let p2 = u32::from_le_bytes(data[12..16].try_into().unwrap());
            
            let caps = CapSetWrapper::new()?;
            
            for i in 0..32 {
                if (p1 & (1 << i)) != 0 {
                    if let Some(cap) = num_to_cap_value(i as u8) {
                        caps.add(cap)?;
                    }
                }
            }
            for i in 0..32 {
                if (p2 & (1 << i)) != 0 {
                    if let Some(cap) = num_to_cap_value((i + 32) as u8) {
                        caps.add(cap)?;
                    }
                }
            }
            
            Ok(caps)
        },
        Ok(None) => Ok(CapSetWrapper::new()?), // No caps
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                Err(CapError::FileNotFound)
            } else {
                Err(CapError::Internal)
            }
        }
    }
}

pub fn set_file_caps(path: &Path, caps: &CapSetWrapper) -> Result<(), CapError> {
    let mut p1: u32 = 0;
    let mut p2: u32 = 0;
    
    // We set both Permitted and Inheritable to the same set for this simple API,
    // and set Effective bit.
    {
        let caps_lock = caps.caps.lock().unwrap();
        // caps crate Capability -> u8 value
        // We need to map back from caps::Capability to u8/u32
        // This is annoying because caps::Capability doesn't expose the number directly easily without iterating
        // But we have CapValue
        
        // Optimization: We iterate through all known CapValues and check if they are in the set
        for i in 0..=63 { // Max caps is 64
            if let Some(cap_val) = num_to_cap_value(i as u8) {
                if let Some(c) = cap_val.to_caps_capability() {
                    if caps_lock.contains(&c) {
                        if i < 32 {
                            p1 |= 1 << i;
                        } else {
                            p2 |= 1 << (i - 32);
                        }
                    }
                }
            }
        }
    }

    let magic_etc = VFS_CAP_REVISION_2 | 0x00000001; // V2 + Effective bit
    
    let mut data = Vec::with_capacity(mem::size_of::<VfsCapData>());
    data.extend_from_slice(&magic_etc.to_le_bytes());
    data.extend_from_slice(&p1.to_le_bytes());
    data.extend_from_slice(&p1.to_le_bytes()); // Inheritable = Permitted
    data.extend_from_slice(&p2.to_le_bytes());
    data.extend_from_slice(&p2.to_le_bytes()); // Inheritable = Permitted

    match xattr::set(path, XATTR_NAME_CAPS, &data) {
        Ok(_) => Ok(()),
        Err(e) => {
             if e.kind() == std::io::ErrorKind::PermissionDenied {
                 Err(CapError::PermissionDenied)
             } else if e.kind() == std::io::ErrorKind::NotFound {
                 Err(CapError::FileNotFound)
             } else {
                 Err(CapError::Internal)
             }
        }
    }
}

pub fn remove_file_caps(path: &Path) -> Result<(), CapError> {
    match xattr::remove(path, XATTR_NAME_CAPS) {
        Ok(_) => Ok(()),
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                Ok(()) // Already gone
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                Err(CapError::PermissionDenied)
            } else {
                Err(CapError::Internal)
            }
        }
    }
}

// Templates

#[derive(Debug)]
struct CapTemplate {
    name: &'static str,
    #[allow(dead_code)]
    desc: &'static str,
    caps: &'static [CapValue],
}

static TEMPLATES: LazyLock<Vec<CapTemplate>> = LazyLock::new(|| vec![
    CapTemplate {
        name: "web-server",
        desc: "Minimal capabilities for HTTP/HTTPS servers",
        caps: &[CapValue::NetBindService],
    },
    CapTemplate {
        name: "database",
        desc: "Capabilities for database servers",
        caps: &[CapValue::IpcLock, CapValue::SysResource],
    },
    CapTemplate {
        name: "monitoring",
        desc: "System monitoring and observability tools",
        caps: &[CapValue::SysPtrace, CapValue::DacReadSearch, CapValue::NetAdmin],
    },
    CapTemplate {
        name: "backup",
        desc: "Backup service capabilities",
        caps: &[CapValue::DacReadSearch, CapValue::Fowner, CapValue::Chown],
    },
]);

pub fn template_load(name: &str) -> Result<CapSetWrapper, CapError> {
    for template in TEMPLATES.iter() {
        if template.name == name {
            let caps = CapSetWrapper::new()?;
            for &cap in template.caps {
                caps.add(cap)?;
            }
            return Ok(caps);
        }
    }
    Err(CapError::InvalidSet)
}

pub fn template_list() -> Vec<&'static str> {
    TEMPLATES.iter().map(|t| t.name).collect()
}

pub fn cap_info(capability: CapValue) -> (&'static str, bool) {
    (capability.name(), capability.to_caps_capability().is_some())
}

// --- C FFI Interface ---

/// Create a new capability set. Caller must free with cap_set_free.
#[no_mangle]
pub extern "C" fn cap_set_new() -> *mut CapSetWrapper {
    match CapSetWrapper::new() {
        Ok(c) => Box::into_raw(Box::new(c)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Free a capability set.
#[no_mangle]
pub extern "C" fn cap_set_free(ptr: *mut CapSetWrapper) {
    if !ptr.is_null() {
        unsafe {
            let _ = Box::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn cap_set_add(ptr: *mut CapSetWrapper, capability: u8) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match num_to_cap_value(capability) {
        Some(cap) => match caps.add(cap) {
            Ok(_) => 0,
            Err(e) => e as i32,
        },
        None => CapError::InvalidCap as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_remove(ptr: *mut CapSetWrapper, capability: u8) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match num_to_cap_value(capability) {
        Some(cap) => match caps.remove(cap) {
            Ok(_) => 0,
            Err(e) => e as i32,
        },
        None => CapError::InvalidCap as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_clear(ptr: *mut CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.clear() {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_has(ptr: *const CapSetWrapper, capability: u8) -> i32 {
    if ptr.is_null() { return 0; }
    let caps = unsafe { &*ptr };
    match num_to_cap_value(capability) {
        Some(cap) => if caps.has(cap) { 1 } else { 0 },
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_apply(ptr: *const CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.apply() {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_drop_bound_set(capability: u8) -> i32 {
    match num_to_cap_value(capability) {
        Some(cap) => match drop_bound_set(cap) {
            Ok(_) => 0,
            Err(e) => e as i32,
        },
        None => CapError::InvalidCap as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_securebits(bits: u32) -> i32 {
    match set_securebits(bits) {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_get_securebits() -> i32 {
    match get_securebits() {
        Ok(bits) => bits as i32,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn cap_file_get(path: *const c_char) -> *mut CapSetWrapper {
    if path.is_null() { return std::ptr::null_mut(); }
    let c_str = unsafe { CStr::from_ptr(path) };
    match c_str.to_str() {
        Ok(s) => match get_file_caps(Path::new(s)) {
            Ok(c) => Box::into_raw(Box::new(c)),
            Err(_) => std::ptr::null_mut(),
        },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn cap_file_set(path: *const c_char, ptr: *const CapSetWrapper) -> i32 {
    if path.is_null() || ptr.is_null() { return CapError::InvalidSet as i32; }
    let c_str = unsafe { CStr::from_ptr(path) };
    let caps = unsafe { &*ptr };
    match c_str.to_str() {
        Ok(s) => match set_file_caps(Path::new(s), caps) {
            Ok(_) => 0,
            Err(e) => e as i32,
        },
        Err(_) => CapError::Internal as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_file_remove(path: *const c_char) -> i32 {
    if path.is_null() { return CapError::InvalidSet as i32; }
    let c_str = unsafe { CStr::from_ptr(path) };
    match c_str.to_str() {
        Ok(s) => match remove_file_caps(Path::new(s)) {
            Ok(_) => 0,
            Err(e) => e as i32,
        },
        Err(_) => CapError::Internal as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_template_load(name: *const c_char) -> *mut CapSetWrapper {
    if name.is_null() { return std::ptr::null_mut(); }
    let c_str = unsafe { CStr::from_ptr(name) };
    match c_str.to_str() {
        Ok(s) => match template_load(s) {
            Ok(c) => Box::into_raw(Box::new(c)),
            Err(_) => std::ptr::null_mut(),
        },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn cap_set_apply_effective(ptr: *const CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.apply_type(CapSetType::Effective) {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_apply_permitted(ptr: *const CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.apply_type(CapSetType::Permitted) {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_apply_inheritable(ptr: *const CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.apply_type(CapSetType::Inheritable) {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_set_apply_ambient(ptr: *const CapSetWrapper) -> i32 {
    if ptr.is_null() { return CapError::InvalidSet as i32; }
    let caps = unsafe { &*ptr };
    match caps.apply_type(CapSetType::Ambient) {
        Ok(_) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn cap_drop_all() -> i32 {
    if let Ok(c) = CapSetWrapper::new() {
        // Empty set
        match c.apply() {
            Ok(_) => 0,
            Err(e) => e as i32,
        }
    } else {
        CapError::Internal as i32
    }
}

#[no_mangle]
pub extern "C" fn cap_drop_all_except(ptr: *const CapSetWrapper) -> i32 {
    // This is equivalent to applying the set as the only capabilities
    cap_set_apply(ptr)
}

#[no_mangle]
pub extern "C" fn cap_get_current() -> *mut CapSetWrapper {
    match get_current_permitted() {
        Ok(c) => Box::into_raw(Box::new(c)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn cap_get_proc(pid: i32) -> *mut CapSetWrapper {
    match get_pid_permitted(pid) {
        Ok(c) => Box::into_raw(Box::new(c)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn cap_is_supported(capability: u8) -> i32 {
    match num_to_cap_value(capability) {
        Some(cap) => if is_supported(cap) { 1 } else { 0 },
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn cap_to_name(capability: u8) -> *const c_char {
    match num_to_cap_value(capability) {
        Some(cap) => {
             // cap.name() returns &'static str.
             // We can technically cast this to *const c_char if it's null-terminated.
             // But Rust strings are NOT null terminated.
             // We need to return a pointer to a C string.
             // Since cap.name() returns string literals, we can have a static map or just match again to return C literals.
             // Or simpler, let's use a static CStr lookup or similar.
             // Actually, the easiest way safely is to not rely on unsafe string casting if not null-terminated.
             // Let's create a helper that returns CString or C-compatible static strings.
             match cap {
                 CapValue::Chown => "cap_chown\0".as_ptr() as *const c_char,
                 CapValue::DacOverride => "cap_dac_override\0".as_ptr() as *const c_char,
                 CapValue::DacReadSearch => "cap_dac_read_search\0".as_ptr() as *const c_char,
                 CapValue::Fowner => "cap_fowner\0".as_ptr() as *const c_char,
                 CapValue::Fsetid => "cap_fsetid\0".as_ptr() as *const c_char,
                 CapValue::Kill => "cap_kill\0".as_ptr() as *const c_char,
                 CapValue::Setgid => "cap_setgid\0".as_ptr() as *const c_char,
                 CapValue::Setuid => "cap_setuid\0".as_ptr() as *const c_char,
                 CapValue::Setpcap => "cap_setpcap\0".as_ptr() as *const c_char,
                 CapValue::LinuxImmutable => "cap_linux_immutable\0".as_ptr() as *const c_char,
                 CapValue::NetBindService => "cap_net_bind_service\0".as_ptr() as *const c_char,
                 CapValue::NetBroadcast => "cap_net_broadcast\0".as_ptr() as *const c_char,
                 CapValue::NetAdmin => "cap_net_admin\0".as_ptr() as *const c_char,
                 CapValue::NetRaw => "cap_net_raw\0".as_ptr() as *const c_char,
                 CapValue::IpcLock => "cap_ipc_lock\0".as_ptr() as *const c_char,
                 CapValue::IpcOwner => "cap_ipc_owner\0".as_ptr() as *const c_char,
                 CapValue::SysModule => "cap_sys_module\0".as_ptr() as *const c_char,
                 CapValue::SysRawio => "cap_sys_rawio\0".as_ptr() as *const c_char,
                 CapValue::SysChroot => "cap_sys_chroot\0".as_ptr() as *const c_char,
                 CapValue::SysPtrace => "cap_sys_ptrace\0".as_ptr() as *const c_char,
                 CapValue::SysPacct => "cap_sys_pacct\0".as_ptr() as *const c_char,
                 CapValue::SysAdmin => "cap_sys_admin\0".as_ptr() as *const c_char,
                 CapValue::SysBoot => "cap_sys_boot\0".as_ptr() as *const c_char,
                 CapValue::SysNice => "cap_sys_nice\0".as_ptr() as *const c_char,
                 CapValue::SysResource => "cap_sys_resource\0".as_ptr() as *const c_char,
                 CapValue::SysTime => "cap_sys_time\0".as_ptr() as *const c_char,
                 CapValue::SysTtyConfig => "cap_sys_tty_config\0".as_ptr() as *const c_char,
                 CapValue::Mknod => "cap_mknod\0".as_ptr() as *const c_char,
                 CapValue::Lease => "cap_lease\0".as_ptr() as *const c_char,
                 CapValue::AuditWrite => "cap_audit_write\0".as_ptr() as *const c_char,
                 CapValue::AuditControl => "cap_audit_control\0".as_ptr() as *const c_char,
                 CapValue::Setfcap => "cap_setfcap\0".as_ptr() as *const c_char,
                 CapValue::MacOverride => "cap_mac_override\0".as_ptr() as *const c_char,
                 CapValue::MacAdmin => "cap_mac_admin\0".as_ptr() as *const c_char,
                 CapValue::Syslog => "cap_syslog\0".as_ptr() as *const c_char,
                 CapValue::WakeAlarm => "cap_wake_alarm\0".as_ptr() as *const c_char,
                 CapValue::BlockSuspend => "cap_block_suspend\0".as_ptr() as *const c_char,
                 CapValue::AuditRead => "cap_audit_read\0".as_ptr() as *const c_char,
                 CapValue::Perfmon => "cap_perfmon\0".as_ptr() as *const c_char,
                 CapValue::Bpf => "cap_bpf\0".as_ptr() as *const c_char,
                 CapValue::CheckpointRestore => "cap_checkpoint_restore\0".as_ptr() as *const c_char,
             }
        },
        None => std::ptr::null(),
    }
}

#[no_mangle]
pub extern "C" fn cap_from_name(name: *const c_char) -> i32 {
    if name.is_null() { return -1; }
    let c_str = unsafe { CStr::from_ptr(name) };
    match c_str.to_str() {
        Ok(s) => match from_name(s) {
            Some(cap) => cap as u8 as i32,
            None => -1,
        },
        Err(_) => -1,
    }
}

fn num_to_cap_value(num: u8) -> Option<CapValue> {
    if num > 40 { return None; }
    unsafe { std::mem::transmute(num) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cap_set_creation() {
        let result = CapSetWrapper::new();
        assert!(result.is_ok());
    }

    #[test]
    fn test_cap_operations() {
        let caps = CapSetWrapper::new().expect("Failed to create cap set");
        assert!(caps.add(CapValue::NetBindService).is_ok());
        assert!(caps.has(CapValue::NetBindService));
        assert!(caps.remove(CapValue::NetBindService).is_ok());
        assert!(!caps.has(CapValue::NetBindService));
    }

    #[test]
    fn test_cap_templates() {
        let web_server_caps = template_load("web-server");
        assert!(web_server_caps.is_ok());
        let caps = web_server_caps.unwrap();
        assert!(caps.has(CapValue::NetBindService));
    }
    
    #[test]
    fn test_securebits_get() {
        let _ = get_securebits();
    }

    #[test]
    fn test_name_conversion() {
        let cap = CapValue::NetBindService;
        let name = cap.name();
        assert_eq!(name, "cap_net_bind_service");
        
        let from = from_name("cap_net_bind_service");
        assert_eq!(from, Some(CapValue::NetBindService));
        
        let from_short = from_name("net_bind_service");
        assert_eq!(from_short, Some(CapValue::NetBindService));
        
        let from_invalid = from_name("invalid_cap");
        assert_eq!(from_invalid, None);
    }
    
    #[test]
    fn test_is_supported() {
        // Just check it doesn't crash
        let _ = is_supported(CapValue::Chown);
    }
    
    #[test]
    fn test_get_current() {
        // Should succeed even if unprivileged (just returns what we have)
        let caps = get_current_permitted();
        assert!(caps.is_ok());
    }
}

