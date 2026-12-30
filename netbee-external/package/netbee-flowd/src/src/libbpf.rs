// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// Zero-crate libbpf FFI wrapper for loading flowd_tc.bpf.o, attaching TC clsact
// ingress/egress classifiers, and reading/updating Per-CPU & Hash BPF maps.

#![cfg_attr(test, allow(dead_code, unused_imports))]

use crate::types::{DeviceCounters, DeviceKey, DevicePolicy, EngineConfig, FlowKey, FlowMeta};
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::mem::{size_of, zeroed};
use std::ptr;

#[repr(C)]
struct BpfObject {
    _private: [u8; 0],
}

#[repr(C)]
struct BpfProgram {
    _private: [u8; 0],
}

#[repr(C)]
struct BpfMap {
    _private: [u8; 0],
}

const BPF_TC_INGRESS: c_uint = 1;
const BPF_TC_EGRESS: c_uint = 2;
const BPF_TC_F_REPLACE: c_uint = 1;
const BPF_ANY: u64 = 0;

// Fixed TC handles/priorities so restarts atomically replace our own filters without touching others
const TC_PRIORITY: u32 = 10;
const TC_HANDLE_INGRESS: u32 = 1;
const TC_HANDLE_EGRESS: u32 = 2;

// Matches `struct bpf_tc_hook` in libbpf 1.6.2 (32 bytes, zero implicit padding).
#[repr(C)]
struct BpfTcHook {
    sz: usize,
    ifindex: c_int,
    attach_point: c_uint,
    parent: u32,
    handle: u32,
    qdisc: *const c_char,
}

impl BpfTcHook {
    fn new(ifindex: c_int, attach_point: c_uint) -> Self {
        // Zero-initialize all bytes so libbpf's OPTS_VALID (`libbpf_is_mem_zeroed`)
        // never observes uninitialized stack/padding bytes across FFI.
        let mut h: Self = unsafe { std::mem::zeroed() };
        h.sz = size_of::<Self>();
        h.ifindex = ifindex;
        h.attach_point = attach_point;
        h
    }
}

// Matches `struct bpf_tc_opts` in libbpf 1.6.2 (32 bytes, explicit zeroed tail pad).
#[repr(C)]
struct BpfTcOpts {
    sz: usize,
    prog_fd: c_int,
    flags: u32,
    prog_id: u32,
    handle: u32,
    priority: u32,
    _pad: u32,
}

impl BpfTcOpts {
    fn new(prog_fd: c_int, flags: u32, handle: u32, priority: u32) -> Self {
        let mut o: Self = unsafe { std::mem::zeroed() };
        o.sz = size_of::<Self>();
        o.prog_fd = prog_fd;
        o.flags = flags;
        o.handle = handle;
        o.priority = priority;
        o
    }
}

#[cfg(not(test))]
extern "C" {
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn libbpf_num_possible_cpus() -> c_int;
    fn bpf_object__open_file(path: *const c_char, opts: *const c_void) -> *mut BpfObject;
    fn bpf_object__load(obj: *mut BpfObject) -> c_int;
    fn bpf_object__close(obj: *mut BpfObject);
    fn bpf_object__find_program_by_name(obj: *const BpfObject, name: *const c_char) -> *mut BpfProgram;
    fn bpf_object__find_map_by_name(obj: *const BpfObject, name: *const c_char) -> *mut BpfMap;
    fn bpf_program__fd(prog: *const BpfProgram) -> c_int;
    fn bpf_map__fd(map: *const BpfMap) -> c_int;
    fn bpf_tc_hook_create(hook: *mut BpfTcHook) -> c_int;
    fn bpf_tc_attach(hook: *const BpfTcHook, opts: *mut BpfTcOpts) -> c_int;
    fn bpf_tc_detach(hook: *const BpfTcHook, opts: *const BpfTcOpts) -> c_int;
    fn bpf_map_lookup_elem(fd: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    fn bpf_map_update_elem(fd: c_int, key: *const c_void, value: *const c_void, flags: u64) -> c_int;
    fn bpf_map_delete_elem(fd: c_int, key: *const c_void) -> c_int;
    fn bpf_map_get_next_key(fd: c_int, key: *const c_void, next_key: *mut c_void) -> c_int;
}

pub struct BpfEngine {
    #[cfg(not(test))]
    obj: *mut BpfObject,
    ifindex: c_int,
    num_cpus: usize,
    fd_device_stats: c_int,
    fd_flow_state: c_int,
    fd_device_policy: c_int,
    fd_engine_config: c_int,
    attached_ingress: bool,
    attached_egress: bool,
}

// Safety: BpfEngine is shared via Arc<BpfEngine>. All runtime map operations
// (`bpf_map_lookup_elem`, `bpf_map_update_elem`, `bpf_map_delete_elem`,
// `bpf_map_get_next_key`) are kernel-synchronized syscalls on immutable fds, and
// `obj` is closed exclusively in Drop when the last Arc reference is released.
unsafe impl Send for BpfEngine {}
unsafe impl Sync for BpfEngine {}

impl BpfEngine {
    #[cfg(not(test))]
    pub fn load_and_attach(iface: &str, bpf_obj_path: &str) -> Result<Self, String> {
        let c_iface = CString::new(iface).map_err(|_| "invalid interface name".to_string())?;
        let ifindex = unsafe { if_nametoindex(c_iface.as_ptr()) } as c_int;
        if ifindex <= 0 {
            return Err(format!("interface '{}' not found", iface));
        }

        let ncpus = unsafe { libbpf_num_possible_cpus() };
        if ncpus <= 0 {
            return Err(format!("libbpf_num_possible_cpus failed: {}", ncpus));
        }

        let c_path = CString::new(bpf_obj_path).map_err(|_| "invalid bpf path".to_string())?;
        let obj = unsafe { bpf_object__open_file(c_path.as_ptr(), ptr::null()) };
        if obj.is_null() {
            return Err(format!("bpf_object__open_file failed for '{}'", bpf_obj_path));
        }

        let load_rc = unsafe { bpf_object__load(obj) };
        if load_rc != 0 {
            unsafe { bpf_object__close(obj) };
            return Err(format!("bpf_object__load failed: errno {}", -load_rc));
        }

        let find_map = |name: &str| -> Result<c_int, String> {
            let cname = CString::new(name).map_err(|_| format!("invalid eBPF map name '{}'", name))?;
            let m = unsafe { bpf_object__find_map_by_name(obj, cname.as_ptr()) };
            if m.is_null() {
                return Err(format!("eBPF map '{}' not found", name));
            }
            let fd = unsafe { bpf_map__fd(m) };
            if fd < 0 {
                return Err(format!("invalid fd for map '{}'", name));
            }
            Ok(fd)
        };

        let find_prog = |name: &str| -> Result<c_int, String> {
            let cname = CString::new(name).map_err(|_| format!("invalid eBPF program name '{}'", name))?;
            let p = unsafe { bpf_object__find_program_by_name(obj, cname.as_ptr()) };
            if p.is_null() {
                return Err(format!("eBPF program '{}' not found", name));
            }
            let fd = unsafe { bpf_program__fd(p) };
            if fd < 0 {
                return Err(format!("invalid fd for program '{}'", name));
            }
            Ok(fd)
        };

        let fd_device_stats = match find_map("device_stats") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };
        let fd_flow_state = match find_map("flow_state") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };
        let fd_device_policy = match find_map("device_policy_map") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };
        let fd_engine_config = match find_map("engine_config_map") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };

        let prog_in = match find_prog("netbee_lan_ingress") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };
        let prog_out = match find_prog("netbee_lan_egress") {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { bpf_object__close(obj) };
                return Err(e);
            }
        };

        let mut engine = Self {
            obj,
            ifindex,
            num_cpus: ncpus as usize,
            fd_device_stats,
            fd_flow_state,
            fd_device_policy,
            fd_engine_config,
            attached_ingress: false,
            attached_egress: false,
        };

        // Ensure clsact qdisc exists on LAN interface (-EEXIST = -17 is expected and harmless)
        let mut hook = BpfTcHook::new(ifindex, BPF_TC_INGRESS);
        let rc_create = unsafe { bpf_tc_hook_create(&mut hook) };
        if rc_create != 0 && rc_create != -17 {
            return Err(format!("bpf_tc_hook_create failed: {}", rc_create));
        }

        let mut opts_in = BpfTcOpts::new(prog_in, BPF_TC_F_REPLACE, TC_HANDLE_INGRESS, TC_PRIORITY);
        let rc_in = unsafe { bpf_tc_attach(&hook, &mut opts_in) };
        if rc_in != 0 {
            return Err(format!("bpf_tc_attach ingress failed: {}", rc_in));
        }
        engine.attached_ingress = true;

        hook.attach_point = BPF_TC_EGRESS;
        let mut opts_out = BpfTcOpts::new(prog_out, BPF_TC_F_REPLACE, TC_HANDLE_EGRESS, TC_PRIORITY);
        let rc_out = unsafe { bpf_tc_attach(&hook, &mut opts_out) };
        if rc_out != 0 {
            return Err(format!("bpf_tc_attach egress failed: {}", rc_out));
        }
        engine.attached_egress = true;

        engine.set_config(&EngineConfig::default())?;
        Ok(engine)
    }

    #[cfg(not(test))]
    pub fn set_config(&self, cfg: &EngineConfig) -> Result<(), String> {
        let key: u32 = 0;
        let rc = unsafe {
            bpf_map_update_elem(
                self.fd_engine_config,
                &key as *const u32 as *const c_void,
                cfg as *const EngineConfig as *const c_void,
                BPF_ANY,
            )
        };
        if rc != 0 {
            return Err(format!("update engine_config_map failed: {}", rc));
        }
        Ok(())
    }

    #[cfg(not(test))]
    pub fn set_device_policy(&self, key: &DeviceKey, pol: Option<&DevicePolicy>) -> Result<(), String> {
        let rc = match pol {
            Some(p) => unsafe {
                bpf_map_update_elem(
                    self.fd_device_policy,
                    key as *const DeviceKey as *const c_void,
                    p as *const DevicePolicy as *const c_void,
                    BPF_ANY,
                )
            },
            None => {
                let r = unsafe { bpf_map_delete_elem(self.fd_device_policy, key as *const DeviceKey as *const c_void) };
                // ENOENT (-2) when deleting absent key is harmless
                if r == -2 { 0 } else { r }
            }
        };
        if rc != 0 {
            return Err(format!("update device_policy_map failed: {}", rc));
        }
        Ok(())
    }

    #[cfg(not(test))]
    pub fn read_device_stats(&self) -> Vec<(DeviceKey, DeviceCounters)> {
        let mut out = Vec::new();
        let mut prev_key: DeviceKey = unsafe { zeroed() };
        let mut next_key: DeviceKey = unsafe { zeroed() };
        let mut has_prev = false;
        let mut percpu = vec![DeviceCounters::default(); self.num_cpus];

        for _ in 0..512 {
            let key_ptr = if has_prev {
                &prev_key as *const DeviceKey as *const c_void
            } else {
                ptr::null()
            };
            let rc = unsafe {
                bpf_map_get_next_key(
                    self.fd_device_stats,
                    key_ptr,
                    &mut next_key as *mut DeviceKey as *mut c_void,
                )
            };
            if rc != 0 {
                break;
            }
            for item in &mut percpu {
                *item = DeviceCounters::default();
            }
            let lrc = unsafe {
                bpf_map_lookup_elem(
                    self.fd_device_stats,
                    &next_key as *const DeviceKey as *const c_void,
                    percpu.as_mut_ptr() as *mut c_void,
                )
            };
            if lrc == 0 {
                let mut sum = DeviceCounters::default();
                for c in &percpu {
                    sum.accumulate(c);
                }
                out.push((next_key, sum));
            }
            prev_key = next_key;
            has_prev = true;
        }
        out
    }

    #[cfg(not(test))]
    pub fn read_flows(&self, max_scan: usize) -> Vec<(FlowKey, FlowMeta)> {
        let mut out = Vec::new();
        let mut prev_key: FlowKey = unsafe { zeroed() };
        let mut next_key: FlowKey = unsafe { zeroed() };
        let mut has_prev = false;

        for _ in 0..max_scan {
            let key_ptr = if has_prev {
                &prev_key as *const FlowKey as *const c_void
            } else {
                ptr::null()
            };
            let rc = unsafe {
                bpf_map_get_next_key(
                    self.fd_flow_state,
                    key_ptr,
                    &mut next_key as *mut FlowKey as *mut c_void,
                )
            };
            if rc != 0 {
                break;
            }
            let mut val = FlowMeta::default();
            let lrc = unsafe {
                bpf_map_lookup_elem(
                    self.fd_flow_state,
                    &next_key as *const FlowKey as *const c_void,
                    &mut val as *mut FlowMeta as *mut c_void,
                )
            };
            if lrc == 0 {
                out.push((next_key, val));
            }
            prev_key = next_key;
            has_prev = true;
        }
        out
    }

    pub fn is_attached(&self) -> bool {
        self.attached_ingress && self.attached_egress
    }
}

impl Drop for BpfEngine {
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            if self.attached_ingress {
                let hook = BpfTcHook::new(self.ifindex, BPF_TC_INGRESS);
                let opts = BpfTcOpts::new(0, 0, TC_HANDLE_INGRESS, TC_PRIORITY);
                let rc = bpf_tc_detach(&hook, &opts);
                if rc != 0 && rc != -2 {
                    eprintln!("netbee-flowd: bpf_tc_detach ingress failed: {}", rc);
                }
            }
            if self.attached_egress {
                let hook = BpfTcHook::new(self.ifindex, BPF_TC_EGRESS);
                let opts = BpfTcOpts::new(0, 0, TC_HANDLE_EGRESS, TC_PRIORITY);
                let rc = bpf_tc_detach(&hook, &opts);
                if rc != 0 && rc != -2 {
                    eprintln!("netbee-flowd: bpf_tc_detach egress failed: {}", rc);
                }
            }
            if !self.obj.is_null() {
                bpf_object__close(self.obj);
                self.obj = ptr::null_mut();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_opts_and_hook_match_libbpf_1_6_abi_with_zeroed_tail_padding() {
        assert_eq!(size_of::<BpfTcHook>(), 32);
        assert_eq!(size_of::<BpfTcOpts>(), 32);

        let hook = BpfTcHook::new(2, BPF_TC_INGRESS);
        assert_eq!(hook.sz, 32);
        assert_eq!(hook.ifindex, 2);
        assert_eq!(hook.attach_point, BPF_TC_INGRESS);
        assert_eq!(hook.parent, 0);
        assert_eq!(hook.handle, 0);
        assert!(hook.qdisc.is_null());

        let opts = BpfTcOpts::new(7, BPF_TC_F_REPLACE, TC_HANDLE_INGRESS, TC_PRIORITY);
        let raw = unsafe {
            std::slice::from_raw_parts((&opts as *const BpfTcOpts) as *const u8, size_of::<BpfTcOpts>())
        };
        assert_eq!(opts.sz, 32);
        assert_eq!(opts._pad, 0);
        // libbpf OPTS_VALID verifies bytes [28..32] are strictly zero.
        assert_eq!(&raw[28..32], &[0u8; 4]);
    }
}
