#![no_std]
#![no_main]
#![allow(non_snake_case)]
#![allow(non_camel_case_types)]
#![allow(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;

mod intrinsics;
mod utils;

use crate::utils::{obf_str, obf_wstr};

type FnGetStdHandle = unsafe extern "system" fn(u32) -> *mut c_void;
type FnWriteFile =
    unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut u32, *mut c_void) -> i32;
type FnLoadLibraryA = unsafe extern "system" fn(*const u8) -> *mut c_void;
type FnMessageBoxA = unsafe extern "system" fn(*mut c_void, *const u8, *const u8, u32) -> i32;
type FnMessageBoxW = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> i32;
type FnGetCurrentProcessId = unsafe extern "system" fn() -> u32;

const KERNEL32_HASH: u32 = jenkins_hash_str(b"KERNEL32.DLL");
const MESSAGEBOXAHASH: u32 = jenkins_hash_str(b"MessageBoxA");
const MESSAGEBOXWHASH: u32 = jenkins_hash_str(b"MessageBoxW");
const GETSTDHANDLE_HASH: u32 = jenkins_hash_str(b"GetStdHandle");
const WRITEFILE_HASH: u32 = jenkins_hash_str(b"WriteFile");
const LOADLIBRARYA_HASH: u32 = jenkins_hash_str(b"LoadLibraryA");
const GETCURRENTPROCESSID_HASH: u32 = jenkins_hash_str(b"GetCurrentProcessId");

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

const fn jenkins_hash_str(s: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    let mut i = 0;
    while i < s.len() {
        hash = hash.wrapping_add(s[i] as u32);
        hash = hash.wrapping_add(hash << 10);
        hash ^= hash >> 6;
        i += 1;
    }
    hash = hash.wrapping_add(hash << 3);
    hash ^= hash >> 11;
    hash = hash.wrapping_add(hash << 15);
    hash
}

fn jenkins_hash(data: *const u8, uppercase: bool) -> u32 {
    let mut hash: u32 = 0;
    let mut i = 0;
    unsafe {
        while *data.add(i) != 0 {
            let mut c = *data.add(i);
            if uppercase && c >= b'a' && c <= b'z' {
                c -= 0x20;
            }
            hash = hash.wrapping_add(c as u32);
            hash = hash.wrapping_add(hash << 10);
            hash ^= hash >> 6;
            i += 1;
        }
    }
    hash = hash.wrapping_add(hash << 3);
    hash ^= hash >> 11;
    hash = hash.wrapping_add(hash << 15);
    hash
}

unsafe fn get_peb() -> *mut u8 {
    let peb: *mut u8;
    core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(pure, nomem, nostack));
    peb
}

unsafe fn get_module_by_hash(hash: u32) -> *mut u8 {
    let peb = get_peb();
    let ldr = *((peb as usize + 0x18) as *const usize);
    let mut list_entry = *((ldr + 0x20) as *const usize) as *mut usize;

    while !list_entry.is_null() {
        let base_addr = *(list_entry.add(4)) as *mut u8;
        if base_addr.is_null() {
            break;
        }
        let buffer = *(list_entry.add(10)) as *const u16;
        let length = *(list_entry.add(9)) as u16;

        let mut ascii_name = [0u8; 256];
        let len = (length as usize / 2).min(255);
        for i in 0..len {
            ascii_name[i] = *buffer.add(i) as u8;
        }
        ascii_name[len] = 0;

        if jenkins_hash(ascii_name.as_ptr(), true) == hash {
            return base_addr;
        }
        list_entry = *list_entry as *mut usize;
    }
    ptr::null_mut()
}

unsafe fn get_func_by_hash(module: *mut u8, hash: u32) -> *mut c_void {
    if module.is_null() {
        return ptr::null_mut();
    }
    let dos_header = module as *const u16;
    if *dos_header != 0x5A4D {
        return ptr::null_mut();
    }
    let e_lfanew = *(module.add(0x3C) as *const i32) as usize;
    let nt_headers = module.add(e_lfanew);
    let exp_dir_va = *(nt_headers.add(0x88) as *const u32) as usize;
    if exp_dir_va == 0 {
        return ptr::null_mut();
    }
    let exp_dir_size = *(nt_headers.add(0x8C) as *const u32) as usize;

    let exp_dir = module.add(exp_dir_va);
    let num_names = *(exp_dir.add(0x18) as *const u32) as usize;
    let rva_funcs = module.add(*(exp_dir.add(0x1C) as *const u32) as usize) as *const u32;
    let rva_names = module.add(*(exp_dir.add(0x20) as *const u32) as usize) as *const u32;
    let rva_ords = module.add(*(exp_dir.add(0x24) as *const u32) as usize) as *const u16;

    for i in 0..num_names {
        let func_name = module.add(*rva_names.add(i) as usize);
        if jenkins_hash(func_name, false) == hash {
            let ordinal = *rva_ords.add(i) as usize;
            let func_rva = *rva_funcs.add(ordinal) as usize;
            // Forwarded export: RVA points inside the export directory itself
            if func_rva >= exp_dir_va && func_rva < exp_dir_va + exp_dir_size {
                return resolve_forward(module.add(func_rva));
            }
            return module.add(func_rva) as *mut c_void;
        }
    }
    ptr::null_mut()
}

unsafe fn resolve_forward(fwd_str: *mut u8) -> *mut c_void {
    // fwd_str = "DLLNAME.FuncName\0"
    let mut dot = 0usize;
    while *fwd_str.add(dot) != 0 {
        if *fwd_str.add(dot) == b'.' { break; }
        dot += 1;
    }
    if *fwd_str.add(dot) != b'.' || dot == 0 {
        return ptr::null_mut();
    }

    let mut dll_name = [0u8; 256];
    if dot + 4 >= 255 { return ptr::null_mut(); }
    for i in 0..dot {
        let c = *fwd_str.add(i);
        dll_name[i] = if c >= b'a' && c <= b'z' { c - 0x20 } else { c };
    }
    dll_name[dot] = b'.';
    dll_name[dot + 1] = b'D';
    dll_name[dot + 2] = b'L';
    dll_name[dot + 3] = b'L';
    dll_name[dot + 4] = 0;

    let dll_hash = jenkins_hash(dll_name.as_ptr(), true);
    let target_module = get_module_by_hash(dll_hash);
    if target_module.is_null() {
        return ptr::null_mut();
    }

    let target_name = fwd_str.add(dot + 1);
    let target_hash = jenkins_hash(target_name, false);
    get_func_by_hash(target_module, target_hash)
}

fn write_u32_decimal(buf: &mut [u8], val: u32) -> usize {
    if val == 0 {
        if !buf.is_empty() { buf[0] = b'0'; }
        return 1;
    }
    let mut tmp = [0u8; 10];
    let mut v = val;
    let mut tl = 0usize;
    while v > 0 {
        tmp[tl] = b'0' + (v % 10) as u8;
        tl += 1;
        v /= 10;
    }
    let mut lo = 0;
    let mut hi = tl.saturating_sub(1);
    while lo < hi {
        tmp.swap(lo, hi);
        lo += 1;
        hi -= 1;
    }
    let n = if tl > buf.len() { buf.len() } else { tl };
    buf[..n].copy_from_slice(&tmp[..n]);
    n
}

#[unsafe(link_section = ".text")]
static B64_TABLE: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8], out: &mut [u8]) -> usize {
    let cap = out.len();
    let mut o = 0;
    let mut i = 0;
    let len = input.len();
    while i + 2 < len {
        if o + 4 > cap { break; }
        let (a, b, c) = (input[i] as u32, input[i+1] as u32, input[i+2] as u32);
        let triple = (a << 16) | (b << 8) | c;
        out[o]   = B64_TABLE[((triple >> 18) & 0x3F) as usize];
        out[o+1] = B64_TABLE[((triple >> 12) & 0x3F) as usize];
        out[o+2] = B64_TABLE[((triple >> 6)  & 0x3F) as usize];
        out[o+3] = B64_TABLE[(triple         & 0x3F) as usize];
        i += 3;
        o += 4;
    }
    let rem = len - i;
    if rem == 1 && o + 4 <= cap {
        let a = input[i] as u32;
        out[o]   = B64_TABLE[(a >> 2) as usize];
        out[o+1] = B64_TABLE[((a & 0x3) << 4) as usize];
        out[o+2] = b'=';
        out[o+3] = b'=';
        o += 4;
    } else if rem == 2 && o + 4 <= cap {
        let (a, b) = (input[i] as u32, input[i+1] as u32);
        out[o]   = B64_TABLE[(a >> 2) as usize];
        out[o+1] = B64_TABLE[((a & 0x3) << 4 | b >> 4) as usize];
        out[o+2] = B64_TABLE[((b & 0xF) << 2) as usize];
        out[o+3] = b'=';
        o += 4;
    }
    o
}

fn b64_val(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0,
    }
}

fn base64_decode(input: &[u8], input_len: usize, out: &mut [u8]) -> usize {
    let cap = out.len();
    let mut o = 0;
    let mut i = 0;
    let len = input_len;
    while i + 3 < len {
        if o + 3 > cap { break; }
        let a = b64_val(input[i]);
        let b = b64_val(input[i + 1]);
        let c_char = input[i + 2];
        let d_char = input[i + 3];
        out[o] = (a << 2) | (b >> 4);
        o += 1;
        if c_char != b'=' {
            out[o] = (b << 4) | (b64_val(c_char) >> 2);
            o += 1;
            if d_char != b'=' {
                out[o] = (b64_val(c_char) << 6) | b64_val(d_char);
                o += 1;
            }
        }
        i += 4;
    }
    o
}

unsafe fn print_stdout(std_out: *mut c_void, write_file: FnWriteFile, msg: &[u8]) {
    let mut written = 0;
    write_file(
        std_out,
        msg.as_ptr(),
        msg.len() as u32,
        &mut written,
        ptr::null_mut(),
    );
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _main() -> u32 {
    let kernel32 = get_module_by_hash(KERNEL32_HASH);
    let get_std_handle: FnGetStdHandle =
        core::mem::transmute(get_func_by_hash(kernel32, GETSTDHANDLE_HASH));
    let write_file: FnWriteFile = core::mem::transmute(get_func_by_hash(kernel32, WRITEFILE_HASH));
    let std_out = get_std_handle(0xFFFFFFF5);

    let hello_msg = obf_str!(b"Hello world!\r\n");
    print_stdout(std_out, write_file, &hello_msg);

    // Demo: base64 round-trip printed to stdout
    let secret = obf_str!(b"PIC shellcode");
    let mut b64_buf = [0u8; 64];
    let b64_len = base64_encode(&secret, &mut b64_buf);
    let b64_msg = obf_str!(b"base64: ");
    print_stdout(std_out, write_file, &b64_msg);
    print_stdout(std_out, write_file, &b64_buf[..b64_len]);
    let newline = obf_str!(b"\r\n");
    print_stdout(std_out, write_file, &newline);

    let mut decoded = [0u8; 64];
    let dec_len = base64_decode(&b64_buf, b64_len, &mut decoded);
    let dec_msg = obf_str!(b"decoded: ");
    print_stdout(std_out, write_file, &dec_msg);
    print_stdout(std_out, write_file, &decoded[..dec_len]);
    print_stdout(std_out, write_file, &newline);

    // Demo: GetCurrentProcessId + write_u32_decimal for the MessageBox body
    let get_pid: FnGetCurrentProcessId =
        core::mem::transmute(get_func_by_hash(kernel32, GETCURRENTPROCESSID_HASH));
    let pid = get_pid();

    let load_library: FnLoadLibraryA =
        core::mem::transmute(get_func_by_hash(kernel32, LOADLIBRARYA_HASH));
    let user32_name = obf_str!(b"user32.dll\0");
    let user32 = load_library(user32_name.as_ptr());

    // MessageBoxA with PID in the body
    let message_box: FnMessageBoxA =
        core::mem::transmute(get_func_by_hash(user32 as _, MESSAGEBOXAHASH));
    let prefix = obf_str!(b"PID: ");
    let mut body = [0u8; 32];
    body[..prefix.len()].copy_from_slice(&prefix);
    let pid_len = write_u32_decimal(&mut body[prefix.len()..], pid);
    body[prefix.len() + pid_len] = 0;
    let msg_title = obf_str!(b"PIC\0");
    message_box(ptr::null_mut(), body.as_ptr(), msg_title.as_ptr(), 0);

    // MessageBoxW — wide string demo
    let message_box_w: FnMessageBoxW =
        core::mem::transmute(get_func_by_hash(user32 as _, MESSAGEBOXWHASH));
    let w_title = obf_wstr!(&[0x50, 0x49, 0x43, 0x57, 0x00]); // "PICW\0"
    let w_body = obf_wstr!(&[0x48, 0x65, 0x79, 0x21, 0x00]);  // "Hey!\0"
    message_box_w(ptr::null_mut(), w_body.as_ptr(), w_title.as_ptr(), 0);

    0
}
