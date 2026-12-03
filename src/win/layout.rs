//! Field offsets of the user-mode Windows structures Wine maintains.
//!
//! Wine lays these out exactly like Windows does (`include/winternl.h`), so the
//! offsets below match the documented 32-bit and 64-bit layouts.

use crate::mem::Bitness;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    // PEB
    pub peb_being_debugged: usize,
    pub peb_image_base: usize,
    pub peb_ldr: usize,
    pub peb_process_parameters: usize,
    pub peb_process_heap: usize,
    pub peb_number_of_processors: usize,
    pub peb_nt_global_flag: usize,
    pub peb_os_major: usize,
    pub peb_os_minor: usize,
    pub peb_os_build: usize,
    pub peb_os_platform_id: usize,
    pub peb_session_id: usize,
    pub peb_read_size: usize,

    // PEB_LDR_DATA
    pub ldr_size: u32,
    pub ldr_in_load_order: usize,

    // LDR_DATA_TABLE_ENTRY
    pub entry_dll_base: usize,
    pub entry_entry_point: usize,
    pub entry_size_of_image: usize,
    pub entry_full_name: usize,
    pub entry_base_name: usize,
    pub entry_flags: usize,
    pub entry_load_count: usize,
    pub entry_tls_index: usize,
    pub entry_read_size: usize,

    // RTL_USER_PROCESS_PARAMETERS
    pub params_current_directory: usize,
    pub params_dll_path: usize,
    pub params_image_path: usize,
    pub params_command_line: usize,
    pub params_environment: usize,
    pub params_window_title: usize,
    pub params_desktop_info: usize,
    pub params_environment_size: usize,
    pub params_read_size: usize,

    // TEB
    pub teb_stack_base: usize,
    pub teb_stack_limit: usize,
    pub teb_self: usize,
    pub teb_client_id: usize,
    pub teb_tls_pointer: usize,
    pub teb_peb: usize,
    pub teb_last_error: usize,
    pub teb_read_size: usize,
}

pub(crate) const LAYOUT64: Layout = Layout {
    peb_being_debugged: 0x02,
    peb_image_base: 0x10,
    peb_ldr: 0x18,
    peb_process_parameters: 0x20,
    peb_process_heap: 0x30,
    peb_number_of_processors: 0xb8,
    peb_nt_global_flag: 0xbc,
    peb_os_major: 0x118,
    peb_os_minor: 0x11c,
    peb_os_build: 0x120,
    peb_os_platform_id: 0x124,
    peb_session_id: 0x2c0,
    peb_read_size: 0x2c8,

    ldr_size: 0x58,
    ldr_in_load_order: 0x10,

    entry_dll_base: 0x30,
    entry_entry_point: 0x38,
    entry_size_of_image: 0x40,
    entry_full_name: 0x48,
    entry_base_name: 0x58,
    entry_flags: 0x68,
    entry_load_count: 0x6c,
    entry_tls_index: 0x6e,
    entry_read_size: 0x70,

    params_current_directory: 0x38,
    params_dll_path: 0x50,
    params_image_path: 0x60,
    params_command_line: 0x70,
    params_environment: 0x80,
    params_window_title: 0xb0,
    params_desktop_info: 0xc0,
    params_environment_size: 0x3f0,
    params_read_size: 0x3f8,

    teb_stack_base: 0x08,
    teb_stack_limit: 0x10,
    teb_self: 0x30,
    teb_client_id: 0x40,
    teb_tls_pointer: 0x58,
    teb_peb: 0x60,
    teb_last_error: 0x68,
    teb_read_size: 0x6c,
};

pub(crate) const LAYOUT32: Layout = Layout {
    peb_being_debugged: 0x02,
    peb_image_base: 0x08,
    peb_ldr: 0x0c,
    peb_process_parameters: 0x10,
    peb_process_heap: 0x18,
    peb_number_of_processors: 0x64,
    peb_nt_global_flag: 0x68,
    peb_os_major: 0xa4,
    peb_os_minor: 0xa8,
    peb_os_build: 0xac,
    peb_os_platform_id: 0xb0,
    peb_session_id: 0x1d4,
    peb_read_size: 0x1d8,

    ldr_size: 0x30,
    ldr_in_load_order: 0x0c,

    entry_dll_base: 0x18,
    entry_entry_point: 0x1c,
    entry_size_of_image: 0x20,
    entry_full_name: 0x24,
    entry_base_name: 0x2c,
    entry_flags: 0x34,
    entry_load_count: 0x38,
    entry_tls_index: 0x3a,
    entry_read_size: 0x3c,

    params_current_directory: 0x24,
    params_dll_path: 0x30,
    params_image_path: 0x38,
    params_command_line: 0x40,
    params_environment: 0x48,
    params_window_title: 0x70,
    params_desktop_info: 0x78,
    params_environment_size: 0x290,
    params_read_size: 0x294,

    teb_stack_base: 0x04,
    teb_stack_limit: 0x08,
    teb_self: 0x18,
    teb_client_id: 0x20,
    teb_tls_pointer: 0x2c,
    teb_peb: 0x30,
    teb_last_error: 0x34,
    teb_read_size: 0x38,
};

pub(crate) fn layout(bits: Bitness) -> &'static Layout {
    match bits {
        Bitness::X86 => &LAYOUT32,
        Bitness::X64 => &LAYOUT64,
    }
}
