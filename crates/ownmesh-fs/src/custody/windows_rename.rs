//! Handle-relative Windows publication of an already opened temporary file.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use windows_sys::Wdk::Storage::FileSystem::{
    FileRenameInformationEx, NtSetInformationFile, FILE_RENAME_INFORMATION,
    FILE_RENAME_INFORMATION_0, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
};
use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

pub(super) fn create_temp(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ)
        .create_new(true)
        .open(path)
}

pub(super) fn rename(file: &File, parent: &File, leaf: &OsStr, replace: bool) -> io::Result<()> {
    let name: Vec<u16> = leaf.encode_wide().collect();
    let name_bytes = name.len() * size_of::<u16>();
    let offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let len = (offset + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>());
    let size = u32::try_from(len).map_err(io::Error::other)?;
    let mut buffer = vec![0_u64; len.div_ceil(size_of::<u64>())];
    let header = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let flags = if replace {
        FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS
    } else {
        0
    };
    let info = FILE_RENAME_INFORMATION {
        Anonymous: FILE_RENAME_INFORMATION_0 { Flags: flags },
        RootDirectory: parent.as_raw_handle(),
        FileNameLength: u32::try_from(name_bytes).map_err(io::Error::other)?,
        FileName: [0],
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the aligned buffer covers both the fixed header and trailing UTF-16
    // name, and both handles remain open throughout the synchronous call.
    let status = unsafe {
        header.write(info);
        name.as_ptr().copy_to_nonoverlapping(
            buffer.as_mut_ptr().cast::<u8>().add(offset).cast(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut status_block,
            header.cast(),
            size,
            FileRenameInformationEx,
        )
    };
    if status < 0 {
        // SAFETY: RtlNtStatusToDosError takes the returned scalar NTSTATUS.
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    Ok(())
}
