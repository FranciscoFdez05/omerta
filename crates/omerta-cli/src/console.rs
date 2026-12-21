//! Detects a launch from the file explorer (double click), where Windows opens
//! a console just for this process and closes it as soon as the process exits.

/// True when this process is the only one attached to its console.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn ownsConsole() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(processList: *mut u32, processCount: u32) -> u32;
    }
    let mut processList = [0u32; 4];
    // SAFETY: the buffer is valid for the length passed; the call only writes into it.
    let count =
        unsafe { GetConsoleProcessList(processList.as_mut_ptr(), processList.len() as u32) };
    count == 1
}

#[cfg(not(windows))]
pub fn ownsConsole() -> bool {
    false
}
