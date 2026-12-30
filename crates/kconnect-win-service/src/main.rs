fn main() {
    #[cfg(windows)]
    {
        if let Err(e) = kconnect_win_service::run_windows_service() {
            eprintln!("kconnect-win-service error: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("kconnect-win-service is only supported on Windows");
        std::process::exit(1);
    }
}
