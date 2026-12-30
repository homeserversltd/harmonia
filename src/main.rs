fn main() {
    const VIA_STAFF: &str = "HARMONIA_UPDATE_VIA_STAFF_SOCKET";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let service_route = if std::env::var(VIA_STAFF).as_deref() == Ok("1") {
        // Consume at single-threaded startup, before direct update can re-exec.
        std::env::remove_var(VIA_STAFF);
        harmonia::scheduled_update_via_staff(&args)
    } else {
        None
    };
    let code = service_route.unwrap_or_else(|| harmonia::invoke_with_exit_code(args));
    if code != 0 {
        std::process::exit(code);
    }
}
