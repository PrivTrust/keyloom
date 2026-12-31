fn main() {
    if let Err(message) = pqc_service::service::run(std::env::args().collect()) {
        eprintln!("service failed: {message}");
        std::process::exit(1);
    }
}
