#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod animation;
mod app;
mod capture;
mod core;
mod engine;
mod evidence;
mod modules;
mod net;
mod pdf;
mod selftest;
mod store;
mod ui;
mod utils;

use std::sync::Arc;

fn help() {
    println!(
        "LULZ? {}\n\
         native rust cybersecurity operations platform\n\n\
         usage:\n\
         \x20 LULZ                    start the desktop interface\n\
         \x20 LULZ --self-test        run modules headlessly through the engine\n\
         \x20 LULZ --self-test --online\n\
         \x20                        also query example.com (DNS + HTTPS)\n\
         \x20 LULZ --capture DIR      render every screen at 1080x680 and 1360x860,\n\
         \x20                        write a PNG per screen to DIR, then exit\n\
         \x20 LULZ --version          print the version\n\
         \x20 LULZ --help             print this help\n\n\
         environment:\n\
         \x20 LULZ_DATA_DIR           override the config/reports directory\n\
         \x20 LULZ_MASK_TEXTURE        mask image used as the base texture\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> eframe::Result<()> {
    core::logging::init();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        help();
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("LULZ? {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--self-test") {
        return selftest::run();
    }

    let capture_dir = args
        .iter()
        .position(|arg| arg == "--capture")
        .and_then(|index| args.get(index + 1))
        .cloned();
    if args.iter().any(|arg| arg == "--capture") && capture_dir.is_none() {
        eprintln!("LULZ?: --capture needs a directory, for example --capture target/capture");
        std::process::exit(2);
    }

    // Capture sessions write into an isolated data directory so saved frames
    // never expose or mutate the operator's real sessions and history.
    if let Some(dir) = &capture_dir {
        if std::env::var_os("LULZ_DATA_DIR").is_none() {
            std::env::set_var(
                "LULZ_DATA_DIR",
                std::path::Path::new(dir).join(".capture-data"),
            );
        }
    }

    if args.iter().any(|arg| arg == "--portable") && std::env::var_os("LULZ_DATA_DIR").is_none() {
        let root = std::env::current_exe()
            .map(|exe| core::paths::portable_data_dir(&exe))
            .unwrap_or_else(|_| std::path::PathBuf::from(core::paths::PORTABLE_DIR));
        std::env::set_var("LULZ_DATA_DIR", root);
    }

    let paths = core::paths::AppPaths::resolve();
    // Arm local crash capture before any UI or engine state is created. The
    // report path is deterministic so a support run can find it immediately.
    let crash_log = core::crash::install(&paths.root);
    tracing::info!(path = %crash_log.display(), "crash capture armed");
    let (cfg, warning) = core::config::AppConfig::load(&paths.config);

    let workers = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(4)
        .min(8);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
    {
        Ok(runtime) => Arc::new(runtime),
        Err(err) => {
            eprintln!("LULZ?: could not start the async runtime: {err}");
            std::process::exit(2);
        }
    };

    let capture = capture_dir
        .map(std::path::PathBuf::from)
        .map(capture::Capture::new);
    let options = eframe::NativeOptions {
        viewport: if capture.is_some() {
            egui::ViewportBuilder::default()
                .with_inner_size([1080.0, 680.0])
                .with_title("LULZ? // capture")
        } else {
            egui::ViewportBuilder::default()
                .with_inner_size([1360.0, 860.0])
                .with_min_inner_size([1080.0, 680.0])
                .with_title("LULZ? // operations platform")
        },
        ..Default::default()
    };

    eframe::run_native(
        "LULZ?",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::LulzApp::new(
                cc, paths, cfg, warning, runtime, workers, capture,
            )))
        }),
    )
}
