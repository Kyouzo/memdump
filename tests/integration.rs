//! End-to-end tests: dump a live child process and verify the rebuilt image.

#![cfg(windows)]

use std::process::{Child, Command, Stdio};

use pe_memdump::pe::PeInfo;
use pe_memdump::verify::verify_image;
use pe_memdump::{DumpOptions, default_output_path, dump_process, parse_u64, resolve_pid};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_ping() -> Option<ChildGuard> {
    Command::new("ping")
        .args(["-n", "120", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .map(ChildGuard)
}

#[test]
fn dumps_live_ping_with_rebuilt_imports() {
    let Some(child) = spawn_ping() else {
        eprintln!("ping not available; skipping live dump test");
        return;
    };
    let pid = child.0.id();
    let options = DumpOptions {
        pid: Some(pid),
        ..DumpOptions::default()
    };
    let (data, info) = match dump_process(&options) {
        Ok(result) => result,
        Err(error) => panic!("dump_process failed for pid {pid}: {error}"),
    };

    assert_eq!(info.pid, pid);
    assert_eq!(info.header_source, "memory");
    assert!(
        info.imports.added_section,
        "import section should be appended"
    );
    assert!(
        info.imports.functions > 0,
        "expected recovered imports, got {}",
        info.imports.functions
    );
    assert!(
        info.verify.issues.is_empty(),
        "verification issues: {:?}",
        info.verify.issues
    );
    assert!(info.verify.mapped_layout);

    let report = verify_image(&data).expect("verify_image");
    assert!(
        report.issues.is_empty(),
        "re-verify issues: {:?}",
        report.issues
    );
    assert!(report.mapped_layout);
    assert_eq!(report.import_modules, info.imports.modules);
    assert_eq!(report.import_functions, info.imports.functions);

    let parsed = PeInfo::parse(&data).expect("parse dump");
    let sections = parsed.sections(&data);
    assert!(
        sections.iter().any(|s| s.name_string() == ".rimport"),
        "missing .rimport section"
    );
    for section in &sections {
        assert_eq!(
            section.pointer_to_raw_data,
            section.virtual_address,
            "section {} is not in mapped layout",
            section.name_string()
        );
    }
}

#[test]
fn dumps_live_ping_with_disk_template() {
    let Some(child) = spawn_ping() else {
        eprintln!("ping not available; skipping template dump test");
        return;
    };
    let pid = child.0.id();
    // Resolve the on-disk path of the running ping image to use as header template.
    let modules = pe_memdump::sys::list_modules(pid).expect("modules");
    let main = modules.first().expect("main module").clone();
    if main.path.is_empty() || !std::path::Path::new(&main.path).is_file() {
        eprintln!("ping image path unavailable ({}); skipping", main.path);
        return;
    }
    let options = DumpOptions {
        pid: Some(pid),
        template: Some(std::path::PathBuf::from(&main.path)),
        ..DumpOptions::default()
    };
    let (data, info) = match dump_process(&options) {
        Ok(result) => result,
        Err(error) => panic!("template dump failed with {}: {error}", main.path),
    };
    assert_eq!(info.header_source, "template");
    assert!(info.imports.added_section);
    assert!(info.imports.functions > 0);
    assert!(
        info.verify.issues.is_empty(),
        "verification issues: {:?}",
        info.verify.issues
    );
    let report = verify_image(&data).expect("verify_image");
    assert!(report.issues.is_empty());
}

#[test]
fn argument_and_path_helpers() {
    assert_eq!(parse_u64("0x140001000").expect("hex"), 0x1_4000_1000);
    assert_eq!(parse_u64("4096").expect("dec"), 4096);
    assert_eq!(
        parse_u64("7ff612340000").expect("bare hex"),
        0x7ff6_1234_0000
    );
    assert!(parse_u64("not-a-number").is_err());
    assert!(parse_u64("").is_err());

    assert_eq!(resolve_pid(Some(4242), None).expect("pid"), 4242);
    assert!(resolve_pid(None, None).is_err());
    assert!(resolve_pid(None, Some("definitely-not-a-real-process-xyz")).is_err());

    assert_eq!(
        default_output_path(42, "Game.exe"),
        std::path::PathBuf::from("Game_42_dump.exe")
    );
    assert_eq!(
        default_output_path(7, "C:\\Windows\\System32\\KERNEL32.DLL"),
        std::path::PathBuf::from("KERNEL32_7_dump.exe")
    );
}
