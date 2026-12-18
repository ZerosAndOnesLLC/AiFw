//! Runs the patch-install guard from `aifw-sudo-freebsd-update` (#776)
//! under /bin/sh against synthetic freebsd-update state. The guard is
//! extracted from the real helper script, so these tests follow every
//! change to it; only the workdir, `sha256` and `freebsd-version` paths are
//! swapped for test doubles (the helper itself is FreeBSD-only).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

const HELPER: &str =
    include_str!("../../freebsd/overlay/usr/local/libexec/aifw-sudo-freebsd-update");

struct Case {
    dir: PathBuf,
}

impl Case {
    /// A workdir with a staged install from `old` to `new` index paths,
    /// targeting `target_release`, on a box running 15.1-RELEASE-p1.
    fn new(name: &str, target_release: &str, old: &[&str], new: &[&str]) -> Self {
        let dir =
            std::env::temp_dir().join(format!("aifw-fbu-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wd = dir.join("wd");
        std::fs::create_dir_all(wd.join("install.x")).unwrap();
        let hash = sha256_of_slash();
        std::os::unix::fs::symlink("install.x", wd.join(format!("{hash}-install"))).unwrap();
        std::fs::write(
            wd.join("tag"),
            format!("freebsd-update|amd64|{target_release}|8|x|0\n"),
        )
        .unwrap();
        let index =
            |paths: &[&str]| -> String { paths.iter().map(|p| format!("{p}|f|x\n")).collect() };
        std::fs::write(wd.join("install.x/INDEX-OLD"), index(old)).unwrap();
        std::fs::write(wd.join("install.x/INDEX-NEW"), index(new)).unwrap();
        let fv = dir.join("freebsd-version");
        std::fs::write(&fv, "#!/bin/sh\necho 15.1-RELEASE-p1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fv, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    /// Run the guard; Ok(()) when it allows the install, Err(stderr) when
    /// it refuses.
    fn run(&self) -> Result<(), String> {
        let guard = extract_guard(&self.dir.join("wd"), &self.dir.join("freebsd-version"));
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("set -eu\n{guard}\nguard_patch_install"))
            .output()
            .expect("run /bin/sh");
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `echo / | sha256 -q` as the helper computes it (freebsd-update's BDHASH).
fn sha256_of_slash() -> String {
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg("echo / | { sha256 -q 2>/dev/null || sha256sum | cut -c1-64; }")
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn extract_guard(workdir: &Path, freebsd_version: &Path) -> String {
    let start = HELPER
        .find("guard_patch_install() {")
        .expect("guard function in helper");
    let end = HELPER[start..]
        .find("\n}\n")
        .expect("end of guard function")
        + start
        + 3;
    HELPER[start..end]
        .replace(
            "workdir=/var/db/freebsd-update",
            &format!("workdir={}", workdir.display()),
        )
        .replace(
            "/sbin/sha256 -q",
            "{ sha256 -q 2>/dev/null || sha256sum | cut -c1-64; }",
        )
        .replace(
            "/bin/freebsd-version",
            &freebsd_version.display().to_string(),
        )
}

#[test]
fn patch_that_deletes_base_binaries_is_refused() {
    // The aifw1 incident: an interrupted fetch left /bin/sleep et al. out of
    // INDEX-NEW, so the install would have deleted them.
    let c = Case::new(
        "destructive",
        "15.1-RELEASE",
        &["/bin/cat", "/bin/sleep", "/usr/lib/libfoo.so.1"],
        &["/usr/lib/libfoo.so.1"],
    );
    let err = c.run().expect_err("must refuse");
    assert!(err.contains("refusing install"), "{err}");
    assert!(err.contains("/bin/cat"), "{err}");
}

#[test]
fn empty_new_index_is_refused() {
    let c = Case::new("empty", "15.1-RELEASE", &["/bin/cat"], &[]);
    let err = c.run().expect_err("must refuse");
    assert!(err.contains("incomplete"), "{err}");
}

#[test]
fn normal_patch_is_allowed() {
    let c = Case::new(
        "normal",
        "15.1-RELEASE",
        &["/bin/cat", "/bin/sleep"],
        &["/bin/cat", "/bin/sleep"],
    );
    c.run().unwrap();
}

#[test]
fn removals_outside_core_paths_are_allowed() {
    let c = Case::new(
        "noncore",
        "15.1-RELEASE",
        &["/bin/cat", "/usr/share/doc/old.txt"],
        &["/bin/cat"],
    );
    c.run().unwrap();
}

#[test]
fn release_upgrade_staging_is_left_alone() {
    // Target differs from the running userland: not a patch install.
    let c = Case::new(
        "release",
        "15.2-RELEASE",
        &["/usr/lib/libold.so.1", "/bin/cat"],
        &["/bin/cat"],
    );
    c.run().unwrap();
}

#[test]
fn install_only_accepts_the_release_upgrade_flag() {
    // The finalize pass of a release upgrade (#776 review) must reach
    // freebsd-update without the patch guard; nothing else may.
    assert!(HELPER.contains("--release-upgrade) ;;"));
    assert!(HELPER.contains("\"\") guard_patch_install || exit 1 ;;"));
    assert!(HELPER.contains("lockf -T -k"), "lock must forward SIGTERM");
}
