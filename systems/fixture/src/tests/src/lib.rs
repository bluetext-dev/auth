//! The tests of module `auth`, run inside its test system.
//!
//! `auth` has two prebuilt components, `curity` and `postgres`, and one crate of its own, the
//! renderer that writes what systems contribute into the identity server's configuration. Running
//! `cargo test` in `systems/fixture` tests the renderer through the `modules/repos/auth` link to the
//! enclosing repository.

use std::path::{Path, PathBuf};

pub fn fixture_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("BLUETEXT_FIXTURE_ROOT") {
        return PathBuf::from(dir);
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            if anc.join("bluetext.toml").is_file() && anc.join("system.toml").is_file() {
                return anc.to_path_buf();
            }
        }
        let nested = cwd.join("systems/fixture");
        if nested.join("bluetext.toml").is_file() && nested.join("system.toml").is_file() {
            return nested;
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("systems/fixture root")
        .to_path_buf()
}

pub fn enclosing_auth_root() -> PathBuf {
    let fixture = fixture_root();
    let link = fixture.join("modules/repos/auth");
    if !link.exists()
        && let Some(enclosing) = fixture.parent().and_then(Path::parent)
        && enclosing.join("module.toml").is_file()
    {
        let repos_dir = fixture.join("modules/repos");
        if std::fs::create_dir_all(&repos_dir).is_ok() {
            let _ = std::os::unix::fs::symlink(enclosing, &link);
        }
    }
    link
}

pub fn target_root() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| fixture_root().join("target"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn enclosing_module_link_points_at_this_repository() {
        let link = enclosing_auth_root();
        let module_toml = std::fs::read_to_string(link.join("module.toml"))
            .expect("read modules/repos/auth/module.toml");
        assert!(
            module_toml.lines().any(|l| l.trim() == r#"name = "auth""#),
            "expected name = \"auth\" in modules/repos/auth/module.toml"
        );
        let expected_repo = fixture_root()
            .parent()
            .and_then(Path::parent)
            .expect("enclosing module repo")
            .to_path_buf();
        assert_eq!(
            std::fs::canonicalize(&link).expect("canonicalize modules/repos/auth"),
            std::fs::canonicalize(&expected_repo).expect("canonicalize enclosing repo"),
            "modules/repos/auth must resolve to the enclosing clone"
        );
    }

    #[test]
    fn curity_renderer_unit_tests_pass() {
        let manifest = enclosing_auth_root().join("src/components/curity/renderer/Cargo.toml");
        let renderer_target = target_root().join("curity-renderer");
        let out = Command::new("cargo")
            .args([
                "test",
                "--locked",
                "--manifest-path",
                &manifest.to_string_lossy(),
            ])
            .env("CARGO_TARGET_DIR", &renderer_target)
            .output()
            .expect("run cargo test on curity-renderer");
        assert!(
            out.status.success(),
            "curity-renderer tests failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The database copies its schema out of the identity server's image, so both must name the same
    /// one.
    #[test]
    fn the_database_takes_its_schema_from_the_server_image_in_use() {
        let auth = enclosing_auth_root();
        let image = |file: &str, line: fn(&str) -> bool| {
            let text = std::fs::read_to_string(auth.join(file)).expect(file);
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| line(l) && l.contains("/curity/idsvr:"))
                .unwrap_or_else(|| panic!("no idsvr image in {file}"));
            line.split(['"', ' '])
                .find(|w| w.contains("/curity/idsvr:"))
                .expect("the image name")
                .to_owned()
        };
        assert_eq!(
            image("components/curity/variants/main.toml", |l| l
                .starts_with("image")),
            image("components/postgres/k8s/statefulset.yaml", |l| l
                .starts_with("image:")),
        );
    }
}
