use std::path::{Path, PathBuf};

// Debian and AppImage put the service, core and rules together under usr/lib/ofVPN.
// Never mix a partial bundle with files from the executable directory.
fn complete_bundle(dir: &Path) -> bool {
    let rules = dir.join("rules");
    dir.join("ofvpn-service").is_file()
        && dir.join("sing-box").is_file()
        && ["geoip-cn.srs", "geosite-cn.srs"]
            .into_iter()
            .chain(ofvpn_core::rules::CURATED.iter().flat_map(|def| def.files.iter().copied()))
            .all(|name| rules.join(name).is_file())
}

pub(crate) fn resource_or_exe_dir(resources: Option<PathBuf>, exe_dir: PathBuf) -> PathBuf {
    resources.filter(|dir| complete_bundle(dir)).unwrap_or(exe_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn check_layout(package: &str, prefix: &str) {
        let root = std::env::temp_dir().join(format!("ofvpn-{package}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let usr = root.join(prefix).join("usr");
        let bin = usr.join("bin");
        let lib = usr.join("lib/ofVPN");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("ofvpn"), b"client").unwrap();
        let resolve = || resource_or_exe_dir(Some(lib.clone()), bin.clone());
        assert_eq!(resource_or_exe_dir(None, bin.clone()), bin);
        assert_eq!(resolve(), bin);

        // Use the actual bundle destinations so renaming or omitting a resource breaks the test.
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.linux.conf.json")).unwrap();
        let bundle = &config["bundle"];
        assert!(bundle["targets"].as_array().unwrap().iter().any(|target| target == package));
        for destination in bundle["resources"].as_object().unwrap().values().filter_map(|v| v.as_str()) {
            assert!(Path::new(destination).components().all(|c| matches!(c, std::path::Component::Normal(_))));
            let path = lib.join(destination);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"resource").unwrap();
        }
        assert_eq!(resolve(), lib);

        for name in ["ofvpn-service", "sing-box", "rules/geoip-cn.srs", "rules/geosite-openai.srs"] {
            let path = lib.join(name);
            fs::remove_file(&path).unwrap();
            assert_eq!(resolve(), bin, "missing {name}");
            fs::write(path, b"resource").unwrap();
        }
        fs::remove_dir_all(lib.join("rules")).unwrap();
        assert_eq!(resolve(), bin);
        fs::create_dir(lib.join("rules")).unwrap();
        assert_eq!(resolve(), bin);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deb_resources_under_usr_lib() {
        check_layout("deb", "");
    }

    #[test]
    fn appimage_resources_under_mounted_appdir() {
        check_layout("appimage", "tmp/.mount_ofVPN123456");
    }
}
