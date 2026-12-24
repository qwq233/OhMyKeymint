#[doc(hidden)]
pub fn aosp_source_path(file: &str) -> String {
    let file = file.replace('\\', "/");
    match file.as_str() {
        "src/keymaster/db.rs" => "system/security/keystore2/src/database.rs".to_string(),
        "src/global.rs" => "system/security/keystore2/src/globals.rs".to_string(),
        _ => match file.strip_prefix("src/keymaster/").or_else(|| file.strip_prefix("src/")) {
            Some(rest) => format!("system/security/keystore2/src/{rest}"),
            None => file,
        },
    }
}

/// Generates a message containing the current source file name and line number.
///
/// # Examples
///
/// ```
/// err!("Key is expired.");
/// // "system/security/keystore2/src/lib.rs:7: Key is expired."
/// ```
#[macro_export]
macro_rules! err {
    { $($arg:tt)+ } => {
        format!(
            "{}:{}: {}",
            $crate::macros::aosp_source_path(file!()),
            line!(),
            format_args!($($arg)+)
        )
    };
    {} => {
        format!("{}:{}", $crate::macros::aosp_source_path(file!()), line!())
    };
}

#[macro_export]
macro_rules! root_path {
    () => {
        "/data/misc/keystore/omk"
    };
    ($leaf:literal) => {
        concat!("/data/misc/keystore/omk/", $leaf)
    };
}

#[cfg(test)]
mod tests {
    use super::aosp_source_path;

    #[test]
    fn aosp_source_path_maps_crate_paths() {
        assert_eq!(
            aosp_source_path("src/keymaster/security_level.rs"),
            "system/security/keystore2/src/security_level.rs"
        );
        assert_eq!(
            aosp_source_path(r"src\keymaster\security_level.rs"),
            "system/security/keystore2/src/security_level.rs"
        );
        assert_eq!(
            aosp_source_path("src/keymaster/db.rs"),
            "system/security/keystore2/src/database.rs"
        );
        assert_eq!(aosp_source_path("src/global.rs"), "system/security/keystore2/src/globals.rs");
        assert_eq!(
            aosp_source_path("src/plat/utils.rs"),
            "system/security/keystore2/src/plat/utils.rs"
        );
        assert_eq!(aosp_source_path("other/file.rs"), "other/file.rs");

        let msg = crate::err!("Failed to begin operation.");
        assert!(msg.starts_with("system/security/keystore2/src/macros.rs:"));
        assert!(msg.ends_with(": Failed to begin operation."));
        assert!(crate::err!().starts_with("system/security/keystore2/src/macros.rs:"));
    }
}
