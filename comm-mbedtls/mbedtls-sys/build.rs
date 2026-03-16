/*
 * SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 The Contributors to Eclipse OpenSOVD (see CONTRIBUTORS)
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

use std::{
    env,
    path::{Path, PathBuf},
};

// in case mbedtls source is not found in $(pwd)/mbedtls-4.0.0 the build script will
// try to download the release tarball, verify the sha, extract it and patch it.

// todo: to support offline builds the script needs to be able to patch the source without
// downloading it first! (feature flag or smth for offline build?)

const MBEDTLS_VERSION: &str = "4.0.0";
const TARBALL_URL: &str =
    "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.0.0/mbedtls-4.0.0.tar.bz2";
const TARBALL_SHA: &str = "2f3a47f7b3a541ddef450e4867eeecb7ce2ef7776093f3a11d6d43ead6bf2827";

/// Download a URL to `dest` using curl.
fn download(url: &str, dest: &Path) {
    use std::io::Write;
    let mut res = ureq::get(url)
        .call()
        .expect("Failed to execute ureq request");
    assert_eq!(
        res.status(),
        200,
        "Failed to download file: HTTP {}",
        res.status()
    );
    let mut out = std::fs::File::create(dest).expect("Failed to create file for download");
    let data = res
        .body_mut()
        .read_to_vec()
        .expect("Failed to read response body");
    out.write_all(&data)
        .expect("Failed to write downloaded file.");

    let digest =
        sha256::try_digest(dest).expect("failed to compute SHA-256 digest of downloaded file");
    assert_eq!(digest, TARBALL_SHA, "SHA-256 mismatch for downloaded file");
}

/// Extract a `.tar.bz2` archive into `dest_dir`.
fn extract_tar_bz2(archive: &Path, dest_dir: &Path) {
    let file = std::fs::File::open(archive).expect("Failed to open archive for extraction");
    let decomp = bzip2::read::BzDecoder::new(file);
    let mut archive = tar::Archive::new(decomp);

    std::fs::create_dir_all(dest_dir)
        .expect("Failed to create destination directory for archive extraction");

    for file in archive
        .entries()
        .expect("Failed to read entries in tar file")
    {
        let mut file = file.expect("Failed to read entry in tar file");
        let path = file
            .path()
            .expect("Failed to get path of entry in tar file");
        let dest_path = dest_dir.join(path);
        if let Some(parent) = dest_path.parent()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)
                .expect("Failed to create parent directory for extracted file");
        }
        file.unpack(dest_path)
            .expect("Failed to unpack entry in tar file");
    }
}

/// Apply a unified diff with `patch -p1`.
fn apply_patch(patch_file: &Path, work_dir: &Path) {
    let input = std::fs::read_to_string(patch_file).expect("Failed to read patch file");
    let patches = patch::Patch::from_multiple(&input).expect("Failed to parse patch file");

    for patch in patches {
        let in_path = patch.old.path.trim_start_matches("a/");
        let out_path = patch.new.path.trim_start_matches("b/");
        let in_file = work_dir.join(in_path);
        let out_file = work_dir.join(out_path);
        eprintln!("Patching {in_file:?} and writing to {out_file:?}");
        let mut out: Vec<&str> = Vec::new();
        let in_file_content =
            std::fs::read_to_string(in_file).expect("Failed to read patch input file");
        let in_lines = in_file_content.lines().collect::<Vec<_>>();

        let mut line_idx = 0;
        for hunk in patch.hunks {
            while line_idx < hunk.old_range.start - 1 {
                out.push(in_lines[line_idx as usize]);
                line_idx += 1
            }
            let patch_start = line_idx;
            line_idx += hunk.old_range.count;
            // check if patch has previously been applied. and skip if yes
            if let Some(patch::Line::Context(s)) = hunk.lines.first() {
                let in_line = in_lines[patch_start as usize];
                if in_line != *s {
                    continue;
                }
            }
            for line in hunk.lines {
                match line {
                    patch::Line::Add(s) | patch::Line::Context(s) => out.push(s),
                    patch::Line::Remove(_) => {}
                }
            }
        }
        let out_lines = [&out[..], &in_lines[line_idx as usize..]]
            .concat()
            .join("\n");
        std::fs::write(out_file, out_lines).expect("Failed to write patched file");
    }
}

/// Ensure `mbedtls-4.0.0/` exists in `workspace_dir`, downloading and
/// patching it if necessary.
fn ensure_mbedtls_source(workspace_dir: &Path) {
    let mbedtls_dir = workspace_dir.join(format!("mbedtls-{MBEDTLS_VERSION}"));
    if mbedtls_dir.join("CMakeLists.txt").exists() {
        // Already present — nothing to do.
        return;
    }

    eprintln!("mbedtls source not found — downloading {TARBALL_URL} …");

    let tarball = workspace_dir.join(format!("mbedtls-{MBEDTLS_VERSION}.tar.bz2"));
    download(TARBALL_URL, &tarball);
    extract_tar_bz2(&tarball, workspace_dir);

    // Remove the tarball after extraction.
    let _ = std::fs::remove_file(&tarball);

    // Apply record-size-limit patch adding the extension for TLS1.2 aswell
    let patch_file = workspace_dir
        .join("patches")
        .join("record-size-limit-tls12.patch");
    if patch_file.exists() {
        eprintln!("Applying record-size-limit patch …");
        apply_patch(&patch_file, workspace_dir);
    } else {
        eprintln!(
            "warning: patch file {} not found — skipping",
            patch_file.display()
        );
    }

    // Apply Ed25519 PSA-driver patch adding ed25519 support for tls1.2
    let patch_file = workspace_dir
        .join("patches")
        .join("ed25519-psa-driver.patch");
    if patch_file.exists() {
        eprintln!("Applying Ed25519 patch …");
        apply_patch(&patch_file, workspace_dir);
    } else {
        eprintln!(
            "warning: patch file {} not found — skipping",
            patch_file.display()
        );
    }

    assert!(
        mbedtls_dir.join("CMakeLists.txt").exists(),
        "mbedtls source tree missing after download+extract"
    );
    eprintln!("mbedtls {MBEDTLS_VERSION} ready.");
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // Download + patch mbedtls if not already present.
    ensure_mbedtls_source(&manifest_dir);

    let mbedtls_src = manifest_dir.join(format!("mbedtls-{MBEDTLS_VERSION}"));
    let out_dir = PathBuf::from(
        env::var("OUT_DIR")
            .expect("OUT_DIR environment variable not set — build script must be run by Cargo"),
    );

    // Only re-run if the mbedtls source or wrapper header change.
    println!("cargo:rerun-if-changed=wrapper.h");
    println!("cargo:rerun-if-changed=patches");
    println!("cargo:rerun-if-changed=csrc");
    println!("cargo:rerun-if-changed=build.rs");

    // build mbedtls
    cmake::Config::new(&mbedtls_src)
        .define("USE_STATIC_MBEDTLS_LIBRARY", "ON")
        .define("USE_SHARED_MBEDTLS_LIBRARY", "OFF")
        .define("ENABLE_TESTING", "OFF")
        .define("ENABLE_PROGRAMS", "OFF")
        .define("MBEDTLS_FATAL_WARNINGS", "OFF")
        // Disable GEN_FILES — the release tarball ships pre-generated files.
        .define("GEN_FILES", "OFF")
        // Enable RFC 8449 record_size_limit extension (TLS 1.3).
        .cflag("-DMBEDTLS_SSL_RECORD_SIZE_LIMIT")
        // Enable NULL cipher (required for ECDHE_ECDSA_WITH_NULL_SHA etc.)
        .cflag("-DMBEDTLS_SSL_NULL_CIPHERSUITES")
        // Enable our Ed25519 PSA accelerator driver.
        .cflag("-DMBEDTLS_ED25519_PSA_DRIVER")
        .build();

    for lib in ["lib", "build/library"] {
        let build_lib = out_dir.join(lib);
        if build_lib.exists() {
            println!("cargo:rustc-link-search=native={}", build_lib.display());
        }
    }

    // Link order matters: mbedtls → mbedx509 → tfpsacrypto (≈ mbedcrypto).
    println!("cargo:rustc-link-lib=static=mbedtls");
    println!("cargo:rustc-link-lib=static=mbedx509");
    println!("cargo:rustc-link-lib=static=tfpsacrypto");

    // Compile ed25519 PSA accelerator driver
    cc::Build::new()
        .file(manifest_dir.join("csrc").join("ed25519_psa_driver.c"))
        .include(manifest_dir.join("csrc"))
        .include(mbedtls_src.join("tf-psa-crypto").join("include"))
        .include(
            mbedtls_src
                .join("tf-psa-crypto")
                .join("drivers")
                .join("builtin")
                .join("include"),
        )
        .include(mbedtls_src.join("include"))
        .warnings(false)
        .compile("ed25519_psa_driver");

    // generate rust bindings for mbedtls
    let include_paths: Vec<PathBuf> = vec![
        mbedtls_src.join("include"),
        mbedtls_src.join("tf-psa-crypto").join("include"),
        mbedtls_src
            .join("tf-psa-crypto")
            .join("drivers")
            .join("builtin")
            .join("include"),
        mbedtls_src.join("library"),
        mbedtls_src.join("tf-psa-crypto").join("core"),
        mbedtls_src
            .join("tf-psa-crypto")
            .join("drivers")
            .join("builtin")
            .join("src"),
    ];

    let mut builder = bindgen::Builder::default()
        .header(manifest_dir.join("wrapper.h").to_string_lossy())
        .allowlist_function("mbedtls_.*")
        .allowlist_function("psa_.*")
        .allowlist_type("mbedtls_.*")
        .allowlist_type("psa_.*")
        .allowlist_var("MBEDTLS_.*")
        .allowlist_var("PSA_.*")
        .allowlist_var("TF_PSA_CRYPTO_.*")
        .derive_debug(true)
        .derive_default(true)
        .derive_copy(true)
        .generate_comments(true)
        .prepend_enum_name(true)
        .layout_tests(false);

    for inc in &include_paths {
        builder = builder.clang_arg(format!("-I{}", inc.display()));
    }

    builder = builder
        .clang_arg("-DMBEDTLS_SSL_RECORD_SIZE_LIMIT")
        .clang_arg("-DMBEDTLS_SSL_NULL_CIPHERSUITES")
        .clang_arg("-DMBEDTLS_ED25519_PSA_DRIVER");

    if let Ok(sysroot) = env::var("BINDGEN_SYSROOT") {
        builder = builder.clang_arg(format!("--sysroot={sysroot}"));
    }

    let bindings = builder
        .generate()
        .expect("bindgen failed to generate bindings");

    let bindings_out = out_dir.join("bindings.rs");
    bindings
        .write_to_file(&bindings_out)
        .expect("failed to write bindings.rs");
}
