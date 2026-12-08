fn main() {
    #[cfg(windows)]
    {
        let ico = std::path::Path::new("../../assets/silt.ico");
        println!("cargo:rerun-if-changed={}", ico.display());
        if ico.exists() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon(ico.to_str().expect("utf8 path"));
            res.set("ProductName", "Silt");
            res.set(
                "FileDescription",
                "Silt — Windows + WSL2/Docker Invisible Disk Guardian",
            );
            res.set("LegalCopyright", "MIT OR Apache-2.0");
            if let Err(err) = res.compile() {
                println!("cargo:warning=failed to embed Windows icon resource: {err}");
            }
        }
    }
}
