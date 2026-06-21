/// Build script — embeds Windows application manifest for UAC elevation
use winres::WindowsResource;

fn main() {
    // Only embed manifest on Windows targets
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        // Prevent rustc's linker from embedding its default manifest,
        // since winres will embed our custom one — avoids duplicate manifest SxS error.
        println!("cargo:rustc-link-arg=/MANIFEST:NO");

        let mut res = WindowsResource::new();
        res.set_manifest_file("winmanifest.app.manifest");
        // Link the manifest as a resource
        if let Err(e) = res.compile() {
            eprintln!("WARNING: Failed to embed Windows manifest: {}", e);
            eprintln!("         The application will still build but won't auto-elevate.");
        } else {
            println!("cargo:warning=Windows manifest embedded successfully");
        }
    }
}
