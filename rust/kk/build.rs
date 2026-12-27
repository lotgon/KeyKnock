//! What Windows shows in the properties of kk.exe.
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set("ProductName", "KeyKnock")
        .set("FileDescription", "The command line of KeyKnock")
        .set("CompanyName", "KeyKnock contributors")
        .set("LegalCopyright", "KeyKnock contributors, MIT license")
        .compile()
        .expect("rc.exe of the Windows SDK");
}
