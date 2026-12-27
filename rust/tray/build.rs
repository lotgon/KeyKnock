//! The icon and the version that Windows shows for KeyKnock.exe.
fn main() {
    println!("cargo::rerun-if-changed=keyknock.ico");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("keyknock.ico")
        .set("ProductName", "KeyKnock")
        .set("FileDescription", "KeyKnock")
        .set("CompanyName", "KeyKnock contributors")
        .set("LegalCopyright", "KeyKnock contributors, MIT license")
        .compile()
        .expect("rc.exe of the Windows SDK");
}
