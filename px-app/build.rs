fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    // exe ファイル自体のアイコン（エクスプローラー・タスクバーのピン留めで表示される）
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new().set_icon("assets/icon.ico").compile().expect("アイコンリソースの埋め込みに失敗");
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        delay_load_webview2();
    }
}

/// GNU ツールチェインでは webview2-com-sys が WebView2Loader.dll を通常の import でリンクするため、
/// DLL が無いと exe 自体が起動しない。遅延読み込みのインポートライブラリを先に見つかる場所に置き、
/// 画面表示（html_viewer）で初めて使うときに読み込む（DLL は exe に埋め込み、そのとき書き出す）。
/// MSVC では静的ライブラリがリンクされるので不要。
fn delay_load_webview2() {
    const EXPORTS: &[&str] = &[
        "CompareBrowserVersions",
        "CreateCoreWebView2Environment",
        "CreateCoreWebView2EnvironmentWithOptions",
        "GetAvailableCoreWebView2BrowserVersionString",
        "GetAvailableCoreWebView2BrowserVersionStringWithOptions",
    ];
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let def = out.join("WebView2Loader.def");
    std::fs::write(&def, format!("LIBRARY WebView2Loader.dll\nEXPORTS\n{}\n", EXPORTS.join("\n"))).expect("def の書き出しに失敗");
    // 埋め込む DLL（assets/webview2）は x64 版のみ
    assert_eq!(std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(), Ok("x86_64"), "GNU ビルドの画面表示は x86_64 のみ対応");
    // -lWebView2Loader.dll で最初に探される名前（webview2-com-sys の WebView2Loader.dll.lib より優先される）
    let lib = out.join("libWebView2Loader.dll.dll.a");
    let status = std::process::Command::new("dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&def)
        .arg("-y")
        .arg(&lib)
        .args(["-D", "WebView2Loader.dll"])
        .status()
        .expect("dlltool を実行できません（windres と同じ MinGW の bin を PATH に入れてください）");
    assert!(status.success(), "dlltool が失敗しました");
    println!("cargo:rustc-link-search=native={}", out.display());
}
