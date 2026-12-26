# WebView2Loader.dll

HTML の画面表示（`src/html_viewer.rs`）で使う、Microsoft WebView2 SDK の x64 版ローダー。
webview2-com-sys 0.39.1 の `x64/WebView2Loader.dll` をそのまま置いている（SHA-256: 86545b66cdb0603bc26b626fb9ad610cb6e71f28d468f5ea66df23b03dda96d5）。

GNU ツールチェインでは webview2-com-sys がこの DLL を通常の import でリンクするため、DLL が無いと exe 自体が起動しない。
`build.rs` で遅延読み込みにし、画面表示のときだけ exe に埋め込んだこの DLL を `%LOCALAPPDATA%\pxproxy\viewer` に書き出して読み込む。
webview2-com-sys を更新したら、この DLL も同じ版に差し替える。
