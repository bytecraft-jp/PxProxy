//! URL のうち接続先を表す部分（authority・オリジン）の表記。

/// Host ヘッダの形の `example.com`・`[::1]:8080`（`scheme` の既定のポートは省く）。
pub fn authority(scheme: &str, host: &str, port: u16) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    if port == default_port { host } else { format!("{host}:{port}") }
}

/// `https://example.com`・`http://[::1]:8080` のような表記（既定のポートは省く）。
pub fn origin(scheme: &str, host: &str, port: u16) -> String {
    format!("{scheme}://{}", authority(scheme, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(authority("http", "example.com", 80), "example.com");
        assert_eq!(origin("https", "example.com", 443), "https://example.com");
        assert_eq!(origin("http", "example.com", 443), "http://example.com:443");
        assert_eq!(origin("http", "::1", 8080), "http://[::1]:8080");
    }
}
