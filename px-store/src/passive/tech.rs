//! 使われている技術（サーバ・言語・フレームワーク・CMS など）の推測

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use super::{Ctx, Found, Response, TECH, ellipsize};
use crate::text::floor_char_boundary;

/// 使われている技術を推測する手掛かりの場所
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Clue {
    /// レスポンスヘッダの値
    Header(&'static str),
    /// Set-Cookie の Cookie 名
    Cookie,
    /// Set-Cookie の `名前=値`（値の形式で判定する）
    CookieValue,
    /// パス（2xx / 3xx の応答のときだけ）
    Path,
    /// HTML の本文
    Html,
}

/// 使われている技術の手掛かり (技術名, 場所, 正規表現)。正規表現は大文字小文字を区別しない。
/// 技術名が空の規則は、1 番目のキャプチャを技術名にする（X-Powered-By や generator の値など）。
/// バージョンは技術名に付けない（理由の方に出る）ので、同じ技術の理由が 1 つの技術名にまとまる。
const TECH_RULES: &[(&str, Clue, &str)] = &[
    // ---- Server
    ("nginx", Clue::Header("server"), r"^nginx(?:/[\d.]+)?"),
    ("OpenResty", Clue::Header("server"), r"^openresty(?:/[\d.]+)?"),
    ("Apache HTTP Server", Clue::Header("server"), r"^apache(?:/[\d.]+)?(?:[\s(]|$)"),
    ("Apache Tomcat", Clue::Header("server"), r"^apache-coyote"),
    ("Microsoft IIS", Clue::Header("server"), r"^microsoft-iis(?:/[\d.]+)?"),
    ("LiteSpeed", Clue::Header("server"), r"litespeed"),
    ("Caddy", Clue::Header("server"), r"^caddy"),
    // 「cloudflare envoy」のように前に別のプロキシが付くこともある
    ("Envoy", Clue::Header("server"), r"\benvoy\b"),
    ("Gunicorn (Python)", Clue::Header("server"), r"^gunicorn(?:/[\d.]+)?"),
    ("Uvicorn (Python)", Clue::Header("server"), r"^uvicorn"),
    ("Werkzeug (Python / Flask)", Clue::Header("server"), r"werkzeug(?:/[\d.]+)?"),
    ("Python", Clue::Header("server"), r"\bpython/[\d.]+"),
    // 「Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2」のように後ろに並ぶ部品
    ("PHP", Clue::Header("server"), r"\bphp/[\d.]+"),
    ("OpenSSL", Clue::Header("server"), r"\bopenssl/[\w.]+"),
    ("Kestrel (ASP.NET Core)", Clue::Header("server"), r"^kestrel"),
    ("Jetty (Java)", Clue::Header("server"), r"jetty(?:\([\w.-]+\))?"),
    ("Cowboy (Erlang / Elixir)", Clue::Header("server"), r"^cowboy"),
    ("Phusion Passenger", Clue::Header("server"), r"phusion passenger(?: [\d.]+)?"),
    ("Cloudflare", Clue::Header("server"), r"^cloudflare"),
    ("Amazon S3", Clue::Header("server"), r"^amazons3"),
    // ---- X-Powered-By など
    ("PHP", Clue::Header("x-powered-by"), r"\bphp(?:/[\d.]+)?"),
    ("ASP.NET", Clue::Header("x-powered-by"), r"asp\.net"),
    ("Express (Node.js)", Clue::Header("x-powered-by"), r"^express"),
    ("Next.js", Clue::Header("x-powered-by"), r"next\.js(?: [\d.]+)?"),
    ("Nuxt", Clue::Header("x-powered-by"), r"nuxt"),
    ("Java Servlet", Clue::Header("x-powered-by"), r"servlet(?:/[\d.]+)?"),
    ("JSP (Java)", Clue::Header("x-powered-by"), r"\bjsp(?:/[\d.]+)?"),
    ("Phusion Passenger", Clue::Header("x-powered-by"), r"phusion passenger(?: [\d.]+)?"),
    ("ASP.NET", Clue::Header("x-aspnet-version"), r"^[\d.]+"),
    ("ASP.NET MVC", Clue::Header("x-aspnetmvc-version"), r"^[\d.]+"),
    ("Drupal", Clue::Header("x-generator"), r"drupal(?: [\d.]+)?"),
    ("Drupal", Clue::Header("x-drupal-cache"), r""),
    ("Drupal", Clue::Header("x-drupal-dynamic-cache"), r""),
    ("WordPress", Clue::Header("x-pingback"), r"/xmlrpc\.php"),
    ("WordPress", Clue::Header("link"), r"/wp-json/"),
    ("Next.js", Clue::Header("x-nextjs-cache"), r""),
    ("Next.js", Clue::Header("x-nextjs-prerender"), r""),
    ("Rack (Ruby)", Clue::Header("x-runtime"), r"^[\d.]+$"),
    ("Jenkins", Clue::Header("x-jenkins"), r"^[\d.]+"),
    ("Shopify", Clue::Header("x-shopid"), r""),
    ("Shopify", Clue::Header("x-shopify-stage"), r""),
    ("Wix", Clue::Header("x-wix-request-id"), r""),
    ("Vercel", Clue::Header("x-vercel-id"), r""),
    ("Netlify", Clue::Header("x-nf-request-id"), r""),
    ("Cloudflare", Clue::Header("cf-ray"), r""),
    ("Amazon CloudFront", Clue::Header("x-amz-cf-id"), r""),
    ("Azure Front Door", Clue::Header("x-azure-ref"), r""),
    ("Fastly", Clue::Header("x-fastly-request-id"), r""),
    ("Varnish", Clue::Header("x-varnish"), r""),
    ("Varnish", Clue::Header("via"), r"varnish"),
    ("LiteSpeed Cache", Clue::Header("x-litespeed-cache"), r""),
    ("Envoy", Clue::Header("x-envoy-upstream-service-time"), r""),
    // CSP の接続先に Sentry の取り込み先がある
    ("Sentry", Clue::Header("content-security-policy"), r"\b(?:[\w*-]+\.)*sentry\.io\b"),
    ("", Clue::Header("x-powered-by"), r"^(.+)$"),
    ("", Clue::Header("x-generator"), r"^(.+)$"),
    ("", Clue::Header("server"), r"^(.+)$"),
    // ---- Cookie の名前
    ("PHP", Clue::Cookie, r"^PHPSESSID$"),
    ("Java", Clue::Cookie, r"^JSESSIONID$"),
    ("ASP.NET", Clue::Cookie, r"^ASP\.NET_SessionId$|^\.ASPXAUTH$|^__RequestVerificationToken"),
    ("ASP.NET Core", Clue::Cookie, r"^\.AspNetCore\."),
    ("Classic ASP", Clue::Cookie, r"^ASPSESSIONID"),
    ("Laravel", Clue::Cookie, r"^laravel_session$"),
    // Laravel の暗号化 Cookie は Base64 の {"iv":…,"value":…,"mac":…}（先頭が {"iv": = eyJpdiI6）
    ("Laravel", Clue::CookieValue, r"^[^=]+=eyJpdiI6"),
    ("PHP DebugBar", Clue::Cookie, r"^PHPDEBUGBAR_"),
    ("PHP DebugBar", Clue::Header("phpdebugbar-id"), r""),
    ("CodeIgniter", Clue::Cookie, r"^ci_session$"),
    ("CakePHP", Clue::Cookie, r"^CAKEPHP$"),
    ("Symfony", Clue::Cookie, r"^sf_redirect$|^symfony$"),
    ("Django", Clue::Cookie, r"^csrftoken$|^django_language$"),
    ("Ruby on Rails", Clue::Cookie, r"^_[a-z0-9]+(?:_[a-z0-9]+)*_session$"),
    ("Rack (Ruby)", Clue::Cookie, r"^rack\.session$"),
    ("Express (Node.js)", Clue::Cookie, r"^connect\.sid$"),
    ("NextAuth.js", Clue::Cookie, r"next-auth\."),
    ("Play Framework", Clue::Cookie, r"^PLAY_SESSION$"),
    ("Gorilla (Go)", Clue::Cookie, r"^_gorilla_csrf$"),
    ("WordPress", Clue::Cookie, r"^wordpress_|^wp-settings-"),
    ("Drupal", Clue::Cookie, r"^S?SESS[0-9a-f]{32}$"),
    ("Magento", Clue::Cookie, r"^mage-|^form_key$"),
    ("PrestaShop", Clue::Cookie, r"^PrestaShop-"),
    ("EC-CUBE", Clue::Cookie, r"^eccube$|^ECSESSID$"),
    ("Shopify", Clue::Cookie, r"^_shopify_"),
    ("Liferay", Clue::Cookie, r"^GUEST_LANGUAGE_ID$|^COOKIE_SUPPORT$"),
    ("Keycloak", Clue::Cookie, r"^KEYCLOAK_|^AUTH_SESSION_ID"),
    ("Cloudflare", Clue::Cookie, r"^__cf_bm$|^cf_clearance$|^__cfruid$"),
    ("AWS Elastic Load Balancing", Clue::Cookie, r"^AWS(?:ALB|ELB)"),
    ("Azure App Service", Clue::Cookie, r"^ARRAffinity"),
    ("F5 BIG-IP", Clue::Cookie, r"^BIGipServer"),
    // ---- パス
    ("PHP", Clue::Path, r"\.php\d?$"),
    ("ASP.NET", Clue::Path, r"\.(?:aspx|ashx|asmx|axd)$"),
    ("Classic ASP", Clue::Path, r"\.asp$"),
    ("JSP (Java)", Clue::Path, r"\.jspx?$"),
    ("Apache Struts", Clue::Path, r"\.(?:do|action)$"),
    ("ColdFusion", Clue::Path, r"\.cfml?$"),
    ("WordPress", Clue::Path, r"^/wp-(?:content|includes|admin|json)/|^/wp-login\.php$"),
    ("Next.js", Clue::Path, r"^/_next/"),
    ("Nuxt", Clue::Path, r"^/_nuxt/"),
    ("SvelteKit", Clue::Path, r"/_app/immutable/"),
    ("Ruby on Rails", Clue::Path, r"^/assets/[\w.-]+-(?:[0-9a-f]{64}|[0-9a-f]{32})\.(?:js|css)$"),
    ("Laravel", Clue::Path, r"^/build/assets/[\w.-]+-[A-Za-z0-9_-]{8}\.(?:js|css)$"),
    ("Vite", Clue::Path, r"/assets/[\w.-]+-[A-Za-z0-9_-]{8}\.(?:js|css)$|^/@vite/client$"),
    // webpack の [contenthash:20]（Vite の 8 文字・Sprockets の 32 / 64 桁とは長さで分かれる）と Create React App の名前.8桁.chunk.js
    ("webpack", Clue::Path, r"[.-][0-9a-f]{16,20}(?:\.(?:bundle|chunk|min))?\.(?:js|css)$|/static/js/[\w.-]+\.[0-9a-f]{8}\.chunk\.js$"),
    ("Vue CLI", Clue::Path, r"/(?:js|css)/chunk-(?:vendors|common|[0-9a-f]{8})\.[0-9a-f]{8}\.(?:js|css)$"),
    ("webpack", Clue::Path, r"/(?:js|css)/chunk-(?:vendors|common|[0-9a-f]{8})\.[0-9a-f]{8}\.(?:js|css)$"),
    ("GraphQL", Clue::Path, r"/(?:graphql|gql)/?$"),
    ("Vue.js", Clue::Path, r"/(?:vendor-)?vue(?:-router)?-[A-Za-z0-9_-]{8}\.js$"),
    // ---- HTML
    ("WordPress", Clue::Html, r"/wp-(?:content|includes)/"),
    ("Drupal", Clue::Html, r"drupal-settings-json|Drupal\.settings|/sites/default/files/"),
    ("Joomla", Clue::Html, r"/media/jui/|/media/system/js/"),
    ("EC-CUBE", Clue::Html, r"eccube"),
    ("Shopify", Clue::Html, r"cdn\.shopify\.com"),
    ("Wix", Clue::Html, r"static\.wixstatic\.com"),
    ("Next.js", Clue::Html, r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", Clue::Html, r"__NUXT__|/_nuxt/"),
    ("Gatsby", Clue::Html, r"___gatsby"),
    ("Remix", Clue::Html, r"__remixContext"),
    ("Astro", Clue::Html, r"<astro-island"),
    ("SvelteKit", Clue::Html, r"__sveltekit|/_app/immutable/"),
    ("Angular", Clue::Html, r#"ng-version\s*=\s*["'][\d.]+"#),
    ("AngularJS", Clue::Html, r"\bng-app\b|\bangular(?:\.min)?\.js"),
    ("React", Clue::Html, r"data-reactroot|\breact(?:-dom)?(?:\.production)?(?:\.min)?\.js"),
    ("React", Clue::Html, r#"\bid\s*=\s*["']react-root["']"#),
    // サーバ側で描画した React は JSX の属性名をそのまま（キャメルケースで）出す
    ("React", Clue::Html, r#"(?-i)<meta\s+charSet="|\s(?:autoComplete|tabIndex|readOnly|maxLength|crossOrigin|srcSet|encType|spellCheck)=""#),
    // react-native-web が差し込むスタイル
    ("React Native for Web", Clue::Html, r#"\bid\s*=\s*["']react-native-stylesheet["']|\[stylesheet-group="\d"#),
    ("Vue.js", Clue::Html, r#"\bdata-v-[0-9a-f]{8}\b|data-server-rendered\s*=\s*["']?true|\bvue(?:\.global)?(?:\.prod)?(?:\.min)?\.js"#),
    // Vite などでライブラリごとに分けたチャンク（vendor-vue-ハッシュ.js・vue-router-ハッシュ.js）
    ("Vue.js", Clue::Html, r"/(?:vendor-)?vue(?:-router)?-[A-Za-z0-9_-]{8}\.js\b"),
    ("jQuery", Clue::Html, r"\bjquery(?:[.-]\d+(?:\.\d+)+)?(?:\.slim)?(?:\.min)?\.js"),
    // 配布ファイルの名前（bootstrap-grid などの公式の分割も）。Laravel の bootstrap-ハッシュ.js とは別
    ("Bootstrap", Clue::Html, r"\bbootstrap(?:-(?:grid|reboot|utilities|theme))?(?:\.bundle)?(?:\.min)?\.(?:css|js)"),
    // 4.0.0-alpha だけにあるクラス（beta で pull-*・text-xs-*・tag・navbar-toggleable が改名・削除された）
    ("Bootstrap", Clue::Html, r#"\bclass\s*=\s*["'][^"']*\b(?:pull-xs-(?:left|right)|text-xs-(?:left|center|right)|tag-pill|navbar-toggleable-(?:xs|sm|md|lg))\b"#),
    ("Font Awesome", Clue::Html, r#"\bfont(?:-family)?\s*:[^;}]*\bFontAwesome\b|\bclass\s*=\s*["']fa fa-[\w-]+"#),
    // Rocket Loader は script の type を「ハッシュ-text/javascript」に書き換える
    ("Cloudflare Rocket Loader", Clue::Html, r#"\btype\s*=\s*["'][0-9a-f]{24}-text/javascript["']|__cfRLUnblockHandlers|\bdata-cf-modified-[0-9a-f]{24}-"#),
    ("Revive Adserver", Clue::Html, r"Generated with Revive Adserver v?[\d.]+|/www/delivery/ajs\.php|\bdocument\.MAX_used\b"),
    // CDN のパスにバージョンがあるもの（ajax.googleapis.com・cdnjs・jsDelivr・bootstrapcdn）
    ("jQuery", Clue::Html, r"/jquery/\d+(?:\.\d+)+/jquery(?:\.slim)?(?:\.min)?\.js|/jquery@\d+(?:\.\d+)+/"),
    ("Font Awesome", Clue::Html, r"/font-awesome/\d+(?:\.\d+)+/css/|/(?:@fortawesome/)?fontawesome(?:-free)?@?\d+(?:\.\d+)*/"),
    // Bootstrap 3 の Glyphicons（4 で削除された）
    ("Bootstrap", Clue::Html, r#"\bclass\s*=\s*["'][^"']*\bglyphicon glyphicon-[\w-]+"#),
    ("Video.js", Clue::Html, r#"\bvideo-js(?:\.min)?\.(?:css|js)\b|\bclass\s*=\s*["'][^"']*\bvideo-js\b|\bvideojs-ie8(?:\.min)?\.js"#),
    ("Fluid Player", Clue::Html, r"cdn\.fluidplayer\.com/|\bfluidPlayer\("),
    // Amplify / amazon-cognito-identity-js が localStorage に置くキー
    ("Amazon Cognito", Clue::Html, r"\bCognitoIdentityServiceProvider\b|\bcognito-idp\.[\w-]+\.amazonaws\.com\b|\.auth\.[\w-]+\.amazoncognito\.com\b"),
    ("YubinBango", Clue::Html, r"\byubinbango(?:-core)?(?:\.min)?\.js\b"),
    ("jQuery UI", Clue::Html, r"\bjquery-ui(?:[.-]\d+(?:\.\d+)+)?(?:\.min)?\.(?:js|css)\b"),
    // TERASOLUNA の二重送信防止のトークン（値は「名前空間~キー~値」）。Spring MVC の上で動く
    ("TERASOLUNA Server Framework", Clue::Html, r"\b_TRANSACTION_TOKEN\b"),
    ("Spring MVC", Clue::Html, r"\b_TRANSACTION_TOKEN\b"),
    // Spring の form タグの属性がそのまま HTML に出ている
    ("Spring MVC", Clue::Html, r#"<form\b[^>]*\smodelAttribute\s*=\s*["']"#),
    // 偽造防止トークン（@Html.AntiForgeryToken()）
    ("ASP.NET", Clue::Html, r#"\bname\s*=\s*["']__RequestVerificationToken["']"#),
    // System.Web.Optimization のバンドル（/bundles/名前?v=ハッシュ）
    ("ASP.NET", Clue::Html, r"/bundles/[\w/.-]+\?v=[A-Za-z0-9_-]{40,}"),
    // HTML ヘルパーが出す入力チェック用の属性（jquery.validate.unobtrusive）
    ("ASP.NET MVC", Clue::Html, r#"\bdata-valmsg-for\s*=\s*["']|\bfield-validation-(?:valid|error)\b"#),
    // メールアドレスの難読化（Email Obfuscation）と、その復号のスクリプト
    ("Cloudflare", Clue::Html, r"/cdn-cgi/scripts/[0-9a-f]+/cloudflare-static/|\bdata-cfemail\s*="),
    // AVS（Adult Video Script。PHP の動画共有 CMS）のテンプレートの変数
    ("AVS (Adult Video Script)", Clue::Html, r#"\btpl_url\s*=\s*["']/templates/frontend/[\w-]+|\bmax_thumb_folders\s*="#),
    ("Ruby on Rails", Clue::Html, r#"name\s*=\s*["']csrf-param["'][^>]*content\s*=\s*["']authenticity_token"#),
    // rails-ujs（data-remote・data-method）・Turbo（data-turbo-method）
    ("Ruby on Rails", Clue::Html, r#"\bdata-remote\s*=\s*["']true["']|\bdata-(?:turbo-)?method\s*=\s*["'](?:post|put|patch|delete)["']"#),
    // Sprockets のダイジェスト付きのアセット（application-SHA256.css）
    ("Ruby on Rails", Clue::Html, r"/assets/[\w.-]+-(?:[0-9a-f]{64}|[0-9a-f]{32})\.(?:js|css)\b"),
    ("Django", Clue::Html, r"csrfmiddlewaretoken"),
    ("Laravel Livewire", Clue::Html, r"\bwire:id=|livewire(?:\.min)?\.js"),
    // Symfony の RedirectResponse の定型（Laravel・Symfony・Drupal が使う）
    ("Symfony HttpFoundation", Clue::Html, r#"content="0;url='[^']*'"\s*/>\s*<title>Redirecting to "#),
    ("Laravel", Clue::Html, r#""Laravel Version"\s*:\s*"[\d.]+""#),
    ("Laravel", Clue::Html, r"vendor\\?/laravel\\?/framework\\?/"),
    ("Laravel Debugbar", Clue::Html, r"<!-- Laravel Debugbar Widget -->|LaravelQueriesWidget"),
    ("PHP DebugBar", Clue::Html, r"PhpDebugBar\.DebugBar\("),
    // Laravel の既定のビルド（laravel-vite-plugin）は public/build/assets/名前-ハッシュ.js
    ("Laravel", Clue::Html, r"/build/assets/[\w.-]+-[A-Za-z0-9_-]{8}\.(?:js|css)\b"),
    // resources/js/bootstrap.js（axios の設定）のチャンク。CSS の Bootstrap と紛れないよう /build/assets/ の下だけ
    ("Laravel", Clue::Html, r"/build/assets/bootstrap-[A-Za-z0-9_-]{8}\.js\b"),
    // Vite の既定の出力（assets/名前-8 文字のハッシュ）と開発サーバ
    ("Vite", Clue::Html, r"/assets/[\w.-]+-[A-Za-z0-9_-]{8}\.(?:js|css)\b|/@vite/client\b"),
    // ランタイム（縮める前の名前と、縮めた後の .e = チャンクの読み込み）
    ("webpack", Clue::Html, r"__webpack_require__|\bwebpackChunk[\w$]*|\bwebpackJsonp\b|\.e\s*=\s*\(?\w+\)?\s*=>\s*Promise\.all\(Object\.keys\(\w+\.f\)"),
    // [contenthash]（16〜20 桁。Vite の 8 文字・Sprockets の 32 / 64 桁とは長さで分かれる）
    ("webpack", Clue::Html, r"[.-][0-9a-f]{16,20}(?:\.(?:bundle|chunk|min))?\.(?:js|css)\b|/static/js/[\w.-]+\.[0-9a-f]{8}\.chunk\.js\b"),
    // css-loader の [local]--[hash:base64:5]。BEM の修飾子（btn--large）と分けるため、ハッシュに数字か大文字があるものだけ
    // （規則は大文字小文字を区別しないので、ここだけ (?-i) で区別する）
    // Vue CLI（vue-cli-service）の既定の出力: js/chunk-vendors.ハッシュ.js・js/chunk-8桁のID.ハッシュ.js
    // （Create React App の 名前.ハッシュ.chunk.js とは形が違う）
    ("Vue CLI", Clue::Html, r"/(?:js|css)/chunk-(?:vendors|common|[0-9a-f]{8})\.[0-9a-f]{8}\.(?:js|css)\b"),
    ("webpack", Clue::Html, r"/(?:js|css)/chunk-(?:vendors|common|[0-9a-f]{8})\.[0-9a-f]{8}\.(?:js|css)\b"),
    ("CSS Modules", Clue::Html, r#"(?-i)\bclass="[^"]*\b[a-z][\w-]*--(?:[A-Z0-9][\w-]{4}|[a-z_-][A-Z0-9][\w-]{3}|[a-z_-]{2}[A-Z0-9][\w-]{2}|[a-z_-]{3}[A-Z0-9][\w-]|[a-z_-]{4}[A-Z0-9])[\s"]"#),
    // OpenID Connect の認可リクエスト（response_type と scope=openid）
    ("OpenID Connect", Clue::Html, r"[?&](?:amp;)?response_type=[\w%+]+[^\x22'\s]*?[?&](?:amp;)?scope=[\w%+]*\bopenid\b|[?&](?:amp;)?scope=[\w%+]*\bopenid\b[^\x22'\s]*?[?&](?:amp;)?response_type="),
    ("Sentry", Clue::Html, r"\b_sentryDebugIds\b|\bsentry-dbid-|browser\.sentry-cdn\.com|\.ingest(?:\.[a-z]+)?\.sentry\.io|\bSentry\.init\("),
    // GraphQL の URL の文字列と、名前付きのクエリ（__typename を含むもの）
    ("GraphQL", Clue::Html, r#"["'](?:https?:)?(?://[^"'\s/]+)?[^"'\s]*/(?:graphql|gql)/?["']"#),
    ("GraphQL", Clue::Html, r"(?s)\b(?:query|mutation|subscription)\s+\w+\s*(?:\([^)]{0,500}\))?\s*\{.{0,2000}?__typename"),
    ("ASP.NET Web Forms", Clue::Html, r"__VIEWSTATE"),
    ("JavaServer Faces", Clue::Html, r"(?:javax|jakarta)\.faces\.ViewState"),
    ("", Clue::Html, r#"<meta[^>]+name\s*=\s*["']?generator["']?[^>]+content\s*=\s*["']([^"'>]+)"#),
    ("", Clue::Html, r#"<meta[^>]+content\s*=\s*["']([^"'>]+)["'][^>]+name\s*=\s*["']?generator"#),
];

static TECH_RES: LazyLock<Vec<(&'static str, Clue, Regex)>> = LazyLock::new(|| {
    TECH_RULES.iter().map(|&(name, clue, re)| (name, clue, Regex::new(&format!("(?i){re}")).expect("valid regex"))).collect()
});

static HEADER_CLUES: LazyLock<HashMap<&'static str, Clue>> = LazyLock::new(|| {
    BY_CLUE
        .keys()
        .filter_map(|&clue| match clue {
            Clue::Header(n) => Some((n, clue)),
            _ => None,
        })
        .collect()
});

static BY_CLUE: LazyLock<HashMap<Clue, Vec<usize>>> = LazyLock::new(|| {
    let mut index = HashMap::<_, Vec<_>>::new();
    for (i, &(_, clue, _)) in TECH_RULES.iter().enumerate() {
        index.entry(clue).or_default().push(i);
    }
    index
});

// キャプチャが必要な規則だけ個別に再照合する。セットが大きすぎる場合は従来の照合を使う。
static HTML_SET: LazyLock<Option<regex::RegexSet>> = LazyLock::new(|| {
    regex::RegexSetBuilder::new(BY_CLUE[&Clue::Html].iter().map(|&i| TECH_RULES[i].2)).case_insensitive(true).build().ok()
});

/// 技術を探す HTML の上限
const MAX_TECH_HTML: usize = 512 * 1024;

impl Found {
    /// レスポンスヘッダ・Set-Cookie の Cookie 名・パスから技術を探す。
    pub(super) fn detect_techs_in_head(&mut self, ctx: &Ctx<'_>, res: &Response<'_>) {
        let mut inputs = Vec::new();
        for line in res.head.lines().skip(1) {
            let Some((key, value)) = line.split_once(':') else { continue };
            let key = key.trim();
            if key.eq_ignore_ascii_case("set-cookie") {
                let pair = value.split(';').next().unwrap_or("").trim();
                if let Some((name, _)) = pair.split_once('=') {
                    inputs.push((Clue::Cookie, name.trim()));
                    inputs.push((Clue::CookieValue, pair));
                }
            } else if let Some(clue) = HEADER_CLUES.get(key.to_ascii_lowercase().as_str()) {
                inputs.push((*clue, value.trim()));
            }
        }
        if res.is_ok {
            inputs.push((Clue::Path, ctx.path));
        }
        self.match_techs(&inputs);
    }

    /// HTML の本文（先頭 `MAX_TECH_HTML` まで）から技術を探す。
    pub(super) fn detect_techs_in_html(&mut self, body: &str) {
        self.match_techs(&[(Clue::Html, &body[..floor_char_boundary(body, body.len().min(MAX_TECH_HTML))])]);
    }

    /// `inputs`（場所と、そこで調べる文字列）に `TECH_RULES` を当てはめる。ある技術が見つかっても
    /// 残りの規則も当てはめ、当たった理由をすべて「技術名（理由）」として記録する。
    /// 技術名が空の規則は、ほかの規則をすべて当てはめてから調べる。
    fn match_techs(&mut self, inputs: &[(Clue, &str)]) {
        // 技術名のある規則が当たった入力（Html は本文全体なので数えない）
        let mut matched: Vec<(Clue, &str)> = Vec::new();
        let mut candidates = Vec::new();
        for &(at, text) in inputs {
            let Some(indices) = BY_CLUE.get(&at) else { continue };
            if at == Clue::Html
                && let Some(set) = HTML_SET.as_ref()
            {
                candidates.extend(set.matches(text).iter().map(|i| (indices[i], text)));
            } else {
                candidates.extend(indices.iter().map(|&i| (i, text)));
            }
        }
        // 規則順、同一規則なら受信順を保つ。汎用規則は最後に処理する。
        candidates.sort_by_key(|&(i, _)| (TECH_RULES[i].0.is_empty(), i));
        for (i, text) in candidates {
            let (name, at, ref re) = TECH_RES[i];
            let generic = name.is_empty();
            let Some(caps) = re.captures(text) else { continue };
            let tech = if generic {
                // 技術名のある規則が当たった値（X-Powered-By: PHP/8.1.2 など）は重ねて出さない
                let captured = caps.get(1).map_or("", |m| m.as_str().trim());
                if captured.is_empty() || matched.contains(&(at, text)) {
                    continue;
                }
                self.tech_name_for(captured)
            } else {
                if at != Clue::Html {
                    matched.push((at, text));
                }
                name.to_string()
            };
            let reason = match at {
                // CSP のように長い値は、当たった所だけ
                Clue::Header(n) if text.len() > 80 && !caps[0].is_empty() => format!("{n}: …{}…", &caps[0]),
                Clue::Header(n) => format!("{n}: {text}"),
                Clue::Cookie => format!("Set-Cookie: {text}"),
                Clue::CookieValue => {
                    let (name, value) = text.split_once('=').unwrap_or((text, ""));
                    let head: String = value.trim().chars().take(12).collect();
                    format!("Set-Cookie: {} の値（{head}…）", name.trim())
                }
                Clue::Path => text.to_string(),
                Clue::Html => {
                    let m = caps[0].split_whitespace().collect::<Vec<_>>().join(" ");
                    format!("HTML: {}", ellipsize(&m, 60))
                }
            };
            self.add(TECH, format!("{tech}（{reason}）"));
            if !self.seen_techs.contains(&tech) {
                self.seen_techs.push(tech);
            }
        }
    }

    /// X-Powered-By・generator などの値（`WordPress 6.4.2`・`PHP/8.1.2` など）を技術名にする。
    /// 最初の語が、この往復で見つけた技術か規則の技術名と同じならその名前にまとめる。
    fn tech_name_for(&self, value: &str) -> String {
        /// 最初の語（`PHP/8.1.2` → `php`）
        fn first_word(s: &str) -> String {
            s.split(|c: char| c.is_whitespace() || c == '/' || c == '(').next().unwrap_or("").to_ascii_lowercase()
        }
        let word = first_word(value);
        self.seen_techs
            .iter()
            .map(String::as_str)
            .chain(TECH_RULES.iter().map(|(n, _, _)| *n).filter(|n| !n.is_empty()))
            .find(|n| first_word(n) == word)
            .map_or_else(|| value.to_string(), str::to_string)
    }
}
