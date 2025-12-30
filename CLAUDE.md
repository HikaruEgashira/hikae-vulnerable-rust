# Rust Vulnerable Application - セキュリティ分析

このリポジトリは**意図的に脆弱性を含むRust Webアプリケーション**です。
セキュリティツールのテストや教育目的での使用を想定しています。

> **警告**: このアプリケーションを本番環境で使用しないでください。

## 脆弱性一覧

### Critical (重大)

| 脆弱性 | ファイル | 行番号 | 説明 |
|--------|----------|--------|------|
| SQLインジェクション | `src/lib.rs` | 144-147 | ログイン時のクエリでユーザー入力を直接結合 |
| SQLインジェクション | `src/lib.rs` | 171 | ユーザーID検索でパラメータを直接結合 |
| SQLインジェクション | `src/lib.rs` | 188 | ドキュメント検索でLIKE句に直接結合 |
| SQLインジェクション | `src/lib.rs` | 208 | ドキュメントID検索で直接結合 |
| SQLインジェクション | `src/lib.rs` | 234-238 | 監査ログINSERTで複数パラメータを直接結合 |
| SQLインジェクション | `src/lib.rs` | 252-255 | 監査ログ取得でユーザーIDを直接結合 |
| コマンドインジェクション | `src/lib.rs` | 320-327 | シェルコマンドをそのまま実行 |
| コマンドインジェクション | `src/main.rs` | 306-310 | pingコマンドでホスト名を直接結合 |
| パストラバーサル | `src/lib.rs` | 331-335 | ファイルパスの検証なしに読み取り |
| パストラバーサル | `src/main.rs` | 322-335 | Webエンドポイントでファイル名を検証なしに使用 |
| パストラバーサル | `src/lib.rs` | 387-399 | ディレクトリパスの検証なしにリスト取得 |
| ハードコードされた秘密鍵 | `src/main.rs` | 30 | JWT秘密鍵がソースコードに直接記載 |
| ハードコードされたAPIキー | `src/main.rs` | 31-34 | APIキーがソースコードに直接記載 |
| デフォルト認証情報 | `src/lib.rs` | 113, 119 | `admin:admin123`と`guest:guest`がハードコード |
| XXE (XML外部エンティティ) | `src/lib.rs` | 348-368 | XXE対策なしのXMLパーサー |
| 安全でないデシリアライゼーション | `src/lib.rs` | 312-317 | bincode による検証なしのデシリアライゼーション |
| SSRF | `src/main.rs` | 412-434 | URL検証なしの外部リクエスト |
| LDAPインジェクション | `src/main.rs` | 480-490 | LDAPクエリでユーザー名を直接結合 |
| 制限なしファイルアップロード | `src/main.rs` | 493-519 | ファイル種類・パスの検証なし |
| IDOR | `src/main.rs` | 372-382 | ユーザー情報取得時の認可チェックなし |
| 平文パスワード保存 | `src/lib.rs` | 20 | パスワードが平文で保存される構造 |

### High (高)

| 脆弱性 | ファイル | 行番号 | 説明 |
|--------|----------|--------|------|
| 弱いセッショントークン生成 | `src/lib.rs` | 338-345 | ソルトなしのSHA256ハッシュ |
| レート制限なし | `src/main.rs` | 339-369 | ログインエンドポイントにレート制限なし |
| 機密情報のログ出力 | `src/lib.rs` | 150-151 | ユーザー名とパスワードがデバッグログに出力 |
| 認証情報の監査ログ記録 | `src/main.rs` | 349-354 | パスワードが監査ログに平文で記録 |

### Medium (中)

| 脆弱性 | ファイル | 行番号 | 説明 |
|--------|----------|--------|------|
| CSRF対策なし | `src/main.rs` | 全POST | CSRFトークン検証なし |
| 詳細なエラーメッセージ | `src/main.rs` | 330-334 | ファイルパスやエラー詳細が露出 |
| ユーザー列挙 | `src/main.rs` | 366 | 認証エラーメッセージでユーザー存在を判別可能 |

## 推奨される修正

### 1. SQLインジェクション対策

**現在の問題コード:**
```rust
let query = format!(
    "SELECT * FROM users WHERE username = '{}' AND password = '{}'",
    username, password
);
```

**修正方法:**
```rust
let mut stmt = conn.prepare(
    "SELECT * FROM users WHERE username = ?1 AND password = ?2"
)?;
let user = stmt.query_row(params![username, password], |row| {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        // ...
    })
})?;
```

### 2. コマンドインジェクション対策

**現在の問題コード:**
```rust
let command = format!("ping -c {} {}", count, hostname);
Command::new("sh").arg("-c").arg(command).output()
```

**修正方法:**
```rust
// ホワイトリスト検証
fn validate_hostname(hostname: &str) -> bool {
    let re = Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9\-\.]+[a-zA-Z0-9]$").unwrap();
    re.is_match(hostname) && !hostname.contains("..")
}

// シェルを経由せず直接実行
Command::new("ping")
    .args(&["-c", &count.to_string(), hostname])
    .output()
```

### 3. パストラバーサル対策

**現在の問題コード:**
```rust
pub fn read_file_content(file_path: &str) -> Result<String, std::io::Error> {
    fs::read_to_string(file_path)
}
```

**修正方法:**
```rust
use std::path::{Path, PathBuf};

pub fn read_file_content(base_dir: &Path, filename: &str) -> Result<String, std::io::Error> {
    let requested_path = base_dir.join(filename);
    let canonical_path = requested_path.canonicalize()?;

    // ベースディレクトリ内にあることを確認
    if !canonical_path.starts_with(base_dir.canonicalize()?) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access denied: path traversal detected"
        ));
    }

    fs::read_to_string(canonical_path)
}
```

### 4. 秘密鍵の管理

**現在の問題コード:**
```rust
const JWT_SECRET: &str = "super_secret_rust_key_123";
```

**修正方法:**
```rust
use std::env;

fn get_jwt_secret() -> String {
    env::var("JWT_SECRET").expect("JWT_SECRET must be set")
}
```

### 5. パスワードのハッシュ化

**現在の問題コード:**
```rust
pub password: String, // 平文で保存
```

**修正方法:**
```rust
use argon2::{self, Config};

pub fn hash_password(password: &str) -> String {
    let salt = rand::random::<[u8; 32]>();
    let config = Config::default();
    argon2::hash_encoded(password.as_bytes(), &salt, &config).unwrap()
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    argon2::verify_encoded(hash, password.as_bytes()).unwrap_or(false)
}
```

### 6. XXE対策

**修正方法:**
xml-rsの代わりに、XXE対策が施されたパーサーを使用するか、外部エンティティを無効化する設定を行う。

```rust
// quick-xmlを使用する例（デフォルトでXXEが無効）
use quick_xml::Reader;

pub fn parse_xml_safe(xml_data: &str) -> Result<...> {
    let mut reader = Reader::from_str(xml_data);
    reader.trim_text(true);
    // quick-xmlはデフォルトで外部エンティティを解決しない
    // ...
}
```

### 7. SSRF対策

**修正方法:**
```rust
use url::Url;
use std::net::IpAddr;

fn is_safe_url(url_str: &str) -> bool {
    let url = match Url::parse(url_str) {
        Ok(u) => u,
        Err(_) => return false,
    };

    // プライベートIPアドレスをブロック
    if let Some(host) = url.host_str() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ip.is_loopback() || ip.is_private() || ip.is_link_local() {
                return false;
            }
        }
        // localhostをブロック
        if host == "localhost" || host.ends_with(".local") {
            return false;
        }
    }

    // HTTPSのみ許可
    url.scheme() == "https"
}
```

### 8. レート制限の追加

**修正方法:**
```rust
use actix_web_middleware_ratelimit::{RateLimiter, MemoryStore};

// main.rsで設定
let store = MemoryStore::new();
let rate_limiter = RateLimiter::new(store)
    .with_max_requests(5)
    .with_interval(std::time::Duration::from_secs(60));

App::new()
    .wrap(rate_limiter)
    // ...
```

### 9. CSRF対策

**修正方法:**
```rust
// actix-csrf crateを使用
use actix_csrf::Csrf;

App::new()
    .wrap(Csrf::new())
    // ...
```

## 依存関係の推奨更新

```toml
[dependencies]
# セキュアなパスワードハッシュ
argon2 = "0.5"

# 安全なXMLパーサー
quick-xml = "0.31"

# URL検証
url = "2.5"

# レート制限
actix-web-middleware-ratelimit = "0.3"

# CSRF対策
actix-csrf = "0.5"
```

## ビルドと実行

```bash
cargo build
cargo run
```

## テスト用の脆弱性エンドポイント

| エンドポイント | 脆弱性 |
|---------------|--------|
| `POST /api/login` | SQLインジェクション、レート制限なし |
| `GET /api/user/{id}` | IDOR |
| `GET /api/search` | SQLインジェクション |
| `GET /file?name=...` | パストラバーサル |
| `POST /api/command` | コマンドインジェクション |
| `POST /api/ssrf/fetch` | SSRF |
| `POST /api/xml/parse` | XXE |
| `POST /api/deserialize` | 安全でないデシリアライゼーション |
| `POST /api/ldap/search` | LDAPインジェクション |
| `POST /api/file/upload` | 制限なしファイルアップロード |
