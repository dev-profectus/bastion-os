//! Lets `e2e/realBox.test.ts` use the commands of `tls.rs` as the window does: one request in JSON
//! per line, one answer per line. Nothing else of the app runs, so it keeps no key on the disk.

use bastion_desktop_lib::tls::{box_key, box_request};
use serde_json::{json, Value};

#[tokio::main]
async fn main() {
    for line in std::io::stdin().lines() {
        let asked: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let text = |name: &str| asked["args"][name].as_str().map(str::to_string);
        let need = |name: &str| text(name).unwrap_or_default();
        let answer = if asked["command"] == "box_key" {
            box_key(need("url")).await.map(Value::from)
        } else {
            let (key, method, path) = (need("boxKey"), need("method"), need("path"));
            box_request(need("url"), key, method, path, text("body"), need("nonce"))
                .await
                .map(|answer| json!(answer))
        };
        println!(
            "{}",
            json!({ "ok": answer.is_ok(), "value": answer.unwrap_or_else(Value::from) })
        );
    }
}
