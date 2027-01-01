//! The only way from this app to a box on the network: TLS 1.3 with whoever holds one given key.
//!
//! The window cannot do this. Its own `fetch` neither accepts a certificate that no authority
//! signed nor says which one it saw, so its content security policy keeps it off the network and
//! every request to a box comes through `box_request`, which does not work without a key.

use reqwest::{redirect, Method, Url};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, PeerIncompatible,
    SignatureScheme,
};
use serde::Serialize;
use std::error::Error;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT: Duration = Duration::from_secs(4);
/// The assistant may take half a minute.
const ANSWER: Duration = Duration::from_secs(60);
const MAX_ANSWER: usize = 8 * 1024 * 1024;
/// The whole audit log, which only grows and which others on the network can make grow faster.
const MAX_EXPORT: usize = 32 * 1024 * 1024;

fn max_answer(path: &str) -> usize {
    if path.starts_with("/api/audit/export?") {
        MAX_EXPORT
    } else {
        MAX_ANSWER
    }
}

/// How every Ed25519 public key starts in a certificate (RFC 8410); the 32 bytes of the key follow.
const ED25519: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// What went wrong, in the words `api.ts` knows.
const SILENT: &str = "silent";
const OUTDATED: &str = "outdated";
const UNPROVEN: &str = "unproven";

type BoxKey = [u8; 32];

fn key_in(certificate: &CertificateDer<'_>) -> Option<BoxKey> {
    let info = ParsedCertificate::try_from(certificate)
        .ok()?
        .subject_public_key_info();
    info.strip_prefix(&ED25519)?.try_into().ok()
}

/// Accepts one key, or any Ed25519 key when it only has to be learnt. No name, date or authority
/// is looked at: none of them says anything about a box at home.
#[derive(Debug)]
struct OnlyKey {
    expected: Option<BoxKey>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for OnlyKey {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match (key_in(certificate), self.expected) {
            (Some(shown), Some(expected)) if shown == expected => {}
            (Some(_), None) => {}
            _ => return Err(CertificateError::ApplicationVerificationFailure.into()),
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    /// Anyone can show a certificate. This is where the other side proves that the key is its own.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn config(expected: Option<BoxKey>) -> Result<ClientConfig, TlsError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OnlyKey { expected, provider }))
        .with_no_client_auth();
    // A resumed session is accepted without looking at the key again.
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    Ok(config)
}

fn reason(error: &(dyn Error + 'static)) -> &'static str {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(tls) = error.downcast_ref::<TlsError>() {
            return match tls {
                TlsError::InvalidMessage(_) => OUTDATED, // it answered, but not in TLS
                _ => UNPROVEN,
            };
        }
        // `source` of an io::Error skips the error it carries.
        next = match error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => error.source(),
        };
    }
    SILENT
}

/// The address of a box: `https://` and nothing after the port.
fn address(url: &str) -> Result<Url, String> {
    let url = Url::parse(url).map_err(|_| UNPROVEN.to_string())?;
    let bare = url.username().is_empty() && url.password().is_none() && url.path() == "/";
    if url.scheme() != "https" || !bare || url.query().is_some() || url.fragment().is_some() {
        return Err(UNPROVEN.to_string());
    }
    Ok(url)
}

fn parse_key(key: &str) -> Result<BoxKey, String> {
    key.strip_prefix("ed25519:")
        .and_then(|raw| hex::decode(raw).ok())
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| UNPROVEN.to_string())
}

/// The key that whoever answers at `url` has just proved to hold. Anyone has one: it says nothing
/// about whose. Nothing but the handshake is sent.
#[tauri::command]
pub async fn box_key(url: String) -> Result<String, String> {
    let url = address(&url)?;
    let host = url.host_str().ok_or(UNPROVEN)?.trim_matches(['[', ']']);
    let port = url.port_or_known_default().ok_or(UNPROVEN)?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| UNPROVEN)?;
    let connector = TlsConnector::from(Arc::new(config(None).map_err(|_| UNPROVEN)?));
    let greet = async {
        let tcp = TcpStream::connect((host, port)).await?;
        connector.connect(name, tcp).await
    };
    // One limit for all of it: a box that answers a byte at a time must not hold up the others.
    let stream = tokio::time::timeout(CONNECT, greet)
        .await
        .map_err(|_| SILENT)?
        .map_err(|e| reason(&e))?;
    let shown = stream.get_ref().1.peer_certificates().unwrap_or_default();
    let key = shown.first().and_then(key_in).ok_or(UNPROVEN)?;
    Ok(format!("ed25519:{}", hex::encode(key)))
}

#[derive(Debug, Serialize)]
pub struct BoxAnswer {
    pub status: u16,
    pub content_type: String,
    pub signature: Option<String>,
    /// In hex.
    pub body: String,
}

/// Asks the box that holds `box_key`. Whoever else answers learns nothing of the request.
#[tauri::command]
pub async fn box_request(
    url: String,
    box_key: String,
    method: String,
    path: String,
    body: Option<String>,
    nonce: String,
) -> Result<BoxAnswer, String> {
    let key = parse_key(&box_key)?;
    let method = match method.as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        _ => return Err(UNPROVEN.to_string()),
    };
    let base = address(&url)?;
    let target = base.join(&path).map_err(|_| UNPROVEN)?;
    // What is asked is what the window will check the signature against, to the letter.
    let same = path.starts_with("/api/") && target.as_str() == format!("{}{}", base, &path[1..]);
    if !same || target.fragment().is_some() {
        return Err(UNPROVEN.to_string());
    }

    // A client of its own for each request, so that no connection made for another key is reused.
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(config(Some(key)).map_err(|_| UNPROVEN)?)
        .https_only(true)
        .no_proxy()
        .redirect(redirect::Policy::none())
        .connect_timeout(CONNECT)
        .timeout(ANSWER)
        .build()
        .map_err(|e| e.to_string())?;
    let mut request = client
        .request(method, target)
        .header("Content-Type", "application/json")
        .header("X-Bastion-Nonce", nonce);
    if let Some(body) = body {
        request = request.body(body);
    }
    let mut answer = request.send().await.map_err(|e| reason(&e))?;

    let header = |name: &str| {
        let value = answer.headers().get(name)?;
        value.to_str().ok().map(str::to_string)
    };
    let content_type = header("Content-Type").unwrap_or_default();
    let signature = header("X-Bastion-Signature");
    let status = answer.status().as_u16();
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(|e| reason(&e))? {
        if bytes.len() + chunk.len() > max_answer(&path) {
            return Err(UNPROVEN.to_string());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(BoxAnswer {
        status,
        content_type,
        signature,
        body: hex::encode(bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PublicKeyData, PKCS_ECDSA_P256_SHA256, PKCS_ED25519};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{HandshakeKind, ServerConfig, SupportedProtocolVersion};
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const HELLO: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
        X-Bastion-Signature: ab\r\nContent-Length: 2\r\n\r\n{}";

    /// Shows the certificate of one key and signs with another; the same one for an honest box.
    #[derive(Debug)]
    struct Shown(Arc<CertifiedKey>);

    impl ResolvesServerCert for Shown {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn new_key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ED25519).unwrap()
    }

    fn name_of(key: &KeyPair) -> String {
        format!("ed25519:{}", hex::encode(key.der_bytes()))
    }

    fn server(
        shows: &KeyPair,
        signs: &KeyPair,
        version: &'static SupportedProtocolVersion,
    ) -> TlsAcceptor {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let certificate = CertificateParams::new(vec!["bastion.local".to_string()])
            .unwrap()
            .self_signed(shows)
            .unwrap();
        let secret = PrivateKeyDer::try_from(signs.serialize_der()).unwrap();
        let secret = provider.key_provider.load_private_key(secret).unwrap();
        let shown = CertifiedKey::new(vec![certificate.der().clone()], secret);
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Shown(Arc::new(shown))));
        TlsAcceptor::from(Arc::new(config))
    }

    /// Answers the first connection as the first acceptor, and so on; the last one stays.
    struct Lan {
        address: SocketAddr,
        /// The requests that whoever listens could read.
        read: Arc<Mutex<Vec<String>>>,
    }

    impl Lan {
        async fn new(acceptors: Vec<TlsAcceptor>, answer: Vec<u8>) -> Lan {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let read = Arc::new(Mutex::new(Vec::new()));
            let seen = read.clone();
            tokio::spawn(async move {
                let mut turn = 0;
                loop {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let acceptor = acceptors[turn.min(acceptors.len() - 1)].clone();
                    turn += 1;
                    let (seen, answer) = (seen.clone(), answer.clone());
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buffer = vec![0; 4096];
                        if let Ok(n @ 1..) = tls.read(&mut buffer).await {
                            let text = String::from_utf8_lossy(&buffer[..n]).into_owned();
                            seen.lock().unwrap().push(text);
                            let _ = tls.write_all(&answer).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            });
            Lan { address, read }
        }

        async fn honest(key: &KeyPair, answer: &str) -> Lan {
            let tls13 = server(key, key, &rustls::version::TLS13);
            Lan::new(vec![tls13], answer.as_bytes().to_vec()).await
        }

        fn url(&self) -> String {
            format!("https://{}", self.address)
        }

        async fn ask(&self, key: &KeyPair) -> Result<BoxAnswer, String> {
            ask(&self.url(), &name_of(key), "/api/state").await
        }

        fn read(&self) -> Vec<String> {
            self.read.lock().unwrap().clone()
        }
    }

    async fn ask(url: &str, key: &str, path: &str) -> Result<BoxAnswer, String> {
        let [url, key, path] = [url, key, path].map(str::to_string);
        let secret = Some("recovery".to_string());
        box_request(url, key, "POST".into(), path, secret, "ab".repeat(16)).await
    }

    #[tokio::test]
    async fn the_box_is_known_by_its_key_and_answers() {
        let key = new_key();
        let lan = Lan::honest(&key, HELLO).await;

        assert_eq!(box_key(lan.url()).await.unwrap(), name_of(&key));
        assert_eq!(lan.read(), Vec::<String>::new());

        let answer = lan.ask(&key).await.unwrap();
        assert_eq!((answer.status, answer.body.as_str()), (200, "7b7d"));
        assert_eq!(answer.content_type, "application/json");
        assert_eq!(answer.signature.as_deref(), Some("ab"));
        assert!(lan.read()[0].starts_with("POST /api/state HTTP/1.1\r\n"));
        assert!(lan.read()[0].contains(&format!("x-bastion-nonce: {}", "ab".repeat(16))));
    }

    #[tokio::test]
    async fn another_key_learns_nothing_of_the_request() {
        let lan = Lan::honest(&new_key(), HELLO).await;

        assert_eq!(lan.ask(&new_key()).await.unwrap_err(), UNPROVEN);
        assert_eq!(lan.read(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn the_certificate_of_the_box_is_worthless_without_its_key() {
        let real = new_key();
        let thief = server(&real, &new_key(), &rustls::version::TLS13);
        let lan = Lan::new(vec![thief], HELLO.into()).await;

        assert_eq!(box_key(lan.url()).await.unwrap_err(), UNPROVEN);
        assert_eq!(lan.ask(&real).await.unwrap_err(), UNPROVEN);
        assert_eq!(lan.read(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_box_replaced_between_two_requests_is_noticed() {
        let real = new_key();
        let fake = new_key();
        let tls13 = &rustls::version::TLS13;
        let turns = vec![server(&real, &real, tls13), server(&fake, &fake, tls13)];
        let lan = Lan::new(turns, HELLO.into()).await;

        assert!(lan.ask(&real).await.is_ok());
        assert_eq!(lan.ask(&real).await.unwrap_err(), UNPROVEN);
        assert_eq!(lan.read().len(), 1);
    }

    #[tokio::test]
    async fn every_connection_proves_the_key_again() {
        let lan = Lan::honest(&new_key(), HELLO).await;
        let connector = TlsConnector::from(Arc::new(config(None).unwrap()));
        for _ in 0..2 {
            let tcp = TcpStream::connect(lan.address).await.unwrap();
            let name = ServerName::from(lan.address.ip());
            let mut tls = connector.connect(name, tcp).await.unwrap();
            // The ticket to resume with comes after the handshake.
            tls.write_all(b"x").await.unwrap();
            let _ = tls.read_to_end(&mut Vec::new()).await;
            assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
        }
    }

    #[tokio::test]
    async fn other_kinds_of_key_and_older_tls_are_refused() {
        let ecdsa = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let real = new_key();
        for acceptor in [
            server(&ecdsa, &ecdsa, &rustls::version::TLS13),
            server(&real, &real, &rustls::version::TLS12),
        ] {
            let lan = Lan::new(vec![acceptor], HELLO.into()).await;
            assert_eq!(box_key(lan.url()).await.unwrap_err(), UNPROVEN);
            assert_eq!(lan.ask(&real).await.unwrap_err(), UNPROVEN);
            assert_eq!(lan.read(), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn a_box_without_tls_is_told_apart_and_gets_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let read = Arc::new(Mutex::new(Vec::new()));
        let seen = read.clone();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0; 4096];
                let n = tcp.read(&mut buffer).await.unwrap();
                seen.lock().unwrap().extend_from_slice(&buffer[..n]);
                let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });

        assert_eq!(box_key(url.clone()).await.unwrap_err(), OUTDATED);
        let refused = ask(&url, &name_of(&new_key()), "/api/state").await;
        assert_eq!(refused.unwrap_err(), OUTDATED);
        let read = read.lock().unwrap();
        assert!(!read.is_empty());
        for secret in ["recovery", "/api/state"] {
            assert!(!String::from_utf8_lossy(&read).contains(secret));
        }
    }

    #[test]
    fn a_damaged_certificate_holds_no_key_of_ours() {
        let pair = new_key();
        let made = CertificateParams::new(vec!["bastion.local".to_string()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let whole = made.der().to_vec();
        let ours: BoxKey = pair.public_key_raw().try_into().unwrap();
        let key_of = |der: Vec<u8>| key_in(&CertificateDer::from(der));
        assert_eq!(key_of(whole.clone()), Some(ours));

        for length in 0..whole.len() {
            assert_eq!(key_of(whole[..length].to_vec()), None, "cut at {length}");
        }
        assert_eq!(key_of([&whole[..], &[0]].concat()), None);
        let start = whole.windows(32).position(|part| part == ours).unwrap();
        for at in start - ED25519.len()..start + ours.len() {
            let mut changed = whole.clone();
            changed[at] ^= 1;
            assert_ne!(key_of(changed), Some(ours), "changed at {at}");
        }
    }

    #[tokio::test]
    async fn a_box_that_never_answers_does_not_hold_up_the_app() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());

        let answer = tokio::time::timeout(CONNECT * 2, box_key(url)).await;
        assert_eq!(answer.unwrap().unwrap_err(), SILENT);
    }

    #[tokio::test]
    async fn redirects_are_not_followed_and_answers_have_a_limit() {
        let key = new_key();
        let elsewhere = Lan::honest(&key, HELLO).await;
        let moved = format!(
            "HTTP/1.1 307 Moved\r\nLocation: {}/api/state\r\nContent-Length: 0\r\n\r\n",
            elsewhere.url()
        );
        let lan = Lan::honest(&key, &moved).await;
        assert_eq!(lan.ask(&key).await.unwrap().status, 307);
        assert_eq!(elsewhere.read(), Vec::<String>::new());

        let endless = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(MAX_ANSWER + 1));
        let lan = Lan::honest(&key, &endless).await;
        assert_eq!(lan.ask(&key).await.unwrap_err(), UNPROVEN);

        for (path, limit) in [
            ("/api/audit/export?format=csv", MAX_EXPORT),
            ("/api/audit/exported", MAX_ANSWER),
            ("/api/state?/api/audit/export?", MAX_ANSWER),
        ] {
            assert_eq!(max_answer(path), limit, "{path}");
        }
        let long = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(MAX_ANSWER + 1));
        let lan = Lan::honest(&key, &long).await;
        let answer = ask(&lan.url(), &name_of(&key), "/api/audit/export?format=csv").await;
        assert_eq!(answer.unwrap().body.len(), 2 * (MAX_ANSWER + 1));
    }

    #[tokio::test]
    async fn only_the_api_of_a_box_over_tls_can_be_asked() {
        let key = new_key();
        let lan = Lan::honest(&key, HELLO).await;
        let (url, name) = (lan.url(), name_of(&key));

        let clear = url.replace("https", "http");
        for url in [
            &clear,
            &format!("{url}/x"),
            &format!("{url}?x"),
            "",
            "ftp://a",
        ] {
            assert_eq!(box_key(url.to_string()).await.unwrap_err(), UNPROVEN);
            assert_eq!(ask(url, &name, "/api/state").await.unwrap_err(), UNPROVEN);
        }
        let paths = [
            "",
            "/",
            "/docs",
            "/api/../docs",
            "//evil/api/",
            "https://evil/api/",
            "/api/#a",
        ];
        for path in paths {
            assert_eq!(
                ask(&url, &name, path).await.unwrap_err(),
                UNPROVEN,
                "{path}"
            );
        }
        for key in [
            "",
            "ed25519:",
            "ed25519:zz",
            &name[8..],
            &format!("{name}ab"),
        ] {
            assert_eq!(ask(&url, key, "/api/state").await.unwrap_err(), UNPROVEN);
        }
        assert_eq!(lan.read(), Vec::<String>::new());
    }
}
