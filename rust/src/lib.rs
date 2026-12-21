use bytes::Bytes;
use jni::objects::{JByteArray, JObject, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{error::Error, io, sync::Arc, time::Duration};
use tokio::io::unix::AsyncFd;

static STOP: AtomicBool = AtomicBool::new(false);
static UP: AtomicBool = AtomicBool::new(false);
type Res<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct Pin(Vec<u8>, Arc<CryptoProvider>);

impl ServerCertVerifier for Pin {
    fn verify_server_cert(&self, ee: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        if !self.0.is_empty() && ee.windows(self.0.len()).any(|w| w == self.0.as_slice()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("kunci server tidak cocok".into()))
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.1.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.1.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

// Integer berprefiks ala QPACK
fn int(o: &mut Vec<u8>, first: u8, bits: u8, mut v: usize) {
    let max = (1usize << bits) - 1;
    if v < max {
        o.push(first | v as u8);
        return;
    }
    o.push(first | max as u8);
    v -= max;
    while v >= 128 {
        o.push((v & 127) as u8 | 128);
        v >>= 7;
    }
    o.push(v as u8);
}

fn request() -> Vec<u8> {
    let mut b = vec![0, 0];
    for (k, v) in [(":method", "CONNECT"), (":protocol", "cf-connect-ip"), (":scheme", "https"),
        (":authority", "cloudflareaccess.com"), (":path", "/"), ("capsule-protocol", "?1")] {
        int(&mut b, 0x20, 3, k.len());
        b.extend_from_slice(k.as_bytes());
        int(&mut b, 0, 7, v.len());
        b.extend_from_slice(v.as_bytes());
    }
    let mut f = vec![1, 0x40 | (b.len() >> 8) as u8, b.len() as u8];
    f.extend(b);
    f
}

async fn session(fd: i32, key: Vec<u8>, server: Vec<u8>, ip: String) -> Res<()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let pair = rcgen::KeyPair::try_from(key.as_slice())?;
    let cert = rcgen::CertificateParams::new(Vec::<String>::new())?.self_signed(&pair)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin(server, provider)))
        .with_client_auth_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key.into()))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15))).initial_mtu(1350);
    cfg.transport_config(Arc::new(transport));
    let mut ep = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    ep.set_default_client_config(cfg);
    let connecting = ep.connect(format!("{ip}:443").parse()?, "consumer-masque.cloudflareclient.com")?;
    let conn = tokio::time::timeout(Duration::from_secs(10), connecting).await??;

    let mut control = conn.open_uni().await?;
    control.write_all(&[0, 4, 5, 0x33, 1, 0x42, 0x76, 1]).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&request()).await?;

    let mut head = [0u8; 2];
    recv.read_exact(&mut head).await?;
    let mut len = (head[1] & 63) as usize;
    for _ in 1..(1usize << (head[1] >> 6)) {
        let mut x = [0u8];
        recv.read_exact(&mut x).await?;
        len = (len << 8) | x[0] as usize;
    }
    let mut block = vec![0; len.min(4096)];
    recv.read_exact(&mut block).await?;
    if head[0] != 1 || block.get(2) != Some(&0xd9) {
        return Err(format!("server menolak: {:02x?}", &block[..block.len().min(12)]).into());
    }
    UP.store(true, SeqCst);

    let dup = unsafe { libc::dup(fd) };
    if dup < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let tun = AsyncFd::new(unsafe { OwnedFd::from_raw_fd(dup) })?;
    let mut buf = [0u8; 2050];
    loop {
        tokio::select! {
            ready = tun.readable() => {
                let mut guard = ready?;
                let read = guard.try_io(|f| {
                    let n = unsafe { libc::read(f.as_raw_fd(), buf[2..].as_mut_ptr().cast(), 2048) };
                    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                });
                if let Ok(n) = read {
                    let _ = conn.send_datagram(Bytes::copy_from_slice(&buf[..n? + 2]));
                }
            }
            packet = conn.read_datagram() => {
                let p = packet?;
                if p.len() > 2 && p[0] == 0 && p[1] == 0 {
                    unsafe { libc::write(tun.get_ref().as_raw_fd(), p[2..].as_ptr().cast(), p.len() - 2) };
                }
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_id_usque_lite_TunnelService_tunnel(mut env: JNIEnv, _t: JObject, fd: jint, key: JByteArray, server: JByteArray, ip: JString) -> jstring {
    STOP.store(false, SeqCst);
    let key = env.convert_byte_array(&key).unwrap_or_default();
    let server = env.convert_byte_array(&server).unwrap_or_default();
    let ip: String = env.get_string(&ip).map(Into::into).unwrap_or_default();
    let out = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt.block_on(async {
            let stop = async {
                while !STOP.load(SeqCst) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            };
            tokio::select! {
                _ = stop => "berhenti".to_string(),
                r = session(fd, key, server, ip) => r.err().map(|e| e.to_string()).unwrap_or_default(),
            }
        }),
        Err(e) => e.to_string(),
    };
    UP.store(false, SeqCst);
    env.new_string(out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_id_usque_lite_TunnelService_halt(_e: JNIEnv, _c: JObject) {
    STOP.store(true, SeqCst);
}

#[no_mangle]
pub extern "system" fn Java_id_usque_lite_TunnelService_connected(_e: JNIEnv, _c: JObject) -> jboolean {
    UP.load(SeqCst) as jboolean
}
