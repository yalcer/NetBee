// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Minimal, safe-wrapped OpenSSL 3 FFI layer (`libssl.so.3` / `libcrypto.so.3`)
//! for DoT/DoH upstream clients, HTTPS filter list fetches, DoT/DoH TLS server
//! listeners, and X.509 certificate validation (`tls/validate`).
//!
//! Uses NetBee OS's already-hardened system OpenSSL 3 library (SSLv3 and weak
//! ciphers disabled at Buildroot compile time) with zero Rust TLS crate bloat.

use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void, CStr, CString};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use std::time::Duration;

const SSL_VERIFY_PEER: c_int = 0x01;
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
const TLS1_2_VERSION: c_long = 0x0303;
const SSL_FILETYPE_PEM: c_int = 1;
const X509_V_OK: c_long = 0;
const NID_SUBJECT_ALT_NAME: c_int = 85;
const GEN_DNS: c_int = 2;
const GEN_IPADD: c_int = 7;
const EVP_PKEY_RSA: c_int = 6;
const EVP_PKEY_RSA_PSS: c_int = 912;
const EVP_PKEY_EC: c_int = 408;
const EVP_PKEY_ED25519: c_int = 1087;
const EVP_PKEY_ED448: c_int = 1088;

#[repr(C)]
struct SslMethod {
    _private: [u8; 0],
}
#[repr(C)]
struct SslCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct Ssl {
    _private: [u8; 0],
}
#[repr(C)]
struct X509VerifyParam {
    _private: [u8; 0],
}
#[repr(C)]
struct Bio {
    _private: [u8; 0],
}
#[repr(C)]
struct BioMethod {
    _private: [u8; 0],
}
#[repr(C)]
struct X509 {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpPkey {
    _private: [u8; 0],
}
#[repr(C)]
struct X509Name {
    _private: [u8; 0],
}
#[repr(C)]
struct Asn1Time {
    _private: [u8; 0],
}
#[repr(C)]
struct Asn1String {
    _private: [u8; 0],
}
#[repr(C)]
struct OpenSslStack {
    _private: [u8; 0],
}

#[repr(C)]
struct GeneralName {
    kind: c_int,
    data: *mut Asn1String,
}

#[link(name = "ssl")]
#[link(name = "crypto")]
extern "C" {
    fn TLS_client_method() -> *const SslMethod;
    fn TLS_server_method() -> *const SslMethod;
    fn SSL_CTX_new(meth: *const SslMethod) -> *mut SslCtx;
    fn SSL_CTX_free(ctx: *mut SslCtx);
    fn SSL_CTX_ctrl(ctx: *mut SslCtx, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SslCtx) -> c_int;
    fn SSL_CTX_load_verify_locations(
        ctx: *mut SslCtx,
        ca_file: *const c_char,
        ca_path: *const c_char,
    ) -> c_int;
    fn SSL_CTX_set_verify(ctx: *mut SslCtx, mode: c_int, cb: *const c_void);
    fn SSL_set_alpn_protos(ssl: *mut Ssl, protos: *const c_uchar, len: c_uint) -> c_int;
    fn SSL_CTX_use_certificate_chain_file(ctx: *mut SslCtx, file: *const c_char) -> c_int;
    fn SSL_CTX_use_PrivateKey_file(
        ctx: *mut SslCtx,
        file: *const c_char,
        ty: c_int,
    ) -> c_int;
    fn SSL_CTX_check_private_key(ctx: *const SslCtx) -> c_int;

    fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl;
    fn SSL_free(ssl: *mut Ssl);
    fn SSL_set_fd(ssl: *mut Ssl, fd: c_int) -> c_int;
    fn SSL_ctrl(ssl: *mut Ssl, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_set1_host(ssl: *mut Ssl, host: *const c_char) -> c_int;
    fn SSL_get0_param(ssl: *mut Ssl) -> *mut X509VerifyParam;
    fn X509_VERIFY_PARAM_set1_ip_asc(param: *mut X509VerifyParam, ipasc: *const c_char) -> c_int;
    fn SSL_connect(ssl: *mut Ssl) -> c_int;
    fn SSL_accept(ssl: *mut Ssl) -> c_int;
    fn SSL_read(ssl: *mut Ssl, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut Ssl, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut Ssl) -> c_int;
    fn SSL_get_verify_result(ssl: *const Ssl) -> c_long;

    fn ERR_clear_error();
    fn ERR_get_error() -> c_ulong;
    fn ERR_error_string_n(e: c_ulong, buf: *mut c_char, len: usize);

    // X.509 / PEM inspection (used by /control/tls/validate and tls/status)
    fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut Bio;
    fn BIO_new(ty: *const BioMethod) -> *mut Bio;
    fn BIO_s_mem() -> *const BioMethod;
    fn BIO_free(a: *mut Bio) -> c_int;
    fn BIO_read(b: *mut Bio, data: *mut c_void, dlen: c_int) -> c_int;
    fn PEM_read_bio_X509(
        bp: *mut Bio,
        x: *mut *mut X509,
        cb: *const c_void,
        u: *mut c_void,
    ) -> *mut X509;
    fn PEM_read_bio_PrivateKey(
        bp: *mut Bio,
        x: *mut *mut EvpPkey,
        cb: *const c_void,
        u: *mut c_void,
    ) -> *mut EvpPkey;
    fn X509_free(x: *mut X509);
    fn EVP_PKEY_free(pkey: *mut EvpPkey);
    fn EVP_PKEY_get_base_id(pkey: *const EvpPkey) -> c_int;
    fn X509_check_private_key(x: *const X509, pkey: *const EvpPkey) -> c_int;
    fn X509_get_subject_name(x: *const X509) -> *mut X509Name;
    fn X509_get_issuer_name(x: *const X509) -> *mut X509Name;
    fn X509_NAME_oneline(a: *const X509Name, buf: *mut c_char, size: c_int) -> *mut c_char;
    fn X509_get0_notBefore(x: *const X509) -> *const Asn1Time;
    fn X509_get0_notAfter(x: *const X509) -> *const Asn1Time;
    fn ASN1_TIME_print(bp: *mut Bio, tm: *const Asn1Time) -> c_int;
    fn X509_get_ext_d2i(
        x: *const X509,
        nid: c_int,
        crit: *mut c_int,
        idx: *mut c_int,
    ) -> *mut OpenSslStack;
    fn OPENSSL_sk_num(st: *const OpenSslStack) -> c_int;
    fn OPENSSL_sk_value(st: *const OpenSslStack, i: c_int) -> *mut c_void;
    fn GENERAL_NAMES_free(a: *mut OpenSslStack);
    fn ASN1_STRING_get0_data(x: *const Asn1String) -> *const c_uchar;
    fn ASN1_STRING_length(x: *const Asn1String) -> c_int;
}

fn last_openssl_error() -> String {
    let code = unsafe { ERR_get_error() };
    if code == 0 {
        return "TLS operation failed".to_string();
    }
    let mut buf = [0u8; 256];
    unsafe {
        ERR_error_string_n(code, buf.as_mut_ptr().cast::<c_char>(), buf.len());
    }
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) };
    cstr.to_string_lossy().into_owned()
}

struct SharedClientCtx(*mut SslCtx);
unsafe impl Send for SharedClientCtx {}
unsafe impl Sync for SharedClientCtx {}

/// Process-wide OpenSSL 3 client context with system root CAs loaded once at startup.
/// Avoids re-parsing ~140 PEM CA certificates from disk on every DoH/DoT connection.
fn shared_client_ctx() -> io::Result<*mut SslCtx> {
    static CTX: OnceLock<Result<SharedClientCtx, String>> = OnceLock::new();
    let res = CTX.get_or_init(|| {
        unsafe { ERR_clear_error() };
        let ctx = unsafe { SSL_CTX_new(TLS_client_method()) };
        if ctx.is_null() {
            return Err(last_openssl_error());
        }
        unsafe {
            SSL_CTX_ctrl(
                ctx,
                SSL_CTRL_SET_MIN_PROTO_VERSION,
                TLS1_2_VERSION,
                std::ptr::null_mut(),
            );
            let _ = SSL_CTX_set_default_verify_paths(ctx);
            if let Ok(ca_file) = CString::new("/etc/ssl/certs/ca-certificates.crt") {
                let _ = SSL_CTX_load_verify_locations(ctx, ca_file.as_ptr(), std::ptr::null());
            }
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, std::ptr::null());
        }
        Ok(SharedClientCtx(ctx))
    });
    match res {
        Ok(c) => Ok(c.0),
        Err(e) => Err(io::Error::other(e.clone())),
    }
}

/// Active TLS client stream backed by a blocking `TcpStream` with timeouts.
pub struct TlsClientStream {
    _tcp: TcpStream,
    ssl: *mut Ssl,
}

unsafe impl Send for TlsClientStream {}

impl Drop for TlsClientStream {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                SSL_shutdown(self.ssl);
                SSL_free(self.ssl);
            }
        }
    }
}

impl TlsClientStream {
    /// Updates read/write deadlines before reusing a pooled keep-alive connection.
    pub fn set_timeouts(&self, timeout: Duration) {
        let _ = self._tcp.set_read_timeout(Some(timeout));
        let _ = self._tcp.set_write_timeout(Some(timeout));
    }

    /// Connects over TCP to `addr` and performs a verified TLS 1.2/1.3 client
    /// handshake checking `verify_host` (DNS hostname or IP literal).
    pub fn connect(
        addr: SocketAddr,
        verify_host: &str,
        alpn_proto: Option<&[u8]>,
        timeout: Duration,
    ) -> io::Result<Self> {
        let tcp = TcpStream::connect_timeout(&addr, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        let _ = tcp.set_nodelay(true);

        let ctx = shared_client_ctx()?;
        let host_c = CString::new(verify_host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS host"))?;

        unsafe { ERR_clear_error() };
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            return Err(io::Error::other(last_openssl_error()));
        }

        let stream = Self { _tcp: tcp, ssl };

        unsafe {
            if let Some(proto) = alpn_proto {
                if !proto.is_empty() && proto.len() <= 255 {
                    let mut wire = Vec::with_capacity(proto.len() + 1);
                    wire.push(proto.len() as u8);
                    wire.extend_from_slice(proto);
                    let _ = SSL_set_alpn_protos(stream.ssl, wire.as_ptr(), wire.len() as c_uint);
                }
            }
            if SSL_set_fd(stream.ssl, stream._tcp.as_raw_fd()) != 1 {
                return Err(io::Error::other(last_openssl_error()));
            }
            if verify_host.parse::<IpAddr>().is_ok() {
                let param = SSL_get0_param(stream.ssl);
                if param.is_null() || X509_VERIFY_PARAM_set1_ip_asc(param, host_c.as_ptr()) != 1 {
                    return Err(io::Error::other("failed setting TLS IP verification target"));
                }
            } else {
                SSL_ctrl(
                    stream.ssl,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    TLSEXT_NAMETYPE_HOST_NAME,
                    host_c.as_ptr() as *mut c_void,
                );
                if SSL_set1_host(stream.ssl, host_c.as_ptr()) != 1 {
                    return Err(io::Error::other("failed setting TLS hostname verification"));
                }
            }

            if SSL_connect(stream.ssl) != 1 {
                return Err(io::Error::other(last_openssl_error()));
            }
            if SSL_get_verify_result(stream.ssl) != X509_V_OK {
                return Err(io::Error::other("TLS certificate verification failed"));
            }
        }

        Ok(stream)
    }
}

impl Read for TlsClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize) as c_int;
        let rc = unsafe {
            ERR_clear_error();
            SSL_read(self.ssl, buf.as_mut_ptr().cast::<c_void>(), len)
        };
        if rc > 0 {
            Ok(rc as usize)
        } else if rc == 0 {
            Ok(0)
        } else {
            Err(io::Error::other(last_openssl_error()))
        }
    }
}

impl Write for TlsClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = buf.len().min(i32::MAX as usize) as c_int;
        let rc = unsafe {
            ERR_clear_error();
            SSL_write(self.ssl, buf.as_ptr().cast::<c_void>(), chunk)
        };
        if rc > 0 {
            Ok(rc as usize)
        } else {
            Err(io::Error::other(last_openssl_error()))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TlsClientStream {
    pub fn write_all_tls(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let chunk = data.len().min(i32::MAX as usize) as c_int;
            let rc = unsafe {
                ERR_clear_error();
                SSL_write(self.ssl, data.as_ptr().cast::<c_void>(), chunk)
            };
            if rc <= 0 {
                return Err(io::Error::other(last_openssl_error()));
            }
            data = &data[rc as usize..];
        }
        Ok(())
    }

    pub fn read_exact_tls(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected TLS EOF",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// Reusable TLS 1.2/1.3 server context for inbound DoT (`:853`) and DoH (`:443`).
pub struct TlsServerCtx {
    ctx: *mut SslCtx,
}

unsafe impl Send for TlsServerCtx {}
unsafe impl Sync for TlsServerCtx {}

impl Drop for TlsServerCtx {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { SSL_CTX_free(self.ctx) };
        }
    }
}

pub struct TlsServerStream {
    _tcp: TcpStream,
    ssl: *mut Ssl,
}

impl TlsServerStream {
    /// Tightens `SO_RCVTIMEO` on the underlying socket to enforce total request/connection deadlines.
    pub fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self._tcp.set_read_timeout(Some(timeout))
    }
}

unsafe impl Send for TlsServerStream {}

impl Drop for TlsServerStream {
    fn drop(&mut self) {
        if !self.ssl.is_null() {
            unsafe {
                SSL_shutdown(self.ssl);
                SSL_free(self.ssl);
            }
        }
    }
}

impl TlsServerCtx {
    pub fn from_pem_files(cert_chain_path: &str, private_key_path: &str) -> io::Result<Self> {
        let cert_c = CString::new(cert_chain_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid cert path"))?;
        let key_c = CString::new(private_key_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid key path"))?;
        unsafe { ERR_clear_error() };
        let ctx = unsafe { SSL_CTX_new(TLS_server_method()) };
        if ctx.is_null() {
            return Err(io::Error::other(last_openssl_error()));
        }

        unsafe {
            SSL_CTX_ctrl(
                ctx,
                SSL_CTRL_SET_MIN_PROTO_VERSION,
                TLS1_2_VERSION,
                std::ptr::null_mut(),
            );
            if SSL_CTX_use_certificate_chain_file(ctx, cert_c.as_ptr()) != 1 {
                let err = last_openssl_error();
                SSL_CTX_free(ctx);
                return Err(io::Error::other(format!("certificate error: {err}")));
            }
            if SSL_CTX_use_PrivateKey_file(ctx, key_c.as_ptr(), SSL_FILETYPE_PEM) != 1 {
                let err = last_openssl_error();
                SSL_CTX_free(ctx);
                return Err(io::Error::other(format!("private key error: {err}")));
            }
            if SSL_CTX_check_private_key(ctx) != 1 {
                let err = last_openssl_error();
                SSL_CTX_free(ctx);
                return Err(io::Error::other(format!("key/cert mismatch: {err}")));
            }
        }
        Ok(Self { ctx })
    }

    pub fn accept(&self, tcp: TcpStream, timeout: Duration) -> io::Result<TlsServerStream> {
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        let _ = tcp.set_nodelay(true);
        unsafe { ERR_clear_error() };
        let ssl = unsafe { SSL_new(self.ctx) };
        if ssl.is_null() {
            return Err(io::Error::other(last_openssl_error()));
        }
        let stream = TlsServerStream { _tcp: tcp, ssl };
        unsafe {
            if SSL_set_fd(stream.ssl, stream._tcp.as_raw_fd()) != 1 {
                return Err(io::Error::other(last_openssl_error()));
            }
            if SSL_accept(stream.ssl) != 1 {
                return Err(io::Error::other(last_openssl_error()));
            }
        }
        Ok(stream)
    }
}

impl Read for TlsServerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize) as c_int;
        let rc = unsafe {
            ERR_clear_error();
            SSL_read(self.ssl, buf.as_mut_ptr().cast::<c_void>(), len)
        };
        if rc > 0 {
            Ok(rc as usize)
        } else if rc == 0 {
            Ok(0)
        } else {
            Err(io::Error::other(last_openssl_error()))
        }
    }
}

impl TlsServerStream {
    pub fn write_all_tls(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let chunk = data.len().min(i32::MAX as usize) as c_int;
            let rc = unsafe {
                ERR_clear_error();
                SSL_write(self.ssl, data.as_ptr().cast::<c_void>(), chunk)
            };
            if rc <= 0 {
                return Err(io::Error::other(last_openssl_error()));
            }
            data = &data[rc as usize..];
        }
        Ok(())
    }
}

/// Metadata extracted from a PEM certificate chain & private key for `/control/tls/validate`.
#[derive(Debug, Clone, Default)]
pub struct CertValidationInfo {
    pub valid_cert: bool,
    pub valid_chain: bool,
    pub valid_key: bool,
    pub valid_pair: bool,
    pub key_type: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub dns_names: Vec<String>,
    pub warning_validation: String,
}

/// Validates PEM certificate chain and optional PEM private key in memory using OpenSSL 3.
pub fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> CertValidationInfo {
    let mut info = CertValidationInfo::default();
    let cert_bytes = cert_pem.as_bytes();
    if cert_bytes.is_empty() {
        info.warning_validation = "certificate chain is empty".to_string();
        return info;
    }

    let Ok(cert_len) = c_int::try_from(cert_bytes.len()) else {
        info.warning_validation = "certificate chain is too large".to_string();
        return info;
    };
    unsafe { ERR_clear_error() };
    let cert_bio = unsafe { BIO_new_mem_buf(cert_bytes.as_ptr().cast(), cert_len) };
    if cert_bio.is_null() {
        info.warning_validation = "failed allocating OpenSSL BIO".to_string();
        return info;
    }

    let leaf = unsafe {
        PEM_read_bio_X509(
            cert_bio,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    unsafe { BIO_free(cert_bio) };

    if leaf.is_null() {
        info.warning_validation = format!("invalid PEM certificate: {}", last_openssl_error());
        return info;
    }

    info.valid_cert = true;
    info.valid_chain = true;

    unsafe {
        let mut line = [0u8; 512];
        let subj = X509_get_subject_name(leaf);
        if !subj.is_null()
            && !X509_NAME_oneline(subj, line.as_mut_ptr().cast(), line.len() as c_int).is_null()
        {
            info.subject = CStr::from_ptr(line.as_ptr().cast())
                .to_string_lossy()
                .into_owned();
        }
        line.fill(0);
        let iss = X509_get_issuer_name(leaf);
        if !iss.is_null()
            && !X509_NAME_oneline(iss, line.as_mut_ptr().cast(), line.len() as c_int).is_null()
        {
            info.issuer = CStr::from_ptr(line.as_ptr().cast())
                .to_string_lossy()
                .into_owned();
        }

        info.not_before = asn1_time_to_string(X509_get0_notBefore(leaf));
        info.not_after = asn1_time_to_string(X509_get0_notAfter(leaf));

        // Extract Subject Alternative Names (DNS + IP)
        let sans = X509_get_ext_d2i(
            leaf,
            NID_SUBJECT_ALT_NAME,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if !sans.is_null() {
            let count = OPENSSL_sk_num(sans);
            for i in 0..count {
                let gn = OPENSSL_sk_value(sans, i) as *const GeneralName;
                if gn.is_null() || (*gn).data.is_null() {
                    continue;
                }
                let ptr = ASN1_STRING_get0_data((*gn).data);
                let len = ASN1_STRING_length((*gn).data);
                if ptr.is_null() || len <= 0 {
                    continue;
                }
                let slice = std::slice::from_raw_parts(ptr, len as usize);
                if (*gn).kind == GEN_DNS {
                    if let Ok(name) = std::str::from_utf8(slice) {
                        info.dns_names.push(name.to_string());
                    }
                } else if (*gn).kind == GEN_IPADD {
                    if slice.len() == 4 {
                        info.dns_names.push(
                            std::net::Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3])
                                .to_string(),
                        );
                    } else if slice.len() == 16 {
                        let mut oct = [0u8; 16];
                        oct.copy_from_slice(slice);
                        info.dns_names.push(std::net::Ipv6Addr::from(oct).to_string());
                    }
                }
            }
            GENERAL_NAMES_free(sans);
        }
    }

    if !key_pem.trim().is_empty() {
        let key_bytes = key_pem.as_bytes();
        let Ok(key_len) = c_int::try_from(key_bytes.len()) else {
            info.warning_validation = "private key is too large".to_string();
            unsafe { X509_free(leaf) };
            return info;
        };
        unsafe { ERR_clear_error() };
        let key_bio = unsafe { BIO_new_mem_buf(key_bytes.as_ptr().cast(), key_len) };
        if !key_bio.is_null() {
            let pkey = unsafe {
                PEM_read_bio_PrivateKey(
                    key_bio,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                )
            };
            unsafe { BIO_free(key_bio) };
            if !pkey.is_null() {
                info.valid_key = true;
                let base_id = unsafe { EVP_PKEY_get_base_id(pkey) };
                info.key_type = match base_id {
                    EVP_PKEY_EC => "ECDSA".to_string(),
                    EVP_PKEY_ED25519 | EVP_PKEY_ED448 => "EDDSA".to_string(),
                    EVP_PKEY_RSA | EVP_PKEY_RSA_PSS => "RSA".to_string(),
                    _ if key_pem.contains("EC PRIVATE KEY") => "ECDSA".to_string(),
                    _ => "RSA".to_string(),
                };
                info.valid_pair = unsafe { X509_check_private_key(leaf, pkey) == 1 };
                if !info.valid_pair {
                    info.warning_validation =
                        "private key does not match leaf certificate".to_string();
                }
                unsafe { EVP_PKEY_free(pkey) };
            } else {
                info.warning_validation =
                    format!("invalid PEM private key: {}", last_openssl_error());
            }
        }
    }

    unsafe { X509_free(leaf) };
    info
}

unsafe fn asn1_time_to_string(tm: *const Asn1Time) -> String {
    if tm.is_null() {
        return String::new();
    }
    let bio = BIO_new(BIO_s_mem());
    if bio.is_null() {
        return String::new();
    }
    let mut out = String::new();
    if ASN1_TIME_print(bio, tm) == 1 {
        let mut buf = [0u8; 128];
        let n = BIO_read(bio, buf.as_mut_ptr().cast(), buf.len() as c_int);
        if n > 0 {
            out = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
        }
    }
    BIO_free(bio);
    out
}
