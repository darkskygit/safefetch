use std::{collections::HashMap, io::Read, net::SocketAddr, time::Duration};

use anyhow::{Context, Result as AnyResult, bail};
use reqwest::{
  Method,
  blocking::{Client, Response},
  header::{HeaderMap, HeaderName, HeaderValue},
};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use url::Url;

use crate::{SafeFetchMethod, SafeFetchResponse};

pub(crate) fn build_headers(
  headers: Option<&HashMap<String, String>>,
  allowed_headers: Option<&[String]>,
) -> AnyResult<HeaderMap> {
  let mut out = HeaderMap::new();
  let Some(headers) = headers else {
    return Ok(out);
  };
  let allowed_headers = allowed_headers
    .unwrap_or_default()
    .iter()
    .map(|name| name.to_ascii_lowercase())
    .collect::<Vec<_>>();
  for (name, value) in headers {
    let lower = name.to_ascii_lowercase();
    if !(lower.starts_with("sec-")
      || lower.starts_with("accept")
      || lower == "user-agent"
      || allowed_headers.iter().any(|allowed| allowed == &lower))
    {
      continue;
    }
    out.insert(
      HeaderName::from_bytes(name.as_bytes()).context("invalid header name")?,
      HeaderValue::from_str(value).context("invalid header value")?,
    );
  }
  Ok(out)
}

pub(crate) fn build_pinned_client(
  url: &Url,
  addrs: &[SocketAddr],
  timeout: Duration,
  ech_config_list: Option<&[u8]>,
  extra_roots_pem: Option<&[u8]>,
) -> AnyResult<Client> {
  let host = url.host_str().context("blocked_hostname")?;
  Client::builder()
    .timeout(timeout)
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .tls_backend_preconfigured(webpki_tls_config(ech_config_list, extra_roots_pem)?)
    .resolve_to_addrs(host, addrs)
    .build()
    .context("failed to build http client")
}

fn webpki_tls_config(
  ech_config_list: Option<&[u8]>,
  extra_roots_pem: Option<&[u8]>,
) -> AnyResult<rustls::ClientConfig> {
  let mut root_store = rustls::RootCertStore {
    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
  };
  if let Some(extra_roots_pem) = extra_roots_pem {
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(extra_roots_pem) {
      let cert = cert.context("malformed certificate in extra root PEM bundle")?;
      root_store
        .add(cert)
        .context("extra root certificate rejected by trust store")?;
      added += 1;
    }
    if added == 0 {
      bail!("extra root PEM bundle contains no certificates");
    }
  }
  let provider = rustls::crypto::aws_lc_rs::default_provider();
  let builder = rustls::ClientConfig::builder_with_provider(provider.clone().into());

  let builder = if let Some(ech_config_list) = ech_config_list {
    let ech_config = rustls::client::EchConfig::new(
      rustls::pki_types::EchConfigListBytes::from(ech_config_list),
      ALL_SUPPORTED_SUITES,
    )
    .context("invalid ech config")?;
    builder
      .with_ech(rustls::client::EchMode::Enable(ech_config))
      .context("failed to build ech tls config")?
  } else {
    builder
      .with_safe_default_protocol_versions()
      .context("failed to build tls protocol config")?
  };

  Ok(builder.with_root_certificates(root_store).with_no_client_auth())
}

pub(crate) fn send_request(
  client: &Client,
  method: SafeFetchMethod,
  url: Url,
  headers: HeaderMap,
  body: Option<Vec<u8>>,
) -> AnyResult<Response> {
  let method = match method {
    SafeFetchMethod::Get => Method::GET,
    SafeFetchMethod::Head => Method::HEAD,
    SafeFetchMethod::Post => Method::POST,
    SafeFetchMethod::Put => Method::PUT,
    SafeFetchMethod::Propfind => Method::from_bytes(b"PROPFIND").context("invalid method")?,
    SafeFetchMethod::Report => Method::from_bytes(b"REPORT").context("invalid method")?,
  };
  let request = client.request(method, url).headers(headers);
  let request = if let Some(body) = body {
    request.body(body)
  } else {
    request
  };
  request.send().context("failed to fetch url")
}

pub(crate) fn response_to_output(
  mut response: Response,
  url: Url,
  max_bytes: usize,
  method: SafeFetchMethod,
) -> AnyResult<SafeFetchResponse> {
  let status = response.status().as_u16();
  let headers = response_headers(response.headers());
  if matches!(method, SafeFetchMethod::Head) {
    return Ok(SafeFetchResponse {
      status,
      final_url: url.to_string(),
      headers,
      body: Vec::new(),
    });
  }
  let mut body = Vec::new();
  if let Some(len) = response.content_length()
    && len > max_bytes as u64
  {
    bail!("response_too_large");
  }
  response
    .by_ref()
    .take(u64::try_from(max_bytes).unwrap_or(u64::MAX) + 1)
    .read_to_end(&mut body)
    .context("failed to read response")?;
  if body.len() > max_bytes {
    bail!("response_too_large");
  }
  Ok(SafeFetchResponse {
    status,
    final_url: url.to_string(),
    headers,
    body,
  })
}

fn response_headers(headers: &HeaderMap) -> HashMap<String, String> {
  headers
    .iter()
    .filter_map(|(name, value)| {
      value
        .to_str()
        .ok()
        .map(|value| (name.as_str().to_string(), value.to_string()))
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    sync::Arc,
    thread,
  };

  use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, KeyUsagePurpose};

  use super::*;
  use crate::{SafeFetchMethod, SafeFetchRequest};

  fn make_ca(label: &str) -> (String, rcgen::CertifiedIssuer<'static, KeyPair>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, label);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key_pair = KeyPair::generate().unwrap();
    let issuer = rcgen::CertifiedIssuer::self_signed(params, key_pair).unwrap();
    (issuer.pem(), issuer)
  }

  #[test]
  fn builds_https_client_with_embedded_roots() {
    let url = Url::parse("https://example.com/").unwrap();
    let addrs = ["93.184.216.34:443".parse().unwrap()];
    build_pinned_client(&url, &addrs, Duration::from_secs(1), None, None).unwrap();
  }

  #[test]
  fn tls_config_without_extra_roots_still_builds() {
    webpki_tls_config(None, None).unwrap();
  }

  #[test]
  fn tls_config_accepts_single_extra_root_ca() {
    let (pem, _issuer) = make_ca("test-ca-one");
    webpki_tls_config(None, Some(pem.as_bytes())).unwrap();
  }

  #[test]
  fn tls_config_accepts_bundle_with_two_root_cas() {
    let (pem_one, _issuer_one) = make_ca("test-ca-one");
    let (pem_two, _issuer_two) = make_ca("test-ca-two");
    let bundle = format!("{pem_one}{pem_two}");
    webpki_tls_config(None, Some(bundle.as_bytes())).unwrap();
  }

  #[test]
  fn tls_config_rejects_empty_bundle() {
    assert!(webpki_tls_config(None, Some(b"")).is_err());
  }

  #[test]
  fn tls_config_rejects_bundle_without_certificate_block() {
    let garbage = b"not a pem bundle at all\njust text\n";
    assert!(webpki_tls_config(None, Some(garbage)).is_err());
    let other_block = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    assert!(webpki_tls_config(None, Some(other_block)).is_err());
  }

  #[test]
  fn tls_config_rejects_corrupted_pem_block() {
    let corrupted = b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n";
    assert!(webpki_tls_config(None, Some(corrupted)).is_err());
  }

  /// Spawns a loopback TLS server presenting a certificate for 127.0.0.1
  /// signed by the given CA. Returns the bound port.
  fn spawn_tls_server(issuer: &rcgen::CertifiedIssuer<'static, KeyPair>) -> u16 {
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&leaf_key, issuer).unwrap();
    let server_config = rustls::ServerConfig::builder()
      .with_no_client_auth()
      .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
      )
      .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(server_config);
    thread::spawn(move || {
      for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let config = config.clone();
        thread::spawn(move || {
          let mut conn = rustls::ServerConnection::new(config).unwrap();
          let mut tls = rustls::Stream::new(&mut conn, &mut stream);
          let mut buf = [0u8; 4096];
          let _ = tls.read(&mut buf);
          let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
          let _ = tls.flush();
        });
      }
    });
    port
  }

  fn loopback_request(port: u16, extra_root_certs_pem: Option<Vec<u8>>) -> SafeFetchRequest {
    SafeFetchRequest {
      url: format!("https://127.0.0.1:{port}/"),
      method: Some(SafeFetchMethod::Get),
      headers: None,
      body: None,
      timeout_ms: Some(5_000),
      max_redirects: Some(0),
      max_bytes: Some(1024),
      allowed_headers: None,
      allowed_hosts: None,
      allow_http: Some(false),
      allow_private_target_origin: Some(true),
      ech_config_list: None,
      extra_root_certs_pem,
    }
  }

  #[test]
  fn fetch_loopback_tls_server_with_extra_root_cert() {
    let (ca_pem, issuer) = make_ca("loopback-test-ca");
    let port = spawn_tls_server(&issuer);
    let request = |extra_root_certs_pem| loopback_request(port, extra_root_certs_pem);

    // Without the extra root, the internal CA is unknown and the fetch must
    // fail with a TLS trust error, not for any unrelated reason.
    let err = crate::safe_fetch(&request(None)).unwrap_err();
    let chain = format!("{err:#}");
    assert!(
      chain.contains("UnknownIssuer") || chain.contains("certificate"),
      "expected a TLS trust error, got: {chain}"
    );

    // With the CA supplied per request, the same fetch succeeds.
    let response = crate::safe_fetch(&request(Some(ca_pem.into_bytes()))).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
  }

  #[test]
  fn fetch_loopback_rejects_unrelated_extra_root_cert() {
    let (_ca_pem, issuer) = make_ca("loopback-test-ca");
    let port = spawn_tls_server(&issuer);
    let (unrelated_ca_pem, _unrelated_issuer) = make_ca("unrelated-test-ca");

    // Supplying an unrelated CA must not weaken verification: the fetch still
    // fails with a TLS trust error.
    let request = loopback_request(port, Some(unrelated_ca_pem.into_bytes()));
    let err = crate::safe_fetch(&request).unwrap_err();
    let chain = format!("{err:#}");
    assert!(
      chain.contains("UnknownIssuer") || chain.contains("certificate"),
      "expected a TLS trust error, got: {chain}"
    );
  }
}
