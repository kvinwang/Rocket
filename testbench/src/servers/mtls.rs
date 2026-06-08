use crate::prelude::*;

fn test_mtls(mandatory: bool) -> Result<()> {
    let server = spawn!(mandatory: bool => {
        let mtls_config = format!(r#"
            [default.tls.mutual]
            ca_certs = "{{ROCKET}}/examples/tls/private/ca_cert.pem"
            mandatory = {mandatory}
        "#);

        #[get("/")]
        fn hello(cert: rocket::mtls::Certificate<'_>) -> String {
            format!("{}:{}[{}] {}", cert.serial(), cert.version(), cert.issuer(), cert.subject())
        }

        #[get("/", rank = 2)]
        fn hi() -> &'static str {
            "Hello!"
        }

        Rocket::tls_default()
            .reconfigure_with_toml(&mtls_config)
            .mount("/", routes![hello, hi])
    })?;

    let pem = read("{ROCKET}/examples/tls/private/client.pem")?;
    let client: Client = Client::build()
        .identity(reqwest::Identity::from_pem(&pem)?)
        .try_into()?;

    let response = client.get(&server, "/")?.send()?.text()?;
    let (_key_hash, subject) = response.split_once(":2").unwrap();
    assert_eq!(subject,
        "[C=US, ST=CA, O=Rocket CA, CN=Rocket Root CA] \
            C=US, ST=California, L=Silicon Valley, O=Rocket, \
            CN=Rocket TLS Example, Email=example@rocket.local");

    let client = Client::default();
    let response = client.get(&server, "/")?.send();
    if mandatory {
        assert!(response.unwrap_err().is_request());
    } else {
        assert_eq!(response?.text()?, "Hello!");
    }

    Ok(())
}

register!(test_mtls(mandatory: true));
register!(test_mtls(mandatory: false));

// With `skip_ca_verification`, a self-signed client certificate that does not
// chain to any CA is accepted: the TLS handshake (including proof-of-possession
// of the certificate's private key) is still verified, but no CA anchoring is
// performed. This mirrors a browser accepting a self-signed certificate.
fn test_mtls_skip_ca(mandatory: bool) -> Result<()> {
    let server = spawn!(mandatory: bool => {
        let mtls_config = format!(r#"
            [default.tls.mutual]
            skip_ca_verification = true
            mandatory = {mandatory}
        "#);

        #[get("/")]
        fn hello(cert: rocket::mtls::Certificate<'_>) -> String {
            format!("{}:{}[{}] {}", cert.serial(), cert.version(), cert.issuer(), cert.subject())
        }

        #[get("/", rank = 2)]
        fn hi() -> &'static str {
            "Hello!"
        }

        Rocket::tls_default()
            .reconfigure_with_toml(&mtls_config)
            .mount("/", routes![hello, hi])
    })?;

    // A self-signed client certificate, not issued by any CA, is accepted and
    // is exposed to the application via the `Certificate` guard.
    let pem = read("{ROCKET}/examples/tls/private/selfsigned_client.pem")?;
    let client: Client = Client::build()
        .identity(reqwest::Identity::from_pem(&pem)?)
        .try_into()?;

    let response = client.get(&server, "/")?.send()?.text()?;
    assert!(response.contains("CN=selfsigned.rocket.local"), "unexpected: {response}");

    // No client certificate: forwarded to `hi` unless a certificate is required.
    let client = Client::default();
    let response = client.get(&server, "/")?.send();
    if mandatory {
        assert!(response.unwrap_err().is_request());
    } else {
        assert_eq!(response?.text()?, "Hello!");
    }

    Ok(())
}

register!(test_mtls_skip_ca(mandatory: true));
register!(test_mtls_skip_ca(mandatory: false));
