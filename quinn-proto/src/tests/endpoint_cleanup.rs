use super::*;

fn failed_starts(cid_len: usize, count: usize) -> Endpoint {
    let mut config = EndpointConfig::default();
    config.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(cid_len)));
    let mut endpoint = Endpoint::new(Arc::new(config), None, true, None);
    for _ in 0..count {
        let result = endpoint.connect(
            Instant::now(),
            client_config(),
            "127.0.0.1:443".parse().unwrap(),
            "invalid server name",
        );
        assert!(matches!(result, Err(ConnectError::InvalidServerName(_))));
    }
    endpoint
}

#[test]
fn nonzero_cid_failed_tls_start_does_not_retain_ids() {
    let endpoint = failed_starts(8, 256);
    eprintln!(
        "cid_len=8 failed_starts=256 retained_cids={}",
        endpoint.known_cids()
    );
    assert_eq!(endpoint.known_cids(), 0);
}

#[test]
fn chrome_zero_cid_failed_tls_start_control() {
    let endpoint = failed_starts(0, 256);
    eprintln!(
        "cid_len=0 failed_starts=256 retained_cids={}",
        endpoint.known_cids()
    );
    assert_eq!(endpoint.known_cids(), 0);
}

#[test]
fn short_cid_failures_do_not_prevent_later_valid_start() {
    let mut endpoint = failed_starts(1, 193);
    let result = endpoint.connect(
        Instant::now(),
        client_config(),
        "127.0.0.1:443".parse().unwrap(),
        "localhost",
    );
    eprintln!(
        "cid_len=1 failed_starts=193 next_error={:?}",
        result.as_ref().err()
    );
    assert!(result.is_ok(), "valid connection must still be admitted");
}

#[test]
fn early_remote_validation_failure_control() {
    let mut endpoint = Endpoint::new(Default::default(), None, true, None);
    for _ in 0..256 {
        let result = endpoint.connect(
            Instant::now(),
            client_config(),
            "127.0.0.1:0".parse().unwrap(),
            "localhost",
        );
        assert!(matches!(result, Err(ConnectError::InvalidRemoteAddress(_))));
    }
    assert_eq!(endpoint.known_cids(), 0);
}
