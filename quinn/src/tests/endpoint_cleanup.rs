use super::*;
use std::{pin::Pin, sync::Mutex, task::Wake};

#[derive(Debug, Default)]
struct RecordingRuntime {
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl crate::Runtime for RecordingRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn crate::AsyncTimer>> {
        crate::Runtime::new_timer(&TokioRuntime, at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.tasks.lock().unwrap().push(tokio::spawn(future));
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn crate::AsyncUdpSocket>> {
        crate::Runtime::wrap_udp_socket(&TokioRuntime, socket)
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn connect_pair(
    client: &Endpoint,
    server: &Endpoint,
) -> (crate::Connection, crate::Connection) {
    timeout(Duration::from_secs(3), async {
        let (client, server) = tokio::join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await }
        );
        (client.unwrap(), server.unwrap())
    })
    .await
    .expect("loopback handshake timed out")
}

#[tokio::test]
async fn parked_idle_waiter_is_notified_when_endpoint_driver_drops() {
    let factory = EndpointFactory::new();
    let server = factory.endpoint();
    let runtime = Arc::new(RecordingRuntime::default());
    let mut roots = RootCertStore::empty();
    roots.add(factory.cert.cert.der().clone()).unwrap();
    let mut client = Endpoint::new(
        EndpointConfig::default(),
        None,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        runtime.clone(),
    )
    .unwrap();
    client
        .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
    let (client_connection, server_connection) = connect_pair(&client, &server).await;

    let mut idle = Box::pin(client.wait_idle());
    let observer = Arc::new(WakeCount::default());
    let waker = Waker::from(observer.clone());
    assert!(
        idle.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    // Endpoint::new spawns the endpoint driver before any connection driver.
    let driver = runtime.tasks.lock().unwrap().remove(0);
    driver.abort();
    assert!(
        timeout(Duration::from_secs(1), driver)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    let wake_count = observer.0.load(Ordering::SeqCst);
    let ready_if_repolled = idle
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_ready();
    let fresh_wait_ready = Box::pin(client.wait_idle())
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_ready();
    eprintln!(
        "driver_dropped=true idle_wakes={wake_count} parked_ready={ready_if_repolled} fresh_wait_ready={fresh_wait_ready}"
    );
    drop(idle);
    client_connection.close(0u32.into(), b"done");
    server_connection.close(0u32.into(), b"done");
    assert!(
        fresh_wait_ready,
        "endpoint must actually be idle before judging its notification"
    );
    assert!(
        wake_count > 0,
        "parked waiter is never scheduled to observe the idle state"
    );
    assert!(ready_if_repolled);
}

#[tokio::test]
async fn ordinary_close_idle_wait_control() {
    let factory = EndpointFactory::new();
    let client = factory.endpoint();
    let server = factory.endpoint();
    let (client_connection, server_connection) = connect_pair(&client, &server).await;
    let mut idle = Box::pin(client.wait_idle());
    let observer = Arc::new(WakeCount::default());
    let waker = Waker::from(observer.clone());
    assert!(
        idle.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    client.close(0u32.into(), b"normal close");
    timeout(Duration::from_secs(3), idle)
        .await
        .expect("normal close did not become idle");
    drop((client_connection, server_connection));
}

#[tokio::test]
async fn remote_reset_releases_cancelled_reader_waker_control() {
    timeout(Duration::from_secs(15), async {
        let factory = EndpointFactory::new();
        let client = factory.endpoint();
        let server = factory.endpoint();
        let (client_connection, server_connection) = connect_pair(&client, &server).await;
        for i in 0..96 {
            let (mut send, mut recv) = if i < 48 {
                let mut send = server_connection.open_uni().await.unwrap();
                send.write_all(b"x").await.unwrap();
                (send, client_connection.accept_uni().await.unwrap())
            } else {
                let (mut request, recv) = client_connection.open_bi().await.unwrap();
                request.write_all(b"request").await.unwrap();
                request.finish().unwrap();
                let (mut send, mut request) = server_connection.accept_bi().await.unwrap();
                assert_eq!(request.read_to_end(32).await.unwrap(), b"request");
                send.write_all(b"x").await.unwrap();
                (send, recv)
            };
            let mut data = [0; 1];
            recv.read_exact(&mut data).await.unwrap();

            let observer = Arc::new(WakeCount::default());
            let waker = Waker::from(observer.clone());
            let mut cx = Context::from_waker(&waker);
            match i % 3 {
                0 => assert!(recv.poll_read(&mut cx, &mut data).is_pending()),
                1 => {
                    let mut read = Box::pin(recv.read_chunk(16, true));
                    assert!(read.as_mut().poll(&mut cx).is_pending());
                }
                _ => {
                    let mut reset = Box::pin(recv.received_reset());
                    assert!(reset.as_mut().poll(&mut cx).is_pending());
                }
            }
            drop(waker);
            assert_eq!(Arc::strong_count(&observer), 2, "reader waker was not registered");
            send.reset(42u32.into()).unwrap();
            while observer.0.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            assert!(matches!(recv.read(&mut data).await, Err(crate::ReadError::Reset(code)) if code == 42u32.into()));
            drop(recv);
            assert_eq!(Arc::strong_count(&observer), 1, "reset retained a cancelled reader waker at iteration {i}");
        }
        eprintln!("remote_resets=96 (48 uni, 48 request/response bidi; read/chunk/reset-wait cancellation) retained_wakers=0");
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    }).await.expect("reset control timed out");
}
