//! Accept loop with a read deadline. `axum::serve` sets no timer, so a client
//! that never finishes its request headers would hold a connection forever.
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::GracefulShutdown,
    service::TowerToHyperService,
};
use std::{future::Future, io::ErrorKind, time::Duration};
use tokio::net::TcpListener;

/// Longest wait for complete request headers. It also closes connections that
/// stay idle between requests.
pub const HEADERS: Duration = Duration::from_secs(30);

/// Serves until `stop` resolves, then lets accepted requests finish.
pub async fn serve(
    listener: TcpListener,
    routes: Router,
    headers: Duration,
    stop: impl Future<Output = ()>,
) {
    let mut protocol = http1::Builder::new();
    protocol
        .timer(TokioTimer::new())
        .header_read_timeout(headers);
    let open = GracefulShutdown::new();
    tokio::pin!(stop);
    loop {
        let stream = tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    // A lost peer concerns one connection. Anything else, such
                    // as too many open files, needs time to clear.
                    if !matches!(
                        error.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
                    ) {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            },
        };
        let service = TowerToHyperService::new(routes.clone());
        let connection = open.watch(protocol.serve_connection(TokioIo::new(stream), service));
        // Client errors end only their own connection.
        tokio::spawn(async move { drop(connection.await) });
    }
    drop(listener);
    open.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::{net::SocketAddr, sync::Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{oneshot, Notify},
        task::JoinHandle,
        time::{sleep, timeout, Instant},
    };

    const SHORT: Duration = Duration::from_millis(300);
    const LONG: Duration = Duration::from_secs(5);

    async fn start(routes: Router) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(listener, routes, SHORT, async {
            let _ = stopped.await;
        }));
        (address, stop, task)
    }

    async fn rest(stream: &mut TcpStream) -> String {
        let mut answer = Vec::new();
        // A reset also ends the connection.
        let _ = timeout(LONG, stream.read_to_end(&mut answer))
            .await
            .unwrap();
        String::from_utf8(answer).unwrap()
    }

    #[tokio::test]
    async fn slow_and_silent_clients_are_disconnected() {
        let (address, _stop, _task) = start(Router::new().route("/", get(|| async { "ok" }))).await;
        for sent in ["", "GET / HTTP/1.1\r\nHost: a\r\n"] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(sent.as_bytes()).await.unwrap();
            assert!(!rest(&mut stream).await.contains("200 OK"));
        }
        // Sending one byte at a time must not extend the deadline.
        let mut stream = TcpStream::connect(address).await.unwrap();
        let start = Instant::now();
        while start.elapsed() < LONG && stream.write_all(b"G").await.is_ok() {
            sleep(SHORT / 10).await;
        }
        assert!(start.elapsed() < LONG);
        // Another client is unaffected.
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert!(rest(&mut stream).await.contains("200 OK"));
    }

    #[tokio::test]
    async fn slow_response_survives_the_deadline_and_shutdown() {
        let entered = Arc::new(Notify::new());
        let signal = entered.clone();
        let routes = Router::new().route(
            "/",
            get(move || async move {
                signal.notify_one();
                sleep(SHORT * 3).await;
                "done"
            }),
        );
        let (address, stop, task) = start(routes).await;
        let mut idle = TcpStream::connect(address).await.unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        entered.notified().await;
        stop.send(()).unwrap();
        assert!(rest(&mut stream).await.contains("done"));
        assert!(rest(&mut idle).await.is_empty());
        timeout(LONG, task).await.unwrap().unwrap();
        assert!(TcpStream::connect(address).await.is_err());
    }
}
