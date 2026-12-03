#![cfg(all(feature = "identity", feature = "axum"))]

use axum::{response::IntoResponse, routing::get, Router};
use mpp::identity::{IdentityRejection, Rejection, RejectionStage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn rejection_body_has_correct_http1_framing() {
    for (name, value) in [("content-length", "7"), ("transfer-encoding", "chunked")] {
        let app = Router::new().route(
            "/",
            get(move || async move {
                IdentityRejection {
                    stage: RejectionStage::Request,
                    rejection: Rejection::forbidden("Denied.")
                        .with_header(name.parse().unwrap(), value.parse().unwrap())
                        .with_header("x-rejection".parse().unwrap(), "preserved".parse().unwrap()),
                }
                .into_response()
                .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            response
        })
        .await;
        server.abort();
        let response = String::from_utf8(response.expect("response must complete")).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 403"));
        assert!(headers.contains("x-rejection: preserved"));
        assert!(!headers.contains("transfer-encoding:"));
        let length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert_eq!(length, body.len());
        let problem: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(problem["detail"], "Denied.");
    }
}
