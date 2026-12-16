//! The HTTP/1.1 client settings every outbound connection of the box and the door uses.

pub use box_transport::MAX_RESPONSE_HEADERS;

/// hyper's client connection builder with the box's limit on response headers
/// ([`MAX_RESPONSE_HEADERS`]). hyper's own limit on the whole head (about 400 KB) stays: the largest
/// head S3 sends is far below it. A response over either limit is an error on its request.
pub fn http1() -> hyper::client::conn::http1::Builder {
    let mut b = hyper::client::conn::http1::Builder::new();
    b.max_headers(MAX_RESPONSE_HEADERS);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Asks a local server that answers with this many headers, `content-length` included.
    async fn ask(headers: usize) -> Result<(usize, Bytes), hyper::Error> {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut seen = Vec::new();
            while !seen.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).await.unwrap();
                assert!(n > 0, "the request ended early");
                seen.extend_from_slice(&b[..n]);
            }
            let mut out = String::from("HTTP/1.1 200 OK\r\n");
            for i in 1..headers {
                out.push_str(&format!("x-amz-meta-{i}: v\r\n"));
            }
            out.push_str("content-length: 2\r\n\r\nok");
            // The client may stop reading at its limit.
            let _ = s.write_all(out.as_bytes()).await;
            // Stay open: an answer over the limit must end by itself, not by a close.
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1()
            .handshake(hyper_util::rt::TokioIo::new(stream))
            .await?;
        let driver = tokio::spawn(conn);
        let req = hyper::Request::builder()
            .uri("/")
            .header("host", "s3.example")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let answer = async {
            let resp = sender.send_request(req).await?;
            let n = resp.headers().len();
            Ok::<_, hyper::Error>((n, resp.into_body().collect().await?.to_bytes()))
        };
        let answer = tokio::time::timeout(Duration::from_secs(20), answer)
            .await
            .expect("the request hangs");
        driver.abort();
        server.abort();
        answer
    }

    #[tokio::test]
    async fn an_answer_with_many_headers_is_read_up_to_the_limit() {
        for n in [1, 110, 600, MAX_RESPONSE_HEADERS] {
            let (headers, body) = ask(n).await.unwrap();
            assert_eq!((headers, &body[..]), (n, &b"ok"[..]));
        }
    }

    #[tokio::test]
    async fn an_answer_over_the_limit_is_an_error() {
        let e = ask(MAX_RESPONSE_HEADERS + 1).await.unwrap_err();
        assert!(e.is_parse_too_large(), "{e:?}");
    }
}
