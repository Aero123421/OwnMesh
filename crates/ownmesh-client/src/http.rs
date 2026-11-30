//! Redirect-free HTTP client with timeouts and bounded response bodies.
//!
//! Bearer requests to a control plane must never follow a redirect (the token
//! would follow it), never wait forever, and never buffer an unbounded body.
//! [`BoundedHttpClient`] fixes the first two at construction; [`read_bounded`]
//! streams the body and stops at a byte budget instead of `Response::bytes`.

use std::time::Duration;

/// Errors from building a client or reading a bounded body.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The HTTP client could not be constructed.
    #[error("http client setup failed: {0}")]
    Build(String),
    /// The transport failed while reading the body.
    #[error("http transport error: {0}")]
    Transport(String),
    /// The body exceeded the caller's byte budget.
    #[error("response body exceeds {max_bytes} bytes")]
    BodyTooLarge {
        /// Budget that was exceeded.
        max_bytes: usize,
    },
}

/// `reqwest` client with redirects disabled and connect/total timeouts.
#[derive(Debug, Clone)]
pub struct BoundedHttpClient {
    inner: reqwest::Client,
}

impl BoundedHttpClient {
    /// Build a client whose every request finishes within `total_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Build`] when the TLS backend cannot initialize.
    pub fn new(total_timeout: Duration) -> Result<Self, HttpError> {
        let connect_timeout = total_timeout.min(Duration::from_secs(10));
        let inner = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(total_timeout)
            .user_agent(concat!("ownmesh/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| HttpError::Build(err.to_string()))?;
        Ok(Self { inner })
    }

    /// The configured client, for building requests.
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.inner
    }
}

/// Read at most `max_bytes` of `response`'s body.
///
/// A declared `Content-Length` above the budget fails before any read; an
/// undeclared or lying length fails as soon as the streamed total exceeds it.
///
/// # Errors
///
/// Returns [`HttpError::BodyTooLarge`] past the budget and
/// [`HttpError::Transport`] on read failures.
pub async fn read_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(HttpError::BodyTooLarge { max_bytes });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| HttpError::Transport(err.without_url().to_string()))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(HttpError::BodyTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `application/x-www-form-urlencoded` encoding of `pairs`.
#[must_use]
pub fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serve one HTTP response with `body`, optionally without Content-Length.
    async fn serve_once(body: Vec<u8>, declare_length: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf).await;
            let head = if declare_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned()
            };
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body).await;
            let _ = socket.shutdown().await;
        });
        format!("http://{addr}/")
    }

    async fn fetch(url: &str, max: usize) -> Result<Vec<u8>, HttpError> {
        let client = BoundedHttpClient::new(Duration::from_secs(5)).unwrap();
        let response = client.client().get(url).send().await.unwrap();
        read_bounded(response, max).await
    }

    #[tokio::test]
    async fn body_within_budget_is_returned() {
        let url = serve_once(b"hello".to_vec(), true).await;
        assert_eq!(fetch(&url, 16).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn declared_oversize_body_is_rejected_before_reading() {
        let url = serve_once(vec![b'x'; 4096], true).await;
        assert!(matches!(
            fetch(&url, 1024).await,
            Err(HttpError::BodyTooLarge { max_bytes: 1024 })
        ));
    }

    #[tokio::test]
    async fn undeclared_oversize_body_is_cut_off_while_streaming() {
        let url = serve_once(vec![b'x'; 64 * 1024], false).await;
        assert!(matches!(
            fetch(&url, 1024).await,
            Err(HttpError::BodyTooLarge { max_bytes: 1024 })
        ));
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let client = BoundedHttpClient::new(Duration::from_secs(5)).unwrap();
        let response = client
            .client()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 302);
    }

    #[test]
    fn form_encoding_escapes_reserved_characters() {
        assert_eq!(
            form_urlencode(&[("label", "my key&x=1"), ("id", "a/b")]),
            "label=my+key%26x%3D1&id=a%2Fb"
        );
    }
}
