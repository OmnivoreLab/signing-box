use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_vsock::VsockStream;

/// A raw byte stream into or out of the box: vsock. TCP exists only for loopback tests (feature `loopback-tests`, never
/// in a shipped build; FORMATS §71.192).
#[derive(Debug)]
pub enum BoxStream {
    Vsock(VsockStream),
    #[cfg(any(test, feature = "loopback-tests"))]
    Tcp(tokio::net::TcpStream),
}

macro_rules! each {
    ($self:expr, $s:ident => $body:expr) => {
        match $self.get_mut() {
            BoxStream::Vsock($s) => $body,
            #[cfg(any(test, feature = "loopback-tests"))]
            BoxStream::Tcp($s) => $body,
        }
    };
}

impl AsyncRead for BoxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for BoxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}
