//! Outbound: the enclave has no network. Every outbound connection goes to the parent's (door's) vsock-proxy,
//! one vsock port per destination on a fixed list (SPEC "The door"). Destinations not on the list are refused
//! before any socket is opened, in every build.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio_rustls::client::TlsStream;
use tokio_vsock::{VsockAddr, VsockStream};

use crate::stream::BoxStream;
use crate::{tls, Error};

/// In a Nitro Enclave the parent instance (the door) is always CID 3.
pub const DOOR_CID: u32 = 3;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// The instance metadata service on the door (IMDSv2), reached through its own vsock-proxy route (FORMATS §63).
pub const IMDS_HOST: &str = "169.254.169.254";
pub const IMDS_PORT: u16 = 80;

/// How one destination is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    /// vsock-proxy on the door listening on this vsock port, forwarding to the destination.
    VsockProxy { port: u32 },
    /// Plain TCP to `addr` ("host:port"), for tests only (feature `loopback-tests`, never in a shipped build;
    /// FORMATS §71.192).
    #[cfg(any(test, feature = "loopback-tests"))]
    Tcp { addr: String },
}

/// One entry of the fixed outbound list. `host` is also the TLS server name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub host: String,
    pub port: u16,
    pub via: Via,
}

/// Dials only destinations on the fixed list.
#[derive(Debug)]
pub struct Connector {
    routes: HashMap<(String, u16), Via>,
    /// The door port that opens a connection to a server the box names (HTTP CONNECT). None: no exchange is reachable.
    exchange_proxy: Option<Via>,
    connect_timeout: Duration,
    tls_timeout: Duration,
}

impl Connector {
    pub fn new(routes: impl IntoIterator<Item = Route>) -> Result<Self, Error> {
        let mut map = HashMap::new();
        for r in routes {
            let host = r.host.trim().to_ascii_lowercase();
            if host.is_empty() || ServerName::try_from(host.clone()).is_err() {
                return Err(Error::Config(format!(
                    "route host {:?} is not a valid server name",
                    r.host
                )));
            }
            if let Via::VsockProxy { port: 0 } = r.via {
                return Err(Error::Config(format!(
                    "route {host}:{} has vsock port 0",
                    r.port
                )));
            }
            if map.insert((host.clone(), r.port), r.via).is_some() {
                return Err(Error::Config(format!("duplicate route {host}:{}", r.port)));
            }
        }
        Ok(Connector {
            routes: map,
            exchange_proxy: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_timeout: DEFAULT_TLS_TIMEOUT,
        })
    }

    /// The door port for [`Self::connect_exchange`].
    pub fn with_exchange_proxy(mut self, via: Via) -> Result<Self, Error> {
        if matches!(via, Via::VsockProxy { port: 0 }) {
            return Err(Error::Config("the exchange port is vsock port 0".into()));
        }
        self.exchange_proxy = Some(via);
        Ok(self)
    }

    pub fn with_timeouts(mut self, connect: Duration, tls: Duration) -> Self {
        self.connect_timeout = connect;
        self.tls_timeout = tls;
        self
    }

    fn route(&self, host: &str, port: u16) -> Result<(String, &Via), Error> {
        let host = host.to_ascii_lowercase();
        match self.routes.get(&(host.clone(), port)) {
            Some(via) => Ok((host, via)),
            None => Err(Error::DestinationNotAllowed { host, port }),
        }
    }

    /// Raw stream to a listed destination. Crate-private: everything outside gets TLS from one of this crate's
    /// profiles, never a plaintext stream through the door; the single exception is [`Connector::connect_imds`].
    pub(crate) async fn connect(&self, host: &str, port: u16) -> Result<BoxStream, Error> {
        let (_, via) = self.route(host, port)?;
        tokio::time::timeout(self.connect_timeout, open(via))
            .await
            .map_err(|_| Error::ConnectTimeout)?
    }

    /// TLS 1.3 to an exchange server: the door opens `host`:443 on request and relays bytes; TLS runs end to end, for
    /// `host`, with `config`'s roots. The caller names only the server a key was connected for. The fixed routes are not used. Nothing but the host name is sent before TLS.
    pub async fn connect_exchange(
        &self,
        host: &str,
        config: Arc<ClientConfig>,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let via = self
            .exchange_proxy
            .as_ref()
            .ok_or_else(|| Error::Config("no exchange port".into()))?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| Error::Config(format!("server name: {e}")))?;
        let raw = tokio::time::timeout(self.connect_timeout, async {
            let mut s = open(via).await?;
            connect_through(&mut s, host).await?;
            Ok::<_, Error>(s)
        })
        .await
        .map_err(|_| Error::ConnectTimeout)??;
        let s = tokio::time::timeout(
            self.tls_timeout,
            tokio_rustls::TlsConnector::from(config).connect(server_name, raw),
        )
        .await
        .map_err(|_| Error::HandshakeTimeout)?
        .map_err(Error::from_handshake_io)?;
        tls::require_tls13(s.get_ref().1)?;
        Ok(s)
    }

    /// The door's instance metadata service (FORMATS §63): the ONLY plain-HTTP dial, to a fixed address and port that
    /// must be on the outbound list like any route. Used only for the door's instance-role credentials during the
    /// sealed-keys step; nothing it answers is trusted beyond that (its time never feeds trusted time).
    pub async fn connect_imds(&self) -> Result<BoxStream, Error> {
        self.connect(IMDS_HOST, IMDS_PORT).await
    }

    async fn tls(
        &self,
        host: &str,
        port: u16,
        config: Arc<ClientConfig>,
    ) -> Result<TlsStream<BoxStream>, Error> {
        self.tls_as(host, port, None, config).await
    }

    /// As [`Self::tls`], with `sni` (when given) as the rustls ServerName (SNI and the name the config verifies)
    /// instead of the dialled host.
    async fn tls_as(
        &self,
        host: &str,
        port: u16,
        sni: Option<&str>,
        config: Arc<ClientConfig>,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let (name, _) = self.route(host, port)?;
        let name = sni.map_or(name, str::to_owned);
        let raw = self.connect(host, port).await?;
        let server_name =
            ServerName::try_from(name).map_err(|e| Error::Config(format!("server name: {e}")))?;
        tokio::time::timeout(
            self.tls_timeout,
            tokio_rustls::TlsConnector::from(config).connect(server_name, raw),
        )
        .await
        .map_err(|_| Error::HandshakeTimeout)?
        .map_err(Error::from_handshake_io)
    }

    /// TLS to a service of ours (config from [`tls::mtls_client_config`], the only way to make an
    /// [`tls::MtlsClient`]): TLS 1.3 + X25519MLKEM768 enforced again after the handshake.
    pub async fn connect_mtls(
        &self,
        host: &str,
        port: u16,
        config: tls::MtlsClient,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let s = self.tls(host, port, config.0).await?;
        tls::require_pq_tls13(s.get_ref().1)?;
        Ok(s)
    }

    /// As [`Self::connect_mtls`], dialling `host:port` but presenting and verifying `server_name` (FORMATS §71.39: the
    /// ledger is dialled at its deployment's host but is always `ledger.pb.internal`).
    pub async fn connect_mtls_as(
        &self,
        host: &str,
        port: u16,
        server_name: &str,
        config: tls::MtlsClient,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let s = self.tls_as(host, port, Some(server_name), config.0).await?;
        tls::require_pq_tls13(s.get_ref().1)?;
        Ok(s)
    }

    /// TLS to a public peer that must be quantum-safe, e.g. KMS (config from [`tls::pq_public_client_config`]):
    /// TLS 1.3 + X25519MLKEM768 enforced.
    pub async fn connect_public_pq(
        &self,
        host: &str,
        port: u16,
        config: Arc<ClientConfig>,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let s = self.tls(host, port, config).await?;
        tls::require_pq_tls13(s.get_ref().1)?;
        Ok(s)
    }

    /// TLS to a public peer (config from [`tls::public_client_config`]): TLS 1.3, classic key exchange allowed.
    pub async fn connect_public(
        &self,
        host: &str,
        port: u16,
        config: Arc<ClientConfig>,
    ) -> Result<TlsStream<BoxStream>, Error> {
        let s = self.tls(host, port, config).await?;
        tls::require_tls13(s.get_ref().1)?;
        Ok(s)
    }
}

async fn open(via: &Via) -> Result<BoxStream, Error> {
    match via {
        Via::VsockProxy { port } => Ok(BoxStream::Vsock(
            VsockStream::connect(VsockAddr::new(DOOR_CID, *port)).await?,
        )),
        #[cfg(any(test, feature = "loopback-tests"))]
        Via::Tcp { addr } => {
            let s = tokio::net::TcpStream::connect(addr.as_str()).await?;
            s.set_nodelay(true)?;
            Ok(BoxStream::Tcp(s))
        }
    }
}

/// The largest CONNECT answer read from the door.
const MAX_CONNECT_ANSWER: usize = 1024;

/// Asks the door for `host`:443. Only a complete `200` answer passes; it is read byte by byte, so nothing of the TLS
/// stream after it is consumed.
async fn connect_through(s: &mut BoxStream, host: &str) -> Result<(), Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    s.write_all(ask.as_bytes()).await?;
    s.flush().await?;
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= MAX_CONNECT_ANSWER {
            return Err(Error::DoorRefused(0));
        }
        match s.read_u8().await {
            Ok(b) => answer.push(b),
            Err(_) => return Err(Error::DoorRefused(0)),
        }
    }
    let status = answer
        .strip_prefix(b"HTTP/1.1 ")
        .and_then(|r| r.get(..3))
        .filter(|_| matches!(answer.get(12), Some(b' ' | b'\r')))
        .and_then(|d| std::str::from_utf8(d).ok())
        .and_then(|d| d.parse::<u16>().ok())
        .unwrap_or(0);
    match status {
        200 => Ok(()),
        s => Err(Error::DoorRefused(s)),
    }
}
