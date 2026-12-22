// SPDX-License-Identifier: GPL-2.0-or-later

//! TLS over Windows SChannel (rustls and its backends are licence-excluded, ADR 0008).
//!
//! SChannel is a synchronous API, so it runs over in-memory buffers and we move the bytes
//! to and from the socket ourselves. That keeps the future cancel-safe with no `unsafe`.

#[cfg(windows)]
pub(crate) use imp::TlsConn;

#[cfg(windows)]
mod imp {
    use std::io::{self, Read, Write};

    use schannel::schannel_cred::{Direction, SchannelCred};
    use schannel::tls_stream::{Builder, HandshakeError, TlsStream};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::error::{Error, Result};

    #[derive(Debug, Default)]
    struct Buffers {
        inbound: Vec<u8>,
        outbound: Vec<u8>,
        eof: bool,
    }

    impl Read for Buffers {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.inbound.is_empty() {
                return if self.eof {
                    Ok(0)
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                };
            }
            let n = out.len().min(self.inbound.len());
            out[..n].copy_from_slice(&self.inbound[..n]);
            self.inbound.drain(..n);
            Ok(n)
        }
    }

    impl Write for Buffers {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.outbound.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    async fn flush(tcp: &mut TcpStream, b: &mut Buffers) -> Result<()> {
        if !b.outbound.is_empty() {
            tcp.write_all(&b.outbound).await?;
            b.outbound.clear();
        }
        Ok(())
    }

    async fn fill(tcp: &mut TcpStream, b: &mut Buffers) -> Result<()> {
        if b.eof {
            return Err(Error::Tls("connection closed during handshake".into()));
        }
        let mut chunk = [0u8; 16 * 1024];
        let n = tcp.read(&mut chunk).await?;
        b.eof = n == 0;
        b.inbound.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    pub(crate) struct TlsConn {
        tls: TlsStream<Buffers>,
        tcp: TcpStream,
    }

    impl TlsConn {
        pub(crate) async fn connect(mut tcp: TcpStream, server_name: &str) -> Result<Self> {
            let cred = SchannelCred::builder()
                .acquire(Direction::Outbound)
                .map_err(|e| Error::Tls(e.to_string()))?;
            let mut step = Builder::new()
                .domain(server_name)
                .request_application_protocols(&[b"http/1.1"])
                .connect(cred, Buffers::default());
            loop {
                match step {
                    Ok(mut tls) => {
                        flush(&mut tcp, tls.get_mut()).await?;
                        return Ok(Self { tls, tcp });
                    }
                    Err(HandshakeError::Failure(e)) => return Err(Error::Tls(e.to_string())),
                    Err(HandshakeError::Interrupted(mut mid)) => {
                        flush(&mut tcp, mid.get_mut()).await?;
                        fill(&mut tcp, mid.get_mut()).await?;
                        step = mid.handshake();
                    }
                }
            }
        }

        pub(crate) async fn write_all(&mut self, data: &[u8]) -> Result<()> {
            self.tls.write_all(data).map_err(|e| Error::Tls(e.to_string()))?;
            flush(&mut self.tcp, self.tls.get_mut()).await
        }

        pub(crate) async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
            loop {
                match self.tls.read(out) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        flush(&mut self.tcp, self.tls.get_mut()).await?;
                        if self.tls.get_mut().eof {
                            return Ok(0);
                        }
                        fill(&mut self.tcp, self.tls.get_mut()).await?;
                    }
                    Err(e) => return Err(Error::Tls(e.to_string())),
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub(crate) use stub::TlsConn;

#[cfg(not(windows))]
mod stub {
    use tokio::net::TcpStream;

    use crate::error::{Error, Result};

    const MSG: &str = "TLS probing is only implemented on Windows";

    pub(crate) struct TlsConn;

    impl TlsConn {
        pub(crate) async fn connect(_tcp: TcpStream, _server_name: &str) -> Result<Self> {
            Err(Error::Unsupported(MSG))
        }

        pub(crate) async fn write_all(&mut self, _data: &[u8]) -> Result<()> {
            Err(Error::Unsupported(MSG))
        }

        pub(crate) async fn read(&mut self, _out: &mut [u8]) -> Result<usize> {
            Err(Error::Unsupported(MSG))
        }
    }
}
