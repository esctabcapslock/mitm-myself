//! UDP socket for quinn endpoints that drops datagrams it cannot decode.
//!
//! quinn's own socket (quinn-udp 0.5) reaches `unreachable!()` when a datagram's sender is
//! neither IPv4 nor IPv6, which aborts the whole vault process. This one reads with
//! `recv_from`, which reports such a sender as an error, and skips the datagram.

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

/// Creates an endpoint on `socket`; call inside a tokio runtime.
pub fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
) -> io::Result<quinn::Endpoint> {
    socket.set_nonblocking(true)?;
    let socket = Arc::new(Socket {
        io: tokio::net::UdpSocket::from_std(socket)?,
    });
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

#[derive(Debug)]
struct Socket {
    io: tokio::net::UdpSocket,
}

#[derive(Debug)]
struct Writable(Arc<Socket>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // One segment per send, since `max_transmit_segments` is 1.
        let size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for datagram in transmit.contents.chunks(size) {
            match self.io.try_send_to(datagram, transmit.destination) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(error),
                // quinn ends the connection on any other error. A datagram that could not be
                // sent counts as lost instead, and QUIC sends its contents again.
                _ => {}
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buffer), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_recv_from(buffer) {
                Ok((len, addr)) => {
                    *slot = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                // Readiness was cleared; wait again.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                // The sender's address family is unknown; the datagram is already consumed.
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    /// The next datagram, or `None` if none arrives within a short wait.
    async fn receive(socket: &Socket) -> Option<RecvMeta> {
        let mut buffer = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        let next = std::future::poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut buffer)];
            socket.poll_recv(cx, &mut bufs, &mut meta)
        });
        let count = tokio::time::timeout(std::time::Duration::from_millis(200), next)
            .await
            .ok()?
            .unwrap();
        assert_eq!(count, 1);
        Some(meta[0])
    }

    #[tokio::test]
    async fn datagrams_report_their_sender() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap();
        let socket = Socket {
            io: tokio::net::UdpSocket::from_std(socket).unwrap(),
        };
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", address).unwrap();
        let meta = receive(&socket).await.expect("no datagram");
        assert_eq!((meta.len, meta.addr), (5, sender.local_addr().unwrap()));
    }

    #[tokio::test]
    async fn a_datagram_that_cannot_be_sent_counts_as_lost() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = Socket {
            io: tokio::net::UdpSocket::from_std(socket).unwrap(),
        };
        // Larger than any UDP datagram.
        let contents = vec![0; 70_000];
        let destination = "127.0.0.1:9".parse().unwrap();
        socket.io.writable().await.unwrap();
        assert!(socket.io.try_send_to(&contents, destination).is_err());
        let transmit = Transmit {
            destination,
            ecn: None,
            contents: &contents,
            segment_size: None,
            src_ip: None,
        };
        assert!(socket.try_send(&transmit).is_ok());
    }

    #[tokio::test]
    async fn senders_of_unknown_families_are_skipped_instead_of_aborting() {
        // A datagram socket whose senders are Unix addresses stands in for a sender quinn-udp
        // cannot decode.
        let (socket, peer) = UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.send(b"first").unwrap();
        peer.send(b"second").unwrap();
        let socket = Socket {
            io: tokio::net::UdpSocket::from_std(std::net::UdpSocket::from(OwnedFd::from(socket)))
                .unwrap(),
        };
        assert!(receive(&socket).await.is_none());
        // Both were read and dropped, not left queued.
        let mut buffer = [0u8; 16];
        let error = socket.io.try_recv(&mut buffer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}
