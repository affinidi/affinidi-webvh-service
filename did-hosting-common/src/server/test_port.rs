//! A loopback port kept free for a process that a test starts.

use std::net::Ipv4Addr;

use tokio::net::TcpSocket;

/// A port of `127.0.0.1` that nothing listens on, for a service whose config
/// has to name its port before it runs.
///
/// Keep this value for as long as the service runs. It holds a socket that is
/// bound and never listens. While it does, Linux gives the port to nobody who
/// asks for any free port, neither as a listener nor for an outgoing
/// connection. A service that asks for this very port still gets it, because
/// both sides set `SO_REUSEADDR`, as std and tokio do for their listeners.
///
/// Other systems don't all let a second socket take a bound port, so there the
/// port is released at once and could in theory be taken.
pub struct ReservedPort {
    port: u16,
    _socket: Option<TcpSocket>,
}

impl ReservedPort {
    pub fn new() -> std::io::Result<Self> {
        let socket = TcpSocket::new_v4()?;
        socket.set_reuseaddr(true)?;
        socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
        Ok(Self {
            port: socket.local_addr()?.port(),
            _socket: cfg!(target_os = "linux").then_some(socket),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn a_reserved_port_is_free_for_the_service_it_is_meant_for_only() {
        let reserved = ReservedPort::new().unwrap();
        let address = (Ipv4Addr::LOCALHOST, reserved.port());

        // Nothing answers there.
        let refused = TcpStream::connect(address).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
        // It is taken, not only remembered.
        let other = TcpSocket::new_v4().unwrap();
        let taken = other.bind(address.into()).unwrap_err();
        assert_eq!(taken.kind(), ErrorKind::AddrInUse);

        // The service gets it, also after a restart.
        for _ in 0..2 {
            let _service = TcpListener::bind(address).unwrap();
            TcpStream::connect(address).unwrap();
        }
    }
}
