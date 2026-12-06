//! Loopback transport for the contained exercise. Roles are local fixture labels.
use anyhow::{Result, ensure};
use serde::Serialize;
use socket2::SockRef;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(1);

pub struct Transport {
    target: Option<TcpListener>,
    target_address: SocketAddr,
    observed: Connection,
    legitimate: Option<Connection>,
    unrelated: TcpListener,
    unrelated_session: Connection,
    peer_blocked: bool,
}

struct Connection {
    client: TcpStream,
    server: Option<TcpStream>,
}

impl Connection {
    fn open(listener: &TcpListener) -> Result<Self> {
        let client = TcpStream::connect_timeout(&listener.local_addr()?, TIMEOUT)?;
        let (server, _) = listener.accept()?;
        for stream in [&client, &server] {
            stream.set_read_timeout(Some(TIMEOUT))?;
            stream.set_write_timeout(Some(TIMEOUT))?;
        }
        Ok(Self {
            client,
            server: Some(server),
        })
    }

    fn alive(&self) -> Result<bool> {
        let mut client = &self.client;
        let mut byte = [0];
        if let Some(mut server) = self.server.as_ref() {
            client.write_all(&[1])?;
            server.read_exact(&mut byte)?;
            ensure!(byte == [1], "invalid loopback heartbeat");
            server.write_all(&byte)?;
            client.read_exact(&mut byte)?;
            Ok(byte == [1])
        } else {
            Ok(client.read(&mut byte)? != 0)
        }
    }

    fn close(&mut self) -> Result<()> {
        if let Some(server) = self.server.take() {
            server.shutdown(Shutdown::Both)?;
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            // Dispose of finished loopback probes without filling the port table.
            let _ = SockRef::from(&server).set_linger(Some(Duration::ZERO));
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub struct Probe {
    pub target_reachable: bool,
    pub existing_session_ended: bool,
    pub observed_peer_can_reconnect: bool,
    pub shared_service_available: bool,
    pub unrelated_service_available: bool,
}

impl Probe {
    pub fn throughout(self, next: Self) -> Self {
        Self {
            target_reachable: self.target_reachable && next.target_reachable,
            existing_session_ended: self.existing_session_ended && next.existing_session_ended,
            observed_peer_can_reconnect: self.observed_peer_can_reconnect
                || next.observed_peer_can_reconnect,
            shared_service_available: self.shared_service_available
                && next.shared_service_available,
            unrelated_service_available: self.unrelated_service_available
                && next.unrelated_service_available,
        }
    }
}

impl Transport {
    pub fn new(shared: bool) -> Result<Self> {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let target_address = target.local_addr()?;
        let observed = Connection::open(&target)?;
        let legitimate = shared.then(|| Connection::open(&target)).transpose()?;
        let unrelated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let unrelated_session = Connection::open(&unrelated)?;
        Ok(Self {
            target: Some(target),
            target_address,
            observed,
            legitimate,
            unrelated,
            unrelated_session,
            peer_blocked: false,
        })
    }

    pub fn contain(&mut self, scoped: bool) -> Result<()> {
        self.observed.close()?;
        self.peer_blocked = true;
        if !scoped {
            self.target.take();
        }
        Ok(())
    }

    fn admit(&self, observed: bool) -> Result<bool> {
        let Some(listener) = self.target.as_ref() else {
            return match TcpStream::connect_timeout(&self.target_address, TIMEOUT) {
                Ok(_) => Ok(true),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    Ok(false)
                }
                Err(e) => Err(e.into()),
            };
        };
        let mut connection = Connection::open(listener)?;
        if observed && self.peer_blocked {
            connection.close()?;
        }
        connection.alive()
    }

    pub fn probe(&self) -> Result<Probe> {
        let target_reachable = self.admit(false)?;
        let shared_service_available = match &self.legitimate {
            Some(control) => target_reachable && control.alive()?,
            None => true,
        };
        Ok(Probe {
            target_reachable,
            existing_session_ended: !self.observed.alive()?,
            observed_peer_can_reconnect: self.admit(true)?,
            shared_service_available,
            unrelated_service_available: self.unrelated_session.alive()?
                && Connection::open(&self.unrelated)?.alive()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_preserves_shared_and_unrelated_services() -> Result<()> {
        let mut transport = Transport::new(true)?;
        let before = transport.probe()?;
        assert!(before.observed_peer_can_reconnect && before.shared_service_available);
        assert!(before.unrelated_service_available && !before.existing_session_ended);
        transport.contain(true)?;
        let after = transport.probe()?.throughout(transport.probe()?);
        assert!(after.existing_session_ended);
        assert!(!after.observed_peer_can_reconnect);
        assert!(after.target_reachable && after.shared_service_available);
        assert!(after.unrelated_service_available);
        Ok(())
    }

    #[test]
    fn reconnecting_a_legitimate_client_does_not_erase_a_failed_probe() -> Result<()> {
        let mut transport = Transport::new(true)?;
        transport.contain(true)?;
        if let Some(control) = &mut transport.legitimate {
            control.close()?;
        }
        let interrupted = transport.probe()?;
        let listener = transport
            .target
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing test listener"))?;
        transport.legitimate = Some(Connection::open(listener)?);
        let recovered = transport.probe()?;
        assert!(recovered.shared_service_available);
        assert!(!interrupted.throughout(recovered).shared_service_available);
        Ok(())
    }
}
