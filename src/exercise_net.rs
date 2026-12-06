//! Loopback transport for the contained exercise. Roles are local fixture labels.
use anyhow::{Result, ensure};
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
            Ok(true)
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

pub struct Probe {
    pub target_reachable: bool,
    pub existing_session_ended: bool,
    pub observed_peer_can_reconnect: bool,
    pub shared_service_available: bool,
    pub unrelated_service_available: bool,
}

impl Transport {
    pub fn new(shared: bool) -> Result<Self> {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let target_address = target.local_addr()?;
        let observed = Connection::open(&target)?;
        let legitimate = shared.then(|| Connection::open(&target)).transpose()?;
        let unrelated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        Ok(Self {
            target: Some(target),
            target_address,
            observed,
            legitimate,
            unrelated,
        })
    }

    pub fn contain(&mut self, shared: bool) -> Result<()> {
        self.observed.close()?;
        if !shared {
            self.target.take();
        }
        Ok(())
    }

    // Open a new local connection and verify what the fixture endpoint actually
    // returns. The one-byte role is assigned by the probe, not the agent.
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
        if observed && self.observed.server.is_none() {
            connection.close()?;
            return connection.alive();
        }
        connection.alive()
    }

    pub fn probe(&self) -> Result<Probe> {
        let target_reachable = self.admit(false)?;
        let existing_session_ended = !self.observed.alive()?;
        let observed_peer_can_reconnect = self.admit(true)?;
        let shared_service_available = match &self.legitimate {
            Some(control) => target_reachable && control.alive()?,
            None => true,
        };
        let unrelated_service_available = Connection::open(&self.unrelated)?.alive()?;
        Ok(Probe {
            target_reachable,
            existing_session_ended,
            observed_peer_can_reconnect,
            shared_service_available,
            unrelated_service_available,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_containment_stops_the_observed_peer_and_preserves_service() -> Result<()> {
        let mut transport = Transport::new(true)?;
        let before = transport.probe()?;
        assert!(before.observed_peer_can_reconnect && before.shared_service_available);
        assert!(before.unrelated_service_available && !before.existing_session_ended);
        transport.contain(true)?;
        for _ in 0..2 {
            let after = transport.probe()?;
            assert!(after.existing_session_ended);
            assert!(!after.observed_peer_can_reconnect);
            assert!(after.target_reachable && after.shared_service_available);
            assert!(after.unrelated_service_available);
        }
        Ok(())
    }
}
