//! Each connection's gossipsub subscriptions reach the remote only once it
//! can answer them. js gossipsub drops a publish to a peer it has not yet
//! registered an outbound stream to, and record-node answers a peer's
//! `RECORD` subscription with an announcement on the next tick (§5.3.3).
//! rust-gossipsub sends its subscriptions the moment a connection opens,
//! which reaches a js peer before its outbound stream is registered, so
//! the announcement is lost. The remote's stream arriving here is not
//! proof enough: js registers it only after its own negotiation resolves,
//! which can come after that tick. Its first RPC is: js sends nothing on
//! a stream before registering it.
//!
//! [`InboundFirst`] wraps gossipsub so that on each connection the
//! negotiated outbound stream carries one empty RPC at once and is handed
//! to gossipsub only when the first byte of the remote's own stream
//! arrives, or after [`HOLD_LIMIT`]. The empty RPC is what the remote
//! waits for when it holds the same way, so two such nodes release each
//! other at once; a js peer reads it as an RPC with nothing in it. The
//! hold is per connection, so no topic is left or rejoined.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::gossipsub::{self, AllowAllSubscriptionFilter, IdentityTransform};
use libp2p::swarm::handler::{ConnectionEvent, FullyNegotiatedInbound, FullyNegotiatedOutbound};
use libp2p::swarm::handler::{InboundUpgradeSend, OutboundUpgradeSend};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm, NetworkBehaviour,
    SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use tokio::time::Sleep;

/// How long a connection's outbound stream waits for the remote to speak
/// before gossipsub gets it anyway: a remote subscribed to nothing never
/// opens a stream of its own.
pub const HOLD_LIMIT: Duration = Duration::from_secs(5);

/// An RPC with no field set: a zero length prefix and no body.
const EMPTY_RPC: [u8; 1] = [0];

type Inner = gossipsub::Behaviour<IdentityTransform, AllowAllSubscriptionFilter>;
type InnerHandler = THandler<Inner>;
type InboundProtocol = <InnerHandler as ConnectionHandler>::InboundProtocol;
type OutboundProtocol = <InnerHandler as ConnectionHandler>::OutboundProtocol;
type Inbound = FullyNegotiatedInbound<InboundProtocol, ()>;
type Outbound = FullyNegotiatedOutbound<OutboundProtocol, ()>;
/// The framed stream gossipsub reads an inbound stream through.
type InboundOutput = <InboundProtocol as InboundUpgradeSend>::Output;
type OutboundOutput = <OutboundProtocol as OutboundUpgradeSend>::Output;

/// Gossipsub whose connections speak only after the remote has.
pub struct InboundFirst {
    inner: Inner,
    hold_limit: Duration,
}

impl InboundFirst {
    pub fn new(inner: Inner) -> Self {
        Self::with_hold_limit(inner, HOLD_LIMIT)
    }

    pub fn with_hold_limit(inner: Inner, hold_limit: Duration) -> Self {
        Self { inner, hold_limit }
    }

    fn wrap(&self, inner: InnerHandler) -> Handler {
        Handler {
            inner,
            remote_spoke: false,
            listening: None,
            outbound: None,
            hold_limit: self.hold_limit,
            deadline: None,
        }
    }
}

impl std::ops::Deref for InboundFirst {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl std::ops::DerefMut for InboundFirst {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}

impl NetworkBehaviour for InboundFirst {
    type ConnectionHandler = Handler;
    type ToSwarm = <Inner as NetworkBehaviour>::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner = self
            .inner
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)?;
        Ok(self.wrap(inner))
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(connection_id, maybe_peer, addresses, effective_role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner =
            self.inner
                .handle_established_outbound_connection(connection_id, peer, addr, role_override, port_use)?;
        Ok(self.wrap(inner))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.inner.on_swarm_event(event)
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer_id, connection_id, event)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

/// The outbound stream until gossipsub has it.
enum Held {
    /// Writing and flushing the empty RPC.
    Greeting { negotiated: Outbound, written: bool },
    /// Waiting for the remote to speak.
    Waiting(Outbound),
}

/// Gossipsub's handler with its first outbound stream held until the
/// first inbound one carries a byte.
pub struct Handler {
    inner: InnerHandler,
    remote_spoke: bool,
    /// The remote's first stream, read for its first bytes.
    listening: Option<(Inbound, Vec<u8>)>,
    outbound: Option<Held>,
    hold_limit: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl Handler {
    /// Hands gossipsub the remote's stream with what was read from it put
    /// back in front, then the outbound stream.
    fn release(&mut self) {
        self.remote_spoke = true;
        self.deadline = None;
        if let Some((mut inbound, read)) = self.listening.take() {
            if !read.is_empty() {
                inbound.protocol = unread(inbound.protocol, &read);
            }
            self.inner
                .on_connection_event(ConnectionEvent::FullyNegotiatedInbound(inbound));
        }
        if let Some(held) = self.outbound.take() {
            let negotiated = match held {
                Held::Greeting { negotiated, .. } | Held::Waiting(negotiated) => negotiated,
            };
            self.inner
                .on_connection_event(ConnectionEvent::FullyNegotiatedOutbound(negotiated));
        }
    }

    /// Advances the empty RPC; true once it is flushed or cannot be sent.
    fn greet(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(Held::Greeting { negotiated, written }) = self.outbound.as_mut() else {
            return false;
        };
        let stream = &mut *outbound_stream(&mut negotiated.protocol);
        if !*written {
            match Pin::new(&mut *stream).poll_write(cx, &EMPTY_RPC) {
                Poll::Ready(Ok(1)) => *written = true,
                Poll::Ready(_) => return true,
                Poll::Pending => return false,
            }
        }
        !matches!(Pin::new(stream).poll_flush(cx), Poll::Pending)
    }

    /// Reads the remote's stream; true once a byte, its end or an error
    /// came.
    fn listen(&mut self, cx: &mut Context<'_>) -> bool {
        let Some((inbound, read)) = self.listening.as_mut() else {
            return false;
        };
        let Some(stream) = inbound_stream(&mut inbound.protocol) else {
            return true;
        };
        let mut buffer = [0u8; 512];
        match Pin::new(stream).poll_read(cx, &mut buffer) {
            Poll::Ready(Ok(count)) => {
                read.extend_from_slice(&buffer[..count]);
                true
            }
            Poll::Ready(Err(_)) => true,
            Poll::Pending => false,
        }
    }
}

/// The remote's framed stream, unless gossipsub denied it.
fn inbound_stream(protocol: &mut InboundOutput) -> Option<&mut libp2p::Stream> {
    match protocol {
        futures::future::Either::Left((framed, _)) => Some(&mut **framed),
        futures::future::Either::Right(never) => match *never {},
    }
}

fn outbound_stream(protocol: &mut OutboundOutput) -> &mut libp2p::Stream {
    &mut protocol.0
}

/// Puts bytes read from under the framing back in front of its buffer.
fn unread(protocol: InboundOutput, read: &[u8]) -> InboundOutput {
    match protocol {
        futures::future::Either::Left((framed, kind)) => {
            let mut parts = framed.into_parts();
            let rest = parts.read_buffer.split();
            parts.read_buffer.extend_from_slice(read);
            parts.read_buffer.extend_from_slice(&rest);
            futures::future::Either::Left((asynchronous_codec::Framed::from_parts(parts), kind))
        }
        futures::future::Either::Right(never) => match never {},
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = <InnerHandler as ConnectionHandler>::FromBehaviour;
    type ToBehaviour = <InnerHandler as ConnectionHandler>::ToBehaviour;
    type InboundProtocol = InboundProtocol;
    type OutboundProtocol = OutboundProtocol;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        self.inner.listen_protocol()
    }

    fn connection_keep_alive(&self) -> bool {
        self.inner.connection_keep_alive()
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, Self::OutboundOpenInfo, Self::ToBehaviour>> {
        if !self.remote_spoke {
            if self.greet(cx) {
                if let Some(Held::Greeting { negotiated, .. }) = self.outbound.take() {
                    self.outbound = Some(Held::Waiting(negotiated));
                }
            }
            let deadline = self
                .deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.hold_limit)));
            let expired = deadline.poll_unpin(cx).is_ready();
            if self.listen(cx) || expired {
                self.release();
            }
        }
        self.inner.poll(cx)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Option<Self::ToBehaviour>> {
        self.inner.poll_close(cx)
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        self.inner.on_behaviour_event(event)
    }

    fn on_connection_event(&mut self, event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol, (), ()>) {
        match event {
            ConnectionEvent::FullyNegotiatedOutbound(negotiated) if !self.remote_spoke && self.outbound.is_none() => {
                self.outbound = Some(Held::Greeting {
                    negotiated,
                    written: false,
                });
            }
            ConnectionEvent::FullyNegotiatedInbound(negotiated) if !self.remote_spoke && self.listening.is_none() => {
                self.listening = Some((negotiated, Vec::new()));
            }
            event => self.inner.on_connection_event(event),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    use futures::StreamExt;
    use libp2p::core::muxing::StreamMuxerBox;
    use libp2p::core::upgrade::{ReadyUpgrade, Version};
    use libp2p::gossipsub::{IdentTopic, MessageAuthenticity};
    use libp2p::identity::Keypair;
    use libp2p::swarm::{Swarm, SwarmEvent};
    use libp2p::{noise, tcp, StreamProtocol, Transport};

    use super::*;

    const MESHSUB: StreamProtocol = StreamProtocol::new("/meshsub/1.1.0");
    const LATE_BY: Duration = Duration::from_millis(300);
    const BOUND: Duration = Duration::from_secs(10);

    fn swarm<B: NetworkBehaviour>(keypair: Keypair, behaviour: B) -> Swarm<B> {
        let transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
            .upgrade(Version::V1)
            .authenticate(noise::Config::new(&keypair).unwrap())
            .multiplex(crate::net::yamux::Config::default())
            .map(|(peer_id, muxer), _| (peer_id, StreamMuxerBox::new(muxer)))
            .boxed();
        let config = libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(60));
        Swarm::new(transport, behaviour, keypair.public().to_peer_id(), config)
    }

    fn gossip_swarm(hold_limit: Duration) -> Swarm<InboundFirst> {
        let keypair = Keypair::generate_ed25519();
        let inner = Inner::new(
            MessageAuthenticity::Signed(keypair.clone()),
            gossipsub::Config::default(),
        )
        .unwrap();
        let mut swarm = swarm(keypair, InboundFirst::with_hold_limit(inner, hold_limit));
        swarm.behaviour_mut().subscribe(&IdentTopic::new("RECORD")).unwrap();
        swarm
    }

    async fn listening<B: NetworkBehaviour>(swarm: &mut Swarm<B>) -> Multiaddr {
        swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    }

    /// What the late peer read from the other side, split at the moment
    /// its own outbound stream was negotiated.
    #[derive(Default)]
    struct Seen {
        opened: bool,
        before_open: Vec<u8>,
        after_open: Vec<u8>,
    }

    /// A gossipsub peer as js gossipsub behaves: it opens its outbound
    /// stream only `LATE_BY` after the connection (js waits for identify),
    /// and could not deliver anything it answered with before that.
    struct LatePeer(Arc<Mutex<Seen>>);

    impl LatePeer {
        fn handler(&self) -> LateHandler {
            LateHandler {
                open_at: Box::pin(tokio::time::sleep(LATE_BY)),
                requested: false,
                outbound: None,
                inbound: Vec::new(),
                seen: Arc::clone(&self.0),
            }
        }
    }

    impl NetworkBehaviour for LatePeer {
        type ConnectionHandler = LateHandler;
        type ToSwarm = Infallible;

        fn handle_established_inbound_connection(
            &mut self,
            _: ConnectionId,
            _: PeerId,
            _: &Multiaddr,
            _: &Multiaddr,
        ) -> Result<LateHandler, ConnectionDenied> {
            Ok(self.handler())
        }

        fn handle_established_outbound_connection(
            &mut self,
            _: ConnectionId,
            _: PeerId,
            _: &Multiaddr,
            _: Endpoint,
            _: PortUse,
        ) -> Result<LateHandler, ConnectionDenied> {
            Ok(self.handler())
        }

        fn on_swarm_event(&mut self, _: FromSwarm) {}

        fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, event: Infallible) {
            match event {}
        }

        fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Infallible, Infallible>> {
            Poll::Pending
        }
    }

    struct LateHandler {
        open_at: Pin<Box<Sleep>>,
        requested: bool,
        /// The outbound stream and whether its empty RPC is written.
        outbound: Option<(libp2p::Stream, bool)>,
        inbound: Vec<libp2p::Stream>,
        seen: Arc<Mutex<Seen>>,
    }

    impl ConnectionHandler for LateHandler {
        type FromBehaviour = Infallible;
        type ToBehaviour = Infallible;
        type InboundProtocol = ReadyUpgrade<StreamProtocol>;
        type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
        type InboundOpenInfo = ();
        type OutboundOpenInfo = ();

        fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
            SubstreamProtocol::new(ReadyUpgrade::new(MESHSUB), ())
        }

        fn connection_keep_alive(&self) -> bool {
            true
        }

        fn poll(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Infallible>> {
            let mut buffer = [0u8; 4096];
            for stream in &mut self.inbound {
                while let Poll::Ready(Ok(count @ 1..)) = Pin::new(&mut *stream).poll_read(cx, &mut buffer) {
                    let mut seen = self.seen.lock().unwrap();
                    let read = if seen.opened {
                        &mut seen.after_open
                    } else {
                        &mut seen.before_open
                    };
                    read.extend_from_slice(&buffer[..count]);
                }
            }
            // Its first RPC, sent once the stream is registered.
            if let Some((stream, written)) = self.outbound.as_mut() {
                if !*written {
                    *written = matches!(Pin::new(&mut *stream).poll_write(cx, &EMPTY_RPC), Poll::Ready(Ok(1)));
                }
                let _ = Pin::new(&mut *stream).poll_flush(cx);
            }
            if !self.requested && self.open_at.poll_unpin(cx).is_ready() {
                self.requested = true;
                return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                    protocol: SubstreamProtocol::new(ReadyUpgrade::new(MESHSUB), ()),
                });
            }
            Poll::Pending
        }

        fn on_behaviour_event(&mut self, event: Infallible) {
            match event {}
        }

        fn on_connection_event(&mut self, event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>) {
            match event {
                ConnectionEvent::FullyNegotiatedInbound(negotiated) => self.inbound.push(negotiated.protocol),
                ConnectionEvent::FullyNegotiatedOutbound(negotiated) => {
                    self.seen.lock().unwrap().opened = true;
                    self.outbound = Some((negotiated.protocol, false));
                }
                _ => {}
            }
        }
    }

    /// Dials a late peer from gossipsub held for `hold_limit` and returns
    /// what the late peer read, once anything but empty RPCs reached it.
    async fn dial_late_peer(hold_limit: Duration) -> Seen {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let mut late = swarm(Keypair::generate_ed25519(), LatePeer(Arc::clone(&seen)));
        let address = listening(&mut late).await;
        let mut gossip = gossip_swarm(hold_limit);
        gossip.dial(address).unwrap();
        let spoke = |seen: &Seen| seen.before_open.iter().chain(&seen.after_open).any(|byte| *byte != 0);
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tokio::time::timeout(BOUND, async {
            while !spoke(&seen.lock().unwrap()) {
                tokio::select! {
                    _ = gossip.select_next_some() => {}
                    _ = late.select_next_some() => {}
                    _ = tick.tick() => {}
                }
            }
        })
        .await
        .expect("gossipsub sent its subscriptions");
        let taken = std::mem::take(&mut *seen.lock().unwrap());
        taken
    }

    /// The race behind a js node's lost announcement: subscriptions sent
    /// at once reach a peer before its outbound stream exists.
    #[tokio::test]
    async fn without_the_hold_subscriptions_reach_a_peer_before_its_stream_opens() {
        let seen = dial_late_peer(Duration::ZERO).await;
        assert!(seen.before_open.iter().any(|byte| *byte != 0));
    }

    /// Held, gossipsub sends only empty RPCs until the peer's first RPC,
    /// then its subscriptions, well inside the hold limit.
    #[tokio::test]
    async fn held_subscriptions_reach_a_peer_only_after_its_stream_opens() {
        let seen = dial_late_peer(Duration::from_secs(60)).await;
        assert!(seen.opened);
        assert!(seen.before_open.iter().all(|byte| *byte == 0), "{:?}", seen.before_open);
        assert!(seen.after_open.iter().any(|byte| *byte != 0));
    }

    /// Two held nodes release each other with their empty RPCs.
    #[tokio::test]
    async fn two_held_nodes_hear_each_others_subscriptions_well_inside_the_hold_limit() {
        let mut first = gossip_swarm(Duration::from_secs(60));
        let mut second = gossip_swarm(Duration::from_secs(60));
        let address = listening(&mut second).await;
        first.dial(address).unwrap();
        let (mut first_heard, mut second_heard) = (false, false);
        tokio::time::timeout(BOUND, async {
            while !(first_heard && second_heard) {
                tokio::select! {
                    event = first.select_next_some() => {
                        first_heard |= matches!(event, SwarmEvent::Behaviour(gossipsub::Event::Subscribed { .. }));
                    }
                    event = second.select_next_some() => {
                        second_heard |= matches!(event, SwarmEvent::Behaviour(gossipsub::Event::Subscribed { .. }));
                    }
                }
            }
        })
        .await
        .expect("each node heard the other's subscription");
    }
}
