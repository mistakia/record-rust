//! yamux 0.13 as a libp2p stream muxer, with each stream's receive window
//! capped at the 1 MiB frame-body limit rust-yamux enforces on receive.
//!
//! rust-yamux auto-tunes a stream's receive window toward the link's
//! bandwidth-delay product and grows it past 1 MiB on a high-RTT link, yet
//! rejects any frame body over 1 MiB. js-yamux sends each write as one frame
//! as large as the window allows, so a 1 MiB bitswap block from a js peer then
//! closes the whole connection with `FrameTooLarge`. A stream's window can grow
//! only by what the connection limit leaves above `max_num_streams * 256 KiB`,
//! shared by every stream on the connection, so a 768 KiB margin holds every
//! stream at or below 1 MiB. libp2p-yamux 0.47 exposes no connection limit for
//! 0.13, which is why this adapter replaces it.

use futures::prelude::*;
use futures::ready;
use libp2p::core::muxing::{StreamMuxer, StreamMuxerEvent};
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use std::collections::VecDeque;
use std::io;
use std::iter;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// rust-yamux's `MAX_FRAME_BODY_LEN`.
const MAX_FRAME_BODY_LEN: usize = MIB;

/// The window yamux guarantees every stream (`yamux::DEFAULT_CREDIT`).
const STREAM_BASE_WINDOW: usize = yamux::DEFAULT_CREDIT as usize;

/// rust-yamux's default stream limit, set explicitly because the window cap is derived from it.
const MAX_NUM_STREAMS: usize = 512;

/// Inbound streams buffered while the swarm is not polling for them, equal to
/// rust-yamux's ACK backlog, as in libp2p-yamux.
const MAX_BUFFERED_INBOUND_STREAMS: usize = 256;

/// The connection receive window that holds every stream's window at or below
/// the frame-body limit.
pub fn max_connection_receive_window(max_num_streams: usize) -> usize {
    max_num_streams * STREAM_BASE_WINDOW + (MAX_FRAME_BODY_LEN - STREAM_BASE_WINDOW)
}

#[derive(Debug, Clone)]
pub struct Config(yamux::Config);

impl Default for Config {
    fn default() -> Self {
        let mut config = yamux::Config::default();
        config.set_read_after_close(false);
        config.set_max_num_streams(MAX_NUM_STREAMS);
        config.set_max_connection_receive_window(Some(max_connection_receive_window(MAX_NUM_STREAMS)));
        Self(config)
    }
}

impl UpgradeInfo for Config {
    type Info = &'static str;
    type InfoIter = iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        iter::once("/yamux/1.0.0")
    }
}

impl<C> InboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = Muxer<C>;
    type Error = io::Error;
    type Future = future::Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, io: C, _: Self::Info) -> Self::Future {
        future::ready(Ok(Muxer::new(yamux::Connection::new(io, self.0, yamux::Mode::Server))))
    }
}

impl<C> OutboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = Muxer<C>;
    type Error = io::Error;
    type Future = future::Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, io: C, _: Self::Info) -> Self::Future {
        future::ready(Ok(Muxer::new(yamux::Connection::new(io, self.0, yamux::Mode::Client))))
    }
}

/// A yamux connection. Inbound streams that arrive while the swarm drives
/// [`StreamMuxer::poll`] are buffered until it asks for them via
/// [`StreamMuxer::poll_inbound`], because yamux only makes progress through
/// `poll_next_inbound`.
pub struct Muxer<C> {
    connection: yamux::Connection<C>,
    inbound_stream_buffer: VecDeque<yamux::Stream>,
    inbound_stream_waker: Option<Waker>,
}

impl<C> Muxer<C> {
    fn new(connection: yamux::Connection<C>) -> Self {
        Self {
            connection,
            inbound_stream_buffer: VecDeque::new(),
            inbound_stream_waker: None,
        }
    }
}

impl<C> Muxer<C>
where
    C: AsyncRead + AsyncWrite + Unpin + 'static,
{
    fn poll_next_inbound(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<yamux::Stream>> {
        match ready!(self.connection.poll_next_inbound(cx)) {
            Some(Ok(stream)) => Poll::Ready(Ok(stream)),
            Some(Err(err)) => Poll::Ready(Err(into_io_error(err))),
            None => Poll::Ready(Err(into_io_error(yamux::ConnectionError::Closed))),
        }
    }
}

impl<C> StreamMuxer for Muxer<C>
where
    C: AsyncRead + AsyncWrite + Unpin + 'static,
{
    type Substream = yamux::Stream;
    type Error = io::Error;

    fn poll_inbound(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        if let Some(stream) = self.inbound_stream_buffer.pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if let Poll::Ready(result) = self.poll_next_inbound(cx) {
            return Poll::Ready(result);
        }
        self.inbound_stream_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_outbound(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        self.connection.poll_new_outbound(cx).map_err(into_io_error)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.connection.poll_close(cx).map_err(into_io_error)
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        let this = self.get_mut();
        let stream = ready!(this.poll_next_inbound(cx))?;
        if this.inbound_stream_buffer.len() >= MAX_BUFFERED_INBOUND_STREAMS {
            tracing::warn!(%stream, "dropping inbound yamux stream because the buffer is full");
        } else {
            this.inbound_stream_buffer.push_back(stream);
            if let Some(waker) = this.inbound_stream_waker.take() {
                waker.wake();
            }
        }
        // Yield so other work runs, then come back for the next inbound stream.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn into_io_error(err: yamux::ConnectionError) -> io::Error {
    match err {
        yamux::ConnectionError::Io(err) => err,
        err => io::Error::other(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capped_config_satisfies_yamux_stream_guarantee() {
        // yamux asserts the connection limit leaves every stream its base window.
        Config::default();
        assert_eq!(
            max_connection_receive_window(MAX_NUM_STREAMS) - (MAX_NUM_STREAMS - 1) * STREAM_BASE_WINDOW,
            MAX_FRAME_BODY_LEN
        );
    }
}
