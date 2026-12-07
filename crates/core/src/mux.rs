use anyhow::{bail, Result};
use std::future::{poll_fn, Future};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

pub const ACTIVE_STREAMS: usize = 256;

pub type Stream = Compat<yamux::Stream>;
type OpenRequest = oneshot::Sender<Stream>;

fn config() -> Config {
    let mut config = Config::default();
    // Allow streams whose final frames are still being drained after release
    // of the client's active-stream permit.
    let max_streams = 2 * ACTIVE_STREAMS;
    config.set_max_num_streams(max_streams);
    config.set_max_connection_receive_window(Some(max_streams * 256 * 1024));
    config
}

#[derive(Clone)]
pub struct Client {
    requests: mpsc::Sender<OpenRequest>,
}

impl Client {
    pub fn start(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (requests, receiver) = mpsc::channel(ACTIVE_STREAMS);
        tokio::spawn(async move {
            if let Err(error) = drive_client(io, receiver).await {
                tracing::debug!("multiplexed uplink closed: {error:#}");
            }
        });
        Self { requests }
    }

    pub fn is_closed(&self) -> bool {
        self.requests.is_closed()
    }

    pub async fn closed(&self) {
        self.requests.closed().await;
    }

    pub fn same_uplink(&self, other: &Self) -> bool {
        self.requests.same_channel(&other.requests)
    }

    /// Returns None if the uplink died before assigning a substream.
    pub async fn open(&self) -> Option<Stream> {
        let (reply, opened) = oneshot::channel();
        self.requests.send(reply).await.ok()?;
        opened.await.ok()
    }
}

async fn drive_client(
    io: impl AsyncRead + AsyncWrite + Unpin,
    mut requests: mpsc::Receiver<OpenRequest>,
) -> Result<()> {
    let mut connection = Connection::new(io.compat(), config(), Mode::Client);
    loop {
        let request = tokio::select! {
            request = requests.recv() => request,
            inbound = poll_fn(|cx| connection.poll_next_inbound(cx)) => {
                return match inbound {
                    Some(Ok(_)) => { bail!("unexpected incoming multiplexed stream") }
                    Some(Err(error)) => Err(error.into()),
                    None => Ok(()),
                };
            }
        };
        let Some(mut reply) = request else {
            return Ok(());
        };

        let stream = tokio::select! {
            _ = reply.closed() => continue,
            result = poll_fn(|cx| {
                match connection.poll_next_inbound(cx) {
                    Poll::Ready(None) => return Poll::Ready(Ok(None)),
                    Poll::Ready(Some(Ok(_))) => {
                        return Poll::Ready(Err(anyhow::anyhow!("unexpected incoming multiplexed stream")));
                    }
                    Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => {}
                }
                connection.poll_new_outbound(cx).map(|result| {
                    result.map(Some).map_err(Into::into)
                })
            }) => result,
        };
        match stream {
            Ok(Some(stream)) => {
                let _ = reply.send(stream.compat());
            }
            result => {
                requests.close();
                return result.map(|_| ());
            }
        }
    }
}

pub async fn serve<F>(
    io: impl AsyncRead + AsyncWrite + Unpin,
    mut handle: impl FnMut(Stream) -> F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut connection = Connection::new(io.compat(), config(), Mode::Server);
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            inbound = poll_fn(|cx| connection.poll_next_inbound(cx)) => {
                match inbound {
                    Some(stream) => {
                        streams.spawn(handle(stream?.compat()));
                    }
                    None => return Ok(()),
                }
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    tracing::debug!("multiplexed stream task failed: {error}");
                }
            }
        }
    }
}
