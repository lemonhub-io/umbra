//! Reservations and independent lifetimes for multiplexed TLS uplinks.

use anyhow::{Context, Result};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use umbra_core::mux;

const MAX_UPLINKS: usize = 4;

pub(super) struct Pool {
    uplinks: Vec<Arc<Uplink>>,
    selection: Mutex<()>,
    slots: Arc<Semaphore>,
}

#[derive(Default)]
struct Uplink {
    active: AtomicUsize,
    connection: AsyncMutex<Option<mux::Client>>,
}

struct Lease {
    index: usize,
    uplink: Arc<Uplink>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.uplink.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Pool {
    pub(super) fn new(count: usize) -> Result<Self> {
        anyhow::ensure!(
            (1..=MAX_UPLINKS).contains(&count),
            "multiplex_uplinks must be between 1 and {MAX_UPLINKS}",
        );
        Ok(Self {
            uplinks: (0..count).map(|_| Arc::new(Uplink::default())).collect(),
            selection: Mutex::new(()),
            // Additional uplinks distribute the existing stream budget.
            slots: Arc::new(Semaphore::new(mux::ACTIVE_STREAMS)),
        })
    }

    fn reserve(&self, exclude: Option<usize>) -> Lease {
        let _selection = self.selection.lock().unwrap();
        let (index, uplink) = self
            .uplinks
            .iter()
            .enumerate()
            .filter(|(index, _)| self.uplinks.len() == 1 || Some(*index) != exclude)
            .min_by_key(|(_, uplink)| {
                (uplink.active.load(Ordering::Relaxed), !uplink.is_connected())
            })
            .expect("at least one eligible uplink");
        uplink.active.fetch_add(1, Ordering::Relaxed);
        Lease { index, uplink: Arc::clone(uplink) }
    }

    pub(super) async fn open<T, F>(
        &self,
        queue_timeout: Duration,
        open_timeout: Duration,
        dial: impl Fn() -> F,
    ) -> Result<Stream>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = Result<T>>,
    {
        let slot = timeout(queue_timeout, Arc::clone(&self.slots).acquire_owned())
            .await
            .context("multiplexed uplinks are busy")??;

        timeout(open_timeout, async {
            let mut lease = self.reserve(None);
            let (inner, uplink) = match lease.uplink.open(&dial).await {
                Ok(stream) => stream,
                Err(first) => {
                    let failed = lease.index;
                    tracing::debug!(uplink = failed, error = %first, "failed to open substream");
                    drop(lease);
                    // Open may be retried here because the caller hasn't sent
                    // its target or any application data on the substream.
                    lease = self.reserve(Some(failed));
                    lease.uplink.open(&dial).await.with_context(|| {
                        format!("opening an alternate uplink after {first:#}")
                    })?
                }
            };
            Ok(Stream { inner, uplink, _lease: lease, _slot: slot })
        })
        .await
        .context("opening multiplexed stream timed out")?
    }
}

impl Uplink {
    fn is_connected(&self) -> bool {
        self.connection.try_lock().ok().is_some_and(|current| {
            current.as_ref().is_some_and(|link| !link.is_closed())
        })
    }

    async fn open<T, F>(&self, dial: &impl Fn() -> F) -> Result<(mux::Stream, mux::Client)>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = Result<T>>,
    {
        let link = {
            let mut current = self.connection.lock().await;
            match current.as_ref().filter(|link| !link.is_closed()) {
                Some(link) => link.clone(),
                None => {
                    let link = mux::Client::start(dial().await?);
                    *current = Some(link.clone());
                    link
                }
            }
        };
        if let Some(stream) = link.open().await {
            return Ok((stream, link));
        }
        let mut current = self.connection.lock().await;
        if current.as_ref().is_some_and(|cached| cached.same_uplink(&link)) {
            current.take();
        }
        anyhow::bail!("multiplexed uplink closed before opening a stream");
    }
}

pub(super) struct Stream {
    inner: mux::Stream,
    pub(super) uplink: mux::Client,
    _lease: Lease,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
