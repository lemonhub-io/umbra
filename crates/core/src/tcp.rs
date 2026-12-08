use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{copy_bidirectional_with_sizes, AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpStream, ToSocketAddrs};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout, Instant};

const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(20);
const RELAY_BUFFER: usize = 16 * 1024;

/// Forward in chunks large enough to fill one TLS plaintext record.
pub async fn relay<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_bidirectional_with_sizes(a, b, RELAY_BUFFER, RELAY_BUFFER).await
}

/// Resolve and connect within a single budget. Alternate address families
/// while preserving the resolver's preference and each family's order.
pub async fn connect(addr: impl ToSocketAddrs, budget: Duration) -> io::Result<TcpStream> {
    timeout(budget, async {
        race(lookup_host(addr).await?, TcpStream::connect).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))?
}

async fn race<T, F>(
    addresses: impl IntoIterator<Item = SocketAddr>,
    mut dial: impl FnMut(SocketAddr) -> F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    let mut addresses = addresses.into_iter();
    let first = addresses
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no TCP addresses"))?;
    let (mut preferred, mut alternate): (VecDeque<_>, VecDeque<_>) =
        addresses.partition(|addr| addr.is_ipv6() == first.is_ipv6());
    if preferred.is_empty() && alternate.is_empty() {
        return dial(first).await;
    }
    let mut remaining = std::iter::from_fn(move || {
        let next = alternate.pop_front().or_else(|| preferred.pop_front());
        std::mem::swap(&mut alternate, &mut preferred);
        next
    })
    .peekable();

    let mut attempts = JoinSet::new();
    let mut started = Instant::now();
    attempts.spawn(dial(first));
    let next_attempt = sleep_until(started + ATTEMPT_DELAY);
    tokio::pin!(next_attempt);

    loop {
        tokio::select! {
            biased;
            Some(result) = attempts.join_next(), if !attempts.is_empty() => {
                let error = match result {
                    Ok(Ok(connection)) => return Ok(connection),
                    Ok(Err(error)) => error,
                    Err(error) => io::Error::other(error),
                };
                if attempts.is_empty() {
                    if remaining.peek().is_none() {
                        return Err(error);
                    }
                    next_attempt.as_mut().reset(started + MIN_ATTEMPT_DELAY);
                }
            }
            () = &mut next_attempt, if remaining.peek().is_some() => {
                let addr = remaining.next().expect("candidate was peeked");
                started = Instant::now();
                attempts.spawn(dial(addr));
                next_attempt.as_mut().reset(started + ATTEMPT_DELAY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn dial_alternate_family_before_stalled_preferred_address() {
        let preferred = "[::1]:443".parse().unwrap();
        let same_family = "[::1]:8443".parse().unwrap();
        let alternate = "127.0.0.1:443".parse().unwrap();
        let mut attempted = Vec::new();
        let (pending_dial, cancelled) = tokio::sync::oneshot::channel::<()>();
        let mut pending_dial = Some(pending_dial);
        let start = Instant::now();

        let winner = timeout(
            ATTEMPT_DELAY * 2,
            race([preferred, same_family, alternate], |addr| {
                attempted.push(addr);
                let pending_dial = if addr == preferred {
                    pending_dial.take()
                } else {
                    None
                };
                async move {
                    if let Some(_guard) = pending_dial {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }
            }),
        )
        .await
        .expect("the alternate address should not wait for the preferred one")
        .unwrap();

        assert_eq!(winner, alternate);
        assert_eq!(attempted, [preferred, alternate]);
        assert!(start.elapsed() >= ATTEMPT_DELAY);
        assert!(cancelled.await.is_err());
    }
}
