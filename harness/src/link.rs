//! The simulated link: datagrams between machines, with faults a test scripts.
//!
//! This is the seam the crate will use on a real network, not a parallel one: a machine's socket
//! implements `quinn`'s `AsyncUdpSocket`, and the endpoint is built over it as over a UDP socket.
//! Faults are seeded or fixed by the plan, never probabilistic: the same seed gives the same trace.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::clock::MockClock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    Drop,
    Delay(Duration),
    Duplicate,
    /// A dropped datagram releases nothing: the held one waits for the next one actually sent.
    Reorder,
}

/// How often each seeded fault happens, in percent of datagrams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub drop: u8,
    pub delay: u8,
    pub duplicate: u8,
    pub reorder: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FaultPlan {
    #[default]
    Clean,
    Seeded {
        seed: u64,
        rates: Rates,
    },
    /// Every datagram delayed by exactly this much, so a round trip is twice it.
    Latency(Duration),
}

impl FaultPlan {
    fn faults_for(&self, seq: u64) -> Vec<Fault> {
        match self {
            Self::Clean => Vec::new(),
            Self::Latency(by) => vec![Fault::Delay(*by)],
            Self::Seeded { seed, rates } => {
                let roll = |stream: u64| {
                    mix(*seed
                        ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                        ^ stream.wrapping_mul(0xD6E8_FEB8_6659_FD93))
                        % 100
                };
                let mut faults = Vec::new();
                if roll(0) < u64::from(rates.drop) {
                    faults.push(Fault::Drop);
                }
                if roll(1) < u64::from(rates.delay) {
                    faults.push(Fault::Delay(Duration::from_millis(1 + roll(2) % 20)));
                }
                if roll(3) < u64::from(rates.duplicate) {
                    faults.push(Fault::Duplicate);
                }
                if roll(4) < u64::from(rates.reorder) {
                    faults.push(Fault::Reorder);
                }
                faults
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Virtual time since the link was created.
    pub at: Duration,
    pub to: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    pub seq: u64,
    pub from: SocketAddr,
    pub to: SocketAddr,
    /// The other half of [`Delivery::at`]: the two are what [`Link::round_trips`] measures.
    pub sent_at: Duration,
    pub faults: Vec<Fault>,
    pub deliveries: Vec<Delivery>,
}

impl TraceEvent {
    #[must_use]
    pub fn delivered(&self) -> bool {
        !self.deliveries.is_empty()
    }
}

pub type Trace = Vec<TraceEvent>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressTaken(pub SocketAddr);

impl fmt::Display for AddressTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is already in use on this link", self.0)
    }
}

impl std::error::Error for AddressTaken {}

#[derive(Clone)]
pub struct Link {
    inner: Arc<LinkInner>,
}

struct LinkInner {
    clock: MockClock,
    state: Mutex<LinkState>,
}

struct LinkState {
    plan: FaultPlan,
    /// Bumped by `set_plan`, so a delivery from an earlier run cannot land in the next trace.
    generation: u64,
    seq: u64,
    sockets: BTreeMap<SocketAddr, Weak<LinkedSocket>>,
    /// Addresses that accept nothing, as a process that is gone does, until they are resumed.
    silenced: BTreeSet<SocketAddr>,
    blocked: BTreeSet<(SocketAddr, SocketAddr)>,
    held: Option<Datagram>,
    tracing: bool,
    delivered: u64,
    trace: BTreeMap<u64, TraceEvent>,
}

struct Datagram {
    generation: u64,
    seq: u64,
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
    delay: Duration,
    copies: usize,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        f.debug_struct("Link")
            .field("datagrams", &state.seq)
            .field("sockets", &state.sockets.len())
            .finish_non_exhaustive()
    }
}

impl Link {
    #[must_use]
    pub fn new(clock: MockClock) -> Self {
        Self {
            inner: Arc::new(LinkInner {
                clock,
                state: Mutex::new(LinkState {
                    plan: FaultPlan::Clean,
                    generation: 0,
                    seq: 0,
                    sockets: BTreeMap::new(),
                    silenced: BTreeSet::new(),
                    blocked: BTreeSet::new(),
                    held: None,
                    tracing: true,
                    delivered: 0,
                    trace: BTreeMap::new(),
                }),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, LinkState> {
        self.inner.state.lock().expect("link state is not poisoned")
    }

    /// Replace the fault plan and start a new run: the trace, the sequence numbers, the held
    /// datagram and every socket's queue are cleared. Addresses and firewall rules are not touched.
    pub fn set_plan(&self, plan: FaultPlan) {
        let mut state = self.state();
        state.plan = plan;
        state.generation += 1;
        state.seq = 0;
        state.held = None;
        state.trace.clear();
        let sockets: Vec<Arc<LinkedSocket>> =
            state.sockets.values().filter_map(Weak::upgrade).collect();
        drop(state);
        for socket in sockets {
            socket.clear();
        }
    }

    #[must_use]
    pub fn trace(&self) -> Trace {
        self.state().trace.values().cloned().collect()
    }

    pub fn record_trace(&self, on: bool) {
        self.state().tracing = on;
    }

    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.state().delivered
    }

    /// Windows are aligned to the first delivered datagram after `since_seq`, so a run's start
    /// shifting does not move the count, and an idle gap is no window at all.
    #[must_use]
    pub fn round_trips(&self, since_seq: u64, rtt: Duration) -> u64 {
        if rtt.is_zero() {
            return 0;
        }
        let state = self.state();
        let delivered = state
            .trace
            .values()
            .filter(|event| event.seq > since_seq && !event.deliveries.is_empty());
        let Some(first) = delivered.clone().map(|event| event.sent_at).min() else {
            return 0;
        };
        let mut windows: BTreeSet<u128> = BTreeSet::new();
        for event in delivered {
            windows.insert(event.sent_at.saturating_sub(first).as_nanos() / rtt.as_nanos());
        }
        u64::try_from(windows.len()).unwrap_or(u64::MAX)
    }

    pub fn attach_next(&self) -> Arc<LinkedSocket> {
        let mut state = self.state();
        let addr = free_addr(&state).expect("the link has no free address");
        self.insert(&mut state, addr)
    }

    fn insert(&self, state: &mut LinkState, addr: SocketAddr) -> Arc<LinkedSocket> {
        let socket = Arc::new(LinkedSocket {
            addr: Mutex::new(addr),
            rx: Mutex::new(RxState::default()),
            link: Arc::downgrade(&self.inner),
        });
        state.sockets.insert(addr, Arc::downgrade(&socket));
        socket
    }

    /// The socket stays open and its address taken: the sender transmits into nothing.
    pub fn silence(&self, addr: SocketAddr) {
        self.state().silenced.insert(addr);
    }

    pub fn resume(&self, addr: SocketAddr) {
        self.state().silenced.remove(&addr);
    }

    /// The datagram is still sent; the trace records it with no deliveries.
    pub fn blocks(&self, from: SocketAddr, to: SocketAddr) {
        self.state().blocked.insert((from, to));
    }

    pub fn unblocks(&self, from: SocketAddr, to: SocketAddr) {
        self.state().blocked.remove(&(from, to));
    }

    /// A delivery still waiting on the clock resolves its destination when it fires. Refused when
    /// another live socket holds the address: stealing it would look like a network fault.
    pub fn rebind(&self, socket: &Arc<LinkedSocket>, addr: SocketAddr) -> Result<(), AddressTaken> {
        let mut state = self.state();
        let taken = state
            .sockets
            .get(&addr)
            .and_then(Weak::upgrade)
            .is_some_and(|holder| !Arc::ptr_eq(&holder, socket));
        if taken {
            return Err(AddressTaken(addr));
        }
        move_socket(&mut state, socket, addr);
        Ok(())
    }

    /// Allocating and moving happen under one lock.
    pub fn rebind_next(&self, socket: &Arc<LinkedSocket>) -> SocketAddr {
        let mut state = self.state();
        let addr = free_addr(&state).expect("the link has no free address");
        move_socket(&mut state, socket, addr);
        addr
    }

    #[must_use]
    pub fn alloc_addr(&self) -> SocketAddr {
        free_addr(&self.state()).expect("the link has no free address")
    }

    pub fn send(&self, from: SocketAddr, to: SocketAddr, bytes: Vec<u8>) {
        let sent_at = self.inner.clock.elapsed();
        let deliveries = {
            let mut state = self.state();
            state.seq += 1;
            let seq = state.seq;
            let faults = state.plan.faults_for(seq);
            let mut delay = Duration::ZERO;
            let mut copies = 1usize;
            let mut reorder = false;
            let mut dropped = false;
            for fault in &faults {
                match fault {
                    // A drop wins over every other fault: the datagram was never sent.
                    Fault::Drop => dropped = true,
                    Fault::Delay(by) => delay += *by,
                    Fault::Duplicate => copies += 1,
                    Fault::Reorder => reorder = true,
                }
            }
            // A blocked datagram is sent and reaches nothing: a firewall sits in front of the wire.
            let target = if dropped || state.blocked.contains(&(from, to)) {
                None
            } else {
                Some(to)
            };
            if state.tracing {
                state.trace.insert(
                    seq,
                    TraceEvent {
                        seq,
                        from,
                        to,
                        sent_at,
                        faults,
                        deliveries: Vec::new(),
                    },
                );
            }
            match target {
                None => Vec::new(),
                Some(target) => {
                    let generation = state.generation;
                    let datagram = Datagram {
                        generation,
                        seq,
                        from,
                        to: target,
                        bytes,
                        delay,
                        copies,
                    };
                    if reorder {
                        match state.held.replace(datagram) {
                            Some(previous) => vec![previous],
                            None => Vec::new(),
                        }
                    } else {
                        match state.held.take() {
                            Some(mut previous) => {
                                // The held datagram waits for the later delay, so it lands second.
                                previous.delay = previous.delay.max(delay);
                                vec![datagram, previous]
                            }
                            None => vec![datagram],
                        }
                    }
                }
            }
        };
        for delivery in deliveries {
            self.deliver(delivery);
        }
    }

    fn deliver(&self, datagram: Datagram) {
        if datagram.delay.is_zero() {
            self.deliver_now(&datagram);
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        self.inner.clock.schedule(datagram.delay, move || {
            if let Some(inner) = weak.upgrade() {
                Link { inner }.deliver_now(&datagram);
            }
        });
    }

    /// The state is held across the push, so a concurrent `set_plan` cannot interleave.
    fn deliver_now(&self, datagram: &Datagram) {
        let at = self.inner.clock.elapsed();
        let mut state = self.state();
        if state.generation != datagram.generation {
            return;
        }
        if state.silenced.contains(&datagram.to) {
            return;
        }
        let target = state.sockets.get(&datagram.to).and_then(Weak::upgrade);
        if let Some(socket) = target {
            for _ in 0..datagram.copies {
                socket.push(datagram.from, datagram.bytes.clone());
            }
        }
        state.delivered = state
            .delivered
            .saturating_add(u64::try_from(datagram.copies).unwrap_or(u64::MAX));
        if let Some(event) = state.trace.get_mut(&datagram.seq) {
            for _ in 0..datagram.copies {
                event.deliveries.push(Delivery {
                    at,
                    to: datagram.to,
                });
            }
        }
    }
}

#[derive(Default)]
struct RxState {
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
    waker: Option<Waker>,
}

pub struct LinkedSocket {
    addr: Mutex<SocketAddr>,
    rx: Mutex<RxState>,
    link: Weak<LinkInner>,
}

impl fmt::Debug for LinkedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinkedSocket({})", self.addr())
    }
}

impl LinkedSocket {
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        *self.addr_lock()
    }

    fn addr_lock(&self) -> MutexGuard<'_, SocketAddr> {
        self.addr.lock().expect("socket address is not poisoned")
    }

    fn set_addr(&self, addr: SocketAddr) {
        *self.addr_lock() = addr;
    }

    fn rx(&self) -> MutexGuard<'_, RxState> {
        self.rx.lock().expect("receive queue is not poisoned")
    }

    /// Drop what is queued and wake a parked reader, so the transport re-polls an empty queue.
    pub fn clear(&self) {
        let waker = {
            let mut rx = self.rx();
            rx.queue.clear();
            rx.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn push(&self, from: SocketAddr, bytes: Vec<u8>) {
        let waker = {
            let mut rx = self.rx();
            rx.queue.push_back((from, bytes));
            rx.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for LinkedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // A socket that outlives its link loses datagrams, as on a dead network.
        let Some(link) = self.link.upgrade() else {
            return Ok(());
        };
        Link { inner: link }.send(
            self.addr(),
            transmit.destination,
            transmit.contents.to_vec(),
        );
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let mut rx = self.rx();
        loop {
            let Some((from, bytes)) = rx.queue.pop_front() else {
                rx.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            // Too large for the buffer: dropped, not truncated, which would read as corruption.
            if bytes.len() > buf.len() {
                continue;
            }
            buf[..bytes.len()].copy_from_slice(&bytes);
            *meta = RecvMeta {
                addr: from,
                len: bytes.len(),
                stride: bytes.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr())
    }
}

fn free_addr(state: &LinkState) -> Option<SocketAddr> {
    (0..ADDRESS_SPAN)
        .map(addr_at)
        .find(|addr| is_free(state, addr))
}

fn is_free(state: &LinkState, addr: &SocketAddr) -> bool {
    state.sockets.get(addr).and_then(Weak::upgrade).is_none() && !state.silenced.contains(addr)
}

/// The socket's own address is written under the link's state lock, so the two never disagree.
///
/// Lock order is state then socket, the same order the rest of the link uses.
fn move_socket(state: &mut LinkState, socket: &Arc<LinkedSocket>, addr: SocketAddr) {
    state.sockets.remove(&socket.addr());
    socket.set_addr(addr);
    state.sockets.insert(addr, Arc::downgrade(socket));
}

pub(crate) fn addr_at(index: u64) -> SocketAddr {
    let offset = index % ADDRESS_SPAN;
    let port = FIRST_PORT + u16::try_from(offset).unwrap_or(0);
    // A public-range address, not loopback: the candidate filter deliberately refuses loopback,
    // link-local and undeclared private addresses, and the simulated link must still be reachable.
    // Each index gets its own address, so the per-source handshake limit sees distinct machines.
    let address = std::net::Ipv4Addr::new(
        11,
        0,
        u8::try_from(offset >> 8).unwrap_or(0),
        u8::try_from(offset & 0xff).unwrap_or(0),
    );
    SocketAddr::from((address, port))
}

const FIRST_PORT: u16 = 41_000;

const ADDRESS_SPAN: u64 = 20_000;

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
