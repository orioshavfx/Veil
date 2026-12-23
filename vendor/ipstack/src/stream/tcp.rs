//! TCP towards the programs of this machine. Rewritten for Veil: see vendor/README.md.
//!
//! The stack plays the server side of every connection that a program opens into the TUN. The peer is always
//! the local kernel, so the path is short, but it is not free of loss: the kernel drops packets when the
//! TUN's queue is full. Whatever is lost is therefore sent again by a timer, not only when a packet comes in.
//!
//! One [`Conn`] holds all state of a connection behind a lock. Three parties use it: the packets that come in
//! and the timers (one task per connection, [`run`]), and the program's data through [`IpStackTcpStream`].
//! The task lives until both directions are closed, also after the stream itself was dropped.

use super::seqnum::SeqNum;
use crate::{
    PacketReceiver, PacketSender, SessionGuard, TTL,
    error::IpStackError,
    packet::{
        IpHeader, NetworkPacket, NetworkTuple, TransportHeader,
        tcp_flags::{ACK, FIN, PSH, RST, SYN},
    },
};
use etherparse::{IpNumber, Ipv4Header, Ipv6FlowLabel, TcpHeader, TcpOptionElement};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{Error, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

/// The longest pause between two attempts to send the same segment, or to ask for a closed window.
const MAX_RTO: Duration = Duration::from_secs(5);
/// How long a connection waits for the program to close its side once the stream was dropped.
const ORPHAN_TIMEOUT: Duration = Duration::from_secs(30);
/// Packets handled in one go before the lock is released.
const BATCH: usize = 64;

#[non_exhaustive]
#[derive(Debug, Clone)]
/// TCP configuration
pub struct TcpConfig {
    /// A connection without any packet or data for this long is reset. Default is 60 seconds.
    pub timeout: Duration,
    /// Maximum number of bytes that are sent and not yet acknowledged.
    pub max_unacked_bytes: u32,
    /// Bytes that may wait for the reader. It is what the program is offered as window.
    pub read_buffer_size: u16,
    /// Duplicate ACKs that trigger a retransmission before the timer does.
    pub max_count_for_dup_ack: usize,
    /// The first retransmission timeout. It doubles with every attempt.
    pub rto: Duration,
    /// Attempts to send the same segment before the connection is reset.
    pub max_retransmit_count: usize,
    /// TCP options of the SYN/ACK. The maximum segment size is always sent; this replaces its value.
    pub options: Option<Vec<TcpOptions>>,
}

#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum TcpOptions {
    /// Maximum segment size (MSS) for TCP connections.
    MaximumSegmentSize(u16),
}

impl Default for TcpConfig {
    fn default() -> Self {
        TcpConfig {
            timeout: Duration::from_secs(60),
            max_unacked_bytes: 64 * 1024,
            read_buffer_size: u16::MAX,
            max_count_for_dup_ack: 3,
            rto: Duration::from_millis(300),
            max_retransmit_count: 10,
            options: None,
        }
    }
}

/// Our FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fin {
    /// The stream may still be written to.
    Open,
    /// Shut down before the handshake was over: sent as soon as it is.
    Wanted,
    Sent,
    Acked,
}

/// Why a connection is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Both sides closed.
    Closed,
    /// The program reset it.
    Reset,
    /// The program stopped answering, or nothing happened for too long.
    TimedOut,
    /// We reset it, or the stack is gone.
    Aborted,
}

#[derive(Debug)]
struct Segment {
    seq: SeqNum,
    data: Vec<u8>,
}

impl Segment {
    fn end(&self) -> SeqNum {
        self.seq + self.data.len() as u32
    }
}

#[derive(Debug)]
struct Conn {
    tuple: NetworkTuple,
    up: PacketSender,
    config: Arc<TcpConfig>,
    /// The largest payload of a segment.
    mss: usize,

    // ---- what we send ----
    /// The first byte that is not acknowledged. Our SYN and FIN count as one byte each.
    snd_una: SeqNum,
    /// The next byte to send.
    snd_nxt: SeqNum,
    /// What the program's kernel can take, from `snd_una` on.
    snd_wnd: u32,
    /// Sent and not acknowledged, in order.
    unacked: VecDeque<Segment>,
    /// The program acknowledged our SYN.
    established: bool,
    fin: Fin,
    /// When to act if nothing is heard: send again, or ask for the window.
    deadline: Option<Instant>,
    rto: Duration,
    attempts: usize,
    dup_acks: usize,
    /// After a loss: everything before this was in flight then, so each partial ACK shows the next hole.
    recover: Option<SeqNum>,

    // ---- what we receive ----
    /// The next byte we expect.
    rcv_nxt: SeqNum,
    /// In order, waiting for the reader. `ready_pos` bytes of the first one were read.
    ready: VecDeque<Vec<u8>>,
    ready_pos: usize,
    ready_len: usize,
    /// Came before a hole was filled.
    later: BTreeMap<SeqNum, Vec<u8>>,
    /// Where the program's FIN is, once seen.
    peer_fin: Option<SeqNum>,
    /// Everything up to the program's FIN has arrived.
    eof: bool,
    /// The window of the last packet we sent.
    advertised: u16,

    // ---- the whole ----
    end: Option<End>,
    /// The stream was dropped: when to give up on the rest.
    orphan: Option<Instant>,
    last_activity: Instant,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

fn wake(w: &mut Option<Waker>) {
    if let Some(w) = w.take() {
        w.wake();
    }
}

impl Conn {
    fn new(tuple: NetworkTuple, syn: &TcpHeader, up: PacketSender, mtu: u16, config: Arc<TcpConfig>) -> Self {
        let iss = SeqNum(rand::RngExt::random::<u32>(&mut rand::rng()));
        let ip_header = if tuple.src.is_ipv4() { 20 } else { 40 };
        Conn {
            tuple,
            up,
            mss: usize::from(mtu).saturating_sub(ip_header + 20).max(1),
            snd_una: iss,
            snd_nxt: iss + 1,
            snd_wnd: syn.window_size.into(),
            unacked: VecDeque::new(),
            established: false,
            fin: Fin::Open,
            deadline: Some(Instant::now() + config.rto),
            rto: config.rto,
            attempts: 0,
            dup_acks: 0,
            recover: None,
            rcv_nxt: SeqNum(syn.sequence_number) + 1,
            ready: VecDeque::new(),
            ready_pos: 0,
            ready_len: 0,
            later: BTreeMap::new(),
            peer_fin: None,
            eof: false,
            advertised: config.read_buffer_size,
            end: None,
            orphan: None,
            last_activity: Instant::now(),
            reader: None,
            writer: None,
            config,
        }
    }

    // ---- sending ----

    fn window(&self) -> u16 {
        usize::from(self.config.read_buffer_size).saturating_sub(self.ready_len) as u16
    }

    fn send(&mut self, flags: u8, seq: SeqNum, payload: Vec<u8>) {
        self.advertised = self.window();
        let mss = self.mss.min(u16::MAX.into()) as u16;
        let options = if flags & SYN != 0 { Some(self.config.options.clone().unwrap_or(vec![TcpOptions::MaximumSegmentSize(mss)])) } else { None };
        match create_raw_packet(self.tuple, flags, seq.0, self.rcv_nxt.0, self.advertised, payload, options.as_ref()) {
            // Fails when the stack stops, which the task notices by itself.
            Ok(p) => _ = self.up.send(p),
            Err(e) => log::warn!("{}: cannot build a packet: {e}", self.tuple),
        }
    }

    fn send_ack(&mut self) {
        self.send(ACK, self.snd_nxt, Vec::new());
    }

    fn send_syn_ack(&mut self) {
        self.send(SYN | ACK, self.snd_una, Vec::new());
    }

    fn outstanding(&self) -> bool {
        self.snd_una != self.snd_nxt
    }

    fn arm(&mut self) {
        self.deadline = Some(Instant::now() + self.rto);
    }

    /// Sends the first unacknowledged piece again.
    fn retransmit(&mut self) {
        if !self.established {
            self.send_syn_ack();
        } else if let Some(s) = self.unacked.front() {
            let (seq, data) = (s.seq, s.data.clone());
            self.send(ACK | PSH, seq, data);
        } else if self.fin == Fin::Sent {
            self.send(ACK | FIN, self.snd_una, Vec::new());
        }
    }

    fn send_fin(&mut self) {
        self.send(ACK | FIN, self.snd_nxt, Vec::new());
        self.snd_nxt += 1;
        self.fin = Fin::Sent;
        if self.deadline.is_none() {
            self.arm();
        }
    }

    /// Ends the connection for the program as well.
    fn abort(&mut self, end: End) {
        if self.end.is_none() {
            self.send(RST | ACK, self.snd_nxt, Vec::new());
            self.finish(end);
        }
    }

    /// Over. What was received in order stays readable.
    fn finish(&mut self, end: End) {
        log::debug!("{}: {end:?}", self.tuple);
        self.end = Some(end);
        self.unacked = VecDeque::new();
        self.later = BTreeMap::new();
        self.deadline = None;
        wake(&mut self.reader);
        wake(&mut self.writer);
    }

    // ---- receiving ----

    fn on_packet(&mut self, h: &TcpHeader, payload: Vec<u8>) {
        if self.end.is_some() {
            return;
        }
        self.last_activity = Instant::now();
        let (seq, ack) = (SeqNum(h.sequence_number), SeqNum(h.acknowledgment_number));
        if h.rst {
            // Packets before the reset may have been lost, so anything inside the window counts.
            if seq + 1 >= self.rcv_nxt && seq <= self.rcv_nxt + u32::from(u16::MAX) {
                self.finish(End::Reset);
            }
            return;
        }
        if h.syn {
            if !self.established && seq + 1 == self.rcv_nxt {
                self.send_syn_ack();
            } else {
                // A new connection on an old pair of ports. The kernel answers this with a reset, which
                // ends the old connection, and then repeats its SYN.
                self.send_ack();
            }
            return;
        }
        if !h.ack {
            return;
        }
        if ack > self.snd_nxt {
            self.send_ack();
            return;
        }
        self.on_ack(ack, h.window_size.into(), payload.is_empty() && !h.fin);
        if self.established && self.end.is_none() {
            self.on_data(seq, payload, h.fin);
        }
        if self.fin == Fin::Acked && self.eof && self.end.is_none() {
            self.finish(End::Closed);
        }
    }

    fn on_ack(&mut self, ack: SeqNum, window: u32, bare: bool) {
        if ack < self.snd_una {
            return; // old
        }
        let grown = window > self.snd_wnd;
        if ack > self.snd_una {
            self.established = true;
            while self.unacked.front().is_some_and(|s| s.end() <= ack) {
                self.unacked.pop_front();
            }
            if let Some(s) = self.unacked.front_mut()
                && s.seq < ack
            {
                s.data.drain(..ack.distance(s.seq) as usize);
                s.seq = ack;
            }
            self.snd_una = ack;
            if self.fin == Fin::Sent && ack == self.snd_nxt {
                self.fin = Fin::Acked;
            }
            (self.dup_acks, self.attempts, self.rto) = (0, 0, self.config.rto);
            self.deadline = None;
            if self.outstanding() {
                self.arm();
            }
            if self.recover.is_some_and(|r| ack < r) {
                self.retransmit();
            } else {
                self.recover = None;
            }
            if self.fin == Fin::Wanted {
                self.send_fin();
            }
            wake(&mut self.writer);
        } else if bare && window == self.snd_wnd && self.outstanding() {
            self.dup_acks += 1;
            if self.dup_acks == self.config.max_count_for_dup_ack && self.recover.is_none() {
                self.recover = Some(self.snd_nxt);
                self.retransmit();
            }
        } else if !self.outstanding() {
            // An answer to our question for the window: the program is there.
            self.attempts = 0;
        }
        self.snd_wnd = window;
        if grown {
            wake(&mut self.writer);
        }
    }

    fn on_data(&mut self, mut seq: SeqNum, mut payload: Vec<u8>, fin: bool) {
        if payload.is_empty() && !fin {
            if seq < self.rcv_nxt {
                self.send_ack(); // a keep-alive
            }
            return;
        }
        if self.orphan.is_some() && !payload.is_empty() {
            return self.abort(End::Aborted); // nobody reads any more
        }
        let end = seq + payload.len() as u32;
        if self.eof || end < self.rcv_nxt || (end == self.rcv_nxt && !fin) {
            self.send_ack(); // sent again because our ACK was lost
            return;
        }
        if seq < self.rcv_nxt {
            payload.drain(..self.rcv_nxt.distance(seq) as usize);
            seq = self.rcv_nxt;
        }
        // The kernel stays inside the window that we offered. Drop what does not.
        let edge = self.rcv_nxt + u32::from(self.window());
        if end > edge {
            self.send_ack();
            return;
        }
        if fin {
            self.peer_fin = Some(end);
        }
        if seq == self.rcv_nxt {
            self.take(payload);
            while let Some(entry) = self.later.first_entry() {
                if *entry.key() > self.rcv_nxt {
                    break;
                }
                let (seq, mut data) = entry.remove_entry();
                let known = self.rcv_nxt.distance(seq) as usize;
                if known < data.len() {
                    data.drain(..known);
                    self.take(data);
                }
            }
        } else if self.later.get(&seq).is_none_or(|old| old.len() < payload.len()) && !payload.is_empty() {
            self.later.insert(seq, payload);
        }
        if self.peer_fin == Some(self.rcv_nxt) {
            self.rcv_nxt += 1;
            self.eof = true;
            wake(&mut self.reader);
        }
        self.send_ack();
    }

    fn take(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.rcv_nxt += data.len() as u32;
            self.ready_len += data.len();
            self.ready.push_back(data);
            wake(&mut self.reader);
        }
    }

    // ---- timers ----

    fn next_event(&self) -> Instant {
        let idle = self.last_activity + self.config.timeout;
        [self.deadline, self.orphan].into_iter().flatten().fold(idle, Instant::min)
    }

    fn on_timer(&mut self) {
        let now = Instant::now();
        if self.end.is_some() {
            return;
        }
        if self.orphan.is_some_and(|t| now >= t) || now >= self.last_activity + self.config.timeout {
            return self.abort(End::TimedOut);
        }
        if self.deadline.is_none_or(|t| now < t) {
            return;
        }
        self.deadline = None;
        if self.outstanding() {
            if self.attempts >= self.config.max_retransmit_count {
                return self.abort(End::TimedOut);
            }
            self.recover = Some(self.snd_nxt);
            self.dup_acks = 0;
            self.retransmit();
        } else if self.writer.is_some() && self.snd_wnd == 0 {
            // The program's window is closed, and the packet that opens it may have been lost. A byte that
            // was acknowledged long ago makes the kernel answer with its window.
            self.send(ACK, self.snd_una - 1, Vec::new());
        } else {
            return;
        }
        self.attempts += 1;
        self.rto = (self.rto * 2).min(MAX_RTO);
        self.arm();
    }
}

/// The task of one connection: its packets and its timers.
async fn run(conn: Arc<Shared>, up: PacketSender, mut packets: PacketReceiver, _session: Option<SessionGuard>) {
    loop {
        let next = {
            let c = conn.lock();
            if c.end.is_some() {
                break;
            }
            c.next_event()
        };
        tokio::select! {
            packet = packets.recv(), if !packets.is_closed() => {
                let mut c = conn.lock();
                let mut packet = packet;
                for _ in 0..BATCH {
                    let Some(mut p) = packet.take().or_else(|| packets.try_recv().ok()) else { break };
                    let payload = p.payload.take().unwrap_or_default();
                    if let TransportHeader::Tcp(h) = p.transport_header() {
                        c.on_packet(h, payload);
                    }
                }
            }
            _ = tokio::time::sleep_until(next) => conn.lock().on_timer(),
            _ = conn.changed.notified() => {}
            // The stack stopped: whoever relays this connection must not wait for it.
            _ = up.closed() => conn.lock().finish(End::Aborted),
        }
    }
}

#[derive(Debug)]
struct Shared {
    conn: Mutex<Conn>,
    /// The stream changed something that the task must look at (a new deadline, the end).
    changed: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Conn> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A TCP stream in the IP stack.
///
/// This type represents a TCP connection and implements `AsyncRead` and `AsyncWrite`
/// for bidirectional data transfer. It handles TCP state management, flow control,
/// and retransmission automatically.
///
/// Reading returns 0 bytes when the program closed its side; the stream can still be written to. Dropping a
/// stream that was not shut down resets the connection.
///
/// # Examples
///
/// ```no_run
/// use ipstack::{IpStack, IpStackConfig, IpStackStream};
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
///
/// # async fn example(mut ip_stack: IpStack) -> Result<(), Box<dyn std::error::Error>> {
/// if let IpStackStream::Tcp(mut tcp_stream) = ip_stack.accept().await? {
///     println!("New TCP connection from {}", tcp_stream.peer_addr());
///
///     // Read data
///     let mut buffer = [0u8; 1024];
///     let n = tcp_stream.read(&mut buffer).await?;
///
///     // Write data
///     tcp_stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
///
///     // Shutdown the stream
///     tcp_stream.shutdown().await?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct IpStackTcpStream {
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    stream_sender: PacketSender,
    shared: Arc<Shared>,
}

impl IpStackTcpStream {
    pub(crate) fn new(
        tuple: NetworkTuple,
        tcp: TcpHeader,
        payload_len: usize,
        up_packet_sender: PacketSender,
        mtu: u16,
        session: Option<SessionGuard>,
        config: Arc<TcpConfig>,
    ) -> Result<IpStackTcpStream, IpStackError> {
        if !tcp.syn || tcp.ack {
            // A connection from before the TUN, or one that is over. The reset must carry the number the
            // program's kernel expects, or it is ignored and the program hangs.
            if !tcp.rst {
                let ack = tcp.sequence_number.wrapping_add(payload_len as u32 + u32::from(tcp.fin) + u32::from(tcp.syn));
                let reset = create_raw_packet(tuple, RST | ACK, tcp.acknowledgment_number, ack, 0, Vec::new(), None)?;
                _ = up_packet_sender.send(reset);
            }
            let info = format!("Invalid TCP packet: {tuple}");
            return Err(IpStackError::IoError(Error::new(ErrorKind::ConnectionRefused, info)));
        }
        let (stream_sender, packets) = tokio::sync::mpsc::unbounded_channel::<NetworkPacket>();
        let mut conn = Conn::new(tuple, &tcp, up_packet_sender.clone(), mtu, config);
        conn.send_syn_ack();
        let shared = Arc::new(Shared { conn: Mutex::new(conn), changed: Notify::new() });
        tokio::spawn(run(shared.clone(), up_packet_sender, packets, session));
        Ok(IpStackTcpStream { src_addr: tuple.src, dst_addr: tuple.dst, stream_sender, shared })
    }

    /// Returns the local socket address of the TCP connection.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackTcpStream;
    /// # fn example(tcp_stream: &IpStackTcpStream) {
    /// let local_addr = tcp_stream.local_addr();
    /// println!("Local address: {}", local_addr);
    /// # }
    /// ```
    pub fn local_addr(&self) -> SocketAddr {
        self.src_addr
    }

    /// Returns the remote socket address of the TCP connection.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackTcpStream;
    /// # fn example(tcp_stream: &IpStackTcpStream) {
    /// let peer_addr = tcp_stream.peer_addr();
    /// println!("Peer address: {}", peer_addr);
    /// # }
    /// ```
    pub fn peer_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    pub fn stream_sender(&self) -> PacketSender {
        self.stream_sender.clone()
    }
}

fn failure(end: End) -> Error {
    match end {
        End::Closed => ErrorKind::BrokenPipe.into(),
        End::Reset => ErrorKind::ConnectionReset.into(),
        End::TimedOut => ErrorKind::TimedOut.into(),
        End::Aborted => ErrorKind::ConnectionAborted.into(),
    }
}

impl AsyncRead for IpStackTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let mut c = self.shared.lock();
        if c.ready_len > 0 {
            while buf.remaining() > 0
                && let Some(first) = c.ready.front()
            {
                let rest = &first[c.ready_pos..];
                let n = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..n]);
                if n == rest.len() {
                    c.ready.pop_front();
                    c.ready_pos = 0;
                } else {
                    c.ready_pos += n;
                }
                c.ready_len -= n;
            }
            // Tell the program about the room, once it is worth a packet.
            let grown = usize::from(c.window().saturating_sub(c.advertised));
            if grown >= (2 * c.mss).min(usize::from(c.config.read_buffer_size) / 2) && !c.eof && c.end.is_none() {
                c.send_ack();
            }
            return Poll::Ready(Ok(()));
        }
        if c.eof {
            return Poll::Ready(Ok(()));
        }
        match c.end {
            Some(End::Closed) => Poll::Ready(Ok(())),
            Some(end) => Poll::Ready(Err(failure(end))),
            None => {
                c.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for IpStackTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let mut c = self.shared.lock();
        if let Some(end) = c.end {
            return Poll::Ready(Err(failure(end)));
        }
        if c.fin != Fin::Open {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let in_flight = c.snd_nxt.distance(c.snd_una);
        let mut room = c.snd_wnd.min(c.config.max_unacked_bytes).saturating_sub(in_flight) as usize;
        // Wait for a whole segment's worth of room, unless nothing is on its way that would make some.
        if !c.established || room == 0 || (room < c.mss.min(buf.len()) && in_flight > 0) {
            c.writer = Some(cx.waker().clone());
            if c.deadline.is_none() {
                c.arm();
                self.shared.changed.notify_one();
            }
            return Poll::Pending;
        }
        let idle = c.deadline.is_none();
        let mut sent = 0;
        while sent < buf.len() && room > 0 {
            let n = (buf.len() - sent).min(c.mss).min(room);
            let (seq, data) = (c.snd_nxt, buf[sent..sent + n].to_vec());
            c.send(ACK | PSH, seq, data.clone());
            c.unacked.push_back(Segment { seq, data });
            c.snd_nxt += n as u32;
            sent += n;
            room -= n;
        }
        c.last_activity = Instant::now();
        if idle {
            c.arm();
            self.shared.changed.notify_one();
        }
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Closes our side. The task delivers what is still on its way.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut c = self.shared.lock();
        if c.end.is_none() && c.fin == Fin::Open {
            if c.established {
                c.send_fin();
            } else {
                c.fin = Fin::Wanted;
            }
            self.shared.changed.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for IpStackTcpStream {
    fn drop(&mut self) {
        let mut c = self.shared.lock();
        if c.end.is_none() {
            if c.fin == Fin::Open || c.ready_len > 0 {
                c.abort(End::Aborted);
            } else {
                c.orphan = Some(Instant::now() + ORPHAN_TIMEOUT);
            }
        }
        (c.reader, c.writer) = (None, None);
        self.shared.changed.notify_one();
    }
}

/// A packet from the site's side of `tuple` to the program.
pub(crate) fn create_raw_packet(
    tuple: NetworkTuple,
    flags: u8,
    seq: u32,
    ack: u32,
    win: u16,
    payload: Vec<u8>,
    options: Option<&Vec<TcpOptions>>,
) -> std::io::Result<NetworkPacket> {
    fn invalid(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::new(ErrorKind::InvalidInput, e)
    }
    let (src, dst) = (tuple.dst, tuple.src); // Note: The address is reversed here
    let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, win);
    tcp.acknowledgment_number = ack;
    tcp.syn = flags & SYN != 0;
    tcp.ack = flags & ACK != 0;
    tcp.rst = flags & RST != 0;
    tcp.fin = flags & FIN != 0;
    tcp.psh = flags & PSH != 0;
    if let Some(options) = options {
        let list: Vec<TcpOptionElement> =
            options.iter().map(|TcpOptions::MaximumSegmentSize(mss)| TcpOptionElement::MaximumSegmentSize(*mss)).collect();
        tcp.set_options(&list).map_err(invalid)?;
    }
    let len = payload.len() + tcp.header_len();
    let ip = match (src.ip(), dst.ip()) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
            let mut ip = Ipv4Header::new(0, TTL, IpNumber::TCP, src.octets(), dst.octets()).map_err(invalid)?;
            ip.set_payload_len(len).map_err(invalid)?;
            ip.dont_fragment = true;
            tcp.checksum = tcp.calc_checksum_ipv4(&ip, &payload).map_err(invalid)?;
            IpHeader::Ipv4(ip)
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            let mut ip = etherparse::Ipv6Header {
                traffic_class: 0,
                flow_label: Ipv6FlowLabel::ZERO,
                payload_length: 0,
                next_header: IpNumber::TCP,
                hop_limit: TTL,
                source: src.octets(),
                destination: dst.octets(),
            };
            ip.set_payload_length(len).map_err(invalid)?;
            tcp.checksum = tcp.calc_checksum_ipv6(&ip, &payload).map_err(invalid)?;
            IpHeader::Ipv6(ip)
        }
        _ => return Err(invalid("IP version mismatch")),
    };
    Ok(NetworkPacket { ip, transport: TransportHeader::Tcp(tcp), payload: Some(payload) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc::UnboundedReceiver;

    const MSS: usize = 1360;

    /// The program's kernel, played by hand.
    struct Peer {
        out: UnboundedReceiver<NetworkPacket>,
        to: PacketSender,
        seq: u32,
        /// The next byte expected from the stack.
        ack: u32,
        win: u16,
    }

    /// What the stack sent.
    #[derive(Debug)]
    struct Got {
        flags: String,
        seq: u32,
        ack: u32,
        win: u16,
        data: Vec<u8>,
    }

    fn header(flags: &str, seq: u32, ack: u32, win: u16) -> TcpHeader {
        let mut h = TcpHeader::new(40000, 443, seq, win);
        h.acknowledgment_number = ack;
        h.syn = flags.contains('S');
        h.ack = flags.contains('A');
        h.fin = flags.contains('F');
        h.rst = flags.contains('R');
        h
    }

    impl Peer {
        fn send(&self, flags: &str, seq: u32, data: &[u8]) {
            let h = header(flags, seq, self.ack, self.win);
            let ip = Ipv4Header::new(0, 64, IpNumber::TCP, [198, 18, 0, 1], [198, 18, 0, 9]).unwrap();
            let p = NetworkPacket { ip: IpHeader::Ipv4(ip), transport: TransportHeader::Tcp(h), payload: Some(data.to_vec()) };
            _ = self.to.send(p);
        }

        /// Data in order.
        fn data(&mut self, flags: &str, data: &[u8]) {
            self.send(flags, self.seq, data);
            self.seq += data.len() as u32 + u32::from(flags.contains('F'));
        }

        fn ack(&mut self, upto: u32) {
            self.ack = upto;
            self.send("A", self.seq, b"");
        }

        async fn next(&mut self) -> Got {
            let p = tokio::time::timeout(Duration::from_secs(100), self.out.recv()).await.expect("no packet").unwrap();
            Self::read(p)
        }

        fn read(p: NetworkPacket) -> Got {
            let TransportHeader::Tcp(h) = &p.transport else { panic!() };
            let flags = [(h.syn, 'S'), (h.ack, 'A'), (h.fin, 'F'), (h.rst, 'R')].iter().filter(|f| f.0).map(|f| f.1).collect();
            Got { flags, seq: h.sequence_number, ack: h.acknowledgment_number, win: h.window_size, data: p.payload.clone().unwrap_or_default() }
        }

        /// Nothing for a while (and then the timers have not run yet).
        async fn quiet(&mut self) {
            let r = tokio::time::timeout(Duration::from_millis(100), self.out.recv()).await;
            if let Ok(Some(p)) = r {
                panic!("{:?}", Self::read(p));
            }
        }
    }

    fn tuple() -> NetworkTuple {
        NetworkTuple::new("198.18.0.1:40000".parse().unwrap(), "198.18.0.9:443".parse().unwrap(), true)
    }

    /// A stream whose SYN/ACK is on its way.
    async fn half_open(config: TcpConfig) -> (IpStackTcpStream, Peer) {
        let (up, out) = tokio::sync::mpsc::unbounded_channel();
        let s = IpStackTcpStream::new(tuple(), header("S", 999, 0, 60000), 0, up, 1400, None, Arc::new(config)).unwrap();
        let mut p = Peer { out, to: s.stream_sender(), seq: 1000, ack: 0, win: 60000 };
        let syn = p.next().await;
        assert_eq!((syn.flags.as_str(), syn.ack), ("SA", 1000));
        p.ack = syn.seq.wrapping_add(1);
        (s, p)
    }

    async fn open() -> (IpStackTcpStream, Peer) {
        let (s, p) = half_open(TcpConfig::default()).await;
        p.send("A", 1000, b"");
        (s, p)
    }

    #[tokio::test(start_paused = true)]
    async fn data_goes_both_ways_and_both_sides_close() {
        let (mut s, mut p) = open().await;
        p.data("A", b"hello");
        assert_eq!(p.next().await.ack, 1005);
        let mut buf = [0u8; 100];
        assert_eq!(s.read(&mut buf).await.unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        s.write_all(b"world").await.unwrap();
        s.shutdown().await.unwrap();
        let first = p.ack;
        let (data, fin) = (p.next().await, p.next().await);
        assert_eq!((data.data.as_slice(), data.seq), (&b"world"[..], first));
        assert_eq!((fin.flags.as_str(), fin.seq), ("AF", first.wrapping_add(5)));
        p.ack(fin.seq.wrapping_add(1));
        p.data("AF", b"");
        assert_eq!(p.next().await.ack, 1006);
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
        drop(s);
        p.quiet().await;
        assert!(p.to.is_closed(), "the task ended");
    }

    /// The end of a site's answer reaches the program, although the data before it is not acknowledged yet.
    #[tokio::test(start_paused = true)]
    async fn closing_does_not_wait_for_the_last_ack() {
        let (mut s, mut p) = open().await;
        s.write_all(b"answer").await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(p.next().await.data, b"answer");
        assert_eq!(p.next().await.flags, "AF");
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_program_still_gets_its_answer() {
        let (mut s, mut p) = open().await;
        // The request and the FIN in one packet.
        p.data("AF", b"request");
        assert_eq!(p.next().await.ack, 1008);
        let mut text = Vec::new();
        s.read_to_end(&mut text).await.unwrap();
        assert_eq!(text, b"request");
        s.write_all(b"answer").await.unwrap();
        assert_eq!(p.next().await.data, b"answer");
        s.shutdown().await.unwrap();
        assert_eq!(p.next().await.flags, "AF");
    }

    #[tokio::test(start_paused = true)]
    async fn lost_data_is_sent_again_without_any_packet_from_the_program() {
        let (mut s, mut p) = open().await;
        s.write_all(&[7; 3 * MSS]).await.unwrap();
        let first = p.ack;
        for i in 0..3 {
            assert_eq!(p.next().await.seq, first.wrapping_add(i * MSS as u32));
        }
        // All three are lost. Each comes again as soon as the one before it is acknowledged.
        for i in 0..3 {
            let again = p.next().await;
            assert_eq!((again.seq, again.data.len()), (first.wrapping_add(i * MSS as u32), MSS));
            p.ack(again.seq.wrapping_add(MSS as u32));
        }
        p.quiet().await;
        // So does a lost FIN.
        s.shutdown().await.unwrap();
        let (fin, again) = (p.next().await, p.next().await);
        assert_eq!((fin.flags.as_str(), fin.seq), ("AF", again.seq));
        assert_eq!(again.flags, "AF");
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_acks_repeat_the_missing_segment_at_once() {
        let (mut s, mut p) = open().await;
        s.write_all(&[7; 4 * MSS]).await.unwrap();
        for _ in 0..4 {
            p.next().await;
        }
        for _ in 0..3 {
            p.ack(p.ack);
        }
        let begin = Instant::now();
        assert_eq!(p.next().await.seq, p.ack);
        assert!(begin.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_never_answers_is_given_up() {
        let (mut s, mut p) = open().await;
        s.write_all(b"x").await.unwrap();
        while p.next().await.flags != "AR" {}
        let e = s.read(&mut [0; 9]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        // The same for a SYN that leads nowhere.
        let (_s, mut p) = half_open(TcpConfig::default()).await;
        assert_eq!(p.next().await.flags, "SA");
        while p.next().await.flags != "AR" {}
    }

    #[tokio::test(start_paused = true)]
    async fn a_reset_reaches_whoever_reads_or_writes() {
        let (s, p) = open().await;
        let (mut r, mut w) = tokio::io::split(s);
        let reading = tokio::spawn(async move { r.read(&mut [0; 9]).await.unwrap_err().kind() });
        let writing = tokio::spawn(async move { w.write_all(&[0; 1 << 20]).await.unwrap_err().kind() });
        tokio::time::sleep(Duration::from_millis(50)).await;
        p.send("RA", 1000, b"");
        assert_eq!(reading.await.unwrap(), ErrorKind::ConnectionReset);
        assert_eq!(writing.await.unwrap(), ErrorKind::ConnectionReset);
    }

    #[tokio::test(start_paused = true)]
    async fn holes_are_filled_in_any_order() {
        let (mut s, mut p) = open().await;
        p.send("A", 1010, b"KLMNO"); // after a hole
        assert_eq!(p.next().await.ack, 1000);
        p.send("AF", 1015, b"PQ"); // the end, still after the hole
        assert_eq!(p.next().await.ack, 1000);
        p.send("A", 1003, b"defghijkl"); // overlaps what comes later
        assert_eq!(p.next().await.ack, 1000);
        p.send("A", 1000, b"abcd");
        assert_eq!(p.next().await.ack, 1018);
        let mut text = Vec::new();
        s.read_to_end(&mut text).await.unwrap();
        assert_eq!(text, b"abcdefghijKLMNOPQ".map(|b| if b"KL".contains(&b) { b.to_ascii_lowercase() } else { b }));
        // The ACK was lost: the program sends its last packet again and needs another one.
        p.send("AF", 1015, b"PQ");
        assert_eq!(p.next().await.ack, 1018);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_closes_the_window_and_opens_it_again() {
        let (mut s, mut p) = open().await;
        let mut win = u16::MAX;
        while usize::from(win) >= MSS {
            p.data("A", &[1; MSS]);
            win = p.next().await.win;
        }
        // More than was offered is not taken.
        let full = p.seq;
        p.send("A", full, &[1; MSS]);
        assert_eq!(p.next().await.ack, full);
        s.read_exact(&mut [0; 4 * MSS]).await.unwrap();
        assert!(usize::from(p.next().await.win) >= 2 * MSS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_window_is_asked_for_until_it_opens() {
        let (mut s, mut p) = open().await;
        p.win = 0;
        p.ack(p.ack);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let writing = tokio::spawn(async move {
            s.write_all(b"late").await.unwrap();
            s
        });
        for _ in 0..30 {
            // Longer than any segment would be repeated: the program answers, so it is alive.
            let probe = p.next().await;
            assert_eq!((probe.seq, probe.data.len()), (p.ack.wrapping_sub(1), 0));
            p.ack(p.ack);
        }
        p.win = 5000;
        p.ack(p.ack);
        assert_eq!(p.next().await.data, b"late");
        writing.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_resets_the_program() {
        let (s, mut p) = open().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(s);
        assert_eq!(p.next().await.flags, "AR");
        // Closed properly, and the program keeps its side open: a grace period first.
        let (mut s, mut p) = open().await;
        s.shutdown().await.unwrap();
        let fin = p.next().await;
        p.ack(fin.seq.wrapping_add(1));
        drop(s);
        p.quiet().await;
        assert_eq!(p.next().await.flags, "AR");
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_connections_end_after_the_configured_time_only() {
        let config = TcpConfig { timeout: Duration::from_secs(600), ..Default::default() };
        let (_s, mut p) = half_open(config).await;
        p.send("A", 1000, b"");
        let begin = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(1000), p.out.recv()).await.unwrap().unwrap();
        assert_eq!(Peer::read(r).flags, "AR");
        assert_eq!(begin.elapsed().as_secs(), 600);
    }

    #[tokio::test]
    async fn unknown_connections_get_a_reset_the_kernel_accepts() {
        let (up, mut out) = tokio::sync::mpsc::unbounded_channel();
        let new = |h, len| IpStackTcpStream::new(tuple(), h, len, up.clone(), 1400, None, Arc::default());
        assert!(new(header("A", 5000, 777, 100), 20).is_err());
        let r = Peer::read(out.try_recv().unwrap());
        assert_eq!((r.flags.as_str(), r.seq, r.ack), ("AR", 777, 5020));
        assert!(new(header("RA", 5000, 777, 100), 0).is_err());
        assert!(out.try_recv().is_err(), "a reset is never answered");
    }
}
