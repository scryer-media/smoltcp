//! The due list changes which sockets egress looks at, never what it sends:
//! one scripted workload is run with the list on and with it off, and both
//! runs must put the same packets on the wire at the same times and ask to be
//! polled again at the same moments.

use std::collections::VecDeque;
use std::vec::Vec;

use crate::iface::{Config, Interface, SocketHandle, SocketSet};
use crate::phy::{self, Device, DeviceCapabilities, Medium};
use crate::socket::tcp;
use crate::time::{Duration, Instant};
use crate::wire::{HardwareAddress, IpAddress, IpCidr};

/// A link that takes a set number of packets per pass.
struct Link {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    room: usize,
}

struct Rx(Vec<u8>);

struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);
        self.0.push(buffer);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        DeviceCapabilities {
            medium: Medium::Ip,
            max_transmission_unit: 576,
            ..DeviceCapabilities::default()
        }
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        if self.room == 0 {
            return None;
        }
        self.room -= 1;
        Some(Tx(&mut self.tx))
    }
}

const PAIRS: usize = 12;
const STEPS: usize = 4000;
const LOCAL: IpAddress = IpAddress::v4(127, 0, 0, 1);

fn socket() -> tcp::Socket<'static> {
    tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4096]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    )
}

/// How many bytes pair `pair` moves from its client to its server.
fn load(pair: usize) -> usize {
    match pair {
        // One pair stays open and idle.
        0 => 0,
        _ => 3000 + 1700 * pair,
    }
}

fn connect(
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    pair: usize,
    generation: u16,
) -> (SocketHandle, SocketHandle) {
    let port = 1000 + pair as u16 + 100 * generation;
    let mut server = socket();
    server.listen(port).unwrap();
    let server = sockets.add(server);
    let mut client = socket();
    client
        .connect(iface.context(), (LOCAL, port), (LOCAL, port + 10_000))
        .unwrap();
    (sockets.add(client), server)
}

/// What a run looked like from outside: for each step the time, the packets
/// sent and the delay asked for, then the bytes each server took.
#[derive(Debug, PartialEq)]
struct Trace {
    steps: Vec<(Instant, Vec<Vec<u8>>, Option<Duration>)>,
    received: Vec<usize>,
}

fn run(due: bool) -> Trace {
    let mut link = Link {
        rx: VecDeque::new(),
        tx: Vec::new(),
        room: 0,
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(LOCAL, 8)).unwrap());
    iface.set_egress_due(due);
    let mut sockets = SocketSet::new(vec![]);

    let mut pairs: Vec<(SocketHandle, SocketHandle)> = (0..PAIRS)
        .map(|pair| connect(&mut iface, &mut sockets, pair, 0))
        .collect();
    let mut sent = vec![0usize; PAIRS];
    let mut received = vec![0usize; PAIRS];

    let mut now = Instant::ZERO;
    let mut carried = 0usize;
    let mut steps = Vec::new();
    for step in 0..STEPS {
        // The application's turn.
        for (pair, (client, server)) in pairs.iter().enumerate() {
            let socket = sockets.get_mut::<tcp::Socket>(*client);
            if socket.may_send() {
                let left = load(pair) - sent[pair];
                let chunk = left.min(97 + 211 * ((pair + step) % 7));
                if chunk > 0 {
                    sent[pair] += socket.send_slice(&vec![pair as u8; chunk]).unwrap();
                } else if pair != 0 {
                    socket.close();
                }
            }
            // Servers read at different paces, so some windows fill.
            if step % (pair % 3 + 1) == 0 {
                let socket = sockets.get_mut::<tcp::Socket>(*server);
                let mut buffer = [0u8; 700];
                while let Ok(read) = socket.recv_slice(&mut buffer) {
                    if read == 0 {
                        break;
                    }
                    received[pair] += read;
                }
                if !socket.may_recv() && socket.may_send() {
                    socket.close();
                }
            }
        }
        match step {
            // One connection is reset in the middle of its transfer.
            40 => sockets.get_mut::<tcp::Socket>(pairs[1].0).abort(),
            // The addresses change, which puts every cached poll time in
            // doubt.
            60 => iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                    .unwrap()
            }),
            // Its sockets go, and a new connection takes their slots.
            80 => {
                sockets.remove(pairs[1].0);
                sockets.remove(pairs[1].1);
                sent[1] = 0;
                received[1] = 0;
                pairs[1] = connect(&mut iface, &mut sockets, 1, 1);
            }
            _ => {}
        }

        // The stack's turn, on a link with room for a few packets.
        link.room = 5;
        iface.poll(now, &mut link, &mut sockets);
        let delay = iface.poll_delay(now, &sockets);
        let packets = core::mem::take(&mut link.tx);
        // The link loses every eleventh packet and returns the rest.
        for packet in &packets {
            carried += 1;
            if !carried.is_multiple_of(11) {
                link.rx.push_back(packet.clone());
            }
        }
        steps.push((now, packets, delay));
        now += delay
            .unwrap_or(Duration::from_millis(50))
            .clamp(Duration::from_millis(1), Duration::from_millis(50));
    }
    Trace { steps, received }
}

#[test]
fn the_due_list_sends_what_a_full_walk_sends() {
    let listed = run(true);
    let walked = run(false);

    // The workload did what it set out to: every byte arrived, through
    // loss, full windows, a reset and a full link.
    for pair in 0..PAIRS {
        assert_eq!(walked.received[pair], load(pair), "pair {pair}");
    }
    let packets: usize = walked.steps.iter().map(|step| step.1.len()).sum();
    assert!(packets > 500, "only {packets} packets");
    assert!(walked.steps.iter().any(|step| step.1.len() >= 5));

    for (step, (listed, walked)) in listed.steps.iter().zip(&walked.steps).enumerate() {
        assert_eq!(listed, walked, "step {step}");
    }
    assert_eq!(listed.received, walked.received);
}

/// A socket nothing has touched since its last dispatch is still sent for
/// when its timer comes due: the retransmission of a lost segment.
#[test]
fn a_timer_brings_an_untouched_socket_back() {
    let mut link = Link {
        rx: VecDeque::new(),
        tx: Vec::new(),
        room: usize::MAX,
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(LOCAL, 8)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let (_client, _server) = connect(&mut iface, &mut sockets, 0, 0);

    // The SYN goes out and is lost.
    let mut now = Instant::ZERO;
    iface.poll(now, &mut link, &mut sockets);
    assert_eq!(link.tx.len(), 1);
    let syn = link.tx.pop().unwrap();

    // Nothing touches the sockets; the stack says when to poll next, and
    // polling then sends the SYN again.
    let delay = iface.poll_delay(now, &sockets).expect("a retransmit timer");
    assert!(delay > Duration::ZERO);
    now += delay;
    iface.poll(now, &mut link, &mut sockets);
    assert_eq!(link.tx, vec![syn]);
}
