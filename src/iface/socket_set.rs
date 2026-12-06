use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    #[cfg(feature = "iface-tcp-lookup")]
    lookup: TcpLookup,
    #[cfg(feature = "iface-egress-due")]
    due: Due,
}

/// Which sockets egress has to visit.
///
/// A socket is on `listed` from the moment it may have changed until egress
/// next visits it, and stays there while its poll time is "now". A socket
/// whose poll time is a moment to come is filed in `timed` under that moment.
/// A socket in neither has nothing to send until something changes it.
///
/// Both hold slot numbers, and either may name a slot whose socket has gone
/// or been replaced: a listed slot is visited once more for nothing, and a
/// timer counts only while the socket in its slot is filed under its time.
#[cfg(feature = "iface-egress-due")]
#[derive(Debug, Default)]
struct Due {
    listed: alloc::vec::Vec<usize>,
    timed: alloc::collections::BTreeSet<(crate::time::Instant, usize)>,
    /// The interface's address epoch when egress last visited every socket,
    /// or `None` when the next pass has to visit them all.
    epoch: Option<u64>,
    /// The last pass's visiting order, kept for its allocation.
    spare: alloc::vec::Vec<usize>,
}

/// A TCP four-tuple: the local endpoint, then the remote one.
#[cfg(feature = "iface-tcp-lookup")]
pub(crate) type TcpKey = (crate::wire::IpEndpoint, crate::wire::IpEndpoint);

/// Where TCP ingress last found the socket holding a four-tuple.
///
/// An entry is a hint, never an answer: ingress delivers through it only to a
/// socket that still holds the tuple, and otherwise scans the set. It holds at
/// most one entry per socket (the one named by the socket's `lookup_key`),
/// and an entry names a socket that no live socket holding the same tuple
/// precedes in slot order.
#[cfg(feature = "iface-tcp-lookup")]
#[derive(Debug, Default)]
struct TcpLookup {
    map: alloc::collections::BTreeMap<TcpKey, SocketHandle>,
    /// Sockets the application reached mutably since ingress last looked.
    touched: alloc::vec::Vec<SocketHandle>,
    /// Ingress scans as upstream does: the first socket that accepts.
    off: bool,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            #[cfg(feature = "iface-tcp-lookup")]
            lookup: TcpLookup::default(),
            #[cfg(feature = "iface-egress-due")]
            due: Due::default(),
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        let socket = socket.upcast();

        let free = self.sockets.iter().position(|slot| slot.inner.is_none());
        let index = match free {
            Some(index) => index,
            None => match &mut self.sockets {
                ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
                #[cfg(feature = "alloc")]
                ManagedSlice::Owned(sockets) => {
                    sockets.push(SocketStorage { inner: None });
                    sockets.len() - 1
                }
            },
        };
        let handle = put(index, &mut self.sockets[index], socket);
        // A new socket has never been dispatched.
        #[cfg(feature = "iface-egress-due")]
        if let Some(item) = self.sockets[index].inner.as_mut() {
            list(&mut self.due.listed, item);
        }
        handle
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => {
                #[cfg(feature = "iface-egress-skip")]
                item.meta.mark_dirty();
                #[cfg(feature = "iface-egress-due")]
                list(&mut self.due.listed, item);
                #[cfg(feature = "iface-tcp-lookup")]
                touch(&mut self.lookup.touched, item);
                T::downcast_mut(&mut item.socket)
                    .expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => {
                #[cfg(feature = "iface-tcp-lookup")]
                if let Some(key) = item.meta.lookup_key {
                    self.lookup.forget(key, handle);
                }
                item.socket
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        #[cfg(feature = "iface-tcp-lookup")]
        let touched = &mut self.lookup.touched;
        #[cfg(feature = "iface-egress-due")]
        let listed = &mut self.due.listed;
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .map(move |i| {
                #[cfg(feature = "iface-egress-skip")]
                i.meta.mark_dirty();
                #[cfg(feature = "iface-egress-due")]
                list(listed, i);
                #[cfg(feature = "iface-tcp-lookup")]
                touch(touched, i);
                (i.meta.handle, &mut i.socket)
            })
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    ///
    /// The interface's own accessor: unlike `iter_mut` it does not mark the
    /// sockets as changed, so whoever changes a socket through it marks it.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }

    /// Turn the TCP ingress lookup on (the default) or off. Off, ingress
    /// gives a segment to the first socket in slot order that accepts it, as
    /// upstream does. Turning it off forgets every entry.
    #[cfg(feature = "iface-tcp-lookup")]
    pub fn set_tcp_lookup(&mut self, enabled: bool) {
        self.lookup.off = !enabled;
        if !enabled {
            self.lookup.map.clear();
        }
    }

    #[cfg(feature = "iface-tcp-lookup")]
    pub(crate) fn tcp_lookup_enabled(&self) -> bool {
        !self.lookup.off
    }

    /// The socket in a slot, if the slot holds one. Like `items_mut`, it
    /// does not mark the socket as changed.
    #[cfg(feature = "iface-tcp-lookup")]
    pub(crate) fn item_mut(&mut self, handle: SocketHandle) -> Option<&mut Item<'a>> {
        self.sockets.get_mut(handle.0)?.inner.as_mut()
    }

    /// The socket in a slot, marked as changed: the interface is about to
    /// hand it a packet.
    #[cfg(feature = "iface-egress-skip")]
    pub(crate) fn changed_item(&mut self, handle: SocketHandle) -> Option<&mut Item<'a>> {
        let item = self.sockets.get_mut(handle.0)?.inner.as_mut()?;
        item.meta.mark_dirty();
        #[cfg(feature = "iface-egress-due")]
        list(&mut self.due.listed, item);
        Some(item)
    }

    /// Drop the lookup entries that a socket the application changed may
    /// have made wrong.
    ///
    /// Only the application can give a socket a tuple that another socket
    /// already holds (by connecting it). Such a socket may precede the one
    /// an entry names, so the entry for its tuple goes, and the next segment
    /// for that tuple scans the set.
    #[cfg(feature = "iface-tcp-lookup")]
    pub(crate) fn tcp_lookup_sync(&mut self) {
        let lookup = &mut self.lookup;
        for handle in lookup.touched.drain(..) {
            let Some(item) = self
                .sockets
                .get_mut(handle.0)
                .and_then(|x| x.inner.as_mut())
            else {
                continue;
            };
            item.meta.touched = false;
            let Some(key) = tcp_key(&item.socket) else {
                continue;
            };
            if lookup.map.get(&key).is_some_and(|named| *named != handle) {
                lookup.map.remove(&key);
            }
        }
    }

    /// The socket the lookup names for a four-tuple.
    #[cfg(feature = "iface-tcp-lookup")]
    pub(crate) fn tcp_lookup_get(&self, key: &TcpKey) -> Option<SocketHandle> {
        self.lookup.map.get(key).copied()
    }

    /// Name a socket as the holder of a four-tuple, dropping the entry it
    /// held before.
    #[cfg(feature = "iface-tcp-lookup")]
    pub(crate) fn tcp_lookup_record(&mut self, handle: SocketHandle, key: TcpKey) {
        let Some(item) = self
            .sockets
            .get_mut(handle.0)
            .and_then(|x| x.inner.as_mut())
        else {
            return;
        };
        if let Some(old) = item.meta.lookup_key.replace(key) {
            if old != key {
                self.lookup.forget(old, handle);
            }
        }
        self.lookup.map.insert(key, handle);
    }
}

#[cfg(feature = "iface-egress-due")]
impl<'a> SocketSet<'a> {
    /// The address epoch of the last pass that visited every socket.
    pub(crate) fn due_epoch(&self) -> Option<u64> {
        self.due.epoch
    }

    /// Record that a pass visits every socket (`Some`), or that the next one
    /// has to (`None`).
    pub(crate) fn set_due_epoch(&mut self, epoch: Option<u64>) {
        self.due.epoch = epoch;
    }

    /// The slots egress visits at `now`, in slot order: every slot when
    /// `all`, otherwise the listed ones and those whose time has come. Give
    /// the order back with [`Self::visited`].
    pub(crate) fn take_due(
        &mut self,
        now: crate::time::Instant,
        all: bool,
    ) -> alloc::vec::Vec<usize> {
        let mut order = core::mem::take(&mut self.due.spare);
        order.clear();
        if all {
            self.due.listed.clear();
            self.due.timed.clear();
            order.extend(0..self.sockets.len());
            return order;
        }
        order.append(&mut self.due.listed);
        while let Some(&(at, index)) = self.due.timed.first() {
            if at > now {
                break;
            }
            self.due.timed.pop_first();
            order.push(index);
        }
        order.sort_unstable();
        order.dedup();
        order
    }

    /// The socket in a slot being visited: off the list, with the time it
    /// was filed under. It does not mark the socket as changed.
    pub(crate) fn visit(
        &mut self,
        index: usize,
    ) -> Option<(&mut Item<'a>, Option<crate::time::Instant>)> {
        let item = self.sockets.get_mut(index)?.inner.as_mut()?;
        item.meta.listed = false;
        let filed = item.meta.timer.take();
        Some((item, filed))
    }

    /// After a visit: list the socket again (`again`), or file it under
    /// `timer`, the time it next has something to send, if any.
    pub(crate) fn leave(
        &mut self,
        index: usize,
        filed: Option<crate::time::Instant>,
        again: bool,
        timer: Option<crate::time::Instant>,
    ) {
        let Some(item) = self.sockets.get_mut(index).and_then(|x| x.inner.as_mut()) else {
            return;
        };
        if filed != timer {
            if let Some(filed) = filed {
                self.due.timed.remove(&(filed, index));
            }
        }
        // The entry under `filed` is gone already when its time had come, so
        // an unchanged time is filed again.
        item.meta.timer = timer;
        if let Some(timer) = timer {
            self.due.timed.insert((timer, index));
        }
        if again {
            list(&mut self.due.listed, item);
        }
    }

    /// End a pass: `rest` are the slots it did not reach, which the next
    /// pass visits, and `order` is the vector [`Self::take_due`] gave.
    pub(crate) fn visited(&mut self, order: alloc::vec::Vec<usize>, rest: core::ops::Range<usize>) {
        for index in &order[rest] {
            if let Some(item) = self.sockets.get_mut(*index).and_then(|x| x.inner.as_mut()) {
                item.meta.listed = false;
                list(&mut self.due.listed, item);
            }
        }
        self.due.spare = order;
    }

    /// The listed sockets.
    pub(crate) fn listed_items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.due
            .listed
            .iter()
            .filter_map(|index| self.sockets.get(*index)?.inner.as_ref())
    }

    /// The earliest time a socket is filed under.
    pub(crate) fn first_timer(&self) -> Option<crate::time::Instant> {
        self.due.timed.iter().find_map(|(at, index)| {
            let item = self.sockets.get(*index)?.inner.as_ref()?;
            (item.meta.timer == Some(*at)).then_some(*at)
        })
    }
}

/// Put a socket on the list of sockets egress visits next.
#[cfg(feature = "iface-egress-due")]
fn list(listed: &mut alloc::vec::Vec<usize>, item: &mut Item) {
    if !item.meta.listed {
        item.meta.listed = true;
        listed.push(item.meta.handle.0);
    }
}

#[cfg(feature = "iface-tcp-lookup")]
impl TcpLookup {
    /// Drop the entry for a tuple if it names this socket.
    fn forget(&mut self, key: TcpKey, handle: SocketHandle) {
        if self.map.get(&key) == Some(&handle) {
            self.map.remove(&key);
        }
    }
}

/// Note that the application reached a socket mutably.
#[cfg(feature = "iface-tcp-lookup")]
fn touch(touched: &mut alloc::vec::Vec<SocketHandle>, item: &mut Item) {
    if !item.meta.touched {
        item.meta.touched = true;
        touched.push(item.meta.handle);
    }
}

/// The four-tuple a TCP socket holds, if it is a TCP socket holding one.
#[cfg(feature = "iface-tcp-lookup")]
pub(crate) fn tcp_key(socket: &Socket) -> Option<TcpKey> {
    let Socket::Tcp(socket) = socket else {
        return None;
    };
    Some((socket.local_endpoint()?, socket.remote_endpoint()?))
}
