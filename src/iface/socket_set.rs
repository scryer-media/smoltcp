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

        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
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
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .map(move |i| {
                #[cfg(feature = "iface-egress-skip")]
                i.meta.mark_dirty();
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
