use super::*;

use crate::socket::tcp::Socket;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        #[cfg(not(any(feature = "iface-tcp-lookup", feature = "iface-egress-due")))]
        for item in sockets.items_mut() {
            let Some(tcp_socket) = Socket::downcast_mut(&mut item.socket) else {
                continue;
            };
            if tcp_socket.accepts(self, &ip_repr, &tcp_repr) {
                #[cfg(feature = "iface-egress-skip")]
                item.meta.mark_dirty();
                return tcp_socket
                    .process(self, &ip_repr, &tcp_repr)
                    .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        // As above, but the set lists the socket as changed, which takes the
        // set and not just the socket.
        #[cfg(all(not(feature = "iface-tcp-lookup"), feature = "iface-egress-due"))]
        {
            let owner = sockets.items_mut().find_map(|item| {
                let tcp_socket = Socket::downcast_mut(&mut item.socket)?;
                tcp_socket
                    .accepts(self, &ip_repr, &tcp_repr)
                    .then_some(item.meta.handle)
            });
            if let Some(item) = owner.and_then(|handle| sockets.changed_item(handle)) {
                let tcp_socket = Socket::downcast_mut(&mut item.socket)?;
                return tcp_socket
                    .process(self, &ip_repr, &tcp_repr)
                    .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        #[cfg(feature = "iface-tcp-lookup")]
        if let Some((handle, record)) = self.tcp_owner(sockets, &ip_repr, &tcp_repr) {
            let key = segment_key(&ip_repr, &tcp_repr);
            #[cfg(feature = "iface-egress-skip")]
            let item = sockets.changed_item(handle)?;
            #[cfg(not(feature = "iface-egress-skip"))]
            let item = sockets.item_mut(handle)?;
            let tcp_socket = Socket::downcast_mut(&mut item.socket)?;
            let reply = tcp_socket.process(self, &ip_repr, &tcp_repr);
            // A listener that took a SYN now holds the tuple.
            if record && crate::iface::socket_set::tcp_key(&item.socket) == Some(key) {
                sockets.tcp_lookup_record(handle, key);
            }
            return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }

    /// The socket a segment goes to, and whether to record it in the lookup.
    ///
    /// A socket holding the segment's four-tuple wins over a listener; among
    /// several of either kind the first in slot order wins. The lookup names
    /// the first holder, so a socket it names that still holds the tuple is
    /// the answer; otherwise one pass over the set finds it.
    #[cfg(feature = "iface-tcp-lookup")]
    fn tcp_owner(
        &mut self,
        sockets: &mut SocketSet,
        ip_repr: &IpRepr,
        tcp_repr: &TcpRepr,
    ) -> Option<(crate::iface::SocketHandle, bool)> {
        if !sockets.tcp_lookup_enabled() {
            return sockets.items_mut().find_map(|item| {
                let tcp_socket = Socket::downcast_mut(&mut item.socket)?;
                tcp_socket
                    .accepts(self, ip_repr, tcp_repr)
                    .then_some((item.meta.handle, false))
            });
        }
        let key = segment_key(ip_repr, tcp_repr);
        sockets.tcp_lookup_sync();
        if let Some(handle) = sockets.tcp_lookup_get(&key) {
            if let Some(item) = sockets.item_mut(handle) {
                if crate::iface::socket_set::tcp_key(&item.socket) == Some(key) {
                    if let Some(tcp_socket) = Socket::downcast_mut(&mut item.socket) {
                        if tcp_socket.accepts(self, ip_repr, tcp_repr) {
                            return Some((handle, false));
                        }
                    }
                }
            }
        }

        let mut listener = None;
        let mut holder = None;
        for item in sockets.items_mut() {
            let Some(tcp_socket) = Socket::downcast_mut(&mut item.socket) else {
                continue;
            };
            if !tcp_socket.accepts(self, ip_repr, tcp_repr) {
                continue;
            }
            if tcp_socket.remote_endpoint().is_some() {
                holder = Some(item.meta.handle);
                break;
            }
            if listener.is_none() {
                listener = Some(item.meta.handle);
            }
        }
        if let Some(handle) = holder {
            sockets.tcp_lookup_record(handle, key);
            return Some((handle, false));
        }
        listener.map(|handle| (handle, true))
    }
}

/// The four-tuple of a segment as its receiver holds it: local, then remote.
#[cfg(feature = "iface-tcp-lookup")]
fn segment_key(ip_repr: &IpRepr, tcp_repr: &TcpRepr) -> crate::iface::socket_set::TcpKey {
    (
        IpEndpoint::new(ip_repr.dst_addr(), tcp_repr.dst_port),
        IpEndpoint::new(ip_repr.src_addr(), tcp_repr.src_port),
    )
}
