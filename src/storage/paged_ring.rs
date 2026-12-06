//! A byte ring buffer backed by fixed-size pages that are allocated when first
//! written and released once nothing in them is held.
//!
//! [`PagedRing`] answers every length, window and capacity query exactly as a
//! [`RingBuffer`](super::RingBuffer) of the same capacity does, and keeps the
//! same read and write positions, so a TCP socket built on it advertises the
//! same windows and sends the same segments. What differs is the memory
//! behind it: an empty, idle buffer holds no pages, and a buffer holding
//! data holds only the pages that data (and any out-of-order data its owner
//! asks it to keep) lies in.
//!
//! Contiguous slices end at a page boundary as well as at the end of the
//! ring, so the closure-based and slice-returning calls may return less than
//! a ring buffer would. The copying calls (`enqueue_slice`, `dequeue_slice`,
//! `write_unallocated`, `read_allocated`) move everything that fits.
//!
//! Released pages go to a [`PagePool`] shared by the buffers of one owner
//! (typically one interface's sockets), which keeps a bounded number of them
//! for reuse and frees the rest.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp;
use core::fmt;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use managed::ManagedSlice;
use std::sync::Mutex;

/// The page size [`PagedRing::new`] uses.
pub const DEFAULT_PAGE_SIZE: usize = 16 * 1024;

struct FreePage {
    /// The buffer that last held this page. A page handed back to the same
    /// buffer is not zeroed again: it only ever held that buffer's bytes.
    owner: u64,
    page: Box<[u8]>,
}

struct PoolShared {
    page_size: usize,
    limit: usize,
    /// The most shared pages the buffers may hold at once.
    cap: usize,
    /// Shared pages held now: those a buffer holds past its reserve.
    shared_out: AtomicUsize,
    /// Every page held now, reserved or shared.
    out: AtomicUsize,
    free: Mutex<Vec<FreePage>>,
    next_owner: AtomicU64,
}

/// Free pages shared by a group of [`PagedRing`]s.
///
/// Holds at most `limit` pages; a page released past that is freed. A page
/// that goes to a different buffer than the one that last held it is zeroed
/// first, so no buffer ever exposes another buffer's bytes.
///
/// A pool built by [`PagePool::with_cap`] also bounds the memory its buffers
/// hold. Each buffer may always hold the pages it reserved
/// ([`PagedRing::with_reserve`]); every page past that is a shared page, and
/// the buffers together hold at most `cap` of those. A buffer that cannot have
/// a page takes in no more octets until one is free: a TCP socket then
/// advertises a smaller window, or accepts less from `send`.
#[derive(Clone)]
pub struct PagePool {
    shared: Arc<PoolShared>,
}

impl fmt::Debug for PagePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PagePool")
            .field("page_size", &self.shared.page_size)
            .field("limit", &self.shared.limit)
            .field("cap", &self.shared.cap)
            .field("held", &self.pages_held())
            .field("free", &self.free_pages())
            .finish()
    }
}

impl PagePool {
    /// A pool of `page_size`-byte pages that keeps at most `limit` free ones.
    ///
    /// # Panics
    /// Panics if `page_size` is zero.
    pub fn new(page_size: usize, limit: usize) -> PagePool {
        PagePool::with_cap(page_size, limit, usize::MAX)
    }

    /// A pool as [`PagePool::new`] builds, whose buffers together hold at most
    /// `cap` pages past the ones each reserved.
    ///
    /// # Panics
    /// Panics if `page_size` is zero.
    pub fn with_cap(page_size: usize, limit: usize, cap: usize) -> PagePool {
        assert!(page_size > 0, "a page holds at least one byte");
        PagePool {
            shared: Arc::new(PoolShared {
                page_size,
                limit,
                cap,
                shared_out: AtomicUsize::new(0),
                out: AtomicUsize::new(0),
                free: Mutex::new(Vec::with_capacity(limit)),
                next_owner: AtomicU64::new(1),
            }),
        }
    }

    /// The size of every page, in bytes.
    pub fn page_size(&self) -> usize {
        self.shared.page_size
    }

    /// How many free pages the pool holds now.
    pub fn free_pages(&self) -> usize {
        self.lock().len()
    }

    /// How many pages the pool's buffers hold now, reserved and shared.
    pub fn pages_held(&self) -> usize {
        self.shared.out.load(Ordering::Relaxed)
    }

    /// How many shared pages the pool's buffers hold now.
    pub fn shared_pages_held(&self) -> usize {
        self.shared.shared_out.load(Ordering::Relaxed)
    }

    /// The most shared pages the pool's buffers may hold, or `usize::MAX`
    /// for a pool with no cap.
    pub fn cap(&self) -> usize {
        self.shared.cap
    }

    /// Shared pages still to be had.
    fn shared_free(&self) -> usize {
        self.shared.cap.saturating_sub(self.shared_pages_held())
    }

    /// Count one more shared page, unless the cap is reached.
    fn claim_shared(&self) -> bool {
        self.shared
            .shared_out
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < self.shared.cap).then_some(held + 1)
            })
            .is_ok()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<FreePage>> {
        self.shared
            .free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn owner_id(&self) -> u64 {
        self.shared.next_owner.fetch_add(1, Ordering::Relaxed)
    }

    /// A page for `owner`. One past the owner's reserve (`shared`) is had
    /// only under the cap, unless `forced`.
    fn take(&self, owner: u64, shared: bool, forced: bool) -> Option<Box<[u8]>> {
        if shared && !self.claim_shared() {
            if !forced {
                return None;
            }
            self.shared.shared_out.fetch_add(1, Ordering::Relaxed);
        }
        self.shared.out.fetch_add(1, Ordering::Relaxed);
        Some(self.take_page(owner))
    }

    fn take_page(&self, owner: u64) -> Box<[u8]> {
        let reused = self.lock().pop();
        match reused {
            Some(FreePage { owner: last, page }) if last == owner => page,
            Some(FreePage { mut page, .. }) => {
                page.fill(0);
                page
            }
            None => vec![0u8; self.shared.page_size].into_boxed_slice(),
        }
    }

    fn give(&self, owner: u64, shared: bool, page: Box<[u8]>) {
        if shared {
            self.shared.shared_out.fetch_sub(1, Ordering::Relaxed);
        }
        self.shared.out.fetch_sub(1, Ordering::Relaxed);
        let mut free = self.lock();
        if free.len() < self.shared.limit {
            free.push(FreePage { owner, page });
        }
    }
}

/// A byte ring buffer of fixed logical capacity, backed by pages allocated on
/// first write. See the [module documentation](self).
pub struct PagedRing<'a> {
    pages: Vec<Option<Box<[u8]>>>,
    capacity: usize,
    read_at: usize,
    length: usize,
    /// Pages allocated now.
    held: usize,
    /// Pages this buffer may always hold, whatever the pool's cap.
    reserved: usize,
    owner: u64,
    pool: PagePool,
    _storage: PhantomData<&'a mut [u8]>,
}

impl fmt::Debug for PagedRing<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PagedRing")
            .field("capacity", &self.capacity)
            .field("read_at", &self.read_at)
            .field("length", &self.length)
            .field("pages_held", &self.held)
            .finish()
    }
}

impl<'a> PagedRing<'a> {
    /// A buffer of `capacity` bytes taking its pages from `pool`. Holds no
    /// pages until it is written.
    pub fn with_pool(capacity: usize, pool: &PagePool) -> PagedRing<'a> {
        PagedRing::with_reserve(capacity, pool, 0)
    }

    /// A buffer as [`Self::with_pool`] builds, which may always hold
    /// `reserved` pages. Pages past those count against the pool's cap.
    pub fn with_reserve(capacity: usize, pool: &PagePool, reserved: usize) -> PagedRing<'a> {
        let page_size = pool.page_size();
        let mut pages = Vec::new();
        pages.resize_with(capacity.div_ceil(page_size), || None);
        PagedRing {
            pages,
            capacity,
            read_at: 0,
            length: 0,
            held: 0,
            reserved,
            owner: pool.owner_id(),
            pool: pool.clone(),
            _storage: PhantomData,
        }
    }

    /// A buffer as large as `storage`, with a pool of its own that keeps no
    /// free pages. `storage` itself is only measured, never used: this exists
    /// so code written for [`RingBuffer::new`](super::RingBuffer::new) still
    /// builds. Sharing a pool through [`Self::with_pool`] is the intended use.
    pub fn new<S>(storage: S) -> PagedRing<'a>
    where
        S: Into<ManagedSlice<'a, u8>>,
    {
        let capacity = storage.into().len();
        PagedRing::with_pool(capacity, &PagePool::new(DEFAULT_PAGE_SIZE, 0))
    }

    /// Clear the buffer and give back every page.
    pub fn clear(&mut self) {
        self.read_at = 0;
        self.length = 0;
        self.release(0);
    }

    /// Return the maximum number of bytes in the buffer.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Return the current number of bytes in the buffer.
    pub fn len(&self) -> usize {
        self.length
    }

    /// Return the number of bytes that can be added to the buffer.
    pub fn window(&self) -> usize {
        self.capacity - self.length
    }

    /// Return the largest number of bytes that can be added in one
    /// `enqueue_many` call: up to the end of the ring or of a page.
    pub fn contiguous_window(&self) -> usize {
        let at = self.get_idx(self.length);
        cmp::min(self.window(), self.run_from(at))
    }

    /// Query whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Query whether the buffer is full.
    pub fn is_full(&self) -> bool {
        self.window() == 0
    }

    /// Return the number of bytes that can be added to the buffer with the
    /// pages it holds and the pages it can still have. Equal to
    /// [`Self::window`] on a pool with no cap.
    pub fn storable_window(&self) -> usize {
        let window = self.window();
        if self.pool.cap() == usize::MAX || window == 0 {
            return window;
        }
        let page_size = self.pool.page_size();
        let at = self.get_idx(self.length);
        let mut pages = self.reserved.saturating_sub(self.held) + self.pool.shared_free();
        // The octets next in line fill what is left of their page first. If
        // that page is not held, it is the first of the pages still to be had.
        let in_page = if self.pages[at / page_size].is_some() {
            self.run_from(at)
        } else if pages > 0 {
            pages -= 1;
            self.run_from(at)
        } else {
            0
        };
        // A last page shorter than the rest holds less than a whole page.
        if self.capacity % page_size != 0 {
            pages = pages.saturating_sub(1);
        }
        cmp::min(
            window,
            in_page.saturating_add(pages.saturating_mul(page_size)),
        )
    }

    /// Pages allocated now.
    pub fn pages_held(&self) -> usize {
        self.held
    }

    /// Pages this buffer may always hold.
    pub fn pages_reserved(&self) -> usize {
        self.reserved
    }

    /// Make sure every page under `size` unallocated bytes starting `offset`
    /// past the allocated span exists, and say whether they all do. On a
    /// pool with no cap this always succeeds.
    #[must_use]
    pub fn reserve_unallocated(&mut self, offset: usize, size: usize) -> bool {
        if offset.saturating_add(size) > self.window() {
            return false;
        }
        let mut at = self.get_idx(self.length + offset);
        let mut size = size;
        while size > 0 {
            if !self.ensure_page(at, false) {
                return false;
            }
            let run = cmp::min(size, self.run_from(at));
            size -= run;
            at = (at + run) % self.capacity;
        }
        true
    }

    /// The size of one page, in bytes.
    pub fn page_size(&self) -> usize {
        self.pool.page_size()
    }

    fn get_idx(&self, idx: usize) -> usize {
        if self.capacity > 0 {
            (self.read_at + idx) % self.capacity
        } else {
            0
        }
    }

    /// Bytes from logical index `at` to the end of its page or of the ring.
    fn run_from(&self, at: usize) -> usize {
        let page_size = self.pool.page_size();
        let page_end = (at / page_size + 1) * page_size;
        cmp::min(page_end, self.capacity) - at
    }

    /// Make sure the page holding logical index `at` exists, and say whether
    /// it does. A page past the reserve is had only under the pool's cap,
    /// unless `forced`.
    fn ensure_page(&mut self, at: usize, forced: bool) -> bool {
        let page = at / self.pool.page_size();
        if self.pages[page].is_none() {
            let shared = self.held >= self.reserved;
            let Some(taken) = self.pool.take(self.owner, shared, forced) else {
                return false;
            };
            self.pages[page] = Some(taken);
            self.held += 1;
        }
        true
    }

    /// Make sure every page covering `size` bytes from logical index `at`
    /// (wrapping) exists.
    fn ensure_span(&mut self, mut at: usize, mut size: usize) {
        while size > 0 {
            self.ensure_page(at, true);
            let run = cmp::min(size, self.run_from(at));
            size -= run;
            at = (at + run) % self.capacity;
        }
    }

    /// The mutable bytes `[at, at + size)`, which lie in one page that exists.
    fn slice_mut(&mut self, at: usize, size: usize) -> &mut [u8] {
        if size == 0 {
            return &mut [];
        }
        let page_size = self.pool.page_size();
        let offset = at % page_size;
        let page = self.pages[at / page_size]
            .as_deref_mut()
            .expect("an allocated page");
        &mut page[offset..offset + size]
    }

    /// The bytes `[at, at + size)`, which lie in one page that exists.
    fn slice(&self, at: usize, size: usize) -> &[u8] {
        if size == 0 {
            return &[];
        }
        let page_size = self.pool.page_size();
        let offset = at % page_size;
        let page = self.pages[at / page_size]
            .as_deref()
            .expect("an allocated page");
        &page[offset..offset + size]
    }

    /// Give back every page that holds no byte of the allocated span and none
    /// of the `keep_unallocated` bytes that follow it (out-of-order data its
    /// owner still holds there).
    pub fn release(&mut self, keep_unallocated: usize) {
        if self.held == 0 {
            return;
        }
        let covered = cmp::min(self.length + keep_unallocated, self.capacity);
        if covered == self.capacity {
            return;
        }
        let page_size = self.pool.page_size();
        let start = self.read_at;
        let end = start + covered;
        let capacity = self.capacity;
        // A page `[lo, hi)` is needed if it meets `[start, end)` or, when that
        // wraps, `[0, end - capacity)`.
        let needed = |lo: usize, hi: usize| {
            covered > 0 && ((lo < end && hi > start) || (end > capacity && lo < end - capacity))
        };
        for (index, slot) in self.pages.iter_mut().enumerate() {
            if slot.is_none() {
                continue;
            }
            let lo = index * page_size;
            let hi = cmp::min(lo + page_size, capacity);
            if !needed(lo, hi) {
                let page = slot.take().expect("checked above");
                let shared = self.held > self.reserved;
                self.held -= 1;
                self.pool.give(self.owner, shared, page);
            }
        }
    }
}

/// The "continuous" interface, as [`RingBuffer`](super::RingBuffer)'s.
impl<'a> PagedRing<'a> {
    /// Call `f` with the largest contiguous slice of unallocated bytes, up to
    /// the end of a page, and enqueue the amount `f` returns.
    ///
    /// # Panics
    /// Panics if `f` returns more than the size of the slice passed to it.
    pub fn enqueue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        if self.length == 0 {
            // As the ring buffer does: an empty buffer starts at the front.
            self.read_at = 0;
        }
        let write_at = self.get_idx(self.length);
        let mut max_size = self.contiguous_window();
        if max_size > 0 && !self.ensure_page(write_at, false) {
            max_size = 0;
        }
        let length = &mut self.length;
        let slice: &'b mut [u8] = if max_size == 0 {
            &mut []
        } else {
            let page_size = self.pool.page_size();
            let offset = write_at % page_size;
            let page = self.pages[write_at / page_size]
                .as_deref_mut()
                .expect("an allocated page");
            &mut page[offset..offset + max_size]
        };
        let (size, result) = f(slice);
        assert!(size <= max_size);
        *length += size;
        (size, result)
    }

    /// Enqueue up to `size` bytes and return them; may return fewer at the
    /// end of a page or of the ring.
    #[must_use]
    pub fn enqueue_many(&mut self, size: usize) -> &mut [u8] {
        self.enqueue_many_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Enqueue as many bytes from `data` as fit, and return how many.
    #[must_use]
    pub fn enqueue_slice(&mut self, data: &[u8]) -> usize {
        let mut written = 0;
        while written < data.len() {
            let rest = &data[written..];
            let (size, ()) = self.enqueue_many_with(|buf| {
                let size = cmp::min(buf.len(), rest.len());
                buf[..size].copy_from_slice(&rest[..size]);
                (size, ())
            });
            if size == 0 {
                break;
            }
            written += size;
        }
        written
    }

    /// Call `f` with the largest contiguous slice of allocated bytes, up to
    /// the end of a page, and dequeue the amount `f` returns.
    ///
    /// # Panics
    /// Panics if `f` returns more than the size of the slice passed to it.
    pub fn dequeue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        let capacity = self.capacity;
        let read_at = self.read_at;
        let max_size = if self.length == 0 {
            0
        } else {
            cmp::min(self.length, self.run_from(read_at))
        };
        let (length, read_at_slot) = (&mut self.length, &mut self.read_at);
        let slice: &'b mut [u8] = if max_size == 0 {
            &mut []
        } else {
            let page_size = self.pool.page_size();
            let offset = read_at % page_size;
            let page = self.pages[read_at / page_size]
                .as_deref_mut()
                .expect("an allocated page");
            &mut page[offset..offset + max_size]
        };
        let (size, result) = f(slice);
        assert!(size <= max_size);
        *read_at_slot = if capacity > 0 {
            (read_at + size) % capacity
        } else {
            0
        };
        *length -= size;
        (size, result)
    }

    /// Dequeue up to `size` bytes and return them; may return fewer at the
    /// end of a page or of the ring.
    #[must_use]
    pub fn dequeue_many(&mut self, size: usize) -> &mut [u8] {
        self.dequeue_many_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Dequeue as many bytes as fit into `data`, and return how many.
    #[must_use]
    pub fn dequeue_slice(&mut self, data: &mut [u8]) -> usize {
        let mut read = 0;
        while read < data.len() {
            let rest = &mut data[read..];
            let (size, ()) = self.dequeue_many_with(|buf| {
                let size = cmp::min(buf.len(), rest.len());
                rest[..size].copy_from_slice(&buf[..size]);
                (size, ())
            });
            if size == 0 {
                break;
            }
            read += size;
        }
        read
    }
}

/// The "random access" interface, as [`RingBuffer`](super::RingBuffer)'s.
impl<'a> PagedRing<'a> {
    /// Return the largest contiguous slice of unallocated bytes starting
    /// `offset` past the allocated span, up to `size` and the end of a page.
    /// Allocates that page if it does not exist.
    #[must_use]
    pub fn get_unallocated(&mut self, offset: usize, mut size: usize) -> &mut [u8] {
        if offset > self.window() {
            return &mut [];
        }
        let start_at = self.get_idx(self.length + offset);
        size = cmp::min(size, self.window() - offset);
        size = cmp::min(size, self.run_from_checked(start_at));
        if size == 0 || !self.ensure_page(start_at, false) {
            return &mut [];
        }
        self.slice_mut(start_at, size)
    }

    fn run_from_checked(&self, at: usize) -> usize {
        if self.capacity == 0 {
            0
        } else {
            self.run_from(at)
        }
    }

    /// Write as much of `data` as fits into the unallocated bytes starting
    /// `offset` past the allocated span, and return how much.
    #[must_use]
    pub fn write_unallocated(&mut self, offset: usize, data: &[u8]) -> usize {
        let mut written = 0;
        while written < data.len() {
            let slice = self.get_unallocated(offset + written, data.len() - written);
            let size = slice.len();
            if size == 0 {
                break;
            }
            slice.copy_from_slice(&data[written..written + size]);
            written += size;
        }
        written
    }

    /// Enqueue `count` unallocated bytes. Pages under them that were never
    /// written are allocated (zeroed).
    ///
    /// # Panics
    /// Panics if `count` exceeds the number of unallocated bytes.
    pub fn enqueue_unallocated(&mut self, count: usize) {
        assert!(count <= self.window());
        if count > 0 {
            let at = self.get_idx(self.length);
            self.ensure_span(at, count);
        }
        self.length += count;
    }

    /// Return the largest contiguous slice of allocated bytes starting
    /// `offset` past the first one, up to `size` and the end of a page.
    #[must_use]
    pub fn get_allocated(&self, offset: usize, size: usize) -> &[u8] {
        let size = self.allocated_run(offset, size);
        if size == 0 {
            return &[];
        }
        let start_at = self.get_idx(offset);
        let size = cmp::min(size, self.run_from(start_at));
        self.slice(start_at, size)
    }

    /// How many allocated bytes, starting `offset` past the first one and up
    /// to `size`, lie before the end of the ring: what a
    /// [`RingBuffer`](super::RingBuffer)'s `get_allocated` would return,
    /// before page boundaries are counted.
    pub fn allocated_run(&self, offset: usize, size: usize) -> usize {
        if offset > self.length || self.capacity == 0 {
            return 0;
        }
        let start_at = self.get_idx(offset);
        cmp::min(
            cmp::min(size, self.length - offset),
            self.capacity - start_at,
        )
    }

    /// Read as many allocated bytes as fit into `data`, starting `offset`
    /// past the first one, and return how many.
    #[must_use]
    pub fn read_allocated(&mut self, offset: usize, data: &mut [u8]) -> usize {
        self.copy_allocated(offset, data)
    }

    /// [`Self::read_allocated`] through a shared reference.
    pub fn copy_allocated(&self, offset: usize, data: &mut [u8]) -> usize {
        let mut read = 0;
        while read < data.len() {
            let slice = self.get_allocated(offset + read, data.len() - read);
            if slice.is_empty() {
                break;
            }
            data[read..read + slice.len()].copy_from_slice(slice);
            read += slice.len();
        }
        read
    }

    /// Dequeue `count` allocated bytes.
    ///
    /// # Panics
    /// Panics if `count` exceeds the number of allocated bytes.
    pub fn dequeue_allocated(&mut self, count: usize) {
        assert!(count <= self.len());
        self.length -= count;
        self.read_at = self.get_idx(count);
    }
}

impl<'a, T: Into<ManagedSlice<'a, u8>>> From<T> for PagedRing<'a> {
    fn from(storage: T) -> PagedRing<'a> {
        PagedRing::new(storage)
    }
}

impl Drop for PagedRing<'_> {
    fn drop(&mut self) {
        for page in self.pages.iter_mut().filter_map(Option::take) {
            let shared = self.held > self.reserved;
            self.held -= 1;
            self.pool.give(self.owner, shared, page);
        }
    }
}

#[cfg(test)]
mod test {
    use super::super::RingBuffer;
    use super::*;

    /// A tiny deterministic generator, so a failing sequence replays.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }

        fn below(&mut self, bound: usize) -> usize {
            if bound == 0 {
                0
            } else {
                (self.next() % bound as u64) as usize
            }
        }
    }

    /// Bytes `[start, start + size)` of the logical ring that `paged` and
    /// `ring` both hold, compared byte for byte.
    fn assert_same_allocated(paged: &PagedRing, ring: &RingBuffer<u8>) {
        assert_eq!(paged.len(), ring.len());
        assert_eq!(paged.window(), ring.window());
        assert_eq!(paged.capacity(), ring.capacity());
        let mut a = vec![0u8; paged.len()];
        let mut b = vec![0u8; ring.len()];
        assert_eq!(paged.copy_allocated(0, &mut a), a.len());
        let mut copied = 0;
        while copied < b.len() {
            let slice = ring.get_allocated(copied, b.len() - copied);
            b[copied..copied + slice.len()].copy_from_slice(slice);
            copied += slice.len();
        }
        assert_eq!(a, b);
    }

    /// The bound on pages a buffer may hold for `bytes` held bytes: each
    /// stretch of held bytes touches at most one partial page at each end,
    /// and a wrap splits the span in two.
    fn page_bound(bytes: usize, page_size: usize) -> usize {
        if bytes == 0 {
            0
        } else {
            bytes.div_ceil(page_size) + 2
        }
    }

    /// Runs a seeded mix of every operation against a [`PagedRing`] and a
    /// [`RingBuffer`] of the same capacity, as a TCP socket uses them: the
    /// receive side writes ahead of the span (out of order) and then
    /// enqueues, the send side enqueues and dequeues. Only bytes that were
    /// written are ever read, as TCP reads only what it wrote.
    fn differential(seed: u64, capacity: usize, page_size: usize, steps: usize) {
        let pool = PagePool::new(page_size, 4);
        let mut paged = PagedRing::with_pool(capacity, &pool);
        let mut ring = RingBuffer::new(vec![0u8; capacity]);
        let mut rng = Lcg(seed);
        let mut counter = 0u8;
        // Out-of-order octets written past the span and not yet enqueued, as
        // `(gap, len)`: they lie at `[gap, gap + len)` past the span's end. A
        // socket keeps them across reads of the span, and enqueues nothing
        // else until the gap in front of them is filled.
        let mut ahead: Option<(usize, usize)> = None;
        let mut fill = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    counter = counter.wrapping_add(1);
                    counter
                })
                .collect()
        };
        for _ in 0..steps {
            match rng.below(9) {
                0 if ahead.is_none() => {
                    let data = fill(rng.below(capacity + 3));
                    assert_eq!(paged.enqueue_slice(&data), ring.enqueue_slice(&data));
                }
                1 => {
                    let mut a = vec![0u8; rng.below(capacity + 3)];
                    let mut b = a.clone();
                    assert_eq!(paged.dequeue_slice(&mut a), ring.dequeue_slice(&mut b));
                    assert_eq!(a, b);
                }
                2 => match ahead {
                    None => {
                        // Octets arrive ahead of a gap: write them past the
                        // span, as TCP's reassembly does, and keep them.
                        let window = ring.window();
                        if window == 0 {
                            continue;
                        }
                        let gap = rng.below(window);
                        let len = rng.below(window - gap) + 1;
                        let late = fill(len);
                        assert_eq!(
                            paged.write_unallocated(gap, &late),
                            ring.write_unallocated(gap, &late)
                        );
                        ahead = Some((gap, len));
                    }
                    Some((gap, len)) => {
                        // The gap fills: write it and enqueue the whole run.
                        let front = fill(gap);
                        assert_eq!(
                            paged.write_unallocated(0, &front),
                            ring.write_unallocated(0, &front)
                        );
                        paged.enqueue_unallocated(gap + len);
                        ring.enqueue_unallocated(gap + len);
                        ahead = None;
                    }
                },
                3 => {
                    let count = rng.below(ring.len() + 1);
                    paged.dequeue_allocated(count);
                    ring.dequeue_allocated(count);
                }
                4 if ahead.is_none() => {
                    let data = fill(rng.below(capacity + 1));
                    let (a, ()) = paged.enqueue_many_with(|buf| {
                        let n = cmp::min(buf.len(), data.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        (n, ())
                    });
                    // The ring may take more in one call; feed it the same.
                    assert_eq!(ring.enqueue_slice(&data[..a]), a);
                }
                5 => {
                    let want = rng.below(capacity + 1);
                    let got = paged.dequeue_many(want).to_vec();
                    let mut expect = vec![0u8; got.len()];
                    assert_eq!(ring.dequeue_slice(&mut expect), got.len());
                    assert_eq!(got, expect);
                }
                6 => {
                    let offset = rng.below(ring.len() + 2);
                    let mut a = vec![0u8; rng.below(capacity + 1)];
                    let mut b = a.clone();
                    assert_eq!(
                        paged.read_allocated(offset, &mut a),
                        ring.read_allocated(offset, &mut b)
                    );
                    assert_eq!(a, b);
                    assert_eq!(
                        paged.allocated_run(offset, a.len()),
                        ring.get_allocated(offset, a.len()).len()
                    );
                }
                8 if rng.below(8) == 0 => {
                    paged.clear();
                    ring.clear();
                    ahead = None;
                }
                _ => {}
            }
            assert_same_allocated(&paged, &ring);
            // What a socket keeps past the span: the out-of-order octets.
            let keep = ahead.map_or(0, |(gap, len)| gap + len);
            paged.release(keep);
            if let Some((gap, len)) = ahead {
                let held = paged.pages_held();
                assert_eq!(
                    unallocated(|o, n| paged.get_unallocated(o, n).to_vec(), gap, len),
                    unallocated(|o, n| ring.get_unallocated(o, n).to_vec(), gap, len),
                    "out-of-order octets survive a release"
                );
                // They lie in pages that exist: reading them took none.
                assert_eq!(paged.pages_held(), held);
            }
            assert!(
                paged.pages_held() <= page_bound(paged.len() + keep, page_size),
                "{} pages for {} bytes",
                paged.pages_held(),
                paged.len() + keep
            );
            if paged.is_empty() && keep == 0 {
                assert_eq!(paged.pages_held(), 0);
            }
        }
    }

    /// The `len` unallocated octets from `offset` past the span's end, read
    /// through `get` (a buffer's `get_unallocated`) slice by slice.
    fn unallocated(
        mut get: impl FnMut(usize, usize) -> Vec<u8>,
        offset: usize,
        len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let slice = get(offset + out.len(), len - out.len());
            assert!(!slice.is_empty());
            out.extend_from_slice(&slice);
        }
        out
    }

    #[test]
    fn matches_a_ring_buffer_over_seeded_operations() {
        for seed in 0..64 {
            differential(seed, 1000, 64, 2000);
            differential(seed, 1024, 128, 2000);
            differential(seed, 100, 7, 2000);
        }
    }

    #[test]
    fn an_empty_buffer_holds_no_pages() {
        let pool = PagePool::new(16, 8);
        let mut ring = PagedRing::with_pool(100, &pool);
        assert_eq!(ring.pages_held(), 0);
        assert_eq!(ring.enqueue_slice(&[1; 40]), 40);
        assert_eq!(ring.pages_held(), 3);
        let mut out = [0u8; 40];
        assert_eq!(ring.dequeue_slice(&mut out), 40);
        ring.release(0);
        assert_eq!(ring.pages_held(), 0);
        assert_eq!(pool.free_pages(), 3);
    }

    #[test]
    fn out_of_order_data_is_kept_until_its_owner_lets_it_go() {
        let pool = PagePool::new(16, 8);
        let mut ring = PagedRing::with_pool(100, &pool);
        // Octets 50..70 lie in the pages at 48 and 64.
        assert_eq!(ring.write_unallocated(50, &[7; 20]), 20);
        assert_eq!(ring.pages_held(), 2);
        ring.release(70);
        assert_eq!(ring.pages_held(), 2);
        ring.release(60);
        assert_eq!(ring.pages_held(), 1);
        ring.release(0);
        assert_eq!(ring.pages_held(), 0);
    }

    #[test]
    fn the_pool_keeps_at_most_its_limit_and_zeroes_pages_it_moves() {
        let pool = PagePool::new(16, 2);
        let mut first = PagedRing::with_pool(64, &pool);
        assert_eq!(first.enqueue_slice(&[9; 64]), 64);
        drop(first);
        assert_eq!(pool.free_pages(), 2);
        let mut second = PagedRing::with_pool(64, &pool);
        // Enqueue without writing: a page another buffer held reads as zero.
        second.enqueue_unallocated(16);
        assert_eq!(second.get_allocated(0, 16), &[0u8; 16][..]);
    }

    #[test]
    fn slices_stop_at_page_boundaries_but_copies_do_not() {
        let pool = PagePool::new(16, 8);
        let mut ring = PagedRing::with_pool(100, &pool);
        assert_eq!(ring.enqueue_many(40).len(), 16);
        assert_eq!(ring.enqueue_slice(&[3; 30]), 30);
        assert_eq!(ring.get_allocated(10, 30).len(), 6);
        assert_eq!(ring.allocated_run(10, 30), 30);
        let mut out = [0u8; 46];
        assert_eq!(ring.dequeue_slice(&mut out), 46);
    }

    #[test]
    fn a_zero_capacity_buffer_holds_nothing() {
        let mut ring = PagedRing::new(Vec::new());
        assert_eq!(ring.capacity(), 0);
        assert_eq!(ring.enqueue_slice(&[1, 2]), 0);
        assert_eq!(ring.dequeue_slice(&mut [0; 2]), 0);
        assert!(ring.get_unallocated(0, 4).is_empty());
        assert!(ring.get_allocated(0, 4).is_empty());
        ring.clear();
    }

    #[test]
    fn a_capped_pool_bounds_the_pages_past_each_reserve() {
        let pool = PagePool::with_cap(16, 0, 1);
        let mut first = PagedRing::with_reserve(64, &pool, 1);
        let mut second = PagedRing::with_reserve(64, &pool, 1);

        // one reserved page and the pool's one shared page
        assert_eq!(first.storable_window(), 32);
        assert_eq!(first.enqueue_slice(&[1; 40]), 32);
        assert_eq!((first.window(), first.storable_window()), (32, 0));
        assert_eq!((pool.pages_held(), pool.shared_pages_held()), (2, 1));

        // the other buffer still has its reserve, and no more
        assert_eq!(second.enqueue_slice(&[2; 40]), 16);
        assert!(!second.reserve_unallocated(0, 1));
        assert!(second.get_unallocated(0, 4).is_empty());
        assert_eq!((pool.pages_held(), pool.shared_pages_held()), (3, 1));

        // a page given back is the shared one, and the other buffer has it
        let mut out = [0u8; 16];
        assert_eq!(first.dequeue_slice(&mut out), 16);
        first.release(0);
        assert_eq!((pool.pages_held(), pool.shared_pages_held()), (2, 0));
        assert_eq!(second.storable_window(), 16);
        assert_eq!(second.enqueue_slice(&[2; 24]), 16);
        assert_eq!((pool.pages_held(), pool.shared_pages_held()), (3, 1));

        drop(first);
        drop(second);
        assert_eq!((pool.pages_held(), pool.shared_pages_held()), (0, 0));
    }

    #[test]
    fn a_window_starting_inside_a_page_counts_only_the_rest_of_it() {
        let pool = PagePool::with_cap(16, 0, 1);
        let mut ring = PagedRing::with_reserve(64, &pool, 1);
        assert_eq!(ring.enqueue_slice(&[1; 6]), 6);
        let mut read = [0; 6];
        assert_eq!(ring.dequeue_slice(&mut read), 6);
        ring.release(0);
        assert_eq!(ring.pages_held(), 0);
        // ten octets left in the first page, and one page more
        assert_eq!(ring.storable_window(), 26);
        assert!(ring.reserve_unallocated(0, 26));
        assert!(!ring.reserve_unallocated(0, 27));
    }

    #[test]
    fn a_pool_with_no_cap_stores_the_whole_window() {
        let pool = PagePool::new(16, 0);
        let mut ring = PagedRing::with_pool(64, &pool);
        assert_eq!(ring.storable_window(), 64);
        assert!(ring.reserve_unallocated(20, 30));
        assert!(!ring.reserve_unallocated(20, 60));
        assert_eq!(ring.enqueue_slice(&[1; 64]), 64);
        assert_eq!(pool.pages_held(), 4);
        assert_eq!(pool.shared_pages_held(), 4);
    }
}
