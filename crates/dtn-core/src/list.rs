//! Lists that can be long: a store, and what goes with it.
//!
//! Without `std` a [`List`] is a `heapless::Vec`, its room set aside from the start. With
//! `std` it lives on the heap and takes only the room it uses, so that a computer's store
//! of thousands of bundles does not have to fit on a thread's stack. Either way it never
//! holds more than `N` items.

#[cfg(not(feature = "std"))]
pub(crate) use heapless::Vec as List;

#[cfg(feature = "std")]
pub(crate) use on_heap::List;

#[cfg(feature = "std")]
mod on_heap {
    /// At most `N` items, on the heap. The methods are those of `heapless::Vec`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct List<T, const N: usize>(std::vec::Vec<T>);

    impl<T, const N: usize> Default for List<T, N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<T, const N: usize> List<T, N> {
        pub(crate) const fn new() -> Self {
            Self(std::vec::Vec::new())
        }

        pub(crate) fn is_full(&self) -> bool {
            self.0.len() >= N
        }

        pub(crate) fn push(&mut self, x: T) -> Result<(), T> {
            if self.is_full() {
                return Err(x);
            }
            self.0.push(x);
            Ok(())
        }

        pub(crate) fn remove(&mut self, i: usize) -> T {
            self.0.remove(i)
        }

        pub(crate) fn swap_remove(&mut self, i: usize) -> T {
            self.0.swap_remove(i)
        }

        pub(crate) fn retain(&mut self, f: impl FnMut(&T) -> bool) {
            self.0.retain(f);
        }
    }

    impl<const N: usize> List<u8, N> {
        pub(crate) fn resize(&mut self, len: usize, x: u8) -> Result<(), ()> {
            if len > N {
                return Err(());
            }
            self.0.resize(len, x);
            Ok(())
        }

        pub(crate) fn extend_from_slice(&mut self, b: &[u8]) -> Result<(), ()> {
            if self.0.len() + b.len() > N {
                return Err(());
            }
            self.0.extend_from_slice(b);
            Ok(())
        }
    }

    impl<T, const N: usize> core::ops::Deref for List<T, N> {
        type Target = [T];
        fn deref(&self) -> &[T] {
            &self.0
        }
    }

    impl<T, const N: usize> core::ops::DerefMut for List<T, N> {
        fn deref_mut(&mut self) -> &mut [T] {
            &mut self.0
        }
    }
}
