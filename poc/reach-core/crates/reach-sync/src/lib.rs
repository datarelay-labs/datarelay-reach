//! A lock that one failed request does not break for everybody.
//!
//! The standard library's lock refuses to open again once a thread has panicked while it held it, and the usual
//! `lock().unwrap()` then panics in every later request that needs the same state: the service answers nobody until it is
//! restarted, although only one request went wrong. The state behind the locks of this service is made of whole entries
//! that are inserted, replaced and removed, so what the failed request leaves is at worst one entry of its own.
use std::fmt;
use std::sync::{LockResult, MutexGuard, PoisonError, TryLockError, TryLockResult};

/// `std::sync::Mutex` with the same interface, which always opens.
#[derive(Default)]
pub struct Mutex<T: ?Sized>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Mutex(std::sync::Mutex::new(value))
    }

    pub fn into_inner(self) -> LockResult<T> {
        Ok(self.0.into_inner().unwrap_or_else(PoisonError::into_inner))
    }
}

impl<T: ?Sized> Mutex<T> {
    pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
        Ok(self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn try_lock(&self) -> TryLockResult<MutexGuard<'_, T>> {
        match self.0.try_lock() {
            Err(TryLockError::Poisoned(held)) => Ok(held.into_inner()),
            other => other,
        }
    }

    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        Ok(self.0.get_mut().unwrap_or_else(PoisonError::into_inner))
    }
}

impl<T> From<T> for Mutex<T> {
    fn from(value: T) -> Self {
        Mutex::new(value)
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Mutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_panic_while_it_is_held_does_not_close_it_for_the_others() {
        let shared = Arc::new(Mutex::new(vec![1]));
        let theirs = Arc::clone(&shared);
        std::thread::spawn(move || {
            theirs.lock().unwrap().push(2);
            let _held = theirs.lock().unwrap();
            panic!("one request went wrong");
        })
        .join()
        .unwrap_err();
        assert_eq!(*shared.lock().unwrap(), [1, 2]);
        assert!(shared.try_lock().is_ok());
        let held = shared.lock().unwrap();
        assert!(matches!(shared.try_lock(), Err(TryLockError::WouldBlock)));
        drop(held);
        assert_eq!(
            Arc::into_inner(shared).unwrap().into_inner().unwrap(),
            [1, 2]
        );
    }
}
