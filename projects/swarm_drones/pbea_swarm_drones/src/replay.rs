//! IPsec RFC 4302/4303 style 64-packet sliding replay window.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum ReplayWindowError {
    #[error("packet nonce {nonce} is below cutoff {cutoff}")]
    TooOld { nonce: u64, cutoff: u64 },
    #[error("duplicate packet nonce {nonce}")]
    Duplicate { nonce: u64 },
    #[error("invalid session challenge token")]
    InvalidSessionToken,
    #[error("nonce must be >= 1")]
    ZeroNonce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlidingReplayWindow {
    pub right_edge: u64,
    pub bitmap: u64,
    pub session_token: u64,
}

impl SlidingReplayWindow {
    pub const WINDOW_SIZE: u64 = 64;

    pub fn new(session_token: u64) -> Self {
        Self {
            right_edge: 0,
            bitmap: 0,
            session_token,
        }
    }

    pub fn check_and_update(
        &mut self,
        nonce: u64,
        session_token: u64,
    ) -> Result<(), ReplayWindowError> {
        if nonce == 0 {
            return Err(ReplayWindowError::ZeroNonce);
        }
        if self.session_token != session_token {
            return Err(ReplayWindowError::InvalidSessionToken);
        }

        if self.right_edge == 0 {
            self.right_edge = nonce;
            self.bitmap = 1;
            return Ok(());
        }

        if nonce > self.right_edge {
            let diff = nonce - self.right_edge;
            if diff >= Self::WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.right_edge = nonce;
            Ok(())
        } else {
            let cutoff = if self.right_edge >= Self::WINDOW_SIZE {
                self.right_edge - Self::WINDOW_SIZE + 1
            } else {
                1
            };
            if nonce < cutoff {
                return Err(ReplayWindowError::TooOld { nonce, cutoff });
            }
            let bit_index = self.right_edge - nonce;
            let bit_mask = 1u64 << bit_index;
            if (self.bitmap & bit_mask) != 0 {
                Err(ReplayWindowError::Duplicate { nonce })
            } else {
                self.bitmap |= bit_mask;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_lifecycle() {
        let mut window = SlidingReplayWindow::new(100);
        assert!(window.check_and_update(10, 100).is_ok());
        assert_eq!(
            window.check_and_update(10, 200),
            Err(ReplayWindowError::InvalidSessionToken)
        );
        assert!(window.check_and_update(12, 100).is_ok());
        assert!(window.check_and_update(11, 100).is_ok());
        assert_eq!(
            window.check_and_update(11, 100),
            Err(ReplayWindowError::Duplicate { nonce: 11 })
        );

        assert!(window.check_and_update(100, 100).is_ok());
        assert_eq!(
            window.check_and_update(36, 100),
            Err(ReplayWindowError::TooOld {
                nonce: 36,
                cutoff: 37
            })
        );
        assert!(window.check_and_update(37, 100).is_ok());
    }
}
