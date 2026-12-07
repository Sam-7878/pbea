use cosmwasm_schema::cw_serde;
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ReplayWindowError {
    #[error("Packet is too old. Nonce: {nonce}, Cutoff: {cutoff}")]
    TooOld { nonce: u64, cutoff: u64 },
    #[error("Duplicate packet detected. Nonce: {nonce}")]
    Duplicate { nonce: u64 },
    #[error("Invalid session challenge token")]
    InvalidSessionToken,
}

/// IPsec RFC 4302/4303 Style Sliding Replay Window
/// State representation to prevent replay attacks in asynchronous environments.
#[cw_serde]
pub struct SlidingReplayWindow {
    /// The highest validated nonce seen so far
    pub right_edge: u64,
    /// Bitmask representing the status of nonces [right_edge - 63, right_edge]
    /// bit 0 represents right_edge, bit 1 represents right_edge - 1, etc.
    pub bitmap: u64,
    /// Device session verification token to protect against device reboots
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

    /// Evaluates the incoming nonce and session token.
    /// If valid, updates the window state and returns Ok(()).
    /// If invalid, returns ReplayWindowError.
    pub fn check_and_update(&mut self, nonce: u64, session_token: u64) -> Result<(), ReplayWindowError> {
        // 1. Session token validation (prevent reboot attack)
        if self.session_token != session_token {
            return Err(ReplayWindowError::InvalidSessionToken);
        }

        // 2. Initial state handling (first packet)
        if self.right_edge == 0 {
            self.right_edge = nonce;
            self.bitmap = 1; // Mark the right_edge as seen (bit 0 = 1)
            return Ok(());
        }

        // 3. Evaluate the position of the incoming nonce relative to the window
        if nonce > self.right_edge {
            // Case A: New maximum nonce. Slide the window right.
            let diff = nonce - self.right_edge;
            if diff >= Self::WINDOW_SIZE {
                // Large jump: completely clear the bitmap and set bit 0 for the new edge
                self.bitmap = 1;
            } else {
                // Slide the bitmap to the left by diff
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.right_edge = nonce;
            Ok(())
        } else {
            // Case B: Nonce is at or below the right edge
            let cutoff = if self.right_edge >= Self::WINDOW_SIZE {
                self.right_edge - Self::WINDOW_SIZE + 1
            } else {
                1
            };

            if nonce < cutoff {
                // Case B-1: Nonce is too old, below the window boundary
                return Err(ReplayWindowError::TooOld { nonce, cutoff });
            }

            // Case B-2: Nonce falls within the window [right_edge - 63, right_edge]
            let bit_index = self.right_edge - nonce;
            let bit_mask = 1u64 << bit_index;

            if (self.bitmap & bit_mask) != 0 {
                // Nonce was already received
                Err(ReplayWindowError::Duplicate { nonce })
            } else {
                // Accept the packet, mark the bit as received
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
    fn test_window_initialization() {
        let mut window = SlidingReplayWindow::new(100);
        assert_eq!(window.right_edge, 0);
        assert_eq!(window.bitmap, 0);
        assert_eq!(window.session_token, 100);

        // First packet accepts any nonce (e.g., 10)
        assert!(window.check_and_update(10, 100).is_ok());
        assert_eq!(window.right_edge, 10);
        assert_eq!(window.bitmap, 1);
    }

    #[test]
    fn test_window_session_token_mismatch() {
        let mut window = SlidingReplayWindow::new(100);
        assert_eq!(
            window.check_and_update(10, 200),
            Err(ReplayWindowError::InvalidSessionToken)
        );
    }

    #[test]
    fn test_window_slide_right() {
        let mut window = SlidingReplayWindow::new(100);
        window.check_and_update(10, 100).unwrap();
        
        // Nonce 11 slides right by 1
        assert!(window.check_and_update(11, 100).is_ok());
        assert_eq!(window.right_edge, 11);
        // bitmap should shift left by 1 and set bit 0 -> (1 << 1) | 1 = 3 (binary 11)
        assert_eq!(window.bitmap, 3);
    }

    #[test]
    fn test_window_reorder_within_window() {
        let mut window = SlidingReplayWindow::new(100);
        window.check_and_update(10, 100).unwrap(); // right_edge = 10, bitmap = 0001
        window.check_and_update(12, 100).unwrap(); // right_edge = 12, bitmap = 0101 (10 and 12 marked)
        
        assert_eq!(window.right_edge, 12);
        assert_eq!(window.bitmap, 5); // 101 in binary

        // Reordered packet 11 falls inside the window and has not been marked
        assert!(window.check_and_update(11, 100).is_ok());
        // right_edge remains 12, bitmap marks 11 -> 111 in binary (7)
        assert_eq!(window.right_edge, 12);
        assert_eq!(window.bitmap, 7);

        // Duplicate packet 11 should now fail
        assert_eq!(
            window.check_and_update(11, 100),
            Err(ReplayWindowError::Duplicate { nonce: 11 })
        );
    }

    #[test]
    fn test_window_too_old_rejection() {
        let mut window = SlidingReplayWindow::new(100);
        window.check_and_update(100, 100).unwrap(); // right_edge = 100, cutoff = 100 - 64 + 1 = 37

        // Nonce 36 is below the cutoff 37, should fail
        assert_eq!(
            window.check_and_update(36, 100),
            Err(ReplayWindowError::TooOld { nonce: 36, cutoff: 37 })
        );

        // Nonce 37 is exactly at cutoff, should pass (marks bit 63)
        assert!(window.check_and_update(37, 100).is_ok());
    }

    #[test]
    fn test_window_large_jump() {
        let mut window = SlidingReplayWindow::new(100);
        window.check_and_update(10, 100).unwrap();
        
        // Jump larger than window size (e.g., to 100)
        assert!(window.check_and_update(100, 100).is_ok());
        assert_eq!(window.right_edge, 100);
        assert_eq!(window.bitmap, 1); // Old context is cleared, only 100 marked
    }
}
