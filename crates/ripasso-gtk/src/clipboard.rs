/*  Ripasso - a simple password manager
    Copyright (C) 2019-2020 Joakim Lundborg, Alexander Kjäll

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, version 3 of the License.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

//! Clipboard handling with an automatic timed clear (REQ-01).

use std::{
    cell::Cell,
    hash::{DefaultHasher, Hash, Hasher},
    time::Duration,
};

use gtk4::{gdk, glib, prelude::*};

/// How long a copied secret is left on the clipboard, matching the cursive
/// frontend.
pub const CLEAR_AFTER: Duration = Duration::from_secs(40);

thread_local! {
    /// Identifies the most recent Ripasso copy.
    ///
    /// A scheduled clear only fires when it is still the newest copy, so two
    /// copies in quick succession result in a single clear, 40 seconds after
    /// the second one (AC-01.4).
    static GENERATION: Cell<u64> = const { Cell::new(0) };
}

/// Puts `text` on the clipboard and leaves it there.
///
/// Used for non-secret values such as an entry's file name.
pub fn copy(text: &str) {
    let Some(display) = gdk::Display::default() else {
        return;
    };
    display.clipboard().set_text(text);
}

/// Puts `text` on the clipboard and clears it again after [`CLEAR_AFTER`].
///
/// The clipboard is only cleared if it still holds what we put there, so that
/// something the user copied in the meantime is left alone (AC-01.3).
pub fn copy_with_clear(text: &str) {
    let Some(display) = gdk::Display::default() else {
        return;
    };
    let clipboard = display.clipboard();
    clipboard.set_text(text);

    let generation = GENERATION.with(|g| {
        let next = g.get().wrapping_add(1);
        g.set(next);
        next
    });

    // A digest rather than the plaintext: enough to recognise our own value
    // later without keeping the secret alive in this process for 40 seconds
    // (REQ-34). It is not used for any security decision.
    let digest = digest_of(text);

    glib::timeout_add_local_once(CLEAR_AFTER, move || {
        if GENERATION.with(Cell::get) != generation {
            return;
        }

        let Some(display) = gdk::Display::default() else {
            return;
        };
        let clipboard = display.clipboard();

        glib::spawn_future_local(async move {
            if let Ok(Some(current)) = clipboard.read_text_future().await
                && digest_of(&current) == digest
            {
                clipboard.set_text("");
            }
        });
    });
}

fn digest_of(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}
