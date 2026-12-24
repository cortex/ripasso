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

//! Small shared helpers: the boxed store type and the standard dialogs.

use std::sync::{Arc, Mutex};

use gtk4::prelude::IsA;
use libadwaita::{AlertDialog, ResponseAppearance, prelude::*};
use ripasso::pass::{Error, PasswordStore};

use crate::i18n::{tr, tr_with};

/// A `PasswordStore` that can be carried through a `glib::Value`.
#[derive(Clone, glib::SharedBoxed)]
#[shared_boxed_type(name = "PasswordStoreBoxed")]
pub struct PasswordStoreBoxed(pub Arc<Mutex<PasswordStore>>);

/// Renders `error` for the user.
///
/// `RecipientNotInKeyRing` gets the same friendlier wording the cursive
/// frontend uses, naming the key that is missing (AC-16.4, AC-35.5).
fn error_text(error: &Error) -> String {
    match error {
        Error::RecipientNotInKeyRing(key_id) => tr_with(
            "Team member with key id {} isn't in your GPG keyring, fetch it first",
            key_id,
        ),
        _ => format!("{error}"),
    }
}

/// Shows `error` in a dialog attached to `transient_for`.
pub fn error_dialog(error: &Error, transient_for: &impl IsA<gtk4::Widget>) {
    let dialog = AlertDialog::builder()
        .heading(tr("Error"))
        .body(error_text(error))
        .build();
    dialog.add_response("ok", tr("Ok"));
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("ok");

    dialog.present(Some(transient_for));
}

/// Shows a message that is not an error.
pub fn info_dialog(heading: &str, body: &str, transient_for: &impl IsA<gtk4::Widget>) {
    let dialog = AlertDialog::builder().heading(heading).body(body).build();
    dialog.add_response("ok", tr("Ok"));
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("ok");

    dialog.present(Some(transient_for));
}

/// Asks the user to confirm a destructive action, then runs `on_confirm`.
///
/// Cancelling does nothing at all, which is what every "are you sure" in the
/// cursive frontend does.
pub fn confirm_dialog<F>(
    transient_for: &impl IsA<gtk4::Widget>,
    heading: &str,
    body: &str,
    confirm_label: &str,
    on_confirm: F,
) where
    F: Fn() + 'static,
{
    let dialog = AlertDialog::builder().heading(heading).body(body).build();
    dialog.add_response("cancel", tr("Cancel"));
    dialog.add_response("confirm", confirm_label);
    dialog.set_response_appearance("confirm", ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");

    dialog.connect_response(None, move |_, response| {
        if response == "confirm" {
            on_confirm();
        }
    });

    dialog.present(Some(transient_for));
}

/// Asks the user to confirm a non-destructive action, then runs `on_confirm`.
pub fn ask_dialog<F>(
    transient_for: &impl IsA<gtk4::Widget>,
    heading: &str,
    body: &str,
    confirm_label: &str,
    on_confirm: F,
) where
    F: Fn() + 'static,
{
    let dialog = AlertDialog::builder().heading(heading).body(body).build();
    dialog.add_response("cancel", tr("Cancel"));
    dialog.add_response("confirm", confirm_label);
    dialog.set_response_appearance("confirm", ResponseAppearance::Suggested);
    dialog.set_default_response(Some("confirm"));
    dialog.set_close_response("cancel");

    dialog.connect_response(None, move |_, response| {
        if response == "confirm" {
            on_confirm();
        }
    });

    dialog.present(Some(transient_for));
}
