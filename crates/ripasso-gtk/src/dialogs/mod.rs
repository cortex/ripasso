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

//! The dialogs that make up the application's operations.

pub mod about;
pub mod entry;
pub mod history;
pub mod pgp;
pub mod recipients;
pub mod store_config;
pub mod wizard;

use gtk4::{glib::clone, prelude::*};
use libadwaita::{Dialog, HeaderBar, ToolbarView, prelude::*};

use crate::i18n::tr;

/// A dialog with a header bar, a cancel button and a confirming button.
pub struct FormDialog {
    /// The dialog itself.
    pub dialog: Dialog,
    /// The vertical box the caller fills with form rows.
    pub content: gtk4::Box,
    /// The confirming button, for the caller to connect.
    pub confirm: gtk4::Button,
}

impl FormDialog {
    /// Builds an empty form dialog titled `title`.
    #[must_use]
    pub fn new(title: &str, confirm_label: &str) -> Self {
        let dialog = Dialog::builder()
            .title(title)
            .content_width(560)
            .content_height(520)
            .build();

        let header = HeaderBar::new();

        let cancel = gtk4::Button::with_label(tr("Cancel"));
        cancel.connect_clicked(clone!(
            #[weak]
            dialog,
            #[upgrade_or_panic]
            move |_| {
                dialog.close();
            }
        ));
        header.pack_start(&cancel);

        let confirm = gtk4::Button::with_label(confirm_label);
        confirm.add_css_class("suggested-action");
        header.pack_end(&confirm);

        let content = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(12)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();

        let scrolled = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .child(&content)
            .build();

        let toolbar = ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&scrolled));

        dialog.set_child(Some(&toolbar));

        Self {
            dialog,
            content,
            confirm,
        }
    }

    /// Shows the dialog over `parent`.
    pub fn present(&self, parent: &impl IsA<gtk4::Widget>) {
        self.dialog.present(Some(parent));
    }

    /// Closes the dialog.
    pub fn close(&self) {
        self.dialog.close();
    }
}

/// A label above a widget, the shape every form row in this application takes.
pub fn field(label: &str, widget: &impl IsA<gtk4::Widget>) -> gtk4::Box {
    let container = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(4)
        .build();

    let label = gtk4::Label::builder()
        .label(label)
        .xalign(0.0)
        .css_classes(["heading"])
        .build();

    container.append(&label);
    container.append(widget);
    container
}

/// A multi-line text area in a frame, sized for editing a password file.
#[must_use]
pub fn text_area(height: i32) -> (gtk4::ScrolledWindow, gtk4::TextView) {
    let view = gtk4::TextView::builder()
        .monospace(true)
        .top_margin(6)
        .bottom_margin(6)
        .left_margin(6)
        .right_margin(6)
        .wrap_mode(gtk4::WrapMode::WordChar)
        .build();

    let scrolled = gtk4::ScrolledWindow::builder()
        .height_request(height)
        .hexpand(true)
        .child(&view)
        .build();
    scrolled.add_css_class("frame");

    (scrolled, view)
}

/// The whole content of a text view.
#[must_use]
pub fn text_of(view: &gtk4::TextView) -> String {
    let buffer = view.buffer();
    buffer
        .text(&buffer.start_iter(), &buffer.end_iter(), false)
        .to_string()
}

/// Replaces a text view's content with the empty string.
///
/// Used to drop a decrypted secret from the widget as soon as the dialog is
/// done with it (AC-34.3).
pub fn clear_text(view: &gtk4::TextView) {
    view.buffer().set_text("");
}
