//! The per-entry git history (REQ-12).

use gtk4::prelude::*;
use libadwaita::prelude::*;

use crate::{
    dialogs::FormDialog,
    password_object::{PasswordObject, signature_icon, signature_label},
    tr,
    window::Window,
};

/// Shows the commits that touched this entry.
pub fn show_history(window: &Window, entry: &PasswordObject) {
    let history = match entry.history() {
        Ok(history) => history,
        Err(err) => {
            // A store without a git repository has no history; that is
            // reported, not fatal (AC-12.4).
            window.error(&err);
            return;
        }
    };

    let form = FormDialog::new(tr("File History"), tr("Ok"));
    form.confirm.remove_css_class("suggested-action");

    let name = gtk4::Label::builder()
        .label(entry.name())
        .xalign(0.0)
        .css_classes(["title-4"])
        .build();
    form.content.append(&name);

    if history.is_empty() {
        let empty = gtk4::Label::builder()
            .label(tr("This entry has no commits yet."))
            .xalign(0.0)
            .css_classes(["dim-label"])
            .build();
        form.content.append(&empty);
    }

    let list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();

    for line in history {
        let row = libadwaita::ActionRow::builder()
            .title(glib_escape(&line.message))
            .subtitle(format!("{}", line.commit_time))
            .build();

        let status = line.signature_status.as_ref();
        let icon = gtk4::Label::builder()
            .label(signature_icon(status))
            .tooltip_text(signature_label(status))
            .build();
        icon.update_property(&[gtk4::accessible::Property::Label(&signature_label(status))]);
        row.add_prefix(&icon);

        list.append(&row);
    }

    form.content.append(&list);

    form.confirm.connect_clicked({
        let dialog = form.dialog.clone();
        move |_| {
            dialog.close();
        }
    });

    form.present(window);
}

/// Commit messages are user data, so they are escaped before going into a
/// widget that understands markup.
fn glib_escape(text: &str) -> String {
    glib::markup_escape_text(text).to_string()
}
