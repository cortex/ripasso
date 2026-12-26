//! Viewing and editing the team members of a store (REQ-14 … REQ-17).

use std::path::Path;

use gtk4::{glib::clone, prelude::*};
use libadwaita::{ActionRow, PreferencesGroup, prelude::*};
use ripasso::pass::{Error, KeyRingStatus, OwnerTrustLevel, Recipient};

use crate::{
    dialogs::{FormDialog, field},
    store_object::StoreObject,
    tr,
    utils::confirm_dialog,
    window::{Window, absolute_dir},
};

/// The owner trust level, in the same words the cursive frontend uses.
fn trust_label(level: &OwnerTrustLevel) -> &'static str {
    match level {
        OwnerTrustLevel::Ultimate => tr("Ultimate"),
        OwnerTrustLevel::Full => tr("Full"),
        OwnerTrustLevel::Marginal => tr("Marginal"),
        OwnerTrustLevel::Never => tr("Never"),
        OwnerTrustLevel::Undefined => tr("Undefined"),
        _ => tr("Unknown"),
    }
}

/// Shows the recipients of every directory in the store that has its own
/// `.gpg-id` file.
pub fn show(window: &Window, store: &StoreObject) {
    let root = match store.path() {
        Ok(root) => root,
        Err(err) => {
            window.error(&err);
            return;
        }
    };

    let dirs = match store.recipient_dirs() {
        Ok(dirs) => dirs,
        Err(err) => {
            window.error(&err);
            return;
        }
    };

    if dirs.is_empty() {
        window.error(&Error::from(tr("no subdirectories found")));
        return;
    }

    let form = FormDialog::new(tr("Team Members"), tr("Ok"));
    form.confirm.remove_css_class("suggested-action");
    form.confirm.connect_clicked({
        let dialog = form.dialog.clone();
        move |_| {
            dialog.close();
        }
    });

    // With more than one `.gpg-id` file the list is grouped by directory, so
    // it is obvious which members can read what (AC-15.2).
    let grouped = dirs.len() > 1;

    for dir in dirs {
        let absolute = absolute_dir(&root, &dir);

        let recipients = match store.recipients_for_path(&absolute) {
            Ok(recipients) => recipients,
            Err(err) => {
                window.error(&err);
                continue;
            }
        };

        let group = PreferencesGroup::builder()
            .title(if grouped {
                dir.to_string_lossy().to_string()
            } else {
                tr("Team Members").to_string()
            })
            .build();

        let add = gtk4::Button::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text(tr("Add Team Member"))
            .valign(gtk4::Align::Center)
            .css_classes(["flat"])
            .build();
        add.connect_clicked(clone!(
            #[weak]
            window,
            #[weak(rename_to = store)]
            store,
            #[strong(rename_to = dialog)]
            form.dialog,
            #[strong]
            absolute,
            #[upgrade_or_panic]
            move |_| show_add(&window, &store, &absolute, &dialog)
        ));
        group.set_header_suffix(Some(&add));

        for recipient in recipients {
            group.add(&recipient_row(window, store, &form, &absolute, &recipient));
        }

        form.content.append(&group);
    }

    form.present(window);
}

fn recipient_row(
    window: &Window,
    store: &StoreObject,
    form: &FormDialog,
    dir: &Path,
    recipient: &Recipient,
) -> ActionRow {
    let usable = if recipient.not_usable {
        tr("Not Usable")
    } else {
        tr("Usable")
    };

    let row = ActionRow::builder()
        .title(glib::markup_escape_text(&recipient.name).to_string())
        .subtitle(format!(
            "{}  ·  {}  ·  {}",
            recipient.key_id,
            trust_label(&recipient.trust_level),
            usable
        ))
        .build();

    // A key we don't hold can't be used to encrypt, so it is called out
    // (AC-14.3).
    if recipient.key_ring_status == KeyRingStatus::NotInKeyRing {
        let warning = gtk4::Image::builder()
            .icon_name("dialog-warning-symbolic")
            .tooltip_text(tr("This key isn't in your GPG keyring"))
            .build();
        row.add_prefix(&warning);
    }

    let remove = gtk4::Button::builder()
        .icon_name("user-trash-symbolic")
        .tooltip_text(tr("Remove Team Member"))
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();

    remove.connect_clicked(clone!(
        #[weak]
        window,
        #[weak(rename_to = store)]
        store,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[strong(rename_to = dir)]
        dir.to_path_buf(),
        #[strong(rename_to = recipient)]
        recipient.clone(),
        #[upgrade_or_panic]
        move |_| {
            confirm_dialog(
                &window,
                tr("Remove team member?"),
                tr("Are you sure you want to remove this person?"),
                tr("Remove"),
                clone!(
                    #[weak]
                    window,
                    #[weak]
                    store,
                    #[strong]
                    dialog,
                    #[strong]
                    dir,
                    #[strong]
                    recipient,
                    #[upgrade_or_panic]
                    move || match store.remove_recipient(&recipient, &dir) {
                        Ok(()) => {
                            window.toast(tr("Deleted team member from password store"));
                            dialog.close();
                            show(&window, &store);
                        }
                        Err(err) => window.error(&err),
                    }
                ),
            );
        }
    ));
    row.add_suffix(&remove);

    row
}

/// The "add a team member" dialog (REQ-16).
fn show_add(window: &Window, store: &StoreObject, dir: &Path, parent: &libadwaita::Dialog) {
    let form = FormDialog::new(tr("Add Team Member"), tr("Add"));

    let key_entry = gtk4::Entry::builder()
        .placeholder_text(tr("GPG Key ID"))
        .activates_default(true)
        .build();
    form.content.append(&field(tr("GPG Key ID"), &key_entry));

    let dir_label = gtk4::Label::builder()
        .label(dir.to_string_lossy().to_string())
        .xalign(0.0)
        .selectable(true)
        .build();
    form.content.append(&field(tr("Directory"), &dir_label));

    let data_home = match window.paths().data_home() {
        Ok(path) => path.to_path_buf(),
        Err(err) => {
            window.error(&err);
            return;
        }
    };

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[weak(rename_to = store)]
        store,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[strong(rename_to = parent)]
        parent.clone(),
        #[weak]
        key_entry,
        #[strong(rename_to = dir)]
        dir.to_path_buf(),
        #[strong]
        data_home,
        #[upgrade_or_panic]
        move |_| {
            let key_id = key_entry.text().to_string();
            if key_id.is_empty() {
                return;
            }

            let recipient = match store.recipient_from(&key_id) {
                Ok(recipient) => recipient,
                Err(err) => {
                    window.error(&err);
                    return;
                }
            };

            // Only a key the user has decided to trust completely may be added,
            // matching the cursive frontend (AC-16.3).
            if recipient.trust_level != OwnerTrustLevel::Ultimate {
                window.error(&Error::from(tr(
                    "Can't import team member due to that the GPG trust relationship level isn't Ultimate"
                )));
                return;
            }

            match store.add_recipient(&recipient, &dir, &data_home) {
                Ok(()) => {
                    window.toast(tr("Added team member to password store"));
                    dialog.close();
                    parent.close();
                    show(&window, &store);
                }
                Err(err) => window.error(&err),
            }
        }
    ));

    form.present(window);
}
