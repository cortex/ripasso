//! Adding, editing and removing password stores (REQ-23 … REQ-25).

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    str::FromStr,
    sync::{Arc, Mutex},
};

use gtk4::{glib::clone, prelude::*};
use libadwaita::prelude::*;
use ripasso::{
    crypto::{CryptoImpl, Fingerprint},
    pass::{Error, PasswordStore, Recipient, Result, all_recipients_from_stores},
};

use crate::{
    dialogs::{FormDialog, field},
    store_object::StoreObject,
    tr,
    utils::confirm_dialog,
    window::Window,
};

/// The widgets of the store form, so the save handler can read them back.
struct StoreForm {
    form: FormDialog,
    name: gtk4::Entry,
    directory: gtk4::Entry,
    enforce_signing: gtk4::Switch,
    pgp: gtk4::DropDown,
    fingerprint: gtk4::Entry,
    recipients: Vec<(Recipient, gtk4::CheckButton)>,
}

impl StoreForm {
    /// The PGP implementation the user picked.
    fn crypto_impl(&self) -> CryptoImpl {
        if self.pgp.selected() == 1 {
            CryptoImpl::Sequoia
        } else {
            CryptoImpl::GpgMe
        }
    }

    /// The recipients whose boxes are ticked.
    fn selected_recipients(&self) -> Vec<Recipient> {
        self.recipients
            .iter()
            .filter(|(_, check)| check.is_active())
            .map(|(recipient, _)| recipient.clone())
            .collect()
    }

    /// The `valid_signing_keys` value for the config file.
    ///
    /// `None` switches signature enforcement off entirely (AC-24.5).
    fn signing_keys(&self) -> Option<String> {
        if !self.enforce_signing.is_active() {
            return None;
        }

        Some(
            self.selected_recipients()
                .iter()
                .filter_map(|recipient| recipient.fingerprint.as_ref())
                .map(hex::encode_upper)
                .collect::<Vec<String>>()
                .join(","),
        )
    }

    /// The user's own key fingerprint, which Sequoia needs (AC-24.4).
    fn own_fingerprint(&self) -> Result<Option<Fingerprint>> {
        let text = self.fingerprint.text().to_string();
        let text = text.trim();

        if text.is_empty() {
            if self.crypto_impl() == CryptoImpl::Sequoia {
                return Err(Error::from(tr(
                    "Sequoia needs your own key fingerprint in order to talk to gpg-agent",
                )));
            }
            return Ok(None);
        }

        Ok(Some(Fingerprint::from_str(text)?))
    }
}

fn build_form(
    window: &Window,
    title: &str,
    confirm_label: &str,
    existing: Option<&StoreObject>,
) -> Option<StoreForm> {
    let all_recipients = match all_recipients_from_stores(&window.store_list()) {
        Ok(recipients) => recipients,
        Err(err) => {
            // Not being able to list known keys is not a reason to refuse to
            // open the dialog; the user can still type a directory.
            window.error(&err);
            vec![]
        }
    };

    let form = FormDialog::new(title, confirm_label);

    let name = gtk4::Entry::builder().activates_default(true).build();
    form.content.append(&field(tr("Name"), &name));

    let (directory_box, directory) = directory_field(window);
    form.content.append(&field(tr("Directory"), &directory_box));

    let enforce_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .build();
    let enforce_signing = gtk4::Switch::builder().valign(gtk4::Align::Center).build();
    enforce_box.append(&gtk4::Label::new(Some(tr(
        "Enforce signing of .gpg-id file",
    ))));
    enforce_box.append(&enforce_signing);
    form.content.append(&enforce_box);

    let pgp = gtk4::DropDown::from_strings(&["GPG", "Sequoia"]);
    form.content.append(&field(tr("PGP Implementation"), &pgp));

    let fingerprint = gtk4::Entry::builder()
        .placeholder_text(tr("40 character fingerprint"))
        .build();
    form.content
        .append(&field(tr("Own key fingerprint"), &fingerprint));

    // Prefill from the store being edited.
    if let Some(store) = existing {
        name.set_text(&store.name());

        let locked = store.store();
        let Ok(locked) = locked.lock() else {
            window.error(&Error::from("problem locking the store"));
            return None;
        };

        directory.set_text(&locked.get_store_path().to_string_lossy());
        enforce_signing.set_active(!locked.get_valid_gpg_signing_keys().is_empty());
        if locked.get_crypto().implementation() == CryptoImpl::Sequoia {
            pgp.set_selected(1);
        }
        if let Some(own) = locked.get_crypto().own_fingerprint() {
            fingerprint.set_text(&hex::encode_upper(own));
        }
    }

    let members_label = gtk4::Label::builder()
        .label(tr("Store Members"))
        .xalign(0.0)
        .css_classes(["heading"])
        .build();
    form.content.append(&members_label);

    // Which of the known keys are already members of this store.
    let current_members: Vec<Recipient> = existing
        .and_then(|store| {
            let locked = store.store();
            let locked = locked.lock().ok()?;
            locked.all_recipients().ok()
        })
        .unwrap_or_default();

    let (members, recipients) = members_field(all_recipients, &current_members);
    form.content.append(&members);

    Some(StoreForm {
        form,
        name,
        directory,
        enforce_signing,
        pgp,
        fingerprint,
        recipients,
    })
}

/// The directory entry with a folder chooser beside it.
fn directory_field(window: &Window) -> (gtk4::Box, gtk4::Entry) {
    let directory = gtk4::Entry::builder().hexpand(true).build();
    let browse = gtk4::Button::with_label(tr("Browse…"));

    let directory_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(6)
        .build();
    directory_box.append(&directory);
    directory_box.append(&browse);

    browse.connect_clicked(clone!(
        #[weak]
        window,
        #[weak]
        directory,
        #[upgrade_or_panic]
        move |_| {
            let chooser = gtk4::FileDialog::builder()
                .title(tr("Select the store directory"))
                .build();

            chooser.select_folder(
                Some(&window),
                gtk4::gio::Cancellable::NONE,
                clone!(
                    #[weak]
                    directory,
                    #[upgrade_or_panic]
                    move |result| {
                        if let Ok(file) = result
                            && let Some(path) = file.path()
                        {
                            directory.set_text(&path.to_string_lossy());
                        }
                    }
                ),
            );
        }
    ));

    (directory_box, directory)
}

/// The checklist of keys that may be members of the store.
fn members_field(
    all_recipients: Vec<Recipient>,
    current_members: &[Recipient],
) -> (gtk4::ListBox, Vec<(Recipient, gtk4::CheckButton)>) {
    let members = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();

    let mut recipients = vec![];
    for recipient in all_recipients {
        let check = gtk4::CheckButton::builder()
            .active(current_members.contains(&recipient))
            .valign(gtk4::Align::Center)
            .build();

        let row = libadwaita::ActionRow::builder()
            .title(glib::markup_escape_text(&recipient.name).to_string())
            .subtitle(&recipient.key_id)
            .activatable_widget(&check)
            .build();
        row.add_prefix(&check);
        members.append(&row);

        recipients.push((recipient, check));
    }

    (members, recipients)
}

/// Builds the store the form describes.
///
/// An existing directory is registered as it is; a new one is created on disk
/// with the selected members (AC-23.2).
fn store_from_form(form: &StoreForm, home: Option<&Path>) -> Result<PasswordStore> {
    let name = form.name.text().to_string();
    if name.trim().is_empty() {
        return Err(Error::from(tr("The store needs a name")));
    }

    let directory = form.directory.text().to_string();
    if directory.trim().is_empty() {
        return Err(Error::from(tr("The store needs a directory")));
    }
    let directory = PathBuf::from(directory);

    let own_fingerprint = form.own_fingerprint()?;
    let signing_keys = form.signing_keys();

    if directory.join(".gpg-id").exists() {
        PasswordStore::new(
            &name,
            Some(&directory),
            signing_keys.as_deref(),
            home,
            None,
            form.crypto_impl(),
            own_fingerprint.as_ref(),
        )
    } else {
        let recipients = form.selected_recipients();
        PasswordStore::create(
            &name,
            Some(&directory),
            &recipients,
            form.enforce_signing.is_active(),
            home,
            None,
        )
    }
}

/// The "add a store" dialog.
pub fn new_store(window: &Window) {
    let Some(form) = build_form(window, tr("New store config"), tr("Save"), None) else {
        return;
    };
    let form = Rc::new(form);

    form.form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[strong]
        form,
        #[upgrade_or_panic]
        move |_| {
            let home = window.paths().home;

            let store = match store_from_form(&form, home.as_deref()) {
                Ok(store) => store,
                Err(err) => {
                    window.error(&err);
                    return;
                }
            };

            {
                let list = window.store_list();
                let Ok(mut list) = list.lock() else {
                    window.error(&Error::from("problem locking the store list"));
                    return;
                };
                list.push(Arc::new(Mutex::new(store)));
            }

            if let Err(err) = window.save_config() {
                window.error(&err);
                return;
            }

            form.form.close();
            window.toast(tr("Updated config file"));
            window.load_config();
        }
    ));

    form.form.present(window);
}

/// The "edit this store" dialog.
pub fn edit_store(window: &Window, store: &StoreObject) {
    let Some(form) = build_form(window, tr("Edit store config"), tr("Save"), Some(store)) else {
        return;
    };
    let form = Rc::new(form);
    let original_name = store.name();

    form.form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[strong]
        form,
        #[strong]
        original_name,
        #[upgrade_or_panic]
        move |_| {
            let home = window.paths().home;

            let replacement = match store_from_form(&form, home.as_deref()) {
                Ok(store) => store,
                Err(err) => {
                    window.error(&err);
                    return;
                }
            };

            {
                let list = window.store_list();
                let Ok(mut list) = list.lock() else {
                    window.error(&Error::from("problem locking the store list"));
                    return;
                };

                let mut replaced = false;
                for slot in list.iter_mut() {
                    let matches = slot
                        .lock()
                        .is_ok_and(|store| store.get_name() == original_name);
                    if matches {
                        *slot = Arc::new(Mutex::new(replacement));
                        replaced = true;
                        break;
                    }
                }

                if !replaced {
                    drop(list);
                    window.error(&Error::from(tr("The store to edit is no longer there")));
                    return;
                }
            }

            if let Err(err) = window.save_config() {
                window.error(&err);
                return;
            }

            form.form.close();
            window.toast(tr("Updated config file"));
            window.load_config();
        }
    ));

    form.form.present(window);
}

/// Removes a store from the config file, leaving its files alone (AC-25.2).
pub fn delete_store(window: &Window, store: &StoreObject) {
    let name = store.name();

    confirm_dialog(
        window,
        tr("Remove store from the config?"),
        tr(
            "The store is removed from Ripasso's configuration. The password files on disk are left untouched.",
        ),
        tr("Remove"),
        clone!(
            #[weak]
            window,
            #[strong]
            name,
            #[upgrade_or_panic]
            move || {
                {
                    let list = window.store_list();
                    let Ok(mut list) = list.lock() else {
                        window.error(&Error::from("problem locking the store list"));
                        return;
                    };
                    list.retain(|store| store.lock().is_ok_and(|store| store.get_name() != name));
                }

                if let Err(err) = window.save_config() {
                    window.error(&err);
                    return;
                }

                window.toast(tr("Updated config file"));
                window.load_config();
            }
        ),
    );
}
