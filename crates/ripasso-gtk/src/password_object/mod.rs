mod imp;

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Local};
use glib::Object;
use gtk4::glib;
pub use imp::{signature_icon, signature_label};
use libadwaita::subclass::prelude::*;
use ripasso::pass::{GitLogLine, PasswordEntry, PasswordStore, Result};
use zeroize::Zeroizing;

glib::wrapper! {
    pub struct PasswordObject(ObjectSubclass<imp::PasswordObject>);
}

impl PasswordObject {
    /// Wraps a `PasswordEntry` for display.
    #[must_use]
    pub fn from_password_entry(mut entry: PasswordEntry, store: Arc<Mutex<PasswordStore>>) -> Self {
        // Without a git repository there is no commit time, so fall back to the
        // file's modification time. If even that is unavailable the entry keeps
        // `None` and is rendered as "n/a" — it is not an error worth a dialog.
        if entry.updated.is_none()
            && let Ok(metadata) = std::fs::metadata(&entry.path)
            && let Ok(modified) = metadata.modified()
        {
            let modified: DateTime<Local> = modified.into();
            entry.updated = Some(modified);
        }

        let object: Self = Object::builder().build();
        object.imp().data.replace(entry);
        object.imp().store.replace(store);
        object
    }

    /// The entry this object displays.
    #[must_use]
    pub fn password_entry(&self) -> PasswordEntry {
        self.imp().data.borrow().clone()
    }

    /// The full name of the entry, for example `work/mail/gmail`.
    #[must_use]
    pub fn name(&self) -> String {
        self.imp().data.borrow().name.clone()
    }

    /// The last segment of the entry's name, for example `gmail` (AC-04.2).
    #[must_use]
    pub fn file_name(&self) -> String {
        let name = self.name();
        name.split('/').next_back().unwrap_or_default().to_owned()
    }

    /// The store this entry belongs to.
    #[must_use]
    pub fn store(&self) -> Arc<Mutex<PasswordStore>> {
        self.imp().store.borrow().clone()
    }

    /// Decrypts the whole entry.
    ///
    /// The returned buffer wipes itself when dropped.
    ///
    /// # Errors
    /// Returns an `Err` if decryption fails.
    pub fn secret(&self) -> Result<Zeroizing<String>> {
        let store = self.store();
        let store = store.lock()?;
        Ok(Zeroizing::new(self.imp().data.borrow().secret(&store)?))
    }

    /// Decrypts the entry and returns its first line.
    ///
    /// # Errors
    /// Returns an `Err` if decryption fails.
    pub fn password(&self) -> Result<Zeroizing<String>> {
        let store = self.store();
        let store = store.lock()?;
        Ok(Zeroizing::new(self.imp().data.borrow().password(&store)?))
    }

    /// Generates a TOTP code from the entry's `otpauth://` url.
    ///
    /// # Errors
    /// Returns an `Err` if there is no such url, or the code can't be generated.
    pub fn mfa(&self) -> Result<Zeroizing<String>> {
        let store = self.store();
        let store = store.lock()?;
        Ok(Zeroizing::new(self.imp().data.borrow().mfa(&store)?))
    }

    /// Re-encrypts the entry with new content, committing it when the store is
    /// a git repository.
    ///
    /// # Errors
    /// Returns an `Err` if encryption or the commit fails.
    pub fn update(&self, secret: &str) -> Result<()> {
        let store = self.store();
        let store = store.lock()?;
        self.imp().data.borrow().update(secret.to_owned(), &store)
    }

    /// Deletes the entry's file, committing the deletion when the store is a
    /// git repository.
    ///
    /// # Errors
    /// Returns an `Err` if the file can't be removed.
    pub fn delete_file(&self) -> Result<()> {
        let store = self.store();
        let store = store.lock()?;
        self.imp().data.borrow().delete_file(&store)
    }

    /// The git history of this entry.
    ///
    /// # Errors
    /// Returns an `Err` if the store has no git repository, or it can't be read.
    pub fn history(&self) -> Result<Vec<GitLogLine>> {
        let store = self.store();
        let store = store.lock()?;
        self.imp().data.borrow().get_history(&store)
    }
}
