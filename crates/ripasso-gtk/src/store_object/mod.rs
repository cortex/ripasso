mod imp;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use glib::Object;
use gtk4::{gio, glib};
use libadwaita::subclass::prelude::*;
use ripasso::pass::{PasswordStore, Recipient, Result};

use crate::{password_object::PasswordObject, utils::PasswordStoreBoxed};

glib::wrapper! {
    pub struct StoreObject(ObjectSubclass<imp::StoreObject>);
}

impl StoreObject {
    /// Creates a store object from its parts.
    #[must_use]
    pub fn new(
        title: &str,
        passwords: gio::ListStore,
        store: Arc<Mutex<PasswordStore>>,
        data_home: &Path,
    ) -> Self {
        Object::builder()
            .property("title", title)
            .property("passwords", passwords)
            .property("store", PasswordStoreBoxed(store))
            .property("data-home", data_home.to_string_lossy().to_string())
            .build()
    }

    /// Creates a store object and loads its password list.
    ///
    /// # Errors
    /// Returns an `Err` if the password list can't be read.
    pub fn from_store(store: Arc<Mutex<PasswordStore>>, data_home: &Path) -> Result<Self> {
        let title = store.lock()?.get_name().to_owned();
        let object = Self::new(
            &title,
            gio::ListStore::new::<PasswordObject>(),
            store,
            data_home,
        );
        object.reload()?;
        Ok(object)
    }

    /// The list model backing the password list.
    #[must_use]
    pub fn passwords(&self) -> gio::ListStore {
        self.imp()
            .passwords
            .get()
            .expect("`passwords` is set when the object is constructed")
            .clone()
    }

    /// The name of the store, as it appears in the config file.
    #[must_use]
    pub fn name(&self) -> String {
        self.imp().title.borrow().clone()
    }

    /// The underlying library store.
    #[must_use]
    pub fn store(&self) -> Arc<Mutex<PasswordStore>> {
        self.imp().store.borrow().clone()
    }

    /// `$XDG_DATA_HOME`, used for PGP certificate operations.
    #[must_use]
    pub fn data_home(&self) -> PathBuf {
        self.imp().data_home.borrow().clone()
    }

    /// The directory the store lives in.
    ///
    /// # Errors
    /// Returns an `Err` if the store mutex is poisoned.
    pub fn path(&self) -> Result<PathBuf> {
        Ok(self.store().lock()?.get_store_path())
    }

    /// Re-reads the password list from disk and refreshes the list model.
    ///
    /// This is what keeps the view honest after a git pull or a store switch
    /// (REQ-18, REQ-22).
    ///
    /// # Errors
    /// Returns an `Err` if the password list can't be read.
    pub fn reload(&self) -> Result<()> {
        let store = self.store();

        let entries = {
            let mut locked = store.lock()?;
            locked.reload_password_list()?;
            let mut entries = locked.passwords.clone();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            entries
        };

        let objects: Vec<PasswordObject> = entries
            .into_iter()
            .map(|entry| PasswordObject::from_password_entry(entry, store.clone()))
            .collect();

        let passwords = self.passwords();
        passwords.remove_all();
        passwords.extend_from_slice(&objects);

        Ok(())
    }

    /// Pulls from the remote git repository.
    ///
    /// # Errors
    /// Returns an `Err` if the pull fails.
    pub fn git_pull(&self) -> Result<()> {
        let store = self.store();
        let store = store.lock()?;
        ripasso::git::pull(&store)
    }

    /// Pushes to the remote git repository.
    ///
    /// # Errors
    /// Returns an `Err` if the push fails.
    pub fn git_push(&self) -> Result<()> {
        let store = self.store();
        let store = store.lock()?;
        ripasso::git::push(&store)
    }

    /// Downloads PGP certificates for the store's recipients.
    ///
    /// # Errors
    /// Returns an `Err` if the download or the import fails.
    pub fn pgp_pull(&self) -> Result<String> {
        let store = self.store();
        let mut store = store.lock()?;
        ripasso::pass::pgp_pull(&mut store, &self.data_home())
    }

    /// Imports PGP certificates from a block of text.
    ///
    /// # Errors
    /// Returns an `Err` if the text can't be parsed or imported.
    pub fn pgp_import(&self, text: &str) -> Result<String> {
        let store = self.store();
        let mut store = store.lock()?;
        ripasso::pass::pgp_import(&mut store, text, &self.data_home())
    }

    /// Creates a new password entry.
    ///
    /// # Errors
    /// Returns an `Err` if the entry can't be created.
    pub fn new_password(&self, path: &str, content: &str) -> Result<()> {
        let store = self.store();
        let mut locked = store.lock()?;
        locked.new_password_file(path, content)?;
        Ok(())
    }

    /// Renames an entry.
    ///
    /// # Errors
    /// Returns an `Err` if the entry can't be renamed.
    pub fn rename(&self, old_name: &str, new_name: &str) -> Result<()> {
        let store = self.store();
        let mut locked = store.lock()?;
        locked.rename_file(old_name, new_name)?;
        Ok(())
    }

    /// The recipients that can decrypt the entries under `path`.
    ///
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file can't be read.
    pub fn recipients_for_path(&self, path: &Path) -> Result<Vec<Recipient>> {
        let store = self.store();
        let store = store.lock()?;
        store.recipients_for_path(path)
    }

    /// Adds a recipient to the `.gpg-id` file in `dir`, re-encrypting the
    /// entries below it.
    ///
    /// # Errors
    /// Returns an `Err` if the key is unknown or the re-encryption fails.
    pub fn add_recipient(
        &self,
        recipient: &Recipient,
        dir: &Path,
        config_path: &Path,
    ) -> Result<()> {
        let store = self.store();
        let mut store = store.lock()?;
        store.add_recipient(recipient, dir, config_path)
    }

    /// Removes a recipient from the `.gpg-id` file in `dir`.
    ///
    /// # Errors
    /// Returns an `Err` if the re-encryption fails.
    pub fn remove_recipient(&self, recipient: &Recipient, dir: &Path) -> Result<()> {
        let store = self.store();
        let store = store.lock()?;
        store.remove_recipient(recipient, dir)
    }

    /// Looks up a recipient by key id.
    ///
    /// # Errors
    /// Returns an `Err` if the key isn't in the keyring.
    pub fn recipient_from(&self, key_id: &str) -> Result<Recipient> {
        let store = self.store();
        let store = store.lock()?;
        store.recipient_from(key_id, &[], None)
    }

    /// Every directory below the store root that has its own `.gpg-id` file,
    /// relative to the store root (REQ-15).
    ///
    /// The store root itself is always the first element.
    ///
    /// # Errors
    /// Returns an `Err` if the store directory can't be walked.
    pub fn recipient_dirs(&self) -> Result<Vec<PathBuf>> {
        let root = self.path()?;

        let mut to_visit = vec![root.clone()];
        let mut all = vec![PathBuf::from("./")];

        while let Some(dir) = to_visit.pop() {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() && path.file_name() != Some(std::ffi::OsStr::new(".git")) {
                    to_visit.push(path.clone());
                    if path.join(".gpg-id").exists() {
                        all.push(path.strip_prefix(&root)?.to_path_buf());
                    }
                }
            }
        }

        Ok(all)
    }
}
