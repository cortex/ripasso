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

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    fs::{File, create_dir_all},
    io::prelude::*,
    path::{Path, PathBuf},
    str,
    sync::{Arc, Mutex},
};

use chrono::prelude::*;
use config::Config;
use totp_rs::Totp;
use zeroize::Zeroize;

use crate::{
    crypto::{Crypto, CryptoImpl, Fingerprint, GpgMe, Sequoia, VerificationError},
    git::{
        PathWithNormalization, add_and_commit_internal, commit, find_last_commit, init_git_repo,
        match_with_parent, move_and_commit, push_password_if_match, read_git_meta_data,
        remove_and_commit, verify_git_signature,
    },
};
pub use crate::{
    error::{Error, Result, to_result},
    signature::{
        Comment, KeyRingStatus, OwnerTrustLevel, Recipient, SignatureStatus, parse_signing_keys,
    },
};

/// Represents a complete password store directory
pub struct PasswordStore {
    /// Name given to the store in a config file
    name: String,
    /// The absolute path to the root directory of the password store
    root: PathBuf,
    /// A list of fingerprints of keys that are allowed to sign the .gpg-id file, obtained from the environmental
    /// variable `PASSWORD_STORE_SIGNING_KEY` or from the configuration file
    valid_gpg_signing_keys: Vec<Fingerprint>,
    /// a list of password files with metadata
    pub passwords: Vec<PasswordEntry>,
    /// A file that describes the style of the store
    style_file: Option<PathBuf>,
    /// The gpg implementation
    crypto: Box<dyn Crypto + Send>,
    /// The home dir of the user, if it exists
    user_home: Option<PathBuf>,
}

impl Default for PasswordStore {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            root: PathBuf::from("/tmp/"),
            valid_gpg_signing_keys: vec![],
            passwords: vec![],
            style_file: None,
            crypto: Box::new(GpgMe {}),
            user_home: None,
        }
    }
}

impl PasswordStore {
    /// Constructs a `PasswordStore` object. If `password_store_signing_key` is present,
    /// the function verifies that the .gpg-id file is signed correctly
    ///
    /// `gnupg_home` is the directory that gnupg have its files in, the value of the `GNUPGHOME`
    /// environmental variable. It's used by the sequoia implementation to talk to gpg-agent,
    /// and `.gnupg` in `home` is used if it's `None`.
    /// # Errors
    /// If the configuration or the on disk setup is incorrect
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store_name: &str,
        password_store_dir: Option<&Path>,
        password_store_signing_key: Option<&str>,
        home: Option<&Path>,
        style_file: Option<&Path>,
        crypto_impl: CryptoImpl,
        own_fingerprint: Option<&Fingerprint>,
        gnupg_home: Option<&Path>,
    ) -> Result<Self> {
        let pass_home = password_dir_raw(password_store_dir, home);
        if !pass_home.exists() {
            return Err(Error::from("failed to locate password directory"));
        }

        let crypto: Box<dyn Crypto + Send> = match crypto_impl {
            CryptoImpl::GpgMe => Box::new(GpgMe {}),
            CryptoImpl::Sequoia => {
                let home: PathBuf = home
                    .ok_or(Error::from(
                        "no home, required for using Sequoia as pgp implementation",
                    ))?
                    .to_owned();
                Box::new(Sequoia::new(
                    &home.join(".local"),
                    own_fingerprint.ok_or_else(|| Error::from("own_fingerprint is not configured, required for using Sequoia as pgp implementation"))?.to_owned(),
                    &home,
                    &gnupg_home.map_or_else(|| home.join(".gnupg"), ToOwned::to_owned),
                )?)
            }
        };

        let signing_keys = parse_signing_keys(password_store_signing_key, crypto.as_ref())?;

        let store = Self {
            name: store_name.to_owned(),
            root: pass_home.canonicalize()?,
            valid_gpg_signing_keys: signing_keys,
            passwords: [].to_vec(),
            style_file: style_file.map(ToOwned::to_owned),
            crypto,
            user_home: home.map(ToOwned::to_owned),
        };

        if !store.valid_gpg_signing_keys.is_empty() {
            store.verify_gpg_id_files()?;
        }

        Ok(store)
    }

    /// Creates a `PasswordStore`, including creating directories and initializing the .gpg-id file
    /// # Errors
    /// Returns an `Err` if the directory exists, no recipients are empty or a full fingerprint
    /// wasn't specified.
    pub fn create(
        store_name: &str,
        password_store_dir: Option<&Path>,
        recipients: &[Recipient],
        recipients_as_signers: bool,
        home: Option<&Path>,
        style_file: Option<&Path>,
    ) -> Result<Self> {
        let pass_home = password_dir_raw(password_store_dir, home);
        if pass_home.exists() {
            return Err(Error::from(
                "trying to create a pass store in an existing directory",
            ));
        }

        if recipients.is_empty() {
            return Err(Error::from("password store must have at least one member"));
        }
        for recipient in recipients {
            if recipient.key_id.len() != 40 && recipient.key_id.len() != 42 {
                return Err(Error::from(
                    "member specification wasn't a full pgp fingerprint",
                ));
            }
        }

        let crypto = Box::new(GpgMe {});

        let signing_keys = {
            if recipients_as_signers {
                let mut fingerprints = vec![];
                for r in recipients {
                    fingerprints.push(r.fingerprint.ok_or_else(|| {
                        Error::from(format!(
                            "recipient {} ({}) doesn't have a fingerprint",
                            r.name, r.key_id
                        ))
                    })?);
                }
                fingerprints
            } else {
                vec![]
            }
        };

        create_dir_all(&pass_home)?;
        Recipient::write_recipients_file(
            recipients,
            &pass_home.join(".gpg-id"),
            &signing_keys,
            crypto.as_ref(),
        )?;
        let repo = init_git_repo(&pass_home)?;

        if recipients_as_signers {
            add_and_commit_internal(
                &repo,
                &[PathBuf::from(".gpg-id"), PathBuf::from(".gpg-id.sig")],
                "initial commit by Ripasso",
                crypto.as_ref(),
            )?;
        } else {
            add_and_commit_internal(
                &repo,
                &[PathBuf::from(".gpg-id")],
                "initial commit by Ripasso",
                crypto.as_ref(),
            )?;
        }

        let store = Self {
            name: store_name.to_owned(),
            root: pass_home.canonicalize()?,
            valid_gpg_signing_keys: signing_keys,
            passwords: [].to_vec(),
            style_file: style_file.map(ToOwned::to_owned),
            crypto,
            user_home: home.map(ToOwned::to_owned),
        };

        Ok(store)
    }

    /// Returns the name of the store, configured to the configuration file
    #[must_use]
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// Returns a vec with the keys that are allowed to sign the .gpg-id file
    #[must_use]
    pub fn get_valid_gpg_signing_keys(&self) -> &Vec<Fingerprint> {
        &self.valid_gpg_signing_keys
    }

    /// Returns the path to the directory where the store is located.
    #[must_use]
    pub fn get_store_path(&self) -> PathBuf {
        self.root.clone()
    }

    /// Returns the home of the user.
    #[must_use]
    pub fn get_user_home(&self) -> Option<PathBuf> {
        self.user_home.clone()
    }

    /// Returns the style file for the store,
    #[must_use]
    pub fn get_style_file(&self) -> Option<PathBuf> {
        self.style_file.clone()
    }

    /// Returns the crypto implementation for the store.
    #[must_use]
    pub fn get_crypto(&self) -> &(dyn Crypto + Send) {
        &*self.crypto
    }

    /// Gets the repo.
    ///
    /// # Errors
    /// If creating a `git2` repository fails.
    pub fn repo(&self) -> Result<git2::Repository> {
        Ok(git2::Repository::open(&self.root)?)
    }

    fn verify_gpg_id_files(&self) -> Result<SignatureStatus> {
        let mut result = SignatureStatus::Good;
        for gpg_id_file in self.recipients_files()? {
            let mut gpg_id_sig_file = self.root.clone();
            gpg_id_sig_file.push(".gpg-id.sig");

            let gpg_id = fs::read(gpg_id_file)?;
            let Ok(gpg_id_sig) = fs::read(gpg_id_sig_file) else {
                return Err(Error::from(
                    "problem reading .gpg-id.sig, and strict signature checking was asked for",
                ));
            };

            match self
                .crypto
                .verify_sign(&gpg_id, &gpg_id_sig, &self.valid_gpg_signing_keys)
            {
                Ok(r) => match r {
                    SignatureStatus::Good => {}
                    SignatureStatus::AlmostGood => result = SignatureStatus::AlmostGood,
                    SignatureStatus::Bad => return Ok(SignatureStatus::Bad),
                },
                Err(VerificationError::InfrastructureError(message)) => {
                    return Err(Error::from(message));
                }
                Err(VerificationError::SignatureFromWrongRecipient) => {
                    return Err(Error::from(
                        "the .gpg-id file wasn't signed by one of the keys specified in the environmental variable PASSWORD_STORE_SIGNING_KEY",
                    ));
                }
                Err(VerificationError::BadSignature) => {
                    return Err(Error::from("Bad signature for .gpg-id file"));
                }
                Err(VerificationError::MissingSignatures) => {
                    return Err(Error::from(
                        "Missing signature for .gpg-id file, and PASSWORD_STORE_SIGNING_KEY specified",
                    ));
                }
                Err(VerificationError::TooManySignatures) => {
                    return Err(Error::from(
                        "Signature for .gpg-id file contained more than one signature, something is fishy",
                    ));
                }
            }
        }
        Ok(result)
    }

    fn verify_gpg_id_file_for_path(&self, path: &Path) -> Result<SignatureStatus> {
        let gpg_id_file = self.recipients_file_for_dir(path)?;
        let gpg_id_sig_file = {
            let mut sig = gpg_id_file.clone();
            sig.pop();
            sig.join(".gpg-id.sig")
        };

        let gpg_id = fs::read(gpg_id_file)?;
        let Ok(gpg_id_sig) = fs::read(gpg_id_sig_file) else {
            return Err(Error::from(
                "problem reading .gpg-id.sig, and strict signature checking was asked for",
            ));
        };

        match self
            .crypto
            .verify_sign(&gpg_id, &gpg_id_sig, &self.valid_gpg_signing_keys)
        {
            Ok(r) => Ok(r),
            Err(VerificationError::InfrastructureError(message)) => Err(Error::from(message)),
            Err(VerificationError::SignatureFromWrongRecipient) => Err(Error::from(
                "the .gpg-id file wasn't signed by one of the keys specified in the environmental variable PASSWORD_STORE_SIGNING_KEY",
            )),
            Err(VerificationError::BadSignature) => {
                Err(Error::from("Bad signature for .gpg-id file"))
            }
            Err(VerificationError::MissingSignatures) => Err(Error::from(
                "Missing signature for .gpg-id file, and PASSWORD_STORE_SIGNING_KEY specified",
            )),
            Err(VerificationError::TooManySignatures) => Err(Error::from(
                "Signature for .gpg-id file contained more than one signature, something is fishy",
            )),
        }
    }

    /// Creates a new password file in the store.
    /// # Errors
    /// Returns an `Err` if the path points to a file outside the password store or the file already exists.
    pub fn new_password_file(&mut self, path_end: &str, content: &str) -> Result<PasswordEntry> {
        let mut path = self.root.clone();

        let c_path = fs::canonicalize(path.as_path())?;

        let path_iter = &mut path_end.split('/').peekable();

        while let Some(p) = path_iter.next() {
            if path_iter.peek().is_some() {
                path.push(p);
                let c_file_res = fs::canonicalize(path.as_path());
                if let Ok(c_file) = c_file_res
                    && !c_file.starts_with(c_path.as_path())
                {
                    return Err(Error::from(
                        "trying to write outside of password store directory",
                    ));
                }
                if !path.exists() {
                    fs::create_dir(&path)?;
                }
            } else {
                path.push(format!("{p}.gpg"));
            }
        }

        if path.exists() {
            return Err(Error::from("file already exist"));
        }

        match self.new_password_file_internal(&path, path_end, content) {
            Ok(pe) => Ok(pe),
            Err(err) => {
                // try to remove the file we created, as cleanup
                let _ = fs::remove_file(path);

                // but always return the original error
                Err(err)
            }
        }
    }

    fn new_password_file_internal(
        &mut self,
        path: &Path,
        path_end: &str,
        content: &str,
    ) -> Result<PasswordEntry> {
        let mut file = File::create(path)?;

        if !self.valid_gpg_signing_keys.is_empty() {
            self.verify_gpg_id_files()?;
        }

        let recipients = self.recipients_for_path(path)?;
        let output = self.crypto.encrypt_string(content, &recipients)?;

        if let Err(why) = file.write_all(&output) {
            return Err(Error::from(why));
        }
        match self.repo() {
            Err(_) => {
                self.passwords.push(PasswordEntry::load_from_filesystem(
                    &self.root,
                    &append_extension(PathBuf::from(path_end), ".gpg"),
                ));
                Ok(PasswordEntry::load_from_filesystem(
                    &self.root,
                    &append_extension(PathBuf::from(path_end), ".gpg"),
                ))
            }
            Ok(repo) => {
                let message = format!("Add password for {path_end} using ripasso");

                add_and_commit_internal(
                    &repo,
                    &[append_extension(PathBuf::from(path_end), ".gpg")],
                    &message,
                    self.crypto.as_ref(),
                )?;

                self.passwords
                    .push(PasswordEntry::load_from_git(&self.root, path, &repo, self));

                Ok(PasswordEntry::load_from_git(&self.root, path, &repo, self))
            }
        }
    }

    /// loads the list of passwords from disk again
    /// # Errors
    /// Returns an error if any of the passwords contain non-utf8 bytes
    pub fn reload_password_list(&mut self) -> Result<()> {
        let mut new_passwords = self.all_passwords()?;

        self.passwords.clear();

        self.passwords.append(&mut new_passwords);

        Ok(())
    }

    /// checks if there is a username configured in git
    #[must_use]
    pub fn has_configured_username(&self) -> bool {
        if self.repo().is_err() {
            return true;
        }

        if let Ok(repo) = self.repo()
            && let Ok(config) = repo.config()
        {
            let user_name = config.get_string("user.name");
            if user_name.is_ok() {
                return true;
            }
        }

        match git2::Config::open_default() {
            Err(_) => false,
            Ok(config) => config.get_string("user.name").is_ok(),
        }
    }

    /// Read the password store directory and return a list of all the password files.
    /// # Errors
    /// Returns an error if any of the passwords contain non-utf8 bytes
    pub fn all_passwords(&self) -> Result<Vec<PasswordEntry>> {
        let mut passwords = vec![];
        let repo = self.repo();

        // Not a git repository
        if repo.is_err() {
            let password_path_glob = self.root.join("**/*.gpg");
            let existing_iter = glob::glob(&password_path_glob.to_string_lossy())?;

            for existing_file in existing_iter {
                let relpath = existing_file?.strip_prefix(&self.root)?.to_path_buf();
                passwords.push(PasswordEntry::load_from_filesystem(&self.root, &relpath));
            }

            return Ok(passwords);
        }

        let repo = repo?;

        // First, collect all files we need to find the first commit for
        let password_path_glob = self.root.join("**/*.gpg");
        let existing_iter = glob::glob(&password_path_glob.to_string_lossy())?;
        let mut files_to_find: Vec<PathWithNormalization> = vec![];
        for existing_file in existing_iter {
            files_to_find.push(PathWithNormalization::new(
                existing_file?.strip_prefix(&self.root)?.to_path_buf(),
            ));
        }

        if files_to_find.is_empty() {
            return Ok(vec![]);
        }

        // Walk through all commits in reverse order, if the commit contains
        // the file, mark it
        let mut walk = repo.revwalk()?;
        walk.push(repo.head()?.target().ok_or("missing Oid on head")?)?;
        let mut last_tree = repo
            .find_commit(repo.head()?.target().ok_or("missing Oid on head")?)?
            .tree()?;
        let mut last_commit = repo.head()?.peel_to_commit()?;
        for rev in walk {
            if rev.is_err() {
                continue;
            }
            let oid = rev?;

            let commit = repo.find_commit(oid)?;
            let tree = commit.tree()?;

            let diff = repo.diff_tree_to_tree(Some(&last_tree), Some(&tree), None)?;

            diff.foreach(
                &mut |delta: git2::DiffDelta, _f: f32| {
                    if let Some(found) = delta.new_file().path() {
                        let found = PathWithNormalization::new(found.to_path_buf());
                        files_to_find.retain(|target| {
                            push_password_if_match(
                                target,
                                &found,
                                &commit,
                                &repo,
                                &mut passwords,
                                &oid,
                                self,
                            )
                        });
                    }
                    true
                },
                None,
                None,
                None,
            )?;

            last_tree = tree;
            last_commit = commit;
        }

        // When we have checked all the diffs, we also need to consider what
        // files was checked in to the first commit
        last_tree.walk(git2::TreeWalkMode::PreOrder, |path, entry| {
            if let Ok(entry_name) = entry.name() {
                let found = PathWithNormalization::new(Path::new(path).join(entry_name));
                files_to_find.retain(|target| {
                    push_password_if_match(
                        target,
                        &found,
                        &last_commit,
                        &repo,
                        &mut passwords,
                        &last_commit.id(),
                        self,
                    )
                });
            }
            git2::TreeWalkResult::Ok
        })?;

        // If there are any files we couldn't find, add them to the list anyway
        for not_found in files_to_find {
            passwords.push(PasswordEntry::new(
                &self.root,
                &not_found.relpath,
                Err(Error::from("")),
                Err(Error::from("")),
                Err(Error::from("")),
                RepositoryStatus::NotInRepo,
            ));
        }

        Ok(passwords)
    }

    /// Return a list of all the Recipients in the `$PASSWORD_STORE_DIR/.gpg-id` file.
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file should be verified and it can't be
    pub fn all_recipients(&self) -> Result<Vec<Recipient>> {
        if !self.valid_gpg_signing_keys.is_empty() {
            self.verify_gpg_id_files()?;
        }

        let mut recipients = vec![];
        for file in self.recipients_files()? {
            for r in Recipient::all_recipients(&file, self.crypto.as_ref())? {
                if !recipients.contains(&r) {
                    recipients.push(r);
                }
            }
        }
        Ok(recipients)
    }

    /// Return a list of all the Recipients in the `.gpg-id` file that is the
    /// closest parent to `path`.
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file should be verified and it can't be
    pub fn recipients_for_path(&self, path: &Path) -> Result<Vec<Recipient>> {
        if !self.valid_gpg_signing_keys.is_empty() {
            self.verify_gpg_id_file_for_path(path)?;
        }

        Recipient::all_recipients(&self.recipients_file_for_dir(path)?, self.crypto.as_ref())
    }

    fn recipients_file_for_dir(&self, path: &Path) -> Result<PathBuf> {
        let mut new_dir = fs::canonicalize(self.root.join(path))?;

        let root = fs::canonicalize(&self.root)?;

        if !new_dir.starts_with(&root) {
            return Err(Error::from("path traversal is not allowed"));
        }

        while new_dir.starts_with(&root) {
            let f = new_dir.join(".gpg-id");

            if f.exists() {
                return Ok(f);
            }
            new_dir.pop();
        }

        Err(Error::from("No .gpg-id file found"))
    }

    fn visit_dirs(dir: &Path, result: &mut Vec<PathBuf>) -> Result<()> {
        if dir.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    Self::visit_dirs(&path, result)?;
                } else if entry.file_name() == ".gpg-id" {
                    result.push(entry.path());
                }
            }
        }
        Ok(())
    }

    fn recipients_files(&self) -> Result<Vec<PathBuf>> {
        let mut results = vec![];
        Self::visit_dirs(&self.root, &mut results)?;
        Ok(results)
    }

    fn remove_recipient_inner(&self, r: &Recipient, path: &Path) -> Result<()> {
        Recipient::remove_recipient_from_file(
            r,
            &self.recipients_file_for_dir(path)?,
            &self.root,
            &self.valid_gpg_signing_keys,
            self.crypto.as_ref(),
        )?;
        self.reencrypt_all_password_entries()
    }

    /// Removes a key from the `.gpg-id` file and re-encrypts all the passwords
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file can't be verified when it should
    /// or if the recipient is the last one.
    pub fn remove_recipient(&self, r: &Recipient, path: &Path) -> Result<()> {
        let gpg_id_file = &self.recipients_file_for_dir(path)?;
        let gpg_id_file_content = fs::read_to_string(gpg_id_file)?;

        let res = self.remove_recipient_inner(r, path);

        if res.is_err() {
            fs::write(gpg_id_file, gpg_id_file_content)?;
        }
        res
    }

    /// Adds a key to the `.gpg-id` file in the path directory and re-encrypts all the passwords
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file can't be verified when it should or there is some problem with
    /// the encryption.
    pub fn add_recipient(&mut self, r: &Recipient, path: &Path, config_path: &Path) -> Result<()> {
        if !self.crypto.is_key_in_keyring(r)? {
            self.crypto.pull_keys(&[r], config_path)?;
        }
        if !self.crypto.is_key_in_keyring(r)? {
            return Err(Error::from(
                "Key isn't in keyring and couldn't be downloaded from keyservers",
            ));
        }

        let dir = self.root.join(path);
        if !dir.exists() {
            return Err(Error::from("path doesn't exist"));
        }
        let dir = fs::canonicalize(self.root.join(path))?;
        let root = fs::canonicalize(&self.root)?;

        if !dir.starts_with(root) {
            return Err(Error::from("path traversal not allowed"));
        }
        if !dir.join(".gpg-id").exists() {
            File::create(dir.join(".gpg-id"))?;
        }

        Recipient::add_recipient_to_file(
            r,
            &self.recipients_file_for_dir(path)?,
            &self.valid_gpg_signing_keys,
            self.crypto.as_ref(),
        )?;
        self.reencrypt_all_password_entries()
    }

    /// Reencrypt all the entries in the store, for example when a new collaborator is added
    /// to the team.
    /// # Errors
    /// Returns an `Err` if the `.gpg-id` file can't be verified when it should or there is some problem with
    /// the encryption.
    fn reencrypt_all_password_entries(&self) -> Result<()> {
        let mut names: Vec<PathBuf> = Vec::new();
        for entry in self.all_passwords()? {
            let mut secret = entry.secret(self)?;
            entry.update_internal(&secret, self)?;
            secret.zeroize();
            names.push(append_extension(PathBuf::from(&entry.name), ".gpg"));
        }
        names.push(PathBuf::from(".gpg-id"));

        if self.repo().is_err() {
            return Ok(());
        }

        let keys = self
            .all_recipients()?
            .into_iter()
            .fold(String::new(), |mut acc, r| {
                use std::fmt::Write;
                let _ = write!(acc, ", 0x{}", r.key_id);
                acc
            });

        let message = format!("Reencrypt password store with new GPG ids {keys}");

        self.add_and_commit(&names, &message)?;

        Ok(())
    }

    /// Add a file to the store, and commit it to the supplied git repository.
    /// # Errors
    /// Returns an `Err` if there is any problems with git.
    pub fn add_and_commit(&self, paths: &[PathBuf], message: &str) -> Result<git2::Oid> {
        let repo = self.repo();
        if repo.is_err() {
            return Err(Error::from("must have a repository"));
        }
        let repo = repo?;

        let mut index = repo.index()?;
        for path in paths {
            index.add_path(path)?;
        }
        let oid = index.write_tree()?;
        let signature = repo.signature()?;
        let parent_commit_res = find_last_commit(&repo);
        let mut parents = vec![];
        let parent_commit;
        if parent_commit_res.is_ok() {
            parent_commit = parent_commit_res?;
            parents.push(&parent_commit);
        }
        let tree = repo.find_tree(oid)?;

        let oid = commit(
            &repo,
            &signature,
            message,
            &tree,
            &parents,
            self.crypto.as_ref(),
        )?;
        let obj = repo.find_object(oid, None)?;
        repo.reset(&obj, git2::ResetType::Hard, None)?;

        Ok(oid)
    }

    ///Renames a password file to a new name
    ///returns the index in the password vec of the renamed `PasswordEntry`
    /// # Errors
    /// Returns an `Err` if the file is missing, or the target already exists.
    pub fn rename_file(&mut self, old_name: &str, new_name: &str) -> Result<usize> {
        if new_name.starts_with('/') || new_name.contains("..") {
            return Err(Error::from("directory traversal not allowed"));
        }

        let mut old_path = self.root.clone();
        old_path.push(PathBuf::from(old_name));
        let old_path = append_extension(old_path, ".gpg");
        let mut new_path = self.root.clone();
        new_path.push(PathBuf::from(new_name));
        let new_path = append_extension(new_path, ".gpg");

        if !old_path.exists() {
            return Err(Error::from("source file is missing"));
        }

        if new_path.exists() {
            return Err(Error::from("can't target file already exists"));
        }

        let mut new_path_dir = new_path.clone();
        new_path_dir.pop();
        create_dir_all(&new_path_dir)?;

        let mut file = File::create(&new_path)?;
        let mut secret = self.crypto.decrypt_string(&fs::read(&old_path)?)?;
        let new_recipients = Recipient::all_recipients(
            &self.recipients_file_for_dir(&new_path)?,
            self.crypto.as_ref(),
        )?;
        file.write_all(&self.crypto.encrypt_string(&secret, &new_recipients)?)?;
        secret.zeroize();
        fs::remove_file(&old_path)?;

        if self.repo().is_ok() {
            let old_file_name = append_extension(PathBuf::from(old_name), ".gpg");
            let new_file_name = append_extension(PathBuf::from(new_name), ".gpg");
            move_and_commit(self, &old_file_name, &new_file_name, "moved file")?;
        }

        let passwords = &mut self.passwords;
        let mut index = usize::MAX;
        for (i, entry) in passwords.iter().enumerate() {
            if entry.name == old_name {
                index = i;
            }
        }
        if index != usize::MAX {
            let old_entry = passwords.swap_remove(index);
            let relpath = new_path.strip_prefix(&self.root)?.to_path_buf();
            let new_entry = PasswordEntry::with_new_name(old_entry, &self.root, &relpath);
            passwords.push(new_entry);
        }

        Ok(passwords.len() - 1)
    }

    /// Creates a `Recipient` their `key_id`.
    /// # Errors
    /// Returns an `Err` if there is anything wrong with the `Recipient`
    pub fn recipient_from(
        &self,
        key_id: &str,
        pre_comment: &[String],
        post_comment: Option<String>,
    ) -> Result<Recipient> {
        Recipient::from(key_id, pre_comment, post_comment, self.crypto.as_ref())
    }
}

/// Return all `Recipient` across all different stores in the list.
/// # Errors
/// Returns an `Err` if there is a problem locking the mutex
pub fn all_recipients_from_stores(
    stores: &Arc<Mutex<Vec<Arc<Mutex<PasswordStore>>>>>,
) -> Result<Vec<Recipient>> {
    let all_recipients: Vec<Recipient> = {
        let mut ar: HashMap<String, Recipient> = HashMap::new();
        let stores = stores
            .lock()
            .map_err(|_e| Error::from("problem locking the mutex"))?;
        for store in stores.iter() {
            let store = store
                .lock()
                .map_err(|_e| Error::from("problem locking the mutex"))?;
            for recipient in store.all_recipients()? {
                let key = match recipient.fingerprint.as_ref() {
                    None => recipient.key_id.clone(),
                    Some(fingerprint) => hex::encode_upper(fingerprint),
                };
                ar.insert(key, recipient);
            }
        }
        ar.into_values().collect()
    };

    Ok(all_recipients)
}

/// Describes one log line in the history of a file
#[non_exhaustive]
pub struct GitLogLine {
    /// the git commit message
    pub message: String,
    /// the timestamp of the commit
    pub commit_time: DateTime<Local>,
    /// the commit signature status
    pub signature_status: Option<SignatureStatus>,
}

impl GitLogLine {
    /// creates a `GitLogLine`
    #[must_use]
    pub fn new(
        message: String,
        commit_time: DateTime<Local>,
        signature_status: Option<SignatureStatus>,
    ) -> Self {
        Self {
            message,
            commit_time,
            signature_status,
        }
    }
}

/// The state of a password, in the context of git
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RepositoryStatus {
    /// The password is in git
    InRepo,
    /// The password isn't in git
    NotInRepo,
    /// The passwordstore isn't backed by a git repo
    #[default]
    NoRepo,
}

/// One password in the password store
#[derive(Clone, Debug, Default)]
pub struct PasswordEntry {
    /// Name of the entry, (from relative path to password)
    pub name: String,
    /// Absolute path to the password file
    pub path: PathBuf,
    /// if we have a git repo, then commit time
    pub updated: Option<DateTime<Local>>,
    /// if we have a git repo, then the name of the committer
    pub committed_by: Option<String>,
    /// if we have a git repo, and the commit was signed
    pub signature_status: Option<SignatureStatus>,
    /// describes if the file is in a repository or not
    pub is_in_git: RepositoryStatus,
}

fn to_name(relpath: &Path) -> String {
    let mut s = relpath.to_string_lossy().to_string();
    if relpath
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gpg"))
    {
        s.truncate(s.len() - 4);
        s
    } else {
        s
    }
}

impl PasswordEntry {
    /// constructs a `PasswordEntry` from the supplied parts
    #[must_use]
    pub fn new(
        base: &Path,    // Root of the password directory
        relpath: &Path, // Relative path to the password.
        update_time: Result<DateTime<Local>>,
        committed_by: Result<String>,
        signature_status: Result<SignatureStatus>,
        is_in_git: RepositoryStatus,
    ) -> Self {
        Self {
            name: to_name(relpath),
            path: base.join(relpath),
            updated: update_time.ok(),
            committed_by: committed_by.ok(),
            signature_status: signature_status.ok(),
            is_in_git,
        }
    }

    /// Consumes an `PasswordEntry`, and returns a new one with a new name
    #[must_use]
    pub fn with_new_name(old: Self, base: &Path, relpath: &Path) -> Self {
        Self {
            name: to_name(relpath),
            path: base.join(relpath),
            updated: old.updated,
            committed_by: old.committed_by,
            signature_status: old.signature_status,
            is_in_git: old.is_in_git,
        }
    }

    /// creates a `PasswordEntry` by running git blame on the specified path
    ///
    /// # Panics
    /// If `path` doesn't have `base` as a prefix.
    #[must_use]
    pub fn load_from_git(
        base: &Path,
        path: &Path,
        repo: &git2::Repository,
        store: &PasswordStore,
    ) -> Self {
        let (update_time, committed_by, signature_status) =
            read_git_meta_data(base, path, repo, store);

        let relpath = path
            .strip_prefix(base)
            .expect("base was not a prefix of path")
            .to_path_buf();
        Self::new(
            base,
            &relpath,
            update_time,
            committed_by,
            signature_status,
            RepositoryStatus::InRepo,
        )
    }

    /// creates a `PasswordEntry` based on data in the filesystem
    #[must_use]
    pub fn load_from_filesystem(base: &Path, relpath: &Path) -> Self {
        Self {
            name: to_name(relpath),
            path: base.join(relpath),
            updated: None,
            committed_by: None,
            signature_status: None,
            is_in_git: RepositoryStatus::NoRepo,
        }
    }

    /// Decrypts and returns the full content of the `PasswordEntry`
    /// # Errors
    /// Returns an `Err` if the path is empty
    pub fn secret(&self, store: &PasswordStore) -> Result<String> {
        let s = fs::metadata(&self.path)?;
        if s.len() == 0 {
            return Err(Error::from("empty password file"));
        }

        let content = fs::read(&self.path)?;
        store.crypto.decrypt_string(&content)
    }

    /// Decrypts and returns the first line of the `PasswordEntry`
    /// # Errors
    /// Returns an `Err` if the decryption fails
    pub fn password(&self, store: &PasswordStore) -> Result<String> {
        let mut secret = self.secret(store)?;
        let password: String = secret.split('\n').take(1).collect();
        secret.zeroize();
        Ok(password)
    }

    /// decrypts and returns a TOTP code if the entry contains an otpauth:// url
    /// # Errors
    /// Returns an `Err` if the code generation fails
    pub fn mfa(&self, store: &PasswordStore) -> Result<String> {
        let mut secret = self.secret(store)?;

        if let Some(start_pos) = secret.find("otpauth://") {
            let end_pos = {
                let mut end_pos = secret.len();
                for (pos, c) in secret.chars().skip(start_pos).enumerate() {
                    if c.is_whitespace() {
                        end_pos = pos + start_pos;
                        break;
                    }
                }
                end_pos
            };
            // Use unchecked for sites like Discord, GitHub that still use 80
            // bit secrets. https://github.com/constantoine/totp-rs/issues/46
            let totp = Totp::from_url_unchecked(&secret[start_pos..end_pos])?;
            secret.zeroize();
            Ok(totp.generate_current().to_string())
        } else {
            secret.zeroize();
            Err(Error::from("No otpauth:// url in secret"))
        }
    }

    /// All calls to this function must be followed by `secret.zeroize()`
    fn update_internal(&self, secret: &str, store: &PasswordStore) -> Result<()> {
        if !store.valid_gpg_signing_keys.is_empty() {
            store.verify_gpg_id_files()?;
        }

        let recipients = store.recipients_for_path(&self.path)?;
        let ciphertext = store.crypto.encrypt_string(secret, &recipients)?;

        let mut output = File::create(&self.path)?;
        output.write_all(&ciphertext)?;
        Ok(())
    }

    /// Updates the password store entry with new content, and commits those to git if a repository
    /// is supplied.
    /// # Errors
    /// Returns an `Err` if the update fails.
    pub fn update(&self, mut secret: String, store: &PasswordStore) -> Result<()> {
        self.update_internal(&secret, store)?;
        secret.zeroize();

        if store.repo().is_err() {
            return Ok(());
        }

        let message = format!("Edit password for {} using ripasso", self.name);

        store.add_and_commit(
            &[append_extension(PathBuf::from(&self.name), ".gpg")],
            &message,
        )?;

        Ok(())
    }

    /// Removes this entry from the filesystem and commit that to git if a repository is supplied.
    /// # Errors
    /// Returns an `Err` if the remove fails.
    pub fn delete_file(&self, store: &PasswordStore) -> Result<()> {
        fs::remove_file(&self.path)?;

        if store.repo().is_err() {
            return Ok(());
        }
        let message = format!("Removed password file for {} using ripasso", self.name);

        remove_and_commit(
            store,
            &[append_extension(PathBuf::from(&self.name), ".gpg")],
            &message,
        )?;
        Ok(())
    }

    /// Returns a list of log lines for the password, one line for each commit that have changed
    /// that password in some way
    /// # Errors
    /// Returns an `Err` if any of the git operation fails.
    pub fn get_history(&self, store: &PasswordStore) -> Result<Vec<GitLogLine>> {
        let repo = {
            let repo_res = store.repo();
            if repo_res.is_err() {
                return Ok(vec![]);
            }
            repo_res?
        };

        let mut revwalk = repo.revwalk()?;

        revwalk.set_sorting(git2::Sort::REVERSE)?;
        revwalk.set_sorting(git2::Sort::TIME)?;

        revwalk.push_head()?;

        let p = self.path.strip_prefix(&store.root)?;
        let ps = git2::Pathspec::new(vec![&p])?;

        let mut diffopts = git2::DiffOptions::new();
        let diffopts = diffopts.pathspec(p)?;

        let walk_res: Vec<GitLogLine> = revwalk
            .filter_map(|id| {
                if let Ok(oid) = id {
                    if let Ok(commit) = repo.find_commit(oid) {
                        if commit.parents().len() == 0 {
                            if let Ok(tree) = commit.tree() {
                                let flags = git2::PathspecFlags::NO_MATCH_ERROR;
                                ps.match_tree(&tree, flags).ok()?;
                            } else {
                                return None;
                            }
                        } else {
                            let m = commit.parents().all(|parent| {
                                match_with_parent(&repo, &commit, &parent, diffopts)
                                    .unwrap_or(false)
                            });
                            if !m {
                                return None;
                            }
                        }

                        let time = commit.time();
                        let dt = to_result(Local.timestamp_opt(time.seconds(), 0)).ok()?;

                        let signature_status = verify_git_signature(&repo, &oid, store);
                        Some(GitLogLine::new(
                            commit.message().unwrap_or("<no message>").to_owned(),
                            dt,
                            signature_status.ok(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect();

        Ok(walk_res)
    }
}

/// Import the `key_ids` from the signature file from a keyserver.
///
/// # Errors
/// Returns an `Err` if the download fails
pub fn pgp_pull(store: &mut PasswordStore, config_path: &Path) -> Result<String> {
    let recipients = store.all_recipients()?;
    let recipients_refs: Vec<&Recipient> = recipients.iter().collect();

    let result = store.crypto.pull_keys(&recipients_refs, config_path)?;

    Ok(result)
}

/// Import a key from a string.
/// # Errors
/// Returns an `Err` if the import fails
pub fn pgp_import(store: &mut PasswordStore, text: &str, config_path: &Path) -> Result<String> {
    store.crypto.import_key(text, config_path)
}

fn search_normalized(s: &str) -> String {
    s.to_lowercase()
}

/// Returns `true` if the entry name `s` matches the search query `q`.
///
/// Matching is a case-insensitive substring test. This is the one place the rule
/// is defined, so that every frontend searches identically.
#[must_use]
pub fn search_matches(s: &str, q: &str) -> bool {
    search_normalized(s)
        .as_str()
        .contains(search_normalized(q).as_str())
}

/// Return a list of all passwords whose name contains `query`.
#[must_use]
pub fn search(store: &PasswordStore, query: &str) -> Vec<PasswordEntry> {
    let passwords = &store.passwords;
    let matching = passwords.iter().filter(|p| search_matches(&p.name, query));
    matching.cloned().collect()
}

/// Determine password directory.
///
/// # Errors
/// If the home directory doesn't exist.
pub fn password_dir(password_store_dir: Option<&Path>, home: Option<&Path>) -> Result<PathBuf> {
    let pass_home = password_dir_raw(password_store_dir, home);
    if !pass_home.exists() {
        return Err(Error::from("failed to locate password directory"));
    }
    Ok(pass_home)
}

/// Determine password directory.
#[must_use]
pub fn password_dir_raw(password_store_dir: Option<&Path>, home: Option<&Path>) -> PathBuf {
    // If a directory is provided via env var, use it
    match password_store_dir {
        Some(p) => p.to_path_buf(),
        None => match home {
            Some(h) => h.join(".password-store"),
            None => PathBuf::new().join(".password-store"),
        },
    }
}

fn home_exists(home: Option<&Path>, settings: &Config) -> bool {
    if home.is_none() {
        return false;
    }
    let home = home.as_ref().unwrap();

    let default_password_store_dir = home.join(".password-store");
    if !default_password_store_dir.exists() {
        return false;
    }
    if !default_password_store_dir.is_dir() {
        return false;
    }

    let stores_res = settings.get("stores");
    if let Ok(stores) = stores_res {
        let stores: HashMap<String, config::Value> = stores;

        for store_name in stores.keys() {
            let store: HashMap<String, config::Value> =
                stores[store_name].clone().into_table().unwrap();

            let password_store_dir_opt = store.get("path");
            if let Some(p) = password_store_dir_opt {
                let p_path = PathBuf::from(p.clone().into_string().unwrap());
                let c1 = fs::canonicalize(default_password_store_dir.clone());
                let c2 = fs::canonicalize(p_path);
                if c1.is_ok() && c2.is_ok() && c1.unwrap() == c2.unwrap() {
                    return false;
                }
            }
        }
    }

    true
}

fn env_var_exists(store_dir: Option<&str>, signing_keys: Option<&str>) -> bool {
    store_dir.is_some() || signing_keys.is_some()
}

fn settings_file_exists(home: Option<&Path>, xdg_config_home: Option<&Path>) -> bool {
    if home.is_none() {
        return false;
    }
    let home = home.as_ref().unwrap();

    let xdg_config_file = match xdg_config_home.as_ref() {
        Some(p) => p.join("ripasso/settings.toml"),
        None => home.join(".config/ripasso/settings.toml"),
    };

    let xdg_config_file_dir = Path::new(&xdg_config_file);
    if xdg_config_file_dir.exists() {
        return fs::metadata(xdg_config_file_dir).is_ok_and(|config_file| config_file.len() != 0);
    }

    false
}

fn home_settings(home: Option<&Path>) -> Result<Config> {
    let mut default_store = HashMap::new();

    let home = home.as_ref().ok_or("no home directory set")?;

    default_store.insert(
        "path".to_owned(),
        home.join(".password-store/").to_string_lossy().to_string(),
    );

    let mut stores_map = HashMap::new();
    stores_map.insert("default".to_owned(), default_store);

    let mut new_settings = config::ConfigBuilder::default();
    new_settings = new_settings.set_default("stores", stores_map)?;

    Ok(config::ConfigBuilder::<config::builder::DefaultState>::build(new_settings)?)
}

fn var_settings(store_dir: Option<&str>, signing_keys: Option<&str>) -> Result<Config> {
    let mut default_store = HashMap::new();

    if let Some(dir) = store_dir {
        if dir.ends_with('/') {
            default_store.insert("path".to_owned(), dir.to_owned());
        } else {
            default_store.insert("path".to_owned(), format!("{dir}/"));
        }
    }
    // An unset variable leaves the signing keys of the config file in place, so that pointing
    // ripasso at a store with PASSWORD_STORE_DIR doesn't silently turn off the verification.
    // Turning it off is done explicitly, by setting the variable to an empty value.
    if let Some(keys) = signing_keys {
        if keys.trim().is_empty() {
            default_store.insert("valid_signing_keys".to_owned(), "-1".to_owned());
        } else {
            default_store.insert("valid_signing_keys".to_owned(), keys.to_owned());
        }
    }

    let mut stores_map = HashMap::new();
    stores_map.insert("default".to_owned(), default_store);

    let mut new_settings = config::ConfigBuilder::default();
    new_settings = new_settings.set_default("stores", stores_map)?;

    Ok(config::ConfigBuilder::<config::builder::DefaultState>::build(new_settings)?)
}

fn xdg_config_file_location(
    home: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Result<PathBuf> {
    match xdg_config_home {
        Some(p) => Ok(p.join("ripasso/settings.toml")),
        None => {
            if let Some(h) = home {
                Ok(h.join(".config/ripasso/settings.toml"))
            } else {
                Err(Error::from("no home directory"))
            }
        }
    }
}

fn file_settings(
    xdg_config_file: &Path,
) -> config::File<config::FileSourceFile, config::FileFormat> {
    config::File::from(xdg_config_file.to_path_buf())
}

fn append_extension(path: PathBuf, extension: &str) -> PathBuf {
    let mut str = path.into_os_string();
    str.push(extension);
    PathBuf::from(str)
}

/// reads ripassos config file, in `$XDG_CONFIG_HOME/ripasso/settings.toml`
///
/// # Errors
/// Fails if there is io problems.
pub fn read_config(
    store_dir: Option<&str>,
    signing_keys: Option<&str>,
    home: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Result<(Config, PathBuf)> {
    let mut settings = config::ConfigBuilder::default();
    let config_file_location = xdg_config_file_location(home, xdg_config_home)?;

    if settings_file_exists(home, xdg_config_home) {
        settings = config::ConfigBuilder::<config::builder::DefaultState>::add_source(
            settings,
            file_settings(&config_file_location),
        );
    }

    if home_exists(home, &settings.clone().build()?) {
        settings = settings.add_source(home_settings(home)?);
    }

    if env_var_exists(store_dir, signing_keys) {
        settings = settings.add_source(var_settings(store_dir, signing_keys)?);
    }

    Ok((settings.build()?, config_file_location))
}

/// The settings of one password store, one `[stores.<name>]` table in the config file.
///
/// This is the only definition of the names of the settings: the config file is both read and
/// written through this struct, so the two directions can't disagree on what a setting is called.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoreConfig {
    /// The root directory of the password store
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Comma separated fingerprints of the keys that are allowed to sign the .gpg-id file
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_signing_keys: Option<String>,
    /// A file with the style of the store, only used by the cursive frontend
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style_path: Option<PathBuf>,
    /// The pgp implementation to use for the store
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp: Option<CryptoImpl>,
    /// The name that ripasso used to write the `pgp` setting under. It's only read, never
    /// written, and `pgp` takes precedence if both are present.
    #[serde(default, skip_serializing)]
    pgp_implementation: Option<CryptoImpl>,
    /// The fingerprint of the users own key, required by the sequoia implementation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_fingerprint: Option<String>,
}

impl StoreConfig {
    /// The pgp implementation that the store is configured to use, gpg if nothing is configured.
    #[must_use]
    pub fn crypto_impl(&self) -> CryptoImpl {
        self.pgp.or(self.pgp_implementation).unwrap_or_default()
    }

    /// The configured signing keys. The value "-1" says that there are none, it's what an empty
    /// `PASSWORD_STORE_SIGNING_KEY` environmental variable is turned into.
    #[must_use]
    pub fn signing_keys(&self) -> Option<&str> {
        self.valid_signing_keys.as_deref().filter(|k| *k != "-1")
    }

    /// Opens the store that the settings describe. Returns `None` if the store doesn't have
    /// a path configured.
    ///
    /// # Errors
    /// Returns an `Err` if the store can't be constructed, for example because its directory
    /// is missing or a fingerprint can't be parsed.
    pub fn open(
        &self,
        store_name: &str,
        home: Option<&Path>,
        gnupg_home: Option<&Path>,
    ) -> Result<Option<PasswordStore>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };

        let own_fingerprint = self
            .own_fingerprint
            .as_deref()
            .map(str::parse::<Fingerprint>)
            .transpose()?;

        Ok(Some(PasswordStore::new(
            store_name,
            Some(path),
            self.signing_keys(),
            home,
            self.style_path.as_deref(),
            self.crypto_impl(),
            own_fingerprint.as_ref(),
            gnupg_home,
        )?))
    }
}

impl From<&PasswordStore> for StoreConfig {
    fn from(store: &PasswordStore) -> Self {
        let signing_keys = store.get_valid_gpg_signing_keys();

        Self {
            path: Some(store.get_store_path()),
            valid_signing_keys: if signing_keys.is_empty() {
                None
            } else {
                Some(
                    signing_keys
                        .iter()
                        .map(hex::encode_upper)
                        .collect::<Vec<String>>()
                        .join(","),
                )
            },
            style_path: store.get_style_file(),
            pgp: Some(store.crypto.implementation()),
            pgp_implementation: None,
            own_fingerprint: store.crypto.own_fingerprint().map(hex::encode_upper),
        }
    }
}

/// The content of the config file.
#[derive(serde::Serialize)]
struct Settings {
    stores: BTreeMap<String, StoreConfig>,
}

/// Reads the settings of the stores from a config that `read_config` have produced, sorted
/// by the name of the store. A store with settings that can't be understood is returned as an
/// `Err`, so that the caller can decide if that should stop the other stores from being used.
///
/// Returns `None` if the config doesn't contain any stores at all.
#[must_use]
pub fn store_configs(config: &Config) -> Option<Vec<(String, Result<StoreConfig>)>> {
    let stores: BTreeMap<String, config::Value> = config.get("stores").ok()?;

    Some(
        stores
            .into_iter()
            .map(|(name, value)| {
                let store_config = value.try_deserialize::<StoreConfig>().map_err(Error::from);
                (name, store_config)
            })
            .collect(),
    )
}

/// Save the config of the supplied stores into a file at `config_file_location`.
///
/// # Errors
/// Fails if there is io problems.
pub fn save_config(
    stores: &Arc<Mutex<Vec<Arc<Mutex<PasswordStore>>>>>,
    config_file_location: &Path,
) -> Result<()> {
    let mut settings = Settings {
        stores: BTreeMap::new(),
    };
    let stores_borrowed = stores
        .lock()
        .map_err(|_e| Error::from("problem locking the mutex"))?;
    for store in stores_borrowed.iter() {
        let store = store
            .lock()
            .map_err(|_e| Error::from("problem locking the mutex"))?;
        settings
            .stores
            .insert(store.get_name().to_owned(), StoreConfig::from(&*store));
    }

    let f = File::create(config_file_location)?;
    let mut f = std::io::BufWriter::new(f);
    f.write_all(toml::ser::to_string_pretty(&settings)?.as_bytes())?;

    Ok(())
}

#[cfg(test)]
#[path = "tests/pass.rs"]
mod pass_tests;
