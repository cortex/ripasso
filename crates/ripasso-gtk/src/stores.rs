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

//! Reading and validating the list of password stores from the config file.
//!
//! The logic here mirrors the cursive frontend so that one `settings.toml`
//! describes the same stores to both frontends.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, Mutex},
};

use ripasso::{
    crypto::{CryptoImpl, Fingerprint},
    pass::{Error, PasswordStore, Result},
};

/// The list of stores the user has configured.
///
/// This is the shape `ripasso::pass::save_config` expects.
pub type StoreList = Arc<Mutex<Vec<Arc<Mutex<PasswordStore>>>>>;

/// The store directory to use when nothing is configured.
///
/// This is `$HOME/.password-store`, the location `pass` itself uses and the one
/// the welcome dialog and the man page name. The cursive frontend spells its
/// fallback `.password_store`, with an underscore, which does not match the
/// library's own default; the GTK frontend deliberately uses the library's
/// definition so that the directory it offers to create is the one it later
/// looks in.
#[must_use]
pub fn default_store_dir(home: Option<&Path>) -> PathBuf {
    ripasso::pass::password_dir_raw(None, home)
}

/// Builds one store from its `[stores.<name>]` table.
///
/// # Errors
/// Returns an `Err` if the store can't be constructed, for example because its
/// directory is missing.
fn store_from_config(
    store_name: &str,
    store: &HashMap<String, config::Value>,
    home: Option<&Path>,
) -> Result<Option<PasswordStore>> {
    let Some(store_dir) = store.get("path") else {
        return Ok(None);
    };
    let password_store_dir = PathBuf::from(store_dir.clone().into_string()?);

    let valid_signing_keys = match store.get("valid_signing_keys") {
        Some(k) => match k.clone().into_string() {
            Err(_) => None,
            Ok(key) => {
                if key == "-1" {
                    None
                } else {
                    Some(key)
                }
            }
        },
        None => None,
    };

    let style_path_opt = match store.get("style_path") {
        Some(path) => match path.clone().into_string() {
            Ok(p) => Some(PathBuf::from(p)),
            Err(_err) => None,
        },
        None => None,
    };

    let pgp_impl = match store.get("pgp") {
        Some(pgp_str) => CryptoImpl::from_str(&pgp_str.clone().into_string()?),
        None => Ok(CryptoImpl::GpgMe),
    }?;

    let own_fingerprint = store
        .get("own_fingerprint")
        .map(|k| k.clone().into_string().map(|fp| Fingerprint::from_str(&fp)))
        .transpose()?
        .transpose()?;

    Ok(Some(PasswordStore::new(
        store_name,
        Some(&password_store_dir),
        valid_signing_keys.as_deref(),
        home,
        style_path_opt.as_deref(),
        pgp_impl,
        own_fingerprint.as_ref(),
    )?))
}

/// Builds the configured stores.
///
/// A store that fails to load is returned in the second element rather than
/// failing the whole load, so that one broken entry in `settings.toml` doesn't
/// keep the user out of their other stores (AC-35.4).
#[must_use]
pub fn get_stores(
    config: &config::Config,
    home: Option<&Path>,
) -> (Vec<PasswordStore>, Vec<(String, Error)>) {
    let mut final_stores: Vec<PasswordStore> = vec![];
    let mut failures: Vec<(String, Error)> = vec![];

    if let Ok(stores) = config.get::<HashMap<String, config::Value>>("stores") {
        let mut names: Vec<&String> = stores.keys().collect();
        names.sort();

        for store_name in names {
            let table = match stores[store_name].clone().into_table() {
                Ok(table) => table,
                Err(err) => {
                    failures.push((store_name.clone(), err.into()));
                    continue;
                }
            };

            match store_from_config(store_name, &table, home) {
                Ok(Some(store)) => final_stores.push(store),
                Ok(None) => {}
                Err(err) => failures.push((store_name.clone(), err)),
            }
        }
    } else if let Some(home) = home {
        let default_path = default_store_dir(Some(home));
        if default_path.exists() {
            match PasswordStore::new(
                "default",
                Some(&default_path),
                None,
                Some(home),
                None,
                CryptoImpl::GpgMe,
                None,
            ) {
                Ok(store) => final_stores.push(store),
                Err(err) => failures.push(("default".to_owned(), err)),
            }
        }
    }

    (final_stores, failures)
}

/// Validates the config for password stores.
///
/// Returns the list of paths that the new store wizard should be run for: a
/// configured store whose directory or `.gpg-id` file is missing, or the
/// default location when nothing is configured at all (REQ-26).
#[must_use]
pub fn validate_stores_config(settings: &config::Config, home: Option<&Path>) -> Vec<PathBuf> {
    let mut incomplete_stores: Vec<PathBuf> = vec![];

    let stores_res = settings.get("stores");
    if let Ok(stores) = stores_res {
        let stores: HashMap<String, config::Value> = stores;

        for store_name in stores.keys() {
            let Some(store) = stores.get(store_name) else {
                continue;
            };
            let Ok(store) = store.clone().into_table() else {
                continue;
            };
            let store: HashMap<String, config::Value> = store;

            if let Some(p) = store.get("path")
                && let Ok(path) = p.clone().into_string()
            {
                let p_path = PathBuf::from(&path);
                let gpg_id = p_path.join(".gpg-id");

                if !p_path.exists() || !gpg_id.exists() {
                    incomplete_stores.push(p_path);
                }
            }
        }
    } else if incomplete_stores.is_empty()
        && let Some(home) = home
    {
        incomplete_stores.push(default_store_dir(Some(home)));
    }

    incomplete_stores
}

/// Wraps the stores in the shared, lockable shape the library works with.
#[must_use]
pub fn to_store_list(stores: Vec<PasswordStore>) -> StoreList {
    Arc::new(Mutex::new(
        stores
            .into_iter()
            .map(|s| Arc::new(Mutex::new(s)))
            .collect(),
    ))
}
