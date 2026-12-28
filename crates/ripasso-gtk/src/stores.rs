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
    sync::{Arc, Mutex},
};

use ripasso::{
    crypto::CryptoImpl,
    pass::{Error, PasswordStore},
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

/// Builds the configured stores.
///
/// A store that fails to load is returned in the second element rather than
/// failing the whole load, so that one broken entry in `settings.toml` doesn't
/// keep the user out of their other stores (AC-35.4).
#[must_use]
pub fn get_stores(
    config: &config::Config,
    home: Option<&Path>,
    gnupg_home: Option<&Path>,
) -> (Vec<PasswordStore>, Vec<(String, Error)>) {
    let mut final_stores: Vec<PasswordStore> = vec![];
    let mut failures: Vec<(String, Error)> = vec![];

    if let Some(store_configs) = ripasso::pass::store_configs(config) {
        for (store_name, store_config) in store_configs {
            match store_config
                .and_then(|store_config| store_config.open(&store_name, home, gnupg_home))
            {
                Ok(Some(store)) => final_stores.push(store),
                Ok(None) => {}
                Err(err) => failures.push((store_name, err)),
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
