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

//! Resolution of the directories and environment variables Ripasso reads.
//!
//! The cursive frontend reads `PASSWORD_STORE_DIR`, `PASSWORD_STORE_SIGNING_KEY`,
//! `XDG_CONFIG_HOME` and `XDG_DATA_HOME`; this module gives the GTK frontend the
//! same behaviour (REQ-28).

use std::path::{Path, PathBuf};

use ripasso::pass::{Error, Result};

/// Every filesystem location the application derives from the environment.
#[derive(Clone, Debug, Default)]
pub struct Paths {
    /// `$HOME`, if set.
    pub home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`, defaulting to `$HOME/.config`.
    pub config_home: Option<PathBuf>,
    /// `$XDG_DATA_HOME`, defaulting to `$HOME/.local`.
    ///
    /// This is the directory PGP certificate operations use, matching the
    /// cursive frontend (REQ-20).
    pub data_home: Option<PathBuf>,
    /// `$GNUPGHOME`, if set. The sequoia pgp implementation finds gpg-agent there.
    pub gnupg_home: Option<PathBuf>,
    /// `$PASSWORD_STORE_DIR`, if set.
    pub store_dir: Option<String>,
    /// `$PASSWORD_STORE_SIGNING_KEY`, if set.
    pub signing_key: Option<String>,
}

impl Paths {
    /// Reads all the relevant environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let home = std::env::var("HOME").ok().map(PathBuf::from);

        let config_home = match std::env::var("XDG_CONFIG_HOME") {
            Ok(path) => Some(PathBuf::from(path)),
            Err(_) => home.as_ref().map(|h| h.join(".config")),
        };

        let data_home = match std::env::var("XDG_DATA_HOME") {
            Ok(path) => Some(PathBuf::from(path)),
            Err(_) => home.as_ref().map(|h| h.join(".local")),
        };

        // gnupg treats an empty value as if the variable isn't set
        let gnupg_home = std::env::var_os("GNUPGHOME")
            .filter(|gnupg_home| !gnupg_home.is_empty())
            .map(PathBuf::from);

        Self {
            home,
            config_home,
            data_home,
            gnupg_home,
            store_dir: std::env::var("PASSWORD_STORE_DIR").ok(),
            signing_key: std::env::var("PASSWORD_STORE_SIGNING_KEY").ok(),
        }
    }

    /// The directory PGP certificates are imported into.
    ///
    /// # Errors
    /// Returns an `Err` when neither `XDG_DATA_HOME` nor `HOME` is set.
    pub fn data_home(&self) -> Result<&Path> {
        self.data_home.as_deref().ok_or_else(|| {
            Error::from("neither XDG_DATA_HOME nor HOME is set, can't locate the data directory")
        })
    }

    /// Reads the Ripasso configuration file, honouring the environment overrides.
    ///
    /// # Errors
    /// Returns an `Err` if the configuration file can't be read or parsed.
    pub fn read_config(&self) -> Result<(config::Config, PathBuf)> {
        ripasso::pass::read_config(
            self.store_dir.as_deref(),
            self.signing_key.as_deref(),
            self.home.as_deref(),
            self.config_home.as_deref(),
        )
    }
}
