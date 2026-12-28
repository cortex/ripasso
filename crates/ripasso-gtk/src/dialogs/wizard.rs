//! The first-run wizard that creates a password store (REQ-26).
//!
//! The cursive frontend runs this before its main loop starts; the GTK
//! frontend shows it over the placeholder page, so declining simply leaves the
//! user in an empty window instead of terminating the application.

use std::path::{Path, PathBuf};

use gtk4::{glib::clone, prelude::*};
use libadwaita::{AlertDialog, ResponseAppearance, prelude::*};
use ripasso::{
    crypto::CryptoImpl,
    git::init_git_repo,
    pass::{Error, PasswordStore, password_dir_raw},
};

use crate::{
    dialogs::{FormDialog, field},
    tr,
    utils::ask_dialog,
    window::Window,
};

/// Starts the wizard for `path`, or for the default store location.
pub fn run(window: &Window, path: Option<PathBuf>) {
    let paths = window.paths();
    let target = path.unwrap_or_else(|| {
        password_dir_raw(
            paths.store_dir.as_deref().map(Path::new),
            paths.home.as_deref(),
        )
    });

    ask_dialog(
        window,
        tr("Init"),
        tr(
            "Welcome to Ripasso, it seems like you don't have a password store directory yet would you like to create it?\nIt's created in $HOME/.password-store or where the PASSWORD_STORE_DIR environmental variable points.",
        ),
        tr("Create"),
        clone!(
            #[weak]
            window,
            #[strong]
            target,
            #[upgrade_or_panic]
            move || ask_for_key_id(&window, &target)
        ),
    );
}

/// Step two: which PGP key should the store be encrypted to.
fn ask_for_key_id(window: &Window, target: &Path) {
    let form = FormDialog::new(tr("Create Password Store"), tr("Create"));

    let explanation = gtk4::Label::builder()
        .label(tr(
            "Ripasso uses GPG in order to encrypt the stored passwords.\nPlease enter your GPG key ID"
        ))
        .xalign(0.0)
        .wrap(true)
        .build();
    form.content.append(&explanation);

    let key_entry = gtk4::Entry::builder().activates_default(true).build();
    form.content.append(&field(tr("GPG Key ID"), &key_entry));

    let location = gtk4::Label::builder()
        .label(target.to_string_lossy().to_string())
        .xalign(0.0)
        .selectable(true)
        .css_classes(["dim-label"])
        .build();
    form.content.append(&field(tr("Directory"), &location));

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[weak]
        key_entry,
        #[strong(rename_to = target)]
        target.to_path_buf(),
        #[upgrade_or_panic]
        move |_| {
            let key_id = key_entry.text().to_string();
            if key_id.trim().is_empty() {
                window.error(&Error::from(tr("A GPG key ID is required")));
                return;
            }

            if let Err(err) = std::fs::create_dir_all(&target) {
                window.error(&Error::Io(err));
                return;
            }

            if let Err(err) = std::fs::write(target.join(".gpg-id"), key_id.trim()) {
                window.error(&Error::Io(err));
                return;
            }

            dialog.close();
            ask_for_git_repo(&window, &target);
        }
    ));

    form.present(window);
}

/// Step three: should the store be backed by git.
fn ask_for_git_repo(window: &Window, target: &Path) {
    let dialog = AlertDialog::builder()
        .heading(tr("Git Init"))
        .body(tr("Also create a git repository for the encrypted files?"))
        .build();
    dialog.add_response("no", tr("No"));
    dialog.add_response("create", tr("Create"));
    dialog.set_response_appearance("create", ResponseAppearance::Suggested);
    dialog.set_default_response(Some("create"));
    dialog.set_close_response("no");

    dialog.connect_response(
        None,
        clone!(
            #[weak]
            window,
            #[strong(rename_to = target)]
            target.to_path_buf(),
            #[upgrade_or_panic]
            move |_, response| {
                if response == "create" {
                    create_git_repo(&window, &target);
                }
                finish(&window);
            }
        ),
    );

    dialog.present(Some(window));
}

/// Initialises the repository and commits the `.gpg-id` file.
fn create_git_repo(window: &Window, target: &Path) {
    if let Err(err) = init_git_repo(target) {
        window.error(&err);
        return;
    }

    let paths = window.paths();
    let store = match PasswordStore::new(
        "default",
        Some(target),
        None,
        paths.home.as_deref(),
        None,
        CryptoImpl::GpgMe,
        None,
        None,
    ) {
        Ok(store) => store,
        Err(err) => {
            window.error(&err);
            return;
        }
    };

    if let Err(err) = store.add_and_commit(
        &[PathBuf::from(".gpg-id")],
        tr("Initialized password repo with Ripasso"),
    ) {
        window.error(&err);
    }
}

/// Picks the new store up without needing a restart (AC-26.6).
fn finish(window: &Window) {
    window.load_config();
    window.toast(tr("Created the password store"));
}
