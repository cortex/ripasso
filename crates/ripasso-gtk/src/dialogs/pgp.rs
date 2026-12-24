//! Downloading and importing PGP certificates (REQ-20, REQ-21).

use gtk4::{glib::clone, prelude::*};
use libadwaita::prelude::*;

use crate::{
    dialogs::{FormDialog, text_area, text_of},
    store_object::StoreObject,
    tr,
    utils::{ask_dialog, info_dialog},
    window::Window,
};

/// Asks before downloading certificates, then reports what was imported.
pub fn download(window: &Window, store: &StoreObject) {
    ask_dialog(
        window,
        tr("GPG Download"),
        tr("Download pgp data from keys.openpgp.org and import them into your key ring?"),
        tr("Download"),
        clone!(
            #[weak]
            window,
            #[weak(rename_to = store)]
            store,
            #[upgrade_or_panic]
            move || {
                match store.pgp_pull() {
                    Ok(report) => info_dialog(tr("Import Results"), &report, &window),
                    Err(err) => window.error(&err),
                }
            }
        ),
    );
}

/// Imports certificates from a block of text the user pastes in.
pub fn import(window: &Window, store: &StoreObject) {
    let form = FormDialog::new(tr("Manual GPG Import"), tr("Import"));

    let hint = gtk4::Label::builder()
        .label(tr("Paste one or more PGP certificates below."))
        .xalign(0.0)
        .css_classes(["dim-label"])
        .wrap(true)
        .build();
    form.content.append(&hint);

    let (scroller, view) = text_area(320);
    form.content.append(&scroller);

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[weak(rename_to = store)]
        store,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[weak]
        view,
        #[upgrade_or_panic]
        move |_| {
            let text = text_of(&view);
            if text.trim().is_empty() {
                return;
            }

            match store.pgp_import(&text) {
                Ok(report) => {
                    dialog.close();
                    info_dialog(tr("Import Results"), &report, &window);
                }
                Err(err) => window.error(&err),
            }
        }
    ));

    form.present(window);
}
