//! The about dialog.

use libadwaita::{AboutDialog, prelude::*};

/// The icon name the logo is published under in the resource bundle.
const APP_ICON: &str = "com.github.cortex.ripasso-gtk";

use crate::{i18n::tr, window::Window};

/// Shows the about dialog.
pub fn show(window: &Window) {
    let mut builder = AboutDialog::builder()
        .application_name("Ripasso")
        .version(env!("CARGO_PKG_VERSION"))
        .developer_name("Alexander Kjäll")
        .developers(vec![
            "Joakim Lundborg".to_string(),
            "Alexander Kjäll".to_string(),
        ])
        .license_type(gtk4::License::Gpl30Only)
        .website("https://github.com/cortex/ripasso/")
        .issue_url("https://github.com/cortex/ripasso/issues")
        .comments(tr(
            "A password manager that implements the pass store disk format",
        ));

    // The logo ships inside the binary's resource bundle, under the icon path
    // GtkApplication adds to the icon theme automatically. Looking it up by
    // name means an uninstalled build shows it too, and a missing file falls
    // back to a stock icon rather than aborting the process (AC-35.2).
    let theme = gtk4::IconTheme::for_display(
        &gtk4::gdk::Display::default()
            .expect("a display is always present once the application has started"),
    );
    if theme.has_icon(APP_ICON) {
        builder = builder.application_icon(APP_ICON);
    } else {
        builder = builder.application_icon("dialog-password-symbolic");
    }

    builder.build().present(Some(window));
}
