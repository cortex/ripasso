//! The manual pages of the two frontends.

/// Renders the manual page for `ripasso-cursive`.
pub fn cursive() -> String {
    man::prelude::Manual::new("ripasso-cursive")
        .about("A password manager that uses the file format of the standard unix password manager 'pass', implemented in rust.")
        .author(man::prelude::Author::new("Joakim Lundborg").email("joakim.lundborg@gmail.com"))
        .author(man::prelude::Author::new("Alexander Kjäll").email("alexander.kjall@gmail.com"))
        .flag(man::prelude::Flag::new()
                  .short("-h")
                  .long("--help")
                  .help("Print a help text"),
        )
        .description("ripasso-cursive is an curses application that lets you manage your or your teams passwords.\
The passwords are encrypted with pgp and optionally stored in an git repository. The list of team members are stored \
in the file .gpg-id, one pgp key id per line.")

        .custom(man::prelude::Section::new("Keyboard shortcuts")
            .paragraph("Enter : Copy the current selected password to the copy buffer for 40 seconds")
            .paragraph("Delete : Delete the marked password")
            .paragraph("Insert : Create a new password entry")
            .paragraph("Control + y : same as Enter")
            .paragraph("Control + b : if the password have an otpauth:// url in it, generate a code and store it in the copy buffer")
            .paragraph("Control + n : move marker down")
            .paragraph("Control + p : move marker up")
            .paragraph("Control + r : rename the password without changing it's content")
            .paragraph("Control + u : copy the filename of the password")
            .paragraph("Control + h : show the git history of the password")
            .paragraph("Control + v : view the list of team members")
            .paragraph("Control + o : open a password edit dialog")
            .paragraph("Control + f : pull from the git repository")
            .paragraph("Control + g : push to the git repository")
            .paragraph("Escape : quit "))
        .custom(man::prelude::Section::new("usage note")
            .paragraph("ripasso-cursive reads $HOME/.password-store/ by default, override this by setting
the PASSWORD_STORE_DIR environmental variable.")
            .paragraph("If you specify the PASSWORD_STORE_SIGNING_KEY environmental variable, then
ripasso will verify that the .gpg-id file is correctly signed. Valid values are one or more 40 character pgp fingerprints,
separated by commas."))
        .custom(man::prelude::Section::new("config file")
            .paragraph("ripasso reads configuration from $XDG_CONFIG_HOME/ripasso/settings.toml")
            .paragraph("Example config file")
            .paragraph("[stores]")
            .paragraph("  [stores.default]")
            .paragraph("    path = \"/home/user/.password-store/\"")
            .paragraph("    valid_signing_keys = \"AF77DAC5B3882EAD316B7312D5B659E1D2FDF0C3\"")
            .paragraph("  [stores.work]")
            .paragraph("    path = \"/home/user/.work_pass/\"")
            .paragraph("    style_path = \"/home/user/.config/ripasso/work-style.toml\"")
            .paragraph("")
            .paragraph("Valid settings for a store are:")
            .paragraph("path : This is the root path to the password store directory")
            .paragraph("valid_signing_keys : this setting corresponds to the PASSWORD_STORE_SIGNING_KEY environmental variable")
            .paragraph("style_path : color and style information for the store, different stores can have different styles and they will
change when you switch store. Documentation on the format can be found here https://docs.rs/cursive_core/0.1.1/cursive_core/theme/index.html")
            .paragraph("pgp : the pgp implementation to use for the store, valid values are gpg or sequoia")
            .paragraph("own_fingerprint : if the pgp option is set to sequoia, ripasso needs to know the fingerprint of your own key in order to communicate with gpg-agent")
        )
        .render()
}

/// Renders the manual page for `ripasso-gtk`.
pub fn gtk() -> String {
    man::prelude::Manual::new("ripasso-gtk")
        .about("A password manager that uses the file format of the standard unix password manager 'pass', implemented in rust.")
        .author(man::prelude::Author::new("Joakim Lundborg").email("joakim.lundborg@gmail.com"))
        .author(man::prelude::Author::new("Alexander Kjäll").email("alexander.kjall@gmail.com"))
        .flag(man::prelude::Flag::new()
                  .short("-h")
                  .long("--help")
                  .help("Print a help text"),
        )
        .description("ripasso-gtk is a GTK application that lets you manage your or your teams passwords. \
The passwords are encrypted with pgp and optionally stored in an git repository. The list of team members are stored \
in the file .gpg-id, one pgp key id per line.")

        .custom(man::prelude::Section::new("Keyboard shortcuts")
            .paragraph("Control + y : copy the current selected password to the copy buffer for 40 seconds")
            .paragraph("Control + Return : copy the first line of the password to the copy buffer for 40 seconds")
            .paragraph("Control + b : if the password have an otpauth:// url in it, generate a code and store it in the copy buffer")
            .paragraph("Control + u : copy the filename of the password")
            .paragraph("Insert, Control + n : create a new password entry")
            .paragraph("Control + e : open a password edit dialog")
            .paragraph("F2, Control + r : rename the password without changing it's content")
            .paragraph("Delete : delete the marked password")
            .paragraph("Control + l : show the git history of the password")
            .paragraph("Control + m : view the list of team members")
            .paragraph("Control + f : pull from the git repository")
            .paragraph("Control + g : push to the git repository")
            .paragraph("F5 : reload the password list from disk")
            .paragraph("Control + p : download pgp certificates for the team members")
            .paragraph("Control + Shift + p : import a pgp certificate from text")
            .paragraph("Control + Shift + n : add a new password store")
            .paragraph("Control + q, Control + w : quit"))
        .custom(man::prelude::Section::new("usage note")
            .paragraph("ripasso-gtk reads $HOME/.password-store/ by default, override this by setting
the PASSWORD_STORE_DIR environmental variable.")
            .paragraph("If you specify the PASSWORD_STORE_SIGNING_KEY environmental variable, then
ripasso will verify that the .gpg-id file is correctly signed. Valid values are one or more 40 character pgp fingerprints,
separated by commas.")
            .paragraph("PGP certificates are imported into $XDG_DATA_HOME, which defaults to $HOME/.local"))
        .custom(man::prelude::Section::new("config file")
            .paragraph("ripasso reads configuration from $XDG_CONFIG_HOME/ripasso/settings.toml")
            .paragraph("Example config file")
            .paragraph("[stores]")
            .paragraph("  [stores.default]")
            .paragraph("    path = \"/home/user/.password-store/\"")
            .paragraph("    valid_signing_keys = \"AF77DAC5B3882EAD316B7312D5B659E1D2FDF0C3\"")
            .paragraph("  [stores.work]")
            .paragraph("    path = \"/home/user/.work_pass/\"")
            .paragraph("")
            .paragraph("Valid settings for a store are:")
            .paragraph("path : This is the root path to the password store directory")
            .paragraph("valid_signing_keys : this setting corresponds to the PASSWORD_STORE_SIGNING_KEY environmental variable")
            .paragraph("pgp : the pgp implementation to use for the store, valid values are gpg or sequoia")
            .paragraph("own_fingerprint : if the pgp option is set to sequoia, ripasso needs to know the fingerprint of your own key in order to communicate with gpg-agent")
            .paragraph("style_path : ignored by ripasso-gtk, which follows the system theme")
        )
        .render()
}
