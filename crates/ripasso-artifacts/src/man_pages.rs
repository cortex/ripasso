//! The manual pages of the two frontends.

/// The section of the `ripasso-cursive` manual page that describes TOTP secrets.
fn cursive_totp_section() -> man::prelude::Section {
    man::prelude::Section::new("totp secrets")
            .paragraph("ripasso-cursive can generate time-based one-time passwords (TOTP), the six digit codes that many \
sites ask for as a second factor when logging in. The TOTP secret is stored inside a password entry as an otpauth:// url, \
the same format that the pass-otp extension to pass uses, so entries can be shared between the two programs.")
            .paragraph("To add a TOTP secret, create a new entry with Insert or edit an existing one with Control + o, \
and put the url on a line of its own below the password:")
            .paragraph("  correct horse battery staple")
            .paragraph("  otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
            .paragraph("The site that you enable two-factor authentication on usually shows the secret as a QR code, which \
contains an otpauth:// url, together with a link like \"can't scan the code?\" that displays the secret as text. If you \
only get the text secret, write the url yourself by replacing the secret parameter in the example above. When saving, \
ripasso-cursive asks you to confirm that you want to store a TOTP secret in the password store.")
            .paragraph("To use the secret, mark the entry and press Control + b. The code that is valid right now is \
placed in the copy buffer, ready to be pasted into the login form. Unlike a copied password, the code is not removed from the \
copy buffer after 40 seconds, but it stops being valid after about a minute. If the entry doesn't contain an otpauth:// \
url, an error message is shown instead.")
            .paragraph("The url can be placed anywhere in the entry and ends at the first whitespace character. \
If an entry contains more than one url, the first one is used. The parts of the url are:")
            .paragraph("totp : the type, only totp is supported, counter based hotp urls are rejected")
            .paragraph("Example:alice@example.com : a label with the name of the issuer and the account, it's not used when generating the code")
            .paragraph("secret : required, the shared secret encoded as base32")
            .paragraph("issuer : optional, the name of the site, must be the same as the issuer in the label if both are given")
            .paragraph("algorithm : optional, one of SHA1, SHA256 or SHA512, defaults to SHA1")
            .paragraph("digits : optional, the length of the generated code, defaults to 6")
            .paragraph("period : optional, the number of seconds that a code is valid, defaults to 30")
            .paragraph("The generated code depends on the current time, so the clock of your computer needs to be correct.")
            .paragraph("Keep in mind that a TOTP secret that is stored next to the password turns two-factor authentication \
into one factor: anyone who can decrypt the entry can log in. Everyone that the entry is encrypted for, see the list with \
Control + v, can generate codes. Consider keeping TOTP secrets in a separate password store, or on a separate device, for \
accounts where that matters.")
}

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
        .custom(cursive_totp_section())
        .custom(man::prelude::Section::new("usage note")
            .paragraph("ripasso-cursive reads $HOME/.password-store/ by default, override this by setting
the PASSWORD_STORE_DIR environmental variable.")
            .paragraph("If you specify the PASSWORD_STORE_SIGNING_KEY environmental variable, then
ripasso will verify that the .gpg-id file is correctly signed. Valid values are one or more 40 character pgp fingerprints,
separated by commas."))
        .custom(man::prelude::Section::new("config file")
            .paragraph("ripasso reads configuration from $XDG_CONFIG_HOME/ripasso/settings.toml, or from \
$HOME/.config/ripasso/settings.toml if XDG_CONFIG_HOME isn't set. The file is in the TOML format and is shared with ripasso-gtk.")
            .paragraph("The file contains one table per password store, named stores.NAME, where NAME is the name that \
is shown in the Stores menu. The store named default is opened when ripasso-cursive starts, switch to another one from the \
Stores menu.")
            .paragraph("Example config file")
            .paragraph("[stores]")
            .paragraph("  [stores.default]")
            .paragraph("    path = \"/home/user/.password-store/\"")
            .paragraph("    valid_signing_keys = \"AF77DAC5B3882EAD316B7312D5B659E1D2FDF0C3\"")
            .paragraph("  [stores.work]")
            .paragraph("    path = \"/home/user/.work_pass/\"")
            .paragraph("    style_path = \"/home/user/.config/ripasso/work-style.toml\"")
            .paragraph("    pgp = \"sequoia\"")
            .paragraph("    own_fingerprint = \"7E068070D5EF794B00C8A9D91D108E6C07CBC406\"")
            .paragraph("")
            .paragraph("Valid settings for a store are:")
            .paragraph("path : required, the root path to the password store directory, a store without a path is ignored. \
If the directory or the .gpg-id file in it doesn't exist, ripasso-cursive offers to create the store at startup.")
            .paragraph("valid_signing_keys : optional, corresponds to the PASSWORD_STORE_SIGNING_KEY environmental variable. \
One or more pgp fingerprints separated by commas, each 40 or 64 hexadecimal characters with an optional 0x prefix. When set, \
ripasso verifies that the .gpg-id file is signed by one of the keys, and refuses to open the store otherwise. \
The default is to not verify the signature.")
            .paragraph("style_path : optional, the path to a file with color and style information for the store, different stores can have different styles and they will
change when you switch store. If the file can't be read, the built in style is used. Documentation on the format can be found here https://docs.rs/cursive_core/0.1.1/cursive_core/theme/index.html")
            .paragraph("pgp : optional, the pgp implementation to use for the store, valid values are gpg or sequoia, defaults to gpg")
            .paragraph("own_fingerprint : the fingerprint of your own key, in the same format as in valid_signing_keys. \
Required if the pgp option is set to sequoia, as ripasso needs to know which key is yours in order to communicate with gpg-agent. Not used with gpg.")
            .paragraph("An example of a style file:")
            .paragraph("  shadow = false")
            .paragraph("  borders = \"outset\"")
            .paragraph("  [colors]")
            .paragraph("    background = \"black\"")
            .paragraph("    view = \"light black\"")
            .paragraph("    primary = \"white\"")
            .paragraph("    highlight = \"light magenta\"")
            .paragraph("")
            .paragraph("The stores can also be added, edited and removed from within ripasso-cursive, select Manage in the Stores menu. \
ripasso-cursive then rewrites the config file, and comments and unknown settings in it are lost. \
The config file is also created at the first start, if it doesn't exist and a password store was found.")
            .paragraph("The PASSWORD_STORE_DIR and PASSWORD_STORE_SIGNING_KEY environmental variables take precedence over the \
path and valid_signing_keys settings of the store named default. A variable that isn't set leaves the setting in the \
config file in place, so the valid_signing_keys of the default store are also verified for a directory given with PASSWORD_STORE_DIR. \
Set PASSWORD_STORE_SIGNING_KEY to an empty value to turn off the verification.")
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
            .paragraph("The environmental variables take precedence over the path and valid_signing_keys settings of the store \
named default in the config file. A variable that isn't set leaves the setting in the config file in place, set \
PASSWORD_STORE_SIGNING_KEY to an empty value to turn off the verification.")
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
