use std::{io::prelude::*, process::Command};

fn generate_man_page() -> String {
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

/// The `target` directory, derived from where the build script itself lives.
fn target_dir() -> std::path::PathBuf {
    let mut dir = std::env::current_exe().unwrap();
    dir.pop();
    dir.pop();
    dir.pop();
    dir.pop();
    dir
}

fn generate_man_page_file() {
    let mut dest_path = target_dir();
    dest_path.push("man-page");
    let _ = std::fs::create_dir(&dest_path);
    dest_path.push("gtk");
    let _ = std::fs::create_dir(&dest_path);
    dest_path.push("ripasso-gtk.1");

    match std::fs::File::create(&dest_path) {
        Ok(mut file) => {
            if let Err(err) = file.write_all(generate_man_page().as_bytes()) {
                println!("cargo:warning=couldn't write the man page: {err}");
            }
        }
        Err(err) => println!("cargo:warning=couldn't create the man page: {err}"),
    }
}

fn generate_translation_files() {
    let mut dest_path = target_dir();
    dest_path.push("translations");
    let _ = std::fs::create_dir(&dest_path);
    dest_path.push("gtk");
    let _ = std::fs::create_dir(&dest_path);

    let res_dir =
        std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("res");
    println!("cargo:rerun-if-changed={}", res_dir.display());

    let translation_path_glob = res_dir.join("**/*.po");
    let Ok(existing_iter) = glob::glob(&translation_path_glob.to_string_lossy()) else {
        return;
    };

    for existing_file in existing_iter {
        let Ok(file) = existing_file else {
            continue;
        };
        let Some(stem) = file.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };

        let res = Command::new("msgfmt")
            .arg(format!("--output-file={}/{}.mo", dest_path.display(), stem))
            .arg(format!("{}", file.display()))
            .output();

        if let Err(err) = res {
            println!(
                "cargo:warning=couldn't run msgfmt for {}: {err}",
                file.display()
            );
        }
    }
}

fn main() {
    glib_build_tools::compile_resources(
        &["src/resources"],
        "src/resources/resources.gresource.xml",
        "ripasso-gtk.gresource",
    );

    generate_translation_files();
    generate_man_page_file();
}
