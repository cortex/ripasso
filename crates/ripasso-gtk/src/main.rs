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

mod clipboard;
mod dialogs;
mod i18n;
mod password_object;
mod paths;
mod store_object;
mod stores;
mod utils;
mod window;

use std::process;

use gtk4::{gio, glib, prelude::*};
use window::Window;

use crate::i18n::tr;

static APP_ID: &str = "com.github.cortex.ripasso-gtk";

fn main() -> glib::ExitCode {
    check_args();

    // ripasso-gtk.gresource is checked in, and produced by the ripasso-artifacts crate
    let resources = glib::Bytes::from_static(include_bytes!("../ripasso-gtk.gresource"));
    let resources = gio::Resource::from_data(&resources).expect("Failed to load resources.");
    gio::resources_register(&resources);

    let app = libadwaita::Application::builder()
        .application_id(APP_ID)
        .build();

    app.connect_startup(setup_shortcuts);
    app.connect_activate(build_ui);

    // The command line has already been handled above, so GTK is given only
    // the program name to look at.
    let argv: Vec<String> = std::env::args().take(1).collect();
    app.run_with_args(&argv)
}

fn help() {
    println!(
        "{}",
        tr(
            "A password manager that uses the file format of the standard unix password manager 'pass', implemented in Rust. Ripasso reads $HOME/.password-store/ by default, override this by setting the PASSWORD_STORE_DIR environmental variable."
        )
    );
}

/// Handles `-h` / `--help` before a window is ever created (REQ-36).
fn check_args() {
    let args: Vec<String> = std::env::args().collect();

    match args.len() {
        1 => (),
        2 if (args[1] == "-h" || args[1] == "--help") => {
            help();
            process::exit(0);
        }
        _ => {
            eprintln!("{}", tr("Unknown argument, usage: ripasso-gtk [-h|--help]"));
            process::exit(1);
        }
    }
}

/// The keyboard shortcuts (REQ-31).
///
/// The cursive binding is kept wherever it does not collide with a GNOME
/// convention the user is likely to reach for inside this window. Three do
/// collide and are remapped: ctrl-o (Open File) becomes ctrl-e, ctrl-h (show
/// hidden files) becomes ctrl-l, and ctrl-v (Paste, which the search and text
/// fields need) becomes ctrl-m.
fn setup_shortcuts(app: &libadwaita::Application) {
    let quit = gio::SimpleAction::new("quit", None);
    quit.connect_activate({
        let app = app.clone();
        move |_, _| app.quit()
    });
    app.add_action(&quit);

    for (action, accels) in [
        ("win.copy-password", &["<Ctrl>y"][..]),
        ("win.copy-first-line", &["<Ctrl>Return"]),
        ("win.copy-mfa", &["<Ctrl>b"]),
        ("win.copy-name", &["<Ctrl>u"]),
        ("win.new-entry", &["Insert", "<Ctrl>n"]),
        ("win.open-entry", &["<Ctrl>e"]),
        ("win.rename-entry", &["F2", "<Ctrl>r"]),
        ("win.delete-entry", &["Delete"]),
        ("win.entry-history", &["<Ctrl>l"]),
        ("win.team-members", &["<Ctrl>m"]),
        ("win.git-pull", &["<Ctrl>f"]),
        ("win.git-push", &["<Ctrl>g"]),
        ("win.refresh", &["F5"]),
        ("win.pgp-download", &["<Ctrl>p"]),
        ("win.pgp-import", &["<Ctrl><Shift>p"]),
        ("win.store-new", &["<Ctrl><Shift>n"]),
        ("win.show-help-overlay", &["<Ctrl>question"]),
        ("app.quit", &["<Ctrl>q", "<Ctrl>w"]),
    ] {
        app.set_accels_for_action(action, accels);
    }
}

fn build_ui(app: &libadwaita::Application) {
    let window = Window::new(app);
    window.present();
}
