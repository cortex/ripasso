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

//! Generates the artifacts that the frontends used to produce in their
//! `build.rs` files, and writes them to the root of each frontend crate, where
//! they are checked in:
//!
//! * `<crate>/<crate>.1` - the manual page
//! * `<crate>/<lang>.mo` - one translation catalogue per `res/<lang>.po`
//! * `ripasso-gtk/ripasso-gtk.gresource` - the GTK resource bundle
//!
//! Run it from anywhere in the repository with `cargo run -p ripasso-artifacts`.
//! It needs `msgfmt` (gettext) and `glib-compile-resources` (glib) on the path.

mod man_pages;

use std::{
    error::Error,
    path::{Path, PathBuf},
    process::Command,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The directory that holds the crates of the workspace.
fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate lives in the crates directory")
        .to_path_buf()
}

/// Runs an external tool, failing if it can't be started or reports an error.
fn run(command: &mut Command) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();

    let output = command
        .output()
        .map_err(|err| format!("couldn't run {program}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }

    Ok(())
}

fn write_man_page(crate_dir: &Path, name: &str, content: &str) -> Result<()> {
    let dest = crate_dir.join(format!("{name}.1"));
    std::fs::write(&dest, content)
        .map_err(|err| format!("couldn't write {}: {err}", dest.display()))?;
    println!("generated {}", dest.display());

    Ok(())
}

/// Compiles every `res/<lang>.po` of the crate into `<lang>.mo` in its root.
fn compile_translations(crate_dir: &Path) -> Result<()> {
    let res_dir = crate_dir.join("res");

    let mut po_files = vec![];
    for entry in std::fs::read_dir(&res_dir)
        .map_err(|err| format!("couldn't read {}: {err}", res_dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "po") {
            po_files.push(path);
        }
    }
    po_files.sort();

    for po_file in po_files {
        let Some(stem) = po_file.file_stem() else {
            continue;
        };
        let dest = crate_dir.join(stem).with_extension("mo");

        run(Command::new("msgfmt")
            .arg("--output-file")
            .arg(&dest)
            .arg(&po_file))?;
        println!("generated {}", dest.display());
    }

    Ok(())
}

/// Compiles the GTK resource bundle that `ripasso-gtk` embeds in its binary.
fn compile_resources(crate_dir: &Path) -> Result<()> {
    let dest = crate_dir.join("ripasso-gtk.gresource");

    run(Command::new("glib-compile-resources")
        .current_dir(crate_dir)
        .arg("--sourcedir")
        .arg("src/resources")
        .arg("--target")
        .arg(&dest)
        .arg("src/resources/resources.gresource.xml"))?;
    println!("generated {}", dest.display());

    Ok(())
}

fn generate() -> Result<()> {
    let crates_dir = crates_dir();

    let cursive = crates_dir.join("ripasso-cursive");
    write_man_page(&cursive, "ripasso-cursive", &man_pages::cursive())?;
    compile_translations(&cursive)?;

    let gtk = crates_dir.join("ripasso-gtk");
    write_man_page(&gtk, "ripasso-gtk", &man_pages::gtk())?;
    compile_translations(&gtk)?;
    compile_resources(&gtk)?;

    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(err) = generate() {
        eprintln!("error: {err}");
        return std::process::ExitCode::FAILURE;
    }

    std::process::ExitCode::SUCCESS
}
