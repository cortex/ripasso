//! Creating, editing, renaming and deleting password entries.

use std::{cell::Cell, rc::Rc};

use gtk4::{glib::clone, prelude::*};
use libadwaita::prelude::*;
use ripasso::{
    passphrase_generator::passphrase_generator,
    password_generator::{PasswordGenerationCategory, password_generator},
};
use zeroize::Zeroize;

use crate::{
    dialogs::{FormDialog, clear_text, field, text_area, text_of},
    password_object::PasswordObject,
    store_object::StoreObject,
    tr,
    utils::{ask_dialog, confirm_dialog},
    window::Window,
};

/// How many words a generated passphrase has, matching the cursive frontend.
const PASSPHRASE_WORDS: usize = 6;
/// The default generated password length, matching the cursive frontend.
const DEFAULT_LENGTH: u32 = 20;

/// The state behind the "Password Options" dialog (REQ-08).
struct GeneratorOptions {
    /// 0 = ASCII 33–126, 1 = ASCII 33–255.
    category: Cell<usize>,
    length: Cell<u32>,
    reveal: Cell<bool>,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            category: Cell::new(0),
            length: Cell::new(DEFAULT_LENGTH),
            reveal: Cell::new(false),
        }
    }
}

impl GeneratorOptions {
    fn generate(&self) -> String {
        let category = if self.category.get() == 0 {
            PasswordGenerationCategory::AsciiOnly
        } else {
            PasswordGenerationCategory::AsciiExtended
        };
        password_generator(self.length.get() as usize, category)
    }
}

/// Runs `proceed` unless the content holds a TOTP url and the user backs out
/// of the warning (REQ-06).
fn with_totp_guard<F>(window: &Window, content: &str, proceed: F)
where
    F: Fn() + 'static,
{
    if content.contains("otpauth://") {
        ask_dialog(
            window,
            tr("Save a TOTP code?"),
            tr(
                "It seems like you are trying to save a TOTP code to the password store. This will reduce your 2FA solution to just 1FA, do you want to proceed?",
            ),
            tr("Save"),
            proceed,
        );
    } else {
        proceed();
    }
}

/// Buttons that fill a field with a generated password or passphrase.
fn generator_buttons(
    window: &Window,
    options: &Rc<GeneratorOptions>,
    apply: impl Fn(&str) + Clone + 'static,
) -> gtk4::Box {
    let container = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(6)
        .homogeneous(true)
        .build();

    let generate_password = gtk4::Button::with_label(tr("Generate Password"));
    generate_password.connect_clicked(clone!(
        #[strong]
        options,
        #[strong]
        apply,
        move |_| {
            let mut generated = options.generate();
            apply(&generated);
            generated.zeroize();
        }
    ));
    container.append(&generate_password);

    let generate_passphrase = gtk4::Button::with_label(tr("Generate Passphrase"));
    generate_passphrase.connect_clicked(clone!(
        #[weak]
        window,
        #[strong]
        apply,
        #[upgrade_or_panic]
        move |_| match passphrase_generator(PASSPHRASE_WORDS) {
            Ok(words) => {
                let mut generated = words.join(" ");
                apply(&generated);
                generated.zeroize();
            }
            Err(err) => window.error(&err),
        }
    ));
    container.append(&generate_passphrase);

    container
}

/// The generator options dialog: character category, length and reveal.
fn show_options(window: &Window, options: &Rc<GeneratorOptions>, password_entry: &gtk4::Entry) {
    let form = FormDialog::new(tr("Password Options"), tr("Ok"));

    let categories = [
        tr("Category 0 (ASCII 33–126)"),
        tr("Category 1 (ASCII 33–255)"),
    ];
    let category = gtk4::DropDown::from_strings(&categories);
    category.set_selected(u32::try_from(options.category.get()).unwrap_or(0));
    form.content
        .append(&field(tr("Character category"), &category));

    let length = gtk4::SpinButton::with_range(1.0, 255.0, 1.0);
    length.set_value(f64::from(options.length.get()));
    form.content.append(&field(tr("Length"), &length));

    let reveal_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .build();
    let reveal = gtk4::Switch::builder()
        .active(options.reveal.get())
        .valign(gtk4::Align::Center)
        .build();
    reveal_box.append(&gtk4::Label::new(Some(tr("Reveal password"))));
    reveal_box.append(&reveal);
    form.content.append(&reveal_box);

    // The reveal switch takes effect immediately, so the user can check what
    // they typed before saving (AC-08.5).
    reveal.connect_active_notify(clone!(
        #[weak]
        password_entry,
        #[strong]
        options,
        #[upgrade_or_panic]
        move |switch| {
            options.reveal.set(switch.is_active());
            password_entry.set_visibility(switch.is_active());
        }
    ));

    form.confirm.connect_clicked(clone!(
        #[strong]
        options,
        #[strong(rename_to = form_dialog)]
        form.dialog,
        #[weak]
        category,
        #[weak]
        length,
        #[upgrade_or_panic]
        move |_| {
            options.category.set(category.selected() as usize);
            options
                .length
                .set(u32::try_from(length.value_as_int().max(1)).unwrap_or(DEFAULT_LENGTH));
            form_dialog.close();
        }
    ));

    form.present(window);
}

/// The "add a new password" dialog (REQ-07).
pub fn new_entry(window: &Window, store: &StoreObject) {
    let form = FormDialog::new(tr("Add new password"), tr("Save"));
    let options = Rc::new(GeneratorOptions::default());

    let path_entry = gtk4::Entry::builder()
        .placeholder_text(tr("directory/name"))
        .activates_default(true)
        .build();
    form.content.append(&field(tr("Path"), &path_entry));

    let password_entry = gtk4::Entry::builder().visibility(false).build();
    form.content.append(&field(tr("Password"), &password_entry));

    let buttons = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(6)
        .homogeneous(true)
        .build();

    let options_button = gtk4::Button::with_label(tr("Password Options"));
    options_button.connect_clicked(clone!(
        #[weak]
        window,
        #[strong]
        options,
        #[weak]
        password_entry,
        #[upgrade_or_panic]
        move |_| show_options(&window, &options, &password_entry)
    ));
    buttons.append(&options_button);

    buttons.append(&generator_buttons(
        window,
        &options,
        clone!(
            #[weak]
            password_entry,
            #[upgrade_or_panic]
            move |generated: &str| password_entry.set_text(generated)
        ),
    ));
    form.content.append(&buttons);

    let (note_scroller, note_view) = text_area(140);
    form.content.append(&field(tr("Note"), &note_scroller));

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[weak(rename_to = store)]
        store,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[weak]
        path_entry,
        #[weak]
        password_entry,
        #[weak]
        note_view,
        #[upgrade_or_panic]
        move |_| save_new_entry(
            &window,
            &store,
            &dialog,
            &path_entry,
            &password_entry,
            &note_view
        )
    ));

    form.present(window);
}

/// Reads the new-entry form and writes the file.
fn save_new_entry(
    window: &Window,
    store: &StoreObject,
    dialog: &libadwaita::Dialog,
    path_entry: &gtk4::Entry,
    password_entry: &gtk4::Entry,
    note_view: &gtk4::TextView,
) {
    let path = path_entry.text().to_string();
    let mut password = password_entry.text().to_string();

    // An empty path or password does nothing at all, matching the cursive
    // frontend (AC-07.2).
    if path.is_empty() || password.is_empty() {
        password.zeroize();
        return;
    }

    let mut note = text_of(note_view);
    let mut content = password.clone();
    if !note.is_empty() {
        content.push('\n');
        content.push_str(&note);
    }
    password.zeroize();
    note.zeroize();

    with_totp_guard(
        window,
        &content,
        clone!(
            #[weak]
            window,
            #[weak]
            store,
            #[strong]
            dialog,
            #[strong]
            path,
            #[strong]
            content,
            #[weak]
            note_view,
            #[upgrade_or_panic]
            move || match store.new_password(&path, &content) {
                Ok(()) => {
                    clear_text(&note_view);
                    window.refresh_current_store();
                    window.toast(tr("Created new password"));
                    dialog.close();
                }
                Err(err) => window.error(&err),
            }
        ),
    );
}

/// The "open a password for editing" dialog (REQ-05).
pub fn edit_entry(window: &Window, entry: &PasswordObject) {
    let secret = match entry.secret() {
        Ok(secret) => secret,
        Err(err) => {
            window.error(&err);
            return;
        }
    };

    let form = FormDialog::new(&entry.name(), tr("Save"));
    let options = Rc::new(GeneratorOptions::default());

    let (scroller, view) = text_area(280);
    view.buffer().set_text(&secret);
    drop(secret);

    form.content.append(&scroller);
    form.content.append(&generator_buttons(
        window,
        &options,
        clone!(
            #[weak]
            view,
            #[upgrade_or_panic]
            move |generated: &str| view.buffer().set_text(generated)
        ),
    ));

    // The plaintext lives in the text view's buffer while the dialog is open.
    // GTK owns that memory and it can't be zeroized, so the buffer is emptied
    // as soon as the dialog goes away (AC-34.3, AC-34.4).
    form.dialog.connect_closed(clone!(
        #[weak]
        view,
        #[upgrade_or_panic]
        move |_| clear_text(&view)
    ));

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[weak(rename_to = entry)]
        entry,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[weak]
        view,
        #[upgrade_or_panic]
        move |_| {
            let content = text_of(&view);

            with_totp_guard(
                &window,
                &content,
                clone!(
                    #[weak]
                    window,
                    #[weak]
                    entry,
                    #[strong]
                    dialog,
                    #[strong]
                    content,
                    #[weak]
                    view,
                    #[upgrade_or_panic]
                    move || match entry.update(&content) {
                        Ok(()) => {
                            clear_text(&view);
                            window.refresh_current_store();
                            window.toast(tr("Updated password entry"));
                            dialog.close();
                        }
                        Err(err) => window.error(&err),
                    }
                ),
            );
        }
    ));

    form.present(window);
}

/// The rename dialog (REQ-11).
pub fn rename_entry(window: &Window, entry: &PasswordObject) {
    let Some(store) = window.current_store() else {
        return;
    };

    let form = FormDialog::new(tr("Rename File"), tr("Rename"));
    let old_name = entry.name();

    let old_label = gtk4::Label::builder()
        .label(&old_name)
        .xalign(0.0)
        .selectable(true)
        .build();
    form.content.append(&field(tr("Old file name"), &old_label));

    let new_entry_field = gtk4::Entry::builder()
        .text(&old_name)
        .activates_default(true)
        .build();
    form.content
        .append(&field(tr("New file name"), &new_entry_field));

    form.confirm.connect_clicked(clone!(
        #[weak]
        window,
        #[weak]
        store,
        #[strong(rename_to = dialog)]
        form.dialog,
        #[weak]
        new_entry_field,
        #[strong]
        old_name,
        #[upgrade_or_panic]
        move |_| {
            let new_name = new_entry_field.text().to_string();
            if new_name.is_empty() || new_name == old_name {
                return;
            }

            match store.rename(&old_name, &new_name) {
                Ok(()) => {
                    window.refresh_current_store();
                    window.toast(tr("Renamed password entry"));
                    dialog.close();
                }
                Err(err) => window.error(&err),
            }
        }
    ));

    form.present(window);
}

/// Deletes an entry after asking (REQ-10).
pub fn delete_entry(window: &Window, entry: &PasswordObject) {
    confirm_dialog(
        window,
        tr("Delete password?"),
        tr("Are you sure you want to delete the password?"),
        tr("Delete"),
        clone!(
            #[weak]
            window,
            #[weak(rename_to = entry)]
            entry,
            #[upgrade_or_panic]
            move || match entry.delete_file() {
                Ok(()) => {
                    window.refresh_current_store();
                    window.toast(tr("Password deleted"));
                }
                Err(err) => window.error(&err),
            }
        ),
    );
}
