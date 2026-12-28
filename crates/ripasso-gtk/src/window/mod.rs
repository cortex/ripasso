mod imp;

use std::path::{Path, PathBuf};

use glib::{Object, clone};
use gtk4::{
    CustomFilter, FilterListModel, Label, ListBoxRow, MenuButton, SelectionMode, gio, glib,
    glib::BindingFlags, pango,
};
use libadwaita::{ActionRow, Toast, prelude::*, subclass::prelude::*};
use ripasso::pass::{Error, RepositoryStatus, Result, search_matches};

use crate::{
    clipboard, dialogs,
    i18n::translate_tree,
    password_object::PasswordObject,
    paths::Paths,
    store_object::StoreObject,
    stores::{StoreList, get_stores, to_store_list, validate_stores_config},
    tr,
    utils::{error_dialog, info_dialog},
};

glib::wrapper! {
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends libadwaita::ApplicationWindow, gtk4::ApplicationWindow, gtk4::Window, gtk4::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk4::Accessible, gtk4::Buildable,
                    gtk4::ConstraintTarget, gtk4::Native, gtk4::Root, gtk4::ShortcutManager;
}

impl Window {
    pub fn new(app: &libadwaita::Application) -> Self {
        Object::builder().property("application", app).build()
    }

    // ---------------------------------------------------------------- setup

    fn setup(&self) {
        // The `.ui` templates carry English source strings; translate them
        // through the same catalog the rest of the application uses.
        translate_tree(self);

        self.setup_menus();
        self.setup_stores();
        self.setup_callbacks();
        self.setup_actions();
        self.load_config();
    }

    fn setup_menus(&self) {
        let imp = self.imp();

        imp.main_menu_button
            .set_menu_model(Some(&Self::main_menu()));
        imp.placeholder_menu_button
            .set_menu_model(Some(&Self::main_menu()));
        imp.store_menu_button
            .set_menu_model(Some(&Self::store_menu()));
    }

    /// The menu behind the hamburger button.
    ///
    /// Built in code rather than in the `.ui` file because a `GMenu` is not a
    /// widget, so the template translation pass can't reach it.
    fn main_menu() -> gio::Menu {
        let menu = gio::Menu::new();

        let passwords = gio::Menu::new();
        passwords.append(Some(tr("New Password")), Some("win.new-entry"));
        passwords.append(Some(tr("Reload Password List")), Some("win.refresh"));
        menu.append_section(None, &passwords);

        let git = gio::Menu::new();
        git.append(Some(tr("Git Pull")), Some("win.git-pull"));
        git.append(Some(tr("Git Push")), Some("win.git-push"));
        menu.append_section(None, &git);

        let team = gio::Menu::new();
        team.append(Some(tr("Team Members")), Some("win.team-members"));
        team.append(
            Some(tr("Download PGP Certificates")),
            Some("win.pgp-download"),
        );
        team.append(
            Some(tr("Import PGP Certificate from Text")),
            Some("win.pgp-import"),
        );
        menu.append_section(None, &team);

        let about = gio::Menu::new();
        about.append(
            Some(tr("Keyboard Shortcuts")),
            Some("win.show-help-overlay"),
        );
        about.append(Some(tr("About Ripasso")), Some("win.about"));
        menu.append_section(None, &about);

        menu
    }

    fn store_menu() -> gio::Menu {
        let menu = gio::Menu::new();
        menu.append(Some(tr("New Store")), Some("win.store-new"));
        menu.append(Some(tr("Edit Store")), Some("win.store-edit"));
        menu.append(Some(tr("Delete Store")), Some("win.store-delete"));
        menu
    }

    /// The per-entry menu, shown from the button on each row.
    fn password_menu() -> gio::Menu {
        let menu = gio::Menu::new();

        let copy = gio::Menu::new();
        copy.append(Some(tr("Copy Password")), Some("win.copy-password"));
        copy.append(Some(tr("Copy First Line")), Some("win.copy-first-line"));
        copy.append(Some(tr("Copy MFA Code")), Some("win.copy-mfa"));
        copy.append(Some(tr("Copy File Name")), Some("win.copy-name"));
        menu.append_section(None, &copy);

        let edit = gio::Menu::new();
        edit.append(Some(tr("Edit")), Some("win.open-entry"));
        edit.append(Some(tr("Rename")), Some("win.rename-entry"));
        edit.append(Some(tr("File History")), Some("win.entry-history"));
        menu.append_section(None, &edit);

        let destructive = gio::Menu::new();
        destructive.append(Some(tr("Delete")), Some("win.delete-entry"));
        menu.append_section(None, &destructive);

        menu
    }

    fn setup_stores(&self) {
        let stores = gio::ListStore::new::<StoreObject>();
        self.imp()
            .stores
            .set(stores.clone())
            .expect("`stores` is only set once, during construction");

        self.imp()
            .stores_list
            .bind_model(Some(&stores), move |obj| {
                let store_object = obj
                    .downcast_ref()
                    .expect("The object should be of type `StoreObject`.");
                Window::create_store_row(store_object).upcast()
            });
    }

    fn setup_callbacks(&self) {
        self.imp().entry.connect_search_changed(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |_| {
                window.set_filter();
            }
        ));

        self.set_stack();
        self.stores().connect_items_changed(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |_, _, _, _| {
                window.set_stack();
            }
        ));

        self.imp().stores_list.connect_row_activated(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |_, row| {
                let index = row.index();
                if index < 0 {
                    return;
                }
                let Some(selected) = window
                    .stores()
                    .item(index.unsigned_abs())
                    .and_then(|obj| obj.downcast::<StoreObject>().ok())
                else {
                    return;
                };
                window.switch_to_store(&selected);
                window.imp().split_view.set_show_content(true);
            }
        ));

        // Activating a row opens the entry for editing. It deliberately does
        // not copy anything: copying is always an explicit action (AC-01.7).
        self.imp().passwords_list.connect_row_activated(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |list, row| {
                list.select_row(Some(row));
                window.open_entry();
            }
        ));

        self.imp().split_view.connect_collapsed_notify(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |split_view| {
                if split_view.is_collapsed() {
                    window
                        .imp()
                        .stores_list
                        .set_selection_mode(SelectionMode::None);
                } else {
                    window
                        .imp()
                        .stores_list
                        .set_selection_mode(SelectionMode::Single);
                    window.select_store_row();
                }
            }
        ));
    }

    /// Registers a `win.` action that takes no parameter.
    fn add_simple_action<F>(&self, name: &str, callback: F)
    where
        F: Fn(&Self) + 'static,
    {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(clone!(
            #[weak(rename_to = window)]
            self,
            // Only reachable while the action is registered on a live window.
            #[upgrade_or_panic]
            move |_, _| callback(&window)
        ));
        self.add_action(&action);
    }

    fn setup_actions(&self) {
        self.add_simple_action("copy-password", Self::copy_password);
        self.add_simple_action("copy-first-line", Self::copy_first_line);
        self.add_simple_action("copy-mfa", Self::copy_mfa);
        self.add_simple_action("copy-name", Self::copy_name);

        self.add_simple_action("new-entry", Self::new_entry);
        self.add_simple_action("open-entry", Self::open_entry);
        self.add_simple_action("rename-entry", Self::rename_entry);
        self.add_simple_action("delete-entry", Self::delete_entry);
        self.add_simple_action("entry-history", Self::entry_history);

        self.add_simple_action("team-members", Self::team_members);
        self.add_simple_action("git-pull", Self::git_pull);
        self.add_simple_action("git-push", Self::git_push);
        self.add_simple_action("refresh", Self::refresh);
        self.add_simple_action("pgp-download", Self::pgp_download);
        self.add_simple_action("pgp-import", Self::pgp_import);

        self.add_simple_action("store-new", Self::store_new);
        self.add_simple_action("store-edit", Self::store_edit);
        self.add_simple_action("store-delete", Self::store_delete);
        self.add_simple_action("run-wizard", |window| window.run_wizard(None));

        self.add_simple_action("about", Self::about_dialog);
    }

    // ------------------------------------------------------------ accessors

    fn stores(&self) -> gio::ListStore {
        self.imp()
            .stores
            .get()
            .expect("`stores` is set during construction")
            .clone()
    }

    /// The store currently shown, if any.
    #[must_use]
    pub fn current_store(&self) -> Option<StoreObject> {
        self.imp().current_store.borrow().clone()
    }

    /// The stores in the shape `ripasso::pass::save_config` expects.
    #[must_use]
    pub fn store_list(&self) -> StoreList {
        self.imp().store_list.borrow().clone()
    }

    /// Where `settings.toml` lives.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.imp().config_file.borrow().clone()
    }

    /// The resolved environment paths.
    #[must_use]
    pub fn paths(&self) -> Paths {
        self.imp().paths.borrow().clone()
    }

    // -------------------------------------------------------------- display

    /// Shows a transient confirmation message (REQ-30).
    pub fn toast(&self, message: &str) {
        self.imp().toast_overlay.add_toast(Toast::new(message));
    }

    /// Shows an error to the user.
    pub fn error(&self, error: &Error) {
        error_dialog(error, self);
    }

    /// Runs `operation`, reporting a failure rather than propagating it.
    fn report<T>(&self, operation: Result<T>) -> Option<T> {
        match operation {
            Ok(value) => Some(value),
            Err(err) => {
                self.error(&err);
                None
            }
        }
    }

    fn set_stack(&self) {
        if self.stores().n_items() > 0 {
            self.imp().stack.set_visible_child_name("main");
        } else {
            self.imp().stack.set_visible_child_name("placeholder");
        }
    }

    fn create_store_row(store_object: &StoreObject) -> ListBoxRow {
        let label = Label::builder()
            .ellipsize(pango::EllipsizeMode::End)
            .xalign(0.0)
            .build();

        store_object
            .bind_property("title", &label, "label")
            .flags(BindingFlags::SYNC_CREATE)
            .build();

        ListBoxRow::builder().child(&label).build()
    }

    fn create_password_row(&self, password_object: &PasswordObject) -> ActionRow {
        let row = ActionRow::builder()
            .can_focus(true)
            .activatable(true)
            .build();

        // The signature state of the last commit that touched this entry
        // (REQ-13), with the state spelled out for accessibility.
        let signature = Label::builder().can_focus(false).build();
        password_object
            .bind_property("signature-icon", &signature, "label")
            .flags(BindingFlags::SYNC_CREATE)
            .build();
        password_object
            .bind_property("signature-label", &signature, "tooltip-text")
            .flags(BindingFlags::SYNC_CREATE)
            .build();
        signature.update_property(&[gtk4::accessible::Property::Label(
            &password_object.property::<String>("signature-label"),
        )]);
        row.add_prefix(&signature);

        let committed_by = Label::builder()
            .lines(1)
            .can_focus(false)
            .can_target(false)
            .css_classes(["dim-label"])
            .build();
        let updated = Label::builder()
            .lines(1)
            .can_focus(false)
            .can_target(false)
            .css_classes(["dim-label"])
            .build();

        let details = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(12)
            .can_focus(false)
            .can_target(false)
            .build();
        details.append(&committed_by);
        details.append(&updated);
        row.add_suffix(&details);

        let menu_button = MenuButton::builder()
            .icon_name("view-more-symbolic")
            .valign(gtk4::Align::Center)
            .tooltip_text(tr("Password Menu"))
            .menu_model(&Window::password_menu())
            .css_classes(["flat"])
            .build();

        // The per-entry actions work on the selected row, so opening the menu
        // selects the row it belongs to.
        menu_button.connect_active_notify(clone!(
            #[weak(rename_to = window)]
            self,
            #[weak]
            row,
            #[upgrade_or_panic]
            move |button| {
                if button.is_active() {
                    window.imp().passwords_list.select_row(Some(&row));
                }
            }
        ));
        row.add_suffix(&menu_button);

        password_object
            .bind_property("committed-by", &committed_by, "label")
            .flags(BindingFlags::SYNC_CREATE)
            .build();
        password_object
            .bind_property("updated", &updated, "label")
            .flags(BindingFlags::SYNC_CREATE)
            .build();
        password_object
            .bind_property("name", &row, "title")
            .flags(BindingFlags::SYNC_CREATE)
            .build();

        row
    }

    // --------------------------------------------------------------- filter

    fn filter(&self) -> CustomFilter {
        CustomFilter::new(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |obj| {
                let query = window.imp().entry.text();

                let password_object = obj
                    .downcast_ref::<PasswordObject>()
                    .expect("The object needs to be of type `PasswordObject`.");

                // The library owns the definition of "matches", so the GTK and
                // cursive frontends can never disagree about it (AC-29.2).
                search_matches(&password_object.name(), &query)
            }
        ))
    }

    fn set_filter(&self) {
        if let Some(model) = self.imp().current_filter_model.borrow().clone() {
            model.set_filter(Some(&self.filter()));
        }
    }

    fn update_list_visibility(&self) {
        let count = self
            .imp()
            .current_filter_model
            .borrow()
            .as_ref()
            .map_or(0, gio::prelude::ListModelExt::n_items);

        self.imp().passwords_list.set_visible(count > 0);
        self.imp().empty_page.set_visible(count == 0);
    }

    // --------------------------------------------------------------- stores

    fn switch_to_store(&self, store: &StoreObject) {
        // Re-read the store from disk: another frontend, or a pull against a
        // different store, may have changed it since it was last shown
        // (AC-22.1).
        if let Err(err) = store.reload() {
            self.error(&err);
        }

        let passwords = store.passwords();
        let filter_model = FilterListModel::new(Some(passwords.clone()), Some(self.filter()));

        self.imp().passwords_list.bind_model(
            Some(&filter_model),
            clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or_panic]
                move |obj| {
                    let password_object = obj
                        .downcast_ref()
                        .expect("The object should be of type `PasswordObject`.");
                    window.create_password_row(password_object).upcast()
                }
            ),
        );

        if let Some(handler_id) = self.imp().passwords_changed_handler_id.take()
            && let Some(previous) = self.imp().current_filter_model.borrow().as_ref()
        {
            previous.disconnect(handler_id);
        }

        self.imp()
            .current_filter_model
            .replace(Some(filter_model.clone()));

        let handler_id = filter_model.connect_items_changed(clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_panic]
            move |_, _, _, _| {
                window.update_list_visibility();
            }
        ));
        self.imp()
            .passwords_changed_handler_id
            .replace(Some(handler_id));

        self.imp().current_store.replace(Some(store.clone()));

        // A fresh store starts with an empty query, matching the cursive
        // frontend's behaviour when switching stores (AC-22.2).
        self.imp().entry.set_text("");

        self.update_list_visibility();
        self.select_store_row();
        self.run_startup_checks(store);
    }

    fn select_store_row(&self) {
        if let Some(store) = self.current_store()
            && let Some(index) = self.stores().find(&store)
        {
            let row = self.imp().stores_list.row_at_index(
                i32::try_from(index).expect("a store list longer than i32::MAX is impossible"),
            );
            self.imp().stores_list.select_row(row.as_ref());
        }
    }

    /// Re-reads `settings.toml` and rebuilds the store list.
    pub fn load_config(&self) {
        let paths = Paths::from_env();
        self.imp().paths.replace(paths.clone());

        let (config, config_file) = match paths.read_config() {
            Ok(value) => value,
            Err(err) => {
                // A missing or unreadable config file is not fatal: offer to
                // create a store instead of aborting (REQ-26).
                self.error(&err);
                self.set_stack();
                return;
            }
        };
        self.imp().config_file.replace(config_file.clone());

        let incomplete = validate_stores_config(&config, paths.home.as_deref());
        let (stores, failures) =
            get_stores(&config, paths.home.as_deref(), paths.gnupg_home.as_deref());

        for (name, err) in &failures {
            self.error(&Error::from(format!("{name}: {err}")));
        }

        let store_list = to_store_list(stores);
        self.imp().store_list.replace(store_list.clone());

        // A single store and no config file yet: write one, so the next start
        // is a configured one (AC-27.4).
        if !config_file.exists()
            && let Ok(list) = store_list.lock()
            && list.len() == 1
        {
            drop(list);
            if let Some(parent) = config_file.parent()
                && let Err(err) = std::fs::create_dir_all(parent)
            {
                self.error(&Error::Io(err));
            }
            if let Err(err) = ripasso::pass::save_config(&store_list, &config_file) {
                self.error(&err);
            }
        }

        self.rebuild_store_objects();

        if self.stores().n_items() == 0 && !incomplete.is_empty() {
            let already_shown = *self.imp().wizard_shown.borrow();
            if !already_shown {
                self.imp().wizard_shown.replace(true);
                self.run_wizard(incomplete.first().cloned());
            }
        }
    }

    fn rebuild_store_objects(&self) {
        let data_home = self
            .paths()
            .data_home
            .unwrap_or_else(|| PathBuf::from(".local"));

        let store_list = self.store_list();
        let Ok(list) = store_list.lock() else {
            self.error(&Error::from("problem locking the store list"));
            return;
        };

        let mut objects: Vec<StoreObject> = vec![];
        for store in list.iter() {
            match StoreObject::from_store(store.clone(), &data_home) {
                Ok(object) => objects.push(object),
                Err(err) => self.error(&err),
            }
        }
        drop(list);

        let previous = self.current_store().map(|s| s.name());

        self.stores().remove_all();
        self.stores().extend_from_slice(&objects);

        // Keep showing the same store across a config reload when it is still
        // there, otherwise fall back to "default" and then to the first one.
        let selected = previous
            .and_then(|name| objects.iter().find(|s| s.name() == name).cloned())
            .or_else(|| objects.iter().find(|s| s.name() == "default").cloned())
            .or_else(|| objects.first().cloned());

        if let Some(store) = selected {
            self.switch_to_store(&store);
        } else {
            self.imp().current_store.replace(None);
        }

        self.set_stack();
    }

    /// Reloads the current store's password list from disk.
    pub fn refresh_current_store(&self) {
        if let Some(store) = self.current_store() {
            if let Err(err) = store.reload() {
                self.error(&err);
            }
            self.set_filter();
            self.update_list_visibility();
        }
    }

    /// Writes the current store list to `settings.toml`.
    ///
    /// # Errors
    /// Returns an `Err` if the file can't be written.
    pub fn save_config(&self) -> Result<()> {
        let config_file = self.config_file();
        if let Some(parent) = config_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        ripasso::pass::save_config(&self.store_list(), &config_file)
    }

    /// Warns about a git setup that will cause trouble later (REQ-27).
    ///
    /// Unlike the cursive frontend, which exits, these are warnings: a GUI that
    /// refuses to open while printing to a terminal helps nobody.
    fn run_startup_checks(&self, store: &StoreObject) {
        let store = store.store();
        let Ok(store) = store.lock() else {
            return;
        };

        let mut warnings: Vec<&str> = vec![];

        if !store.has_configured_username() {
            warnings.push(tr(
                "You haven't configured you name and email in git, doing so will make cooperation with your team easier, you can do it like this:\ngit config --global user.name \"John Doe\"\ngit config --global user.email \"email@example.com\"\n\nAlso consider configuring git to sign your commits with GPG:\ngit config --global user.signingkey 3AA5C34371567BD2\ngit config --global commit.gpgsign true"
            ));
        }

        if store
            .passwords
            .iter()
            .any(|password| password.is_in_git == RepositoryStatus::NotInRepo)
        {
            warnings.push(tr(
                "The password store is backed by a git repository, but there is passwords there that's not in git. Please add them, otherwise they might get lost."
            ));
        }

        drop(store);

        if !warnings.is_empty() {
            info_dialog(tr("Check Your Git Setup"), &warnings.join("\n\n"), self);
        }
    }

    // -------------------------------------------------------------- entries

    /// The entry the user has selected, if any.
    #[must_use]
    pub fn selected_entry(&self) -> Option<PasswordObject> {
        let row = self.imp().passwords_list.selected_row()?;
        let index = row.index();
        if index < 0 {
            return None;
        }

        self.imp()
            .current_filter_model
            .borrow()
            .as_ref()?
            .item(index.unsigned_abs())?
            .downcast::<PasswordObject>()
            .ok()
    }

    fn with_selected_entry<F>(&self, callback: F)
    where
        F: FnOnce(&Self, &PasswordObject),
    {
        if let Some(entry) = self.selected_entry() {
            callback(self, &entry);
        }
    }

    fn with_current_store<F>(&self, callback: F)
    where
        F: FnOnce(&Self, &StoreObject),
    {
        if let Some(store) = self.current_store() {
            callback(self, &store);
        } else {
            self.error(&Error::from(tr("No password store is selected")));
        }
    }

    fn copy_password(&self) {
        self.with_selected_entry(|window, entry| {
            let Some(secret) = window.report(entry.secret()) else {
                return;
            };
            clipboard::copy_with_clear(&secret);
            window.toast(tr("Copied password to copy buffer for 40 seconds"));
        });
    }

    fn copy_first_line(&self) {
        self.with_selected_entry(|window, entry| {
            let Some(password) = window.report(entry.password()) else {
                return;
            };
            clipboard::copy_with_clear(&password);
            window.toast(tr(
                "Copied first line of password to copy buffer for 40 seconds",
            ));
        });
    }

    fn copy_mfa(&self) {
        self.with_selected_entry(|window, entry| {
            let Some(code) = window.report(entry.mfa()) else {
                return;
            };
            // Matching the cursive frontend, an MFA code is not cleared: it
            // expires on its own within 30 seconds.
            clipboard::copy(&code);
            window.toast(tr("Copied MFA code to copy buffer"));
        });
    }

    fn copy_name(&self) {
        self.with_selected_entry(|window, entry| {
            clipboard::copy(&entry.file_name());
            window.toast(tr("Copied file name to copy buffer"));
        });
    }

    fn new_entry(&self) {
        self.with_current_store(dialogs::entry::new_entry);
    }

    fn open_entry(&self) {
        self.with_selected_entry(dialogs::entry::edit_entry);
    }

    fn rename_entry(&self) {
        self.with_selected_entry(dialogs::entry::rename_entry);
    }

    fn delete_entry(&self) {
        self.with_selected_entry(dialogs::entry::delete_entry);
    }

    fn entry_history(&self) {
        self.with_selected_entry(dialogs::history::show_history);
    }

    // ------------------------------------------------------ store operations

    fn team_members(&self) {
        self.with_current_store(dialogs::recipients::show);
    }

    fn git_pull(&self) {
        self.with_current_store(|window, store| {
            let result = store.git_pull();

            // The list is reloaded either way: a failed pull may still have
            // changed the working tree (AC-18.3).
            window.refresh_current_store();

            match result {
                Ok(()) => window.toast(tr("Pulled from remote git repository")),
                Err(err) => window.error(&err),
            }
        });
    }

    fn git_push(&self) {
        self.with_current_store(|window, store| match store.git_push() {
            Ok(()) => window.toast(tr("Pushed to remote git repository")),
            Err(err) => window.error(&err),
        });
    }

    fn refresh(&self) {
        self.refresh_current_store();
        self.toast(tr("Reloaded the password list"));
    }

    fn pgp_download(&self) {
        self.with_current_store(dialogs::pgp::download);
    }

    fn pgp_import(&self) {
        self.with_current_store(dialogs::pgp::import);
    }

    fn store_new(&self) {
        dialogs::store_config::new_store(self);
    }

    fn store_edit(&self) {
        self.with_current_store(dialogs::store_config::edit_store);
    }

    fn store_delete(&self) {
        self.with_current_store(dialogs::store_config::delete_store);
    }

    fn run_wizard(&self, path: Option<PathBuf>) {
        dialogs::wizard::run(self, path);
    }

    fn about_dialog(&self) {
        dialogs::about::show(self);
    }
}

/// The directory a recipient list belongs to, resolved against the store root.
#[must_use]
pub fn absolute_dir(root: &Path, relative: &Path) -> PathBuf {
    if relative == Path::new("./") {
        root.to_path_buf()
    } else {
        root.join(relative)
    }
}
