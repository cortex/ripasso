use std::{cell::RefCell, path::PathBuf};

use glib::{Propagation, subclass::InitializingObject};
use gtk4::{
    CompositeTemplate, FilterListModel, ListBox, MenuButton, SearchEntry, Stack, gio, glib,
    glib::SignalHandlerId,
};
use libadwaita::{NavigationSplitView, StatusPage, ToastOverlay, subclass::prelude::*};
use once_cell::sync::OnceCell;

use crate::{paths::Paths, store_object::StoreObject, stores::StoreList};

/// Object holding the state of the main window.
#[derive(CompositeTemplate, Default)]
#[template(resource = "/com/github/cortex/ripasso-gtk/window.ui")]
pub struct Window {
    #[template_child]
    pub entry: TemplateChild<SearchEntry>,
    #[template_child]
    pub passwords_list: TemplateChild<ListBox>,
    #[template_child]
    pub stores_list: TemplateChild<ListBox>,
    #[template_child]
    pub split_view: TemplateChild<NavigationSplitView>,
    #[template_child]
    pub stack: TemplateChild<Stack>,
    #[template_child]
    pub toast_overlay: TemplateChild<ToastOverlay>,
    #[template_child]
    pub empty_page: TemplateChild<StatusPage>,
    #[template_child]
    pub main_menu_button: TemplateChild<MenuButton>,
    #[template_child]
    pub store_menu_button: TemplateChild<MenuButton>,
    #[template_child]
    pub placeholder_menu_button: TemplateChild<MenuButton>,

    /// The `StoreObject`s shown in the sidebar.
    pub stores: OnceCell<gio::ListStore>,
    pub current_store: RefCell<Option<StoreObject>>,
    pub current_filter_model: RefCell<Option<FilterListModel>>,
    pub passwords_changed_handler_id: RefCell<Option<SignalHandlerId>>,

    /// The same stores in the shape `ripasso::pass::save_config` wants.
    pub store_list: RefCell<StoreList>,
    pub config_file: RefCell<PathBuf>,
    pub paths: RefCell<Paths>,
    /// Set once the first-run wizard has been offered, so it is not shown
    /// again and again during one session.
    pub wizard_shown: RefCell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    // `NAME` needs to match `class` attribute of template
    const NAME: &'static str = "RipassoWindow";
    type Type = super::Window;
    type ParentType = libadwaita::ApplicationWindow;

    fn class_init(klass: &mut Self::Class) {
        klass.bind_template();
    }

    fn instance_init(obj: &InitializingObject<Self>) {
        obj.init_template();
    }
}

impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();

        let obj = self.obj();
        obj.setup();
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    fn close_request(&self) -> Propagation {
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
