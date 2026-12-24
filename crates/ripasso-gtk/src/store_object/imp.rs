use std::{
    cell::RefCell,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use glib::{ParamSpec, ParamSpecString, Value};
use gtk4::{
    gio, glib,
    glib::{ParamSpecBoxed, ParamSpecObject},
};
use libadwaita::{prelude::*, subclass::prelude::*};
use once_cell::sync::{Lazy, OnceCell};
use ripasso::pass::PasswordStore;

use crate::utils::PasswordStoreBoxed;

/// Object holding the state of one password store.
#[derive(Default)]
pub struct StoreObject {
    pub title: RefCell<String>,
    pub passwords: OnceCell<gio::ListStore>,
    pub store: RefCell<Arc<Mutex<PasswordStore>>>,
    /// `$XDG_DATA_HOME`, where PGP certificates are imported (REQ-20).
    pub data_home: RefCell<PathBuf>,
}

#[glib::object_subclass]
impl ObjectSubclass for StoreObject {
    const NAME: &'static str = "RipassoStoreObject";
    type Type = super::StoreObject;
}

impl ObjectImpl for StoreObject {
    fn properties() -> &'static [ParamSpec] {
        static PROPERTIES: Lazy<Vec<ParamSpec>> = Lazy::new(|| {
            vec![
                ParamSpecString::builder("title").build(),
                ParamSpecObject::builder::<gio::ListStore>("passwords").build(),
                ParamSpecBoxed::builder::<PasswordStoreBoxed>("store").build(),
                ParamSpecString::builder("data-home").build(),
            ]
        });
        PROPERTIES.as_ref()
    }

    fn set_property(&self, _id: usize, value: &Value, pspec: &ParamSpec) {
        match pspec.name() {
            "title" => {
                let input_value = value
                    .get()
                    .expect("The value needs to be of type `String`.");
                self.title.replace(input_value);
            }
            "passwords" => {
                let input_value = value
                    .get()
                    .expect("The value needs to be of type `gio::ListStore`.");
                self.passwords
                    .set(input_value)
                    .expect("Could not set passwords");
            }
            "store" => {
                let input_value: PasswordStoreBoxed = value
                    .get()
                    .expect("The value needs to be of type `PasswordStoreBoxed`.");

                *self.store.borrow_mut() = input_value.into_refcounted();
            }
            "data-home" => {
                let input_value: String = value
                    .get()
                    .expect("The value needs to be of type `String`.");

                *self.data_home.borrow_mut() = PathBuf::from(input_value);
            }
            _ => unimplemented!("unknown property `{}`", pspec.name()),
        }
    }

    fn property(&self, _id: usize, pspec: &ParamSpec) -> Value {
        match pspec.name() {
            "title" => self.title.borrow().to_value(),
            "passwords" => self
                .passwords
                .get()
                .expect("`passwords` is set when the object is constructed")
                .to_value(),
            "data-home" => self
                .data_home
                .borrow()
                .to_string_lossy()
                .to_string()
                .to_value(),
            _ => unimplemented!("unknown property `{}`", pspec.name()),
        }
    }
}
