use std::{
    cell::RefCell,
    sync::{Arc, Mutex},
};

use glib::{ParamSpec, ParamSpecString, Value};
use gtk4::glib;
use libadwaita::{prelude::*, subclass::prelude::*};
use once_cell::sync::Lazy;
use ripasso::pass::{PasswordEntry, PasswordStore, SignatureStatus};

use crate::i18n::tr;

/// Object holding the state of one password entry.
///
/// The decrypted secret is deliberately **not** a property: it is fetched on
/// demand through `PasswordObject::secret` and wiped as soon as the caller
/// drops it (REQ-34).
#[derive(Default)]
pub struct PasswordObject {
    pub data: RefCell<PasswordEntry>,
    pub store: RefCell<Arc<Mutex<PasswordStore>>>,
}

#[glib::object_subclass]
impl ObjectSubclass for PasswordObject {
    const NAME: &'static str = "RipassoPasswordObject";
    type Type = super::PasswordObject;
}

/// The symbol shown for a commit signature state, matching the cursive
/// frontend's vocabulary (AC-12.3).
pub fn signature_icon(status: Option<&SignatureStatus>) -> &'static str {
    match status {
        None => "",
        Some(SignatureStatus::Good) => "🔒",
        Some(SignatureStatus::AlmostGood) => "🔓",
        Some(SignatureStatus::Bad) => "⛔",
        Some(_) => "?",
    }
}

/// The same state spelled out, for a tooltip or a screen reader (AC-13.3).
pub fn signature_label(status: Option<&SignatureStatus>) -> String {
    match status {
        None => tr("No signature information").to_string(),
        Some(SignatureStatus::Good) => tr("Good signature").to_string(),
        Some(SignatureStatus::AlmostGood) => tr("Good signature, with warnings").to_string(),
        Some(SignatureStatus::Bad) => tr("Bad signature").to_string(),
        Some(_) => tr("Unknown signature status").to_string(),
    }
}

impl ObjectImpl for PasswordObject {
    fn properties() -> &'static [ParamSpec] {
        static PROPERTIES: Lazy<Vec<ParamSpec>> = Lazy::new(|| {
            vec![
                ParamSpecString::builder("name").read_only().build(),
                ParamSpecString::builder("path").read_only().build(),
                ParamSpecString::builder("committed-by").read_only().build(),
                ParamSpecString::builder("updated").read_only().build(),
                ParamSpecString::builder("signature-icon")
                    .read_only()
                    .build(),
                ParamSpecString::builder("signature-label")
                    .read_only()
                    .build(),
            ]
        });
        PROPERTIES.as_ref()
    }

    fn set_property(&self, _id: usize, _value: &Value, pspec: &ParamSpec) {
        unimplemented!("`{}` is read only", pspec.name())
    }

    fn property(&self, _id: usize, pspec: &ParamSpec) -> Value {
        let data = self.data.borrow();

        match pspec.name() {
            "name" => data.name.to_value(),
            "path" => data.path.to_string_lossy().to_string().to_value(),
            // An entry that has never been committed, in a store without a git
            // repository, has neither a committer nor a timestamp. It renders
            // as "n/a" rather than panicking (AC-13.5).
            "committed-by" => match data.committed_by.as_deref() {
                Some(name) if !name.is_empty() => name.to_value(),
                _ => tr("n/a").to_value(),
            },
            "updated" => match data.updated {
                Some(updated) => updated.format("%Y-%m-%d").to_string().to_value(),
                None => tr("n/a").to_value(),
            },
            "signature-icon" => signature_icon(data.signature_status.as_ref()).to_value(),
            "signature-label" => signature_label(data.signature_status.as_ref()).to_value(),
            _ => unimplemented!("unknown property `{}`", pspec.name()),
        }
    }
}
