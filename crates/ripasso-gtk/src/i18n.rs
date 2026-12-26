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

//! Translation catalog handling.
//!
//! Mirrors the lookup order of the cursive frontend so that the two frontends
//! behave identically: a build time override first, the in-tree resource
//! directory for debug builds, and finally the installed system location.

use std::sync::LazyLock;

use gtk4::glib;
use unic_langid::LanguageIdentifier;

/// The translation catalog for the current locale, empty if none was found.
pub static CATALOG: LazyLock<gettext::Catalog> = LazyLock::new(load_catalog);

/// Translates `msg` using the catalog for the current locale.
///
/// A plain function rather than a macro so that `xgettext` can extract the
/// strings from the source with an ordinary keyword (AC-32.2).
#[must_use]
pub fn tr(msg: &'static str) -> &'static str {
    CATALOG.gettext(msg)
}

/// Translates `msg` and substitutes `arg` for the first `{}` placeholder.
///
/// The placeholder style matches the cursive frontend, which keeps the two
/// `.pot` files compatible with each other.
pub fn tr_with(msg: &str, arg: &str) -> String {
    CATALOG.gettext(msg).replacen("{}", arg, 1)
}

fn load_catalog() -> gettext::Catalog {
    let locale = locale_config::Locale::current();

    let mut translation_locations = vec![];
    if let Some(path) = option_env!("TRANSLATION_INPUT_PATH") {
        translation_locations.insert(0, path);
    }
    if cfg!(debug_assertions) {
        translation_locations.insert(0, "./crates/ripasso-gtk/res");
    }

    for preferred in locale.tags_for("messages") {
        for loc in &translation_locations {
            let langid_res: std::result::Result<LanguageIdentifier, _> =
                format!("{preferred}").parse();

            if let Ok(langid) = langid_res {
                let file = std::fs::File::open(format!("{}/{}.mo", loc, langid.language));
                if let Ok(file) = file
                    && let Ok(catalog) = gettext::Catalog::parse(file)
                {
                    return catalog;
                }
            }
        }
    }

    for preferred in locale.tags_for("messages") {
        let langid_res: std::result::Result<LanguageIdentifier, _> = format!("{preferred}").parse();

        if let Ok(langid) = langid_res {
            let file = std::fs::File::open(format!(
                "/usr/share/locale/{}/LC_MESSAGES/ripasso-gtk.mo",
                langid.language
            ));
            if let Ok(file) = file
                && let Ok(catalog) = gettext::Catalog::parse(file)
            {
                return catalog;
            }
        }
    }

    gettext::Catalog::empty()
}

/// Properties that hold user-visible text in a `.ui` template.
const TRANSLATABLE_PROPERTIES: [&str; 6] = [
    "label",
    "title",
    "subtitle",
    "description",
    "placeholder-text",
    "tooltip-text",
];

/// Translates every user-visible string in a widget tree in place.
///
/// The `.ui` templates are loaded by `GtkBuilder`, which would translate them
/// through the C `gettext` domain. Ripasso uses the pure-Rust `gettext` crate
/// instead — the same one the cursive frontend uses — so the strings are
/// translated here after the template is instantiated (AC-32.2).
///
/// Only called on freshly built template widgets, whose text is the English
/// source string; it never sees user data.
pub fn translate_tree(root: &impl gtk4::prelude::IsA<gtk4::Widget>) {
    use gtk4::prelude::{ObjectExt, WidgetExt};

    let root = root.as_ref();

    for name in TRANSLATABLE_PROPERTIES {
        let Some(property) = root.find_property(name) else {
            continue;
        };
        if property.value_type() != glib::types::Type::STRING
            || !property.flags().contains(glib::ParamFlags::WRITABLE)
        {
            continue;
        }

        let current: Option<String> = root.property(name);
        if let Some(current) = current
            && !current.is_empty()
        {
            let translated = CATALOG.gettext(&current);
            if translated != current {
                root.set_property(name, translated);
            }
        }
    }

    let mut child = root.first_child();
    while let Some(widget) = child {
        translate_tree(&widget);
        child = widget.next_sibling();
    }
}
