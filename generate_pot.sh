#!/bin/bash
#
# Regenerates the translation templates and merges them into the existing
# catalogues. Run from the repository root.

set -e

LANGUAGES="sv nb nn fr it de ru es"

# --- cursive ---------------------------------------------------------------
CURSIVE_RES=crates/ripasso-cursive/res

# xgettext has no Rust parser; without --language=C it silently extracts almost
# nothing from .rs files, which would blank out every existing translation.
xgettext crates/ripasso-cursive/src/*.rs \
    --language=C \
    --keyword=gettext \
    --sort-output \
    --from-code=UTF-8 \
    --package-name=ripasso-cursive \
    -o "$CURSIVE_RES/ripasso-cursive.pot"

for lang in $LANGUAGES; do
    touch "$CURSIVE_RES/$lang.po"
    msgmerge --update "$CURSIVE_RES/$lang.po" "$CURSIVE_RES/ripasso-cursive.pot"
done

# --- gtk -------------------------------------------------------------------
# The GTK frontend marks strings with the tr() and tr_with() functions. The
# .ui templates are translated at runtime through the same catalogue, so their
# strings are extracted too — with xgettext's Glade parser, which understands
# translatable="yes" — and the two templates are then concatenated.
GTK_RES=crates/ripasso-gtk/res

xgettext $(find crates/ripasso-gtk/src -name '*.rs') \
    --language=C \
    --keyword=tr \
    --keyword=tr_with \
    --sort-output \
    --from-code=UTF-8 \
    --package-name=ripasso-gtk \
    -o "$GTK_RES/rust.pot"

xgettext crates/ripasso-gtk/src/resources/*.ui \
    --language=Glade \
    --sort-output \
    --from-code=UTF-8 \
    --package-name=ripasso-gtk \
    -o "$GTK_RES/ui.pot"

if [ -f "$GTK_RES/ui.pot" ]; then
    msgcat --use-first "$GTK_RES/rust.pot" "$GTK_RES/ui.pot" -o "$GTK_RES/ripasso-gtk.pot"
else
    mv "$GTK_RES/rust.pot" "$GTK_RES/ripasso-gtk.pot"
fi
rm -f "$GTK_RES/rust.pot" "$GTK_RES/ui.pot"

for lang in $LANGUAGES; do
    if [ ! -s "$GTK_RES/$lang.po" ]; then
        msginit --no-translator --locale="$lang" \
            --input="$GTK_RES/ripasso-gtk.pot" --output-file="$GTK_RES/$lang.po"
    fi
    # Strings the cursive frontend already has translated are reused, since the
    # two frontends deliberately share their wording.
    msgmerge --update --backup=none \
        --compendium="$CURSIVE_RES/$lang.po" \
        "$GTK_RES/$lang.po" "$GTK_RES/ripasso-gtk.pot"
done
