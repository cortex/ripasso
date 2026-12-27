# ripasso-gtk

The GTK frontend of [Ripasso](https://github.com/cortex/ripasso/), a password
manager that uses the on-disk format of the standard unix password manager
[pass](https://www.passwordstore.org/).

Passwords are encrypted with PGP and, optionally, stored in a git repository.
The people who can read a store are listed in its `.gpg-id` file, one PGP key
id per line.

## Building

The build dependencies are described in
[BUILD_INSTRUCTIONS.md](../../BUILD_INSTRUCTIONS.md) at the repository root. In
short, on Debian or Ubuntu:

```sh
apt install cargo libssl-dev libclang-dev libadwaita-1-dev libgpgme11-dev \
    libgpg-error-dev libgtk-4-dev
cargo build -p ripasso-gtk
```

With nix, the repository's flake provides everything:

```sh
DEVENV_ROOT=$PWD nix develop --impure -c cargo build -p ripasso-gtk
```

## Running

```sh
cargo run -p ripasso-gtk
```

`ripasso-gtk -h` prints a usage summary without opening a window.

## Configuration

Ripasso reads `$XDG_CONFIG_HOME/ripasso/settings.toml`:

```toml
[stores]
  [stores.default]
    path = "/home/user/.password-store/"
    valid_signing_keys = "AF77DAC5B3882EAD316B7312D5B659E1D2FDF0C3"
  [stores.work]
    path = "/home/user/.work_pass/"
    pgp = "gpg"
```

The stores can also be managed from inside the application, under the
sidebar's menu.

### Environment variables

| Variable | Meaning |
|---|---|
| `PASSWORD_STORE_DIR` | Overrides the default store directory, `$HOME/.password-store` |
| `PASSWORD_STORE_SIGNING_KEY` | Fingerprints, comma separated, that may sign the `.gpg-id` file. Overrides `valid_signing_keys` of the `default` store, an empty value turns the verification off |
| `XDG_CONFIG_HOME` | Where `ripasso/settings.toml` lives, defaults to `$HOME/.config` |
| `XDG_DATA_HOME` | Where PGP certificates are imported, defaults to `$HOME/.local` |

The first run offers to create a store if there isn't one yet.

## Keyboard shortcuts

The bindings follow the cursive frontend wherever that doesn't collide with a
GNOME convention this window needs. Three collide and are remapped: `ctrl-o`
(Open File) became `ctrl-e`, `ctrl-h` (show hidden files) became `ctrl-l`, and
`ctrl-v` (Paste, which the search and text fields need) became `ctrl-m`.

| Shortcut | Action |
|---|---|
| `ctrl-y` | Copy the password, cleared from the clipboard after 40 seconds |
| `ctrl-Return` | Copy only the first line |
| `ctrl-b` | Copy a TOTP code, if the entry has an `otpauth://` url |
| `ctrl-u` | Copy the entry's file name |
| `Insert`, `ctrl-n` | New password |
| `ctrl-e` | Edit the selected password |
| `F2`, `ctrl-r` | Rename the selected password |
| `Delete` | Delete the selected password |
| `ctrl-l` | Show the entry's git history |
| `ctrl-m` | Show the store's team members |
| `ctrl-f` | Git pull |
| `ctrl-g` | Git push |
| `F5` | Reload the password list from disk |
| `ctrl-p` | Download PGP certificates |
| `ctrl-shift-p` | Import a PGP certificate from text |
| `ctrl-shift-n` | Add a password store |
| `ctrl-?` | Show the shortcuts window |
| `ctrl-q`, `ctrl-w` | Quit |
| `ctrl-Backspace` | Delete the last word of the search query (GTK's own binding; cursive uses `ctrl-w`, which closes the window here) |

## Translations

The frontend is translated with gettext; the catalogues live in `res/`. See
[TRANSLATIONS.md](../../TRANSLATIONS.md), and run `./generate_pot.sh` from the
repository root after changing any user-visible string.
