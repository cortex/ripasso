## Updating an existing translation

If you spot a typo or something else that needs to be improved, these are the steps:

```
git clone git@github.com:cortex/ripasso.git
cd ripasso
poedit crates/ripasso-cursive/res/fr.po
```

[poedit](https://poedit.net/) is a stand-alone program to edit translation files. There is other
alternatives, but poedit is quite easy to use.

The two frontends have separate catalogues: `crates/ripasso-cursive/res/` for the
terminal application and `crates/ripasso-gtk/res/` for the GTK one. Many strings
are shared word for word, and `generate_pot.sh` copies a translation from the
cursive catalogue into the GTK one whenever the source strings match, so
translating the cursive catalogue first saves work.

After that you just need to submit a [pull request on github](https://docs.github.com/en/free-pro-team@latest/github/collaborating-with-issues-and-pull-requests/creating-a-pull-request)
with your changes in them.

## Adding a new translation

If you want to translate ripasso to your language here is how:

1. Check out the source code `git clone git@github.com:cortex/ripasso.git`
2. Edit `generate_pot.sh` and add your language code to the `LANGUAGES` list
3. Execute `./generate_pot.sh`
4. Translate the strings: `poedit crates/ripasso-cursive/res/fr.po` and
   `poedit crates/ripasso-gtk/res/fr.po`

After that you just need to submit a [pull request on github](https://docs.github.com/en/free-pro-team@latest/github/collaborating-with-issues-and-pull-requests/creating-a-pull-request)
with your changes. Poedit will generate a `.mo` file in addition to the
`.po` file, that is only a binary representation of the information in the `.po` file
and should not be included in the pull request.
