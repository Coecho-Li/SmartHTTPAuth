# Translating SmartHTTPAuth

SmartHTTPAuth uses gettext PO catalogs at runtime for the login, MFA,
account-management, password-reset and admin pages as well as the e-mail
templates. The source code only contains a stable message-key → English source
table; every other language is loaded from `po/<locale>.po`, so new languages
can be added without recompiling.

Weblate hosts the translations. The component settings are:

| Setting | Value |
|---|---|
| File format | Gettext PO |
| File mask | `po/*.po` |
| Base file for new translations | `po/smart-http-auth.pot` |
| Monolingual translations | No (standard gettext PO) |

## Message format

Each entry has three fields:

```po
#: src/i18n.cpp
msgctxt "login.submit"
msgid "Sign in"
msgstr "登录"
```

- `msgctxt` is the stable message key used by the code. Never translate or
  rename it.
- `msgid` is the English source text shown to translators. Do not edit it in
  a translation file; update the source table and regenerate the POT instead.
- `msgstr` is the translation. An empty `msgstr` falls back to the English
  `msgid` at runtime.

Some messages contain `{}` placeholders, for example `login.title`
(`Sign in - {}`): keep every placeholder and keep them in the same order as
the English source. Weblate's built-in format check may not understand unnamed
`{}` placeholders, so translators should copy the English placeholder layout
verbatim. Do not add, remove, or reorder braces.

## Updating the source strings

1. Edit the `kEntries[]` entries in `src/i18n.cpp` (key → English text). Keys
   must remain unique and stable; changing an existing English text changes
   the `msgid` and makes existing translations fuzzy in Weblate, so prefer
   keeping the English wording unless it is actually wrong.
2. Regenerate the template and validate every catalog:

   ```bash
   python3 scripts/i18n_extract.py --write-pot
   python3 scripts/i18n_extract.py --check
   ```

   `--write-pot` rewrites `po/smart-http-auth.pot`. `--check` verifies that
   the POT is current, that `po/zh_CN.po` translates every key with the
   expected English `msgid`, and that any other `po/*.po` only uses known keys
   with matching `msgid`s.

The initial Simplified Chinese catalog `po/zh_CN.po` is kept complete; other
catalogs managed by Weblate may be partial. Missing or empty entries fall back
to English. Do not edit `po/smart-http-auth.pot` by hand.

## Runtime discovery

At runtime the server discovers every `*.po` file in the first matching
directories (in order):

1. `$SHA_LOCALE_DIR` or `$SHA_PO_DIR`
2. `po/` and `locale/` next to the executable, its parent directory,
   `../share/smart-http-auth/po`
3. `/usr/local/share/smart-http-auth/po` and `/usr/share/smart-http-auth/po`
4. the build-tree and install-time `po/` directories baked in by CMake

All discovered catalogs appear automatically in `supported_languages()` and are
accepted by the HTTP language negotiation. `en-US` is the built-in source
language and always available. A language tag such as `de`, `de-DE`, or
`pt_BR` maps to a catalog filename with `-` replaced by `_` (for example
`de.po`, `de_DE.po`, `pt_BR.po`); locale directories are searched in the order
above.

Web requests on both the auth service and the admin console negotiate the
language from `?lang=`, the `sha_lang` cookie, and then `Accept-Language`.
Without a match the service uses `$SHA_LANG` when set, otherwise Simplified
Chinese (`zh-CN`) to preserve the original UI language, and finally English
when no catalog is installed. E-mail templates use the language active for the
request that triggered them (including the asynchronous password-reset mail).

## Testing a new language locally

Without installing anything, drop a PO file into a temporary directory and
point the service at it:

```bash
mkdir -p /tmp/sha-po
msginit --no-translator -l de --input=po/smart-http-auth.pot \
        --output-file=/tmp/sha-po/de.po
# translate some msgstr values, then:
msgfmt --check -o /dev/null /tmp/sha-po/de.po
SHA_LOCALE_DIR=/tmp/sha-po smart-http-auth run --config examples/config.toml
```

When a catalog is missing or incomplete the UI falls back to the English
source rather than failing.
